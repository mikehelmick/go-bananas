// Copyright 2026 the go-bananas authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package azure

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
)

// wireExchange is one request v1.1 sent and the response it was given.
type wireExchange struct {
	Method   string          `json:"method"`
	Path     string          `json:"path"`
	Request  json.RawMessage `json:"request"`
	Status   int             `json:"status"`
	Response json.RawMessage `json:"response"`
}

// wireRecording is one operation recorded from v1.1.
type wireRecording struct {
	Operation string         `json:"operation"`
	Input     []byte         `json:"input"`
	Result    []byte         `json:"result"`
	Exchanges []wireExchange `json:"exchanges"`
}

// loadWire returns the operations in testdata/rsa/v1.1-wire.json, recorded from
// the v1.1 provider talking to a fake that used testdata/rsa/key.pem and a P-256
// key.
func loadWire(t *testing.T) []wireRecording {
	t.Helper()
	b, err := os.ReadFile("testdata/rsa/v1.1-wire.json")
	if err != nil {
		t.Fatal(err)
	}
	var recordings []wireRecording
	if err := json.Unmarshal(b, &recordings); err != nil {
		t.Fatal(err)
	}
	return recordings
}

// recordedSignerKey returns the public key of the recorded signing key.
func recordedSignerKey(t *testing.T, recordings []wireRecording) *ecdsa.PublicKey {
	t.Helper()
	for _, rec := range recordings {
		if rec.Operation == "get-key" {
			pub, err := x509.ParsePKIXPublicKey(rec.Result)
			if err != nil {
				t.Fatal(err)
			}
			return pub.(*ecdsa.PublicKey)
		}
	}
	t.Fatal("no recording of get-key")
	return nil
}

// decodeRequest parses a request body, replacing the base64url "value" with the
// decoded bytes because v1.1 padded it.
func decodeRequest(t *testing.T, body []byte) map[string]any {
	t.Helper()
	if len(body) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("request %q: %v", body, err)
	}
	if v, ok := m["value"].(string); ok {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(v, "="))
		if err != nil {
			t.Fatalf("request value %q: %v", v, err)
		}
		m["value"] = b
	}
	return m
}

// TestWireCompatible replays each operation recorded from v1.1: it must send
// equivalent requests and return the same result.
func TestWireCompatible(t *testing.T) {
	t.Parallel()

	recordings := loadWire(t)
	signerKey := recordedSignerKey(t, recordings)
	operations := map[string]func(ctx context.Context, kv *KeyVault, in []byte) ([]byte, error){
		"encrypt": func(ctx context.Context, kv *KeyVault, in []byte) ([]byte, error) {
			return kv.Encrypt(ctx, "myvault/rsa/v1", in, nil)
		},
		"encrypt-latest": func(ctx context.Context, kv *KeyVault, in []byte) ([]byte, error) {
			return kv.Encrypt(ctx, "myvault/rsa/", in, nil)
		},
		"decrypt": func(ctx context.Context, kv *KeyVault, in []byte) ([]byte, error) {
			return kv.Decrypt(ctx, "myvault/rsa/v1", in, nil)
		},
		"get-key": func(ctx context.Context, kv *KeyVault, _ []byte) ([]byte, error) {
			signer, err := kv.NewSigner(ctx, "myvault/signer/v1")
			if err != nil {
				return nil, err
			}
			return x509.MarshalPKIXPublicKey(signer.Public())
		},
		"sign": func(_ context.Context, kv *KeyVault, in []byte) ([]byte, error) {
			client, err := kv.clients.Get("https://myvault.vault.azure.net")
			if err != nil {
				return nil, err
			}
			signer := &Signer{client: client, key: "signer", version: "v1", publicKey: signerKey}
			return signer.Sign(rand.Reader, in, crypto.SHA256)
		},
		"list-versions": func(ctx context.Context, kv *KeyVault, _ []byte) ([]byte, error) {
			versions, err := kv.SigningKeyVersions(ctx, "myvault/signer")
			ids := make([]string, 0, len(versions))
			for _, v := range versions {
				ids = append(ids, fmt.Sprintf("%s@%d", v.KeyID(), v.CreatedAt().Unix()))
			}
			return []byte(strings.Join(ids, ",")), err
		},
		"create-key": func(ctx context.Context, kv *KeyVault, _ []byte) ([]byte, error) {
			id, err := kv.CreateSigningKey(ctx, "myvault", "new")
			return []byte(id), err
		},
		"create-existing-key": func(ctx context.Context, kv *KeyVault, _ []byte) ([]byte, error) {
			id, err := kv.CreateSigningKey(ctx, "myvault", "signer")
			return []byte(id), err
		},
	}

	seen := make(map[string]bool)
	for i, rec := range recordings {
		seen[rec.Operation] = true
		t.Run(fmt.Sprintf("%d_%s", i, rec.Operation), func(t *testing.T) {
			t.Parallel()

			next, lookups := 0, 0
			kv := newFakeKeyVault(fakeTransport(func(r *http.Request) (int, string) {
				// v1.1 did not look up the key type.
				if r.Method == http.MethodGet && r.URL.Path == "/keys/rsa/v1" {
					lookups++
					return http.StatusOK, keyBundle(r.URL.Path, "RSA", 0)
				}
				if next == len(rec.Exchanges) {
					t.Errorf("unexpected request %s %s", r.Method, r.URL)
					return http.StatusBadRequest, "{}"
				}
				want := rec.Exchanges[next]
				next++

				// With an empty version v1.1 sent "/keys/k//encrypt". The SDK sends
				// "/keys/k/encrypt", its documented form for the latest version.
				wantPath := strings.ReplaceAll(want.Path, "//", "/")
				if r.Method != want.Method || r.URL.Path != wantPath {
					t.Errorf("request = %s %s, want %s %s", r.Method, r.URL.Path, want.Method, wantPath)
				}
				var body []byte
				if r.Body != nil {
					var err error
					if body, err = io.ReadAll(r.Body); err != nil {
						t.Error(err)
					}
				}
				got, wantBody := decodeRequest(t, body), decodeRequest(t, want.Request)
				if !reflect.DeepEqual(got, wantBody) {
					t.Errorf("request body = %v, want %v", got, wantBody)
				}
				return want.Status, string(want.Response)
			}))

			got, err := operations[rec.Operation](t.Context(), kv, rec.Input)
			if strings.HasPrefix(rec.Operation, "encrypt") && len(rec.Input) == 0 {
				// v1.1 sent this, and the real service refuses it.
				if err == nil || next != 0 {
					t.Errorf("empty plaintext: %v after %d requests, want an error and none", err, next)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, rec.Result) {
				t.Errorf("result = %q, want %q", got, rec.Result)
			}
			if next != len(rec.Exchanges) {
				t.Errorf("sent %d requests, want %d", next, len(rec.Exchanges))
			}
			wantLookups := 0
			if rec.Operation == "encrypt" || rec.Operation == "decrypt" {
				wantLookups = 1
			}
			if lookups != wantLookups {
				t.Errorf("sent %d key type lookups, want %d", lookups, wantLookups)
			}
		})
	}
	for name := range operations {
		if !seen[name] {
			t.Errorf("no recording of %q", name)
		}
	}
}

// TestDecryptV11Ciphertext decrypts a v1.1 ciphertext with the real RSA key
// behind the fake.
func TestDecryptV11Ciphertext(t *testing.T) {
	t.Parallel()

	key := loadRSAKey(t)
	kv := newFakeKeyVault(fakeTransport(func(r *http.Request) (int, string) {
		if r.Method == http.MethodGet {
			return http.StatusOK, keyBundle(r.URL.Path, "RSA", 0)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		ciphertext, _ := decodeRequest(t, body)["value"].([]byte)
		plaintext, err := rsa.DecryptOAEP(sha256.New(), nil, key, ciphertext, nil)
		if err != nil {
			t.Error(err)
			return http.StatusBadRequest, "{}"
		}
		return http.StatusOK, `{"value":"` + base64.RawURLEncoding.EncodeToString(plaintext) + `"}`
	}))

	encrypted := loadWire(t)[0]
	got, err := kv.Decrypt(t.Context(), "myvault/rsa/v1", encrypted.Result, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, encrypted.Input) {
		t.Errorf("Decrypt = %q, want %q", got, encrypted.Input)
	}
}

// TestServiceErrors checks that every operation reports an error response
// without its body, and that only a missing key makes CreateSigningKey create.
func TestServiceErrors(t *testing.T) {
	t.Parallel()

	var creates int
	kv := newFakeKeyVault(fakeTransport(func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, "/create") {
			creates++
		}
		return http.StatusForbidden, `{"error":{"code":"Forbidden","message":"secret-body"}}`
	}))
	client, err := kv.clients.Get("https://myvault.vault.azure.net")
	if err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	errs := make(map[string]error)
	_, errs["Encrypt"] = kv.Encrypt(ctx, "myvault/k/1", []byte("p"), nil)
	_, errs["Decrypt"] = kv.Decrypt(ctx, "myvault/k/1", []byte("c"), nil)
	_, errs["NewSigner"] = kv.NewSigner(ctx, "myvault/k/1")
	_, errs["Sign"] = (&Signer{client: client, key: "k", version: "1"}).Sign(rand.Reader, make([]byte, 32), crypto.SHA256)
	_, errs["SigningKeyVersions"] = kv.SigningKeyVersions(ctx, "myvault/k")
	_, errs["CreateSigningKey"] = kv.CreateSigningKey(ctx, "myvault", "k")
	if creates != 0 {
		t.Errorf("CreateSigningKey created a key after a 403")
	}
	_, errs["CreateKeyVersion"] = kv.CreateKeyVersion(ctx, "myvault/k")

	for op, err := range errs {
		if err == nil || !strings.Contains(err.Error(), "status 403 (Forbidden)") || strings.Contains(err.Error(), "secret-body") {
			t.Errorf("%s = %v, want status 403 and no response body", op, err)
		}
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := kv.Encrypt(canceled, "myvault/k/1", []byte("p"), nil); !errors.Is(err, context.Canceled) {
		t.Errorf("Encrypt = %v, want context.Canceled", err)
	}
}

func TestMissingResult(t *testing.T) {
	t.Parallel()

	kv, _ := fakeKeyVaultFunc(t, func(r *http.Request) string {
		if r.Method == http.MethodGet {
			return keyBundle("/keys/k/1", "RSA", 0)
		}
		return `{}`
	})
	client, err := kv.clients.Get("https://myvault.vault.azure.net")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kv.Encrypt(t.Context(), "myvault/k/1", []byte("p"), nil); err == nil {
		t.Error("Encrypt accepted a response without a value")
	}
	if _, err := kv.Decrypt(t.Context(), "myvault/k/1", []byte("c"), nil); err == nil {
		t.Error("Decrypt accepted a response without a value")
	}
	if _, err := (&Signer{client: client, key: "k", version: "1"}).Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err == nil {
		t.Error("Sign accepted a response without a value")
	}
}

// An empty value is not a ciphertext, but it is a plaintext, which v1.1 could
// encrypt with RSA.
func TestEmptyResult(t *testing.T) {
	t.Parallel()

	reply := `{"value":""}`
	kv, _ := fakeKeyVaultFunc(t, func(r *http.Request) string {
		if r.Method == http.MethodGet {
			if strings.HasPrefix(r.URL.Path, "/keys/aes/") {
				return keyBundle(r.URL.Path, "oct-HSM", 256)
			}
			return keyBundle(r.URL.Path, "RSA", 0)
		}
		return reply
	})
	if got, err := kv.Encrypt(t.Context(), rsaKeyID, []byte("p"), nil); err == nil || got != nil {
		t.Errorf("Encrypt = %x, %v; want an error", got, err)
	}
	if got, err := kv.Decrypt(t.Context(), rsaKeyID, []byte("c"), nil); err != nil || len(got) != 0 {
		t.Errorf("Decrypt = %x, %v; want an empty plaintext", got, err)
	}

	// An envelope with an empty ciphertext, and a reply without a plaintext.
	reply = `{}`
	envelope := append([]byte("GBAZ\x01"), make([]byte, 28)...)
	if got, err := kv.Decrypt(t.Context(), aesKeyID, envelope, nil); err == nil || got != nil {
		t.Errorf("AES Decrypt = %x, %v; want an error", got, err)
	}
}

func TestCreateKeyVersionRejectsBadKeyName(t *testing.T) {
	t.Parallel()

	kv, hosts := fakeKeyVault(t, `{}`)
	for _, parent := range []string{"myvault/", "myvault/a/b", "myvault/a_b"} {
		if _, err := kv.CreateKeyVersion(t.Context(), parent); err == nil {
			t.Errorf("CreateKeyVersion(%q) succeeded", parent)
		}
	}
	if h := hosts(); len(h) != 0 {
		t.Errorf("requests were sent for a bad key name: %v", h)
	}
}

func TestNewSignerArguments(t *testing.T) {
	t.Parallel()

	kv, _ := fakeKeyVault(t, `{}`)
	client, err := kv.clients.Get("https://myvault.vault.azure.net")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSigner(t.Context(), nil, "k", "1"); err == nil {
		t.Error("NewSigner accepted a nil client")
	}
	if _, err := NewSigner(t.Context(), client, "", "1"); err == nil {
		t.Error("NewSigner accepted an empty key")
	}
	if _, err := NewSigner(t.Context(), client, "k", ""); err == nil {
		t.Error("NewSigner accepted an empty version")
	}
}
