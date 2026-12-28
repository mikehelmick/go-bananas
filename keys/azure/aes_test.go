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
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/mikehelmick/go-bananas/keys"
	"github.com/mikehelmick/go-bananas/logging"
)

const (
	aesKeyID = "myvault/aes/v1"
	rsaKeyID = "myvault/rsa/v1"
)

// loadRSAKey returns the key in testdata/rsa/key.pem.
func loadRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	b, err := os.ReadFile("testdata/rsa/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(b)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.(*rsa.PrivateKey)
}

// cryptoVault is a fake Key Vault with an AES-256 key "aes" and the RSA key
// "rsa" from testdata, both at version v1. It does real cryptography.
type cryptoVault struct {
	t      *testing.T
	aead   cipher.AEAD
	rsaKey *rsa.PrivateKey

	mu       sync.Mutex
	denyGet  bool                         // answer GetKey with 403
	edit     func(resp map[string]string) // changes an AES response
	requests []string                     // "METHOD path alg"
}

func newCryptoVault(t *testing.T) (*cryptoVault, *KeyVault) {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	v := &cryptoVault{t: t, aead: aead, rsaKey: loadRSAKey(t)}
	return v, newFakeKeyVault(fakeTransport(v.do))
}

// sent returns the requests received since the last call.
func (v *cryptoVault) sent() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := v.requests
	v.requests = nil
	return out
}

func (v *cryptoVault) do(r *http.Request) (int, string) {
	v.mu.Lock()
	defer v.mu.Unlock()

	badRequest := func(why string) (int, string) {
		return http.StatusBadRequest, `{"error":{"code":"BadParameter","message":"` + why + `"}}`
	}

	if r.Method == http.MethodGet {
		v.requests = append(v.requests, "GET "+r.URL.Path)
		switch {
		case v.denyGet:
			return http.StatusForbidden, `{"error":{"code":"Forbidden","message":"secret-body"}}`
		case r.URL.Path == "/keys/aes/v1":
			return http.StatusOK, keyBundle(r.URL.Path, "oct-HSM", 256)
		case r.URL.Path == "/keys/rsa/v1":
			return http.StatusOK, keyBundle(r.URL.Path, "RSA", 0)
		}
		return http.StatusNotFound, `{}`
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		v.t.Error(err)
	}
	var req map[string]string
	if err := json.Unmarshal(body, &req); err != nil {
		v.t.Errorf("request %q: %v", body, err)
	}
	v.requests = append(v.requests, r.Method+" "+r.URL.Path+" "+req["alg"])
	field := func(name string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(req[name])
		if err != nil {
			v.t.Errorf("request field %s: %v", name, err)
		}
		return b
	}
	// Like the real service, which also treats "" as missing.
	if req["value"] == "" {
		return badRequest("value is required")
	}

	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	name, op := parts[1], parts[len(parts)-1]
	result := make(map[string][]byte)
	switch {
	case name == "aes" && req["alg"] == "A256GCM" && op == "encrypt":
		if _, ok := req["iv"]; ok {
			v.t.Error("Encrypt sent an IV")
		}
		if _, ok := req["tag"]; ok {
			v.t.Error("Encrypt sent a tag")
		}
		if len(field("value"))+len(field("aad")) > 4096 {
			return badRequest("unable to encrypt specified value with this key")
		}
		iv := make([]byte, 12)
		_, _ = rand.Read(iv)
		sealed := v.aead.Seal(nil, iv, field("value"), field("aad"))
		n := len(sealed) - 16
		result["iv"], result["value"], result["tag"] = iv, sealed[:n], sealed[n:]
	case name == "aes" && req["alg"] == "A256GCM" && op == "decrypt":
		iv := field("iv")
		if len(iv) != 12 {
			return badRequest("bad iv")
		}
		plaintext, err := v.aead.Open(nil, iv, append(field("value"), field("tag")...), field("aad"))
		if err != nil {
			return badRequest("authentication failed")
		}
		result["value"] = plaintext
	case name == "rsa" && req["alg"] == "RSA-OAEP-256" && op == "encrypt":
		if result["value"], err = rsa.EncryptOAEP(sha256.New(), rand.Reader, &v.rsaKey.PublicKey, field("value"), nil); err != nil {
			return badRequest("too long")
		}
	case name == "rsa" && req["alg"] == "RSA-OAEP-256" && op == "decrypt":
		if result["value"], err = rsa.DecryptOAEP(sha256.New(), nil, v.rsaKey, field("value"), nil); err != nil {
			return badRequest("decryption failed")
		}
	default:
		return badRequest("algorithm does not match the key type")
	}

	resp := make(map[string]string)
	for k, b := range result {
		resp[k] = base64.RawURLEncoding.EncodeToString(b)
	}
	if v.edit != nil && name == "aes" {
		v.edit(resp)
	}
	b, err := json.Marshal(resp)
	if err != nil {
		v.t.Error(err)
	}
	return http.StatusOK, string(b)
}

func TestAESRoundTrip(t *testing.T) {
	t.Parallel()

	v, kv := newCryptoVault(t)
	ctx := t.Context()
	for _, plaintext := range []string{"x", "hello", strings.Repeat("x", 4091-len("tenant-1"))} {
		for _, aad := range [][]byte{nil, []byte("tenant-1")} {
			ciphertext, err := kv.Encrypt(ctx, aesKeyID, []byte(plaintext), aad)
			if err != nil {
				t.Fatalf("Encrypt(%d bytes, %q): %v", len(plaintext), aad, err)
			}
			if want := 33 + len(plaintext); len(ciphertext) != want || !bytes.HasPrefix(ciphertext, []byte("GBAZ\x01")) {
				t.Fatalf("Encrypt = %x, want GBAZ version 1 and %d bytes", ciphertext, want)
			}

			// The caller's AAD follows the header (D16), checked without the provider.
			sealed := slices.Concat(ciphertext[33:], ciphertext[17:33])
			if _, err := v.aead.Open(nil, ciphertext[5:17], sealed, append([]byte("GBAZ\x01"), aad...)); err != nil {
				t.Errorf("AAD is not the header and the caller's AAD: %v", err)
			}

			got, err := kv.Decrypt(ctx, aesKeyID, ciphertext, aad)
			if err != nil {
				t.Fatalf("Decrypt(%d bytes, %q): %v", len(plaintext), aad, err)
			}
			if string(got) != plaintext {
				t.Errorf("Decrypt = %q, want %q", got, plaintext)
			}

			for _, wrong := range [][]byte{nil, []byte("tenant-2")} {
				if bytes.Equal(wrong, aad) {
					continue
				}
				if got, err := kv.Decrypt(ctx, aesKeyID, ciphertext, wrong); err == nil || got != nil {
					t.Errorf("Decrypt with AAD %q = %q, %v, want an error", wrong, got, err)
				}
			}
		}
	}

	var lookups int
	for _, r := range v.sent() {
		if strings.HasPrefix(r, "GET ") {
			lookups++
		}
	}
	if lookups != 1 {
		t.Errorf("sent %d key lookups, want 1", lookups)
	}
	if ok, err := kv.BindsAAD(ctx, aesKeyID); err != nil || !ok {
		t.Errorf("BindsAAD = %t, %v, want true", ok, err)
	}
}

func TestEncryptLimits(t *testing.T) {
	t.Parallel()

	v, kv := newCryptoVault(t)
	ctx := t.Context()
	aad := []byte("tenant-1")
	for _, tc := range []struct {
		n   int
		aad []byte
	}{{4091, nil}, {4091 - len(aad), aad}} {
		if _, err := kv.Encrypt(ctx, aesKeyID, make([]byte, tc.n), tc.aad); err != nil {
			t.Errorf("Encrypt(%d bytes, %q): %v", tc.n, tc.aad, err)
		}
		v.sent()
		if _, err := kv.Encrypt(ctx, aesKeyID, make([]byte, tc.n+1), tc.aad); err == nil || !strings.Contains(err.Error(), "at most 4091") {
			t.Errorf("Encrypt(%d bytes, %q) = %v, want an error naming the limit", tc.n+1, tc.aad, err)
		}
		if sent := v.sent(); len(sent) != 0 {
			t.Errorf("sent %v for a plaintext over the limit", sent)
		}
	}
	for _, id := range []string{aesKeyID, "myvault/rsa/"} {
		if _, err := kv.Encrypt(ctx, id, nil, nil); err == nil || !strings.Contains(err.Error(), "empty plaintext") {
			t.Errorf("Encrypt(%s) of nothing = %v, want an error", id, err)
		}
	}
	if sent := v.sent(); len(sent) != 0 {
		t.Errorf("sent %v for an empty plaintext", sent)
	}
}

func TestAESDecryptRejectsChanges(t *testing.T) {
	t.Parallel()

	v, kv := newCryptoVault(t)
	ciphertext, err := kv.Encrypt(t.Context(), aesKeyID, []byte("hello"), []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range ciphertext {
		b := bytes.Clone(ciphertext)
		b[i] ^= 1
		if got, err := kv.Decrypt(t.Context(), aesKeyID, b, []byte("aad")); err == nil || got != nil {
			t.Errorf("Decrypt with byte %d changed = %q, %v, want an error", i, got, err)
		}
	}
	for n := range ciphertext {
		if got, err := kv.Decrypt(t.Context(), aesKeyID, ciphertext[:n], []byte("aad")); err == nil || got != nil {
			t.Errorf("Decrypt of %d bytes = %q, %v, want an error", n, got, err)
		}
	}

	// An AES key never falls back to the RSA format.
	v.sent()
	if _, err := kv.Decrypt(t.Context(), aesKeyID, loadWire(t)[0].Result, nil); err == nil {
		t.Error("Decrypt accepted an RSA ciphertext on an AES key")
	}
	if sent := v.sent(); len(sent) != 0 {
		t.Errorf("sent %v for a ciphertext without a header", sent)
	}
}

func TestAESRejectsBadResponses(t *testing.T) {
	t.Parallel()

	encode := base64.RawURLEncoding.EncodeToString
	cases := map[string]func(map[string]string){
		"short_iv":    func(r map[string]string) { r["iv"] = encode(make([]byte, 11)) },
		"long_iv":     func(r map[string]string) { r["iv"] = encode(make([]byte, 16)) },
		"no_iv":       func(r map[string]string) { delete(r, "iv") },
		"short_tag":   func(r map[string]string) { r["tag"] = encode(make([]byte, 15)) },
		"no_tag":      func(r map[string]string) { delete(r, "tag") },
		"no_value":    func(r map[string]string) { delete(r, "value") },
		"short_value": func(r map[string]string) { r["value"] = encode([]byte("hell")) },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			v, kv := newCryptoVault(t)
			good, err := kv.Encrypt(t.Context(), aesKeyID, []byte("hello"), nil)
			if err != nil {
				t.Fatal(err)
			}
			v.edit = edit
			if got, err := kv.Encrypt(t.Context(), aesKeyID, []byte("hello"), nil); err == nil || got != nil {
				t.Errorf("Encrypt = %x, %v, want an error", got, err)
			}
			if strings.HasSuffix(name, "_value") {
				if got, err := kv.Decrypt(t.Context(), aesKeyID, good, nil); err == nil || got != nil {
					t.Errorf("Decrypt = %q, %v, want an error", got, err)
				}
			}
		})
	}
}

// TestAESEmptyVersion checks that an AES key without a version takes the RSA
// path (D25), which Key Vault rejects.
func TestAESEmptyVersion(t *testing.T) {
	t.Parallel()

	v, kv := newCryptoVault(t)
	if got, err := kv.Encrypt(t.Context(), "myvault/aes/", []byte("p"), nil); err == nil || got != nil {
		t.Errorf("Encrypt = %x, %v, want an error", got, err)
	}
	if got, err := kv.Decrypt(t.Context(), "myvault/aes/", []byte("c"), nil); err == nil || got != nil {
		t.Errorf("Decrypt = %x, %v, want an error", got, err)
	}
	want := []string{"POST /keys/aes/encrypt RSA-OAEP-256", "POST /keys/aes/decrypt RSA-OAEP-256"}
	if got := v.sent(); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
	if _, err := kv.Encrypt(t.Context(), "myvault/aes/", []byte("p"), []byte("aad")); !errors.Is(err, errAADUnsupported) {
		t.Errorf("Encrypt with AAD = %v, want errAADUnsupported", err)
	}
}

func TestRSAEncryptWarnsOnce(t *testing.T) {
	t.Parallel()

	for _, denyGet := range []bool{false, true} {
		v, kv := newCryptoVault(t)
		v.denyGet = denyGet

		var buf bytes.Buffer
		ctx := logging.WithLogger(context.Background(), slog.New(slog.NewTextHandler(&buf, nil)))
		if _, err := kv.Encrypt(ctx, aesKeyID, []byte("p"), nil); (err != nil) != denyGet {
			t.Fatalf("Encrypt with the AES key: %v", err)
		}
		if buf.Len() != 0 {
			t.Errorf("logged for an AES key: %s", buf.String())
		}
		for range 2 {
			ciphertext, err := kv.Encrypt(ctx, rsaKeyID, []byte("hello"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(ciphertext) != v.rsaKey.Size() {
				t.Errorf("RSA ciphertext is %d bytes, want %d", len(ciphertext), v.rsaKey.Size())
			}
			if got, err := kv.Decrypt(ctx, rsaKeyID, ciphertext, nil); err != nil || string(got) != "hello" {
				t.Errorf("Decrypt = %q, %v", got, err)
			}
		}

		log := buf.String()
		if n := strings.Count(log, "\n"); n != 1 || !strings.Contains(log, "AES-256") {
			t.Errorf("logged %d lines, want 1 recommending AES-256: %s", n, log)
		}
		for _, name := range []string{"myvault", "rsa/", "v1"} {
			if strings.Contains(log, name) {
				t.Errorf("the warning contains %q: %s", name, log)
			}
		}
	}
}

func TestLookupForbidden(t *testing.T) {
	t.Parallel()

	v, kv := newCryptoVault(t)
	v.denyGet = true
	ctx := t.Context()

	// RSA works as in v1.1, including the AAD that Decrypt ignores.
	encrypted := loadWire(t)[0]
	for _, aad := range [][]byte{nil, []byte("aad")} {
		if got, err := kv.Decrypt(ctx, rsaKeyID, encrypted.Result, aad); err != nil || !bytes.Equal(got, encrypted.Input) {
			t.Errorf("Decrypt = %q, %v, want %q", got, err, encrypted.Input)
		}
	}
	if _, err := kv.Encrypt(ctx, rsaKeyID, []byte("p"), nil); err != nil {
		t.Errorf("Encrypt: %v", err)
	}
	want := []string{
		"GET /keys/rsa/v1",
		"POST /keys/rsa/v1/decrypt RSA-OAEP-256",
		"POST /keys/rsa/v1/decrypt RSA-OAEP-256",
		"POST /keys/rsa/v1/encrypt RSA-OAEP-256",
	}
	if got := v.sent(); !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}

	// The key may be AES, so the answer is not "this key has no AAD".
	_, encErr := kv.Encrypt(ctx, rsaKeyID, []byte("p"), []byte("aad"))
	_, bindErr := kv.BindsAAD(ctx, rsaKeyID)
	for op, err := range map[string]error{"Encrypt": encErr, "BindsAAD": bindErr} {
		if !errors.Is(err, keys.ErrKeyTypeUnknown) || !strings.Contains(err.Error(), "get permission") {
			t.Errorf("%s = %v, want ErrKeyTypeUnknown naming the get permission", op, err)
		}
	}
	if got := v.sent(); len(got) != 0 {
		t.Errorf("sent %v, want nothing", got)
	}

	// On an AES key the RSA request fails.
	if got, err := kv.Encrypt(ctx, aesKeyID, []byte("p"), nil); err == nil || got != nil {
		t.Errorf("Encrypt = %x, %v, want an error", got, err)
	}
	if got, err := kv.Decrypt(ctx, aesKeyID, []byte("c"), nil); err == nil || got != nil {
		t.Errorf("Decrypt = %x, %v, want an error", got, err)
	}
}

// TestDecryptAny reads data written before and after a move from an RSA key to
// an AES key.
func TestDecryptAny(t *testing.T) {
	t.Parallel()

	_, kv := newCryptoVault(t)
	ctx := t.Context()
	aad := []byte("tenant-1")
	try := []keys.DecryptKey{{ID: aesKeyID}, {ID: rsaKeyID, NoAAD: true}}

	newData, err := kv.Encrypt(ctx, aesKeyID, []byte("new"), aad)
	if err != nil {
		t.Fatal(err)
	}
	oldData := loadWire(t)[0]

	for _, tc := range []struct {
		ciphertext []byte
		want       string
		wantID     string
	}{
		{newData, "new", aesKeyID},
		{oldData.Result, string(oldData.Input), rsaKeyID},
	} {
		got, id, err := keys.DecryptAny(ctx, kv, tc.ciphertext, aad, try...)
		if err != nil || string(got) != tc.want || id != tc.wantID {
			t.Errorf("DecryptAny = %q, %q, %v, want %q, %q", got, id, err, tc.want, tc.wantID)
		}
	}

	if _, _, err := keys.DecryptAny(ctx, kv, newData, []byte("tenant-2"), try...); !errors.Is(err, keys.ErrNoKeyMatched) {
		t.Errorf("DecryptAny with the wrong AAD = %v, want ErrNoKeyMatched", err)
	}
	// Without NoAAD, the RSA key is skipped because it does not check AAD.
	if _, _, err := keys.DecryptAny(ctx, kv, oldData.Result, aad, keys.DecryptKey{ID: rsaKeyID}); !errors.Is(err, keys.ErrNoKeyMatched) {
		t.Errorf("DecryptAny with AAD on an RSA key = %v, want ErrNoKeyMatched", err)
	}
}
