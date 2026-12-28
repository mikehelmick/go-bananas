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

package vault

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/mikehelmick/go-bananas/internal/util"
)

const (
	// canary stands for a secret. It is the plaintext and is in every reply, and
	// must not reach an error. It is not valid base64.
	canary = "CANARY!c4f1d0!plaintext"

	// maxFuzzInput is the largest input the target tries.
	maxFuzzInput = 64 << 10
)

// The operations of FuzzVaultReply. Each input names one, and the reply answers
// that operation's requests.
const (
	opEncrypt = iota
	opDecrypt
	opSign
	opNewSigner
	opListVersions
	opBindsAAD
	opCreateSigningKey
	opCreateKeyVersion
	opCount

	// opPlain, added to an operation, sends the body without adding the canary.
	opPlain = 0x80
)

// roundTripFunc is an [http.RoundTripper] that answers in memory.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// replyVault is a transit engine that answers with one fixed reply, except that
// after honest is set it signs with key.
type replyVault struct {
	*HashiCorpVault
	key       *ecdsa.PrivateKey
	digest    [sha256.Size]byte
	signReply string // the valid reply to a request to sign digest

	status   int
	body     string
	honest   bool
	requests int
}

func newReplyVault(tb testing.TB) *replyVault {
	tb.Helper()

	// The key is fixed so that seeds are valid in every fuzz worker process.
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		tb.Fatal(err)
	}
	v := &replyVault{key: key, digest: sha256.Sum256([]byte("message"))}
	// A nil reader makes the signature deterministic.
	sig, err := key.Sign(nil, v.digest[:], crypto.SHA256)
	if err != nil {
		tb.Fatal(err)
	}
	v.signReply = `{"data":{"signature":"vault:v1:` + base64.StdEncoding.EncodeToString(sig) + `"}}`

	cfg := vaultapi.DefaultConfig()
	cfg.Address = "http://vault.invalid"
	cfg.MaxRetries = 0
	cfg.HttpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		v.requests++
		status, body := v.status, v.body
		if v.honest {
			status, body = http.StatusOK, v.signReply
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})}
	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	client.SetToken("test")
	v.HashiCorpVault = &HashiCorpVault{client: client}
	return v
}

// keyReply is a valid reply to a read of a signing key.
func (v *replyVault) keyReply(tb testing.TB) string {
	tb.Helper()
	der, err := x509.MarshalPKIXPublicKey(v.key.Public())
	if err != nil {
		tb.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"data": map[string]any{
		"type": "ecdsa-p256",
		"keys": map[string]any{"1": map[string]any{
			"creation_time": "2026-01-01T00:00:00Z",
			"public_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		}},
	}})
	if err != nil {
		tb.Fatal(err)
	}
	return string(b)
}

// checkSigner signs with s, whose public key came from the reply, against a
// Vault that signs with the real key.
func (v *replyVault) checkSigner(tb testing.TB, s crypto.Signer) {
	tb.Helper()
	v.honest = true
	defer func() { v.honest = false }()
	_ = v.checkSign(tb, s)
}

// checkSign signs with s and fails unless the result is an error or a signature
// by the key that s advertises.
func (v *replyVault) checkSign(tb testing.TB, s crypto.Signer) error {
	tb.Helper()
	sig, err := s.Sign(nil, v.digest[:], crypto.SHA256)
	if err != nil {
		if sig != nil {
			tb.Fatalf("Sign returned a signature with the error %v", err)
		}
		return err
	}
	pub, ok := s.Public().(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(pub, v.digest[:], sig) {
		tb.Fatalf("Sign returned %x, which does not verify", sig)
	}
	return nil
}

// run performs op against the reply and checks the rules. It returns the
// operation's error.
func (v *replyVault) run(tb testing.TB, op uint8, status uint16, body []byte) error {
	tb.Helper()
	ctx := tb.Context()
	v.status, v.body, v.requests = 100+int(status)%500, string(body), 0
	if op&opPlain == 0 {
		v.body = withCanary(v.body)
	}

	var err error
	switch op &^ opPlain % opCount {
	case opEncrypt:
		var got []byte
		got, err = v.Encrypt(ctx, "k/1", []byte(canary), nil)
		if (err == nil) != (len(got) > 0) {
			tb.Fatalf("Encrypt = %q, %v", got, err)
		}
	case opDecrypt:
		var got []byte
		got, err = v.Decrypt(ctx, "k/1", []byte("vault:v1:c"), nil)
		if err != nil && got != nil {
			tb.Fatalf("Decrypt returned a plaintext with the error %v", err)
		}
		if err == nil {
			want, ok := v.replyData()["plaintext"].(string)
			if !ok {
				tb.Fatalf("Decrypt = %q without a plaintext field", got)
			}
			if b, derr := util.Base64Decode(want); derr != nil || !bytes.Equal(b, got) {
				tb.Fatalf("Decrypt = %q, but the field is %q", got, want)
			}
		}
	case opSign:
		err = v.checkSign(tb, &Signer{client: v.client, name: "k", version: "1", publicKey: v.key.Public()})
	case opNewSigner:
		var s crypto.Signer
		if s, err = v.NewSigner(ctx, "k/1"); err == nil {
			v.checkSigner(tb, s)
		}
	case opListVersions:
		versions, lerr := v.SigningKeyVersions(ctx, "k")
		err = lerr
		for _, version := range versions {
			s, serr := version.Signer(ctx)
			if serr != nil {
				tb.Fatal(serr)
			}
			v.checkSigner(tb, s)
		}
	case opBindsAAD:
		var binds bool
		if binds, err = v.BindsAAD(ctx, "k/1"); binds {
			if derived, ok := v.replyData()["derived"].(bool); err != nil || !ok || !derived {
				tb.Fatalf("BindsAAD = true, %v, but the key is not derived", err)
			}
		}
	case opCreateSigningKey:
		_, err = v.CreateSigningKey(ctx, "", "k")
	case opCreateKeyVersion:
		var id string
		if id, err = v.CreateKeyVersion(ctx, "k"); err == nil && id == "" {
			tb.Fatal("CreateKeyVersion returned an empty id")
		}
	}

	if v.requests == 0 {
		tb.Fatal("no request reached the fake Vault")
	}
	if err != nil && hasCanary(err.Error()) && !v.canaryInMetadata() {
		tb.Fatalf("error has the canary: %v", err)
	}
	return err
}

// replyData returns the data of the reply. The client uses the whole reply as
// data if it has no field that Vault defines.
func (v *replyVault) replyData() map[string]any {
	var secret vaultapi.Secret
	if json.NewDecoder(strings.NewReader(v.body)).Decode(&secret) == nil && secret.Data != nil {
		return secret.Data
	}
	var data map[string]any
	_ = json.NewDecoder(strings.NewReader(v.body)).Decode(&data)
	return data
}

// canaryInMetadata reports whether the fuzzer moved the canary into the key's
// type or into the number of a version. Errors name those on purpose.
func (v *replyVault) canaryInMetadata() bool {
	data := v.replyData()
	if s, ok := data["type"].(string); ok && hasCanary(s) {
		return true
	}
	versions, _ := data["keys"].(map[string]any)
	for number := range versions {
		if hasCanary(number) {
			return true
		}
	}
	return false
}

func hasCanary(s string) bool {
	return strings.Contains(s, canary) || strings.Contains(s, base64.StdEncoding.EncodeToString([]byte(canary)))
}

// withCanary adds the canary to body: as a field if it looks like an object, or
// else at the end.
func withCanary(body string) string {
	rest, ok := strings.CutPrefix(body, "{")
	if !ok {
		return body + canary
	}
	field := `{"extra":"` + canary + `"`
	if !strings.HasPrefix(strings.TrimSpace(rest), "}") {
		field += ","
	}
	return field + rest
}

// FuzzVaultReply checks each operation against any reply: it must not panic,
// report success without a result, return a signature that does not verify, or
// put the reply or the plaintext in an error.
func FuzzVaultReply(f *testing.F) {
	v := newReplyVault(f)
	encoded := base64.StdEncoding.EncodeToString([]byte(canary))

	// Status 200 is input 100, and so on.
	const ok, noContent, badRequest, unavailable = 100, 104, 300, 403
	for _, seed := range []struct {
		op      uint8
		status  uint16
		body    string
		success bool
	}{
		{opEncrypt, ok, `{"data":{"ciphertext":"vault:v1:c"}}`, true},
		{opDecrypt, ok, `{"data":{"plaintext":"` + encoded + `"}}`, true},
		{opDecrypt, ok, `{"data":{"plaintext":""}}`, true},
		{opSign, ok, v.signReply, true},
		{opNewSigner, ok, v.keyReply(f), true},
		{opListVersions, ok, v.keyReply(f), true},
		{opBindsAAD, ok, `{"data":{"type":"aes256-gcm96","derived":true}}`, true},
		{opCreateSigningKey | opPlain, noContent, ``, true},
		{opCreateKeyVersion, ok, v.keyReply(f), true},

		{opEncrypt | opPlain, noContent, ``, false},
		{opEncrypt, ok, `{"data":{"ciphertext":""}}`, false},
		{opEncrypt, badRequest, `{"errors":["` + canary + `"]}`, false},
		{opEncrypt, unavailable, canary, false},
		{opSign, badRequest, `{"errors":["` + canary + `"]}`, false},
		{opNewSigner, badRequest, `{"errors":["` + canary + `"]}`, false},
		{opListVersions, badRequest, `{"errors":["` + canary + `"]}`, false},
		{opCreateSigningKey, badRequest, `{"errors":["` + canary + `"]}`, false},
		{opCreateKeyVersion, badRequest, `{"errors":["` + canary + `"]}`, false},
		{opDecrypt | opPlain, noContent, ``, false},
		{opDecrypt, ok, `{"data":{}}`, false},
		{opDecrypt, ok, `{"data":{"plaintext":"` + canary + `"}}`, false},
		{opDecrypt, ok, `{"errors":["` + canary + `"]}`, false},
		{opSign, ok, `{"data":{"signature":"vault:v1:` + encoded + `"}}`, false},
		{opNewSigner, ok, `{"data":{"type":"aes256-gcm96"}}`, false},
		{opNewSigner, ok, `{"data":{"type":"ecdsa-p256","keys":{"1":{"public_key":"` + canary + `"}}}}`, false},
		{opListVersions, ok, `{"data":{"keys":{"1":{"creation_time":"` + canary + `"}}}}`, false},
		{opListVersions, ok, `{"data":{"keys":{"1":"` + canary + `"}}}`, false},
	} {
		if err := v.run(f, seed.op, seed.status, []byte(seed.body)); (err == nil) != seed.success {
			f.Fatalf("seed %d %q: error %v, want success %t", seed.op, seed.body, err, seed.success)
		}
		f.Add(seed.op, seed.status, []byte(seed.body))
	}

	f.Fuzz(func(t *testing.T, op uint8, status uint16, body []byte) {
		if len(body) > maxFuzzInput {
			t.Skip("too large")
		}
		_ = v.run(t, op, status, body)
	})
}
