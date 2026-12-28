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
	"crypto"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"
)

// replyingVault returns a manager whose server answers every request with
// status and body.
func replyingVault(tb testing.TB, status int, body string) *HashiCorpVault {
	tb.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	tb.Cleanup(srv.Close)

	cfg := vaultapi.DefaultConfig()
	cfg.Address = srv.URL
	cfg.MaxRetries = 0
	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	client.SetToken("test")
	return &HashiCorpVault{client: client}
}

// The Vault client returns neither a secret nor an error for a success response
// with an empty body.
func TestEmptyResponse(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusOK, http.StatusNoContent} {
		v := replyingVault(t, status, "")
		if got, err := v.Encrypt(t.Context(), "k/1", []byte("p"), nil); err == nil || got != nil {
			t.Errorf("status %d: Encrypt = %q, %v; want an error", status, got, err)
		}
		if got, err := v.Decrypt(t.Context(), "k/1", []byte("c"), nil); err == nil || got != nil {
			t.Errorf("status %d: Decrypt = %q, %v; want an error", status, got, err)
		}
	}
}

// Vault signs a value of any length, but ECDSA P-256 uses only its first 32
// bytes. The signer must not send one that is not a SHA-256 digest.
func TestSignRejectsWrongDigestLength(t *testing.T) {
	t.Parallel()

	client := replyingVault(t, http.StatusOK, `{"data":{"signature":"vault:v1:AAAA"}}`).client
	s := &Signer{client: client, name: "k", version: "1"}
	for _, n := range []int{0, 31, 33, 47, 63, 65, 1000} {
		for _, opts := range []crypto.SignerOpts{nil, crypto.SHA256} {
			sig, err := s.Sign(rand.Reader, make([]byte, n), opts)
			if err == nil || sig != nil || !strings.Contains(err.Error(), "digest") {
				t.Errorf("Sign of %d bytes = %x, %v; want a digest length error", n, sig, err)
			}
		}
	}
}

func TestEncryptRejectsEmptyCiphertext(t *testing.T) {
	t.Parallel()

	v := replyingVault(t, http.StatusOK, `{"data":{"ciphertext":""}}`)
	if got, err := v.Encrypt(t.Context(), "k/1", []byte("p"), nil); err == nil || got != nil {
		t.Errorf("Encrypt = %q, %v; want an error", got, err)
	}
}

// A key can encrypt an empty plaintext, so decrypting one is not an error.
func TestDecryptEmptyPlaintext(t *testing.T) {
	t.Parallel()

	v := replyingVault(t, http.StatusOK, `{"data":{"plaintext":""}}`)
	if got, err := v.Decrypt(t.Context(), "k/1", []byte("c"), nil); err != nil || len(got) != 0 {
		t.Errorf("Decrypt = %q, %v; want an empty plaintext", got, err)
	}
	v = replyingVault(t, http.StatusOK, `{"data":{}}`)
	if got, err := v.Decrypt(t.Context(), "k/1", []byte("c"), nil); err == nil || got != nil {
		t.Errorf("Decrypt without a plaintext field = %q, %v; want an error", got, err)
	}
}
