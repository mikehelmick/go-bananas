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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

// sign1363 signs digest as Key Vault does, returning r||s.
func sign1363(t *testing.T, key *ecdsa.PrivateKey, digest []byte) []byte {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	return append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
}

func TestSignVerifiesSignature(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("message"))
	good := sign1363(t, key, digest[:])
	corrupted := bytes.Clone(good)
	corrupted[63] ^= 1

	for name, tc := range map[string]struct {
		sig []byte
		ok  bool
	}{
		"good":        {good, true},
		"corrupted":   {corrupted, false},
		"truncated":   {good[:62], false},
		"zero":        {make([]byte, 64), false},
		"another key": {sign1363(t, other, digest[:]), false},
	} {
		kv, _ := fakeKeyVault(t, `{"value":"`+base64.RawURLEncoding.EncodeToString(tc.sig)+`"}`)
		client, err := kv.clients.Get("https://myvault.vault.azure.net")
		if err != nil {
			t.Fatal(err)
		}
		signer := &Signer{client: client, key: "k", version: "1", publicKey: &key.PublicKey}
		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if tc.ok && (err != nil || !ecdsa.VerifyASN1(&key.PublicKey, digest[:], sig)) {
			t.Errorf("%s: Sign = %x, %v; want a valid signature", name, sig, err)
		}
		if !tc.ok && (err == nil || sig != nil || !strings.Contains(err.Error(), "does not verify")) {
			t.Errorf("%s: Sign = %x, %v; want a verification failure", name, sig, err)
		}
	}
}

func TestSignRejectsWrongDigestLength(t *testing.T) {
	t.Parallel()

	kv := newFakeKeyVault(fakeTransport(func(r *http.Request) (int, string) {
		t.Errorf("sent %s %s", r.Method, r.URL)
		return http.StatusBadRequest, `{}`
	}))
	client, err := kv.clients.Get("https://myvault.vault.azure.net")
	if err != nil {
		t.Fatal(err)
	}
	signer := &Signer{client: client, key: "k", version: "1"}
	for _, n := range []int{0, 31, 33, 64} {
		sig, err := signer.Sign(rand.Reader, make([]byte, n), nil)
		if err == nil || sig != nil || !strings.Contains(err.Error(), "digest") {
			t.Errorf("Sign of %d bytes = %x, %v; want a digest length error", n, sig, err)
		}
	}
}
