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
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/mikehelmick/go-bananas/keys"
)

func TestCreateSigningKeyWithAlgorithm(t *testing.T) {
	t.Parallel()

	const kid = `"kid":"https://myvault.vault.azure.net/keys/k/v1"`
	const p256 = `{"key":{` + kid + `,"kty":"EC","crv":"P-256"}}`

	t.Run("unsupported", func(t *testing.T) {
		t.Parallel()
		kv, hosts := fakeKeyVault(t, p256)
		for _, alg := range []keys.Algorithm{keys.MLDSA44, keys.MLDSA65, keys.MLDSA87, ""} {
			if _, err := kv.CreateSigningKeyWithAlgorithm(t.Context(), "myvault", "k", alg); !errors.Is(err, keys.ErrUnsupportedAlgorithm) {
				t.Errorf("%q: got %v, want ErrUnsupportedAlgorithm", alg, err)
			}
		}
		if got := hosts(); len(got) != 0 {
			t.Errorf("unsupported algorithms sent requests to %v", got)
		}
	})

	t.Run("existing", func(t *testing.T) {
		t.Parallel()
		for body, ok := range map[string]bool{
			p256: true,
			`{"key":{` + kid + `,"kty":"EC","crv":"P-384"}}`: false,
			`{"key":{` + kid + `,"kty":"RSA"}}`:              false,
			`{}`:                                             false,
		} {
			var sent int // requests with a token; the SDK first sends one without
			kv := newFakeKeyVault(fakeTransport(func(r *http.Request) (int, string) {
				if r.Header.Get("Authorization") != "" {
					sent++
				}
				return http.StatusOK, body
			}))
			id, err := kv.CreateSigningKeyWithAlgorithm(t.Context(), "myvault", "k", keys.ECDSAP256)
			if (err == nil) != ok {
				t.Errorf("%s: err = %v, want ok %t", body, err, ok)
			}
			if sent != 1 {
				t.Errorf("%s: sent %d requests with a token, want 1", body, sent)
			}
			if ok && id != "myvault/k" {
				t.Errorf("id = %q, want myvault/k", id)
			}
		}
	})

	t.Run("new", func(t *testing.T) {
		t.Parallel()
		created := false
		kv := newFakeKeyVault(fakeTransport(func(r *http.Request) (int, string) {
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/create"):
				created = true
				return http.StatusOK, p256
			case created:
				return http.StatusOK, p256
			}
			return http.StatusNotFound, `{"error":{"code":"KeyNotFound"}}`
		}))
		id, err := kv.CreateSigningKeyWithAlgorithm(t.Context(), "myvault", "k", keys.ECDSAP256)
		if err != nil || !created || id != "myvault/k" {
			t.Errorf("got %q, %v, created %t; want myvault/k", id, err, created)
		}
	})
}
