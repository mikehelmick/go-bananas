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
	"net/http"
	"net/http/httptest"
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
