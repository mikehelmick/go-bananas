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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"
)

// The Vault client puts the response body in its error text. Callers can still
// get the client's error.
func TestErrorText(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"errors":["secret-body"]}`))
	}))
	t.Cleanup(srv.Close)
	cfg := vaultapi.DefaultConfig()
	cfg.Address = srv.URL
	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	_, err = (&HashiCorpVault{client: client}).GetSecretValue(t.Context(), "secret/data/x")
	if err == nil || err.Error() != "failed to access secret: vault returned status 403" {
		t.Errorf("GetSecretValue = %v; want an error with only the status", err)
	}
	respErr, ok := errors.AsType[*vaultapi.ResponseError](err)
	if !ok || !strings.Contains(strings.Join(respErr.Errors, ""), "secret-body") {
		t.Errorf("the client's error is not in the error chain of %v", err)
	}
}
