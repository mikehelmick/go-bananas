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
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/mikehelmick/go-bananas/keys"
)

// fakeKeyReads answers reads of transit keys. Vault ignores the encryption
// context for keys that are not derived, so only "derived" separates them.
func fakeKeyReads(t *testing.T) *HashiCorpVault {
	t.Helper()

	bodies := map[string]string{
		"/v1/transit/keys/derived":     `{"data":{"type":"aes256-gcm96","derived":true}}`,
		"/v1/transit/keys/app/derived": `{"data":{"type":"aes256-gcm96","derived":true}}`,
		"/v1/transit/keys/plain":       `{"data":{"type":"aes256-gcm96","derived":false}}`,
		"/v1/transit/keys/nofield":     `{"data":{"type":"aes256-gcm96"}}`,
		"/v1/transit/keys/badfield":    `{"data":{"type":"aes256-gcm96","derived":"true"}}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/transit/keys/denied" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["secret-body"]}`))
			return
		}
		body, ok := bodies[r.URL.Path]
		if r.Method != http.MethodGet || !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[]}`))
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	cfg := vaultapi.DefaultConfig()
	cfg.Address = srv.URL
	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client.SetToken("test")
	return &HashiCorpVault{client: client}
}

func TestBindsAAD(t *testing.T) {
	t.Parallel()

	var b keys.AADBinder = fakeKeyReads(t)
	cases := []struct {
		id      string
		want    bool
		wantErr string
	}{
		{id: "derived@1", want: true},
		{id: "app/derived/1", want: true},
		{id: "plain/1", want: false},
		{id: "nofield/1", wantErr: "derived"},
		{id: "badfield/1", wantErr: "derived"},
		{id: "missing/1", wantErr: "does not exist"},
		{id: "denied/1", wantErr: "status 403"},
		{id: "derived", wantErr: "version"},
	}
	for _, tc := range cases {
		got, err := b.BindsAAD(t.Context(), tc.id)
		if got != tc.want {
			t.Errorf("BindsAAD(%q) = %t, want %t", tc.id, got, tc.want)
		}
		if tc.wantErr == "" {
			if err != nil {
				t.Errorf("BindsAAD(%q): %v", tc.id, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("BindsAAD(%q) error = %v, want it to contain %q", tc.id, err, tc.wantErr)
		}
		if err != nil && strings.Contains(err.Error(), "secret-body") {
			t.Errorf("BindsAAD(%q) error %q contains the response body", tc.id, err)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := b.BindsAAD(ctx, "derived/1"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: err = %v, want context.Canceled", err)
	}
}
