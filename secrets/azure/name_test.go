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
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

// fakeCredential returns a fixed token.
type fakeCredential struct{}

func (fakeCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "test-token", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

// fakeVault answers requests with status and body, after the authentication
// challenge Key Vault sends to a request without a token.
type fakeVault struct {
	status int
	body   string

	hosts      []string // Hosts that received a token.
	paths      []string // Paths of the same requests.
	challenged []string // Hosts sent a request without a token.
}

func (f *fakeVault) Do(r *http.Request) (*http.Response, error) {
	resp := &http.Response{
		StatusCode: f.status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(f.body)),
		Request:    r,
	}
	if r.Header.Get("Authorization") != "Bearer test-token" {
		f.challenged = append(f.challenged, r.URL.Host)
		resp.StatusCode = http.StatusUnauthorized
		resp.Header.Set("WWW-Authenticate", `Bearer authorization="https://login.microsoftonline.com/tenant", resource="https://vault.azure.net"`)
		resp.Body = http.NoBody
		return resp, nil
	}
	f.hosts = append(f.hosts, r.URL.Host)
	f.paths = append(f.paths, r.URL.Path)
	return resp, nil
}

// newFakeKeyVault returns a KeyVault that sends its requests to f. It does not
// retry, which takes seconds.
func newFakeKeyVault(f *fakeVault) *KeyVault {
	return newKeyVault(fakeCredential{}, &azsecrets.ClientOptions{
		ClientOptions: azcore.ClientOptions{Transport: f, Retry: policy.RetryOptions{MaxRetries: -1}},
	})
}

func TestGetSecretValueRejectsBadVaultName(t *testing.T) {
	t.Parallel()

	fake := &fakeVault{status: http.StatusOK, body: `{"value":"s3cret"}`}
	kv := newFakeKeyVault(fake)

	if _, err := kv.GetSecretValue(t.Context(), "evil.com#/api-key"); err == nil {
		t.Fatal("GetSecretValue accepted a bad vault name")
	}
	if hosts := slices.Concat(fake.hosts, fake.challenged); len(hosts) != 0 {
		t.Fatalf("request sent for a bad vault name: %v", hosts)
	}

	got, err := kv.GetSecretValue(t.Context(), "my-vault/api-key/1")
	if err != nil {
		t.Fatal(err)
	}
	if got != "s3cret" {
		t.Errorf("GetSecretValue = %q, want %q", got, "s3cret")
	}
	if hosts := fake.hosts; len(hosts) != 1 || hosts[0] != "my-vault.vault.azure.net" {
		t.Errorf("hosts = %v, want [my-vault.vault.azure.net]", hosts)
	}
}

func TestGetSecretValue(t *testing.T) {
	t.Parallel()

	const value = `{"value":"s3cret"}`
	cases := []struct {
		name     string
		ref      string
		status   int
		body     string
		wantPath string
		err      string
	}{
		{name: "version", ref: "my-vault/api-key/1", status: http.StatusOK, body: value, wantPath: "/secrets/api-key/1"},
		{name: "missing_version", ref: "my-vault/api-key", status: http.StatusOK, body: value, wantPath: "/secrets/api-key/"},
		{name: "missing_secret", ref: "my-vault", err: "not a valid secret ref"},
		{name: "nil_value", ref: "my-vault/api-key", status: http.StatusOK, body: `{}`, wantPath: "/secrets/api-key/", err: "value was nil"},
		{
			name: "forbidden", ref: "my-vault/api-key", status: http.StatusForbidden,
			body:     `{"error":{"code":"Forbidden","message":"secret-body"}}`,
			wantPath: "/secrets/api-key/", err: "status 403 (Forbidden)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fake := &fakeVault{status: tc.status, body: tc.body}
			got, err := newFakeKeyVault(fake).GetSecretValue(t.Context(), tc.ref)

			if paths := strings.Join(fake.paths, ","); paths != tc.wantPath {
				t.Errorf("paths = %q, want %q", paths, tc.wantPath)
			}
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("GetSecretValue = %v, want an error containing %q", err, tc.err)
				}
				if strings.Contains(err.Error(), "secret-body") {
					t.Errorf("error %q contains the response body", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != "s3cret" {
				t.Errorf("GetSecretValue = %q, want %q", got, "s3cret")
			}
		})
	}
}

func TestGetSecretValueCanceled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	kv := newFakeKeyVault(&fakeVault{status: http.StatusOK, body: `{"value":"s3cret"}`})
	if _, err := kv.GetSecretValue(ctx, "my-vault/api-key"); !errors.Is(err, context.Canceled) {
		t.Errorf("GetSecretValue = %v, want context.Canceled", err)
	}
}
