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

package azureauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/managedidentity"
)

// getenvFrom returns a getenv reading env.
func getenvFrom(env map[string]string) func(string) string {
	return func(name string) string { return env[name] }
}

func TestSelectCredential(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		env  map[string]string
		want selection
		err  string
	}{
		{
			name: "client_secret",
			env:  map[string]string{"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "s"},
			want: selection{kind: "client-secret", tenantID: "t", clientID: "c"},
		},
		{
			name: "client_secret_before_others",
			env: map[string]string{
				"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "s",
				"AZURE_CERTIFICATE_PATH": "p", "AZURE_USERNAME": "u", "AZURE_PASSWORD": "w",
			},
			want: selection{kind: "client-secret", tenantID: "t", clientID: "c"},
		},
		{
			name: "certificate",
			env:  map[string]string{"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CERTIFICATE_PATH": "p"},
			want: selection{kind: "client-certificate", tenantID: "t", clientID: "c"},
		},
		{
			name: "certificate_before_username",
			env: map[string]string{
				"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CERTIFICATE_PATH": "p",
				"AZURE_USERNAME": "u", "AZURE_PASSWORD": "w",
			},
			want: selection{kind: "client-certificate", tenantID: "t", clientID: "c"},
		},
		{
			name: "azidentity_certificate_name_not_read",
			env:  map[string]string{"AZURE_CLIENT_ID": "c", "AZURE_CLIENT_CERTIFICATE_PATH": "p"},
			want: selection{kind: "managed-identity", clientID: "c"},
		},
		{
			name: "client_secret_without_tenant",
			env:  map[string]string{"AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "s"},
			want: selection{kind: "client-secret", tenantID: "common", clientID: "c"},
		},
		{
			name: "client_secret_without_client",
			env:  map[string]string{"AZURE_TENANT_ID": "t", "AZURE_CLIENT_SECRET": "s"},
			err:  "AZURE_CLIENT_ID",
		},
		{
			name: "certificate_without_client",
			env:  map[string]string{"AZURE_TENANT_ID": "t", "AZURE_CERTIFICATE_PATH": "p"},
			err:  "AZURE_CLIENT_ID",
		},
		{
			name: "username_password",
			env: map[string]string{
				"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_USERNAME": "u", "AZURE_PASSWORD": "w",
			},
			want: selection{kind: "username-password", tenantID: "t", clientID: "c"},
		},
		{
			name: "username_password_without_tenant",
			env:  map[string]string{"AZURE_CLIENT_ID": "c", "AZURE_USERNAME": "u", "AZURE_PASSWORD": "w"},
			want: selection{kind: "username-password", tenantID: "organizations", clientID: "c"},
		},
		{
			name: "username_password_without_client",
			env:  map[string]string{"AZURE_TENANT_ID": "t", "AZURE_USERNAME": "u", "AZURE_PASSWORD": "w"},
			err:  "AZURE_CLIENT_ID",
		},
		{
			// v1.1 skipped the password credential unless both were set.
			name: "username_without_password",
			env:  map[string]string{"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_USERNAME": "u"},
			want: selection{kind: "managed-identity", clientID: "c"},
		},
		{
			name: "managed_identity_user_assigned",
			env:  map[string]string{"AZURE_CLIENT_ID": "c"},
			want: selection{kind: "managed-identity", clientID: "c"},
		},
		{
			name: "managed_identity_system_assigned",
			want: selection{kind: "managed-identity"},
		},
		{
			name: "federated_token_not_requested",
			env:  map[string]string{"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_FEDERATED_TOKEN_FILE": "f"},
			want: selection{kind: "managed-identity", clientID: "c"},
		},
		{
			name: "workload_identity",
			env: map[string]string{
				"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_FEDERATED_TOKEN_FILE": "f",
				"AZURE_USE_WORKLOAD_IDENTITY": "true",
			},
			want: selection{kind: "workload-identity", tenantID: "t", clientID: "c"},
		},
		{
			name: "workload_identity_false",
			env:  map[string]string{"AZURE_CLIENT_ID": "c", "AZURE_USE_WORKLOAD_IDENTITY": "false"},
			want: selection{kind: "managed-identity", clientID: "c"},
		},
		{
			name: "workload_identity_bad_value",
			env:  map[string]string{"AZURE_CLIENT_ID": "c", "AZURE_USE_WORKLOAD_IDENTITY": "yes"},
			err:  "AZURE_USE_WORKLOAD_IDENTITY",
		},
		{
			name: "workload_identity_incomplete",
			env: map[string]string{
				"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_USE_WORKLOAD_IDENTITY": "true",
			},
			err: "AZURE_FEDERATED_TOKEN_FILE",
		},
		{
			name: "workload_identity_with_secret",
			env: map[string]string{
				"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_FEDERATED_TOKEN_FILE": "f",
				"AZURE_USE_WORKLOAD_IDENTITY": "true", "AZURE_CLIENT_SECRET": "s",
			},
			err: "AZURE_CLIENT_SECRET",
		},
		{
			name: "public_cloud_by_name",
			env:  map[string]string{"AZURE_ENVIRONMENT": "azurepubliccloud"},
			want: selection{kind: "managed-identity"},
		},
		{
			name: "government_cloud",
			env:  map[string]string{"AZURE_ENVIRONMENT": "AzureUSGovernmentCloud", "AZURE_CLIENT_ID": "c"},
			err:  "only the public cloud",
		},
		{
			name: "auxiliary_tenants",
			env: map[string]string{
				"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "s",
				"AZURE_AUXILIARY_TENANT_IDS": "a;b;c",
			},
			want: selection{kind: "client-secret", tenantID: "t", clientID: "c"},
		},
		{
			name: "too_many_auxiliary_tenants",
			env: map[string]string{
				"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "s",
				"AZURE_AUXILIARY_TENANT_IDS": "a;b;c;d",
			},
			err: "AZURE_AUXILIARY_TENANT_IDS",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := selectCredential(getenvFrom(tc.env))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("selectCredential = %+v, %v; want an error containing %q", got, err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("selectCredential = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestSelectCredentialDoesNotSetEnv(t *testing.T) {
	t.Setenv("AZURE_TENANT_ID", "t")
	t.Setenv("AZURE_CLIENT_ID", "c")
	t.Setenv("AZURE_CERTIFICATE_PATH", "testdata/client.pfx")
	t.Setenv("AZURE_CERTIFICATE_PASSWORD", "test-password")
	before := os.Environ()

	b := &builder{getenv: os.Getenv}
	if _, err := b.build(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after := os.Environ(); !slices.Equal(before, after) {
		t.Fatal("building the credential changed the environment")
	}
}

// tokenServer answers token requests to Entra ID and to managed identity
// endpoints, recording them.
type tokenServer struct {
	mu     sync.Mutex
	tokens []*http.Request // Token requests, with Form set.
	hosts  map[string]bool
	status int // Status of token responses; 200 when 0.
}

func (s *tokenServer) Do(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.hosts == nil {
		s.hosts = make(map[string]bool)
	}
	s.hosts[r.URL.Host] = true

	respond := func(status int, body string) (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	}

	tenant, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	base := "https://login.microsoftonline.com/" + tenant
	switch {
	case strings.HasSuffix(r.URL.Path, "/discovery/instance"):
		return respond(http.StatusOK, `{"tenant_discovery_endpoint":"`+base+`/v2.0/.well-known/openid-configuration",`+
			`"metadata":[{"preferred_network":"login.microsoftonline.com","preferred_cache":"login.windows.net",`+
			`"aliases":["login.microsoftonline.com","login.windows.net"]}]}`)
	case strings.HasSuffix(rest, "openid-configuration"):
		return respond(http.StatusOK, `{"token_endpoint":"`+base+`/oauth2/v2.0/token",`+
			`"authorization_endpoint":"`+base+`/oauth2/v2.0/authorize","issuer":"`+base+`/v2.0"}`)
	case strings.Contains(strings.ToLower(r.URL.Path), "/userrealm/"):
		return respond(http.StatusOK, `{"account_type":"Managed","domain_name":"example.com",`+
			`"cloud_instance_name":"microsoftonline.com","cloud_audience_urn":"urn:federation:MicrosoftOnline"}`)
	}

	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	s.tokens = append(s.tokens, r)
	if s.status != 0 {
		return respond(s.status, `{"error":"invalid_client","error_description":"secret-body"}`)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return respond(http.StatusOK, `{"access_token":"the-token","token_type":"Bearer","expires_in":3600,`+
		`"expires_on":"4102444800","scope":"https://vault.azure.net/.default",`+
		`"client_info":"`+enc([]byte(`{"uid":"u","utid":"t"}`))+`",`+
		`"id_token":"`+enc([]byte(`{"alg":"none"}`))+`.`+enc([]byte(`{"oid":"u","tid":"t"}`))+`."}`)
}

// vaultTokenRequest is what Key Vault's challenge makes the SDK ask for. The
// vault names its tenant by GUID.
var vaultTokenRequest = policy.TokenRequestOptions{
	Scopes:   []string{"https://vault.azure.net/.default"},
	TenantID: "00000000-0000-0000-0000-000000000001",
}

// TestCredentialRequests checks the identity each credential authenticates as.
func TestCredentialRequests(t *testing.T) {
	t.Parallel()

	tokenFile := t.TempDir() + "/token"
	if err := os.WriteFile(tokenFile, []byte("federated"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		env      map[string]string
		wantPath string
		wantForm map[string]string
	}{
		{
			name: "client_secret",
			env: map[string]string{
				"AZURE_TENANT_ID": "contoso.example", "AZURE_CLIENT_ID": "c1", "AZURE_CLIENT_SECRET": "s1",
			},
			wantPath: "/contoso.example/oauth2/v2.0/token",
			wantForm: map[string]string{"grant_type": "client_credentials", "client_id": "c1", "client_secret": "s1"},
		},
		{
			name:     "client_secret_without_tenant",
			env:      map[string]string{"AZURE_CLIENT_ID": "c1b", "AZURE_CLIENT_SECRET": "s1"},
			wantPath: "/common/oauth2/v2.0/token",
			wantForm: map[string]string{"grant_type": "client_credentials", "client_id": "c1b", "client_secret": "s1"},
		},
		{
			name: "certificate",
			env: map[string]string{
				"AZURE_TENANT_ID": "contoso.example", "AZURE_CLIENT_ID": "c2",
				"AZURE_CERTIFICATE_PATH": "testdata/client.pfx", "AZURE_CERTIFICATE_PASSWORD": "test-password",
			},
			wantPath: "/contoso.example/oauth2/v2.0/token",
			wantForm: map[string]string{"grant_type": "client_credentials", "client_id": "c2"},
		},
		{
			name: "username_password",
			env: map[string]string{
				"AZURE_TENANT_ID": "contoso.example", "AZURE_CLIENT_ID": "c3",
				"AZURE_USERNAME": "user@example.com", "AZURE_PASSWORD": "p3",
			},
			wantPath: "/contoso.example/oauth2/v2.0/token",
			wantForm: map[string]string{
				"grant_type": "password", "client_id": "c3", "username": "user@example.com", "password": "p3",
			},
		},
		{
			name: "username_password_without_tenant",
			env: map[string]string{
				"AZURE_CLIENT_ID": "c3b", "AZURE_USERNAME": "user@example.com", "AZURE_PASSWORD": "p3",
			},
			wantPath: "/organizations/oauth2/v2.0/token",
			wantForm: map[string]string{"grant_type": "password", "client_id": "c3b"},
		},
		{
			name: "workload_identity",
			env: map[string]string{
				"AZURE_TENANT_ID": "contoso.example", "AZURE_CLIENT_ID": "c4",
				"AZURE_FEDERATED_TOKEN_FILE": tokenFile, "AZURE_USE_WORKLOAD_IDENTITY": "true",
			},
			wantPath: "/contoso.example/oauth2/v2.0/token",
			wantForm: map[string]string{"client_id": "c4", "client_assertion": "federated"},
		},
		{
			name:     "managed_identity_user_assigned",
			env:      map[string]string{"AZURE_CLIENT_ID": "c5"},
			wantPath: "/metadata/identity/oauth2/token",
			wantForm: map[string]string{"client_id": "c5", "resource": "https://vault.azure.net"},
		},
		{
			name:     "managed_identity_system_assigned",
			wantPath: "/metadata/identity/oauth2/token",
			wantForm: map[string]string{"client_id": "", "resource": "https://vault.azure.net"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			server := &tokenServer{}
			b := &builder{
				getenv:    getenvFrom(tc.env),
				source:    func() (managedidentity.Source, error) { return managedidentity.DefaultToIMDS, nil },
				probeIMDS: func(context.Context) error { return nil },
				transport: server,
			}
			cred, err := b.build(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			token, err := cred.GetToken(t.Context(), vaultTokenRequest)
			if err != nil {
				t.Fatal(err)
			}
			if token.Token != "the-token" {
				t.Errorf("token = %q", token.Token)
			}

			if len(server.tokens) != 1 {
				t.Fatalf("got %d token requests, want 1", len(server.tokens))
			}
			req := server.tokens[0]
			if req.URL.Path != tc.wantPath {
				t.Errorf("path = %q, want %q", req.URL.Path, tc.wantPath)
			}
			for k, want := range tc.wantForm {
				if got := req.Form.Get(k); got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
			for host := range maps.Keys(server.hosts) {
				if host != "login.microsoftonline.com" && host != "169.254.169.254" {
					t.Errorf("request sent to host %q", host)
				}
			}
			if tc.name == "certificate" {
				checkAssertion(t, req.Form)
			}
		})
	}
}

// checkAssertion checks that the client assertion carries exactly the leaf
// certificate, as v1.1's did.
func checkAssertion(t *testing.T, form url.Values) {
	t.Helper()

	data, err := os.ReadFile("testdata/client.pfx")
	if err != nil {
		t.Fatal(err)
	}
	cert, _, err := decodePFX(data, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	if got := cert.Subject.CommonName; got != "go-bananas test client" {
		t.Fatalf("decodePFX returned certificate %q", got)
	}

	header, _, _ := strings.Cut(form.Get("client_assertion"), ".")
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		t.Fatal(err)
	}
	var h struct {
		X5C []string `json:"x5c"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	if want := []string{base64.StdEncoding.EncodeToString(cert.Raw)}; !slices.Equal(h.X5C, want) {
		t.Errorf("x5c has %d certificates, want only the leaf", len(h.X5C))
	}
}

// TestCredentialIgnoresAuthorityHost checks that AZURE_AUTHORITY_HOST, which
// v1.1 did not read, cannot redirect the client secret.
func TestCredentialIgnoresAuthorityHost(t *testing.T) {
	t.Setenv("AZURE_AUTHORITY_HOST", "https://login.example.com/")

	server := &tokenServer{}
	b := &builder{
		getenv: getenvFrom(map[string]string{
			"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "s",
		}),
		transport: server,
	}
	cred, err := b.build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cred.GetToken(t.Context(), vaultTokenRequest); err != nil {
		t.Fatal(err)
	}
	if hosts := slices.Collect(maps.Keys(server.hosts)); !slices.Equal(hosts, []string{"login.microsoftonline.com"}) {
		t.Errorf("hosts = %v, want only login.microsoftonline.com", hosts)
	}
}

func TestCredentialErrors(t *testing.T) {
	t.Parallel()

	build := func(t *testing.T, status int) azcore.TokenCredential {
		t.Helper()
		b := &builder{
			getenv: getenvFrom(map[string]string{
				"AZURE_TENANT_ID": "t", "AZURE_CLIENT_ID": "c", "AZURE_CLIENT_SECRET": "s",
			}),
			transport: &tokenServer{status: status},
		}
		cred, err := b.build(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}

	t.Run("rejected", func(t *testing.T) {
		t.Parallel()
		_, err := build(t, http.StatusUnauthorized).GetToken(t.Context(), vaultTokenRequest)
		if err == nil {
			t.Fatal("GetToken succeeded")
		}
		if got := StatusCode(err); got != http.StatusUnauthorized {
			t.Errorf("StatusCode = %d, want 401", got)
		}
		if msg := err.Error(); strings.Contains(msg, "secret-body") || !strings.Contains(msg, "client-secret") {
			t.Errorf("error = %q, want the credential type and no response body", msg)
		}
	})

	t.Run("canceled", func(t *testing.T) {
		t.Parallel()
		cred := build(t, 0)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := cred.GetToken(ctx, vaultTokenRequest); !errors.Is(err, context.Canceled) {
			t.Errorf("GetToken = %v, want context.Canceled", err)
		}
	})
}

func TestCheckManagedIdentity(t *testing.T) {
	t.Parallel()

	appService := map[string]string{"MSI_ENDPOINT": "http://127.0.0.1/msi", "MSI_SECRET": "s"}
	cases := []struct {
		name   string
		source managedidentity.Source
		env    map[string]string
		probe  error
		err    string
	}{
		{name: "imds", source: managedidentity.DefaultToIMDS},
		{name: "imds_unreachable", source: managedidentity.DefaultToIMDS, probe: errors.New("timed out"), err: "no managed identity available"},
		{name: "app_service", source: managedidentity.AppService, env: appService},
		{name: "app_service_unknown_to_v1.1", source: managedidentity.AppService, err: "not supported"},
		{name: "msi_secret", source: managedidentity.AzureML, env: appService},
		{
			name: "default_identity", source: managedidentity.AzureML,
			env: map[string]string{"DEFAULT_IDENTITY_CLIENT_ID": "d"}, err: "AZURE_CLIENT_ID",
		},
		{
			name: "default_identity_overridden", source: managedidentity.AzureML,
			env: map[string]string{"DEFAULT_IDENTITY_CLIENT_ID": "d", "AZURE_CLIENT_ID": "c"},
		},
		{name: "cloud_shell", source: managedidentity.CloudShell},
		{name: "service_fabric", source: managedidentity.ServiceFabric, err: "not supported"},
		{name: "arc", source: managedidentity.AzureArc, err: "not supported"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := &builder{
				getenv:    getenvFrom(tc.env),
				source:    func() (managedidentity.Source, error) { return tc.source, nil },
				probeIMDS: func(context.Context) error { return tc.probe },
			}
			sel, err := selectCredential(b.getenv)
			if err != nil {
				t.Fatal(err)
			}
			err = b.checkManagedIdentity(t.Context(), sel)
			if tc.err == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("checkManagedIdentity = %v, want an error containing %q", err, tc.err)
			}
		})
	}
}

func TestDecodePFXErrors(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("testdata/client.pfx")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decodePFX(data, "wrong"); err == nil {
		t.Error("decodePFX accepted a wrong password")
	}
	// v1.1 accepted only PKCS#12.
	if _, _, err := decodePFX([]byte("-----BEGIN CERTIFICATE-----\n"), ""); err == nil {
		t.Error("decodePFX accepted PEM")
	}
}

func TestVaultClients(t *testing.T) {
	t.Parallel()

	var created []string
	fail := true
	clients := NewVaultClients(func(vaultURL string) (*string, error) {
		if fail {
			return nil, errors.New("no client")
		}
		created = append(created, vaultURL)
		return &vaultURL, nil
	})

	if _, err := clients.Get("a"); err == nil {
		t.Fatal("Get succeeded, want error")
	}
	fail = false
	for _, u := range []string{"a", "b", "a"} {
		c, err := clients.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		if *c != u {
			t.Errorf("Get(%q) returned the client for %q", u, *c)
		}
	}
	if want := []string{"a", "b"}; !slices.Equal(created, want) {
		t.Errorf("created = %v, want %v", created, want)
	}
}

// TestCredentialCachesOnlySuccess is the only test that uses the process-wide
// credential.
func TestCredentialCachesOnlySuccess(t *testing.T) {
	t.Cleanup(func() { credential = nil })

	t.Setenv("AZURE_TENANT_ID", "t")
	t.Setenv("AZURE_CLIENT_ID", "")
	t.Setenv("AZURE_CLIENT_SECRET", "s")
	if _, err := Credential(); err == nil {
		t.Fatal("Credential succeeded without a client ID")
	}

	t.Setenv("AZURE_CLIENT_ID", "c")
	first, err := Credential()
	if err != nil {
		t.Fatal(err)
	}
	second, err := Credential()
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Error("Credential built a second credential")
	}
}

func TestManagedIdentityWarnings(t *testing.T) {
	t.Parallel()

	const a, b = "http://127.0.0.1:1/msi", "http://127.0.0.1:2/msi"
	cases := []struct {
		name string
		env  map[string]string
		want string // empty means no warning
	}{
		{name: "none"},
		{name: "username", env: map[string]string{"AZURE_USERNAME": "u"}, want: "AZURE_PASSWORD is not"},
		{name: "password", env: map[string]string{"AZURE_PASSWORD": "hidden"}, want: "AZURE_USERNAME is not"},
		{name: "certificate_password", env: map[string]string{"AZURE_CERTIFICATE_PASSWORD": "hidden"}, want: "AZURE_CERTIFICATE_PATH is not"},
		{name: "same_endpoint", env: map[string]string{"MSI_ENDPOINT": a, "IDENTITY_ENDPOINT": a + "/", "IDENTITY_HEADER": "hidden"}},
		{name: "no_header", env: map[string]string{"MSI_ENDPOINT": a, "IDENTITY_ENDPOINT": b}},
		{name: "other_endpoint", env: map[string]string{"MSI_ENDPOINT": a, "IDENTITY_ENDPOINT": b, "IDENTITY_HEADER": "hidden"}, want: "differ"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sel, err := selectCredential(getenvFrom(tc.env))
			if err != nil || sel.kind != kindManagedIdentity {
				t.Fatalf("selectCredential = %v, %v, want managed identity", sel.kind, err)
			}
			got := strings.Join(managedIdentityWarnings(getenvFrom(tc.env)), "\n")
			if (got == "") != (tc.want == "") || !strings.Contains(got, tc.want) {
				t.Errorf("warnings = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, "hidden") || strings.Contains(got, "127.0.0.1") {
				t.Errorf("warnings contain a value: %q", got)
			}
		})
	}
}
