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
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
)

const testVaultURL = "https://myvault.vault.azure.net"

// lookupKeyVault returns a KeyVault that answers every request with do, and a
// function returning the number of requests so far.
func lookupKeyVault(do func(*http.Request) (int, string)) (*KeyVault, func() int) {
	var mu sync.Mutex
	var n int
	kv := newFakeKeyVault(fakeTransport(func(r *http.Request) (int, string) {
		mu.Lock()
		n++
		mu.Unlock()
		return do(r)
	}))
	return kv, func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

// keyBundle is a GetKey response for the key at path. size 0 is left out.
func keyBundle(path, kty string, size int) string {
	attrs := `"enabled":true`
	if size != 0 {
		attrs += fmt.Sprintf(`,"key_size":%d`, size)
	}
	return fmt.Sprintf(`{"key":{"kid":%q,"kty":%q},"attributes":{%s}}`, testVaultURL+path, kty, attrs)
}

func TestKeyType(t *testing.T) {
	t.Parallel()

	const id = "/keys/k/1"
	cases := []struct {
		name    string
		status  int
		body    string
		want    kind
		wantErr bool
	}{
		{"oct", 200, keyBundle(id, "oct", 256), kindAES, false},
		{"oct_hsm", 200, keyBundle(id, "oct-HSM", 256), kindAES, false},
		{"rsa", 200, keyBundle(id, "RSA", 0), kindRSA, false},
		{"rsa_hsm", 200, keyBundle(id, "RSA-HSM", 0), kindRSA, false},
		// A256GCM needs a 256-bit key, so Key Vault checks a size it leaves out.
		{"oct_no_size", 200, keyBundle(id, "oct-HSM", 0), kindAES, false},
		{"id_case", 200, keyBundle("/keys/K/1", "RSA", 0), kindRSA, false},
		{"oct_128", 200, keyBundle(id, "oct-HSM", 128), 0, true},
		{"oct_192", 200, keyBundle(id, "oct", 192), 0, true},
		{"ec", 200, keyBundle(id, "EC", 0), 0, true},
		{"no_type", 200, `{"key":{"kid":"` + testVaultURL + id + `"}}`, 0, true},
		{"no_kid", 200, `{"key":{"kty":"RSA"}}`, 0, true},
		{"no_key", 200, `{}`, 0, true},
		{"other_key", 200, keyBundle("/keys/other/1", "oct-HSM", 256), 0, true},
		{"other_version", 200, keyBundle("/keys/k/2", "oct-HSM", 256), 0, true},
		{"not_found", 404, `{}`, 0, true},
		{"bad_request", 400, `{}`, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kv, requests := lookupKeyVault(func(r *http.Request) (int, string) {
				if r.Method != http.MethodGet || r.URL.Path != id {
					t.Errorf("request = %s %s", r.Method, r.URL.Path)
				}
				return tc.status, tc.body
			})
			for range 2 {
				got, err := kv.keyType(t.Context(), &keyID{Vault: testVaultURL, Key: "k", Version: "1"})
				if (err != nil) != tc.wantErr || (err == nil && got != tc.want) {
					t.Fatalf("keyType = %v, %v, want %v, error %t", got, err, tc.want, tc.wantErr)
				}
			}
			// Only a result is cached, never an error.
			want := 1
			if tc.wantErr {
				want = 2
			}
			if n := requests(); n != want {
				t.Errorf("sent %d requests, want %d", n, want)
			}
		})
	}
}

func TestKeyTypeServerErrorNotCached(t *testing.T) {
	t.Parallel()

	// The bubble's clock skips the SDK's retry delays.
	synctest.Test(t, func(t *testing.T) {
		fail := true
		kv, _ := lookupKeyVault(func(*http.Request) (int, string) {
			if fail {
				return http.StatusInternalServerError, `{"error":{"code":"Oops","message":"secret-body"}}`
			}
			return http.StatusOK, keyBundle("/keys/k/1", "oct-HSM", 256)
		})
		k := &keyID{Vault: testVaultURL, Key: "k", Version: "1"}
		_, err := kv.keyType(t.Context(), k)
		if err == nil || !strings.Contains(err.Error(), "status 500") || strings.Contains(err.Error(), "secret-body") {
			t.Fatalf("keyType = %v, want status 500 and no response body", err)
		}
		fail = false
		if got, err := kv.keyType(t.Context(), k); err != nil || got != kindAES {
			t.Errorf("keyType = %v, %v, want kindAES", got, err)
		}
	})
}

func TestKeyTypeForbiddenExpires(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		status := http.StatusForbidden
		kv, requests := lookupKeyVault(func(*http.Request) (int, string) {
			return status, keyBundle("/keys/k/1", "oct-HSM", 256)
		})
		k := &keyID{Vault: testVaultURL, Key: "k", Version: "1"}
		check := func(want kind, wantRequests int) {
			t.Helper()
			got, err := kv.keyType(t.Context(), k)
			if err != nil || got != want {
				t.Fatalf("keyType = %v, %v, want %v", got, err, want)
			}
			if n := requests(); n != wantRequests {
				t.Fatalf("sent %d requests, want %d", n, wantRequests)
			}
		}

		check(kindUnknown, 1)
		status = http.StatusOK // the get permission was granted
		time.Sleep(5*time.Minute - time.Second)
		check(kindUnknown, 1)
		time.Sleep(time.Second)
		check(kindAES, 2)
		time.Sleep(30 * time.Minute)
		check(kindAES, 2)
	})
}

func TestKeyTypeEmptyVersion(t *testing.T) {
	t.Parallel()

	kv, requests := lookupKeyVault(func(*http.Request) (int, string) { return http.StatusOK, `{}` })
	got, err := kv.keyType(t.Context(), &keyID{Vault: testVaultURL, Key: "k"})
	if err != nil || got != kindRSA {
		t.Errorf("keyType = %v, %v, want kindRSA", got, err)
	}
	if ok, err := kv.BindsAAD(t.Context(), "myvault/k/"); ok || err != nil {
		t.Errorf("BindsAAD = %t, %v, want false", ok, err)
	}
	if n := requests(); n != 0 {
		t.Errorf("sent %d requests, want 0", n)
	}
}

func TestKeyTypeCacheBound(t *testing.T) {
	t.Parallel()

	kv, requests := lookupKeyVault(func(r *http.Request) (int, string) {
		return http.StatusOK, keyBundle(r.URL.Path, "RSA", 0)
	})
	for i := range 300 {
		if _, err := kv.keyType(t.Context(), &keyID{Vault: testVaultURL, Key: "k", Version: fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
		if got, want := len(kv.keyTypes.entries), min(i+1, 256); got != want {
			t.Fatalf("cache has %d entries after %d lookups, want %d", got, i+1, want)
		}
	}
	// The newest entry is never the one evicted.
	if _, err := kv.keyType(t.Context(), &keyID{Vault: testVaultURL, Key: "k", Version: "299"}); err != nil {
		t.Fatal(err)
	}
	if n := requests(); n != 300 {
		t.Errorf("sent %d requests, want 300", n)
	}
}

// TestKeyTypeCacheKeepsKnown checks that a concurrent lookup that was denied
// does not replace a type another lookup found.
func TestKeyTypeCacheKeepsKnown(t *testing.T) {
	t.Parallel()

	var c keyTypeCache
	k := keyID{Vault: testVaultURL, Key: "k", Version: "1"}
	c.put(k, kindAES)
	c.put(k, kindUnknown)
	if got, ok := c.get(k); !ok || got != kindAES {
		t.Errorf("get = %v, %t, want kindAES", got, ok)
	}
}

func TestKeyTypeConcurrent(t *testing.T) {
	t.Parallel()

	kv, _ := lookupKeyVault(func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, "/0") {
			return http.StatusForbidden, `{}`
		}
		return http.StatusOK, keyBundle(r.URL.Path, "oct-HSM", 256)
	})
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			want := kindAES
			if i%4 == 0 {
				want = kindUnknown
			}
			got, err := kv.keyType(t.Context(), &keyID{Vault: testVaultURL, Key: "k", Version: fmt.Sprint(i % 4)})
			if err != nil || got != want {
				t.Errorf("keyType = %v, %v, want %v", got, err, want)
			}
		})
	}
	wg.Wait()
}

// failingCredential cannot get a token.
type failingCredential struct{ err error }

func (c failingCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{}, c.err
}

// TestTokenForbiddenIsNotRSA checks that a 403 from the token endpoint is an
// error. It says nothing about the key's permissions.
func TestTokenForbiddenIsNotRSA(t *testing.T) {
	t.Parallel()

	response := func() http.Response {
		return http.Response{
			StatusCode: http.StatusForbidden,
			Body:       io.NopCloser(strings.NewReader("secret-body")),
			Request:    &http.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "login.microsoftonline.com", Path: "/t"}},
		}
	}
	first, second := response(), response()
	cases := map[string]error{
		"azidentity":        &azidentity.AuthenticationFailedError{RawResponse: &first},
		"response":          &azcore.ResponseError{StatusCode: http.StatusForbidden, RawResponse: &second},
		"response_no_cause": &azcore.ResponseError{StatusCode: http.StatusForbidden},
	}
	for name, tokenErr := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				kv := newKeyVault(failingCredential{tokenErr}, azkeys.ClientOptions{
					ClientOptions: azcore.ClientOptions{Transport: fakeTransport(func(r *http.Request) (int, string) {
						t.Errorf("unexpected request %s", r.URL)
						return http.StatusOK, `{}`
					})},
				})
				ctx := t.Context()
				_, encErr := kv.Encrypt(ctx, "myvault/k/1", []byte("p"), nil)
				_, decErr := kv.Decrypt(ctx, "myvault/k/1", []byte("c"), nil)
				_, bindErr := kv.BindsAAD(ctx, "myvault/k/1")
				for op, err := range map[string]error{"Encrypt": encErr, "Decrypt": decErr, "BindsAAD": bindErr} {
					// "key type" shows that the lookup failed, not an RSA request.
					if err == nil || !strings.Contains(err.Error(), "key type") || strings.Contains(err.Error(), "secret-body") {
						t.Errorf("%s = %v, want a lookup error without the response", op, err)
					}
				}
				if n := len(kv.keyTypes.entries); n != 0 {
					t.Errorf("cached %d entries, want 0", n)
				}
			})
		})
	}
}

func TestKeyTypeCanceled(t *testing.T) {
	t.Parallel()

	kv, _ := lookupKeyVault(func(*http.Request) (int, string) { return http.StatusOK, `{}` })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := kv.BindsAAD(ctx, "myvault/k/1"); !errors.Is(err, context.Canceled) {
		t.Errorf("BindsAAD = %v, want context.Canceled", err)
	}
}

// TestTokenNotFoundCreatesNoKey checks that a 404 from the token endpoint is not
// taken to mean that the key does not exist.
func TestTokenNotFoundCreatesNoKey(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		tokenErr := &azidentity.AuthenticationFailedError{RawResponse: &http.Response{
			StatusCode: http.StatusNotFound,
			Body:       http.NoBody,
			Request:    &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "http", Host: "169.254.169.254", Path: "/t"}},
		}}
		// The endpoint recovers after the first request.
		kv := newKeyVault(&flakyCredential{err: tokenErr}, azkeys.ClientOptions{
			ClientOptions: azcore.ClientOptions{Transport: fakeTransport(func(r *http.Request) (int, string) {
				t.Errorf("unexpected request %s %s", r.Method, r.URL)
				return http.StatusOK, `{"key":{"kid":"https://myvault.vault.azure.net/keys/k/v2"}}`
			})},
		})
		if id, err := kv.CreateSigningKey(t.Context(), "myvault", "k"); err == nil {
			t.Errorf("CreateSigningKey = %q, want the token error", id)
		}
	})
}

// flakyCredential fails once with err.
type flakyCredential struct {
	err    error
	failed bool
}

func (c *flakyCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if !c.failed {
		c.failed = true
		return azcore.AccessToken{}, c.err
	}
	return azcore.AccessToken{Token: "t", ExpiresOn: time.Now().Add(time.Hour)}, nil
}
