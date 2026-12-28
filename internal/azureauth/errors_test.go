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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// response returns an error response to a request for a secret-looking URL.
func response(status int) http.Response {
	return http.Response{
		StatusCode: status,
		Header:     http.Header{"X-Ms-Error-Code": {"Forbidden"}},
		Body:       io.NopCloser(strings.NewReader("secret-body")),
		Request:    &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "https", Host: "h", Path: "/secret-path"}},
	}
}

func TestSafeError(t *testing.T) {
	t.Parallel()

	forKeyVault, forToken := response(http.StatusForbidden), response(http.StatusForbidden)
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"response", runtime.NewResponseError(&forKeyVault), "Forbidden"},
		{"authentication", &azidentity.AuthenticationFailedError{RawResponse: &forToken}, "authentication failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if !strings.Contains(tc.err.Error(), "secret-body") {
				t.Fatalf("the SDK error does not contain the body: %q", tc.err)
			}
			err := SafeError("read secret", fmt.Errorf("wrapped: %w", tc.err))
			msg := err.Error()
			for _, leak := range []string{"secret-body", "secret-path"} {
				if strings.Contains(msg, leak) {
					t.Errorf("error %q contains %q", msg, leak)
				}
			}
			for _, want := range []string{"read secret", "403", tc.want} {
				if !strings.Contains(msg, want) {
					t.Errorf("error %q does not contain %q", msg, want)
				}
			}
			if got := StatusCode(fmt.Errorf("outer: %w", err)); got != http.StatusForbidden {
				t.Errorf("StatusCode = %d, want 403", got)
			}

			var respErr *azcore.ResponseError
			var authErr *azidentity.AuthenticationFailedError
			if errors.As(err, &respErr) || errors.As(err, &authErr) {
				t.Error("the SDK error is still in the chain")
			}
		})
	}

	t.Run("other", func(t *testing.T) {
		t.Parallel()
		err := SafeError("op", context.Canceled)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("SafeError = %v, want it to wrap context.Canceled", err)
		}
		if got := StatusCode(err); got != 0 {
			t.Errorf("StatusCode = %d, want 0", got)
		}
	})

	t.Run("nil", func(t *testing.T) {
		t.Parallel()
		if err := SafeError("op", nil); err != nil {
			t.Errorf("SafeError(nil) = %v", err)
		}
	})
}

func TestSafeErrorHidesURL(t *testing.T) {
	t.Parallel()

	err := SafeError("get key", fmt.Errorf("send: %w", &url.Error{
		Op: "Get", URL: "https://myvault.vault.azure.net/keys/k/1", Err: context.DeadlineExceeded,
	}))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("SafeError = %v, want it to wrap the cause", err)
	}
	if strings.Contains(err.Error(), "myvault") {
		t.Errorf("SafeError = %q, want no URL", err)
	}
}
