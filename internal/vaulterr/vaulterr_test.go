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

package vaulterr

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"
)

func TestWrap(t *testing.T) {
	t.Parallel()

	response := &vaultapi.ResponseError{StatusCode: http.StatusForbidden, Errors: []string{"secret-body"}}
	raw := &vaultapi.ResponseError{StatusCode: http.StatusBadGateway, RawError: true, Errors: []string{"secret-body"}}
	network := &url.Error{Op: "Put", URL: "http://vault.example/v1/x", Err: errors.New("connection refused")}

	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"response": {response, "op: vault returned status 403"},
		"raw":      {raw, "op: vault returned status 502"},
		"network":  {network, "op: " + network.Error()},
		"context":  {context.Canceled, "op: context canceled"},
		"unknown":  {errors.New("secret-body"), "op: vault request failed or its response is invalid; unwrap this error for the cause"},
	} {
		got := Wrap("op", tc.err)
		if got == nil || got.Error() != tc.want {
			t.Errorf("%s: got %v, want %q", name, got, tc.want)
		}
		if strings.Contains(got.Error(), "secret-body") {
			t.Errorf("%s: error has the response body", name)
		}
		if !errors.Is(got, tc.err) {
			t.Errorf("%s: the cause is not in the error chain", name)
		}
	}

	if got, ok := errors.AsType[*vaultapi.ResponseError](Wrap("op", response)); !ok || got != response {
		t.Errorf("errors.As found %v, want the client's error", got)
	}
	if err := Wrap("op", nil); err != nil {
		t.Errorf("Wrap(nil) = %v", err)
	}
}
