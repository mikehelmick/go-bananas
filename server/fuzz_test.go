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

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/mikehelmick/go-bananas/logging"
)

const (
	// maxFuzzInput is the largest input a target looks at.
	maxFuzzInput = 64 << 10

	// maxFuzzChecks is the most readiness checks one input makes.
	maxFuzzChecks = 16

	// fuzzCanary marks error details, which must stay out of the response.
	fuzzCanary = "canary-10.0.3.12"
)

type fuzzCtxKey struct{}

// fuzzCheck returns a readiness check chosen by kind, and whether it fails.
func fuzzCheck(kind byte, detail string) (check func(context.Context) error, fails bool) {
	switch kind % 9 {
	case 0:
		return func(context.Context) error { return nil }, false
	case 1:
		return func(context.Context) error { return errors.New(detail) }, true
	case 2:
		return func(context.Context) error { panic(detail) }, true
	case 3:
		return func(context.Context) error { panic(errors.New(detail)) }, true
	case 4:
		return func(context.Context) error { return (*ptrError)(nil) }, true
	case 5:
		return func(context.Context) error { panic((*ptrError)(nil)) }, true
	case 6:
		return nil, true // calling it panics
	case 7:
		return func(ctx context.Context) error { return fmt.Errorf("%s: %w", detail, ctx.Err()) }, true
	default:
		// Passes only if it gets the request's context.
		return func(ctx context.Context) error {
			if ctx.Value(fuzzCtxKey{}) == nil {
				return errors.New(detail)
			}
			return nil
		}, false
	}
}

// FuzzReadyz checks that the readiness handler reports exactly the failing
// checks by name, and that error details go to the log and not to the response.
func FuzzReadyz(f *testing.F) {
	f.Add("", []byte{}, "")
	f.Add("database\ncache", []byte{0, 8}, "refused")
	for kind := range byte(9) {
		f.Add("database\ncache\nqueue", []byte{0, kind, 1}, "dial tcp: refused")
	}
	f.Add("\xff\n\xfe\xfe\n<script>\n\"},", []byte{1, 2, 3, 1}, "%s%d\n\xff")

	f.Fuzz(func(t *testing.T, names string, kinds []byte, detail string) {
		if len(names)+len(kinds)+len(detail) > maxFuzzInput {
			t.Skip("input too large")
		}
		if strings.Contains(names, fuzzCanary) {
			t.Skip("the canary is a check name, which is documented to be shown")
		}
		detail = fuzzCanary + detail

		checks := make(map[string]func(context.Context) error)
		fails := make(map[string]bool)
		for i, name := range strings.SplitN(names, "\n", maxFuzzChecks) {
			if i >= len(kinds) {
				break
			}
			checks[name], fails[name] = fuzzCheck(kinds[i], detail)
		}
		var failing []string
		for name, failed := range fails {
			if failed {
				failing = append(failing, name)
			}
		}
		slices.Sort(failing)
		// JSON has no invalid UTF-8: each bad byte becomes U+FFFD, as it does
		// when a string is converted to runes.
		wantFailed := make([]string, len(failing))
		for i, name := range failing {
			wantFailed[i] = string([]rune(name))
		}

		var logs bytes.Buffer
		ctx := logging.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&logs, nil)))
		ctx = context.WithValue(ctx, fuzzCtxKey{}, true)
		w := httptest.NewRecorder()
		ReadyzHandler(checks).ServeHTTP(w,
			httptest.NewRequest(http.MethodGet, "/readyz", nil).WithContext(ctx))

		var body struct {
			Status string   `json:"status"`
			Failed []string `json:"failed"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid JSON body %q: %v", w.Body, err)
		}
		wantCode, wantStatus := http.StatusOK, "ok"
		if len(failing) > 0 {
			wantCode, wantStatus = http.StatusServiceUnavailable, "unavailable"
		}
		if w.Code != wantCode || body.Status != wantStatus {
			t.Errorf("with failing checks %q: %d %q, want %d %q", failing, w.Code, body.Status, wantCode, wantStatus)
		}
		if !slices.Equal(body.Failed, wantFailed) {
			t.Errorf("failed = %q, want %q", body.Failed, wantFailed)
		}
		if got := w.Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
		if strings.Contains(w.Body.String(), fuzzCanary) {
			t.Errorf("the response has a check's error details: %s", w.Body)
		}
		for _, name := range failing {
			if !strings.Contains(logs.String(), "readiness checks failed") {
				t.Errorf("failing check %q was not logged", name)
			}
		}
	})
}
