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

package middleware

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"testing"

	"github.com/gorilla/mux"
	sess "github.com/mikehelmick/go-bananas/session"
	"github.com/mikehelmick/go-bananas/webctx"
)

// TestInformationalStatusIsNotFinal sends 103 Early Hints before the final
// status through each middleware that wraps the response writer. It needs a
// real server: httptest.ResponseRecorder treats 103 as final itself.
func TestInformationalStatusIsNotFinal(t *testing.T) {
	t.Parallel()

	session := RequireSession(cacheTestStore(nil), nil, nil)
	cases := []struct {
		name string
		mw   []mux.MiddlewareFunc
	}{
		{"none", nil},
		{"session", []mux.MiddlewareFunc{session}},
		{"log", []mux.MiddlewareFunc{LogRequests()}},
		{"gzip", []mux.MiddlewareFunc{GzipResponse()}},
		{"all", []mux.MiddlewareFunc{LogRequests(), GzipResponse(), session}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Link", "</static/app.css>; rel=preload; as=style")
				w.WriteHeader(http.StatusEarlyHints)
				w.WriteHeader(http.StatusEarlyHints)
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte("missing"))
			})
			for _, mw := range slices.Backward(tc.mw) {
				h = mw(h)
			}
			var logs bytes.Buffer
			h = PopulateLogger(slog.New(slog.NewJSONHandler(&logs, nil)))(h)
			srv := httptest.NewServer(h)
			defer srv.Close()

			var interim []int
			ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
				Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
					interim = append(interim, code)
					return nil
				},
			})
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := srv.Client().Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			// Wait for the handler, which logs after the response is sent.
			srv.Close()

			if want := []int{http.StatusEarlyHints, http.StatusEarlyHints}; !slices.Equal(interim, want) {
				t.Errorf("interim statuses = %v, want %v", interim, want)
			}
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("final status = %d, want 404", resp.StatusCode)
			}
			if logs.Len() > 0 {
				var line struct{ Status int }
				if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
					t.Fatalf("log line %q: %v", logs.String(), err)
				}
				if line.Status != http.StatusNotFound {
					t.Errorf("logged status = %d, want 404", line.Status)
				}
			}
		})
	}
}

// TestSessionChangeAfterInformational checks that a session value set after an
// interim response still reaches the cookie.
func TestSessionChangeAfterInformational(t *testing.T) {
	t.Parallel()

	var got string
	router := mux.NewRouter()
	router.Use(RequireSession(cacheTestStore(nil), nil, nil))
	router.HandleFunc("/set", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		sess.StoreRegion(webctx.SessionFromContext(r.Context()), "north")
		w.WriteHeader(http.StatusNoContent)
	})
	router.HandleFunc("/get", func(_ http.ResponseWriter, r *http.Request) {
		got = sess.Region(webctx.SessionFromContext(r.Context()))
	})
	srv := httptest.NewServer(router)
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/set")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	r := httptest.NewRequest(http.MethodGet, "/get", nil)
	for _, c := range resp.Cookies() {
		r.AddCookie(c)
	}
	router.ServeHTTP(httptest.NewRecorder(), r)
	if got != "north" {
		t.Errorf("region after the interim response = %q, want %q", got, "north")
	}
}

// TestSwitchingProtocolsIsFinal checks that 101, unlike the other 1xx codes,
// is treated as the response: the session is saved with it.
func TestSwitchingProtocolsIsFinal(t *testing.T) {
	t.Parallel()

	w := httptest.NewRecorder()
	RequireSession(cacheTestStore(nil), nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusSwitchingProtocols)
	})).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusSwitchingProtocols || len(w.Result().Cookies()) == 0 {
		t.Errorf("status = %d with %d cookies, want 101 with the session cookie", w.Code, len(w.Result().Cookies()))
	}
}

// TestGzipKeepsOptionalInterfaces checks that the writer GzipResponse passes on
// still offers the interfaces that gziphandler's own writer has.
func TestGzipKeepsOptionalInterfaces(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(GzipResponse()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, ok := w.(http.Flusher); !ok {
			t.Error("writer is not an http.Flusher")
		}
		if _, ok := w.(http.Hijacker); !ok {
			t.Error("writer is not an http.Hijacker")
		}
		//nolint:staticcheck // Deprecated, but older handlers still ask for it.
		if _, ok := w.(http.CloseNotifier); !ok {
			t.Error("writer is not an http.CloseNotifier")
		}
	})))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
}

// A flush before WriteHeader sends 200, so that is the status to log.
func TestLogRequestsStatusAfterFlush(t *testing.T) {
	t.Parallel()

	rec := &statusRecorder{w: httptest.NewRecorder()}
	if err := http.NewResponseController(rec).Flush(); err != nil {
		t.Fatal(err)
	}
	rec.WriteHeader(http.StatusInternalServerError)
	if got := rec.statusOr200(); got != http.StatusOK {
		t.Errorf("status = %d, want 200", got)
	}
}
