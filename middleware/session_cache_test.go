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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
	"github.com/mikehelmick/go-bananas/cookiestore"
)

// cacheTestStore returns a cookie store whose keys come from fn, or a fixed
// valid key when fn is nil.
func cacheTestStore(fn cookiestore.EntropyFunc) sessions.Store {
	if fn == nil {
		fn = func() ([][]byte, error) {
			key := make([]byte, 64)
			for i := range key {
				key[i] = byte(i * 7)
			}
			return [][]byte{key}, nil
		}
	}
	return cookiestore.New(fn, &sessions.Options{Path: "/", MaxAge: 3600})
}

// TestSessionResponseNotSharedCacheable checks that a response carrying the
// session cookie can never be stored by a shared cache.
func TestSessionResponseNotSharedCacheable(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   []string
		want string
	}{
		{"absent", nil, "private"},
		{"static assets", []string{"public, max-age=604800"}, "private, max-age=604800"},
		{"max-age alone is shared cacheable", []string{"max-age=60"}, "private, max-age=60"},
		{"s-maxage", []string{"s-maxage=600, max-age=60"}, "private, max-age=60"},
		{"mixed case and spacing", []string{" Public ,S-MaxAge=9,  immutable"}, "private, immutable"},
		{"several header lines", []string{"public", "max-age=60"}, "private, max-age=60"},
		{"no-cache may still be stored", []string{"no-cache"}, "private, no-cache"},
		{"private is kept", []string{"private, max-age=60"}, "private, max-age=60"},
		{"private with public", []string{"private, public"}, "private"},
		{"private for one field only", []string{`private="X-A, X-B", max-age=60`}, "private, max-age=60"},
		{"comma inside quotes", []string{`no-cache="X-A, public", max-age=60`}, `private, no-cache="X-A, public", max-age=60`},
		{"unterminated quote", []string{`x="a, public, max-age=60`}, "private"},
		{"no-store is kept", []string{"no-store"}, "private, no-store"},
		{"no-store with public", []string{"public, no-store"}, "private, no-store"},
		{"must-understand overrides no-store", []string{"must-understand, no-store, max-age=60"}, "private, must-understand, no-store, max-age=60"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Both ways a response is committed: by the handler, or by
			// RequireSession after a handler that writes nothing.
			for _, write := range []bool{true, false} {
				h := RequireSession(cacheTestStore(nil), nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					for _, v := range tc.in {
						w.Header().Add("Cache-Control", v)
					}
					if write {
						_, _ = w.Write([]byte("ok"))
					}
				}))
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))

				res := w.Result()
				if len(res.Cookies()) == 0 {
					t.Fatalf("write=%v: no session cookie; the test proves nothing", write)
				}
				if got := strings.Join(res.Header.Values("Cache-Control"), " | "); got != tc.want {
					t.Errorf("write=%v: Cache-Control = %q, want %q", write, got, tc.want)
				}
			}
		})
	}
}

// TestSessionCacheControlAfterInformational checks a handler that sets
// Cache-Control only after an informational response has saved the session.
func TestSessionCacheControlAfterInformational(t *testing.T) {
	t.Parallel()

	h := RequireSession(cacheTestStore(nil), nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Cache-Control", "public, max-age=60")
		_, _ = w.Write([]byte("ok"))
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if len(resp.Cookies()) == 0 {
		t.Fatal("no session cookie; the test proves nothing")
	}
	if got, want := resp.Header.Get("Cache-Control"), "private, max-age=60"; got != want {
		t.Errorf("Cache-Control = %q, want %q", got, want)
	}
}

// TestSessionSaveFailureNotCacheable checks that the 500 sent when the session
// can't be saved does not keep the handler's cache headers.
func TestSessionSaveFailureNotCacheable(t *testing.T) {
	t.Parallel()

	store := cacheTestStore(func() ([][]byte, error) { return nil, errors.New("no keys") })
	h := RequireSession(store, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=604800")
		w.Header().Set("Expires", "Fri, 01 Jan 2100 00:00:00 GMT")
		w.WriteHeader(http.StatusOK)
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := w.Header().Get("Expires"); got != "" {
		t.Errorf("Expires = %q, want none", got)
	}
}

// TestSessionResponseDropsCDNHeaders checks the headers that some CDNs and
// proxies obey instead of Cache-Control, on success and on a failed save.
func TestSessionResponseDropsCDNHeaders(t *testing.T) {
	t.Parallel()

	names := []string{"CDN-Cache-Control", "Cloudflare-CDN-Cache-Control", "Surrogate-Control", "X-Accel-Expires"}
	for name, store := range map[string]sessions.Store{
		"saved":       cacheTestStore(nil),
		"save failed": cacheTestStore(func() ([][]byte, error) { return nil, errors.New("no keys") }),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			h := RequireSession(store, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for _, n := range names {
					w.Header().Set(n, "max-age=600")
				}
				w.WriteHeader(http.StatusOK)
			}))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
			for _, n := range names {
				if got := w.Header().Get(n); got != "" {
					t.Errorf("%s = %q, want none", n, got)
				}
			}
		})
	}
}

// TestSessionCacheControlAfterPanic checks a handler that panics after it
// changed Cache-Control, while gzip still holds back the headers.
func TestSessionCacheControlAfterPanic(t *testing.T) {
	t.Parallel()

	h := Recovery(nil)(GzipResponse()(RequireSession(cacheTestStore(nil), nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("small"))
		w.Header().Set("Cache-Control", "public, max-age=60")
		panic("test")
	}))))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	res := w.Result()
	if len(res.Cookies()) == 0 {
		t.Fatal("no session cookie; the test proves nothing")
	}
	if got := res.Header.Get("Cache-Control"); !strings.HasPrefix(got, "private") {
		t.Errorf("Cache-Control = %q, want private", got)
	}
}

// TestStaticAssetsCacheability serves static files behind and outside the
// session middleware.
func TestStaticAssetsCacheability(t *testing.T) {
	t.Parallel()

	files := ConfigureStaticAssets(false)(http.FileServerFS(fstest.MapFS{
		"static/app.css": {Data: []byte("a{}")},
	}))

	inside := mux.NewRouter()
	inside.Use(RequireSession(cacheTestStore(nil), nil, nil))
	inside.PathPrefix("/static/").Handler(files)

	outside := mux.NewRouter()
	outside.PathPrefix("/static/").Handler(files)
	pages := outside.NewRoute().Subrouter()
	pages.Use(RequireSession(cacheTestStore(nil), nil, nil))
	pages.HandleFunc("/", func(http.ResponseWriter, *http.Request) {})

	cases := []struct {
		name   string
		h      http.Handler
		cookie bool
		want   string
	}{
		{"behind the session", inside, true, "private, max-age=604800"},
		{"outside the session", outside, false, "public, max-age=604800"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := httptest.NewRecorder()
			tc.h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/static/app.css", nil))
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", w.Code)
			}
			if got := len(w.Result().Cookies()) > 0; got != tc.cookie {
				t.Errorf("sets a cookie = %v, want %v", got, tc.cookie)
			}
			if got := w.Header().Get("Cache-Control"); got != tc.want {
				t.Errorf("Cache-Control = %q, want %q", got, tc.want)
			}
		})
	}
}
