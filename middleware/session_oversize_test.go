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
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/mikehelmick/go-bananas/response"
	sess "github.com/mikehelmick/go-bananas/session"
	"github.com/mikehelmick/go-bananas/webctx"
)

// TestOversizedFlashKeepsSession echoes a form value in a flash message. A value
// that makes the cookie too long is answered with an uncacheable 500; the
// session the browser already has must stay usable.
func TestOversizedFlashKeepsSession(t *testing.T) {
	t.Parallel()

	h := testRenderer(t)
	router := mux.NewRouter()
	router.Use(RequireSession(cacheTestStore(nil), nil, h))
	router.Use(HandleCSRF(h))
	router.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, webctx.TemplateMapFromContext(r.Context())["csrfToken"])
	})
	var alerts []string
	router.HandleFunc("/", func(_ http.ResponseWriter, r *http.Request) {
		alerts = sess.Flash(webctx.SessionFromContext(r.Context())).Alerts()
	}).Methods(http.MethodGet)
	router.HandleFunc("/form", func(w http.ResponseWriter, r *http.Request) {
		sess.Flash(webctx.SessionFromContext(r.Context())).Alert("Thanks, %s!", r.PostFormValue("name"))
		response.SeeOther(w, r, "/")
	}).Methods(http.MethodPost)

	cookies, token := csrfSession(t, router)
	post := func(name string) *httptest.ResponseRecorder {
		return postTo(router, "/form", url.Values{CSRFFormField: {token}, "name": {name}}, cookies)
	}

	w := post(strings.Repeat("a", 4096))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("oversized flash: status = %d, want 500", w.Code)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("oversized flash: Cache-Control = %q, want no-store", got)
	}
	if got := w.Result().Cookies(); len(got) != 0 {
		t.Errorf("oversized flash: %d cookies set, want none", len(got))
	}

	w = post("Ann")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("next post: status = %d, want 303", w.Code)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range w.Result().Cookies() {
		r.AddCookie(c)
	}
	router.ServeHTTP(httptest.NewRecorder(), r)
	if len(alerts) != 1 || alerts[0] != "Thanks, Ann!" {
		t.Errorf("alerts = %q, want only the message that fit", alerts)
	}
}

// postTo posts form to target with the cookies.
func postTo(h http.Handler, target string, form url.Values, cookies []*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", formContentType)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
