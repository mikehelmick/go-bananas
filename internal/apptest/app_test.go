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

package apptest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
	"github.com/mikehelmick/go-bananas/cookiestore"
	"github.com/mikehelmick/go-bananas/form"
	"github.com/mikehelmick/go-bananas/middleware"
	"github.com/mikehelmick/go-bananas/render"
	"github.com/mikehelmick/go-bananas/response"
	"github.com/mikehelmick/go-bananas/server"
	sess "github.com/mikehelmick/go-bananas/session"
	"github.com/mikehelmick/go-bananas/webctx"
)

const (
	allowedHost = "app.example.com"
	idleTTL     = 30 * time.Minute

	// Cookie names, as documented by [middleware.RequireSession].
	mainCookie  = "go-bananas-session"
	draftCookie = "_gbs-draft"

	// Session keys of the app. A plain string needs no gob registration.
	userKey  = "user"
	draftKey = "draft"

	formType = "application/x-www-form-urlencoded"

	// canary must never appear in HTML as is: each of its last four bytes needs
	// escaping.
	canary = `cnry<"'&`
	// privateText is on the private page only.
	privateText = "for signed-in eyes"
	// unservedText is in files next to static/, which no route serves.
	unservedText = "never served"
)

const csp = "default-src 'self'; script-src 'self' 'nonce-{{nonce}}'; object-src 'none'"

func appFiles() fstest.MapFS {
	page := func(name, body string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(`{{define "` + name + `"}}<!doctype html><html><head><title>{{.title}}</title>{{.csrfMeta}}</head><body>` + body + `</body></html>{{end}}`)}
	}
	return fstest.MapFS{
		"templates/home.html": page("home", `{{range .flash.Alerts}}<p>{{.}}</p>{{end}}`+
			`<a href="{{.currentPath}}" title="{{.q}}">{{.q}}</a><script nonce="{{.nonce}}">var q = {{.q}};</script>`+
			`<form method="post" action="/form">{{.csrfField}}<input name="name" value="{{.form.Name}}">`+
			`{{range .errors.Get "name"}}<i>{{.}}</i>{{end}}<textarea name="note">{{.form.Note}}</textarea></form>`+
			`<p>{{.draft}}</p>`),
		"templates/private.html":  page("private", privateText+` {{.user}}`),
		"templates/400.html":      page("400", "bad request"),
		"templates/401.html":      page("401", "unauthorized"),
		"templates/404.html":      page("404", "not found"),
		"templates/405.html":      page("405", "method not allowed"),
		"templates/500.html":      page("500", "error"),
		"static/app.css":          {Data: []byte(strings.Repeat("a{color:red}\n", 200))},
		"static/sub/app.js":       {Data: []byte("'use strict'")},
		"secret.txt":              {Data: []byte(unservedText)},
		"static-private/data.txt": {Data: []byte(unservedText)},
	}
}

// testApp is an application with the middleware chain of examples/ssr-oidc, in
// production mode, that records what each request did.
type testApp struct {
	handler  http.Handler
	renderer *render.Renderer

	// keys are the active cookie keys, newest first, as indexes for [cookieKey].
	keys []int

	// The rest describes requests since the last call to reset.
	handlers []string // handlers that ran
	panics   []any    // panics that Recovery caught
	matched  bool     // a route, or the 404 or 405 page, answered
	session  *seenSession
}

// seenSession is a session as the handler got it from RequireSession.
type seenSession struct {
	isNew  bool
	count  int
	values string // from snapshot
}

// snapshot renders session values so that they compare equal if and only if
// their types and contents match. fmt prints maps in sorted order.
func snapshot(values map[any]any) string { return fmt.Sprintf("%#v", values) }

// cookieKey returns the i-th cookie key. Keys are the same in every run.
func cookieKey(i int) []byte {
	sum := sha512.Sum512(fmt.Appendf(nil, "apptest cookie key %d", i))
	return sum[:]
}

// input is what the form accepts. Name is echoed in a flash message, which must
// fit in the session cookie, so it has a limit.
type input struct {
	Name    string   `form:"name" validate:"required,max=64"`
	Email   string   `form:"email" validate:"omitempty,email"`
	Count   int      `form:"count"`
	Tags    []string `form:"tags"`
	Note    string   `form:"note"`
	Address struct {
		City string `form:"city"`
	} `form:"address"`
}

func newApp(tb testing.TB) *testApp {
	tb.Helper()

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	files := appFiles()
	renderer, err := render.New(files, render.WithLogger(logger), render.WithBuildID("test"))
	if err != nil {
		tb.Fatalf("render.New: %v", err)
	}
	a := &testApp{renderer: renderer, keys: []int{0}}
	store := cookiestore.New(func() ([][]byte, error) {
		keys := make([][]byte, 0, len(a.keys))
		for _, i := range a.keys {
			keys = append(keys, cookieKey(i))
		}
		return keys, nil
	}, &sessions.Options{MaxAge: 3600})

	secureHeaders := middleware.SecureHeaders(false, middleware.ServerTypeHTML, middleware.WithAllowedHosts(allowedHost))

	r := mux.NewRouter()
	r.Use(middleware.Recovery(renderer))
	r.Use(a.observe)
	r.Use(middleware.PopulateRequestID(renderer))
	r.Use(middleware.PopulateTraceID())
	r.Use(middleware.PopulateLogger(logger))
	r.Use(middleware.LogRequests())
	r.Use(secureHeaders)
	r.Use(middleware.ProcessNonce())
	r.Use(middleware.ContentSecurityPolicy(csp))
	r.Use(middleware.GzipResponse())

	static := middleware.ConfigureStaticAssets(false)(http.FileServerFS(files))
	r.PathPrefix("/static/").Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.ranHandler("static")
		static.ServeHTTP(w, r)
	}))
	r.Handle("/healthz", server.HealthzHandler()).Methods(http.MethodGet)
	r.Handle("/readyz", server.ReadyzHandler(map[string]func(context.Context) error{
		"database": func(context.Context) error { return errors.New("down") },
	})).Methods(http.MethodGet)

	pages := r.NewRoute().Subrouter()
	pages.Use(middleware.RequireSession(store, []any{draftKey}, renderer))
	pages.Use(a.observeSession)
	pages.Use(middleware.CheckSessionIdleNoAuth(idleTTL, func(w http.ResponseWriter, r *http.Request) {
		resetSession(r)
		response.SeeOther(w, r, "/")
	}))
	pages.Use(middleware.HandleCSRF(renderer))
	pages.Use(middleware.PopulateTemplateVariables(middleware.TemplateConfig{
		ServerName:   "apptest",
		AllowedHosts: []string{allowedHost},
	}))
	pages.Use(middleware.InjectCurrentPath())

	pages.HandleFunc("/", a.home).Methods(http.MethodGet, http.MethodHead)
	pages.HandleFunc("/form", a.form).Methods(http.MethodPost)
	pages.HandleFunc("/login", a.signIn).Methods(http.MethodPost)
	pages.HandleFunc("/logout", a.signOut).Methods(http.MethodPost)
	pages.HandleFunc("/draft", a.draft).Methods(http.MethodPost)
	pages.HandleFunc("/back", a.back)
	// Takes every method, so that a method that slips past the token check shows.
	pages.HandleFunc("/state", a.state)

	private := pages.NewRoute().Subrouter()
	private.Use(middleware.RequireAuthenticated(authenticator{}, renderer))
	private.HandleFunc("/private", a.private).Methods(http.MethodGet)

	// mux skips r.Use for these two.
	errorPage := func(h http.HandlerFunc) http.Handler {
		return a.observe(secureHeaders(middleware.ProcessNonce()(middleware.ContentSecurityPolicy(csp)(h))))
	}
	r.NotFoundHandler = errorPage(func(w http.ResponseWriter, r *http.Request) {
		response.NotFound(w, r, renderer)
	})
	r.MethodNotAllowedHandler = errorPage(func(w http.ResponseWriter, r *http.Request) {
		renderer.RenderHTMLStatus(w, http.StatusMethodNotAllowed, "405", webctx.TemplateMapFromContext(r.Context()))
	})

	a.handler = middleware.MutateMethod()(r)
	return a
}

// observe records that a route answered, and notes a panic on its way to
// Recovery, which would otherwise hide it behind a 500.
func (a *testApp) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.matched = true
		defer func() {
			if p := recover(); p != nil {
				a.panics = append(a.panics, p)
				panic(p)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (a *testApp) observeSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := webctx.SessionFromContext(r.Context())
		a.session = &seenSession{isNew: s.IsNew, count: len(s.Values), values: snapshot(s.Values)}
		next.ServeHTTP(w, r)
	})
}

func (a *testApp) ranHandler(name string) { a.handlers = append(a.handlers, name) }

func (a *testApp) home(w http.ResponseWriter, r *http.Request) {
	a.ranHandler("home")
	// A page that says it may be shared, although it sets a cookie.
	w.Header().Set("Cache-Control", "public, max-age=60")
	a.renderHome(w, r, http.StatusOK, &input{}, nil)
}

func (a *testApp) renderHome(w http.ResponseWriter, r *http.Request, code int, in *input, errs form.Errors) {
	m := webctx.TemplateMapFromContext(r.Context())
	m.Title("Home")
	m["q"] = r.URL.Query().Get("q")
	m["nonce"] = webctx.NonceFromContext(r.Context())
	m["draft"] = webctx.SessionFromContext(r.Context()).Values[draftKey]
	m["form"] = in
	m["errors"] = errs
	a.renderer.RenderHTMLStatus(w, code, "home", m)
}

func (a *testApp) form(w http.ResponseWriter, r *http.Request) {
	a.ranHandler("form")
	var in input
	errs, err := form.Bind(r, &in)
	if err != nil {
		response.BadRequest(w, r, a.renderer)
		return
	}
	if errs.Any() {
		a.renderHome(w, r, http.StatusUnprocessableEntity, &in, errs)
		return
	}
	sess.Flash(webctx.SessionFromContext(r.Context())).Alert("Thanks, %s!", in.Name)
	response.SeeOther(w, r, "/")
}

func (a *testApp) signIn(w http.ResponseWriter, r *http.Request) {
	user := r.PostFormValue("user")
	if user != "alice" && user != "bob" {
		response.Unauthorized(w, r, a.renderer)
		return
	}
	a.ranHandler("login:" + user)
	resetSession(r)
	webctx.SessionFromContext(r.Context()).Values[userKey] = user
	response.SeeOther(w, r, "/private")
}

func (a *testApp) signOut(w http.ResponseWriter, r *http.Request) {
	a.ranHandler("logout")
	resetSession(r)
	response.SeeOther(w, r, "/")
}

func (a *testApp) draft(w http.ResponseWriter, r *http.Request) {
	a.ranHandler("draft")
	values := webctx.SessionFromContext(r.Context()).Values
	if text := r.PostFormValue("text"); text == "" {
		delete(values, draftKey)
	} else if len(text) <= maxDraft {
		values[draftKey] = text
	}
	response.SeeOther(w, r, "/")
}

// maxDraft keeps the draft below the size limit of its cookie.
const maxDraft = 1000

func (a *testApp) back(w http.ResponseWriter, r *http.Request) {
	a.ranHandler("back")
	response.Back(w, r, a.renderer)
}

func (a *testApp) state(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		a.ranHandler("read")
	default:
		a.ranHandler("state:" + r.Method)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *testApp) private(w http.ResponseWriter, r *http.Request) {
	user, _ := webctx.PrincipalFromContext(r.Context()).(string)
	a.ranHandler("private:" + user)
	m := webctx.TemplateMapFromContext(r.Context())
	m["user"] = user
	a.renderer.RenderHTML(w, "private", m)
}

type authenticator struct{}

func (authenticator) Authenticate(r *http.Request) (any, error) {
	user, ok := webctx.SessionFromContext(r.Context()).Values[userKey].(string)
	if !ok {
		return nil, nil
	}
	return user, nil
}

func resetSession(r *http.Request) {
	webctx.SessionFromContext(r.Context()).Values = make(map[any]any)
}

// serve sends r through the app and records what it did.
func (a *testApp) serve(r *http.Request) *httptest.ResponseRecorder {
	a.handlers, a.panics, a.matched, a.session = nil, nil, false, nil
	w := httptest.NewRecorder()
	a.handler.ServeHTTP(w, r)
	return w
}

// ran returns the handlers that ran for the last request.
func (a *testApp) ran() []string { return a.handlers }

// login signs in as alice and returns the browser's cookies and a token.
func (a *testApp) login(tb testing.TB) ([]*http.Cookie, string) {
	tb.Helper()

	jar := make(map[string]*http.Cookie)
	send := func(method, target string, body url.Values) string {
		w := a.serve(newRequest(method, target, body, slices.Collect(maps.Values(jar))))
		if w.Code >= http.StatusBadRequest {
			tb.Fatalf("login: %s %s = %d", method, target, w.Code)
		}
		for _, c := range w.Result().Cookies() {
			jar[c.Name] = c
		}
		return pageToken(w.Body.String())
	}
	token := send(http.MethodGet, "/", nil)
	send(http.MethodPost, "/login", url.Values{"user": {"alice"}, middleware.CSRFFormField: {token}})
	token = send(http.MethodGet, "/", nil)
	if token == "" {
		tb.Fatal("login: the page has no token")
	}
	return slices.Collect(maps.Values(jar)), token
}

var tokenRE = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)">`)

// pageToken returns the CSRF token in an HTML page, or "".
func pageToken(page string) string {
	if m := tokenRE.FindStringSubmatch(page); m != nil {
		return m[1]
	}
	return ""
}

// newRequest returns an HTTPS browser request with body as a posted form.
func newRequest(method, target string, body url.Values, cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest(method, "https://"+allowedHost+target, strings.NewReader(body.Encode()))
	// As a server sees it: only the path is in the request target.
	r.URL.Scheme, r.URL.Host = "", ""
	r.Header.Set("Accept", "text/html")
	if body != nil {
		r.Header.Set("Content-Type", formType)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

// checkResponse checks the rules that hold for every response of the app,
// whatever the request.
func (a *testApp) checkResponse(tb testing.TB, r *http.Request, w *httptest.ResponseRecorder) {
	tb.Helper()

	if len(a.panics) > 0 {
		tb.Errorf("a handler panicked: %v", a.panics)
	}
	readiness := r.URL.Path == "/readyz" && w.Code == http.StatusServiceUnavailable
	if w.Code >= http.StatusInternalServerError && !readiness {
		tb.Errorf("status = %d", w.Code)
	}

	h := w.Result().Header
	a.checkLocation(tb, r, h)

	if len(h.Values("Set-Cookie")) > 0 && !unshared(h.Values("Cache-Control")) {
		tb.Errorf("a response with a cookie may be shared: Cache-Control = %q", h.Values("Cache-Control"))
	}

	// These three replies come before the headers are set.
	secure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	switch {
	case !a.matched:
		// Only mux's redirect to the clean path skips the app's own handlers.
		if w.Code != http.StatusMovedPermanently || cleanPath(r.URL.Path) == r.URL.Path {
			tb.Errorf("status = %d without a route for path %q", w.Code, r.URL.Path)
		}
	case !strings.EqualFold(r.Host, allowedHost):
		if w.Code != http.StatusBadRequest || len(a.handlers) > 0 {
			tb.Errorf("host %q: status = %d, handlers = %v, want 400 and none", r.Host, w.Code, a.handlers)
		}
	case !secure:
		if w.Code != http.StatusMovedPermanently || len(a.handlers) > 0 {
			tb.Errorf("plain HTTP: status = %d, handlers = %v, want 301 and none", w.Code, a.handlers)
		}
	default:
		checkSecurityHeaders(tb, h)
	}

	body := plainBody(tb, w)
	if strings.HasPrefix(h.Get("Content-Type"), "text/html") && strings.Contains(body, canary) {
		tb.Errorf("unescaped input in HTML: %q", body)
	}
	if strings.Contains(body, unservedText) {
		tb.Errorf("path %q served a file from outside static/", r.URL.Path)
	}
	if strings.Contains(body, privateText) && !slices.ContainsFunc(a.handlers, isPrivate) {
		tb.Errorf("private text without the private handler")
	}
}

func isPrivate(handler string) bool { return strings.HasPrefix(handler, "private:") }

func checkSecurityHeaders(tb testing.TB, h http.Header) {
	tb.Helper()

	for name, want := range map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Referrer-Policy":           "strict-origin-when-cross-origin",
		"Strict-Transport-Security": "max-age=315360000; includeSubDomains",
	} {
		if got := h.Get(name); got != want {
			tb.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if got := h.Get("Content-Security-Policy"); !cspRE.MatchString(got) {
		tb.Errorf("Content-Security-Policy = %q", got)
	}
}

var cspRE = regexp.MustCompile(`^default-src 'self'; script-src 'self' 'nonce-[A-Za-z0-9+/]{22}=='; object-src 'none'$`)

// checkLocation checks that a redirect stays on this site.
//
// One case is exempt. If the request target itself names a host or a user, as in
// "GET http://other/a//b", mux's redirect to the clean path repeats that host.
// Browsers send such targets only to a proxy, so nobody can make a visitor
// send one here.
func (a *testApp) checkLocation(tb testing.TB, r *http.Request, h http.Header) {
	tb.Helper()

	loc, ok := h["Location"]
	if !ok || (!a.matched && (r.URL.Scheme != "" || r.URL.Host != "" || r.URL.User != nil)) {
		return
	}
	if !onSite(loc[0]) {
		tb.Errorf("redirect leaves the site: Location = %q (Host = %q, Referer = %q)", loc[0], r.Host, r.Referer())
	}
}

// onSite reports whether a browser on this site that follows loc stays on it.
func onSite(loc string) bool {
	// Browsers drop these bytes, and read a backslash as a slash.
	loc = strings.NewReplacer("\t", "", "\r", "", "\n", "", `\`, "/").Replace(strings.TrimSpace(loc))
	// The fragment can't change the target, but url.Parse refuses a malformed one.
	loc, _, _ = strings.Cut(loc, "#")
	u, err := url.Parse(loc)
	if err != nil {
		return false
	}
	if u.Scheme == "" && !strings.HasPrefix(loc, "//") {
		return true
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.User == nil && strings.EqualFold(u.Host, allowedHost)
}

// unshared reports whether Cache-Control keeps shared caches from storing a
// response. The app sends no quoted values, so splitting at commas is enough.
func unshared(values []string) bool {
	var private bool
	for _, d := range strings.Split(strings.ToLower(strings.Join(values, ",")), ",") {
		d = strings.TrimSpace(d)
		switch {
		case d == "public", strings.HasPrefix(d, "s-maxage"):
			return false
		case d == "private", d == "no-store":
			private = true
		}
	}
	return private
}

// cleanPath returns the path that mux redirects p to.
func cleanPath(p string) string {
	clean := path.Clean("/" + p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}
	return clean
}

// plainBody returns the response body, decompressed if necessary.
func plainBody(tb testing.TB, w *httptest.ResponseRecorder) string {
	tb.Helper()

	if w.Header().Get("Content-Encoding") != "gzip" || w.Body.Len() == 0 {
		return w.Body.String()
	}
	zr, err := gzip.NewReader(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		tb.Errorf("gzip: %v", err)
		return ""
	}
	body, err := io.ReadAll(zr)
	if err != nil {
		tb.Errorf("gzip: %v", err)
	}
	return string(body)
}

func TestApp(t *testing.T) {
	t.Parallel()

	a := newApp(t)
	cookies, token := a.login(t)
	withToken := func(v url.Values) url.Values {
		v.Set(middleware.CSRFFormField, token)
		return v
	}

	cases := []struct {
		name     string
		method   string
		target   string
		body     url.Values
		cookies  []*http.Cookie
		wantCode int
		wantRan  []string
		wantLoc  string
	}{
		{"home", "GET", "/", nil, nil, 200, []string{"home"}, ""},
		{"private signed in", "GET", "/private", nil, cookies, 200, []string{"private:alice"}, ""},
		{"private signed out", "GET", "/private", nil, nil, 401, nil, ""},
		{"form", "POST", "/form", withToken(url.Values{"name": {"Ann"}}), cookies, 303, []string{"form"}, "/"},
		{"form with bad input", "POST", "/form", withToken(url.Values{"count": {"x"}}), cookies, 422, []string{"form"}, ""},
		{"form without a token", "POST", "/form", url.Values{"name": {"Ann"}}, cookies, 401, nil, ""},
		{"form without a session", "POST", "/form", withToken(url.Values{"name": {"Ann"}}), nil, 401, nil, ""},
		{"overridden method", "POST", "/state", withToken(url.Values{"_method": {"DELETE"}}), cookies, 204, []string{"state:DELETE"}, ""},
		{"override without a token", "POST", "/state", url.Values{"_method": {"DELETE"}}, cookies, 401, nil, ""},
		{"redirect back", "GET", "/back", nil, nil, 303, []string{"back"}, "/"},
		{"static file", "GET", "/static/app.css", nil, nil, 200, []string{"static"}, ""},
		{"static directory", "GET", "/static/sub/", nil, nil, 404, []string{"static"}, ""},
		{"not found", "GET", "/nope", nil, nil, 404, nil, ""},
		{"method not allowed", "DELETE", "/healthz", nil, nil, 405, nil, ""},
		{"not ready", "GET", "/readyz", nil, nil, 503, nil, ""},
		{"clean path", "GET", "/a//b", nil, nil, 301, nil, "/a/b"},
	}
	for _, tc := range cases {
		// Not a subtest: the cases share the app and its record.
		r := newRequest(tc.method, tc.target, tc.body, tc.cookies)
		w := a.serve(r)
		if w.Code != tc.wantCode {
			t.Errorf("%s: status = %d, want %d", tc.name, w.Code, tc.wantCode)
		}
		if !slices.Equal(a.ran(), tc.wantRan) {
			t.Errorf("%s: handlers = %v, want %v", tc.name, a.ran(), tc.wantRan)
		}
		if got := w.Header().Get("Location"); got != tc.wantLoc {
			t.Errorf("%s: Location = %q, want %q", tc.name, got, tc.wantLoc)
		}
		a.checkResponse(t, r, w)
	}
}

func TestOnSite(t *testing.T) {
	t.Parallel()

	for loc, want := range map[string]bool{
		"/a?b=//evil.example":                  true,
		"sub/":                                 true,
		"https://" + allowedHost + "/":         true,
		"/?#%zz":                               true,
		"https://evil.example/":                false,
		"https://evil.example#@" + allowedHost: false,
		"//evil.example/":                      false,
		`/\evil.example`:                       false,
		"/\t/evil.example":                     false,
		"https:evil.example":                   false,
		"javascript:alert(1)":                  false,
		"https://x@" + allowedHost:             false,
	} {
		if got := onSite(loc); got != want {
			t.Errorf("onSite(%q) = %v, want %v", loc, got, want)
		}
	}
}
