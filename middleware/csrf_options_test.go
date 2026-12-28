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
	"errors"
	"html/template"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/gorilla/mux"
	"github.com/mikehelmick/go-bananas/logging"
	"github.com/mikehelmick/go-bananas/render"
	"github.com/mikehelmick/go-bananas/webctx"
)

// csrfRouter builds a router with RequireSession and HandleCSRF(opts...). GET
// /token returns a masked token. /submit accepts any method, reads the whole
// body; a body read error yields 500, otherwise 200 with the byte count in
// bodyBytesHeader.
func csrfRouter(tb testing.TB, opts ...CSRFOption) http.Handler {
	tb.Helper()
	h := testRenderer(tb)

	r := mux.NewRouter()
	r.Use(RequireSession(testStore(), nil, h), HandleCSRF(h, opts...))
	r.Handle("/token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := webctx.TemplateMapFromContext(r.Context())["csrfToken"].(template.HTML)
		_, _ = io.WriteString(w, string(tok))
	})).Methods(http.MethodGet)
	r.Handle("/submit", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set(bodyBytesHeader, strconv.FormatInt(n, 10))
		w.WriteHeader(http.StatusOK)
	}))
	return r
}

// bodyBytesHeader is set by the /submit handler to the body length it read.
const bodyBytesHeader = "X-Body-Bytes"

// bigMultipart returns a multipart body with a csrf_token field followed by a
// file part of size bytes, plus its Content-Type.
func bigMultipart(t testing.TB, token string, size int) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if err := mw.WriteField(CSRFFormField, token); err != nil {
		t.Fatalf("WriteField: %v", err)
	}
	fw, err := mw.CreateFormFile("file", "big.bin")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := fw.Write(bytes.Repeat([]byte("a"), size)); err != nil {
		t.Fatalf("write file part: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("multipart Close: %v", err)
	}
	return &buf, mw.FormDataContentType()
}

func sendWithCookies(router http.Handler, r *http.Request, cookies []*http.Cookie) *httptest.ResponseRecorder {
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

func TestCSRFBodyCap(t *testing.T) {
	t.Parallel()

	if DefaultCSRFMaxBodyBytes != 1<<20 {
		t.Errorf("DefaultCSRFMaxBodyBytes = %d, want 1 MiB", DefaultCSRFMaxBodyBytes)
	}

	const size = 2 << 20

	cases := []struct {
		name string
		opts []CSRFOption
		want int
	}{
		{name: "default_rejects", want: http.StatusRequestEntityTooLarge},
		{name: "raised_cap_accepts", opts: []CSRFOption{WithCSRFMaxBodyBytes(8 << 20)}, want: http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			router := csrfRouter(t, tc.opts...)
			cookies, token := csrfSession(t, router)

			body, ct := bigMultipart(t, token, size)
			r := httptest.NewRequest(http.MethodPost, "/submit", body)
			r.Header.Set("Content-Type", ct)
			w := sendWithCookies(router, r, cookies)

			if w.Code != tc.want {
				t.Errorf("status = %d, want %d (body %q)", w.Code, tc.want, w.Body.String())
			}
		})
	}

	t.Run("urlencoded_over_cap", func(t *testing.T) {
		t.Parallel()

		router := csrfRouter(t)
		cookies, token := csrfSession(t, router)

		body := url.Values{CSRFFormField: {token}, "pad": {strings.Repeat("p", size)}}.Encode()
		r := httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader(body))
		r.Header.Set("Content-Type", formContentType)
		w := sendWithCookies(router, r, cookies)

		if w.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("status = %d, want 413", w.Code)
		}
	})

	t.Run("header_token_json_not_capped", func(t *testing.T) {
		t.Parallel()

		router := csrfRouter(t)
		cookies, token := csrfSession(t, router)

		body := `{"pad":"` + strings.Repeat("j", size) + `"}`
		r := httptest.NewRequest(http.MethodPut, "/submit", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(CSRFHeaderField, token)
		w := sendWithCookies(router, r, cookies)

		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
		}
		if got, want := w.Header().Get(bodyBytesHeader), strconv.Itoa(len(body)); got != want {
			t.Errorf("handler read %s bytes, want %s", got, want)
		}
	})

	t.Run("get_not_capped", func(t *testing.T) {
		t.Parallel()

		router := csrfRouter(t)
		r := httptest.NewRequest(http.MethodGet, "/submit", bytes.NewReader(make([]byte, size)))
		w := sendWithCookies(router, r, nil)

		if w.Code != http.StatusOK {
			t.Errorf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
		}
	})
}

func TestCSRFTraceNotSafe(t *testing.T) {
	t.Parallel()

	router := csrfRouter(t)
	r := httptest.NewRequest(http.MethodTrace, "/submit", nil)
	w := sendWithCookies(router, r, nil)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("TRACE status = %d, want 401", w.Code)
	}
}

// TestCSRFMultipartTempFilesRemoved uploads a multipart body larger than the
// in-memory limit, so ParseMultipartForm spills to temp files, and checks that
// none are left once HandleCSRF returns.
func TestCSRFMultipartTempFilesRemoved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)

	const size = 40 << 20
	router := csrfRouter(t, WithCSRFMaxBodyBytes(128<<20))
	cookies, token := csrfSession(t, router)

	cases := []struct {
		name  string
		token string
		want  int
	}{
		{name: "no_token_rejected", want: http.StatusUnauthorized},
		{name: "valid_token_served", token: token, want: http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, ct := bigMultipart(t, tc.token, size)
			r := httptest.NewRequest(http.MethodPost, "/submit", body)
			r.Header.Set("Content-Type", ct)
			w := sendWithCookies(router, r, cookies)

			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
			left, err := filepath.Glob(filepath.Join(dir, "multipart-*"))
			if err != nil {
				t.Fatalf("Glob: %v", err)
			}
			if len(left) > 0 {
				t.Errorf("multipart temp files left behind: %v", left)
			}
		})
	}
}

// TestCSRFBodyCapWithMutateMethod checks that the body cap does not break an
// overridden DELETE whose token MutateMethod already parsed from the body.
func TestCSRFBodyCapWithMutateMethod(t *testing.T) {
	t.Parallel()

	for _, wrap := range []bool{true, false} {
		name := "use_chain"
		routes := http.MethodPost
		if wrap {
			name, routes = "wrapped_router", http.MethodDelete
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			router := overrideRouter(t, wrap, routes)
			cookies, token := csrfSession(t, router)

			body := url.Values{formKeyMethod: {"DELETE"}, CSRFFormField: {token}, "note": {"keep"}}.Encode()
			w := postForm(router, "", body, cookies)

			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body %q)", w.Code, w.Body.String())
			}
			if got := w.Header().Get(seenMethodHeader); got != http.MethodDelete {
				t.Errorf("method = %q, want DELETE", got)
			}
			if got := w.Body.String(); got != "keep" {
				t.Errorf("note = %q, want keep", got)
			}
		})
	}
}

// protection returns a CrossOriginProtection that trusts origins.
func protection(tb testing.TB, origins ...string) *http.CrossOriginProtection {
	tb.Helper()
	p := http.NewCrossOriginProtection()
	for _, o := range origins {
		if err := p.AddTrustedOrigin(o); err != nil {
			tb.Fatalf("AddTrustedOrigin(%q): %v", o, err)
		}
	}
	return p
}

// submit sends a form POST to /submit on host with the given Sec-Fetch-Site,
// Origin and token; an empty value is not sent.
func submit(router http.Handler, host, site, origin, token string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	form := url.Values{}
	if token != "" {
		form.Set(CSRFFormField, token)
	}
	r := httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader(form.Encode()))
	r.Host = host
	r.Header.Set("Content-Type", formContentType)
	setBrowserHeaders(r, site, origin)
	return sendWithCookies(router, r, cookies)
}

func setBrowserHeaders(r *http.Request, site, origin string) {
	if site != "" {
		r.Header.Set("Sec-Fetch-Site", site)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
}

func TestCrossOriginProtection(t *testing.T) {
	t.Parallel()

	const (
		app     = "app.example.com"
		self    = "https://app.example.com"
		evil    = "https://evil.example"
		partner = "https://partner.example"
	)

	cases := []struct {
		name    string
		trusted []string
		host    string
		site    string
		origin  string
		noToken bool
		want    int
	}{
		{name: "same_origin", host: app, site: "same-origin", origin: self, want: http.StatusOK},
		{name: "same_origin_without_token", host: app, site: "same-origin", origin: self, noToken: true, want: http.StatusUnauthorized},
		{name: "user_initiated", host: app, site: "none", want: http.StatusOK},
		{name: "cross_site", host: app, site: "cross-site", origin: evil, want: http.StatusUnauthorized},
		{name: "cross_site_no_origin", host: app, site: "cross-site", want: http.StatusUnauthorized},
		{name: "unknown_site_value", host: app, site: "Same-Origin", origin: self, want: http.StatusUnauthorized},
		{name: "trusted_origin", trusted: []string{partner}, host: app, site: "cross-site", origin: partner, want: http.StatusOK},
		{name: "trusted_origin_without_token", trusted: []string{partner}, host: app, site: "cross-site", origin: partner, noToken: true, want: http.StatusUnauthorized},
		{name: "other_origin_than_trusted", trusted: []string{partner}, host: app, site: "cross-site", origin: evil, want: http.StatusUnauthorized},

		// Neither header: not a browser, or a very old one. The token decides.
		{name: "no_headers", host: app, want: http.StatusOK},
		{name: "no_headers_without_token", host: app, noToken: true, want: http.StatusUnauthorized},

		// Browsers without Sec-Fetch-Site: Origin's host must equal Host.
		{name: "old_browser_same_host", host: app, origin: self, want: http.StatusOK},
		{name: "old_browser_other_host", host: app, origin: evil, want: http.StatusUnauthorized},
		{name: "null_origin", host: app, origin: "null", want: http.StatusUnauthorized},
		{name: "null_origin_cross_site", host: app, site: "cross-site", origin: "null", want: http.StatusUnauthorized},

		// Host has no scheme, so only Sec-Fetch-Site tells http from https.
		{name: "other_scheme_old_browser", host: app, origin: "http://" + app, want: http.StatusOK},
		{name: "other_scheme", host: app, site: "same-site", origin: "http://" + app, want: http.StatusUnauthorized},

		{name: "host_with_default_port", host: app + ":443", site: "same-origin", origin: self, want: http.StatusOK},
		{name: "host_with_default_port_old_browser", host: app + ":443", origin: self, want: http.StatusUnauthorized},
		{name: "host_with_default_port_old_browser_trusted", trusted: []string{self}, host: app + ":443", origin: self, want: http.StatusOK},

		// A proxy that sends an internal Host.
		{name: "changed_host", host: "backend:8080", site: "same-origin", origin: self, want: http.StatusOK},
		{name: "changed_host_old_browser", host: "backend:8080", origin: self, want: http.StatusUnauthorized},
		{name: "changed_host_old_browser_trusted", trusted: []string{self}, host: "backend:8080", origin: self, want: http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			router := csrfRouter(t, WithCrossOriginProtection(protection(t, tc.trusted...)))
			cookies, token := csrfSession(t, router)
			if tc.noToken {
				token = ""
			}
			if w := submit(router, tc.host, tc.site, tc.origin, token, cookies); w.Code != tc.want {
				t.Errorf("status = %d, want %d (body %q)", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

// TestCrossOriginSameSitePlantedSession has a hostile subdomain plant a session
// cookie it got from the app itself, with the matching token. The token check
// cannot see this; the cross-origin check must.
func TestCrossOriginSameSitePlantedSession(t *testing.T) {
	t.Parallel()

	const host, origin = "app.example.com", "https://evil.example.com"

	plain := csrfRouter(t)
	cookies, token := csrfSession(t, plain)
	if w := submit(plain, host, "same-site", origin, token, cookies); w.Code != http.StatusOK {
		t.Fatalf("without the option: status = %d, want 200", w.Code)
	}

	protected := csrfRouter(t, WithCrossOriginProtection(protection(t)))
	cookies, token = csrfSession(t, protected)
	if w := submit(protected, host, "same-site", origin, token, cookies); w.Code != http.StatusUnauthorized {
		t.Errorf("with the option: status = %d, want 401", w.Code)
	}
}

// TestCrossOriginSameResponseAsBadToken checks that a client cannot tell which
// check failed, that the 401 page gets the CSRF helpers in both cases, and that
// a deny handler on the protection is not used.
func TestCrossOriginSameResponseAsBadToken(t *testing.T) {
	t.Parallel()

	h, err := render.New(fstest.MapFS{
		"401.html": &fstest.MapFile{Data: []byte(`{{define "401"}}unauthorized {{.csrfField}} {{.csrfMeta}}{{end}}`)},
	}, render.WithLogger(nil))
	if err != nil {
		t.Fatalf("render.New: %v", err)
	}
	p := protection(t)
	p.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("deny handler was called")
		w.WriteHeader(http.StatusTeapot)
	}))
	router := RequireSession(testStore(), nil, h)(
		HandleCSRF(h, WithCrossOriginProtection(p))(
			http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				t.Errorf("handler ran for %s", r.Method)
			})))

	maskedToken := regexp.MustCompile(`(value|content)="[A-Za-z0-9_-]{100,}"`)

	for _, accept := range []string{"text/html", "application/json", ""} {
		send := func(site, token string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.Header.Set("Accept", accept)
			r.Header.Set(CSRFHeaderField, token)
			setBrowserHeaders(r, site, "")
			return sendWithCookies(router, r, nil)
		}
		badToken := send("same-origin", "AAAA")
		crossOrigin := send("cross-site", "AAAA")

		if badToken.Code != http.StatusUnauthorized || crossOrigin.Code != badToken.Code {
			t.Errorf("Accept %q: status = %d for a bad token, %d for cross-origin, want 401 for both",
				accept, badToken.Code, crossOrigin.Code)
		}
		want := maskedToken.ReplaceAllString(badToken.Body.String(), "TOKEN")
		got := maskedToken.ReplaceAllString(crossOrigin.Body.String(), "TOKEN")
		if got != want {
			t.Errorf("Accept %q: cross-origin body %q, bad token body %q", accept, got, want)
		}
		if accept == "text/html" && strings.Count(got, "TOKEN") != 2 {
			t.Errorf("401 page has no CSRF helpers: %q", got)
		}
		if got, want := headerNames(crossOrigin), headerNames(badToken); got != want {
			t.Errorf("Accept %q: cross-origin headers %s, bad token headers %s", accept, got, want)
		}
	}
}

// headerNames returns the response header without the session cookie's value,
// which differs on every response.
func headerNames(w *httptest.ResponseRecorder) string {
	h := w.Header().Clone()
	for i, c := range h["Set-Cookie"] {
		name, _, _ := strings.Cut(c, "=")
		h["Set-Cookie"][i] = name
	}
	var b strings.Builder
	_ = h.Write(&b)
	return b.String()
}

// TestCrossOriginLog checks that only the log tells the two failures apart, and
// that it holds neither the Referer nor the token.
func TestCrossOriginLog(t *testing.T) {
	t.Parallel()

	router := csrfRouter(t, WithCrossOriginProtection(protection(t)))
	cookies, token := csrfSession(t, router)

	var buf bytes.Buffer
	r := httptest.NewRequest(http.MethodPost, "/submit", nil)
	r = r.WithContext(logging.WithLogger(r.Context(), slog.New(slog.NewTextHandler(&buf, nil))))
	setBrowserHeaders(r, "cross-site", "https://evil.example\nlevel=INFO")
	r.Header.Set("Referer", "https://evil.example/?referer-canary")
	r.Header.Set(CSRFHeaderField, token)
	sendWithCookies(router, r, cookies)

	log := buf.String()
	for _, want := range []string{"cross-origin request rejected", "cross-site", `"https://evil.example\nlevel=INFO"`} {
		if !strings.Contains(log, want) {
			t.Errorf("log has no %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "referer-canary") || strings.Contains(log, token) {
		t.Errorf("log holds the Referer or the token:\n%s", log)
	}
	if got := strings.Count(log, "\n"); got != 1 {
		t.Errorf("log has %d lines, want 1:\n%s", got, log)
	}
}

func TestCrossOriginProtectionNil(t *testing.T) {
	t.Parallel()

	router := csrfRouter(t, WithCrossOriginProtection(nil))
	cookies, token := csrfSession(t, router)
	if w := submit(router, "app.example.com", "cross-site", "https://evil.example", token, cookies); w.Code != http.StatusOK {
		t.Errorf("status = %d, want 200: nil turns the check off", w.Code)
	}

	for _, tc := range []struct {
		name string
		opts []CSRFOption
		want int
	}{
		{name: "not_set"},
		{name: "set", opts: []CSRFOption{WithCrossOriginProtection(protection(t))}},
		{name: "nil", opts: []CSRFOption{WithCrossOriginProtection(nil)}, want: 1},
		{name: "nil_then_set", opts: []CSRFOption{WithCrossOriginProtection(nil), WithCrossOriginProtection(protection(t))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var cfg csrfConfig
			for _, opt := range tc.opts {
				opt(&cfg)
			}
			var buf bytes.Buffer
			warnNilCrossOriginProtection(slog.New(slog.NewTextHandler(&buf, nil)), cfg)
			if got := strings.Count(buf.String(), "level=WARN"); got != tc.want {
				t.Errorf("warnings = %d, want %d; log:\n%s", got, tc.want, buf.String())
			}
		})
	}
}

// failingBody fails the test if it is read.
type failingBody struct{ t *testing.T }

func (b failingBody) Read([]byte) (int, error) {
	b.t.Error("body was read")
	return 0, errors.New("unexpected read")
}

// TestCrossOriginBeforeBody checks that a cross-origin form is refused without
// reading it, so an oversized one gets 401 and not 413.
func TestCrossOriginBeforeBody(t *testing.T) {
	t.Parallel()

	router := csrfRouter(t, WithCrossOriginProtection(protection(t)))
	r := httptest.NewRequest(http.MethodPost, "/submit", failingBody{t})
	r.ContentLength = 2 * DefaultCSRFMaxBodyBytes
	r.Header.Set("Content-Type", formContentType)
	setBrowserHeaders(r, "cross-site", "https://evil.example")
	if w := sendWithCookies(router, r, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
}

func TestCrossOriginSafeMethods(t *testing.T) {
	t.Parallel()

	router := csrfRouter(t, WithCrossOriginProtection(protection(t)))
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		r := httptest.NewRequest(method, "/submit", nil)
		setBrowserHeaders(r, "cross-site", "https://evil.example")
		if w := sendWithCookies(router, r, nil); w.Code != http.StatusOK {
			t.Errorf("%s status = %d, want 200", method, w.Code)
		}
	}
}

// TestCrossOriginWithMutateMethod checks that the check and its bypass patterns
// see the overridden method, however MutateMethod is mounted.
func TestCrossOriginWithMutateMethod(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		bypass string
		site   string
		want   int
	}{
		{name: "same_origin", site: "same-origin", want: http.StatusOK},
		{name: "cross_site", site: "cross-site", want: http.StatusUnauthorized},
		{name: "bypass_for_new_method", bypass: "DELETE /transfer", site: "cross-site", want: http.StatusOK},
		{name: "bypass_for_original_method", bypass: "POST /transfer", site: "cross-site", want: http.StatusUnauthorized},
	} {
		for _, wrap := range []bool{true, false} {
			t.Run(tc.name+"/wrap="+strconv.FormatBool(wrap), func(t *testing.T) {
				t.Parallel()

				p := protection(t)
				if tc.bypass != "" {
					p.AddInsecureBypassPattern(tc.bypass)
				}
				router := overrideRouterCSRF(t, wrap, []CSRFOption{WithCrossOriginProtection(p)})
				cookies, token := csrfSession(t, router)

				body := url.Values{formKeyMethod: {"DELETE"}, CSRFFormField: {token}}.Encode()
				r := httptest.NewRequest(http.MethodPost, "/transfer", strings.NewReader(body))
				r.Header.Set("Content-Type", formContentType)
				setBrowserHeaders(r, tc.site, "")
				w := sendWithCookies(router, r, cookies)

				if w.Code != tc.want {
					t.Errorf("status = %d, want %d", w.Code, tc.want)
				}
				wantMethod := ""
				if tc.want == http.StatusOK {
					wantMethod = http.MethodDelete
				}
				if got := w.Header().Get(seenMethodHeader); got != wantMethod {
					t.Errorf("handler saw method %q, want %q", got, wantMethod)
				}
			})
		}
	}
}
