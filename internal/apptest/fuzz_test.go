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
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/securecookie"
	"github.com/gorilla/sessions"
	"github.com/mikehelmick/go-bananas/middleware"
	sess "github.com/mikehelmick/go-bananas/session"
)

// maxInput is the longest input that a target takes.
const maxInput = 64 << 10

// tokenMark stands for the session's CSRF token in the headers, query and body
// of a raw request. The real token is random, so no input can contain it.
const tokenMark = "CSRF_TOKEN"

// rawRequest returns a raw request with a body of the right length.
func rawRequest(method, target, headers, body string) string {
	if body != "" {
		headers += fmt.Sprintf("Content-Length: %d\r\n", len(body))
	}
	return method + " " + target + " HTTP/1.1\r\nHost: " + allowedHost + "\r\n" + headers + "\r\n" + body
}

func rawSeeds() []string {
	const (
		html      = "Accept: text/html\r\n"
		form      = html + "Content-Type: " + formType + "\r\n"
		multipart = html + "Content-Type: multipart/form-data; boundary=x\r\n"
		header    = "X-CSRF-Token: " + tokenMark + "\r\n"
		field     = "csrf_token=" + tokenMark
	)
	part := func(name, value string) string {
		return "--x\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
	}
	escaped := url.QueryEscape(canary)

	return []string{
		// Every route, and /state with every method.
		rawRequest("GET", "/?q="+escaped, html, ""),
		rawRequest("HEAD", "/", html, ""),
		rawRequest("GET", "/?q="+strings.Repeat("z", 2000)+escaped, html+"Accept-Encoding: gzip\r\n", ""),
		rawRequest("GET", "/private", html, ""),
		rawRequest("GET", "/private", "Accept: application/json\r\n", ""),
		rawRequest("GET", "/healthz", "", ""),
		rawRequest("GET", "/readyz", "", ""),
		rawRequest("GET", "/nope"+canary[:5], html, ""),
		rawRequest("POST", "/form", form, field+"&name="+escaped+"&count=1&tags=a&tags=b&address.city=c"),
		rawRequest("POST", "/form", form, field+"&name=&email="+escaped+"&note="+escaped),
		rawRequest("POST", "/form", multipart, part("csrf_token", tokenMark)+part("name", canary)+"--x--\r\n"),
		rawRequest("POST", "/login", form, field+"&user=bob"),
		rawRequest("POST", "/logout", form, field),
		rawRequest("POST", "/draft", form, field+"&text="+escaped),
		rawRequest("GET", "/state", header, ""),
		rawRequest("HEAD", "/state", header, ""),
		rawRequest("OPTIONS", "/state", header, ""),
		rawRequest("POST", "/state", header, ""),
		rawRequest("PUT", "/state", header, ""),
		rawRequest("PATCH", "/state", header, ""),
		rawRequest("DELETE", "/state", header, ""),

		// Tokens that must not count.
		rawRequest("POST", "/state", form, ""),
		rawRequest("POST", "/state?"+field, form, "a=b"),
		rawRequest("POST", "/state", "X-Csrf-Token: AAAA\r\n", ""),
		rawRequest("POST", "/state", "Cookie: csrf_token="+tokenMark+"\r\n", ""),
		rawRequest("TRACE", "/state", "", ""),
		rawRequest("get", "/state", "", ""),
		rawRequest("POST", "/state", form, "_method=GET"),
		rawRequest("POST", "/state", form+"X-HTTP-Method-Override: GET\r\n", "_method=DELETE"),

		// Overrides, and a chunked body.
		rawRequest("POST", "/state", form, field+"&_method=DELETE"),
		rawRequest("POST", "/state", form, field+"&_method=put&_method=GET"),
		rawRequest("POST", "/state", form+"Transfer-Encoding: chunked\r\n", "") + "15\r\ncsrf_token=" + tokenMark + "\r\n0\r\n\r\n",

		// Redirects.
		rawRequest("GET", "/back", "Referer: https://"+allowedHost+"/private?a=b\r\n", ""),
		rawRequest("GET", "/back", "Referer: https://evil.example/\r\n", ""),
		rawRequest("GET", "/back", "Referer: https://evil@"+allowedHost+"/\r\n", ""),
		rawRequest("GET", "/back", "Referer: //evil.example\r\nReferer: javascript:alert(1)\r\n", ""),
		rawRequest("GET", "//evil.example/%2e%2e", "", ""),
		rawRequest("GET", `/\evil.example//`, "", ""),
		rawRequest("GET", "http://"+allowedHost+"/back", "", ""),
		rawRequest("GET", "http://evil.example/a//b", "", ""),
		rawRequest("GET", "/?#%zz", "", ""),
		rawRequest("CONNECT", "evil.example:443", "", ""),
		"CONNECT user@ HTTP/1.0\r\n\r\n",
		rawRequest("OPTIONS", "*", "", ""),

		// Hosts and proxy headers.
		"GET / HTTP/1.1\r\nHost: evil.example\r\nX-Forwarded-Host: " + allowedHost + "\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: APP.example.com\r\nX-Forwarded-Host: evil.example\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: " + allowedHost + ":443\r\nHost: evil.example\r\n\r\n",
		"GET / HTTP/1.0\r\n\r\n",
		rawRequest("GET", "/", html+"X-Forwarded-Proto: https\r\nX-Forwarded-For: 127.0.0.1\r\nForwarded: proto=https\r\n", ""),
		rawRequest("GET", "/back", "X-Forwarded-Proto: https\r\nX-Forwarded-Proto: http\r\nReferer: http://"+allowedHost+"/\r\n", ""),
		rawRequest("GET", "/", "Cookie: "+mainCookie+"=x; "+draftCookie+"=y\r\nX-Cloud-Trace-Context: a/b\r\n", ""),

		// Static files.
		rawRequest("GET", "/static/app.css", "Accept-Encoding: gzip\r\n", ""),
		rawRequest("GET", "/static/app.css", "Range: bytes=0-9,20-29\r\n", ""),
		rawRequest("GET", "/static/app.css", "Range: bytes=-1\r\nIf-Range: x\r\n", ""),
		rawRequest("GET", "/static/", "", ""),
		rawRequest("GET", "/static/sub", "", ""),
		rawRequest("GET", "/static/../secret.txt", "", ""),
		rawRequest("GET", "/static/%2e%2e/secret.txt", "", ""),
		rawRequest("GET", "/static/%2e%2e%2fsecret.txt", "", ""),
		rawRequest("GET", `/static/..\secret.txt`, "", ""),
		rawRequest("GET", "/static/app.css%00", "", ""),
		rawRequest("GET", "/static/%ff", "", ""),
		rawRequest("GET", "/static-private/data.txt", "", ""),
	}
}

// parseRaw parses raw as a server would, and puts token where tokenMark is. It
// returns nil if a server would refuse the request before any handler runs.
// hasToken reports whether the token is in a place where it counts.
func parseRaw(raw []byte, token string) (r *http.Request, hasToken bool) {
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil || r.ProtoMajor != 1 || !validHeaders(r) {
		return nil, false
	}
	// The server answers this one itself.
	if r.Method == http.MethodOptions && r.RequestURI == "*" {
		return nil, false
	}

	for name, values := range r.Header {
		for i, v := range values {
			if strings.Contains(v, tokenMark) {
				values[i] = strings.ReplaceAll(v, tokenMark, token)
				hasToken = hasToken || name == http.CanonicalHeaderKey(middleware.CSRFHeaderField)
			}
		}
	}
	// Here it must not count: URLs end up in logs and in Referer.
	r.URL.RawQuery = strings.ReplaceAll(r.URL.RawQuery, tokenMark, token)
	body, bodyErr := io.ReadAll(r.Body)
	if bytes.Contains(body, []byte(tokenMark)) {
		body = bytes.ReplaceAll(body, []byte(tokenMark), []byte(token))
		hasToken = true
	}
	if bodyErr != nil {
		// A body that breaks off: the handler gets the same error.
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), errReader{bodyErr}))
		return r, hasToken
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if r.ContentLength > 0 {
		r.ContentLength = int64(len(body))
	}
	return r, hasToken
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// validHeaders makes the checks of net/http's server that http.ReadRequest
// leaves out.
func validHeaders(r *http.Request) bool {
	const (
		alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
		token = alnum + "!#$%&'*+-.^_`|~"
		host  = alnum + "!$%&()*+,-.:;=[']_~"
	)
	only := func(s, set string) bool { return strings.Trim(s, set) == "" }
	if !only(r.Host, host) {
		return false
	}
	for name, values := range r.Header {
		if name == "" || !only(name, token) {
			return false
		}
		for _, v := range values {
			if strings.ContainsFunc(v, func(c rune) bool { return (c < ' ' && c != '\t') || c == 0x7f }) {
				return false
			}
		}
	}
	return true
}

// FuzzRawRequest sends a raw HTTP/1 request to the app, over TLS and over plain
// HTTP, in a browser that is signed in or has no cookies. Besides the rules of
// checkResponse: only a signed-in browser with its token changes state, and
// only a signed-in browser sees the private page.
func FuzzRawRequest(f *testing.F) {
	a := newApp(f)

	var (
		cookies []*http.Cookie
		token   string
		signed  time.Time
	)
	check := func(tb testing.TB, raw []byte, loggedIn, secure bool) []string {
		// Sign in again before the session goes idle.
		if time.Since(signed) > idleTTL/2 {
			cookies, token = a.login(tb)
			signed = time.Now()
		}
		r, hasToken := parseRaw(raw, token)
		if r == nil {
			return nil
		}
		if secure {
			r.TLS = &tls.ConnectionState{}
		}
		if loggedIn {
			for _, c := range cookies {
				r.AddCookie(c)
			}
		}
		sent := *r // MutateMethod changes the method
		w := a.serve(r)
		a.checkResponse(tb, &sent, w)

		// An unsafe request needs the token for every page, even one that only
		// reads: its method may have been changed on the way.
		safe := sent.Method == http.MethodGet || sent.Method == http.MethodHead || sent.Method == http.MethodOptions
		for _, name := range a.ran() {
			switch {
			case name == "static":
			case safe && (name == "home" || name == "back" || name == "read"):
			case isPrivate(name):
				if !loggedIn {
					tb.Errorf("%q ran without a login", name)
				}
			case !loggedIn || !hasToken:
				tb.Errorf("%q ran for %s %q; signed in = %v, token = %v", name, sent.Method, sent.RequestURI, loggedIn, hasToken)
			}
		}
		return a.ran()
	}

	reached := make(map[string]bool)
	for _, raw := range rawSeeds() {
		for _, loggedIn := range []bool{false, true} {
			f.Add([]byte(raw), loggedIn)
			for _, name := range check(f, []byte(raw), loggedIn, true) {
				reached[name] = true
			}
		}
	}
	for _, want := range []string{
		"home", "static", "back", "read", "private:alice", "form", "login:bob", "logout", "draft",
		"state:POST", "state:PUT", "state:PATCH", "state:DELETE",
	} {
		if !reached[want] {
			f.Errorf("no seed reaches handler %q", want)
		}
	}

	f.Fuzz(func(t *testing.T, raw []byte, loggedIn bool) {
		if len(raw) > maxInput {
			t.Skip("input too long")
		}
		check(t, raw, loggedIn, true)
		check(t, raw, loggedIn, false)
	})
}

// Operations of FuzzSessionSequence. Each takes one argument byte: the lowest
// bit picks the browser, the rest is the operation's own argument.
const (
	opHome       = iota
	opPrivate    // open the private page
	opLogin      // with the browser's token
	opLogout     // with the browser's token
	opForm       // with the browser's token; leaves a flash message
	opDraft      // with the browser's token; sets the split-off value
	opState      // with the browser's token; the argument picks how
	opBadToken   // change state with a damaged token
	opNoToken    // change state without a token
	opOtherToken // change state with the other browser's token
	opDamage     // change one character of a cookie
	opCopy       // take a cookie of the other browser
	opSwap       // put one cookie's value under the other's name
	opDrop       // lose a cookie
	opRestore    // go back to the cookies of an earlier moment
	opAge        // let the session idle, for less or more than the limit
	opRotate     // sign new cookies with a new key, still accept the old ones
	opRetire     // stop accepting all keys but the newest
	opCount
)

const maxOps = 64

// issuedCookie is what the model knows about a cookie that the app has set.
type issuedCookie struct {
	key    int         // index of the key that it is encrypted with
	values map[any]any // decoded when it was set; never changed

	// For the main cookie: who is signed in, which token the session has (0 for
	// none yet), and whether the session has idled for too long.
	user  string
	token int
	idle  bool
}

// browser is a cookie jar and the last token that a page gave it.
type browser struct {
	cookies map[string]string
	history []map[string]string
	token   string
	tokenID int
}

// sequence runs operations against the app and predicts each result.
type sequence struct {
	tb       testing.TB
	app      *testApp
	browsers [2]browser
	// issued has every cookie the app set, by name and decoded value: changing
	// the unused bits at the end of base64 gives the same cookie.
	issued  map[string]*issuedCookie
	keys    int // number of keys made so far
	tokens  int // number of tokens made so far
	reached map[string]int
}

func newSequence(tb testing.TB, app *testApp, reached map[string]int) *sequence {
	app.keys = []int{0}
	s := &sequence{tb: tb, app: app, issued: make(map[string]*issuedCookie), keys: 1, reached: reached}
	for i := range s.browsers {
		s.browsers[i].cookies = make(map[string]string)
	}
	return s
}

func cookieID(name, value string) string {
	raw, err := base64.URLEncoding.DecodeString(value)
	if err != nil {
		return name + "=" + value
	}
	return name + "|" + string(raw)
}

// accepted returns the record of b's cookie called name if the app must accept
// it: the app issued it under that name, with a key that is still active.
func (s *sequence) accepted(b *browser, name string) *issuedCookie {
	c := s.issued[cookieID(name, b.cookies[name])]
	if c == nil || !slices.Contains(s.app.keys, c.key) {
		return nil
	}
	return c
}

// codec decodes cookies apart from the app's own codec.
func codec(key int) *securecookie.SecureCookie {
	k := cookieKey(key)
	return securecookie.New(k[32:], k[:32])
}

const bindingKey = "_gbs_binding"

// expectedSession returns the snapshot of the session that the handler must
// get, or false if the session must be new.
func (s *sequence) expectedSession(b *browser) (string, bool) {
	m := s.accepted(b, mainCookie)
	if m == nil {
		return "", false
	}
	values := maps.Clone(m.values)
	if d := s.accepted(b, draftCookie); d != nil && d.values[bindingKey] == values[bindingKey] {
		if v, ok := d.values[draftKey]; ok {
			values[draftKey] = v
		}
	}
	return snapshot(values), true
}

// do sends a request for b, checks the session that arrived and the handlers
// that ran, and stores the cookies. token is the ID of the valid token that the
// request carries, or 0. effect is the handler that runs if nothing stops the
// request.
func (s *sequence) do(b *browser, r *http.Request, token int, effect string) *httptest.ResponseRecorder {
	s.tb.Helper()

	for _, name := range []string{mainCookie, draftCookie} {
		if v, ok := b.cookies[name]; ok {
			r.AddCookie(&http.Cookie{Name: name, Value: v})
		}
	}
	wantSession, known := s.expectedSession(b)
	next := issuedCookie{key: s.app.keys[0]}
	var idle bool
	if m := s.accepted(b, mainCookie); m != nil {
		next.user, next.token, idle = m.user, m.token, m.idle
	}

	// Predict what runs, and the session after it.
	var want []string
	safe := r.Method == http.MethodGet
	switch {
	case idle:
		next.user, next.token = "", 0
	default:
		before := next.token
		if next.token == 0 {
			s.tokens++
			next.token = s.tokens
		}
		switch {
		case !safe && (token == 0 || token != before):
		case effect == "private" && next.user == "":
		case effect == "private":
			want = []string{"private:" + next.user}
		default:
			want = []string{effect}
			if user, ok := strings.CutPrefix(effect, "login:"); ok {
				next.user, next.token = user, 0
			} else if effect == "logout" {
				next.user, next.token = "", 0
			}
		}
	}

	sent := *r
	w := s.app.serve(r)
	s.app.checkResponse(s.tb, &sent, w)

	switch got := s.app.session; {
	case got == nil:
		s.tb.Fatal("the request did not reach the session")
	case got.isNew == known:
		s.tb.Errorf("new session = %v, but the cookie must be accepted = %v", got.isNew, known)
	case known && got.values != wantSession:
		s.tb.Errorf("session = %s\nissued: %s", got.values, wantSession)
	case !known && got.count != 1: // its creation time
		s.tb.Errorf("a new session has %d values: %s", got.count, got.values)
	}
	if !slices.Equal(s.app.ran(), want) {
		s.tb.Errorf("%s %s ran %v, want %v (idle = %v)", sent.Method, sent.URL.Path, s.app.ran(), want, idle)
	}
	for _, name := range s.app.ran() {
		s.reached[name]++
	}
	if idle {
		s.reached["idle"]++
	}
	if !safe && len(want) == 0 && !idle {
		s.reached["refused"]++
	}

	s.store(b, w.Result().Cookies(), next)
	return w
}

// store puts cookies in b's jar and records what they hold.
func (s *sequence) store(b *browser, cookies []*http.Cookie, main issuedCookie) {
	s.tb.Helper()

	b.history = append(b.history, maps.Clone(b.cookies))
	for _, c := range cookies {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
			continue
		}
		rec := issuedCookie{key: s.app.keys[0]}
		if c.Name == mainCookie {
			rec = main
		}
		if err := codec(rec.key).Decode(c.Name, c.Value, &rec.values); err != nil {
			s.tb.Fatalf("cookie %s is not encrypted with the newest key: %v", c.Name, err)
		}
		if user, _ := rec.values[userKey].(string); user != rec.user {
			s.tb.Errorf("the new %s cookie is for user %q, want %q", c.Name, user, rec.user)
		}
		s.issued[cookieID(c.Name, c.Value)] = &rec
		b.cookies[c.Name] = c.Value
	}
}

// post posts a form for b with a token.
func (s *sequence) post(b *browser, target string, form url.Values, token string, id int, effect string) {
	s.tb.Helper()

	if token != "" {
		form.Set(middleware.CSRFFormField, token)
	}
	s.do(b, newRequest(http.MethodPost, target, form, nil), id, effect)
}

// state sends a state-changing request in one of the ways that arg picks.
func (s *sequence) state(b *browser, arg int, token string, id int) {
	s.tb.Helper()

	methods := []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	method := methods[arg%len(methods)]
	switch arg / len(methods) % 3 {
	case 0: // the token in the header
		r := newRequest(method, "/state", nil, nil)
		if token != "" {
			r.Header.Set(middleware.CSRFHeaderField, token)
		}
		s.do(b, r, id, "state:"+method)
	case 1: // the token in the form, the method overridden
		s.post(b, "/state", url.Values{"_method": {method}}, token, id, "state:"+method)
	default: // the token in the form
		s.post(b, "/state", url.Values{}, token, id, "state:"+http.MethodPost)
	}
}

// step runs one operation.
func (s *sequence) step(op, arg byte) {
	s.tb.Helper()

	b, other := &s.browsers[arg&1], &s.browsers[1-arg&1]
	n := int(arg >> 1)
	names := []string{mainCookie, draftCookie}
	name := names[n%2]

	switch op % opCount {
	case opHome:
		w := s.do(b, newRequest(http.MethodGet, "/?q="+url.QueryEscape(canary), nil, nil), 0, "home")
		if token := pageToken(plainBody(s.tb, w)); token != "" {
			b.token = token
			b.tokenID = s.accepted(b, mainCookie).token
		}
	case opPrivate:
		s.do(b, newRequest(http.MethodGet, "/private", nil, nil), 0, "private")
	case opLogin:
		user := []string{"alice", "bob"}[n%2]
		s.post(b, "/login", url.Values{"user": {user}}, b.token, b.tokenID, "login:"+user)
	case opLogout:
		s.post(b, "/logout", url.Values{}, b.token, b.tokenID, "logout")
	case opForm:
		visitor := []string{"Ann", canary, "%s"}[n%3]
		s.post(b, "/form", url.Values{"name": {visitor}}, b.token, b.tokenID, "form")
	case opDraft:
		text := []string{"one", canary, strings.Repeat("x", maxDraft), ""}[n%4]
		s.post(b, "/draft", url.Values{"text": {text}}, b.token, b.tokenID, "draft")
	case opState:
		s.state(b, n, b.token, b.tokenID)
	case opBadToken:
		if b.token != "" {
			s.state(b, n, flip(b.token, n), 0)
		}
	case opNoToken:
		s.state(b, n, "", 0)
	case opOtherToken:
		s.state(b, n, other.token, other.tokenID)

	case opDamage:
		if v := b.cookies[name]; v != "" {
			b.cookies[name] = flip(v, n*37)
		}
	case opCopy:
		if v, ok := other.cookies[name]; ok {
			b.cookies[name] = v
		}
	case opSwap:
		if v, ok := b.cookies[name]; ok {
			b.cookies[names[1-n%2]] = v
		}
	case opDrop:
		delete(b.cookies, name)
	case opRestore:
		if len(b.history) > 0 {
			b.cookies = maps.Clone(b.history[n%len(b.history)])
		}
	case opAge:
		s.age(b, n%2 == 1)
	case opRotate:
		s.app.keys = slices.Insert(s.app.keys, 0, s.keys)
		s.keys++
	case opRetire:
		s.app.keys = s.app.keys[:1]
	}
}

// flip changes one character of a base64 string, other than the last one, whose
// low bits may not count.
func flip(s string, i int) string {
	b := []byte(s)
	i %= len(b) - 4
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	return string(b)
}

// age makes b's session look as if its last request was some time ago. The app
// reads the real clock, so the cookie is written again with an older time.
func (s *sequence) age(b *browser, tooLong bool) {
	s.tb.Helper()

	old := s.issued[cookieID(mainCookie, b.cookies[mainCookie])]
	if old == nil {
		return
	}
	rec := *old
	rec.idle = tooLong
	rec.values = maps.Clone(old.values)
	since := idleTTL - time.Minute
	if tooLong {
		since = idleTTL + time.Minute
	}
	sess.StoreLastActivity(&sessions.Session{Values: rec.values}, time.Now().Add(-since))
	value, err := codec(rec.key).Encode(mainCookie, rec.values)
	if err != nil {
		s.tb.Fatalf("age: %v", err)
	}
	s.issued[cookieID(mainCookie, value)] = &rec
	b.cookies[mainCookie] = value
}

// FuzzSessionSequence runs a list of operations in two browsers, next to a model
// of what each cookie and token is worth. For every request the model says which
// session must arrive and which handler must run, so the target fails both when
// the app accepts too much and when it accepts too little.
//
// An old cookie that is put back works again, also after logging out: cookie
// sessions can't be revoked one at a time, as the cookiestore package documents.
func FuzzSessionSequence(f *testing.F) {
	a := newApp(f)

	const second = 1 // the other browser
	arg := func(n, browser byte) byte { return n<<1 | browser }
	seeds := [][]byte{
		// Log in, look, log out, look again.
		{opHome, 0, opLogin, 0, opPrivate, 0, opHome, 0, opLogout, 0, opPrivate, 0},
		// An old cookie works again after logging out.
		{opHome, 0, opLogin, 0, opHome, 0, opLogout, 0, opRestore, arg(3, 0), opPrivate, 0},
		// One session's token in another.
		{opHome, 0, opHome, second, opState, 0, opOtherToken, 0, opOtherToken, second, opBadToken, 0, opNoToken, 0},
		// A token does not survive the login.
		{opHome, 0, opLogin, 0, opState, 0, opHome, 0, opState, 0},
		// Every way to change state.
		{
			opHome, 0, opState, arg(1, 0), opState, arg(2, 0), opState, arg(3, 0), opState, arg(4, 0),
			opState, arg(5, 0), opState, arg(6, 0), opState, arg(7, 0), opState, arg(8, 0),
		},
		// Flash messages, one of them unread when the next arrives.
		{opHome, 0, opForm, 0, opForm, arg(1, 0), opForm, arg(2, 0), opHome, 0, opHome, 0},
		// The split-off value: set, replace, remove; lost at login; not usable in
		// another session.
		{opHome, 0, opDraft, 0, opHome, 0, opDraft, arg(2, 0), opHome, 0, opDraft, arg(3, 0), opHome, 0},
		{opHome, 0, opDraft, arg(1, 0), opLogin, 0, opHome, 0, opRestore, arg(2, 0), opHome, 0},
		{opHome, 0, opDraft, 0, opHome, second, opCopy, arg(1, second), opHome, second, opCopy, second, opHome, second},
		// Damaged, swapped, copied and lost cookies.
		{opHome, 0, opLogin, 0, opDamage, 0, opPrivate, 0},
		{opHome, 0, opDraft, 0, opSwap, 0, opHome, 0, opSwap, arg(1, 0), opHome, 0},
		{opHome, 0, opLogin, 0, opHome, 0, opCopy, second, opPrivate, second, opOtherToken, second},
		{opHome, 0, opLogin, arg(1, 0), opDrop, 0, opPrivate, 0},
		// Idle for less, then for more, than the limit.
		{opHome, 0, opLogin, 0, opAge, 0, opPrivate, 0, opAge, arg(1, 0), opPrivate, 0, opPrivate, 0},
		{opHome, 0, opAge, arg(1, 0), opState, 0},
		// Key rotation: a cookie that is used moves to the new key, one that is
		// not ends with the old key.
		{
			opHome, 0, opLogin, 0, opHome, second, opLogin, second, opRotate, 0,
			opPrivate, 0, opRetire, 0, opPrivate, 0, opPrivate, second,
		},
	}

	reached := make(map[string]int)
	run := func(tb testing.TB, ops []byte) {
		s := newSequence(tb, a, reached)
		for i := 0; i+1 < len(ops) && i < 2*maxOps && !tb.Failed(); i += 2 {
			s.step(ops[i], ops[i+1])
		}
	}
	for _, ops := range seeds {
		f.Add(ops)
		run(f, ops)
	}
	for _, want := range []string{
		"home", "private:alice", "login:alice", "login:bob", "logout", "form", "draft",
		"state:POST", "state:PUT", "state:PATCH", "state:DELETE", "refused", "idle",
	} {
		if reached[want] == 0 {
			f.Errorf("no seed reaches %q", want)
		}
	}

	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > maxInput {
			t.Skip("input too long")
		}
		run(t, ops)
	})
}
