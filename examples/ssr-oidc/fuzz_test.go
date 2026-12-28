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

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/sessions"
	"github.com/mikehelmick/go-bananas/cookiestore"
	"github.com/mikehelmick/go-bananas/logging"
	"github.com/mikehelmick/go-bananas/middleware"
	gbsession "github.com/mikehelmick/go-bananas/session"
	"golang.org/x/oauth2"
)

// FuzzCallbackState drives the OIDC callback with an arbitrary state and code
// after a real /login. Any state other than the one the app issued must be
// rejected with 400 before the code is exchanged, and the flow state must be
// gone from the saved session afterwards.
func FuzzCallbackState(f *testing.F) {
	f.Add("", "")
	f.Add("wrong", "code")
	f.Add("state with spaces & = ?", "\x00")
	f.Add("\xff\xfe", "%zz")
	f.Add("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "")

	idp := newFakeIDP(f, nil)
	a, srv := newOIDCTestApp(f, idp)

	f.Fuzz(func(t *testing.T, state, code string) {
		client := noFollowClient(nil)
		if state == startLogin(t, srv, client).Query().Get("state") {
			t.Skip("fuzzer guessed the issued state")
		}

		resp, err := client.Get(srv.URL + "/auth/callback?" +
			url.Values{"state": {state}, "code": {code}}.Encode())
		if err != nil {
			t.Fatalf("GET /auth/callback: %v", err)
		}
		_, _ = readClose(resp)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("callback with state %q = %d, want 400", state, resp.StatusCode)
		}
		if n := idp.tokenHits.Load(); n != 0 {
			t.Errorf("token endpoint hit %d times, want 0", n)
		}
		vals := sessionValues(t, a, srv, client)
		for _, k := range flowKeys {
			if _, ok := vals[k]; ok {
				t.Errorf("after a failed callback the session still has %q", k)
			}
		}
	})
}

const (
	// maxFuzzInput is the largest input FuzzOIDCSequence looks at.
	maxFuzzInput = 64 << 10

	// maxFuzzOps is the most operations one input runs.
	maxFuzzOps = 32

	fuzzOrigin       = "https://app.example.com"
	fuzzCallbackURL  = fuzzOrigin + "/auth/callback"
	fuzzClientSecret = "test-secret"
	fuzzAdminEmail   = "kim@example.com"

	// fuzzMarkup is part of some display names. It must never reach a page
	// unescaped.
	fuzzMarkup = "<script>alert"

	// Token times are far from the present, so that no result depends on when
	// the test runs.
	fuzzTimePast   = 946684800  // 2000-01-01
	fuzzTimeFuture = 4102444800 // 2100-01-01
)

// fuzzAttackerKey is a key that the provider does not publish.
var fuzzAttackerKey = sync.OnceValue(func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(fmt.Sprintf("rsa.GenerateKey: %v", err))
	}
	return key
})

// fuzzToken is an ID token being built. A tokenVariant changes it.
type fuzzToken struct {
	header map[string]any
	claims map[string]any
	key    *rsa.PrivateKey
	hash   crypto.Hash
	macKey []byte                      // sign with HMAC-SHA256 instead of RSA
	edit   func(parts []string) string // changes the finished token
	reply  func(m map[string]any)      // changes the token endpoint's reply
}

// tokenVariant is one change to a good ID token.
type tokenVariant struct {
	name  string
	valid bool // whether the app must accept the result
	apply func(x *oidcRun, t *fuzzToken)
}

func claimVariant(name string, valid bool, key string, value any) tokenVariant {
	return tokenVariant{name, valid, func(_ *oidcRun, t *fuzzToken) { t.claims[key] = value }}
}

func withoutClaim(name string, valid bool, key string) tokenVariant {
	return tokenVariant{name, valid, func(_ *oidcRun, t *fuzzToken) { delete(t.claims, key) }}
}

func headerVariant(name string, valid bool, key string, value any) tokenVariant {
	return tokenVariant{name, valid, func(_ *oidcRun, t *fuzzToken) { t.header[key] = value }}
}

// unsigned returns a variant with the given alg and an empty signature.
func unsigned(alg string) tokenVariant {
	return tokenVariant{"unsigned, alg " + alg, false, func(_ *oidcRun, t *fuzzToken) {
		t.header["alg"] = alg
		t.edit = func(p []string) string { return p[0] + "." + p[1] + "." }
	}}
}

// hmacWithPublicKey returns a variant signed with HMAC, keyed with an encoding
// of the provider's public key, which everybody knows.
func hmacWithPublicKey(name string, encode func(*rsa.PublicKey) []byte) tokenVariant {
	return tokenVariant{"HS256 with the public key as " + name, false, func(x *oidcRun, t *fuzzToken) {
		t.header["alg"] = "HS256"
		t.macKey = encode(&x.idp.key.PublicKey)
	}}
}

func derPublicKey(k *rsa.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		panic(err)
	}
	return der
}

// tokenVariants are the ID tokens the provider can issue. The first must be the
// unchanged one. Saved inputs refer to these by position, so add new ones at the
// end.
var tokenVariants = []tokenVariant{
	{"good", true, func(*oidcRun, *fuzzToken) {}},

	// Issuer and audience.
	claimVariant("wrong issuer", false, "iss", "https://idp.attacker.example"),
	{"issuer with a slash", false, func(x *oidcRun, t *fuzzToken) { t.claims["iss"] = x.idp.srv.URL + "/" }},
	withoutClaim("no issuer", false, "iss"),
	claimVariant("issuer type", false, "iss", 1),
	claimVariant("wrong audience", false, "aud", "other-client"),
	claimVariant("audience with a suffix", false, "aud", fakeClientID+"-2"),
	claimVariant("wrong audience list", false, "aud", []string{"a", "b"}),
	claimVariant("empty audience list", false, "aud", []string{}),
	withoutClaim("no audience", false, "aud"),
	claimVariant("audience type", false, "aud", map[string]any{fakeClientID: true}),
	claimVariant("audience list", true, "aud", []string{fakeClientID}),

	// Nonce.
	claimVariant("wrong nonce", false, "nonce", "not-the-issued-nonce"),
	claimVariant("empty nonce", false, "nonce", ""),
	claimVariant("null nonce", false, "nonce", nil),
	withoutClaim("no nonce", false, "nonce"),
	claimVariant("nonce type", false, "nonce", []string{"a"}),

	// Times.
	claimVariant("expired", false, "exp", fuzzTimePast),
	claimVariant("negative expiry", false, "exp", -1),
	withoutClaim("no expiry", false, "exp"),
	claimVariant("null expiry", false, "exp", nil),
	claimVariant("expiry type", false, "exp", "soon"),
	claimVariant("not valid yet", false, "nbf", fuzzTimeFuture),
	claimVariant("valid since long ago", true, "nbf", fuzzTimePast),

	// Algorithm and signature.
	unsigned("none"),
	unsigned("None"),
	unsigned(""),
	unsigned("RS256"),
	headerVariant("alg none with a signature", false, "alg", "none"),
	hmacWithPublicKey("DER", derPublicKey),
	hmacWithPublicKey("PEM", func(k *rsa.PublicKey) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: derPublicKey(k)})
	}),
	hmacWithPublicKey("modulus", func(k *rsa.PublicKey) []byte { return k.N.Bytes() }),
	headerVariant("ES256 header", false, "alg", "ES256"),
	{"RS384, which the provider does not announce", false, func(_ *oidcRun, t *fuzzToken) {
		t.header["alg"] = "RS384"
		t.hash = crypto.SHA384
	}},
	{"another key", false, func(_ *oidcRun, t *fuzzToken) { t.key = fuzzAttackerKey() }},
	{"another key in the header", false, func(_ *oidcRun, t *fuzzToken) {
		t.key = fuzzAttackerKey()
		delete(t.header, "kid")
		t.header["jwk"] = map[string]any{
			"kty": "RSA",
			"n":   base64.RawURLEncoding.EncodeToString(t.key.N.Bytes()),
			"e":   "AQAB",
		}
	}},
	headerVariant("unknown key ID", false, "kid", "k2"),
	headerVariant("unknown critical header", false, "crit", []string{"x"}),
	{"flipped signature bit", false, func(_ *oidcRun, t *fuzzToken) {
		t.edit = func(p []string) string {
			sig, _ := base64.RawURLEncoding.DecodeString(p[2])
			sig[len(sig)/2] ^= 1
			return p[0] + "." + p[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
		}
	}},
	{"claims changed after signing", false, func(_ *oidcRun, t *fuzzToken) {
		t.edit = func(p []string) string {
			claims, _ := base64.RawURLEncoding.DecodeString(p[1])
			claims = bytes.Replace(claims, []byte(`"user-1"`), []byte(`"user-2"`), 1)
			return p[0] + "." + base64.RawURLEncoding.EncodeToString(claims) + "." + p[2]
		}
	}},

	// The token endpoint's reply.
	{"no ID token", false, func(_ *oidcRun, t *fuzzToken) {
		t.reply = func(m map[string]any) { delete(m, "id_token") }
	}},
	{"ID token type", false, func(_ *oidcRun, t *fuzzToken) {
		t.reply = func(m map[string]any) { m["id_token"] = []any{m["id_token"]} }
	}},
	{"garbage ID token", false, func(_ *oidcRun, t *fuzzToken) {
		t.edit = func([]string) string { return "a.b.c" }
	}},
	{"no access token", false, func(_ *oidcRun, t *fuzzToken) {
		t.reply = func(m map[string]any) { delete(m, "access_token") }
	}},

	// Claims about the user. The subject is required (OpenID Connect Core,
	// section 2); without one, all such users would share an identity.
	withoutClaim("no subject", false, "sub"),
	claimVariant("empty subject", false, "sub", ""),
	claimVariant("null subject", false, "sub", nil),
	claimVariant("subject type", false, "sub", 1),
	claimVariant("email type", false, "email", 1),
	claimVariant("name type", false, "name", map[string]any{"a": 1}),
	withoutClaim("no email", true, "email"),
	withoutClaim("no name", true, "name"),
	claimVariant("unknown claim", true, "groups", []any{1, "a", nil}),

	// A user picks their own name, and a session cookie holds about 4 KB.
	claimVariant("name too long for a cookie", false, "name", strings.Repeat("a", 5000)),
	claimVariant("longest name", true, "name", strings.Repeat("a", 320)),
}

// The claims a token gets on top of its variant.
var (
	fuzzNames = []string{
		"Ada Lovelace", fuzzMarkup + `(1)</script>`, `"'&`, "%s%d%!", "\r\nSet-Cookie: a=b", "", "\u202e\x00",
	}
	// Only the first two are the administrator's address. In the last two,
	// Unicode lower-casing turns a Kelvin sign into k and a dotted I into i.
	fuzzEmails = []string{
		fuzzAdminEmail, "KIM@Example.com", "other@example.com", "", " " + fuzzAdminEmail,
		"\u212aim@example.com", "k\u0130m@example.com",
	}
	fuzzVerified = []any{true, false, nil, "true", 1, []any{true}}
)

// oidcFlow is one /login that the app started.
type oidcFlow struct {
	state, nonce, challenge string
	logins                  int // sign-ins in browsers that restored no cookie
}

// oidcGrant is a code that the provider issued for a flow.
type oidcGrant struct {
	flow *oidcFlow
	code string
	used bool

	// index says which part of the claims input describes the ID token.
	index int
}

// browserState is what the app must believe about a browser that holds cookie.
type browserState struct {
	cookie  string
	pending *oidcFlow
	user    *User
}

type fuzzBrowser struct {
	browserState
	saved    []browserState // earlier states, which restore can bring back
	restored bool
	last     url.Values // the last callback query
}

// oidcRun is one sequence of operations. It plays the browsers and the identity
// provider, and tracks what the app is expected to do.
type oidcRun struct {
	tb      testing.TB
	a       *app
	handler http.Handler
	idp     *fakeIDP

	claims   []byte
	overlay  map[string]any // set if the claims input is a JSON object
	browsers [2]*fuzzBrowser
	flows    []*oidcFlow
	grants   []*oidcGrant

	// lenient turns off the provider's PKCE check, as some providers have none.
	// The nonce must then stop a code from another flow.
	lenient bool

	logs      bytes.Buffer
	secrets   []string // must never be in a response or log
	tokenHits int
	issued    map[string]any // claims of the last ID token
	valid     bool           // whether the last ID token's variant is valid
	logins    int
}

// RoundTrip is the provider's token endpoint.
func (x *oidcRun) RoundTrip(r *http.Request) (*http.Response, error) {
	x.tokenHits++
	reply := func(code int, v any) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
		return w.Result(), nil
	}
	if r.URL.String() != x.idp.srv.URL+"/token" {
		x.tb.Errorf("the app called %s, which is not the token endpoint", r.URL)
		return reply(http.StatusNotFound, nil)
	}
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	_ = r.Body.Close()

	id, secret, _ := r.BasicAuth()
	if id == "" {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	i := slices.IndexFunc(x.grants, func(g *oidcGrant) bool { return g.code == r.PostForm.Get("code") })
	if i < 0 || x.grants[i].used || id != fakeClientID || secret != fuzzClientSecret ||
		r.PostForm.Get("redirect_uri") != fuzzCallbackURL {
		return reply(http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
	}
	g := x.grants[i]
	g.used = true

	verifier := r.PostForm.Get("code_verifier")
	x.secrets = append(x.secrets, verifier)
	sum := sha256.Sum256([]byte(verifier))
	if !x.lenient && base64.RawURLEncoding.EncodeToString(sum[:]) != g.flow.challenge {
		return reply(http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
	}
	return reply(http.StatusOK, x.issue(g))
}

// issue returns the token endpoint's reply for g. The claims input describes the
// ID token: either a JSON object that is laid over the claims, or two bytes for
// each grant, which are the variant and the user.
func (x *oidcRun) issue(g *oidcGrant) map[string]any {
	recipe := func(i int) int {
		if i = g.index*2 + i; x.overlay == nil && i < len(x.claims) {
			return int(x.claims[i])
		}
		return 0
	}
	user := recipe(1)
	t := &fuzzToken{
		header: map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"},
		claims: map[string]any{
			"iss":            x.idp.srv.URL,
			"sub":            "user-1",
			"aud":            fakeClientID,
			"iat":            fuzzTimePast,
			"exp":            fuzzTimeFuture,
			"nonce":          g.flow.nonce,
			"name":           fuzzNames[user%len(fuzzNames)],
			"email":          fuzzEmails[user/len(fuzzNames)%len(fuzzEmails)],
			"email_verified": fuzzVerified[user/len(fuzzNames)/len(fuzzEmails)%len(fuzzVerified)],
		},
		key:  x.idp.key,
		hash: crypto.SHA256,
	}
	if user >= len(fuzzNames)*len(fuzzEmails)*len(fuzzVerified) {
		delete(t.claims, "email_verified")
	}
	variant := tokenVariants[recipe(0)%len(tokenVariants)]
	variant.apply(x, t)
	x.valid = variant.valid
	maps.Copy(t.claims, x.overlay)

	b64 := base64.RawURLEncoding.EncodeToString
	header, err := json.Marshal(t.header)
	if err != nil {
		x.tb.Fatal(err)
	}
	payload, err := json.Marshal(t.claims)
	if err != nil {
		x.tb.Fatal(err)
	}
	// Read the claims back, to compare with what the app gets.
	x.issued = nil
	if err := json.Unmarshal(payload, &x.issued); err != nil {
		x.tb.Fatal(err)
	}

	input := b64(header) + "." + b64(payload)
	var sig []byte
	if t.macKey != nil {
		m := hmac.New(sha256.New, t.macKey)
		m.Write([]byte(input))
		sig = m.Sum(nil)
	} else {
		h := t.hash.New()
		h.Write([]byte(input))
		if sig, err = rsa.SignPKCS1v15(nil, t.key, t.hash, h.Sum(nil)); err != nil {
			x.tb.Fatal(err)
		}
	}
	parts := []string{b64(header), b64(payload), b64(sig)}
	raw := strings.Join(parts, ".")
	if t.edit != nil {
		raw = t.edit(parts)
	}
	if len(raw) > 100 {
		x.secrets = append(x.secrets, raw)
	}
	m := map[string]any{
		"access_token": "access-" + rand.Text(),
		"token_type":   "Bearer",
		"id_token":     raw,
	}
	x.secrets = append(x.secrets, m["access_token"].(string))
	if t.reply != nil {
		t.reply(m)
	}
	return m
}

// expectedUser returns the user that the last ID token describes, or nil if the
// app must refuse it for a flow with this nonce. With a JSON overlay the app may
// refuse more, so there mayRefuse is true.
func (x *oidcRun) expectedUser(nonce string) (user *User, mayRefuse bool) {
	c := x.issued
	if !x.valid || c["nonce"] != nonce {
		return nil, false
	}
	if x.overlay != nil {
		audience, _ := c["aud"].([]any)
		// Some libraries accept a number in a string.
		exp, err := strconv.ParseFloat(fmt.Sprint(c["exp"]), 64)
		if c["iss"] != x.idp.srv.URL ||
			(c["aud"] != fakeClientID && !slices.Contains(audience, any(fakeClientID))) ||
			err != nil || exp <= fuzzTimePast {
			return nil, false
		}
	}
	u := &User{EmailVerified: c["email_verified"] == true}
	u.Subject, _ = c["sub"].(string)
	u.Email, _ = c["email"].(string)
	u.Name, _ = c["name"].(string)
	if u.Subject == "" {
		return nil, false
	}
	return u, x.overlay != nil
}

// serve sends a request from b to the app, stores the session cookie of the
// response, and checks that nothing secret is in the response or log.
func (x *oidcRun) serve(b *fuzzBrowser, method, target string, header http.Header) *httptest.ResponseRecorder {
	x.tb.Helper()

	r := httptest.NewRequest(method, fuzzOrigin+target, nil)
	for k, v := range header {
		r.Header.Set(k, v[0])
	}
	r.Header.Set("Accept", "text/html")
	if b.cookie != "" {
		r.AddCookie(&http.Cookie{Name: "go-bananas-session", Value: b.cookie})
	}
	ctx := logging.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&x.logs, nil)))
	ctx = context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Transport: x})

	w := httptest.NewRecorder()
	x.handler.ServeHTTP(w, r.WithContext(ctx))
	for _, c := range w.Result().Cookies() {
		if c.Name == "go-bananas-session" {
			b.cookie = c.Value
		}
	}

	if strings.Contains(x.logs.String(), "panic") {
		x.tb.Fatalf("%s %s panicked: %s", method, target, x.logs.String())
	}
	if strings.Contains(w.Body.String(), fuzzMarkup) {
		x.tb.Errorf("%s %s has an unescaped name:\n%s", method, target, w.Body)
	}
	response := fmt.Sprint(w.Header()) + w.Body.String()
	for _, s := range x.secrets {
		if s == "" {
			continue
		}
		if strings.Contains(response, s) {
			x.tb.Errorf("the response to %s %s has the secret %q", method, target, s)
		}
		if strings.Contains(x.logs.String(), s) {
			x.tb.Errorf("the log of %s %s has the secret %q", method, target, s)
		}
	}
	x.logs.Reset()
	return w
}

// session decodes the cookie that b holds.
func (x *oidcRun) session(b *fuzzBrowser) (values map[any]any, csrf []byte) {
	x.tb.Helper()
	if b.cookie == "" {
		return nil, nil
	}
	r := httptest.NewRequest(http.MethodGet, fuzzOrigin+"/", nil)
	r.AddCookie(&http.Cookie{Name: "go-bananas-session", Value: b.cookie})
	s, err := x.a.store.Get(r, "go-bananas-session")
	if err != nil {
		x.tb.Fatalf("decode session: %v", err)
	}
	return s.Values, gbsession.CSRFToken(s)
}

// check compares b's cookie with what the app should believe, and saves it.
func (x *oidcRun) check(b *fuzzBrowser, after string) {
	x.tb.Helper()
	values, _ := x.session(b)

	if b.pending == nil {
		for _, k := range flowKeys {
			if _, ok := values[k]; ok {
				x.tb.Errorf("after %s the session still has %q", after, k)
			}
		}
	} else if values[sessionStateKey] != b.pending.state || values[sessionNonceKey] != b.pending.nonce {
		x.tb.Errorf("after %s the session does not have the state and nonce of the last /login", after)
	}

	user, _ := values[sessionUserKey].(*User)
	if (user == nil) != (b.user == nil) || (user != nil && *user != *b.user) {
		x.tb.Errorf("after %s the user is %+v, want %+v", after, user, b.user)
	}
	b.saved = append(b.saved, b.browserState)
}

// login starts a flow in b.
func (x *oidcRun) login(b *fuzzBrowser) {
	x.tb.Helper()
	w := x.serve(b, http.MethodGet, "/login", nil)
	loc, err := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusSeeOther || err != nil {
		x.tb.Fatalf("GET /login = %d to %q", w.Code, w.Header().Get("Location"))
	}
	q := loc.Query()
	flow := &oidcFlow{state: q.Get("state"), nonce: q.Get("nonce"), challenge: q.Get("code_challenge")}
	if loc.Scheme+"://"+loc.Host+loc.Path != x.idp.srv.URL+"/authorize" ||
		q.Get("redirect_uri") != fuzzCallbackURL || q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" ||
		len(flow.state) < 22 || len(flow.nonce) < 22 || len(flow.challenge) != 43 {
		x.tb.Fatalf("GET /login redirects to %q", loc)
	}
	for _, f := range x.flows {
		if f.state == flow.state || f.nonce == flow.nonce || f.challenge == flow.challenge {
			x.tb.Fatal("two flows share a state, nonce or verifier")
		}
	}
	x.flows = append(x.flows, flow)
	b.pending = flow
	x.check(b, "/login")
}

// authorize makes the provider issue a code for flow.
func (x *oidcRun) authorize(flow *oidcFlow) *oidcGrant {
	g := &oidcGrant{flow: flow, code: rand.Text(), index: len(x.grants)}
	x.grants = append(x.grants, g)
	return g
}

// callback sends query to the callback from b and checks the result.
func (x *oidcRun) callback(b *fuzzBrowser, query url.Values) {
	x.tb.Helper()
	b.last = query
	flow, code := b.pending, query.Get("code")
	i := slices.IndexFunc(x.grants, func(g *oidcGrant) bool { return g.code == code })
	redeemable := i >= 0 && !x.grants[i].used && (x.lenient || x.grants[i].flow == flow)
	_, oldCSRF := x.session(b)
	hits := x.tokenHits

	w := x.serve(b, http.MethodGet, "/auth/callback?"+query.Encode(), nil)
	loc := w.Header().Get("Location")
	signedIn := w.Code == http.StatusSeeOther && loc == "/me"

	// Whatever happens, the flow is over.
	b.pending = nil

	switch {
	case flow == nil || query.Get("state") != flow.state:
		if w.Code != http.StatusBadRequest {
			x.tb.Errorf("callback with a wrong state = %d, want 400", w.Code)
		}
		if x.tokenHits != hits {
			x.tb.Error("the code was exchanged although the state was wrong")
		}
	case query.Get("error") != "":
		if w.Code != http.StatusSeeOther || loc != "/" {
			x.tb.Errorf("callback with a provider error = %d to %q, want 303 to /", w.Code, loc)
		}
		if x.tokenHits != hits {
			x.tb.Error("the code was exchanged although the provider reported an error")
		}
	default:
		if x.tokenHits == hits {
			x.tb.Error("the code was not exchanged")
		}
		var user *User
		mayRefuse := false
		if redeemable {
			user, mayRefuse = x.expectedUser(flow.nonce)
		}
		if signedIn && user != nil {
			b.user = user
			x.logins++
			if !b.restored {
				if flow.logins++; flow.logins > 1 {
					x.tb.Error("one flow signed in twice")
				}
			}
			if _, csrf := x.session(b); len(oldCSRF) > 0 && bytes.Equal(csrf, oldCSRF) {
				x.tb.Error("the CSRF token survived the sign-in")
			}
			break
		}
		if signedIn {
			x.tb.Errorf("signed in with a code or ID token that must be refused; claims %v", x.issued)
		} else if user != nil && !mayRefuse {
			x.tb.Errorf("sign-in refused with %d; claims %v", w.Code, x.issued)
		} else if w.Code < 400 {
			x.tb.Errorf("failed callback = %d, want an error", w.Code)
		}
	}
	x.check(b, "the callback")
}

// visit checks which pages b can open.
func (x *oidcRun) visit(b *fuzzBrowser) {
	x.tb.Helper()
	wantMe, wantAdmin := http.StatusUnauthorized, http.StatusUnauthorized
	if b.user != nil {
		wantMe, wantAdmin = http.StatusOK, http.StatusForbidden
		// Addresses differ only in ASCII case if at all: see fuzzEmails.
		if b.user.EmailVerified && len(b.user.Email) == len(fuzzAdminEmail) &&
			strings.EqualFold(b.user.Email, fuzzAdminEmail) {
			wantAdmin = http.StatusOK
		}
	}
	if w := x.serve(b, http.MethodGet, "/me", nil); w.Code != wantMe {
		x.tb.Errorf("GET /me as %+v = %d, want %d", b.user, w.Code, wantMe)
	}
	if w := x.serve(b, http.MethodGet, "/admin", nil); w.Code != wantAdmin {
		x.tb.Errorf("GET /admin as %+v = %d, want %d", b.user, w.Code, wantAdmin)
	}
	if w := x.serve(b, http.MethodGet, "/", nil); w.Code != http.StatusOK {
		x.tb.Errorf("GET / = %d, want 200", w.Code)
	}
	x.check(b, "visiting pages")
}

// logout signs b out.
func (x *oidcRun) logout(b *fuzzBrowser) {
	x.tb.Helper()
	if _, csrf := x.session(b); csrf == nil {
		x.serve(b, http.MethodGet, "/", nil)
	}
	_, csrf := x.session(b)
	// The token is masked with a pad in front of it. A pad of zeros is valid.
	token := base64.RawURLEncoding.EncodeToString(append(make([]byte, len(csrf)), csrf...))
	w := x.serve(b, http.MethodPost, "/logout", http.Header{middleware.CSRFHeaderField: {token}})
	if w.Code != http.StatusSeeOther {
		x.tb.Errorf("POST /logout = %d, want 303", w.Code)
	}
	b.user, b.pending = nil, nil
	x.check(b, "logout")
}

// step runs one operation. The top bit of op picks the browser, and arg picks
// the flow, grant or variation.
func (x *oidcRun) step(op, arg byte) {
	x.tb.Helper()
	b := x.browsers[op>>7]
	op = op % (1 << 7) % opCount

	// These operations need a flow, and most of them a grant, to refer to.
	var flow *oidcFlow
	if op >= opAuthorize && op <= opUnknownCode {
		if len(x.flows) == 0 {
			x.login(b)
		}
		flow = x.flows[int(arg)%len(x.flows)]
		if len(x.grants) == 0 && op != opAuthorize {
			x.authorize(flow)
		}
	}

	switch op {
	case opSignIn:
		x.login(b)
		g := x.authorize(b.pending)
		x.callback(b, url.Values{"state": {g.flow.state}, "code": {g.code}})
	case opLogin:
		x.login(b)
	case opAuthorize:
		x.authorize(flow)
	case opCallback:
		g := x.grants[int(arg)%len(x.grants)]
		x.callback(b, url.Values{"state": {g.flow.state}, "code": {g.code}})
	case opInject:
		// The browser's own state with a code from any flow.
		if b.pending != nil {
			flow = b.pending
		}
		g := x.grants[int(arg)%len(x.grants)]
		x.callback(b, url.Values{"state": {flow.state}, "code": {g.code}})
	case opWrongState:
		if b.pending != nil {
			flow = b.pending
		}
		g := x.grants[len(x.grants)-1]
		states := [][]string{
			nil, {""}, {flow.state[1:]}, {flow.state + "="}, {flow.nonce},
			{strings.ToUpper(flow.state)}, {"", flow.state}, {flow.state, ""},
		}
		x.callback(b, url.Values{"state": states[int(arg)%len(states)], "code": {g.code}})
	case opProviderError:
		if b.pending != nil && arg%4 != 0 {
			flow = b.pending
		}
		x.callback(b, url.Values{
			"state": {flow.state}, "error": {fuzzMarkup}, "code": {x.grants[len(x.grants)-1].code},
		})
	case opUnknownCode:
		if b.pending != nil {
			flow = b.pending
		}
		codes := [][]string{nil, {""}, {"unknown"}, {"\x00\r\n&code="}}
		x.callback(b, url.Values{"state": {flow.state}, "code": codes[int(arg)%len(codes)]})
	case opReplay:
		if b.last != nil {
			x.callback(b, b.last)
		}
	case opRestore:
		if len(b.saved) > 0 {
			b.browserState = b.saved[int(arg)%len(b.saved)]
			b.restored = true
		}
	case opForget:
		b.browserState = browserState{}
	case opLogout:
		x.logout(b)
	case opVisit:
		x.visit(b)
	case opLenient:
		x.lenient = !x.lenient
	}
}

// The operations of FuzzOIDCSequence. Saved inputs hold these values, so add new
// ones at the end, before opCount.
const (
	opSignIn = iota // /login, the provider's page and the callback
	opLogin
	opAuthorize
	opCallback
	opInject
	opWrongState
	opProviderError
	opUnknownCode
	opReplay
	opRestore
	opForget
	opLogout
	opVisit
	opLenient
	opCount

	otherBrowser = 1 << 7
)

// standardClaims are the claims that the app or its OIDC library reads.
var standardClaims = []string{"iss", "sub", "aud", "exp", "iat", "nbf", "nonce", "name", "email", "email_verified"}

// parseOverlay returns claims as a JSON object, or nil if it is not one.
func parseOverlay(claims []byte) map[string]any {
	var m map[string]any
	if len(claims) == 0 || claims[0] != '{' || json.Unmarshal(claims, &m) != nil {
		return nil
	}
	// encoding/json also matches names in another case, which would make the
	// expected result depend on the order of the claims.
	maps.DeleteFunc(m, func(k string, _ any) bool {
		return slices.ContainsFunc(standardClaims, func(s string) bool {
			return k != s && strings.EqualFold(k, s)
		})
	})
	return m
}

// FuzzOIDCSequence runs logins, callbacks, replays and logouts in two browsers,
// against a provider that issues good and bad ID tokens. A sign-in needs the
// state, nonce and signature of the browser's own flow, and every callback ends
// the flow.
//
// The flow state is in the visitor's cookie by design, so a browser that
// restores an old cookie also restores its flow. The provider refuses a code
// that was used, so such a flow needs a new code to work again.
func FuzzOIDCSequence(f *testing.F) {
	idp := newFakeIDP(f, nil)
	a, _ := newOIDCTestApp(f, idp,
		[2]string{"DEV_MODE", "false"},
		[2]string{"SERVER_ENDPOINT", fuzzOrigin},
		[2]string{"ALLOWED_HOSTS", "app.example.com"},
		[2]string{"ADMIN_EMAILS", fuzzAdminEmail},
	)
	a.oidc.oauth2.RedirectURL = fuzzCallbackURL
	// The app's own store reads its key from disk for every cookie, which takes
	// more time than the rest of a request.
	key := bytes.Repeat([]byte("k"), 64)
	a.store = cookiestore.New(func() ([][]byte, error) { return [][]byte{key}, nil },
		&sessions.Options{Path: "/", MaxAge: 3600})
	handler := a.router()

	run := func(tb testing.TB, ops, claims []byte) *oidcRun {
		tb.Helper()
		x := &oidcRun{
			tb: tb, a: a, handler: handler, idp: idp,
			claims:   claims,
			overlay:  parseOverlay(claims),
			browsers: [2]*fuzzBrowser{{}, {}},
			secrets:  []string{fuzzClientSecret},
		}
		for i := 0; i+1 < len(ops) && i < 2*maxFuzzOps; i += 2 {
			x.step(ops[i], ops[i+1])
		}
		return x
	}

	// Every variant must reach the token endpoint, and the good ones must sign
	// in. Otherwise the target would pass because nothing works.
	for i, v := range tokenVariants {
		seed := []byte{byte(i), 0}
		x := run(f, []byte{opSignIn, 0, opVisit, 0}, seed)
		if x.tokenHits == 0 || (x.logins == 1) != v.valid {
			f.Fatalf("ID token %q: %d token requests and %d sign-ins, want valid = %v",
				v.name, x.tokenHits, x.logins, v.valid)
		}
		f.Add([]byte{opSignIn, 0, opVisit, 0}, seed)
	}

	for name := range fuzzNames {
		f.Add([]byte{opSignIn, 0, opVisit, 0}, []byte{0, byte(name)})
	}
	for user := 0; user < 256; user += len(fuzzNames) {
		f.Add([]byte{opSignIn, 0, opVisit, 0}, []byte{0, byte(user)})
	}
	for _, claims := range []string{
		`{}`,
		`{"email":"kim@example.com","email_verified":"true"}`,
		`{"aud":["test-client","other"],"azp":"other"}`,
		`{"exp":1e300}`,
		`{"exp":"0"}`,
		`{"_claim_names":{"email":"a"},"_claim_sources":{"a":{"endpoint":"http://127.0.0.1:1/"}}}`,
	} {
		f.Add([]byte{opSignIn, 0, opVisit, 0}, []byte(claims))
	}

	// A code from another flow, with and without the provider's PKCE check.
	f.Add([]byte{opLogin, 0, opAuthorize, 0, opLogin | otherBrowser, 0, opInject | otherBrowser, 0}, []byte{})
	f.Add([]byte{opLenient, 0, opLogin, 0, opAuthorize, 0, opLogin | otherBrowser, 0, opInject | otherBrowser, 0}, []byte{})
	// One browser opens the other's callback.
	f.Add([]byte{opLogin, 0, opAuthorize, 0, opCallback | otherBrowser, 0, opCallback, 0}, []byte{})
	f.Add([]byte{opLogin, 0, opLogin | otherBrowser, 1, opAuthorize, 0, opCallback | otherBrowser, 0, opVisit | otherBrowser, 0}, []byte{})
	// Two codes for one flow, a replay, and the same with a restored cookie.
	f.Add([]byte{opLogin, 0, opAuthorize, 0, opAuthorize, 0, opCallback, 0, opCallback, 1, opReplay, 0}, []byte{})
	f.Add([]byte{opLogin, 0, opAuthorize, 0, opAuthorize, 0, opCallback, 0, opRestore, 0, opReplay, 0, opRestore, 0, opCallback, 1}, []byte{})
	for arg := range byte(8) {
		f.Add([]byte{opLogin, 0, opAuthorize, 0, opWrongState, arg, opCallback, 0, opVisit, 0}, []byte{})
		f.Add([]byte{opLogin, 0, opAuthorize, 0, opProviderError, arg, opVisit, 0, opCallback, 0}, []byte{})
		f.Add([]byte{opLogin, 0, opAuthorize, 0, opUnknownCode, arg, opCallback, 0}, []byte{})
	}
	// A callback without a state, in a browser that started no flow.
	f.Add([]byte{opLogin, 0, opAuthorize, 0, opWrongState | otherBrowser, 0, opWrongState | otherBrowser, 1}, []byte{})
	// Failures and logout while signed in.
	f.Add([]byte{opSignIn, 0, opVisit, 0, opSignIn, 0, opVisit, 0, opLogout, 0, opVisit, 0, opReplay, 0}, []byte{0, 0, 1, 0})
	f.Add([]byte{opSignIn, 0, opLogin, 0, opLogout, 0, opAuthorize, 1, opCallback, 1, opForget, 0, opVisit, 0}, []byte{})

	f.Fuzz(func(t *testing.T, ops, claims []byte) {
		if len(ops)+len(claims) > maxFuzzInput {
			t.Skip("input too large")
		}
		run(t, ops, claims)
	})
}
