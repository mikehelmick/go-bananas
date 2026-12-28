---
name: go-bananas-upgrade
description: Use when upgrading an app that depends on go-bananas (github.com/mikehelmick/go-bananas) to a newer release — finding code and configuration affected by the release, applying the fixes, and verifying the bump — or when moving such an app to post-quantum keys (Azure Key Vault AES, ML-DSA signing). Organized per version, v1.0.x → v1.1.0 and v1.1.x → v1.2.0. Triggers on "upgrade go-bananas", "bump go-bananas", "migrate to v1.1", "migrate to v1.2", "go-bananas breaking changes", "what changed in go-bananas v1.1", "what changed in go-bananas v1.2", "azure.NewSigner no longer compiles", "go-bananas post-quantum", "ML-DSA with go-bananas".
---

# Upgrade a go-bananas app

Work in this order: detect the version, scan for affected code with the section
for that version, bump and verify, then report. **Scan before you bump.** Most
changes compile cleanly and only change runtime behavior, so the build alone
won't catch them.

Run every `grep` from the app's module root. Inspect each hit in context
(`-A`/`-B`) before you decide; a hit is a lead, not a verdict. If the app vendors
its dependencies, add `--exclude-dir=vendor`. Reference docs:
<https://mikehelmick.github.io/go-bananas/docs/>.

Two rules hold for every step:

- **Never read or print a secret value.** Don't open `.env` files, secret
  manifests, Terraform state or private keys, and don't run commands that print
  secrets, such as `env` or `vault kv get`. Greps that use `-o` print only names;
  don't drop the `-o`. If you need to know how something is set, ask the user.
- **Ask first, and wait for the answer,** before you create, disable or delete a
  key, change production configuration or permissions, or re-encrypt data. Show
  the exact command or change when you ask. One approval covers one step.

## Step 1: detect the current version

```sh
go list -m github.com/mikehelmick/go-bananas
go version
```

- `v1.0.x` (or older): go through **both** sections, in order. Do Step 2, then
  Step 4 with `v1.1`. Only when that passes, do Step 3, then Step 4 with `v1.2`.
  Don't jump straight to v1.2: v1.2.0 contains every v1.1.0 change, and its
  section doesn't repeat them. **[decision]** whether to deploy v1.1 before
  continuing; two deploys make a problem easier to trace.
- `v1.1.x`: apply only the **v1.1.x → v1.2.0** section (Step 3), then Step 4.
- A `=> ../path` replace directive (common in monorepos and in the repo's own
  examples) means the version comes from that local checkout, not a tag. Ask the
  user which release it corresponds to; if unknown, assume v1.0.x and scan.
- Already `v1.2.0` or later: nothing to bump. Run the **Check** entries (C1–C3)
  in Step 3, and offer the opt-in entries: B1 and B2 for browser defenses, P1–P5
  for post-quantum keys.
- On any version from v1.1.0, you can still run the Step 2 scan to find v1.0-era
  patterns (for example `Secure: !devMode`) that now silently do nothing.

## Step 2: v1.0.x → v1.1.0

v1.1.0 is a security release. It changes defaults to safe values and adds
opt-ins. Ciphertext and cookie formats are unchanged, so a downgrade stays
possible: v1.0.x can decode v1.1 session cookies. A downgrade **keeps** split
values, but v1.0.x joins them without checking the binding, so it is exposed to
the split-cookie replay bug again; returning to v1.1 drops split values once
(entry 10). v1.0.x also ignores the created-at tracking that
`CheckSessionMaxAge` uses. Each entry
below gives **Grep**, **Affected if** and **Fix**. Entries marked
**[decision]** need a human choice; don't pick silently.

### Routing and CSRF

**1. `MutateMethod` is POST → PUT/PATCH/DELETE only, from a urlencoded body.**

- Grep: `grep -rn --include='*.go' 'MutateMethod' .` and
  `grep -rn '_method' --include='*.go' --include='*.html' --include='*.tmpl' --include='*.js' .`
- Affected if `_method` is sent in a query string, in a multipart form, in a
  urlencoded body over 64 KB, from a non-POST request, or targets anything other
  than PUT/PATCH/DELETE (for example GET). These are now **silently ignored**
  and the request stays POST. Also affected if it is installed with `r.Use` and
  you expect the override to change which route matches; under `r.Use` it only
  changes what later handlers see.
- Fix: send `_method` as a hidden field of a urlencoded `method="post"` form,
  wrap the router, and keep every overridable route behind `HandleCSRF`:

  ```go
  handler := middleware.MutateMethod()(r) // not r.Use(middleware.MutateMethod())
  return srv.ServeHTTPHandler(ctx, handler)
  ```

**2. State-changing routes must be POST (or PUT/PATCH/DELETE) with an explicit `.Methods`.**

`HandleCSRF` never checks GET/HEAD/OPTIONS. TRACE now **requires** a token.

- Grep (routes with no method restriction):
  `grep -rnE --include='*.go' '\.(HandleFunc|Handle|Handler|HandlerFunc)\(' . | grep -v '\.Methods('`
  A route whose `.Methods(` sits on a later line is a false positive; check with
  `-A3`. `PathPrefix(...).Handler(...)` hits (static files) are fine if the
  handler is read-only, and `http.HandlerFunc(...)` conversions are not routes.
- Grep (state changes on GET, such as sign-out or delete links):
  `grep -rniE --include='*.go' '"/(logout|signout|sign-out|delete|remove|unsubscribe)[^"]*"' .`
  and `grep -rniE 'href="[^"]*(logout|signout|sign-out|delete|remove)' --include='*.html' --include='*.tmpl' .`
- Affected if a handler that changes state (logout included) is routed as
  `.Methods(http.MethodGet)`, or has no `.Methods` at all (HEAD and OPTIONS then
  reach it without a token). Also affected if any client sends TRACE.
- Fix: restrict the route and post a form carrying the CSRF field:

  ```go
  r.HandleFunc("/logout", a.handleLogout).Methods(http.MethodPost)
  ```
  ```html
  <form method="post" action="/logout">{{.csrfField}}<button type="submit">Sign out</button></form>
  ```

  Docs: [Routes must set `.Methods`](https://mikehelmick.github.io/go-bananas/docs/middleware-chain/#routes-must-set-methods).

**3. `HandleCSRF` caps form bodies at 1 MiB.**

- Grep: `grep -rn --include='*.go' -E 'FormFile|ParseMultipartForm|MultipartReader|HandleCSRF\(' .`
  and `grep -rn 'multipart/form-data' --include='*.html' --include='*.tmpl' .`
- Affected if any non-safe request **without** an `X-CSRF-Token` header (a
  normal HTML form, including uploads and large textareas) can exceed 1 MiB. It
  now gets **413**, and the limit carries into the handler (`form.Bind`,
  `r.FormFile`). Header-token JSON and streaming requests are not capped.
- Fix: give upload routes their own `HandleCSRF` on a subrouter. `HandleCSRF`
  must then come **off the root router**, since subrouters also run parent
  middleware. Everything that ran after `HandleCSRF` on `r`
  (`PopulateTemplateVariables`, `InjectCurrentPath`, `ProcessLocale`, auth
  guards) moves onto **both** subrouters, in the same order:

  ```go
  // r keeps only the middleware that ran before HandleCSRF.
  upload := r.PathPrefix("/upload").Subrouter() // register first
  upload.Use(middleware.HandleCSRF(h, middleware.WithCSRFMaxBodyBytes(64<<20)))
  upload.Use(middleware.PopulateTemplateVariables(tmplCfg))
  upload.Use(middleware.InjectCurrentPath())
  upload.Use(middleware.ProcessLocale(locales))
  upload.HandleFunc("", handleUpload).Methods(http.MethodPost)

  app := r.NewRoute().Subrouter()
  app.Use(middleware.HandleCSRF(h)) // 1 MiB default
  app.Use(middleware.PopulateTemplateVariables(tmplCfg))
  app.Use(middleware.InjectCurrentPath())
  app.Use(middleware.ProcessLocale(locales))
  app.HandleFunc("/", home).Methods(http.MethodGet) // every other route goes on app
  ```

  **Move every existing route registration from the root router to `app`.** A
  route left on the root router runs **without CSRF protection**, because
  `HandleCSRF` is no longer on it. The root router isn't always named `r`, so
  first find its variable name:
  `grep -rnE --include='*.go' '\w+ *:?= *mux\.NewRouter\(\)' .`. Then, with
  `ROOT` set to that name, `grep -rnE --include='*.go' "\b$ROOT\.(HandleFunc|Handle|PathPrefix|Path|Methods)\(" .`
  should show only the `upload` and `app` subrouter setup (and any read-only
  static `PathPrefix`). Alternatively, list every registration with
  `grep -rnE --include='*.go' '\.(HandleFunc|Handle)\(' .` and check that each
  one is on a subrouter variable (`app`, `upload`, or one derived from them).

  **[decision]** the upload limit. Docs: [Request body limit](https://mikehelmick.github.io/go-bananas/docs/sessions-and-csrf/#request-body-limit).

### Proxies and hosts

**4. `SecureHeaders` no longer trusts `X-Forwarded-Host`, and HSTS preload is opt-in.**

- Grep: `grep -rn --include='*.go' 'SecureHeaders(' .`, plus deploy config:
  `grep -rniIE 'x-forwarded-host|proxy_set_header +host|preservehost|hstspreload|ingress|load.?balancer' --exclude='*.env*' --exclude-dir=vendor --exclude-dir=node_modules .`
- Affected if the app runs behind a proxy, load balancer or CDN that puts the
  public host in `X-Forwarded-Host` and sends an internal `Host`. The HTTP→HTTPS
  301 now goes to the request's `Host`. (`X-Forwarded-Proto: https` is still
  trusted, so there is no redirect loop.) Also affected if the domain is on the
  HSTS preload list, because `preload` is no longer sent.
- Fix, **[decision]** pick one:

  ```go
  // Preferred: pin the redirect host.
  middleware.SecureHeaders(devMode, middleware.ServerTypeHTML,
      middleware.WithSSLHost("www.example.com"))

  // Or trust the header, but only with an allowlist (other hosts get 400).
  middleware.SecureHeaders(devMode, middleware.ServerTypeHTML,
      middleware.WithTrustedHostHeaders("X-Forwarded-Host"),
      middleware.WithAllowedHosts("www.example.com"))

  // Preloaded domains only:
  middleware.SecureHeaders(devMode, middleware.ServerTypeHTML, middleware.WithHSTSPreload())
  ```

  With `WithAllowedHosts`, health checks or internal callers that use an IP or
  internal hostname also get 400, so list them or keep probes off this chain.
  Never use `WithTrustedHostHeaders` without `WithAllowedHosts` or `WithSSLHost`.
  If no deploy config is in the repo, **ask the user** whether the app runs
  behind a proxy and whether the domain is preloaded; don't assume either way.
  Docs: [SecureHeaders options](https://mikehelmick.github.io/go-bananas/docs/middleware-chain/#secureheaders-options).
- Even with no proxy, **recommend pinning** `SecureHeaders` outside dev mode
  with `WithAllowedHosts` (reject any other `Host` with 400) or `WithSSLHost`,
  as `examples/ssr-oidc` now does from `ALLOWED_HOSTS` and the host of
  `SERVER_ENDPOINT`. Without either, the HTTPS redirect goes to whatever `Host`
  the client sent. **[decision]** which hosts to list.

**5. The template `serverEndpoint` is empty in production unless configured.**

- Grep: `grep -rn --include='*.go' -A6 'TemplateConfig{' .` and
  `grep -rn 'serverEndpoint' --include='*.html' --include='*.tmpl' --include='*.txt' .`
- Affected if `TemplateConfig` sets neither `ServerEndpoint` nor `AllowedHosts`.
  Outside dev mode `serverEndpoint` is now `""` (it used to come from the
  attacker-controlled `Host` header), and a warning is logged once. Absolute
  links, canonical/OG tags and email links built from it break. Flag this even
  if no template uses it yet. The new `AllowedHosts` field also **breaks unkeyed
  struct literals** of `TemplateConfig` at compile time (rare, but `go vet`
  flags them as `composites`); rewrite them with field names.
- Fix:

  ```go
  middleware.PopulateTemplateVariables(middleware.TemplateConfig{
      ServerName:     "myapp",
      DevMode:        devMode,
      ServerEndpoint: cfg.ServerEndpoint, // e.g. "https://www.example.com"
      // or AllowedHosts: []string{"www.example.com"}, // bare hosts; result is always https://
  })
  ```

  Docs: [`serverEndpoint`](https://mikehelmick.github.io/go-bananas/docs/middleware-chain/#template-variables-and-serverendpoint).

**6. `response.Back` only follows same-host http(s) referrers.**

- Grep: `grep -rn --include='*.go' 'response.Back(' .`
- Affected if you rely on redirecting back to another host or subdomain, or a
  proxy rewrites `Host` so the public `Referer` host never equals `r.Host`
  (every `Back` then goes to `/`). Userinfo is stripped.
- Fix: preserve `Host` at the proxy, or write an explicit redirect.

**7. `RealHostFromRequest` keeps IPv6 brackets.**

- Grep: `grep -rn --include='*.go' 'RealHostFromRequest' .`
- Affected if tests or code compare its output for IPv6 hosts. It now returns
  `https://[2001:db8::1]:8443`, not `https://2001:db8::1:8443`. `::1` (with or
  without brackets) now counts as localhost, so it gets `http`:
  `http://[::1]:8080`, where v1.0.x gave `https://::1:8080`. That also changes
  the dev-mode `serverEndpoint` for a browser on `[::1]`. Other hosts are
  unchanged.
- Fix: update expectations.

### Cookies and sessions

**8. `cookiestore.New` forces `HttpOnly` and `Secure`, and defaults `SameSite` to Lax.**

- Grep: `grep -rn --include='*.go' -A8 'cookiestore.New(' .`
- Affected if you use `cookiestore` at all. In particular:
  - `Secure: !devMode` (the v1.0 pattern) is now **ignored**: cookies are always
    Secure. Local HTTP dev breaks on Safari and on any host other than
    `localhost`/`127.0.0.1` (LAN IPs, Docker hostnames).
  - JavaScript can no longer read the session cookie.
- Fix: drop `HttpOnly`/`Secure` (they are overridden). **Keep an explicit
  `SameSite`**: an explicit `Strict` (or `None`) is kept, but removing it falls
  back to the Lax default and weakens `Strict`. Opt out only in dev:

  ```go
  var copts []cookiestore.Option
  if devMode {
      copts = append(copts, cookiestore.WithInsecureCookies())
  }
  store := cookiestore.New(entropy, &sessions.Options{Path: "/", MaxAge: 3600}, copts...)
  ```

  The defaults apply only at `New`. Later edits to `session.Options` are not
  checked. Also fix any log line or doc that promises "insecure cookies in dev":
  it stays true only once `WithInsecureCookies()` is passed. Docs: [Cookie defaults](https://mikehelmick.github.io/go-bananas/docs/sessions-and-csrf/#cookie-defaults).

**9. SameSite=Lax breaks cross-site POST callbacks, and SameSite=None forces Secure.**

- Grep: `grep -rniE --include='*.go' 'form_post|response_mode|saml|SameSite' .`
- Affected if an identity provider POSTs back to you cross-site (OIDC
  `response_mode=form_post`, SAML HTTP-POST binding): the session cookie isn't
  sent under Lax, so state checks fail. Also affected if you set
  `SameSiteNoneMode`: it now forces `Secure`, **even with
  `WithInsecureCookies()`**, so it only works over HTTPS (including local dev).
- Fix, **[decision]** (None is weaker defense in depth; `HandleCSRF` still applies):

  ```go
  store := cookiestore.New(entropy, &sessions.Options{Path: "/", SameSite: http.SameSiteNoneMode})
  ```

**10. Split-value cookies are bound to their session.**

- Grep: `grep -rnE --include='*.go' 'Require(Named)?Session\(' .`. Affected
  only if the `splitValues` argument (second for `RequireSession`, third for
  `RequireNamedSession`) is non-nil.
- Affected if you use split values: `_gbs-<key>` cookies from v1.0.x are
  **dropped once at upgrade**, so users lose that value (for example a stored ID
  token, which may force a re-login). During a **rolling deploy**, a visitor who
  moves from a v1.0.x instance back to a v1.1 instance loses it each time. A
  **downgrade** to v1.0.x keeps split values, but v1.0.x joins them without
  checking the binding (so the replay bug is back) and rewrites them unbound,
  so returning to v1.1 drops them once. The binding ID is stored in the session
  values under the reserved string key `"_gbs_binding"`; also affected if the
  app uses that key itself (`grep -rn '_gbs_binding' .`). One session may split
  several keys, but two named sessions on the same router must not split the
  same key: the `_gbs-<key>` cookie name doesn't include the session name.
  Deleting the session (`Options.MaxAge = -1`) now also expires its split
  cookies.
- Fix: make handlers tolerate a missing split value, and **[decision]** finish
  the rollout quickly (or drain old instances) before relying on split values.
  Docs: [Split values](https://mikehelmick.github.io/go-bananas/docs/sessions-and-csrf/#split-values).

**11. `CheckSessionMaxAge` is new and optional. Recommend it.**

- Grep: `grep -rn --include='*.go' 'CheckSessionMaxAge' .`. Only this name
  counts; `CheckSessionIdleNoAuth` is an idle timeout, not an absolute lifetime.
- Affected if it's absent: nothing breaks, but a stolen session cookie stays
  valid forever (cookie sessions can't be revoked except by rotating keys).
- Fix: install it after `RequireSession` and before `HandleCSRF`. It clears the
  session itself; `onExpired` should redirect, not render. Reset the session (or
  call `session.StoreCreatedAt(s, time.Now())`) at login so age counts from
  sign-in. v1.0.x cookies are accepted and start their clock at the first v1.1
  request.

  ```go
  r.Use(middleware.RequireSession(store, nil, h))
  r.Use(middleware.CheckSessionMaxAge(12*time.Hour, func(w http.ResponseWriter, r *http.Request) {
      response.SeeOther(w, r, "/")
  }))
  r.Use(middleware.HandleCSRF(h))
  ```

  **[decision]** the max age. Docs: [Absolute session lifetime](https://mikehelmick.github.io/go-bananas/docs/sessions-and-csrf/#absolute-session-lifetime).

### Server

**12. `ServeHTTPHandler` adds `ReadTimeout` 5m and `IdleTimeout` 120s.**

- Grep: `grep -rn --include='*.go' -E 'ServeHTTPHandler\(|ServeHTTP\(ctx' .`
- Affected if a request body can take longer than 5 minutes to arrive (large
  uploads on slow links, streamed request bodies). Also affected if you hijack
  connections (WebSockets, raw TCP upgrades) and don't clear the deadline:
  `ReadTimeout` sets a read deadline on the connection that survives the hijack,
  so reads fail 5 minutes after the request started. Call
  `conn.SetReadDeadline(time.Time{})` after hijacking, or check that your
  WebSocket library does. Responses are not limited (no `WriteTimeout`), so SSE
  and streaming downloads keep working.
  Grep for hijacking: `grep -rnE --include='*.go' 'Hijack|websocket\.(Upgrader|Accept)|nhooyr|gorilla/websocket|coder/websocket' .`
- Fix: for other limits, pass your own server:

  ```go
  return srv.ServeHTTP(ctx, &http.Server{
      Handler:           handler,
      ReadHeaderTimeout: 10 * time.Second,
      ReadTimeout:       30 * time.Minute,
      IdleTimeout:       120 * time.Second,
  })
  ```

### Secrets and keys

**13. Vault secrets read the latest version by default.**

- Grep: `grep -rniE 'secrets/vault|keys/vault|SECRET_MANAGER|KEY_MANAGER|version=' --include='*.go' .`
  and `grep -rnoiE 'SECRET_MANAGER|KEY_MANAGER|HASHICORP_VAULT|[?]version=[0-9]*' --include='*.yaml' --include='*.yml' --include='*.env' .`
- Affected if a Vault reference has no `?version=N`: it read version 1 before,
  and now reads the **latest**. References with a URL scheme, host or fragment
  are rejected. For Vault signing: `Sign` is pinned to the signer's own key
  version, `SigningKeyVersions` is now **newest first** (was oldest first), and
  key IDs with a non-numeric version (`k@`, `k@abc`) are rejected.
- Fix: pin `?version=1` only if you really depended on v1. Fix any code that
  took `SigningKeyVersions()[0]` as the oldest.

**14. Azure Key Vault: AAD is rejected, and key IDs changed.**

- Grep: `grep -rn --include='*.go' -E 'keys/azure|secrets/azure' .` and
  `grep -rn --include='*.go' -E '\.Encrypt\(' .`
- Affected if you call `Encrypt` with non-empty AAD on Azure: it now **returns
  an error** (AAD was silently ignored before). `Decrypt` with AAD still works and
  logs a warning once. `SigningKeyVersions` now works, returns `VAULT/KEY/VERSION`
  IDs (not URLs), and omits disabled versions. Vault names must match
  `^[A-Za-z0-9-]{3,24}$`.
- Fix, **[decision]**: pass `nil` AAD for Azure and accept that it was never
  bound, move AAD-dependent data to a provider that supports it, or, after the
  upgrade to v1.2.0, move it to an Azure AES key, which does bind AAD (Step 3,
  P1). Update code that parsed key IDs as URLs.

**15. Filesystem keys ignore non-numeric version files.**

- Grep: `grep -rn --include='*.go' -E 'keys\.(NewFilesystem|Filesystem)|KEY_FILESYSTEM_ROOT' .`
- Affected only if you placed version files by hand with non-digit names. They
  are now ignored by `Encrypt` and `SigningKeyVersions`, and `Decrypt` rejects
  ciphertext that names them (`invalid ciphertext: bad version`). Versions made
  by `CreateKeyVersion` are unaffected. (The fix closes a path-traversal bug.)
- Fix: rename such files to decimal digits.

**16. `secrets` Cacher fetches are detached from request cancellation and deadline.**

- Grep: `grep -rn --include='*.go' -E 'WrapCacher|SecretCacheTTL|SECRET_CACHE_TTL' .`
- Affected if you rely on a cancelled request aborting a slow secret fetch. The
  shared fetch keeps the first caller's context values but ignores its
  cancellation and deadline: it always runs with a fixed 30s timeout, whatever
  any caller's deadline is. No caller's own ctx is honored, including the
  first caller, which runs the fetch: none can cancel, and each waits for the
  shared fetch, for up to 30s, so a handler can overrun its own deadline. Also affected
  if the wrapped provider authorizes per caller through ctx values (for example
  a caller identity on the context): the first caller's values are used for a
  result shared with every waiter.
- Fix: usually none. Set backend timeouts if 30s is too long. A provider that
  authorizes per caller through ctx values **must not** be wrapped in
  `WrapCacher`.

### Cache

**17. `cache.WriteThruLookup` coalesces per key.**

- Grep: `grep -rn --include='*.go' -E 'WriteThruLookup|cache\.New\[|ErrInvalidDuration' .`
- Affected if:
  - the `primaryLookup` closure captures a **request** ctx (`r.Context()`): one
    cancelled caller now fails every caller coalesced with it;
  - you expect each caller to run its own lookup after a failure: concurrent
    callers now share the owner's result **and error** (errors aren't cached;
    the next call retries);
  - a lookup can panic: waiters get `cache.ErrLookupPanicked`;
  - you pass a huge TTL as "forever" (such as `math.MaxInt64`): `New` returns
    `ErrInvalidDuration` above `cache.MaxExpireAfter` (100 years). The error's
    message changed; `==`/`errors.Is` still work.
- Fix:

  ```go
  v, err := c.WriteThruLookup(key, func() (T, error) {
      fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
      defer cancel()
      return fetch(fctx, key)
  })
  if errors.Is(err, cache.ErrLookupPanicked) { /* treat as a backend failure */ }
  ```

### Rendering

**18. `toJSON` returns real JSON.**

- Grep: `grep -rn 'toJSON' --include='*.html' --include='*.tmpl' --include='*.txt' --include='*.go' .`
- Affected if templates use `toJSON`. It used to return bytes, which rendered as
  a base64 string inside `<script>` (JS) contexts and as a Go byte list
  (`[123 34 …]`) everywhere else, including HTML text and text templates. HTML
  templates now get the JSON value (as `template.JS`, padded with spaces), and
  text templates get the JSON string.
- Fix: drop workarounds (`printf "%s"`, `safeJS`, `atob`, base64 decoding):
  `const data = {{ toJSON .Data }};`

**19. `RenderCSV` `Content-Disposition` format.**

- Grep: `grep -rn --include='*.go' -E 'RenderCSV|attachment;filename' .`
- Affected if tests or clients match the exact header. It was
  `attachment;filename=x`; it is now `attachment; filename=x`, quoted when needed
  (`filename="a b.csv"`), with `filename*=utf-8''…` for non-ASCII.
- Fix: parse it with `mime.ParseMediaType` instead of string matching.

**20. `joinStrings`/`toSentence` with nil render `""`.** Before, a nil value
gave a 500. Grep: `grep -rn -E 'joinStrings|toSentence' --include='*.html' --include='*.tmpl' .`.
No fix needed; check that nothing relied on the error.

### API shape

**21. Variadic options changed three function types.**

`apidiff` reports these as incompatible:
`cookiestore.New(fn, opts, ...Option)`,
`middleware.HandleCSRF(h, ...CSRFOption)` and
`middleware.SecureHeaders(devMode, serverType, ...SecureOption)`.

- Grep: `grep -rnE --include='*.go' 'func\(bool, *middleware\.ServerType\)|func\(\*render\.Renderer\) *mux\.MiddlewareFunc|func\(cookiestore\.EntropyFunc, \*sessions\.Options\)' .`
  and `grep -rnE --include='*.go' '= *(middleware\.(SecureHeaders|HandleCSRF)|cookiestore\.New) *$' .`
- Affected if code stores these functions in a variable, field or parameter of
  the old func type. Every direct call still compiles.
- Fix: add the variadic parameter to the type, or wrap it in a closure:
  `func(dev bool, t middleware.ServerType) mux.MiddlewareFunc { return middleware.SecureHeaders(dev, t) }`.

### Patterns copied from `examples/ssr-oidc` or the auth skill

v1.1.0 also hardened the example app. Apps that copied it should check:

- **GET logout:** see entry 2.
- **Flow state cleared in a `defer`:** session changes made after the first
  response byte are lost, so a failed callback leaves state/nonce/verifier
  retryable.
  Grep: `grep -rn --include='*.go' -A8 'defer func' . | grep 'Values'` (the
  `-` or `:` after the file name gives the real line).
  Fix: read the values into locals and `delete` them before checking anything
  or writing the response.
- **Non-constant-time state compare:** `grep -rniE --include='*.go' '(state|nonce)"?\)? *[!=]= |[!=]= *[^;{]*(state|nonce)' .`
  (matches `Get("state") != want`, `idToken.Nonce != want`, `want == state`
  and `stored != r.FormValue("state")`). A grep can't see every shape (values
  read into differently named locals, `strings.EqualFold`, `bytes.Equal`), so
  also **read every state and nonce comparison** in the login callback.
  Fix: `subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1`, and
  reject an empty value.
- **Authorization by unverified email:** `grep -rniE --include='*.go' --exclude='*_test.go' 'admin.*email|email.*admin|\.Email\)' .`,
  then `grep -rn --include='*.go' 'email_verified\|EmailVerified' .`; a hit in
  the first with nothing in the second is affected.
  Fix: require the `email_verified` claim to be the JSON boolean `true`, or
  key grants on the subject. **[decision]** Users whose IdP omits the claim lose
  access, and sessions created before the change must sign in again.
- **CSRF token not rotated at login:** `grep -rnE --include='*.go' 'ClearCSRFToken|Values *= *(map|make)' .`.
  Affected if login/logout handlers do neither. Fix: reset `session.Values`, or
  call `session.ClearCSRFToken(s)`, when privileges change.
- **`RenderJSON` with `err.Error()`:** `grep -rn --include='*.go' -A2 'RenderJSON(' . | grep 'err'`.
  It sends error text to clients; use `RenderJSON500` for unexpected errors.

## Step 3: v1.1.x → v1.2.0

v1.2.0 moves the Azure providers to the current Azure SDK and adds two **opt-in**
features: browser defenses in the middleware, and post-quantum keys (AES-256-GCM on
Azure Key Vault, and ML-DSA signing on `FILESYSTEM`, GCP and AWS). Upgrading never changes the algorithm of a key,
ciphertext or signature you already have, and a downgrade to v1.1 stays possible
until you opt in.

The entries come in four groups. Finish the first two before you offer the others:

- **Required (R1–R8):** what the upgrade itself can break. R1–R4 are about Azure.
- **Check (C1–C3):** problems that exist on v1.1 too. v1.2.0 fixes at most part of
  each; the rest is in the app.
- **Opt-in (B1, B2):** browser defenses. Recommend them to every app that serves
  HTML pages.
- **Opt-in (P1–P5):** the move to post-quantum keys. Only when the user wants it.

First find which providers the app uses:

- Grep: `grep -rnE --include='*.go' 'go-bananas/(keys|secrets)/(azure|aws|gcp|vault)"' .`
  and `grep -rnoIE --exclude-dir=.git --exclude-dir=node_modules 'AZURE_KEY_VAULT|AWS_KMS|GOOGLE_CLOUD_KMS|HASHICORP_VAULT|KEY_FILESYSTEM_ROOT|CREATE_HSM_KEYS' .`

### Required

**R1. `azure.NewSigner` takes an `*azkeys.Client`.**

- Grep: `grep -rnE --include='*.go' 'go-bananas/keys/azure"' .` and
  `grep -rnE --include='*.go' '\.NewSigner([^A-Za-z0-9_]|$)' .`
- Affected if a file imports `keys/azure` under a name (not `_`) and uses the
  package function `azure.NewSigner`. It no longer compiles. `NewSigner` on a
  `keys.KeyManager` is unchanged.
- Fix: use the key manager. It signs in the same way as v1.1 did, and this form
  also compiles on v1.1, so you can make the change before the bump. **Keep the
  `keys/azure` import, as a blank import** if nothing else uses it. Without it the
  app builds and its tests can pass, but it stops at startup with `unknown or
  uncompiled key manager "AZURE_KEY_VAULT"`:

  ```go
  import _ "github.com/mikehelmick/go-bananas/keys/azure" // registers AZURE_KEY_VAULT

  km, err := keys.KeyManagerFor(ctx, &keys.Config{Type: "AZURE_KEY_VAULT"})
  if err != nil {
      return nil, err
  }
  return km.NewSigner(ctx, "my-vault/my-key/"+version) // VAULT/KEY/VERSION
  ```

  That fits an app whose old client used `auth.NewAuthorizerFromEnvironment` or a
  variant of it. If the app built a custom authorizer, build the new client
  yourself. **[decision]** the `azidentity` credential: it must be the identity
  used today. Don't default to `DefaultAzureCredential`, which tries several and
  may pick another one.

  ```go
  client, err := azkeys.NewClient("https://my-vault.vault.azure.net", cred, nil)
  if err != nil {
      return nil, err
  }
  return azure.NewSigner(ctx, client, "my-key", version) // no vault URL argument
  ```

**R2. Some Azure login setups now stop at startup.**

Applies to `keys/azure` and `secrets/azure`. The variable names and their order
are those of v1.1: client secret, certificate, username and password, then managed
identity. Most setups that could now reach a different identity are errors instead.

- Grep (names only, never values):
  `grep -rnoIE --exclude-dir=.git --exclude-dir=node_modules 'AZURE_[A-Z_]+|(MSI|IDENTITY)_ENDPOINT|MSI_SECRET|IDENTITY_HEADER|DEFAULT_IDENTITY_CLIENT_ID' .`,
  `grep -rnoiIE --exclude-dir=.git --exclude-dir=node_modules 'azure_?(usgovernment|china|german|stack)(cloud)?' .` and
  `grep -rnoiIE --exclude-dir=.git --exclude-dir=node_modules 'service[ _-]?fabric|azure[ _-]?arc|hybridcompute|connectedmachine|container_?apps?|cloud[ _-]?shell' .`
- Affected if an Azure provider is in use and one of these holds. The platform
  sets some of these variables, so they may not be in the repo. **Ask the user
  where the app runs and which login it uses.**

  | Setup | Fix |
  |---|---|
  | Managed identity on Service Fabric or an Azure Arc machine | Client secret or certificate |
  | Managed identity on a host that sets `IDENTITY_ENDPOINT` and `IDENTITY_HEADER` but not `MSI_ENDPOINT` | Client secret or certificate |
  | `MSI_ENDPOINT` and `MSI_SECRET` set, with `DEFAULT_IDENTITY_CLIENT_ID` but no `AZURE_CLIENT_ID` | Set `AZURE_CLIENT_ID` to the identity in use today |
  | Azure Cloud Shell with `AZURE_CLIENT_ID` | Unset `AZURE_CLIENT_ID` there |
  | Client secret, certificate or username login without `AZURE_CLIENT_ID` | Set `AZURE_CLIENT_ID` |
  | `AZURE_ENVIRONMENT` names a cloud other than the public one | None: only the public cloud is supported |

- Not errors, but tell the user:
  - A warning that `MSI_ENDPOINT` and `IDENTITY_ENDPOINT` differ means that the app
    may now get another managed identity than on v1.1. Ask the user to check which
    identity it uses.
  - Only one of `AZURE_USERNAME` and `AZURE_PASSWORD`, or
    `AZURE_CERTIFICATE_PASSWORD` without `AZURE_CERTIFICATE_PATH`, still means
    managed identity, now with a warning.
  - `AZURE_KEYVAULT_RESOURCE` is ignored with a warning. Remove it.
  - Without `AZURE_TENANT_ID`, a secret, certificate or username login uses a
    shared tenant name. Set it.
  - `AZURE_CLIENT_CERTIFICATE_PATH` and `AZURE_AUTHORITY_HOST` are not read, as
    in v1.1. The certificate variable is `AZURE_CERTIFICATE_PATH`.
  - `AZURE_FEDERATED_TOKEN_FILE` alone still means managed identity, as in v1.1.
    Workload identity needs `AZURE_USE_WORKLOAD_IDENTITY=true` with
    `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and the token file, and no other
    credential variable.
- Fix, **[decision]**: apply the row that matches. Every row changes production
  configuration, and a new identity also needs access to the vault, so ask first.
  The user sets secret values; you never handle them.

**R3. Azure errors can't be unwrapped to SDK types, and their text changed.**

- Grep: `grep -rnE --include='*.go' 'DetailedError|go-autorest|azure-sdk-for-go/(services|profiles)|azcore\.ResponseError' .`
  and `grep -rnoIE --exclude-dir=.git --exclude-dir=node_modules 'StatusCode=[0-9]*|Service returned an error|Failure responding to request|(Secret|Key)NotFound' .`
- Affected if code handles an error from `keys/azure` or `secrets/azure` with
  `errors.As` and `autorest.DetailedError`. It **still compiles** and never
  matches again. `*azcore.ResponseError` doesn't match either. Also affected if
  code, tests, log filters or alerts match the old text. An error now ends in
  `azure key vault returned status 404 (SecretNotFound)`, without URL or body.
  A network error no longer has the URL. A login failure ends in
  `azure client-secret authentication failed with status 401`.
- Fix: `errors.Is` with `context.Canceled` and `context.DeadlineExceeded` still
  works. No exported type or function gives the status, so **[decision]** drop the
  special case, or match `returned status 404` in the text and cover it with a
  test. A test that builds an `autorest.DetailedError` by hand still passes and
  proves nothing: use an `azkeys.Client` with a fake credential and a transport that
  returns 404. Update log filters and alerts.

**R4. Azure network traffic and audit logs change.**

- Grep: `grep -rnoIE --exclude-dir=.git --exclude-dir=node_modules 'login\.microsoft(online)?\.com[A-Za-z0-9/._-]*|[A-Za-z0-9*-]*\.?vault\.azure\.net|oauth2/token|169\.254\.169\.254' .`
  Alert rules are often kept elsewhere: ask the user about alerts on Key Vault 401
  and 403 responses.
- Affected if outbound traffic is filtered by URL path or API version, or if
  alerts fire on Key Vault 401 or 403 responses:
  - Client secret, certificate and username logins use the Entra v2.0 token
    endpoint and fetch discovery documents. The host is still
    `login.microsoftonline.com`.
  - The first request to each vault is sent without a token and gets a 401. This
    is normal.
  - The Key Vault API version is newer.
  - `Encrypt` and `Decrypt` with an RSA key look up the key type once per key
    version. An identity without the key `get` permission gets a 403 on that
    lookup and carries on, so v1.2.0 needs **no new permission** for existing
    keys. Each process repeats the 403 up to every 5 minutes for each key version,
    so audit logs and alerts keep seeing it until `get` is granted.
  - `Encrypt` with an RSA key logs a one-time warning that recommends an AES key.
- Fix: allow the host rather than exact paths, and adjust the alerts. Firewall and
  alert changes are production changes: ask first.

**R5. `FILESYSTEM` rejects a signing key that isn't what its metadata says.**

- Grep: `grep -rnE --include='*.go' 'keys\.NewFilesystem|FilesystemRoot|KEY_FILESYSTEM_ROOT' .`
- Affected only if someone placed a signing key file by hand, on a curve other than
  P-256, in a directory that has a `metadata` file. `NewSigner` and
  `SigningKeyVersions` now return an error. Keys made by the package are
  unaffected, and so is a key file with no `metadata` next to it.
- Fix: ask the user whether such keys exist; don't read key files. **[decision]**
  replace the key with a P-256 key from `CreateKeyVersion`.

**R6. Static files behind `RequireSession` lose CDN caching.** (Also in v1.1.6.)

- Grep: `grep -rnE --include='*.go' 'ConfigureStaticAssets|RequireSession|RequireNamedSession|Cache-Control' .`
- Affected if a CDN or proxy caches the app's responses, and static files or other
  public pages are on a router that uses `RequireSession`. Every response with a
  session cookie is now `Cache-Control: private`. Nothing breaks, but the CDN stops
  caching them.
- Fix: register those routes on the outer router, and put `RequireSession` and what
  follows it on a subrouter (`app := r.NewRoute().Subrouter()`), as in the
  `go-bananas-middleware` skill. Make sure that no page that needs a session or CSRF
  ends up on the outer router.
- Before the upgrade, those files were sent with the cookie and marked public. Tell
  the user to purge the CDN's cache, and ask whether it stores responses with
  `Set-Cookie`. If it does, sessions may have been exposed: rotating the cookie keys
  signs everyone out. **[decision]**

**R7. Key provider details: digest lengths, signer types, error text.**

- Grep: `grep -rnE --include='*.go' 'gcpkms\.Signer|ecdsa\.PrivateKey|vaultapi\.ResponseError|permission denied|err\.Error\(\)' .`
- Affected if the app:
  - asserts a signer to `*gcpkms.Signer`, or a `FILESYSTEM` signer to
    `*ecdsa.PrivateKey`. For an ECDSA key it now fails, and an assertion without
    `, ok` panics. Use the `crypto.Signer` interface. A JWT library that needs an
    `*ecdsa.PrivateKey` already failed with cloud keys: use one that takes a
    `crypto.Signer`.
  - signs a whole message with a Vault or `FILESYSTEM` key. It now gets an error, unless the message
    is as long as the hash in the options, or exactly 32, 48 or 64 bytes long if they
    name none. See C2: this is a security bug today.
  - matches text in Vault or AWS errors. The response body is no longer in it, except
    for the code and message of an AWS service error. Use `errors.As` with the SDK's
    type and check the status or code.

**R8. Session changes after an early flush.**

- Grep: `grep -rnE --include='*.go' '\.Flush\(\)|FlushError|NewResponseController' .`
- Affected if a handler behind `RequireSession` flushes before its first write and
  changes the session after that flush. The flush now sends the session cookie. With
  `GzipResponse`, v1.1 still saved those changes; now they are lost without an error.
- Fix: change the session, such as at login or logout, before the first flush or
  write.

### Check: these already matter on v1.1

**C1. Vault ignores AAD on transit keys created without `derived=true`.**

- Grep: `grep -rnE --include='*.go' 'go-bananas/keys/vault"|\.(Encrypt|Decrypt)\(' .`
  and `grep -rnoIE --exclude-dir=.git --exclude-dir=node_modules --exclude='*.tfstate*' --exclude='*.env*' 'transit/keys/[A-Za-z0-9_.-]*|vault_transit_secret_backend_key' .`
  (not Terraform state). For Terraform keys, also
  `grep -rnE --include='*.tf' -A12 'vault_transit_secret_backend_key' .`: without
  `derived = true`, the key is probably affected.
- Affected if the app passes non-empty AAD to `Encrypt` or `Decrypt` on Vault and
  the key isn't derived. Vault returns no error, and the data then decrypts with
  **any** AAD, so a check such as "this record belongs to this user" isn't
  happening. A key that Vault created by itself on the first `Encrypt` with AAD is
  derived.
- Check each key. Ask the user to run this, or to let you run it. It prints only
  `true` or `false`:

  ```sh
  vault read -field=derived transit/keys/NAME
  ```

- Fix, **[decision]**: `derived` can't be changed on an existing key. Follow the
  steps in P1 with a new key made with
  `vault write transit/keys/NEW type=aes256-gcm96 derived=true`. A derived key
  rejects empty AAD, so every caller must pass some. `DecryptAny` with AAD also
  needs the `read` capability on `transit/keys/NEW`, and makes one more request
  for each key it checks. If the AAD was never needed, stop passing it instead.

**C2. `signer.Sign` with `crypto.Hash(0)` or nil options.**

- Grep: `grep -rnE --include='*.go' '\.Sign\(.*(crypto\.Hash\(0\)|, *nil *\))' .`,
  then every signing call, for options on another line or in a variable:
  `grep -rnE --include='*.go' -A5 '\.Sign(Message)?\(' .`
- Affected if the signer comes from go-bananas. Look at what is passed as the
  second argument:

  | Passed | ECDSA key on v1.1 | ML-DSA key later |
  |---|---|---|
  | The message, options nil | `FILESYSTEM` signs **only the first 32 bytes**; anyone can swap the rest. GCP returns an error; AWS panics; Azure and Vault ignore the options and send it as a digest | Correct |
  | The message, `crypto.Hash(0)` | `FILESYSTEM`, GCP and AWS return an error; Azure and Vault as above | Correct |
  | A SHA-256 digest, options nil or `crypto.Hash(0)` | Works, or fails as above | **Signs the digest as if it were the message**, so `keys.Verify` rejects it |
  | A SHA-256 digest, `crypto.SHA256` | Correct | Returns an error |

  On v1.2.0, Vault and `FILESYSTEM` refuse a message unless it is 32, 48 or 64 bytes
  long (R7).

- Fix: `keys.Sign` hashes as the key needs. Pass the **message**, not a digest:

  ```go
  sig, err := keys.Sign(signer, msg)
  ```

  If the call passed a SHA-256 digest, existing verifiers accept the result
  unchanged. If it passed the message, signatures already made cover only 32
  bytes, and verifiers that also skip hashing reject the new ones.
  Tell the user this is a security bug today. The two sides can't change at the
  same moment, so:
  1. Deploy verifiers that try `keys.Verify` first and accept the old form only for
     records from before a fixed cutoff. **[decision]** the cutoff, and whether to
     accept the old form at all: while it is accepted, everything after the first 32
     bytes of those records can still be changed.
  2. Switch the signer to `keys.Sign`.
  3. Sign the old records again if they can be trusted, then remove the old form.

  `keys.Sign`
  supports P-256 and ML-DSA only. Calls such as `token.Sign(key)`, or `Sign` on
  RSA or Ed25519 keys the app made itself, aren't affected.

**C3. Sign-in code copied from `examples/ssr-oidc`.** The library isn't affected.

- Grep: `grep -rnE --include='*.go' 'strings\.(ToLower|EqualFold)\(|\.Subject\b|"sub"' .`,
  then read the login callback and the admin check.
- Affected if the app:
  - compares admin emails with `strings.ToLower` or `strings.EqualFold`. They match a
    few non-ASCII letters to ASCII ones, so two different addresses can compare
    equal. This matters if the identity provider verifies non-ASCII addresses.
  - accepts an ID token with an empty subject, and uses the subject to identify users.
  - stores claims of any length in the session cookie, which browsers limit to about
    4 KB.
- Fix: copy `foldEmail`, the subject check and the length limit from the current
  example.

### Opt-in: browser defenses

Without these options, `HandleCSRF` and `SecureHeaders` work as on v1.1. The options
don't compile on v1.1, so add them after the bump, and remove them before a
downgrade.

**B1. Refuse cross-origin requests in `HandleCSRF`.** This also stops a hostile
subdomain that plants its own session cookie and token.

- Grep: `grep -rn --include='*.go' 'HandleCSRF(' .` and
  `grep -rniE --include='*.go' 'form_post|response_mode|saml|X-Forwarded-Host' .`
- Fix, on **every** `HandleCSRF`:

  ```go
  p := http.NewCrossOriginProtection()
  // Behind a proxy that changes Host, add the app's own public origin:
  // if err := p.AddTrustedOrigin("https://www.example.com"); err != nil { return err }
  r.Use(middleware.HandleCSRF(h, middleware.WithCrossOriginProtection(p)))
  ```

- Affects a form or script on another origin **or subdomain** that posts to the app
  with a token: it now gets 401, and the log says `cross-origin request rejected`.
  **[decision]** ask the user whether such pages exist. `AddTrustedOrigin` allows one,
  but on every route.
- **`form_post` and SAML callbacks** belong on a subrouter without `HandleCSRF`,
  protected by single-use `state` and `nonce`, or by `InResponseTo` and the assertion
  signature. Don't trust the provider's origin instead.
- Don't copy `X-Forwarded-Host` into `r.Host`. A handler set with `SetDenyHandler` is
  not used. A nil value leaves the check off, with a startup warning.
- Docs: [Cross-origin check](https://mikehelmick.github.io/go-bananas/docs/sessions-and-csrf/#cross-origin-check).

**B2. Send isolation headers.**

- Grep: `grep -rnE --include='*.go' --include='*.js' --include='*.ts' --include='*.html' --include='*.tmpl' --exclude-dir=node_modules 'window\.open|\.opener|getUserMedia|geolocation|PaymentRequest|Cross-Origin-Opener-Policy|Permissions-Policy' .`
- Fix, on every `SecureHeaders`:

  ```go
  middleware.SecureHeaders(devMode, middleware.ServerTypeHTML,
      middleware.WithCrossOriginOpenerPolicy("same-origin"),
      middleware.WithPermissionsPolicy("camera=(), geolocation=(), microphone=()"))
  ```

- **[decision]** which browser features to turn off: leave out each one the app uses.
- Affects sign-in or payment in a **pop-up** that visits another origin:
  `window.opener` is `null` there and `popup.closed` is `true` at once. Sign-in by
  redirect isn't affected. Fix: signal with a `BroadcastChannel`, or see
  [Isolation headers](https://mikehelmick.github.io/go-bananas/docs/middleware-chain/#isolation-headers).
- If the app or its proxy already sets one of these headers, keep only one place.

### Opt-in: post-quantum keys

Start only if the user asks for it or agrees. The rules:

- **Every instance and every verifier runs v1.2.0 first,** including batch jobs
  and other services that share the keys. v1.1 can't read AES-format Azure
  ciphertext or use ML-DSA keys, and on `FILESYSTEM` it can't even list a key that
  has ML-DSA versions.
- **After opting in, going back to v1.1 isn't supported.** For Azure, switch
  `Encrypt` back to the RSA key without AAD and re-encrypt everything with v1.2.0
  first; values over 190 bytes don't fit a 2048-bit RSA key. For signing, switch the signer back to the
  ECDSA key first.
- What each provider offers:

  | Provider | Encryption | Signing |
  |---|---|---|
  | Azure Key Vault | RSA today; AES with P1 | ECDSA only: no post-quantum option |
  | Vault | AES already | ECDSA only in v1.2.0: offer no ML-DSA step |
  | `FILESYSTEM` | AES already | ML-DSA with P5 |
  | GCP | AES already, for symmetric keys | ML-DSA with P5, software keys only |
  | AWS | AES already, for symmetric keys | ML-DSA with P5 |

  For an app that signs with Azure or Vault, say that its signing stays ECDSA and
  skip P5. Don't suggest a different provider unless the user asks.

**P1. Move Azure encryption from RSA to AES.** This is the urgent one: data
encrypted with RSA and copied today can be read once a large quantum computer
exists. Re-encrypting protects from then on, **not** copies already taken; say so.

- Grep: `grep -rnE --include='*.go' '\.(Encrypt|Decrypt)\(' .` and
  `grep -rnE --include='*.go' '^[[:space:]]+(\*?keys\.KeyManager|[A-Za-z_]+[[:space:]]+keys\.KeyManager)[[:space:]]*(//.*)?$' .`
  (wrappers around a key manager)
- Affected if the app encrypts with `AZURE_KEY_VAULT` and an RSA key.
- Before you start, find out:
  - **Every place that holds ciphertext:** tables, files, queues, caches,
    backups, and other services that decrypt it. **[decision]** how long backups
    must stay readable; the old key has to live that long.
  - **What AAD to use. [decision]** Pick one that ties the data to its record, such
    as the table and row ID, or none. Readers and writers must pass the same one,
    and it can't change later without re-encrypting.
  - **Whether stored data can be trusted.** Anyone with the RSA public key can make
    ciphertext the app accepts, and anyone who can write to storage can move old
    ciphertext to another record. Re-encrypting with AAD makes both look genuine.
    **[decision]** how to check a plaintext against its record before saving it.
  - **Every RSA key version used.** An Azure key ID includes the version, so list
    each one. `DecryptAny` takes at most 8 keys.
  - **Where the key ID comes from.** It must come from configuration. If a key ID
    is stored next to the data, accept it only if configuration lists it.
  - **Whether a wrapper hides the manager.** `DecryptAny` with AAD needs the
    `keys.AADBinder` method. A struct that embeds `keys.KeyManager` doesn't have
    it, so new keys are skipped. The grep misses some forms, such as one-line
    structs, so also look at the type of each `Encrypt` receiver. Add:

    ```go
    func (w *W) BindsAAD(ctx context.Context, keyID string) (bool, error) {
        b, ok := w.KeyManager.(keys.AADBinder)
        if !ok {
            return false, fmt.Errorf("%T cannot report whether keys check AAD", w.KeyManager)
        }
        return b.BindsAAD(ctx, keyID)
    }
    ```

  - **Column sizes.** Look at the type of every column and field that holds
    ciphertext. RSA ciphertext has a fixed size (256 bytes for a 2048-bit
    key). AES ciphertext is the plaintext plus 33 bytes, and
    one call takes at most 4091 bytes of plaintext and AAD together.
- Fix, **[decision]** at every "Ask":
  1. **Upgrade every instance** to v1.2.0 and confirm that no v1.1 is left.
  2. **Ask, then create the AES key.** It needs a Premium vault. If Azure refuses,
     stop and tell the user; don't fall back to RSA.

     ```sh
     az keyvault key create --vault-name VAULT --name NEW \
         --kty oct-HSM --size 256 --ops encrypt decrypt
     ```

     **Ask, then grant** the app's identity `get`, `encrypt` and `decrypt` on it.
     AES keys need `get`. Put the full ID, `VAULT/NEW/VERSION`, in configuration;
     an AES key without a version doesn't work.
  3. **Deploy the reader everywhere, before anything writes with the new key.**
     It must already pass the AAD chosen above; a reader that still passes `nil`
     can't read the new data. Old data is still read, because of `NoAAD`.
     **Leave `Encrypt` on the old key with `nil` AAD for now:** an RSA key rejects AAD.
     List the new key first. Mark every RSA key `NoAAD`, because its data never
     had AAD, whatever the caller passed:

     ```go
     plaintext, usedKey, err := keys.DecryptAny(ctx, km, ciphertext, aad,
         keys.DecryptKey{ID: cfg.NewKey},
         keys.DecryptKey{ID: cfg.OldKey, NoAAD: true},
     )
     ```

     `ErrNoKeyMatched` also covers a missing permission or a network failure. To
     see the cause, call `km.Decrypt` with one key. Code that matches a status in
     the error text (R3) doesn't work on `DecryptAny` errors. While a `NoAAD` key
     is in the list, a match on it proves nothing about the AAD.
  4. **Ask, then switch `Encrypt`** to the new key in configuration. Pass exactly
     the AAD that every deployed reader passes. If readers pass none, keep `nil`.
     The key and the AAD must change together, so ship this code first with
     `WriteNew` false:

     ```go
     if cfg.WriteNew {
         return km.Encrypt(ctx, cfg.NewKey, plaintext, aad)
     }
     return km.Encrypt(ctx, cfg.OldKey, plaintext, nil) // RSA rejects AAD
     ```

  5. **Ask, then re-encrypt.** First report how many items there are, that a backup
     exists, and how to stop. The job must be safe to run twice (skip an item when
     `usedKey` is the new key), check each plaintext
     against its record as decided, decrypt its own result before saving, save only
     if the item didn't change meanwhile, and never log plaintext. If the app uses
     the RSA key to wrap its own data keys, make a new data key too: wrapping the
     same one again leaves copies of it readable.
  6. **Confirm nothing uses the old key.** The job finds no more items; then ask,
     and remove the old key from the `DecryptAny` list everywhere. Watch for
     `ErrNoKeyMatched`, and have the user check that the Key Vault audit log shows
     no decrypt with the old key over a full business cycle. Backups count as use.
  7. **Only then retire it.** Ask, and disable each version used (`az keyvault key
     set-attributes --vault-name VAULT --name OLD --version VERSION --enabled false`;
     without `--version` it changes only the latest). This can be undone. Wait
     again. Deleting is a separate question; once purged, everything still
     encrypted with it is lost.
- Afterwards: replace the AES key version well before 2^32 encryptions. A new
  version is a new key ID, so repeat from step 2, without `NoAAD`.
- **For Vault (C1)** the steps are the same, with the derived key as `NEW`, key IDs
  such as `NEW/1`, and `NoAAD: true` on the old key. Vault can't disable a key: to
  test step 7, remove `transit/decrypt/OLD` from the app's policy.

**P2. Verification code that accepts only ECDSA.**

- Grep: `grep -rnE --include='*.go' 'ecdsa\.Verify(ASN1)?\(|ParseECDSAPublicKey|ES256|jose\.|jwk' .`
- Affected if the public key can belong to a signing key you plan to move. An ML-DSA
  key can't be passed to `ecdsa.Verify*`, so the assertion or parser before that
  call fails; `keys.ParseECDSAPublicKey` returns an error. JWT code that signs with `ES256`
  needs a library with ML-DSA support on **both** sides; if there is none, that key
  stays ECDSA. Verifiers outside this repo count too: ask who else verifies.
- Fix: this is safe to do before any new key exists. Pass the message, not a
  digest, and take the algorithm from your own configuration, never from the key or
  the signed data:

  ```go
  // cfg.Alg is keys.ECDSAP256 today, keys.MLDSA65 after the move.
  if err := keys.Verify(pub, cfg.Alg, msg, sig); err != nil {
      return err
  }
  ```

  To parse a PEM public key of either kind, use `pem.Decode` and
  `x509.ParsePKIXPublicKey`. `keys.Verify` accepts ASN.1 signatures on P-256 only:
  leave P-384 keys and raw `r || s` signatures (`ecdsa.Verify`) on their own path.

**P3. Type assertions and parameters of type `*ecdsa.PublicKey` or `*ecdsa.PrivateKey`.**

- Grep: `grep -rnE --include='*.go' '\*ecdsa\.(PublicKey|PrivateKey)' .`
- Affected if the value comes from `signer.Public()` or is a go-bananas signer. For
  an ML-DSA key, `Public()` returns `*mldsa.PublicKey`, and the signer is never a
  standard library private key. An assertion without `, ok` **panics**. An
  assertion to `*ecdsa.PrivateKey` fails for every provider (R7).
- Fix: keep `crypto.PublicKey` and `crypto.Signer` as the types and call
  `keys.Verify` and `keys.Sign`. Where the kind matters, use a type switch with a
  `*mldsa.PublicKey` case (`crypto/mldsa`) and an error in `default`.

**P4. Places that store or send signatures and public keys.**

- Grep: `grep -rnoiE --include='*.sql' --include='*.hcl' --include='*.prisma' '(^|[^a-z0-9_])([a-z0-9_]{0,40}_)?(sig|signature|pub(lic)?_?key)(_[a-z0-9_]{1,20})?[^a-z0-9_[:space:]]?([[:space:]]+(bytea|blob|text|string|bytes|(var)?(char|binary)|character( varying)?)([[:space:]]*\([0-9]+\))?|[^a-z0-9_]|$)' .`
  (mostly names and types; for `.hcl` and `.prisma`, open the hit to see the size),
  `grep -rniE --include='*.go' '(signature|(^|[^a-z])sig|pub(lic)?_?key)[a-z0-9_]*[[:space:]].*(size|len|max|char|binary)[a-z_]*[ (:=]*[0-9]+' .`,
  `grep -rniE --include='*.go' '(sig|signature|pub(lic)?_?key)[a-z0-9_]*(size|len|max)[a-z_]*[ :=]+[0-9]+' .`,
  `grep -rnE --include='*.go' 'len\([A-Za-z_.]*([Ss]ig|[Ss]ignature|[Pp]ub|[Pp]ub(lic)?Key)\) *[<>=!]' .` and
  `grep -rniE --include='*.go' '(SetCookie|http\.Cookie|Header\(\)\.(Set|Add)|Header\.(Set|Add)|QRCode|qrcode).*sig' .`
- Affected if something limits the size. In bytes, before base64 (which adds a
  third):

  | | Public key (DER) | Signature |
  |---|---|---|
  | ECDSA P-256 | 91 | up to 72 |
  | ML-DSA-44 | 1334 | 2420 |
  | ML-DSA-65 | 1974 | 3309 |
  | ML-DSA-87 | 2614 | 4627 |

  Browsers cap a cookie at about 4096 bytes, so an ML-DSA-65 signature in base64
  (4412) doesn't fit in one. Check header limits at proxies, URLs and QR codes,
  message size limits, and indexes on these columns.
- Fix: widen columns and limits before the switch. **[decision]** for cookies, URLs
  and headers: send a reference instead, or keep ECDSA for that use.

**P5. Move signing from ECDSA to ML-DSA.** Less urgent than P1: a forger needs the
quantum computer while the old key is still trusted. Recommend `keys.MLDSA65`.

- Grep: `grep -rnE --include='*.go' 'CreateSigningKey|SigningKeyVersions|CreateKeyVersion|\.NewSigner\(' .`
- Affected if the app signs with a `FILESYSTEM`, GCP or AWS key. For Azure and
  Vault, stop here.
- Fix, after C2 and P2–P4 are done and deployed, with **[decision]** at every "Ask":
  1. **Upgrade every signer and verifier** to v1.2.0. A verifier not built on
     go-bananas needs ML-DSA (FIPS 204) with an empty context.
  2. **Ask, then create a new key under a new name.** A key keeps one algorithm for
     all its versions, so don't add a version to the ECDSA key.
     - `FILESYSTEM` and GCP:

       ```go
       pqm, err := keys.KeyManagerFor(ctx, &keys.Config{
           Type:          "GOOGLE_CLOUD_KMS",
           CreateHSMKeys: false, // GCP has ML-DSA only as software keys
           // For Type "FILESYSTEM", set FilesystemRoot as the app does today. If it
           // is empty, the keys are made in the working directory.
       })
       if err != nil {
           return "", err
       }
       creator, ok := pqm.(keys.SigningKeyAlgorithmCreator)
       if !ok {
           return "", keys.ErrUnsupportedAlgorithm // AWS and Vault
       }
       return creator.CreateSigningKeyWithAlgorithm(ctx, parent, "signer-mldsa65", keys.MLDSA65)
       ```

       On GCP, **[decision]** accept a software key; with `CreateHSMKeys` true, the
       default, the call returns `ErrProtectionLevelUnavailable`. Use a separate
       manager as above: setting `CREATE_HSM_KEYS=false` for the whole app also
       makes its new ECDSA keys software keys. A key made outside go-bananas must
       use a `PQ_SIGN_ML_DSA_*_EXTERNAL_MU` algorithm. On `FILESYSTEM`,
       `parent` can be `""`, and the new key has no version yet. Make the first one;
       its ID is the one for `NewSigner`:

       ```go
       versions, ok := pqm.(keys.KeyVersionCreator)
       if !ok {
           return "", errors.New("this provider cannot create key versions")
       }
       return versions.CreateKeyVersion(ctx, id) // id from the call above
       ```

     - AWS: go-bananas doesn't create the key.
       `aws kms create-key --key-spec ML_DSA_65 --key-usage SIGN_VERIFY`. The app
       needs `kms:GetPublicKey` and `kms:Sign` on it. A signer opened by alias stays
       on the key the alias named at that moment, so restart after moving an alias.
  3. **Publish the new public key** to every verifier, next to the old one, each with
     its own algorithm: keep a list of public key and algorithm pairs in
     configuration, and accept a signature if `keys.Verify` accepts it for one pair.
     Export the key with `x509.MarshalPKIXPublicKey(signer.Public())`.
     Changing production verifiers needs approval. Wait until all of them have it,
     including caches, and test with a signature from the new key.
  4. **Ask, then switch the signer** to the new key in configuration. To undo it,
     switch back; verifiers still accept both.
  5. **Keep the old key until its last signature expires.** Until then verifiers need
     the old public key. **[decision]** the date; if signatures never expire, sign
     the data again or keep the old public key for good.
  6. **Ask, then remove the old public key from every verifier.** Until you do, a
     forged ECDSA signature is still accepted, so the app isn't quantum-safe yet.
  7. **Only then retire the old key.** Ask, disable it, wait and watch for errors.
     Ask again before deleting it.

## Step 4: bump and verify

Set `TARGET` to the section you just applied. `v1.1` and `v1.2` select the latest
patch release of that line.

```sh
TARGET=v1.2 # v1.1 after Step 2, v1.2 after Step 3
go get github.com/mikehelmick/go-bananas@$TARGET
go mod tidy
go build ./...
go vet ./...
go test ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

- Use **Go ≥ 1.27.5** (older 1.27.x has reachable standard library
  vulnerabilities, including GO-2026-7037 in `net/http`).
  The module's `go` directive stays `1.27`, so bump CI and build images
  yourself.
- With a replace directive, update the replaced checkout instead of `go get`.
  `go list -m` still shows the old version then; report the checkout's version.
- If the build fails on **v1.2**, it is almost certainly entry R1, the only
  source break in the release.
- If the build fails on **v1.1**, it is almost certainly entry 21 or entry 5:
  `TemplateConfig` gained an `AllowedHosts` field, so an **unkeyed** struct
  literal (`middleware.TemplateConfig{"name", "https://…", id, tag, devMode, nil}`)
  no longer compiles. Rewrite it with field names.
- Apply the non-decision fixes from the section you are on, then re-run the block
  above. Fixes that call `keys.Sign`, `keys.Verify` or `keys.DecryptAny` compile
  only after the bump to v1.2.
- **Start the app once,** or call `KeyManagerFor` and `SecretManagerFor` in a test
  for each provider it uses. A missing provider import shows up only then.
- **v1.2 with Azure:** tests rarely build the real credential, so a passing build
  doesn't show that login works. Ask the user to start one non-production
  instance with production's identity type, and to confirm that it logs
  `selected azure credential` with the expected `type`, reads a secret, and
  decrypts something v1.1 encrypted.
- **Coming from v1.0.x:** after v1.1 passes, go back to Step 3. You are not done
  until the block passes on v1.2 too.

## Step 5: report

Tell the user, in short lists:

1. **Version:** from → to, and the Go toolchain in use. From v1.0.x, say that both
   sections were applied, and report each one.
2. **Changed:** each fix you applied, with file:line.
3. **Needs a human decision:** every **[decision]** item that applies. Typical
   ones: `WithSSLHost` vs `WithTrustedHostHeaders`+`WithAllowedHosts` (and which
   hosts to pin even without a proxy); whether to
   send `WithHSTSPreload`; SameSite=None for `form_post`/SAML; the
   `CheckSessionMaxAge` duration; the upload body limit; Azure AAD; the deploy
   strategy for split cookies; `email_verified` policy. For v1.2: the Azure
   credential when the current setup stops at startup (R2); Vault keys that don't
   check AAD (C1); signing calls that cover only part of the message (C2); other
   origins that post to the app (B1); which browser features to turn off (B2).
4. **Behavior changes with no code change:** for example, Vault now reads the
   latest version, `ServeHTTPHandler` timeouts, and dropped v1.0 split cookies.
   For v1.2: Azure error text, the extra 401 per vault and the RSA warning (R3,
   R4).
5. **Post-quantum status (v1.2):** which keys are quantum-safe now, which could be
   (P1, P5), and which can't be yet (Azure and Vault signing). If a move is in
   progress, name the step reached and what must not be done yet.
6. **Verification:** build, test and `govulncheck` results for each version, and
   what was not checked, such as a real Azure login.

Don't claim an item is clear without having grepped for it.
