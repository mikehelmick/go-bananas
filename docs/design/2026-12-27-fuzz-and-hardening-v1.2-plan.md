# Fuzzing and hardening (v1.2.0) implementation plan

**Goal:** Build the targets, options and CI changes in the design, run them, and fix what they find.

**Spec:** [2026-12-27-fuzz-and-hardening-v1.2.md](2026-12-27-fuzz-and-hardening-v1.2.md)

**Tech stack:** Go 1.27.5, `testing.F`, gorilla/mux, existing test fakes. No new dependency.

## Global constraints

- Targets are `Fuzz<Thing>` in `<pkg>/fuzz_test.go`. Seeds go in `f.Add`. An input that found a bug is saved in `<pkg>/testdata/fuzz/Fuzz<Thing>/`.
- Skip inputs over 64 KiB. No sleeps, no real clock where a fake one works, no network except loopback.
- A target runs at least 1,000 executions per second on one worker if it stays in the process, and 50 with ML-DSA or RSA. If it is slower, move setup out of `f.Fuzz`.
- For each rule: break the code, see the target fail, undo. List it in the PR.
- Run each new target for 10 minutes locally before a commit is offered for push: `go test ./PKG -run '^$' -fuzz '^NAME$' -fuzztime 10m -parallel 4`, at most 2 at a time.
- A security finding is shown to the owner before anything is pushed (D4).
- Before each PR: `make test-acc test-examples lint generate-check tabcheck vulncheck`.

## Review focus

- A target that passes because its setup fails early: count the requests that reach a handler in the seeds, and fail if there are none.
- Rules that repeat the code under test instead of stating the expected result.
- Flaky targets: map order, time, and shared state between runs.
- `CrossOriginProtection` with a proxy that changes `Host`, and with old browsers that send no `Sec-Fetch-Site`.
- Options given nil or an empty string.

## Phase 1: fuzz the framework

### PR F1: whole requests

**Files:** create `internal/apptest/doc.go`, `internal/apptest/app_test.go`, `internal/apptest/fuzz_test.go`.

**Produces:** `newApp(tb testing.TB) *testApp`; `(*testApp).serve(r *http.Request) *httptest.ResponseRecorder`; `(*testApp).ran() []string`, the handlers that ran since the last call; `(*testApp).login(tb) (cookies []*http.Cookie, token string)`.

- [ ] Write `TestApp`: login, form post with a token, and a redirect work; a post without a token does not.
- [ ] Write `FuzzRawRequest(f)` with input `raw []byte, loggedIn bool` and the rules in the design. Seeds: each route and method, multipart and urlencoded forms, `_method`, duplicate headers, absolute-form URLs, odd `Host`, `X-Forwarded-*`, `Range`, `Referer`, encoded and dotted static paths.
- [ ] Write `FuzzSessionSequence(f)` with input `ops []byte`: one byte for the operation, one for its argument, at most 64 operations, over 2 browsers.
- [ ] Break and undo: skip the token compare; skip `RequireAuthenticated`; drop the allowed-hosts check in `response.Back`; turn off one header; print a form value with `template.HTML`.
- [ ] Run, fix, save inputs, commit.

### PR F2: OIDC and session values

**Files:** modify `examples/ssr-oidc/fuzz_test.go`; create `session/fuzz_test.go`, `webctx/fuzz_test.go`, `server/fuzz_test.go`.

- [ ] Write `FuzzOIDCSequence(f)` with input `ops []byte, claims []byte`, on `newOIDCTestApp` and `newFakeIDP`.
- [ ] Write `FuzzSessionGetters(f)`: values of any registered type under each session key; getters return the zero value and never panic.
- [ ] Write `FuzzTemplateMapTitle(f)` and `FuzzReadyz(f)`: check names and errors never appear in the response unless documented.
- [ ] Break and undo: accept any state; skip the nonce compare; keep the flow state after a failure.
- [ ] Run, fix, save inputs, commit.

### PR F3: crypto

**Files:** modify `keys/fuzz_test.go`; create `internal/mldsamu/fuzz_test.go`.

- [ ] Write `FuzzSignVerify`, `FuzzVerifyArbitrary`, `FuzzDecryptAny`, `FuzzFilesystemMetadata` and `FuzzMu`. Make keys once per process. `FuzzDecryptAny` uses an in-memory manager whose keys differ in whether they check AAD.
- [ ] Break and undo: ignore `alg` in `Verify`; use a key although `BindsAAD` is false; skip the metadata compare; change one byte of the μ prefix.
- [ ] Run, fix, save inputs, commit.

## Phase 2: fuzz the providers

### PR F4: key providers

**Files:** modify `keys/azure/fuzz_test.go`; create `keys/aws/fuzz_test.go`, `keys/gcp/fuzz_test.go`, `keys/vault/fuzz_test.go`. Change the existing fakes to take `testing.TB`.

- [ ] Write the four reply targets with input `op uint8, status uint16, body []byte`. Seeds are valid replies from the existing fakes, so the fuzzer starts from the right shape. GCP takes `proto.Unmarshal` of the body.
- [ ] Break and undo: skip local signature verification; accept any IV length; wrap the SDK error unchanged.
- [ ] Run, fix, save inputs, commit.

### PR F5: secret providers

**Files:** create `secrets/azure/fuzz_test.go`; modify `secrets/aws/fuzz_test.go`, `secrets/vault/fuzz_test.go`.

- [ ] Write `FuzzSecretReply` in each, with the same input.
- [ ] Break and undo: include the body in the error.
- [ ] Run, fix, save inputs, commit.

## Phase 3: browser defenses

### PR F6: cross-origin check and isolation headers

**Files:** modify `middleware/options.go`, `middleware/csrf.go`, `middleware/secure.go` and their tests, `middleware/fuzz_test.go`, `examples/ssr-oidc/main.go`, `docs/content/en/docs/sessions-and-csrf.md`, the middleware docs page, the release checklist, and both skills that cover middleware and upgrades.

**Produces:**

```go
func WithCrossOriginProtection(p *http.CrossOriginProtection) CSRFOption
func WithCrossOriginOpenerPolicy(policy string) SecureOption
func WithPermissionsPolicy(policy string) SecureOption
```

- [ ] Write the tests first: a cross-site POST with a valid token gets the same status and body as a bad token; same-origin passes; a trusted origin passes; no headers passes and still needs a token; nil is off; a deny handler on `p` is not called; an overridden method is checked; each header is sent only if set; without options, responses equal those from before.
- [ ] Implement.
- [ ] Write `FuzzCrossOrigin(f)` with input `method, secFetchSite, origin, host string, validToken bool`.
- [ ] Use all three options in the example app.
- [ ] Break and undo: run the check after the handler; ignore its error.
- [ ] Run, commit.

## Phase 4: keep it running

### PR F7: CI

**Files:** modify `Makefile`, `.github/workflows/fuzz.yml`, `.github/workflows/ci.yml`, `CONTRIBUTING.md`.

- [ ] `make fuzz` takes `FUZZ_SHARD=i/n` and runs every n-th target of the sorted list. Test that the 4 shards together list each target once.
- [ ] `fuzz.yml` runs a matrix of 4 shards with `fail-fast: false`. A failure still uploads nothing.
- [ ] Remove the `branches` filter from `pull_request` in `ci.yml`. The job keeps `contents: read` and uses no secrets.
- [ ] Run every existing target for 2 minutes locally, and fix what that finds.
- [ ] `CONTRIBUTING.md`: how to run one target, and how to save an input that found a bug.

### Settings (owner approves each)

- [ ] Secret scanning and push protection. Test keys in `testdata` may raise alerts; close them as "used in tests".
- [ ] Immutable releases, before v1.2.0 is published.
- [ ] After #96–#105 merge: require `test`, `lint` and CodeQL on `main`.
