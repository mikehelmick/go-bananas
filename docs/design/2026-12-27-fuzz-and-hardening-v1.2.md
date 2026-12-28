# Attacker-focused fuzzing and hardening for v1.2.0

Status: approved · Author: Mike Helmick · 2026-12-27

## Goal

Before v1.2.0 merges, fuzz everything an outsider can influence and fix what that
finds. Add two opt-in browser defenses, and close four gaps in the repository's
settings.

## Decisions

| ID | Decision | Door |
|---|---|---|
| D1 | Attacker-focused: whole requests, session sequences, cloud replies, stored ciphertext, all new crypto. Each target checks a security rule, not only "no panic". | two-way |
| D2 | Go's native fuzzing. No new dependency. | two-way |
| D3 | The PRs stack on #105, so the suite covers the v1.2.0 code. | two-way |
| D4 | Findings are fixed openly in the PRs, also when v1.1.5 is affected. The owner sees a security fix locally before it is pushed, merges fast, and files a GHSA if it merits one. | one-way |
| D5 | The settings and both features are part of v1.2.0. | two-way |
| D6 | The features are opt-in. Without the options, `HandleCSRF` and `SecureHeaders` behave as before. The bug fixes apply to every app. | two-way |
| D7 | Public API: `WithCrossOriginProtection(*http.CrossOriginProtection) CSRFOption`, `WithCrossOriginOpenerPolicy(string) SecureOption`, `WithPermissionsPolicy(string) SecureOption`. | one-way |
| D8 | The cross-origin check runs before the token check. Both failures give the same 401 page; only the log tells them apart. It runs after the safe-method check and before `HandleCSRF` reads the body, so an oversized cross-origin form gets 401, not 413. | one-way once released |
| D9 | The cross-origin check is `(*http.CrossOriginProtection).Check`. A deny handler set on it is not used, because of D8; the GoDoc says so. Nil means off, with a startup warning. | one-way once released |
| D10 | The whole-request harness is a test-only package, `internal/apptest`, with the recommended middleware chain. The OIDC sequence uses the example app's existing harness. | two-way |
| D11 | Every new target runs at least 10 minutes on the owner's machine, and every existing one 2 minutes, before anything is pushed. CI never sees a new target first. | two-way |
| D12 | Nightly CI splits the targets over 4 jobs. Its public log names only the package, target and result, never the input. Pull requests run only the seeds and saved inputs, through `make test-acc` and `make test-examples`. | two-way |
| D13 | `ci.yml` runs on every pull request, not only those to `main`, so stacked PRs get checks. This is the first PR of the stack. | two-way |
| D14 | The required-checks rule goes on after #96–#105 merge. Those PRs have no check results until they target `main` and are pushed again, so the rule would block them. The rule requires branches to be up to date, because a check result belongs to a commit, not to its base. | two-way |
| D15 | Targets have limits: inputs over 64 KiB are skipped, and nothing leaves the process except to a loopback test server. | two-way |
| D16 | A saved input is rewritten by hand to the smallest synthetic case, with fake credentials only. | two-way |
| D17 | Remote ECDSA signatures are verified against the signer's public key before they are returned, as ML-DSA signatures already are. This replaces D29 of the post-quantum design for the cloud signers. | two-way |
| D18 | v1.1.6 has only the session-cookie caching fix (GHSA-wxmr-332r-c49g) and the example app's admin-email fix, so that it is quick to review and safe to install. The other fixes ship in v1.2.0 only, and the release notes say so. Changed on 2026-12-28; before, every security fix was to ship in v1.1.6. | one-way |
| D19 | v1.1.6 waits for the fuzz run, in case that finds another fix for it. Until then the fixes stay local. | two-way |
| D20 | A `FILESYSTEM` ECDSA signer refuses input that is not as long as a digest, like the Vault signer. It is a wrapper, no longer an `*ecdsa.PrivateKey`. Added on 2026-12-28 at the owner's request. This replaces the rest of D29 of the post-quantum design. | one-way once released |

## Design

### Whole requests: `internal/apptest`

An app with the recommended chain from `examples/ssr-oidc`, `MutateMethod` around
the router, and these routes: a public page, a login that sets a principal, a
private page, a state-changing route for each method, a form with `form.Bind`, a
redirect with `response.Back`, and static files. Each handler records that it ran.

| Target | Input | Rules |
|---|---|---|
| `FuzzRawRequest` | bytes, parsed by `http.ReadRequest` | no recovered panic, and no 5xx; no state change without the session's token; no private page without a login; `Location` is relative or on an allowed host; no response has both `Set-Cookie` and `Cache-Control: public`; responses from a matched route have the security headers; a canary with `<"'&` never appears unescaped in HTML |
| `FuzzSessionSequence` | a list of operations: visit, log in, log out, post with the right, wrong, missing or another session's token, change or swap cookies, let the session idle, rotate the cookie key | the same rules, and: an accepted cookie holds exactly the values the server issued under that name; logging out ends the login in a browser that does not restore an old cookie; one session's token never works in another; a session survives key rotation while the old key is kept, and ends when it is removed |
| `FuzzOIDCSequence` (example app) | order and content of login, callback, replay, and identity provider replies | a login needs the state, nonce and signature of that flow; each flow works once in a browser that does not restore an old cookie; failure leaves no flow state |

The app runs in production mode with `r.TLS` set and an allowlist, with a separate
plain-HTTP case. Requests whose `Host` the real server would reject are skipped.
The HTTPS redirect, the bad-host reply and mux's path redirect are the only
responses exempt from the header rule. `/readyz` may return 503.

`session`, `webctx` and `server` get their own small targets for typed getters on
hostile session values and for the health handlers.

### Crypto and stored data

| Target | Rules |
|---|---|
| `FuzzSignVerify` | a signature from `keys.Sign` verifies; a change to the message, key or algorithm does not, nor does a flipped bit in the signature |
| `FuzzVerifyArbitrary` | arbitrary signature bytes never verify and never panic |
| `FuzzDecryptAny` | the result is the plaintext of the key that wrote it; with AAD, only a key that checks AAD, or one marked `NoAAD`, is used; at most 8 keys |
| `FuzzFilesystemMetadata` | arbitrary metadata and key files give an error or a key of the stated algorithm; a key without metadata is an ECDSA key, as documented |
| `FuzzMu` | `mldsamu.Compute` equals signing the message with the standard library |

### Cloud replies

Each provider gets a transport that returns fuzzed status, headers and body.

| Target | Rules |
|---|---|
| `FuzzAzureReply`, `FuzzAWSReply`, `FuzzGCPReply`, `FuzzVaultReply` | no panic; `Encrypt` never succeeds with an empty ciphertext; `Decrypt` succeeds only if the reply has a plaintext field, which may be empty; a signature that is returned verifies; a canary in the reply or plaintext is never in an error or log, except in the code and message of a service error from AWS or Google Cloud, and in a key's type or version number |
| `FuzzSecretReply` in `secrets/azure`, `secrets/aws`, `secrets/gcp`, `secrets/vault` | no panic; no success without a value; the canary is never in an error or log, with the same exception for service errors |

A reply comes over TLS from the cloud provider, so a bug here is a robustness
problem, not a remote attack, unless it leaks a secret or accepts a forged signature.

### Features

- `HandleCSRF`: if set, `Check(r)` runs where D8 says. The token check follows, and
  is still needed: a request with neither `Sec-Fetch-Site` nor `Origin` passes `Check`.
- With `MutateMethod`, `Check` and its bypass patterns see the overridden method. An
  override only gives PUT, PATCH or DELETE, so it cannot make a request look safe.
- `SecureHeaders`: sets each header if its value is not empty.
- Docs recommend `same-origin` for the opener policy and turning off unused browser
  features. Advice for login pop-ups is written after a test in a real browser.
- Docs for `form_post` and SAML: put the callback on a subrouter without
  `HandleCSRF`, protected by single-use state and nonce, or by `InResponseTo` and the
  assertion signature. Do not trust the identity provider's origin: that exempts it
  on every route.
- Docs for a proxy that changes `Host`: add the public origin with
  `AddTrustedOrigin`. Never copy `X-Forwarded-Host` into `r.Host`.
- `FuzzCrossOrigin`: with the option on, a non-safe request whose `Sec-Fetch-Site` is
  set and is not `same-origin` or `none` never reaches a handler, even with a valid
  token, unless its origin is trusted or a bypass pattern matches. This includes
  `same-site`: a hostile subdomain can plant its own cookie and token.

### Settings

The owner approves each change when it is made.

| Setting | When |
|---|---|
| Secret scanning and push protection | first |
| Approval for workflow runs from outside contributors | with F0 |
| Require `test`, `lint` and CodeQL to pass on `main` | after #96–#105 merge (D14), with the check names taken from a real PR. CodeQL ran only on a schedule; F0 added pull requests. |
| Immutable releases | before v1.2.0 is published, after a dry run |

## Phases

1. **Fuzz the framework** — works when: every rule in the first two tables has a
   target that ran for 10 minutes with no open finding. PRs: F0 CI triggers, F1 app harness, F2
   OIDC and sessions, F3 crypto.
2. **Fuzz the providers** — works when: the same for the third table. PRs: F4 keys,
   F5 secrets.
3. **Browser defenses** — works when: a cross-site POST with a valid token is
   refused in an end-to-end test, and an app without the options sends the same
   responses as before. PRs: F6.
4. **Keep it running** — works when: a manual run of the nightly job passes in all
   4 shards, and a stacked PR shows checks. PRs: F7, then the settings.

A fix goes in the PR of the target that found it, with the input saved as a test.

## Validation

- Harness: `make fuzz` exists. Phase 1 builds the whole-app harness.
- **Each target must be able to fail.** For each rule, break the code on purpose
  (for example, skip the token check), confirm that the target or its seeds fail,
  and undo it. The PR description lists these.
- Every PR: `make test-acc test-examples lint generate-check tabcheck vulncheck`.

## Security

`design-security-reviewer` ran on 2026-12-27. Its findings about the design are folded
into D8, D9, D12–D17, the rules above and the settings order. Bugs that it found in
the code are handled under D4, each in the PR that fixes it.

## Rollout

### Library / SDK

- **Version:** v1.2.0, with the post-quantum work. The release notes, docs and
  upgrade skill get the new options.
- **Compatibility:** additions only (D6). A fix for a finding may reject input that
  v1.1 accepted; the release notes list each one.
- **Downgrade:** remove the new options first; v1.1 does not have them.

## Open questions (agreed to stay open)

None.
