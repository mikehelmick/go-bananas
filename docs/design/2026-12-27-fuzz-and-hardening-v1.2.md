# Attacker-focused fuzzing and hardening for v1.2.0

Status: draft · Author: Mike Helmick · 2026-12-27

## Goal

Before v1.2.0 merges, fuzz everything an outsider can influence and fix what that
finds. Add two opt-in browser defenses, and close three gaps in the repository's
settings.

## Decisions

| ID | Decision | Door |
|---|---|---|
| D1 | Attacker-focused: whole requests, session sequences, cloud replies, stored ciphertext, all new crypto. Each target checks a security rule, not only "no panic". | two-way |
| D2 | Go's native fuzzing. No new dependency. | two-way |
| D3 | The PRs stack on #105, so the suite covers the v1.2.0 code. | two-way |
| D4 | Findings are fixed openly in the PRs, also when v1.1.5 is affected. The owner sees a security fix locally before it is pushed, merges fast, and files a GHSA if it merits one. | one-way |
| D5 | The settings and both features are part of v1.2.0. | two-way |
| D6 | The features are opt-in. An app that changes nothing behaves as before. | two-way |
| D7 | Public API: `WithCrossOriginProtection(*http.CrossOriginProtection) CSRFOption`, `WithCrossOriginOpenerPolicy(string) SecureOption`, `WithPermissionsPolicy(string) SecureOption`. | one-way |
| D8 | The cross-origin check runs before the token check. Both failures give the same response; only the log tells them apart. | two-way |
| D9 | The cross-origin check is `(*http.CrossOriginProtection).Check`. A deny handler set on it is not used, because of D8. Nil means off. | two-way |
| D10 | The whole-request harness is a test-only package, `internal/apptest`, with the recommended middleware chain. The OIDC sequence uses the example app's existing harness. | two-way |
| D11 | Every new target runs at least 10 minutes on the owner's machine, and every existing one 2 minutes, before anything is pushed. CI never sees a new target first. | two-way |
| D12 | Nightly CI splits the targets over 4 jobs. Pull requests run only the seeds and saved inputs, as part of `make test-acc`. | two-way |
| D13 | `ci.yml` runs on every pull request, not only those to `main`, so stacked PRs get checks. | two-way |
| D14 | The required-checks rule goes on after #96–#105 merge. Those PRs have no check results until they target `main` and are pushed again, so the rule would block them. | two-way |
| D15 | Targets have limits: inputs over 64 KiB are skipped, and nothing leaves the process except to a loopback test server. | two-way |

## Design

### Whole requests: `internal/apptest`

An app with the recommended chain from `examples/ssr-oidc`, `MutateMethod` around
the router, and these routes: a public page, a login that sets a principal, a
private page, a state-changing route for each method, a form with `form.Bind`, a
redirect with `response.Back`, and static files. Each handler records that it ran.

| Target | Input | Rules |
|---|---|---|
| `FuzzRawRequest` | bytes, parsed by `http.ReadRequest` | no 5xx and no recovered panic; no state change without the session's token; no private page without a login; a redirect stays on an allowed host; every response has the security headers; input never appears unescaped in HTML |
| `FuzzSessionSequence` | a list of operations: visit, log in, log out, post with the right, wrong, missing or another session's token, change or swap cookies, let the session idle, rotate the cookie key | the same rules, and: a changed cookie never gives a login; logging out ends the login in that browser; one session's token never works in another |
| `FuzzOIDCSequence` (example app) | order and content of login, callback, replay, and identity provider replies | a login needs the state, nonce and signature of that flow; each flow works once; failure leaves no flow state |

`session`, `webctx` and `server` get their own small targets for typed getters on
hostile session values and for the health handlers.

### Crypto and stored data

| Target | Rules |
|---|---|
| `FuzzSignVerify` | a signature from `keys.Sign` verifies; a change to the message, signature, key or algorithm does not |
| `FuzzVerifyArbitrary` | arbitrary signature bytes never verify and never panic |
| `FuzzDecryptAny` | the result is the plaintext of the key that wrote it; with AAD, only a key that checks AAD, or one marked `NoAAD`, is used; at most 8 keys |
| `FuzzFilesystemMetadata` | arbitrary metadata and key files give an error or a key of the stated algorithm |
| `FuzzMu` | `mldsamu.Compute` equals signing the message with the standard library |

### Cloud replies

Each provider gets a transport that returns fuzzed status, headers and body.

| Target | Rules |
|---|---|
| `FuzzAzureReply`, `FuzzAWSReply`, `FuzzGCPReply`, `FuzzVaultReply` | no panic; `Encrypt`, `Decrypt` and `Sign` never report success with an empty or wrong-size result; a signature returned by a remote ML-DSA signer verifies; the Azure response body is never in an error |
| `FuzzSecretReply` in `secrets/azure`, `secrets/aws`, `secrets/vault` | no panic; no success without a value; the secret is never in an error |

A reply comes over TLS from the cloud provider, so a bug here is a robustness
problem, not a remote attack, unless it leaks a secret or accepts a forged signature.

### Features

- `HandleCSRF`: if set, `Check(r)` runs for each request before the body is read.
  The token check follows. The two are independent.
- `SecureHeaders`: sets each header if its value is not empty.
- Docs recommend `same-origin` for the opener policy, `same-origin-allow-popups`
  for apps with login pop-ups, and turning off unused browser features. They
  explain the exceptions for `form_post` and SAML logins.
- `FuzzCrossOrigin`: with the option on, a request that a browser marks as
  cross-site never reaches a state-changing handler, even with a valid token,
  unless the origin is trusted.

### Settings

The owner approves each change when it is made.

| Setting | When |
|---|---|
| Secret scanning and push protection | first |
| Immutable releases | before v1.2.0 is published |
| Require `test`, `lint` and CodeQL to pass on `main` | after #96–#105 merge (D14) |

## Phases

1. **Fuzz the framework** — works when: every rule in the first two tables has a
   target that ran for 10 minutes with no open finding. PRs: F1 app harness, F2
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

`design-security-reviewer`: pending.

## Rollout

### Library / SDK

- **Version:** v1.2.0, with the post-quantum work. The release notes, docs and
  upgrade skill get the new options.
- **Compatibility:** additions only (D6). A fix for a finding may reject input that
  v1.1 accepted; the release notes list each one.
- **Downgrade:** remove the new options first; v1.1 does not have them.

## Open questions (agreed to stay open)

None.
