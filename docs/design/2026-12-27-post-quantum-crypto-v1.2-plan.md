# Post-quantum crypto for v1.2.0: implementation plan

> **For agentic workers:** execute with `design-process:build`. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Opt-in AES-256-GCM on Azure Key Vault and opt-in ML-DSA signing on `FILESYSTEM`, GCP and AWS, with no behavior change for keys that already exist.

**Architecture:** Azure providers move to the current SDK with one shared credential. `keys` gains small optional interfaces and helpers. Each cloud ML-DSA signer computes μ locally, sends it to the KMS, and verifies the result.

**Tech stack:** Go 1.27 (`crypto/mldsa`, `crypto/sha3`), `azcore`, `azidentity` v1.15.0, `azkeys` v1.6.0, `azsecrets` v1.5.1, existing GCP, AWS and Vault SDKs.

**Spec:** `docs/design/2026-12-27-post-quantum-crypto-v1.2.md`. D-numbers below refer to it.

## Global constraints

- `go` directive stays `1.27`. New `.go` files start with the copyright header.
- The core `keys` package links no cloud SDK: `go list -deps ./keys` shows none.
- Existing keys, ciphertexts and signatures keep their algorithm (D3).
- No log or error contains plaintext, ciphertext, key material, credential values or a provider response body.
- Every exported identifier has godoc.
- **Gate** for every PR: `make test-acc test-examples lint generate-check tabcheck vulncheck` passes.
- Nothing is pushed, tagged or published without the owner's approval.

## Review focus

1. A v1.1 Azure identity without `get` on keys must keep encrypting and decrypting with RSA (1b, 2a).
2. A user-assigned managed identity must stay the one selected by `AZURE_CLIENT_ID` (1a).
3. A `FILESYSTEM` key directory written by v1.1 must list, sign and rotate unchanged (3a).
4. A caller passing a SHA-256 digest to an ML-DSA signer must get an error (3a to 3c).
5. A truncated or modified `GBAZ` ciphertext must return an error and never panic (2a).

## Stack order

1a, 1b, 2b, 3a, 3b, 3c, 2a, 4a, 4b. PR 2a waits for a live check (D28), so it sits
above the PRs that do not. PR 3d is not in v1.2.0 (D26).

## Phase 1: Azure on the new SDK

### PR 1a: shared credential and `secrets/azure`

**Files:** create `internal/azureauth/credential.go`, `credential_test.go`, `errors.go`, `errors_test.go`; delete `authorizer.go` in PR 1b, its last user; modify `secrets/azure/azure.go`, `azure_test.go`, `go.mod`.

**Produces:**
- `azureauth.Credential() (azcore.TokenCredential, error)`: built once; only success is cached.
- `azureauth.selectCredential(getenv func(string) string) (selection, error)`, where `selection{kind, tenantID, clientID string}` is what tests assert.
- `azureauth.SafeError(op string, err error) error`: for `*azcore.ResponseError`, returns text with status and error code only, and for `*azidentity.AuthenticationFailedError`, the credential type and status only; other errors wrap as usual, so `errors.Is(err, context.Canceled)` holds.
- `azureauth.StatusCode(err error) int`: 0 when unknown; works on the result of `SafeError`.

- [ ] Write `TestSelectCredential`, one row per environment:

| Environment (`AZURE_` prefix dropped) | Expected |
|---|---|
| `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET` | `client-secret` |
| the same plus certificate and username variables | `client-secret` |
| `TENANT_ID`, `CLIENT_ID`, `CERTIFICATE_PATH` | `client-certificate` |
| `CLIENT_ID`, `CLIENT_CERTIFICATE_PATH` | `managed-identity`: new name not read (D27) |
| `CLIENT_SECRET` without `TENANT_ID` or `CLIENT_ID` | never `managed-identity` |
| `CERTIFICATE_PATH` without `CLIENT_ID` | never `managed-identity` |
| `TENANT_ID`, `CLIENT_ID`, `USERNAME`, `PASSWORD` | `username-password` |
| `CLIENT_ID` only | `managed-identity`, client ID set |
| empty | `managed-identity`, system-assigned |
| `FEDERATED_TOKEN_FILE`, `CLIENT_ID`, `TENANT_ID` | `managed-identity`, client ID set |
| the same plus `USE_WORKLOAD_IDENTITY=true` | `workload-identity` |
| `USE_WORKLOAD_IDENTITY=true` without `FEDERATED_TOKEN_FILE` | error |
| `USE_WORKLOAD_IDENTITY=true` with `CLIENT_SECRET` | error |
| `ENVIRONMENT=AzureUSGovernmentCloud` | error: public cloud only |

- [ ] Compare each row with `GetAuthorizer` in `go-autorest/autorest/azure/auth`, including which variables each v1.1 step requires. Where they differ, v1.1 wins.
- [ ] Write `TestSelectCredentialDoesNotSetEnv` (environment unchanged).
- [ ] Write `TestSafeError`: a `ResponseError` whose body is `secret-body` gives text without it, and `StatusCode` returns 403; the same for an authentication failure.
- [ ] Run, see them fail, implement, run again.
- [ ] Move `secrets/azure` to `azsecrets`, one client per vault URL. Keep every existing test assertion; change only the fake transport. Keep the missing-version, nil-value and invalid-vault-name cases.
- [ ] Gate. Commit `azure: shared credential and secrets on the current SDK`.

### PR 1b: `keys/azure` on `azkeys`

**Files:** modify `keys/azure/azure.go`, `azure_test.go`, `kms_test.go`, `fuzz_test.go`, `go.mod`; delete `internal/azureauth/authorizer.go`; create `keys/azure/testdata/rsa/` fixtures.

**Produces:** `azure.NewSigner(ctx context.Context, client *azkeys.Client, key, version string) (*Signer, error)` (D24; the client already carries the vault URL).

- [ ] Before changing code, record v1.1 request and response JSON for encrypt, decrypt, sign, get key, list versions and create key from the existing fake.
- [ ] Rebuild the fake as an `azcore` `policy.Transporter` in `_test.go`, answering the SDK's authentication challenge.
- [ ] Write `TestWireCompatible`: each operation sends the same algorithm, key path and decoded value as recorded, and decrypts the recorded RSA response.
- [ ] Keep every existing assertion: disabled versions hidden, newest first, short coordinates padded, vault-name checks, `Encrypt` rejecting AAD, `Decrypt` ignoring it with one warning.
- [ ] Port the operations. Use `azureauth.StatusCode(err) == 404` in `CreateSigningKey`.
- [ ] `grep -r 'go-autorest\|services/keyvault' --include=*.go --include=go.mod .` prints nothing.
- [ ] Gate. Commit `keys/azure: move to the azkeys SDK`.

## Phase 2: quantum-safe Azure encryption

### PR 2a: AES-256-GCM

**Files:** create `keys/azure/envelope.go`, `envelope_test.go`, `keytype.go`, `keytype_test.go`; modify `keys/azure/azure.go`, `fuzz_test.go`.

**Produces:**
- `sealEnvelope(iv, tag, ct []byte) ([]byte, error)`, `openEnvelope(b []byte) (iv, tag, ct []byte, err error)`, `envelopeAAD(aad []byte) []byte`.
- `(*KeyVault).keyType(ctx context.Context, k *keyID) (kind, error)` with `kindRSA` and `kindAES`.
- `(*KeyVault).BindsAAD(ctx context.Context, keyID string) (bool, error)`.

- [ ] Write envelope tests: layout is exactly `47 42 41 5a 01 | iv | tag | ct`; 32 bytes is an error; 33 bytes gives an empty ct; wrong marker or version `02` is an error; IV of 11 or tag of 15 bytes is an error.
- [ ] Write key-type tests: `oct` and `oct-HSM` are AES; `RSA` and `RSA-HSM` are RSA; `EC` is an error; 403 is RSA, looked up again after 5 minutes; 500 is an error and not cached; a second lookup makes no request; an empty version makes no lookup; entry 257 evicts one.
- [ ] Write provider tests against a fake doing real AES-GCM: round trip with and without AAD; wrong AAD fails; changing any of the first 33 bytes fails; an AES key with an empty version is an error; `testdata/rsa` still decrypts; `Encrypt` on RSA warns once without the key ID.
- [ ] Write 403 tests: with AAD, `Encrypt` and `BindsAAD` return `ErrKeyTypeUnknown`; on an AES key, the RSA request the fake rejects returns an error and no data.
- [ ] Write `FuzzEnvelope`: never panics, and anything opened reseals to the same bytes.
- [ ] Run, see them fail, implement, run again. `make fuzz` picks up the new target.
- [ ] Gate. Commit `keys/azure: AES-256-GCM for symmetric keys`.
- [ ] Hold the merge until the owner has run the live Premium check (D28): create an `oct-HSM` key, round trip with AAD, and confirm RSA-OAEP on that key is rejected.

### PR 2b: `keys.DecryptAny`

**Files:** create `keys/decrypt_any.go`, `decrypt_any_test.go`; modify `keys/example_test.go`, `keys/filesystem.go`, and the GCP, AWS and Vault providers for `BindsAAD`.

**Produces:** `keys.DecryptAny`, `keys.DecryptKey`, `keys.AADBinder`, `keys.ErrNoKeyMatched`, as in the spec.

- [ ] Write tests: first match returns its key ID; second key used after the first fails; zero or nine IDs is an error with no calls; with AAD, a key whose `BindsAAD` is false or unknown, or whose manager lacks it, is never called; `NoAAD` keys are called with nil AAD; without AAD every key is called; Vault reports `derived`; a cancelled context returns `context.Canceled`; total failure satisfies `errors.Is(err, ErrNoKeyMatched)` and contains no provider error text.
- [ ] Write `ExampleDecryptAny` using two `FILESYSTEM` keys.
- [ ] Write a `keys/azure` test: an RSA ciphertext and an AES ciphertext both decrypt with `DecryptAny`, with AAD for the AES key and `NoAAD` for the RSA key.
- [ ] Run, see them fail, implement, run again. Gate. Commit `keys: add DecryptAny for moving between keys`.

## Phase 3: ML-DSA signing

### PR 3a: core API and `FILESYSTEM`

**Files:** create `keys/algorithm.go`, `sign.go`, `sign_test.go`, `internal/mldsamu/mu.go`, `mu_test.go`; modify `keys/filesystem.go`, `keys_test.go`, `fuzz_test.go`; create `keys/testdata/v1.1-signing/`.

**Produces:** `Algorithm` and its constants, `ErrUnsupportedAlgorithm`, `ErrProtectionLevelUnavailable`, `SigningKeyAlgorithmCreator`, `Sign`, `Verify`, `(*Filesystem).CreateSigningKeyWithAlgorithm`, `mldsamu.Compute(pub *mldsa.PublicKey, msg []byte) []byte`, and `mldsamu.CheckOpts(opts crypto.SignerOpts) error` (nil and zero hash pass; a non-empty context fails).

- [ ] Copy a signing key directory created by v1.1.5 into `testdata`. Write `TestFilesystemReadsV11Key`: lists, signs and rotates to another ECDSA version.
- [ ] Write μ tests: for all three parameter sets and messages of 0 B, 4 KiB and 1 MiB, signing `Compute` output with `crypto.MLDSAMu` verifies with `mldsa.Verify` on the original message. `Compute` is `SHAKE256(SHAKE256(pk, 64) || 0x00 || 0x00 || msg, 64)`.
- [ ] Write `Sign`/`Verify` tests: round trip per algorithm; two messages sharing their first 32 bytes do not verify for each other; every mismatched `pub`/`alg` pair fails, including P-384 and ML-DSA-44 against `MLDSA65`; Ed25519 returns `ErrUnsupportedAlgorithm`.
- [ ] Write `FILESYSTEM` tests: metadata is `{"t":"signing","a":"ML_DSA_65"}`; rotation keeps the algorithm; a file not matching its metadata fails the listing, as an unreadable version does today; recreating with another algorithm is an error; `crypto.SHA256` options are rejected; `CreateSigningKey` still writes v1.1-compatible metadata and SEC 1 DER.
- [ ] Run, see them fail, implement, run again. Gate. Commit `keys: ML-DSA signing for FILESYSTEM, with Sign and Verify helpers`.

### PR 3b: GCP

**Files:** create `keys/gcp/mldsa.go`, `gcp_test.go` (in-process gRPC fake); modify `keys/gcp/gcp.go`.

- [ ] Fake: `CreateCryptoKey`, `GetCryptoKey`, `GetPublicKey` (PEM), `AsymmetricSign` signing `digest.external_mu` with a real key.
- [ ] Tests: each algorithm maps to its `_EXTERNAL_MU` enum at SOFTWARE; with `CreateHSMKeys`, `ErrProtectionLevelUnavailable` and no create call; an existing key with another algorithm is an error; `keys.Verify` accepts signatures for 0 B, 4 KiB and 1 MiB; a bad CRC32C, a wrong public key or a corrupted signature is an error; a plain `PQ_SIGN_ML_DSA_65` key is a clear error; ECDSA keys still use `gcpkms`; ECDSA creation sends an unchanged request.
- [ ] Run, see them fail, implement, run again. Gate. Commit `keys/gcp: ML-DSA signing`.

### PR 3c: AWS

**Files:** create `keys/aws/mldsa.go`, `mldsa_test.go`; modify `keys/aws/aws.go`.

- [ ] Fake: `GetPublicKey` and `Sign` over HTTP, requiring a 64-byte message and `EXTERNAL_MU`.
- [ ] Tests: signatures verify for all sizes and parameter sets; `Sign` uses the ARN returned by `GetPublicKey` even when opened by alias; a wrong or corrupted signature is an error; `crypto.SHA256` options are rejected; ECDSA keys still use `awskms`.
- [ ] Run, see them fail, implement, run again. Gate. Commit `keys/aws: ML-DSA signing`.

### PR 3d: Vault Enterprise (dropped from v1.2.0)

Dropped on 2026-12-27: there is no Vault Enterprise server to run the live check on
(D26). The code is kept on local branch `pq/3d-vault`. The steps below are for a
later release.

**Files:** create `keys/vault/mldsa.go`, `mldsa_test.go`; modify `keys/vault/vault.go`.

- [ ] Confirm the create, read and sign fields and the public key encoding against the transit API docs, and record them in the test fake.
- [ ] Tests: create sends `type: ml-dsa` and `parameter_set: 65`; versions list with ML-DSA public keys; sign pins `key_version`; the signature verifies; only the unsupported-type 400 becomes `ErrUnsupportedAlgorithm`, and 403 stays an authorization error; ECDSA requests are unchanged.
- [ ] Run, see them fail, implement, run again. Gate. Commit `keys/vault: ML-DSA signing on Enterprise`.
- [ ] Hold the merge until a live check on Vault Enterprise passes (D26): create, sign and verify with each parameter set.

## Phase 4: docs and skill

### PR 4a: docs and release notes

**Files:** modify the keys and secrets pages under `docs/content/en/docs/`, `SECURITY.md`, `README.md`; create `docs/design/2026-12-27-v1.2.0-release-checklist.md` with the release notes and the live checks.

- [ ] Document per provider what is quantum-safe, including that Azure signing is not.
- [ ] Release notes cover: upgrade order, `azure.NewSigner`, environment variables, `get` permission for AES keys, GCP software-only keys, 2^32 limit per AES key, downgrade, and that re-encrypting does not protect copies already taken.
- [ ] Live checks: Azure with each v1.1 credential type in use, an RSA key and an AES key without `get`, and a Premium AES key; GCP and AWS create (where supported), sign and verify.
- [ ] Gate. Commit `docs: post-quantum keys and v1.2.0 release notes`.

### PR 4b: upgrade skill

**Files:** modify `skills/go-bananas-upgrade/SKILL.md`; create a sample app under `skills/go-bananas-upgrade/testdata/v1.1-app/` if the skill layout allows it, otherwise in the scratchpad.

- [ ] Add a v1.1.x → v1.2.0 section in the existing per-version format: find (`azure.NewSigner`, `Sign` with `crypto.Hash(0)`, Azure `Encrypt`/`Decrypt`, `ecdsa.Verify*`, `CreateSigningKey`, Azure environment variables), fix, verify. Separate **required** changes from **opt-in** ones.
- [ ] Opt-in Azure flow: upgrade every instance; create the AES key; deploy `DecryptAny` everywhere, marking the old key `NoAAD`; only then switch `Encrypt`; re-encrypt; remove the old key from the list; confirm nothing uses the old key; only then retire it. The skill asks before any step that creates or disables a key.
- [ ] Opt-in signing flow: upgrade every verifier; publish the new public key; switch the signer; keep the old key until its signatures expire.
- [ ] Run the skill on the sample app and confirm it finds each planted call site and proposes the right fix.
- [ ] Gate. Commit `skills: v1.1 to v1.2 upgrade`.

## Finish

- [ ] Run `design-process:review` over the whole range and `design-security-reviewer` on the doc against the code. Fix blocking and high findings.
- [ ] Hand the owner the release checklist. The owner runs the live checks and publishes v1.2.0.
