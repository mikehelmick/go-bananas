# Post-quantum crypto for v1.2.0

Status: approved · Author: Mike Helmick · 2026-12-27

## Goal

Apps can use quantum-safe keys for every `keys` operation the providers allow:
AES-256-GCM encryption on Azure Key Vault, and ML-DSA signing on `FILESYSTEM`,
GCP and AWS. Vault ML-DSA is not in v1.2.0 (D26). Moving to AES protects data written from then on;
ciphertext an attacker has already copied stays exposed. Apps already in production keep working
unchanged after upgrading, and have a documented, skill-assisted path to opt in.

## Background

The framework never signs or encrypts on its own; only apps call
`keys.KeyManager`. Two uses are not quantum-safe:

- **Azure `Encrypt`/`Decrypt`** use RSA-OAEP-256 (`keys/azure/azure.go`). Data
  recorded today can be decrypted once a large quantum computer exists. This is
  the urgent one.
- **All signing keys** are ECDSA P-256 (filesystem, GCP `EC_SIGN_P256_SHA256`,
  Azure `ES256`, Vault `ecdsa-p256`, AWS via `lstoll/awskms`). Forgery needs a
  quantum computer at signing time, so it is less urgent.

Everything else is already safe: session cookies (AES-256 + HMAC-SHA256),
`FILESYSTEM` encryption (AES-256-GCM), AWS/GCP/Vault encryption (symmetric by default), CSRF tokens, nonces
and SRI hashes, and TLS (Go 1.27 uses X25519MLKEM768 by default).

Provider support, from vendor docs (2026-12):

| Provider | ML-DSA signing | Notes |
|---|---|---|
| `FILESYSTEM` | `crypto/mldsa` (Go 1.27) | PKCS#8 / SPKI supported by `crypto/x509` |
| GCP KMS | `PQ_SIGN_ML_DSA_{44,65,87}[_EXTERNAL_MU]` | Software protection only; raw input up to 64 KiB |
| AWS KMS | `ML_DSA_{44,65,87}`, `ML_DSA_SHAKE_256` | `MessageType: EXTERNAL_MU` takes exactly 64 bytes; RAW is capped at 4096 |
| Vault transit | `type: ml-dsa`, `parameter_set` 44/65/87 | Enterprise only; not in v1.2.0 (D26) |
| Azure Key Vault | none | Quantum-safe encryption only via `oct-HSM` AES keys (Premium or Managed HSM) |

The Azure packages use the old `services/keyvault/v7.0` SDK on the deprecated
`go-autorest`, which has no AES-GCM. AES-GCM with AAD is in
`sdk/security/keyvault/azkeys` (v1.6.0, on `azcore`/`azidentity`).

## Decisions

| ID | Decision | Door |
|---|---|---|
| D1 | Two scopes: Azure encryption moves to AES while still decrypting old RSA data; ML-DSA becomes an opt-in key type where providers support it. Azure signing stays ECDSA, documented as a gap. | two-way |
| D2 | `keys/azure` moves to `azkeys`. `Encrypt` uses AES-256-GCM (with AAD) on `oct`/`oct-HSM` keys; on RSA keys it keeps RSA-OAEP-256 and logs a one-time deprecation warning. `Decrypt` reads both. | one-way |
| D3 | Every change is opt-in per key. An upgrade alone never changes the algorithm used for an existing key, ciphertext or signature. | two-way |
| D4 | `keys/azure` and `secrets/azure` both move to the new SDK through one shared `internal/azureauth` credential. The v1.1 environment variable names keep working (D27). `go-autorest` and `services/keyvault` are removed. | one-way |
| D5 | Ships as v1.2.0. New APIs, plus one source break in an exported Azure helper (D24). | two-way |
| D6 | The `go-bananas-upgrade` skill gets a v1.1.x → v1.2.0 section. | two-way |
| D7 | ML-DSA is opted into per key with a new optional interface `SigningKeyAlgorithmCreator`. `CreateSigningKey` keeps creating ECDSA. Signers stay `crypto.Signer`; ML-DSA signs the whole message with `crypto.Hash(0)`. `keys.Verify(pub, alg, msg, sig)` takes the expected algorithm and no hash options, and `keys.Sign(signer, msg)` picks the hashing, so a 32-byte-prefix forgery is not possible through them. | one-way |
| D8 | New Azure AES ciphertexts: `"GBAZ"` · version `0x01` · 12-byte IV · 16-byte tag · ciphertext. `Decrypt` chooses the format from the key version's type (cached): AES keys require the header, RSA keys use the raw legacy format. | one-way |
| D9 | `keys.DecryptAny` tries up to 8 `DecryptKey` values in order and returns the ID that worked. With AAD, it uses a key only if the manager confirms that key checks AAD. `DecryptKey{ID, NoAAD: true}` marks an old key whose data never had AAD. Keys must come from configuration, never from the data. | one-way |
| D10 | Cloud ML-DSA always uses external μ: GCP keys are created as `PQ_SIGN_ML_DSA_*_EXTERNAL_MU`, AWS sends `MessageType: EXTERNAL_MU`. μ is computed locally, so message size is unlimited and the message never leaves the app. | one-way |
| D11 | Algorithm values `keys.ECDSAP256`, `keys.MLDSA44`, `keys.MLDSA65`, `keys.MLDSA87`. Docs recommend ML-DSA-65. | two-way |
| D12 | `FILESYSTEM` stores ML-DSA keys as PKCS#8 DER. Superseded in part by D17: the algorithm comes from metadata, not from sniffing the file. | one-way |
| D13 | AWS ML-DSA gets its own signer (`EXTERNAL_MU`); `lstoll/awskms` stays for ECDSA. | two-way |
| D14 | Vault ML-DSA is Enterprise only (`type: ml-dsa`). Dropped from v1.2.0 on 2026-12-27 (D26). Vault and AWS do not implement `keys.SigningKeyAlgorithmCreator`. Azure does, and returns `keys.ErrUnsupportedAlgorithm` for everything but ECDSA P-256. | two-way |
| D15 | The Azure credential is the first one configured, in v1.1 order: client secret, client certificate, username/password, then managed identity using `AZURE_CLIENT_ID` when set. Workload identity is used only with `AZURE_USE_WORKLOAD_IDENTITY=true`; combining it with another credential, or an incomplete setup, is an error. A partly configured credential never falls back to managed identity. Developer-tool credentials are never used. | one-way |
| D16 | The `GBAZ` marker and version are authenticated: the AAD sent to Azure is `"GBAZ" \|\| 0x01 \|\| caller AAD`. | one-way |
| D17 | `FILESYSTEM` metadata gains `"a"`, the algorithm. Missing means `ECDSA_P256`. Existing files stay SEC 1 DER. A version that does not match its metadata is rejected. A key without a metadata file is read as in v1.1. | one-way |
| D18 | ML-DSA on GCP with `CreateHSMKeys` (the default) returns `ErrProtectionLevelUnavailable`; it never falls back to software silently. An existing key that is not an HSM key gets the same error. | two-way |
| D19 | Remote ML-DSA signers are pinned to one exact key version, and every signature is verified locally before it is returned. | two-way |
| D20 | AES keys are supported on Key Vault Premium. Managed HSM uses another host and can be added later. | two-way |
| D21 | Azure response errors carry only the status and error code, and network errors lose their URL. Legacy environment values are read directly, never written back to the environment. | two-way |
| D22 | No new Azure permission for existing apps: if the key-type lookup returns 403, use the RSA path as v1.1 did. Azure rejects RSA-OAEP on an AES key, so this cannot weaken an AES key. AES keys need `get`. A 403 is remembered for 5 minutes. | two-way |
| D23 | AWS ML-DSA keys are created outside the framework, as AWS signing keys are today. `NewSigner` detects the key spec. | two-way |
| D24 | `azure.NewSigner` takes `*azkeys.Client` instead of the old SDK's `*keyvault.BaseClient`. | one-way |
| D25 | AES keys need an explicit key version. An empty version skips the lookup and uses the RSA path, as v1.1 did. | two-way |
| D26 | Vault ML-DSA merges only after a run against real Vault Enterprise; otherwise it drops out of v1.2.0. **Dropped on 2026-12-27:** the owner has no Enterprise server to test on. The code is kept on local branch `pq/3d-vault`. In v1.2.0 Vault signing stays ECDSA P-256. | two-way |
| D27 | The v1.1 variable names stay the supported ones and the `azidentity` certificate names are not read, so a variable set for other code cannot change the identity. | two-way |
| D28 | PR 2a merges only after a live AES-GCM check on a Key Vault Premium key, because D8 and D16 cannot change later. If Premium has no AES keys, phase 2 stops and Managed HSM addressing comes back to the owner. | two-way |
| D29 | (Replaced by D17 and D20 of the fuzz and hardening design: cloud signers verify each signature, and the `FILESYSTEM` signer refuses a message in place of a digest.) Existing ECDSA signers are not changed or wrapped, so v1.1 callers see no difference. Docs and the skill point to `keys.Sign` and flag `Sign` calls with nil options or `crypto.Hash(0)`. On Go 1.27.5, `crypto/ecdsa` signs a 32-byte prefix with nil options and returns an error with `crypto.Hash(0)`. | two-way |
| D30 | Managed identity setups where the new SDK would use a different endpoint than v1.1, and so maybe another identity, fail at startup with a clear error: Service Fabric, Azure Arc, and `IDENTITY_ENDPOINT` without `MSI_ENDPOINT`. Cloud Shell with `AZURE_CLIENT_ID` also fails, because the SDK rejects it. Owner approved 2026-12-27. | two-way |
| D31 | `AZURE_USERNAME` or `AZURE_PASSWORD` alone, or `AZURE_CERTIFICATE_PASSWORD` without a path, still selects managed identity, as v1.1 did, with a warning. These are the exceptions to D15's rule on partly configured credentials. | two-way |
| D32 | Vault ignores AAD on transit keys that are not derived. v1.2.0 documents this and the upgrade skill checks for it; `Encrypt` and `Decrypt` do not change (D3). `DecryptAny` skips such keys when AAD is passed. | two-way |
| D33 | GCP keeps D10's `_EXTERNAL_MU` algorithms. Plain `PQ_SIGN_ML_DSA_*` keys get a clear error; a live check on 2026-12-28 (UTC) showed that they also sign an external μ, so accepting them can be added later. | two-way |
| D34 | If a host sets `MSI_ENDPOINT`, `IDENTITY_ENDPOINT` and `IDENTITY_HEADER`, and the endpoints differ, log a warning instead of failing as in D30. App Service sets all three, and it is not known whether they always match, so an error could stop working apps. | two-way |

## Design

### Shared Azure credential (`internal/azureauth`)

- `Credential() (azcore.TokenCredential, error)`, built once and cached.
- One credential is selected (D15), not chained, so a failing credential never
  falls through to another identity. One info log names the type selected.
- Reads the v1.1 names only (D27), including `AZURE_CERTIFICATE_PATH` and
  `AZURE_CERTIFICATE_PASSWORD`.
- A non-public `AZURE_ENVIRONMENT` is an error, because `VaultURL` is public
  cloud only. `AZURE_KEYVAULT_RESOURCE` is no longer used and logs a warning.
- `ClientOptions` never enables body logging or disables challenge-resource
  verification outside tests.
- `VaultURL` and vault-name validation are kept as they are.

### `secrets/azure`

`azsecrets.Client` per vault URL, with the shared credential. Same secret
reference format and behavior.

### `keys/azure`

- `azkeys.Client` per vault URL, cached. Key ID format is unchanged
  (`vault/key/version`).
- **Sign:** unchanged algorithm (`ES256` on the digest, IEEE-1363 → ASN.1).
- **Key type:** `GetKey`, cached by vault, key and explicit version, up to 256
  entries. 403 means RSA for 5 minutes (D22). Any other error is returned and not
  cached. An empty version is never looked up (D25).
- **Encrypt:**
  - `oct` / `oct-HSM`: `A256GCM`, AAD per D16; return
    `GBAZ | 0x01 | iv | tag | ct`. Azure generates the IV; a response without a
    12-byte IV and 16-byte tag is an error. Plaintext and AAD together are at
    most 4091 bytes, and an empty plaintext is an error: Key Vault allows 4096
    with the header, and refuses an empty value.
  - `RSA` / `RSA-HSM`: unchanged RSA-OAEP-256 output; AAD still rejected; one
    warning, without the key ID, recommends an AES key.
- **Decrypt:**
  - AES key: require at least 33 bytes and the exact 5-byte header, then
    `A256GCM` with the D16 AAD.
  - RSA key: unchanged path, including the existing ignored-AAD warning.
- `BindsAAD(ctx, keyID)` is true for AES keys, false for RSA keys, and
  `ErrKeyTypeUnknown` after a 403. `Encrypt` with AAD and an unknown key type is
  also `ErrKeyTypeUnknown`, naming the `get` permission, not advice to drop AAD.
  `Decrypt` then ignores AAD with a warning, as v1.1 did.
- Errors never wrap `azcore.ResponseError`, whose text includes the URL and body
  (D21).

### `keys` core

```go
type Algorithm string

const (
	ECDSAP256 Algorithm = "ECDSA_P256"
	MLDSA44   Algorithm = "ML_DSA_44"
	MLDSA65   Algorithm = "ML_DSA_65"
	MLDSA87   Algorithm = "ML_DSA_87"
)

var ErrUnsupportedAlgorithm = errors.New("keys: unsupported signing algorithm")

var ErrProtectionLevelUnavailable = errors.New("keys: protection level unavailable for algorithm")
var ErrNoKeyMatched = errors.New("keys: no key decrypted the ciphertext")
var ErrKeyTypeUnknown = errors.New("keys: key type unknown")

type SigningKeyAlgorithmCreator interface {
	CreateSigningKeyWithAlgorithm(ctx context.Context, parent, name string, alg Algorithm) (string, error)
}

// AADBinder reports whether a key checks AAD. Every built-in manager has it.
// DecryptAny refuses AAD on managers that do not.
type AADBinder interface {
	BindsAAD(ctx context.Context, keyID string) (bool, error)
}

// NoAAD decrypts this key's data without AAD, for data written without it.
type DecryptKey struct {
	ID    string
	NoAAD bool
}

func Sign(signer crypto.Signer, msg []byte) ([]byte, error)
func Verify(pub crypto.PublicKey, alg Algorithm, msg, sig []byte) error
func DecryptAny(ctx context.Context, km KeyManager, ciphertext, aad []byte, try ...DecryptKey) (plaintext []byte, keyID string, err error)
```

- `Sign` and `Verify` hash with SHA-256 for P-256 and pass the whole message for
  ML-DSA. `Verify` fails if `pub` is not exactly the type, curve or parameter
  set `alg` names.
- `DecryptAny` returns `ctx` errors as they are. Otherwise a total failure is
  `ErrNoKeyMatched` with the number of keys tried and the number skipped because
  AAD could not be checked, never per-key errors.
- `BindsAAD` is true for `FILESYSTEM`, GCP and AWS. Vault returns the key's
  `derived` setting: transit uses `context` only for derived keys.
- `CreateSigningKeyWithAlgorithm` on an existing key with another algorithm is an
  error. `CreateKeyVersion` keeps the key's algorithm.
- `internal/mldsamu.Compute(pub, msg)` computes μ as FIPS 204 defines it, with an
  empty context, using `crypto/sha3`.

### ML-DSA providers

- **`FILESYSTEM`:** `crypto/mldsa.GenerateKey`, stored with
  `x509.MarshalPKCS8PrivateKey` (DER). Existing SEC 1 DER files load as before.
- **GCP:** create with `PQ_SIGN_ML_DSA_*_EXTERNAL_MU`. The signer gets the
  public key (SPKI → `*mldsa.PublicKey`), computes μ locally from the public key
  and message, and calls `AsymmetricSign` with `digest.external_mu`.
- **AWS:** `NewSigner` calls `GetPublicKey` and uses the ML-DSA signer for
  `ML_DSA_*` key specs, pinned to the returned key ARN. The
  signer computes μ and calls `Sign` with `ML_DSA_SHAKE_256` and
  `MessageType: EXTERNAL_MU`.
- **Vault:** not in v1.2.0 (D26).
- **Azure:** no ML-DSA. `CreateSigningKeyWithAlgorithm` returns
  `ErrUnsupportedAlgorithm` for anything but `ECDSAP256`.
- ML-DSA signers reject `opts.HashFunc() != 0` and a non-empty context, so a
  caller passing a SHA-256 digest gets an error.
- GCP signers require the key's algorithm to be the `_EXTERNAL_MU` variant that
  matches its public key. AWS signers require `ML_DSA_SHAKE_256`.

## Phases

1. **Azure on the new SDK** — works when: existing apps sign, RSA-encrypt and
   read secrets exactly as on v1.1. PRs: 1a `internal/azureauth` + `secrets/azure`;
   1b `keys/azure` on `azkeys`, behavior unchanged.
2. **Quantum-safe Azure encryption** — works when: data encrypted under an AES
   key decrypts, old RSA ciphertexts still decrypt, and `DecryptAny` reads both
   after a key switch. PRs: 2a AES-GCM + `GBAZ` format; 2b `keys.DecryptAny`.
3. **ML-DSA signing** — works when: a key created with `MLDSA65` signs a message
   and `crypto/mldsa` verifies it, at any size. PRs: 3a algorithm types,
   interface, `keys.Verify`, `FILESYSTEM`; 3b GCP; 3c AWS. 3d (Vault Enterprise)
   was built and then dropped from v1.2.0 (D26).
4. **v1.2.0 docs and skill** — works when: the upgrade skill finds Azure keys
   and signing call sites in a sample app and walks through opting in. PRs: 4a
   docs, `SECURITY.md`, release notes; 4b upgrade skill section.

## Validation

- Harness: existing per-provider fake HTTP servers (`keys/azure/kms_test.go`,
  `keys/vault/sign_test.go`) plus real crypto in `FILESYSTEM`. Fakes for GCP and
  AWS are added in 3b/3c.
- Phase 1: existing Azure test assertions pass with the fakes moved to the new
  client; a table test pins the credential chosen for each v1.1 environment.
- Phase 2: a fake Key Vault performs real AES-GCM; RSA-era fixture ciphertexts
  still decrypt; header, version, truncation and AAD-mismatch cases fail;
  a `FuzzAzureDecrypt` target covers the header parser.
- Phase 3: fakes sign the received μ with a real `mldsa.PrivateKey`
  (`crypto.MLDSAMu`); `crypto/mldsa.Verify` and `keys.Verify` accept the result
  for 0 B, 4 KiB and 1 MiB messages; a digest passed with `crypto.SHA256` is
  rejected.
- Every PR: `make test-acc test-examples lint generate-check tabcheck vulncheck`.

## Security

`design-security-reviewer` ran on the draft (2026-12-27): 3 blocking, 6 high, 4
medium, 3 low. A second pass on the revision found nothing blocking and 1 high.

| Finding | Resolution |
|---|---|
| Credential chain could switch identity | D15 |
| ECDSA with `Hash(0)` signs a 32-byte prefix | D7: `Sign`/`Verify` without hash options |
| AES keys unreachable without Managed HSM | Premium created and used an `oct-HSM` key in a live check on 2026-12-28 (UTC); D20 |
| Empty versions, stale or unbounded type cache | D25; bounded cache |
| Header not authenticated | D16 |
| `DecryptAny` as a confused deputy, dropped AAD | D9 |
| Silent software keys on GCP | D18 |
| μ from the wrong public key | D19 |
| Filesystem format and missing algorithm | D17 |
| Environment mutation, leaky SDK errors | D21 |
| New `get` permission | D22 |
| Vault error mapping and size limit | Not in v1.2.0 (D26) |
| Second pass: AAD unchecked on Vault and unknown managers (high) | D9: refuse unless confirmed |
| Second pass: half-configured credential falls back | D15 |
| Second pass: Premium AES premise checked too late | D28 |
| Second pass: raw ECDSA `Sign` with `Hash(0)` | D29: documented, not changed, to keep v1.1 behavior |
| Second pass: old data unreadable once AAD is used | D9 `NoAAD` |
| Goal review: re-encrypting forged or swapped RSA data makes it look genuine | Documented for `NoAAD`, in the docs and the skill |
| Goal review: AAD introduced after the readers | Docs and skill choose the AAD before deploying readers |
| GCM IV limit | Docs: rotate well before 2^32 encryptions per key |

## Rollout

### Library / SDK

- **Version:** v1.2.0, minor (new APIs, one source break, D24). Release notes list
  every change and the opt-in steps.
- **Compatibility:**
  - Existing keys, ciphertexts and signatures keep their algorithms (D3).
  - Azure apps change SDK, but each v1.1 environment selects the same identity
    (D15) or, in a few managed identity setups, fails at startup (D30) or logs a
    warning (D34). No new
    permission is needed (D22).
  - Code calling `azure.NewSigner` directly stops compiling (D24). Code using
    `KeyManager.NewSigner` is unaffected.
  - Azure RSA `Encrypt` logs a deprecation warning; no removal is scheduled in
    v1.x.
- **Dependencies/runtimes:** Go 1.27 (already the `go` directive). Adds
  `azcore`, `azidentity`, `azkeys`, `azsecrets`; removes `go-autorest` and
  `services/keyvault`.
- **Order for production:** upgrade every instance and every verifier to v1.2.0
  first. Only then create AES or ML-DSA keys and point configuration at them.
  v1.1.x cannot read either, and can fail listing a key with ML-DSA versions.
  Vault apps have no new key type to move to in v1.2.0.
- **Downgrade:** v1.1.x reads everything v1.2.0 writes for keys that did not opt
  in. Once an app writes AES-format Azure ciphertexts or creates ML-DSA keys,
  v1.1.x cannot read or use them; the release notes say so. To go back,
  re-encrypt under the RSA key with v1.2.0 before downgrading.

## Open questions (agreed to stay open)

- **Live cloud testing** — CI has no cloud credentials, so a manual pre-release
  checklist covers real GCP and AWS keys and an Azure Key Vault Premium vault.
- **Azure signing** — stays ECDSA until Key Vault offers ML-DSA; documented.
- **Vault signing** — stays ECDSA until ML-DSA can be tested on Vault Enterprise.
- **Downgrade after opting in** — not supported; documented in release notes.
