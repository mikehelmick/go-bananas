# Post-quantum crypto for v1.2.0

Status: draft · Author: Mike Helmick · 2026-12-27

## Goal

Apps can use quantum-safe keys for every `keys` operation the providers allow:
AES-256-GCM encryption on Azure Key Vault, and ML-DSA signing on `FILESYSTEM`,
GCP, AWS and Vault Enterprise. Apps already in production keep working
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
`FILESYSTEM` and AWS/GCP/Vault encryption (symmetric AES), CSRF tokens, nonces
and SRI hashes, and TLS (Go 1.27 uses X25519MLKEM768 by default).

Provider support, from vendor docs (2026-12):

| Provider | ML-DSA signing | Notes |
|---|---|---|
| `FILESYSTEM` | `crypto/mldsa` (Go 1.27) | PKCS#8 / SPKI supported by `crypto/x509` |
| GCP KMS | `PQ_SIGN_ML_DSA_{44,65,87}[_EXTERNAL_MU]` | Software protection only; raw input up to 64 KiB |
| AWS KMS | `ML_DSA_{44,65,87}`, `ML_DSA_SHAKE_256` | `MessageType: EXTERNAL_MU` takes exactly 64 bytes; RAW is capped at 4096 |
| Vault transit | `type: ml-dsa`, `parameter_set` 44/65/87 | Enterprise only |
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
| D4 | `keys/azure` and `secrets/azure` both move to the new SDK through one shared `internal/azureauth` credential. Old environment variable names are mapped to new ones with a one-time warning. `go-autorest` and `services/keyvault` are removed. | one-way |
| D5 | Ships as v1.2.0 (new APIs, no breaking changes). | two-way |
| D6 | The `go-bananas-upgrade` skill gets a v1.1.x → v1.2.0 section. | two-way |
| D7 | ML-DSA is opted into per key with a new optional interface `SigningKeyAlgorithmCreator.CreateSigningKeyWithAlgorithm(ctx, parent, name, alg)`. `CreateSigningKey` keeps creating ECDSA. Signers stay `crypto.Signer`; ML-DSA signs the whole message with `crypto.Hash(0)`, as `crypto/mldsa` does. `keys.Verify` checks both algorithms. | one-way |
| D8 | New Azure AES ciphertexts: `"GBAZ"` · version `0x01` · 12-byte IV · 16-byte tag · ciphertext. `Decrypt` chooses the format from the key version's type (cached): AES keys require the header, RSA keys use the raw legacy format. | one-way |
| D9 | `keys.DecryptAny(ctx, km, ciphertext, aad, keyIDs...)` tries each key in order, for moving between keys on any provider. | one-way |
| D10 | Cloud ML-DSA always uses external μ: GCP keys are created as `PQ_SIGN_ML_DSA_*_EXTERNAL_MU`, AWS sends `MessageType: EXTERNAL_MU`. μ is computed locally, so message size is unlimited and the message never leaves the app. | one-way |
| D11 | Algorithm values `keys.ECDSAP256`, `keys.MLDSA44`, `keys.MLDSA65`, `keys.MLDSA87`. Docs recommend ML-DSA-65. | two-way |
| D12 | `FILESYSTEM` stores ML-DSA keys as PKCS#8 PEM (`PRIVATE KEY`); the parser picks the type from the PEM block. Existing ECDSA key files are unchanged. | one-way |
| D13 | AWS ML-DSA gets its own signer (`EXTERNAL_MU`); `lstoll/awskms` stays for ECDSA. | two-way |
| D14 | Vault ML-DSA is Enterprise only (`type: ml-dsa`); community Vault returns a clear error. Providers without ML-DSA return `keys.ErrUnsupportedAlgorithm`. | two-way |
| D15 | The Azure credential is a fixed chain: environment, then workload identity, then managed identity. Developer-tool credentials (Azure CLI, azd, PowerShell) are never used. | one-way |

## Design

### Shared Azure credential (`internal/azureauth`)

- `Credential() (azcore.TokenCredential, error)`, built once and cached.
- Chain (D15): `azidentity.NewEnvironmentCredential`, then
  `NewWorkloadIdentityCredential` (only when its environment variables are set),
  then `NewManagedIdentityCredential`, combined with `NewChainedTokenCredential`.
- Before building, map legacy variable names used by
  `auth.NewAuthorizerFromEnvironment` to their `azidentity` names when the new
  name is unset (for example `AZURE_CERTIFICATE_PATH` →
  `AZURE_CLIENT_CERTIFICATE_PATH`, `AZURE_CERTIFICATE_PASSWORD` →
  `AZURE_CLIENT_CERTIFICATE_PASSWORD`). The full list is confirmed against the
  old `auth` package source in PR 1a. Each mapping logs one warning naming the
  old and new variable, never the value.
- `VaultURL` and vault-name validation are kept as they are.

### `secrets/azure`

`azsecrets.Client` per vault URL, with the shared credential. Same secret
reference format and behavior.

### `keys/azure`

- `azkeys.Client` per vault URL, cached. Key ID format is unchanged
  (`vault/key/version`).
- **Sign:** unchanged algorithm (`ES256` on the digest, IEEE-1363 → ASN.1).
- **Encrypt:** look up the key version's type (`GetKey`, cached by full key ID).
  - `oct` / `oct-HSM`: `A256GCM` with the caller's AAD; return
    `GBAZ | 0x01 | iv | tag | ct`.
  - `RSA` / `RSA-HSM`: unchanged RSA-OAEP-256 output; AAD still rejected; log a
    one-time warning recommending an AES key.
- **Decrypt:** same key-type lookup.
  - AES key: require the header and version `0x01`, split IV/tag/ct, call
    `A256GCM` decrypt with AAD. Anything else is an error.
  - RSA key: unchanged legacy path, including the existing ignore-AAD warning.
- Errors never include key material, plaintext, or Azure error bodies beyond
  their status.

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

type SigningKeyAlgorithmCreator interface {
	CreateSigningKeyWithAlgorithm(ctx context.Context, parent, name string, alg Algorithm) (string, error)
}

// Verify checks sig over msg with pub. ECDSA keys hash msg with
// opts.HashFunc() (SHA-256 if nil) and verify ASN.1; ML-DSA keys verify msg
// directly. Unknown key types return ErrUnsupportedAlgorithm.
func Verify(pub crypto.PublicKey, msg, sig []byte, opts crypto.SignerOpts) error

func DecryptAny(ctx context.Context, km KeyManager, ciphertext, aad []byte, keyIDs ...string) ([]byte, error)
```

- `DecryptAny` returns the first success. If all fail, it returns one error
  that names how many keys were tried, not the per-key errors.
- `CreateKeyVersion` on an ML-DSA key creates another version of the same
  algorithm.

### ML-DSA providers

- **`FILESYSTEM`:** `crypto/mldsa.GenerateKey`, stored with
  `x509.MarshalPKCS8PrivateKey`. Existing `EC PRIVATE KEY` files load as
  before.
- **GCP:** create with `PQ_SIGN_ML_DSA_*_EXTERNAL_MU`. The signer gets the
  public key (SPKI → `*mldsa.PublicKey`), computes μ locally from the public key
  and message, and calls `AsymmetricSign` with `digest.external_mu`.
- **AWS:** create with `KeySpec ML_DSA_*`, `KeyUsage SIGN_VERIFY`. The signer
  computes μ and calls `Sign` with `ML_DSA_SHAKE_256` and
  `MessageType: EXTERNAL_MU`.
- **Vault Enterprise:** create with `type: ml-dsa`, `parameter_set`. Sign sends
  the base64 message. Community Vault's error is turned into
  `ErrUnsupportedAlgorithm`.
- **Azure:** `CreateSigningKeyWithAlgorithm` returns `ErrUnsupportedAlgorithm`
  for anything but `ECDSAP256`.
- Cloud ML-DSA signers reject `opts.HashFunc() != 0`, so a caller passing a
  SHA-256 digest gets an error instead of a signature over the digest.

## Phases

1. **Azure on the new SDK** — works when: existing apps sign, RSA-encrypt and
   read secrets exactly as on v1.1. PRs: 1a `internal/azureauth` + `secrets/azure`;
   1b `keys/azure` on `azkeys`, behavior unchanged.
2. **Quantum-safe Azure encryption** — works when: data encrypted under an AES
   key decrypts, old RSA ciphertexts still decrypt, and `DecryptAny` reads both
   after a key switch. PRs: 2a AES-GCM + `GBAZ` format; 2b `keys.DecryptAny`.
3. **ML-DSA signing** — works when: a key created with `MLDSA65` signs a message
   of any size and `crypto/mldsa` verifies the signature. PRs: 3a algorithm
   types, interface, `keys.Verify`, `FILESYSTEM`; 3b GCP; 3c AWS; 3d Vault
   Enterprise.
4. **v1.2.0 docs and skill** — works when: the upgrade skill finds Azure keys
   and signing call sites in a sample app and walks through opting in. PRs: 4a
   docs, `SECURITY.md`, release notes; 4b upgrade skill section.

## Validation

- Harness: existing per-provider fake HTTP servers (`keys/azure/kms_test.go`,
  `keys/vault/sign_test.go`) plus real crypto in `FILESYSTEM`. Fakes for GCP and
  AWS are added in 3b/3c.
- Phase 1: existing Azure tests pass unchanged against the new client; new tests
  for credential chain order and each legacy variable mapping.
- Phase 2: a fake Key Vault performs real AES-GCM; RSA-era fixture ciphertexts
  still decrypt; header, version, truncation and AAD-mismatch cases fail;
  a `FuzzAzureDecrypt` target covers the header parser.
- Phase 3: fakes sign the received μ with a real `mldsa.PrivateKey`
  (`crypto.MLDSAMu`); `crypto/mldsa.Verify` and `keys.Verify` accept the result
  for 0 B, 4 KiB and 1 MiB messages; a digest passed with `crypto.SHA256` is
  rejected.
- Every PR: `make test-acc test-examples lint generate-check tabcheck vulncheck`.

## Security

Pending the `design-security-reviewer` pass.

## Rollout

### Library / SDK

- **Version:** v1.2.0, minor (new APIs, nothing removed). Release notes list
  every change and the opt-in steps.
- **Compatibility:**
  - Existing keys, ciphertexts and signatures keep their algorithms (D3).
  - Azure apps change SDK and credential stack; legacy environment variables are
    mapped (D4), and the chain matches v1.1's sources (D15). Apps that relied on
    a credential source outside the chain get a clear error naming the chain.
  - Azure RSA `Encrypt` logs a deprecation warning; no removal is scheduled in
    v1.x.
- **Dependencies/runtimes:** Go 1.27 (already the `go` directive). Adds
  `azcore`, `azidentity`, `azkeys`, `azsecrets`; removes `go-autorest` and
  `services/keyvault`.
- **Downgrade:** v1.1.x reads everything v1.2.0 writes for keys that did not opt
  in. Once an app writes AES-format Azure ciphertexts or creates ML-DSA keys,
  v1.1.x cannot read or use them; the release notes say so.

## Open questions (agreed to stay open)

- **Live cloud testing** — CI has no cloud credentials, so a manual pre-release
  checklist covers real GCP, AWS, Vault Enterprise and Azure Premium keys.
- **Azure signing** — stays ECDSA until Key Vault offers ML-DSA; documented.
- **Downgrade after opting in** — not supported; documented in release notes.
