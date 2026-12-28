---
name: go-bananas-secrets
description: Use when configuring secret or key management in a go-bananas (github.com/mikehelmick/go-bananas) app — selecting/registering a secrets or keys provider, enabling an opt-in cloud provider (GCP, AWS, Azure, Vault), encrypting or signing with a key manager, choosing post-quantum keys, resolving secret:// config references, or sourcing session-cookie keys from a secret manager. Triggers on "go-bananas secrets", "add a KMS/secret provider", "cookie keys from a secret", "register secrets/gcp", "sign with go-bananas keys", "ML-DSA", "Azure Key Vault login".
---

# Secrets & keys in go-bananas

The `secrets` and `keys` packages abstract secret storage and key management
behind small interfaces with self-registering providers. The core ships
dependency-free providers; cloud providers are opt-in sub-packages.

## Select a provider

```go
sm, err := secrets.SecretManagerFor(ctx, &secrets.Config{
	Type: "FILESYSTEM", FilesystemRoot: "/var/run/secrets",
})
km, err := keys.KeyManagerFor(ctx, &keys.Config{
	Type: "FILESYSTEM", FilesystemRoot: "/var/run/keys",
})
```

Core registers `FILESYSTEM` + `IN_MEMORY` (secrets) and `FILESYSTEM` (keys), all
with **zero external dependencies**.

## Opt-in cloud providers

Blank-import the sub-package to register its provider; only then is the cloud SDK
compiled in. Available: `secrets/{gcp,aws,azure,vault}` and
`keys/{gcp,aws,azure,vault}`.

```go
import _ "github.com/mikehelmick/go-bananas/secrets/gcp" // "GOOGLE_SECRET_MANAGER"
import _ "github.com/mikehelmick/go-bananas/secrets/aws" // "AWS_SECRETS_MANAGER"
import _ "github.com/mikehelmick/go-bananas/keys/vault"  // "HASHICORP_VAULT"
```

A binary that imports only `secrets` (not `secrets/gcp`) links no cloud SDK —
verify with `go list -deps ./secrets | grep cloud.google.com`. New providers
follow the identical pattern: a sub-package whose `init` calls
`secrets.RegisterManager` / `keys.RegisterManager`.

## Resolve `secret://` config references

`secrets.Resolver` plugs into `sethvargo/go-envconfig`:

```go
err := envconfig.ProcessWith(ctx, &cfg, envconfig.OsLookuper(), secrets.Resolver(sm, smCfg))
// An env var "secret://projects/p/secrets/db/versions/1" becomes the secret value.
```

Wrap any manager with `secrets.WrapCacher(ctx, sm, ttl)` (TTL caching) or
`secrets.WrapJSONExpander(ctx, sm)` (extract a field from a JSON secret, e.g.
`creds.username`).

## Source session-cookie keys from a secret manager

This composes the infra and web layers — `cookiestore.EntropyFunc` reads its
64-byte keys (32-byte encryption + 32-byte HMAC) from a secret:

```go
sm, _ := secrets.NewFilesystem(ctx, &secrets.Config{FilesystemRoot: dir})
entropy := func() ([][]byte, error) {
	v, err := sm.GetSecretValue(ctx, "cookie-key")
	if err != nil { return nil, err }
	key, err := base64.StdEncoding.DecodeString(v) // a 64-byte key, base64-encoded
	if err != nil { return nil, err }
	return [][]byte{key}, nil
}
var storeOpts []cookiestore.Option
if devMode {
	storeOpts = append(storeOpts, cookiestore.WithInsecureCookies()) // plain-HTTP dev only
}
store := cookiestore.New(entropy, &sessions.Options{Path: "/"}, storeOpts...)
```

`cookiestore.New` always sets `HttpOnly` and `Secure` and defaults `SameSite` to
Lax; don't set those fields yourself. Pass `WithInsecureCookies()` only in dev
mode. `SameSite=None` forces `Secure` even then.

Returning multiple keys enables rotation: cookies encode with the first and
decode against all. A key that is still returned keeps decoding its cookies, so
rotation alone revokes nothing. To revoke all sessions, remove every old key from
what the `EntropyFunc` returns; that is the only way to revoke cookie sessions.
See `examples/ssr-oidc/main.go` for an end-to-end example that generates and
persists the key on first run.

## Encrypt and sign

```go
sig, err := keys.Sign(signer, msg)                    // the message, not a digest
err = keys.Verify(pub, keys.ECDSAP256, msg, sig)      // algorithm from your config
```

Use these (v1.2+) instead of `signer.Sign` and `ecdsa.Verify*`: they hash as the
key needs. With nil options, a `FILESYSTEM` ECDSA signer covers only the first 32
bytes of what it is given. Never take the algorithm from the key or the data.

- **Moving to another encryption key:** `keys.DecryptAny(ctx, km, ciphertext, aad, try...)`
  tries up to 8 `keys.DecryptKey` values, newest first, and returns the ID that
  worked. Key IDs come from configuration, never from the data. Set `NoAAD: true`
  only on an old key whose data was written without AAD. With AAD, it skips a key
  unless the manager confirms that the key checks AAD (`keys.AADBinder`), so a type
  that wraps a manager must forward `BindsAAD`.
- **Post-quantum keys are opt-in per key.** `CreateSigningKey` still makes ECDSA
  P-256.

  | Provider | Quantum-safe encryption | ML-DSA signing |
  |---|---|---|
  | `FILESYSTEM` | yes | `CreateSigningKeyWithAlgorithm`, then `CreateKeyVersion` |
  | GCP | yes (symmetric keys) | `CreateSigningKeyWithAlgorithm`, software keys only: needs `CreateHSMKeys: false` |
  | AWS | yes (symmetric keys) | create an `ML_DSA_65` key in AWS; `NewSigner` detects it |
  | Azure | AES keys (`oct-HSM`, Premium vault), not RSA | no, ECDSA only |
  | Vault | yes | no, ECDSA only |

  Use `keys.MLDSA65`. Its signatures are 3309 bytes, against about 72 for ECDSA.
  To move an app that is already in production, follow the `go-bananas-upgrade`
  skill: every instance must run v1.2.0 before the first new key exists.

## Provider behavior to know (v1.1+)

- **Vault secrets** without `?version=N` read the **latest** version (it was
  version 1 before v1.1). Pin `?version=1` to keep the old value.
- **Vault signing** pins `key_version` to the signer's version. Key IDs are
  `name/N` (`name@N` still parses); versions must be numeric.
- **Vault encryption** binds AAD only for transit keys created with
  `derived=true`. For any other key, Vault ignores the AAD without an error. Check
  with `vault read -field=derived transit/keys/NAME`. `DecryptAny` with AAD needs
  the `read` capability on that path.
- **Azure Key Vault keys:** key IDs are `VAULT/KEY/VERSION`, and vault names must
  match `^[A-Za-z0-9-]{3,24}$`.
  - RSA keys: `Encrypt` with non-empty AAD returns an error (RSA has no AAD);
    `Decrypt` ignores AAD and logs a warning once. From v1.2, `Encrypt` also logs
    a one-time warning that recommends an AES key.
  - AES keys (v1.2+) use AES-256-GCM and check AAD. They need an explicit version
    and the key `get` permission. Replace a version well before 2^32 encryptions.
- **Azure login** (keys and secrets) uses the first of these that is configured:
  client secret (`AZURE_CLIENT_SECRET`), PKCS#12 certificate
  (`AZURE_CERTIFICATE_PATH`), username and password, then managed identity, where
  `AZURE_CLIENT_ID` picks a user-assigned one. The first three need
  `AZURE_CLIENT_ID`; set `AZURE_TENANT_ID` too. From v1.2:
  - Workload identity needs `AZURE_USE_WORKLOAD_IDENTITY=true`, `AZURE_TENANT_ID`,
    `AZURE_CLIENT_ID` and `AZURE_FEDERATED_TOKEN_FILE`, and no other credential.
  - Managed identity on Service Fabric or Azure Arc, and any cloud but the public
    one, is an error at startup.
  - Errors carry the status and code only, and don't unwrap to Azure SDK types.
- **`WrapCacher`** shares one fetch per secret, detached from the caller's
  cancellation and bounded at 30 s.

Full API: https://pkg.go.dev/github.com/mikehelmick/go-bananas/secrets
