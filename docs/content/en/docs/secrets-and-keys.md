---
title: Secrets & keys
weight: 6
description: Pluggable secret and key managers with opt-in cloud providers, and how to use quantum-safe keys.
---

The [`secrets`](https://pkg.go.dev/github.com/mikehelmick/go-bananas/secrets) and
[`keys`](https://pkg.go.dev/github.com/mikehelmick/go-bananas/keys) packages
abstract secret storage and key management behind small interfaces. The core
ships dependency-free providers; cloud providers are **opt-in** sub-packages that
self-register, so their SDKs are only compiled into binaries that import them.

## Selecting a provider

Providers register themselves by name. Choose one with `Config.Type` and
construct it with `SecretManagerFor` / `KeyManagerFor`:

```go
sm, err := secrets.SecretManagerFor(ctx, &secrets.Config{Type: "FILESYSTEM",
	FilesystemRoot: "/var/run/secrets"})

km, err := keys.KeyManagerFor(ctx, &keys.Config{Type: "FILESYSTEM",
	FilesystemRoot: "/var/run/keys"})
```

The core registers `FILESYSTEM` and `IN_MEMORY` for secrets, and `FILESYSTEM`
for keys — all with zero external dependencies.

## Opt-in cloud providers

A cloud provider lives in a sub-package whose `init` calls `RegisterManager`.
Blank-import the ones you need to make their names available:

```go
// secrets
import _ "github.com/mikehelmick/go-bananas/secrets/gcp"   // GOOGLE_SECRET_MANAGER
import _ "github.com/mikehelmick/go-bananas/secrets/aws"   // AWS_SECRETS_MANAGER
import _ "github.com/mikehelmick/go-bananas/secrets/azure" // AZURE_KEY_VAULT
import _ "github.com/mikehelmick/go-bananas/secrets/vault" // HASHICORP_VAULT

// keys
import _ "github.com/mikehelmick/go-bananas/keys/gcp"   // GOOGLE_CLOUD_KMS
import _ "github.com/mikehelmick/go-bananas/keys/aws"   // AWS_KMS
import _ "github.com/mikehelmick/go-bananas/keys/azure" // AZURE_KEY_VAULT
import _ "github.com/mikehelmick/go-bananas/keys/vault" // HASHICORP_VAULT
```

Because the cloud SDK is imported only inside that sub-package, a binary that
imports just `secrets` (not `secrets/gcp`) never compiles or links the SDK. You
can verify this:

```sh
go list -deps ./secrets | grep cloud.google.com   # empty unless you import secrets/gcp
```

New providers follow the identical pattern: a sub-package whose `init` calls
`RegisterManager`.

## Quantum safety

Moving to quantum-safe keys is opt-in, one key at a time. Upgrading go-bananas
never changes the algorithm of a key you already use.

| Provider | Encryption | Signing |
|---|---|---|
| `FILESYSTEM` | Safe (AES-256-GCM) | ECDSA P-256 by default; ML-DSA is safe |
| `GOOGLE_CLOUD_KMS` | Safe with a symmetric key | ECDSA P-256 by default; ML-DSA is safe, software keys only |
| `AWS_KMS` | Safe with a symmetric key | ECDSA is not safe; ML-DSA is |
| `AZURE_KEY_VAULT` | RSA keys are **not safe**; 256-bit AES keys are | **Not safe.** Key Vault has no ML-DSA |
| `HASHICORP_VAULT` | Safe with the default `aes256-gcm96` keys | **Not safe.** ECDSA P-256 only |

Do these in order:

1. If you encrypt with an Azure RSA key,
   [move to an AES key](#moving-from-an-rsa-key-to-an-aes-key). Someone who
   copies RSA ciphertext today can decrypt it once a large quantum computer
   exists. Encrypting the data again does not protect copies already taken.
2. If signatures must stay trustworthy for years, [use ML-DSA](#signing-keys)
   where your provider has it.

**Upgrade every instance, and everything that verifies your signatures, to
v1.2.0 before you create an AES or ML-DSA key.** v1.1 can read neither.

## Signing keys

### Sign and verify

Use `keys.Sign` and `keys.Verify`. Pass both the message itself, not a hash of
it. They work with ECDSA P-256 and ML-DSA keys from every provider:

```go
signer, err := km.NewSigner(ctx, keyID)
if err != nil {
	return err
}
sig, err := keys.Sign(signer, msg)
if err != nil {
	return err
}

// Elsewhere, with the signer's public key:
if err := keys.Verify(pub, keys.MLDSA65, msg, sig); err != nil {
	return err // not a valid signature
}
```

- The algorithm you pass to `Verify` must come from your own configuration,
  never from the message, the signature or the key.
- Signatures made by hashing with SHA-256 and calling an ECDSA P-256 signer
  directly verify with `keys.Verify` and `keys.ECDSAP256`.
- Avoid calling `signer.Sign` directly. An ML-DSA signer returns an error if you
  pass `crypto.SHA256`, but with nil options it signs a digest as if it were the
  message. An ECDSA signer takes a digest. go-bananas signers refuse most other
  input, but a message that happens to be 32, 48 or 64 bytes long looks like one.

### Create an ML-DSA key

Use `keys.MLDSA65` unless you have a reason not to. `CreateSigningKey` still
creates ECDSA P-256 keys. To choose the algorithm, use the optional
`SigningKeyAlgorithmCreator` interface, which `FILESYSTEM` and
`GOOGLE_CLOUD_KMS` implement for ML-DSA. Azure returns
`keys.ErrUnsupportedAlgorithm`:

```go
creator, ok := km.(keys.SigningKeyAlgorithmCreator)
if !ok {
	return errors.New("this provider cannot create ML-DSA keys")
}
parent, err := creator.CreateSigningKeyWithAlgorithm(ctx, keyRing, "receipts", keys.MLDSA65)
if err != nil {
	return err
}
```

If the key exists with another algorithm, this is an error, so give the new key
a new name. On Google Cloud KMS, an existing key that is not an HSM key is also an
error while `CreateHSMKeys` is true. New versions keep the key's algorithm.

- **`FILESYSTEM`**: a new key has no version. Call `CreateKeyVersion` before you
  sign.
- **Google Cloud KMS**: set `CreateHSMKeys` to false. Cloud KMS has ML-DSA only as
  software keys, and with HSM keys requested you get
  `keys.ErrProtectionLevelUnavailable`. `CREATE_HSM_KEYS` defaults to true and
  also applies to new ECDSA keys, so create ML-DSA keys with a manager of their
  own:

  ```go
  // CreateHSMKeys: false means software keys.
  km, err := keys.KeyManagerFor(ctx, &keys.Config{Type: "GOOGLE_CLOUD_KMS", CreateHSMKeys: false})
  ```

  To make the key outside go-bananas, use a `PQ_SIGN_ML_DSA_*_EXTERNAL_MU`
  algorithm. Keys with the plain `PQ_SIGN_ML_DSA_*` algorithms are rejected.
  Calling `CreateSigningKeyWithAlgorithm` for a key that exists needs the
  `cloudkms.cryptoKeys.get` permission.
- **AWS KMS**: create the key in AWS, as for ECDSA:

  ```sh
  aws kms create-key --key-spec ML_DSA_65 --key-usage SIGN_VERIFY
  ```

  `NewSigner` detects the key type. It needs `kms:GetPublicKey`, and signing
  needs `kms:Sign`. If you open a signer by alias, it stays on the key the alias
  named at that time; open a new signer after you move the alias.

With Google Cloud KMS and AWS KMS, the message is not sent to the service.

### Switch from ECDSA to ML-DSA

1. Upgrade every verifier to v1.2.0. Change it to accept both keys, each with its
   own algorithm.
2. Check your size limits. An ML-DSA-65 signature is 3309 bytes and a public key
   1952 bytes; an ECDSA P-256 signature is about 72 bytes. Look at database
   columns, HTTP headers and cookies.
3. Create the ML-DSA key and give its public key to the verifiers.
   `x509.MarshalPKIXPublicKey` and `x509.ParsePKIXPublicKey` handle ML-DSA keys.
4. Switch the signer to the new key.
5. Remove the ECDSA key from the verifiers once its signatures no longer matter.
   While they accept it, an attacker who breaks ECDSA can still forge.

## Moving encrypted data to another key

`keys.DecryptAny` tries up to 8 keys in order and returns the ID of the one that
worked. Use it to read old and new data while you change keys:

```go
aad := []byte("user:" + userID)
plaintext, usedKey, err := keys.DecryptAny(ctx, km, ciphertext, aad,
	keys.DecryptKey{ID: newKeyID},
	keys.DecryptKey{ID: oldKeyID, NoAAD: true}, // its data was written without AAD
)
if err != nil {
	return nil, err
}
```

**Deploy that to every reader before anything writes with the new key.** Only then
encrypt old data again:

```go
if usedKey != newKeyID {
	// First check that plaintext belongs to this record: see below.
	ciphertext, err = km.Encrypt(ctx, newKeyID, plaintext, aad)
	if err != nil {
		return nil, err
	}
	// Store ciphertext in place of the old one, if the record has not changed.
}
```

- **Key IDs must come from configuration**, never from the data.
- With AAD, a key is used only if the provider confirms that the key checks AAD.
  Other keys are skipped.
- Set `NoAAD` only on an old key whose data was written without AAD. A match on
  that key does not prove that the data belongs to this AAD.
- **Encrypting again does not prove where data came from.** Someone who can write
  to your storage can put one user's old ciphertext in another user's record. If
  the old key is an RSA key, anyone with its public key can also make new
  ciphertext. After you encrypt it again with AAD, it looks genuine. Where this
  matters, check each plaintext against its record first, for example an owner
  field inside it. Limit who can write during the move, and remove the `NoAAD` key
  as soon as you can. Do not rely on AAD before then.
- `keys.ErrNoKeyMatched` can also mean a missing permission or a network failure.
  Call `Decrypt` with one key to see the cause.

## Resolving secrets in configuration

`secrets.Resolver` plugs into
[`sethvargo/go-envconfig`](https://pkg.go.dev/github.com/sethvargo/go-envconfig)
to resolve `secret://` references while loading configuration:

```go
sm, _ := secrets.SecretManagerFor(ctx, cfg)
err := envconfig.ProcessWith(ctx, &myConfig, envconfig.OsLookuper(),
	secrets.Resolver(sm, cfg))
// An env var set to "secret://projects/p/secrets/db/versions/1" is replaced
// with the secret's value.
```

Wrap any manager with `WrapCacher` (TTL caching, backed by the
[`cache`](cache) package) or `WrapJSONExpander` (extract a field from a
JSON-valued secret).

### Caching and cancellation

`WrapCacher` coalesces concurrent lookups of the same secret into one fetch. That
shared fetch is **detached from the first caller's cancellation and deadline**:
it keeps the caller's context values but always runs with a fixed 30-second
timeout. No caller's deadline shortens or extends it. Cancelling one request, or
one that is close to its deadline, therefore doesn't fail the others waiting on
the same secret, and a hung backend is bounded.

The trade-offs:

- No caller's own context or deadline is honored while a fetch is in flight,
  including the first caller, which runs the fetch. Every caller waits for that
  fetch to finish, for up to 30 seconds, so a request handler can overrun its
  own deadline by up to 30 seconds.
- The first caller's context values are used for a result shared with every
  waiter, so a provider **must not authorize per caller through context values**
  (for example, a caller identity carried on the context).

## Provider notes

### HashiCorp Vault

- **Secrets read the latest version by default.** A reference is the KV v2 path
  with an optional `?version=N`; without a version, Vault returns the latest.
  (Before v1.1 the default was version 1.) Pin `?version=1` to keep the old
  behavior. References with a URL scheme, host, or fragment are rejected.
- **Signatures are pinned to the signer's key version.** `Sign` sends
  `key_version`, so a signer for `k/2` keeps signing with version 2 after the key
  is rotated.
- **Key IDs** are `name/N`, as returned by `KeyID()` and `CreateKeyVersion`;
  the older `name@N` form is still accepted. The version must be numeric.
  `SigningKeyVersions` lists versions newest first.

### HashiCorp Vault AAD

**Vault ignores AAD unless the transit key was created with `derived=true`.**
There is no error: data encrypted with one AAD decrypts with any other. Check
each key you use with AAD:

```sh
vault read -field=derived transit/keys/NAME
```

If this prints `false`, the AAD protects nothing. `derived` cannot be changed on
an existing key, so:

1. Create a new key:

   ```sh
   vault write transit/keys/NEW_NAME type=aes256-gcm96 derived=true
   ```

2. Move the data with
   [`keys.DecryptAny`](#moving-encrypted-data-to-another-key), with `NoAAD` set on
   the old key. With AAD, `DecryptAny` needs the `read` capability on
   `transit/keys/NEW_NAME`, and makes one extra request for each key it checks.

A derived key needs AAD on every call; without it, Vault returns an error. Keys
that Vault creates itself on a first `Encrypt` with AAD are derived.

### Azure Key Vault

See [Azure login](configuration#azure-login) for the environment variables.

- **Signing is ECDSA P-256 only**, which is not quantum-safe.
- **Encryption depends on the key type:**

  | | AES key (`oct-HSM`, 256-bit) | RSA key |
  |---|---|---|
  | Algorithm | AES-256-GCM | RSA-OAEP-256, with one deprecation warning in the log |
  | Quantum-safe | Yes | No |
  | AAD | Checked | `Encrypt` returns an error. `Decrypt` ignores it and logs one warning |
  | Key ID | Must include the version | Can leave the version empty (`VAULT/KEY/`) |
  | Permissions | `encrypt`, `decrypt` and `get` | `encrypt` and `decrypt` |
  | Vault tier | Premium | Any |

- **The first use of an RSA key version looks up its type.** Without the `get`
  permission, encryption works as before, but each process repeats the lookup up
  to every 5 minutes for each key version. The audit log shows a 403 each time.
  Granting `get` stops it.
- **An AES key encrypts at most 4091 bytes** per call, counting the data and the AAD
  together. For more, encrypt the data with a key of your own and encrypt that key
  with Key Vault.
- **Empty data is an error.** Key Vault cannot encrypt it with either kind of key.
- **If an AES key fails with a 400 error**, check that the app has the `get`
  permission. Without it, the key is treated as an RSA key, which Azure rejects.
  After you grant `get`, wait up to 5 minutes or restart the app.
- **Rotate AES keys** well before 2<sup>32</sup> encryptions with one version. A
  new version has a new key ID, so keep the old ID in `DecryptAny` until its data
  is encrypted again. Use `az keyvault key create` as below; `CreateKeyVersion`
  only makes signing keys.
- **Key IDs** are `VAULT/KEY/VERSION`. That is the form `KeyID()` returns and
  `NewSigner` accepts. `SigningKeyVersions` lists enabled versions only, newest
  first by creation time.
- **Vault names** must match `^[A-Za-z0-9-]{3,24}$`; anything else is rejected
  before a request is sent. Managed HSM is not supported.

#### Moving from an RSA key to an AES key

1. Upgrade every instance to v1.2.0. v1.1 cannot read the new data.
2. Create a 256-bit AES key in a Premium vault, under a new name. Keep the
   version, which is the last part of the printed URL:

   ```sh
   az keyvault key create --vault-name VAULT --name NEW_KEY \
     --kty oct-HSM --size 256 --ops encrypt decrypt --query key.kid -o tsv
   ```

3. Give the app `get`, `encrypt` and `decrypt` on keys.
4. Choose the AAD, such as `user:` and the user ID, or none. It must be the same
   for reading and writing, and you cannot change it later without encrypting the
   data again.
5. Change every read to
   [`keys.DecryptAny`](#moving-encrypted-data-to-another-key), with the AES key
   first and the RSA key second with `NoAAD: true`. Pass the AAD you chose; this is
   safe for old data. Deploy this everywhere before the next step, or new data
   cannot be read. Leave `Encrypt` on the RSA key without AAD for now.
6. Change `Encrypt` to the AES key and, in the same change, to exactly the AAD the
   readers pass. An RSA key rejects AAD.
7. Encrypt all old data again. First read
   [what this does not prove](#moving-encrypted-data-to-another-key).
8. Remove the RSA key from the `DecryptAny` list. Check the vault's logs to be
   sure nothing uses the key, then disable every version of it. Backups may still
   need it.

v1.1 cannot read data written with an AES key. To go back, stay on v1.2.0 and keep
`DecryptAny` in the readers. Switch `Encrypt` back to the RSA key, without AAD, and
encrypt everything again. Only then install v1.1. An RSA key takes far less data
per call, 190 bytes for a 2048-bit key, so larger values cannot go back.

### AWS Secrets Manager

A secret name may carry `@VERSION` and `#STAGE` suffixes
(`SECRET@VERSION#STAGE`), so `@` and `#` cannot appear in secret names.

### Filesystem keys

This provider is for development and tests only.

Key version files are named with decimal digits (as `CreateKeyVersion` writes
them). Files with other names are ignored, and ciphertext whose version prefix
isn't numeric is rejected with `invalid ciphertext: bad version`.

Every version file must match the algorithm in the key's `metadata` file, which is
ECDSA P-256 if the file names none. A file placed there by hand with another kind
of key is an error.

## Composing with sessions

A neat demonstration of the layers composing: feed
[`cookiestore.EntropyFunc`](sessions-and-csrf) from a secret manager so your
session keys are managed like any other secret. The
[example application](https://github.com/mikehelmick/go-bananas/tree/main/examples/ssr-oidc)
does exactly this.
