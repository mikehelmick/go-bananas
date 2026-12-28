# Security Policy

go-bananas is a web framework, so security issues in it can affect every
application built on it. We take reports seriously and appreciate responsible
disclosure.

## Reporting a vulnerability

**Please do not open a public issue for security vulnerabilities.**

Report privately via GitHub's private vulnerability reporting:
[Security → Report a vulnerability](https://github.com/mikehelmick/go-bananas/security/advisories/new).

Include what you can: affected package(s) and version, a description of the
issue, reproduction steps or a proof of concept, and the impact you believe it
has. You can expect an acknowledgment within a few days; please allow a
reasonable window for a fix before public disclosure.

## Supported versions

The **latest `v1.x` minor release** receives security fixes. Critical fixes may
be backported to the previous minor (for example, v1.0.2).

| Version | Supported |
|---|---|
| latest `v1.x` minor | ✅ |
| previous minor | critical fixes only |
| older releases | ❌ — please upgrade |

## Go toolchain

Build applications with **Go 1.27.5 or newer**. Earlier 1.27 releases have
known vulnerabilities in `net/http`, `mime/multipart` and `encoding/json` that
are reachable through go-bananas, including
[GO-2026-7037](https://pkg.go.dev/vuln/GO-2026-7037) and
[GO-2026-7039](https://pkg.go.dev/vuln/GO-2026-7039). The module's `go`
directive stays at `1.27`, so the toolchain version is up to you; run
`govulncheck ./...` to confirm your build is clean.

## Scope notes

- The `FILESYSTEM` and `IN_MEMORY` secrets/keys providers are intended for
  development and testing, not production secret storage.
- The [`examples/ssr-oidc`](./examples/ssr-oidc) app is demonstration code; its
  dev mode (`DEV_MODE=true`, the default) intentionally enables a password-less
  dev login and relaxed cookie/HTTPS settings and must not be deployed as-is.
- **Azure Key Vault and HashiCorp Vault signing is not quantum-safe**: it is ECDSA
  P-256 only. The other `keys` providers sign with ECDSA by default and support
  ML-DSA. Azure RSA encryption is not quantum-safe either; use an AES key. See
  [Quantum safety](https://mikehelmick.github.io/go-bananas/docs/secrets-and-keys/#quantum-safety).
- **HashiCorp Vault ignores the AAD passed to `keys`** unless the transit key was
  created with `derived=true`. This is known behavior; see
  [HashiCorp Vault AAD](https://mikehelmick.github.io/go-bananas/docs/secrets-and-keys/#hashicorp-vault-aad).
- Dependency vulnerabilities are tracked via Dependabot, `govulncheck`
  and OSV-Scanner (`make vulncheck`, run before each release);
  reports for issues in third-party dependencies are still welcome if
  go-bananas's usage of them is what makes the issue exploitable.
