---
title: Configuration
weight: 11
description: Compose per-package env-tagged Config structs with go-envconfig — no central config package.
---

go-bananas has **no central `config` package**, and that is a deliberate choice.
Each package that needs environment configuration exposes its own small `Config`
struct with [`env`](https://pkg.go.dev/github.com/sethvargo/go-envconfig) tags,
and your application composes the ones it uses into a single struct that
[`sethvargo/go-envconfig`](https://pkg.go.dev/github.com/sethvargo/go-envconfig)
processes in one pass. A package owns the env vars it understands; your app
decides which packages to assemble.

## Per-package Config structs

Several packages already follow this pattern — for example
[`secrets.Config`](secrets-and-keys) and `keys.Config` — and this release adds
`logging.Config`:

```go
type Config struct {
	// Level is the minimum log level ("debug", "info", "warn"/"warning",
	// or "error"). Unrecognized values fall back to info.
	Level string `env:"LOG_LEVEL, default=info"`

	// Mode selects the output format. "development" produces human-readable
	// text; any other value produces JSON.
	Mode string `env:"LOG_MODE, default=production"`
}
```

Once the struct is populated, build the logger from it:

```go
logger := logging.NewLoggerFromConfig(cfg.Logging)
```

See the
[`logging`](https://pkg.go.dev/github.com/mikehelmick/go-bananas/logging) GoDoc —
and each package's GoDoc — for the env vars it owns.

## Composing an application config

An application declares one struct that embeds the framework `Config` structs it
needs and adds its own fields, then processes the whole thing with a single
`envconfig.Process` call:

```go
type appConfig struct {
	Logging logging.Config
	Secrets secrets.Config
	OIDC    oidcConfig

	DevMode bool   `env:"DEV_MODE, default=false"`
	Port    string `env:"PORT, default=8080"`
	BuildID string `env:"BUILD_ID, default=dev"`
}
```

`go-envconfig` walks nested structs, so the `env`-tagged fields inside
`logging.Config` and `secrets.Config` are populated right alongside the
application's own fields. Process them all at once near the top of `main`:

```go
func realMain(ctx context.Context) error {
	var cfg appConfig
	if err := envconfig.Process(ctx, &cfg); err != nil {
		return fmt.Errorf("failed to process configuration: %w", err)
	}

	logger := logging.NewLoggerFromConfig(cfg.Logging)
	ctx = logging.WithLogger(ctx, logger)
	// … hand cfg to the rest of the app.
}
```

The application's own grouped config — here `oidcConfig` — is just another
struct with `env` tags, defined wherever it makes sense in your codebase:

```go
type oidcConfig struct {
	Issuer       string `env:"OIDC_ISSUER"`
	ClientID     string `env:"OIDC_CLIENT_ID"`
	ClientSecret string `env:"OIDC_CLIENT_SECRET"`
	RedirectURL  string `env:"OIDC_REDIRECT_URL"`
}
```

## The `env` tag

The tag names the environment variable and, optionally, supplies a default after
a comma:

```go
Port    string `env:"PORT, default=8080"`           // 8080 when PORT is unset
DevMode bool   `env:"DEV_MODE, default=false"`       // parsed as a bool
Issuer  string `env:"OIDC_ISSUER"`                   // empty when unset (no default)
```

Defaults apply only when the variable is unset, and `go-envconfig` parses the
target type for you (`bool`, numeric types, `time.Duration`, and more). An empty
`OIDC_ISSUER`, for instance, lets the example disable its OIDC flow entirely.

For secret-valued configuration, `go-envconfig` can resolve `secret://`
references through a secret manager while it processes — see
[Secrets & keys](secrets-and-keys#resolving-secrets-in-configuration).

The runnable [`examples/ssr-oidc`](https://github.com/mikehelmick/go-bananas/tree/main/examples/ssr-oidc)
application composes exactly this `appConfig` and processes it once in
`realMain`.

## Azure login

The Azure providers (`keys/azure` and `secrets/azure`) read their login from the
environment directly, not from a `Config` struct. The first row whose variables
are set is used. There is no fallback: if that login fails, no other is tried.

| Login | Variables |
|---|---|
| Client secret | `AZURE_CLIENT_SECRET`, `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` |
| Client certificate | `AZURE_CERTIFICATE_PATH`, `AZURE_CERTIFICATE_PASSWORD`, `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` |
| Username and password | `AZURE_USERNAME`, `AZURE_PASSWORD`, `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` |
| Managed identity | none, or `AZURE_CLIENT_ID` to choose a user-assigned identity |

Workload identity is used only when you ask for it. Set
`AZURE_USE_WORKLOAD_IDENTITY=true`, `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and
`AZURE_FEDERATED_TOKEN_FILE`. Setting another login's variables too is an error.

At startup, the log line `selected azure credential` names the login in use.
Check these if it is missing or not the one you expect:

- **Always set `AZURE_TENANT_ID`** with the first three logins. If it is empty,
  the login is sent to a shared endpoint instead of your tenant.
- **`AZURE_CLIENT_ID` is required** with the first three logins.
- **Managed identity is used, with a warning in the log,** if you set only one of
  `AZURE_USERNAME` and `AZURE_PASSWORD`, or `AZURE_CERTIFICATE_PASSWORD` without
  `AZURE_CERTIFICATE_PATH`.
- **A warning that `MSI_ENDPOINT` and `IDENTITY_ENDPOINT` differ** means that the
  host offers two managed identity endpoints. v1.1 used the first and v1.2 uses the
  second, so check that the app still has the identity you expect.
- **With managed identity on a virtual machine and `HTTP_PROXY` set**, also set
  `NO_PROXY=169.254.169.254`. Otherwise the proxy can read the login token.
- **`AZURE_REGIONAL_AUTHORITY_NAME` and `MSAL_FORCE_REGION`** are read by the Azure
  SDK and change the login host to a regional one. Leave them unset.
- **The certificate is a PKCS#12 file with an RSA key**, in the older 3DES or RC2
  encryption. OpenSSL 3 and later need extra options to write one:

  ```sh
  openssl pkcs12 -export -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
    -in cert-and-key.pem -out client.pfx
  ```

- **`AZURE_CLIENT_CERTIFICATE_PATH` and `AZURE_AUTHORITY_HOST` are not read.**
  `AZURE_KEYVAULT_RESOURCE` is ignored, with a warning.
- **Only the public Azure cloud works.** Any other `AZURE_ENVIRONMENT` is an error.
- **Outbound access:** the app must reach `login.microsoftonline.com` and
  `VAULT.vault.azure.net`. Managed identity uses the host's local endpoint
  instead of `login.microsoftonline.com`.

Creating the provider fails with these managed identity setups:

| Setup | What to do |
|---|---|
| Service Fabric, Azure Arc, or `IDENTITY_ENDPOINT` without `MSI_ENDPOINT` | Use a client secret or certificate |
| Cloud Shell with `AZURE_CLIENT_ID` | Unset `AZURE_CLIENT_ID` |
| `DEFAULT_IDENTITY_CLIENT_ID` without `AZURE_CLIENT_ID`, with `MSI_ENDPOINT` and `MSI_SECRET` | Set `AZURE_CLIENT_ID` to the identity you want |
