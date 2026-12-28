// Copyright 2026 the go-bananas authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package azureauth provides the shared Key Vault credential, vault name
// validation and error handling used by the Azure secrets and keys providers.
// It is internal and not part of the public API.
package azureauth

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/managedidentity"
	"github.com/mikehelmick/go-bananas/logging"
	"golang.org/x/crypto/pkcs12"
)

// Environment variables that select the credential. The names are the ones
// v1.1 read, plus the two for workload identity.
const (
	envEnvironment         = "AZURE_ENVIRONMENT"
	envTenantID            = "AZURE_TENANT_ID"
	envAuxiliaryTenantIDs  = "AZURE_AUXILIARY_TENANT_IDS"
	envClientID            = "AZURE_CLIENT_ID"
	envClientSecret        = "AZURE_CLIENT_SECRET"
	envCertificatePath     = "AZURE_CERTIFICATE_PATH"
	envCertificatePassword = "AZURE_CERTIFICATE_PASSWORD"
	envUsername            = "AZURE_USERNAME"
	envPassword            = "AZURE_PASSWORD"
	envKeyVaultResource    = "AZURE_KEYVAULT_RESOURCE"
	envUseWorkloadIdentity = "AZURE_USE_WORKLOAD_IDENTITY"
	envFederatedTokenFile  = "AZURE_FEDERATED_TOKEN_FILE"

	// Set by the hosting platform, not by the user.
	envMSIEndpoint             = "MSI_ENDPOINT"
	envIdentityEndpoint        = "IDENTITY_ENDPOINT"
	envIdentityHeader          = "IDENTITY_HEADER"
	envDefaultIdentityClientID = "DEFAULT_IDENTITY_CLIENT_ID"
)

// The kinds of credential selectCredential chooses between.
const (
	kindClientSecret      = "client-secret"
	kindClientCertificate = "client-certificate"
	kindUsernamePassword  = "username-password"
	kindManagedIdentity   = "managed-identity"
	kindWorkloadIdentity  = "workload-identity"
)

// Tenants used when AZURE_TENANT_ID is empty. v1.1 accepted that and sent the
// request without a tenant. azidentity requires one: "common" is any tenant,
// and "organizations" is the form the password flow accepts.
const (
	tenantCommon        = "common"
	tenantOrganizations = "organizations"
)

// maxAuxiliaryTenants is the most auxiliary tenants v1.1 accepted.
const maxAuxiliaryTenants = 3

// selection is the credential chosen from the environment. It holds no secrets.
type selection struct {
	kind     string
	tenantID string
	clientID string
}

// The credential only needs to be built once per process; it is a mutex-guarded
// singleton. Failures are not cached.
var (
	credentialMu sync.Mutex
	credential   azcore.TokenCredential
)

// Credential returns the credential selected by the Azure environment variables,
// building it on the first successful call. Exactly one credential is selected;
// there is no fallback from one identity to another.
func Credential() (azcore.TokenCredential, error) {
	credentialMu.Lock()
	defer credentialMu.Unlock()

	if credential != nil {
		return credential, nil
	}

	b := &builder{
		getenv:    os.Getenv,
		source:    managedidentity.GetSource,
		probeIMDS: probeIMDS,
	}
	cred, err := b.build(context.Background())
	if err != nil {
		return nil, fmt.Errorf("failed to create KeyVault credential: %w", err)
	}

	credential = cred
	return credential, nil
}

// selectCredential chooses the credential, in v1.1 order: client secret, client
// certificate, username and password, then managed identity. The first one
// whose own variables are set wins, and is an error rather than skipped when
// the client ID it needs is missing. Workload identity is used only on request.
func selectCredential(getenv func(string) string) (selection, error) {
	switch env := getenv(envEnvironment); strings.ToUpper(env) {
	case "", "AZURECLOUD", "AZUREPUBLICCLOUD":
	default:
		return selection{}, fmt.Errorf("%s is %q, but only the public cloud (AzurePublicCloud) is supported",
			envEnvironment, env)
	}

	sel := selection{tenantID: getenv(envTenantID), clientID: getenv(envClientID)}

	if v := getenv(envUseWorkloadIdentity); v != "" {
		use, err := strconv.ParseBool(v)
		if err != nil {
			return selection{}, fmt.Errorf("%s is %q, want true or false", envUseWorkloadIdentity, v)
		}
		if use {
			return selectWorkloadIdentity(getenv, sel)
		}
	}

	defaultTenant := tenantCommon
	switch {
	case getenv(envClientSecret) != "":
		sel.kind = kindClientSecret
		if aux := getenv(envAuxiliaryTenantIDs); strings.Count(aux, ";") >= maxAuxiliaryTenants {
			return selection{}, fmt.Errorf("%s lists more than %d tenants", envAuxiliaryTenantIDs, maxAuxiliaryTenants)
		}
	case getenv(envCertificatePath) != "":
		sel.kind = kindClientCertificate
	case getenv(envUsername) != "" && getenv(envPassword) != "":
		sel.kind = kindUsernamePassword
		defaultTenant = tenantOrganizations
	default:
		// A managed identity has no configurable tenant.
		return selection{kind: kindManagedIdentity, clientID: sel.clientID}, nil
	}

	if sel.clientID == "" {
		return selection{}, fmt.Errorf("%s is required for the %s credential", envClientID, sel.kind)
	}
	if sel.tenantID == "" {
		sel.tenantID = defaultTenant
	}
	return sel, nil
}

// selectWorkloadIdentity completes sel for workload identity. It is an error
// when the setup is incomplete or another credential is configured too.
func selectWorkloadIdentity(getenv func(string) string, sel selection) (selection, error) {
	for _, name := range []string{envClientSecret, envCertificatePath, envUsername, envPassword} {
		if getenv(name) != "" {
			return selection{}, fmt.Errorf("%s cannot be combined with %s", envUseWorkloadIdentity, name)
		}
	}
	for _, name := range []string{envTenantID, envClientID, envFederatedTokenFile} {
		if getenv(name) == "" {
			return selection{}, fmt.Errorf("%s requires %s", envUseWorkloadIdentity, name)
		}
	}
	sel.kind = kindWorkloadIdentity
	return sel, nil
}

// builder builds the selected credential. Its fields are the process
// environment and network; Credential always uses the real ones.
type builder struct {
	getenv    func(string) string
	source    func() (managedidentity.Source, error)
	probeIMDS func(context.Context) error

	// transport sends token requests. Nil means the SDK's default.
	transport policy.Transporter
}

func (b *builder) build(ctx context.Context) (azcore.TokenCredential, error) {
	sel, err := selectCredential(b.getenv)
	if err != nil {
		return nil, err
	}
	cred, err := b.newCredential(ctx, sel)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", sel.kind, err)
	}

	logger := logging.DefaultLogger()
	if b.getenv(envKeyVaultResource) != "" {
		logger.Warn(envKeyVaultResource + " is no longer used; the vault names its own resource")
	}
	if sel.kind == kindManagedIdentity {
		for _, msg := range managedIdentityWarnings(b.getenv) {
			logger.Warn(msg)
		}
	}
	logger.Info("selected azure credential", "type", sel.kind)
	return &singleTenantCredential{kind: sel.kind, cred: cred}, nil
}

// managedIdentityWarnings describes settings that suggest managed identity was
// not intended, or that it may not be the identity v1.1 used. They are not
// errors because v1.1 accepted them.
func managedIdentityWarnings(getenv func(string) string) []string {
	var msgs []string
	for _, v := range []struct{ set, missing string }{
		{envUsername, envPassword},
		{envPassword, envUsername},
		{envCertificatePassword, envCertificatePath},
	} {
		if getenv(v.set) != "" && getenv(v.missing) == "" {
			msgs = append(msgs, fmt.Sprintf("%s is set but %s is not; using managed identity", v.set, v.missing))
		}
	}
	// Without the header, the SDK uses MSI_ENDPOINT, as v1.1 did.
	msi, identity := getenv(envMSIEndpoint), getenv(envIdentityEndpoint)
	if msi != "" && identity != "" && getenv(envIdentityHeader) != "" &&
		strings.TrimSuffix(msi, "/") != strings.TrimSuffix(identity, "/") {
		msgs = append(msgs, fmt.Sprintf("%s and %s differ; using %s, but go-bananas v1.1 used %s",
			envMSIEndpoint, envIdentityEndpoint, envIdentityEndpoint, envMSIEndpoint))
	}
	return msgs
}

func (b *builder) newCredential(ctx context.Context, sel selection) (azcore.TokenCredential, error) {
	// The cloud is set explicitly because azidentity otherwise takes the host
	// that receives the credential from AZURE_AUTHORITY_HOST, which v1.1 ignored.
	opts := azcore.ClientOptions{Cloud: cloud.AzurePublic, Transport: b.transport}

	switch sel.kind {
	case kindClientSecret:
		return azidentity.NewClientSecretCredential(sel.tenantID, sel.clientID, b.getenv(envClientSecret),
			&azidentity.ClientSecretCredentialOptions{ClientOptions: opts})

	case kindClientCertificate:
		path := b.getenv(envCertificatePath)
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read the certificate file: %w", err)
		}
		cert, key, err := decodePFX(data, b.getenv(envCertificatePassword))
		if err != nil {
			return nil, fmt.Errorf("failed to decode the PKCS#12 certificate %s: %w", path, err)
		}
		return azidentity.NewClientCertificateCredential(sel.tenantID, sel.clientID, []*x509.Certificate{cert}, key,
			&azidentity.ClientCertificateCredentialOptions{
				ClientOptions: opts,
				// v1.1 always sent the certificate, which subject name and issuer
				// authentication needs.
				SendCertificateChain: true,
			})

	case kindUsernamePassword:
		//nolint:staticcheck // Deprecated upstream, but v1.1 apps may depend on it.
		return azidentity.NewUsernamePasswordCredential(sel.tenantID, sel.clientID,
			b.getenv(envUsername), b.getenv(envPassword),
			&azidentity.UsernamePasswordCredentialOptions{ClientOptions: opts})

	case kindManagedIdentity:
		if err := b.checkManagedIdentity(ctx, sel); err != nil {
			return nil, err
		}
		miOpts := &azidentity.ManagedIdentityCredentialOptions{ClientOptions: opts}
		if sel.clientID != "" {
			miOpts.ID = azidentity.ClientID(sel.clientID)
		}
		return azidentity.NewManagedIdentityCredential(miOpts)

	case kindWorkloadIdentity:
		return azidentity.NewWorkloadIdentityCredential(&azidentity.WorkloadIdentityCredentialOptions{
			ClientOptions: opts,
			TenantID:      sel.tenantID,
			ClientID:      sel.clientID,
			TokenFilePath: b.getenv(envFederatedTokenFile),
		})
	}
	return nil, fmt.Errorf("unknown credential kind %q", sel.kind)
}

// checkManagedIdentity returns an error when no managed identity is available,
// as v1.1 did, or when azidentity would ask a different endpoint than v1.1 and
// so could return a different identity. If the platform sets both endpoints and
// they differ, managedIdentityWarnings reports it. v1.1 used MSI_ENDPOINT when set, and
// the instance metadata service (IMDS) otherwise.
func (b *builder) checkManagedIdentity(ctx context.Context, sel selection) error {
	source, err := b.source()
	if err != nil {
		return err
	}

	switch {
	case source == managedidentity.DefaultToIMDS:
		if err := b.probeIMDS(ctx); err != nil {
			return fmt.Errorf("no managed identity available: %w", err)
		}
		return nil
	case source == managedidentity.AzureML && sel.clientID == "" && b.getenv(envDefaultIdentityClientID) != "":
		return fmt.Errorf("%s is set but %s is not; set %s to choose the identity",
			envDefaultIdentityClientID, envClientID, envClientID)
	case source == managedidentity.AzureML, source == managedidentity.CloudShell:
		return nil
	case source == managedidentity.AppService && b.getenv(envMSIEndpoint) != "":
		return nil
	default:
		return fmt.Errorf("managed identity from %s is not supported", source)
	}
}

// imdsProbeURL is the request v1.1 used to find out whether IMDS is reachable.
// Without the Metadata header IMDS rejects it, and any response will do.
const imdsProbeURL = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01"

// probeIMDS returns an error unless something answers at the IMDS address.
func probeIMDS(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, imdsProbeURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
	}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// decodePFX returns the RSA private key in PKCS#12 data and the certificate that
// matches it. Like v1.1, it uses the first key and ignores other certificates.
func decodePFX(data []byte, password string) (*x509.Certificate, *rsa.PrivateKey, error) {
	blocks, err := pkcs12.ToPEM(data, password)
	if err != nil {
		return nil, nil, err
	}

	var key *rsa.PrivateKey
	for _, block := range blocks {
		if block.Type == "PRIVATE KEY" {
			// ToPEM encodes RSA keys as PKCS#1 despite the block type.
			if key, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
				return nil, nil, err
			}
			break
		}
	}
	if key == nil {
		return nil, nil, errors.New("no private key found")
	}

	for _, block := range blocks {
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
		if key.PublicKey.Equal(cert.PublicKey) {
			return cert, key, nil
		}
	}
	return nil, nil, errors.New("no certificate matches the private key")
}

// singleTenantCredential requests every token from the configured tenant, as
// v1.1 did, ignoring the tenant a vault names in its authentication challenge.
// azidentity would refuse that tenant when it is spelled differently from
// AZURE_TENANT_ID, which may be a domain name.
type singleTenantCredential struct {
	kind string
	cred azcore.TokenCredential
}

// GetToken implements [azcore.TokenCredential]. Its errors do not contain the
// token endpoint's response.
func (c *singleTenantCredential) GetToken(ctx context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	opts.TenantID = ""
	token, err := c.cred.GetToken(ctx, opts)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return azcore.AccessToken{}, fmt.Errorf("azure %s authentication: %w", c.kind, ctxErr)
		}
		return azcore.AccessToken{}, &authError{credential: c.kind, status: StatusCode(err)}
	}
	return token, nil
}
