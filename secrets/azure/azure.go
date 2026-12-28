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

// Package azure provides an Azure Key Vault backed
// [github.com/mikehelmick/go-bananas/secrets.SecretManager].
//
// Blank-import this package to register the "AZURE_KEY_VAULT" provider:
//
//	import _ "github.com/mikehelmick/go-bananas/secrets/azure"
//
// The Azure SDK is imported only here, so binaries that do not use this provider
// never compile or link it. Credentials are read from the standard Azure
// environment variables.
package azure

import (
	"context"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/mikehelmick/go-bananas/internal/azureauth"
	"github.com/mikehelmick/go-bananas/secrets"
)

func init() {
	secrets.RegisterManager("AZURE_KEY_VAULT", NewKeyVault)
}

var _ secrets.SecretManager = (*KeyVault)(nil)

// KeyVault is a [github.com/mikehelmick/go-bananas/secrets.SecretManager]
// backed by Azure Key Vault.
type KeyVault struct {
	clients *azureauth.VaultClients[azsecrets.Client]
}

// NewKeyVault creates a new Key Vault secret manager authorized from the
// environment.
func NewKeyVault(_ context.Context, _ *secrets.Config) (secrets.SecretManager, error) {
	cred, err := azureauth.Credential()
	if err != nil {
		return nil, fmt.Errorf("secrets.NewKeyVault: auth: %w", err)
	}
	return newKeyVault(cred, nil), nil
}

func newKeyVault(cred azcore.TokenCredential, opts *azsecrets.ClientOptions) *KeyVault {
	return &KeyVault{
		clients: azureauth.NewVaultClients(func(vaultURL string) (*azsecrets.Client, error) {
			return azsecrets.NewClient(vaultURL, cred, opts)
		}),
	}
}

// GetSecretValue reads a secret named "VAULT_NAME/SECRET_NAME/SECRET_VERSION"
// (the version is optional; omit it for the latest), e.g.
// "my-company-vault/api-key/1".
func (kv *KeyVault) GetSecretValue(ctx context.Context, name string) (string, error) {
	var vaultName, secretName, version string
	parts := strings.SplitN(name, "/", 3)
	switch len(parts) {
	case 0, 1:
		return "", fmt.Errorf("%v is not a valid secret ref", name)
	case 2:
		vaultName, secretName, version = parts[0], parts[1], ""
	case 3:
		vaultName, secretName, version = parts[0], parts[1], parts[2]
	}

	vaultURL, err := azureauth.VaultURL(vaultName)
	if err != nil {
		return "", err
	}
	client, err := kv.clients.Get(vaultURL)
	if err != nil {
		return "", fmt.Errorf("failed to create client for secret %v: %w", name, err)
	}
	result, err := client.GetSecret(ctx, secretName, version, nil)
	if err != nil {
		return "", azureauth.SafeError(fmt.Sprintf("failed to access secret %v", name), err)
	}
	if result.Value == nil {
		return "", fmt.Errorf("found secret %v, but value was nil", name)
	}
	return *result.Value, nil
}
