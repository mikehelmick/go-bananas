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

package azureauth

import "sync"

// VaultClients caches one SDK client per vault, because a client is bound to
// its vault's URL and keeps that vault's token. It is safe for concurrent use.
type VaultClients[C any] struct {
	newClient func(vaultURL string) (*C, error)

	mu      sync.Mutex
	clients map[string]*C
}

// NewVaultClients returns an empty cache that creates clients with newClient.
func NewVaultClients[C any](newClient func(vaultURL string) (*C, error)) *VaultClients[C] {
	return &VaultClients[C]{newClient: newClient, clients: make(map[string]*C)}
}

// Get returns the client for a URL from [VaultURL], creating it if needed.
func (v *VaultClients[C]) Get(vaultURL string) (*C, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if c, ok := v.clients[vaultURL]; ok {
		return c, nil
	}
	c, err := v.newClient(vaultURL)
	if err != nil {
		return nil, err
	}
	v.clients[vaultURL] = c
	return c, nil
}
