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

package azure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/mikehelmick/go-bananas/internal/azureauth"
	"github.com/mikehelmick/go-bananas/keys"
)

const (
	// maxKeyTypes limits the key type cache.
	maxKeyTypes = 256

	// forbiddenTTL is how long a denied lookup is remembered, so that granting
	// the get permission takes effect without a restart.
	forbiddenTTL = 5 * time.Minute
)

// kind is how a key encrypts.
type kind int

const (
	// kindUnknown is a key whose type the identity may not read. It is used as an
	// RSA key, as in v1.1, which did not look up types. That is safe for an AES
	// key because Key Vault rejects RSA-OAEP-256 on it.
	kindUnknown kind = iota
	kindRSA
	kindAES
)

// keyTypeCache holds the kinds of key versions. A version's type never changes,
// so only kindUnknown expires. The zero value is ready to use.
type keyTypeCache struct {
	mu      sync.Mutex
	entries map[keyID]keyTypeEntry
}

type keyTypeEntry struct {
	kind    kind
	expires time.Time // zero means never
}

func (c *keyTypeCache) get(k keyID) (kind, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	e, ok := c.entries[k]
	if !ok || (!e.expires.IsZero() && !time.Now().Before(e.expires)) {
		return kindUnknown, false
	}
	return e.kind, true
}

// put stores k's kind. A full cache drops an arbitrary entry, which costs one
// more lookup.
func (c *keyTypeCache) put(k keyID, kd kind) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var expires time.Time
	old, exists := c.entries[k]
	if kd == kindUnknown {
		if exists && old.kind != kindUnknown {
			return // a concurrent lookup found the type
		}
		expires = time.Now().Add(forbiddenTTL)
	}
	if c.entries == nil {
		c.entries = make(map[keyID]keyTypeEntry)
	}
	if !exists && len(c.entries) >= maxKeyTypes {
		for evict := range c.entries {
			delete(c.entries, evict)
			break
		}
	}
	c.entries[k] = keyTypeEntry{kind: kd, expires: expires}
}

// keyType returns how k encrypts. It asks Key Vault once per key version. It
// returns kindUnknown if Key Vault denies the request, and kindRSA, without a
// request, if k has no version.
func (v *KeyVault) keyType(ctx context.Context, k *keyID) (kind, error) {
	if k.Version == "" {
		return kindRSA, nil
	}
	if kd, ok := v.keyTypes.get(*k); ok {
		return kd, nil
	}

	client, err := v.clients.Get(k.Vault)
	if err != nil {
		return kindUnknown, err
	}
	var kd kind
	if resp, err := client.GetKey(ctx, k.Key, k.Version, nil); err == nil {
		if kd, err = parseKeyType(k, &resp.KeyBundle); err != nil {
			return kindUnknown, err
		}
	} else if !vaultStatus(err, k.Vault, http.StatusForbidden) {
		return kindUnknown, azureauth.SafeError(fmt.Sprintf("failed to get key type of %v", k.Key), err)
	}
	v.keyTypes.put(*k, kd)
	return kd, nil
}

// vaultStatus reports whether err is a response with the given status from the
// vault itself. A 403 or 404 from the token endpoint says nothing about the key.
func vaultStatus(err error, vaultURL string, status int) bool {
	var respErr *azcore.ResponseError
	if !errors.As(err, &respErr) || respErr.StatusCode != status {
		return false
	}
	resp := respErr.RawResponse
	return resp != nil && resp.Request != nil && resp.Request.URL != nil &&
		strings.EqualFold("https://"+resp.Request.URL.Host, vaultURL)
}

// parseKeyType returns the kind of the key in b, which must be k.
func parseKeyType(k *keyID, b *azkeys.KeyBundle) (kind, error) {
	if b.Key == nil {
		return kindUnknown, fmt.Errorf("failed to get key type of %v: response has no key", k.Key)
	}
	// Key Vault names are not case-sensitive.
	if want := k.Vault + "/keys/" + k.Key + "/" + k.Version; !strings.EqualFold(string(deref(b.Key.KID)), want) {
		return kindUnknown, fmt.Errorf("failed to get key type of %v: response is for another key", k.Key)
	}

	switch kty := deref(b.Key.Kty); kty {
	case azkeys.KeyTypeRSA, azkeys.KeyTypeRSAHSM:
		return kindRSA, nil
	case azkeys.KeyTypeOct, azkeys.KeyTypeOctHSM:
		// If the size is missing, Key Vault still rejects A256GCM on a smaller key.
		if b.Attributes != nil && b.Attributes.KeySize != nil && *b.Attributes.KeySize != 256 {
			return kindUnknown, fmt.Errorf("key %v is AES-%d: only AES-256 keys are supported", k.Key, *b.Attributes.KeySize)
		}
		return kindAES, nil
	case azkeys.KeyTypeEC, azkeys.KeyTypeECHSM:
		return kindUnknown, fmt.Errorf("key %v has key type %v, which cannot encrypt", k.Key, kty)
	default:
		return kindUnknown, fmt.Errorf("key %v has unsupported key type %q", k.Key, kty)
	}
}

// BindsAAD reports whether the key "VAULT/KEY/VERSION" checks AAD: true for AES
// keys and false for RSA keys. A key without a version is always used as an RSA
// key. If the identity lacks the get permission on keys, the error is
// [keys.ErrKeyTypeUnknown].
func (v *KeyVault) BindsAAD(ctx context.Context, keyID string) (bool, error) {
	k, err := parseKeyID(keyID)
	if err != nil {
		return false, err
	}
	kd, err := v.keyType(ctx, k)
	if err != nil {
		return false, err
	}
	if kd == kindUnknown {
		return false, errKeyTypeDenied
	}
	return kd == kindAES, nil
}

// errKeyTypeDenied is returned for AAD on a key whose type is unknown.
var errKeyTypeDenied = fmt.Errorf("%w: azure key vault denied the lookup; "+
	"using aad needs the get permission on keys", keys.ErrKeyTypeUnknown)
