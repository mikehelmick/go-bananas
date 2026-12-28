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
// [github.com/mikehelmick/go-bananas/keys.KeyManager].
//
// Blank-import this package to register the "AZURE_KEY_VAULT" provider:
//
//	import _ "github.com/mikehelmick/go-bananas/keys/azure"
//
// The Azure SDK is imported only here, so binaries that do not use this provider
// never compile or link it.
package azure

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/mikehelmick/go-bananas/internal/azureauth"
	"github.com/mikehelmick/go-bananas/keys"
	"github.com/mikehelmick/go-bananas/logging"
)

func init() {
	keys.RegisterManager("AZURE_KEY_VAULT", NewKeyVault)
}

var (
	_ keys.KeyManager                 = (*KeyVault)(nil)
	_ keys.AADBinder                  = (*KeyVault)(nil)
	_ keys.SigningKeyAlgorithmCreator = (*KeyVault)(nil)
	_ crypto.Signer                   = (*Signer)(nil)
)

// KeyVault is a [github.com/mikehelmick/go-bananas/keys.KeyManager] backed
// by Azure Key Vault.
type KeyVault struct {
	clients  *azureauth.VaultClients[azkeys.Client]
	keyTypes keyTypeCache

	// rsaWarnOnce guards the one-time warning logged when Encrypt uses RSA.
	rsaWarnOnce sync.Once

	// aadWarnOnce guards the one-time warning logged when Decrypt is given
	// additional authenticated data.
	aadWarnOnce sync.Once
}

// errAADUnsupported is returned by Encrypt when it is given AAD for an RSA key.
var errAADUnsupported = errors.New("azure key vault does not support additional authenticated data " +
	"with RSA keys (RSA-OAEP-256); pass nil aad, or use an AES-256 key with an explicit version")

// keyID is a parsed "VAULT/KEY/VERSION" Key Vault reference. Vault is the
// vault's base URL.
type keyID struct {
	Vault   string
	Key     string
	Version string
}

func parseKeyID(id string) (*keyID, error) {
	parts := strings.SplitN(id, "/", 3)
	if len(parts) < 3 {
		return nil, fmt.Errorf("key must include vaultName, keyName, and keyVersion: %v", id)
	}
	vaultURL, err := azureauth.VaultURL(parts[0])
	if err != nil {
		return nil, err
	}
	return &keyID{
		Vault:   vaultURL,
		Key:     parts[1],
		Version: parts[2],
	}, nil
}

// NewKeyVault creates a new Key Vault key manager authorized from the
// environment.
func NewKeyVault(_ context.Context, _ *keys.Config) (keys.KeyManager, error) {
	cred, err := azureauth.Credential()
	if err != nil {
		return nil, fmt.Errorf("keys.NewKeyVault: auth: %w", err)
	}
	return newKeyVault(cred, azkeys.ClientOptions{}), nil
}

func newKeyVault(cred azcore.TokenCredential, opts azkeys.ClientOptions) *KeyVault {
	return &KeyVault{
		clients: azureauth.NewVaultClients(func(vaultURL string) (*azkeys.Client, error) {
			return azkeys.NewClient(vaultURL, cred, &opts)
		}),
	}
}

var _ keys.SigningKeyVersion = (*signingKeyVersion)(nil)

type signingKeyVersion struct {
	kv        *KeyVault
	kid       string
	createdAt time.Time
}

// KeyID returns the version's id in "VAULT/KEY/VERSION" form, as accepted by
// [KeyVault.NewSigner].
func (v *signingKeyVersion) KeyID() string          { return v.kid }
func (v *signingKeyVersion) CreatedAt() time.Time   { return v.createdAt.UTC() }
func (v *signingKeyVersion) DestroyedAt() time.Time { return time.Time{} }
func (v *signingKeyVersion) Signer(ctx context.Context) (crypto.Signer, error) {
	return v.kv.NewSigner(ctx, v.kid)
}

// SigningKeyVersions returns the versions for the parent "VAULT/KEY". Each
// version's KeyID is "VAULT/KEY/VERSION", the form accepted by NewSigner.
func (v *KeyVault) SigningKeyVersions(ctx context.Context, parent string) ([]keys.SigningKeyVersion, error) {
	parts := strings.SplitN(parent, "/", 2)
	if len(parts) < 2 {
		return nil, fmt.Errorf("key must include vaultName, keyName: %v", parent)
	}
	vaultID, err := azureauth.VaultURL(parts[0])
	if err != nil {
		return nil, err
	}
	keyName := parts[1]

	client, err := v.clients.Get(vaultID)
	if err != nil {
		return nil, err
	}

	var versions []*signingKeyVersion
	pager := client.NewListKeyPropertiesVersionsPager(keyName, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, azureauth.SafeError("failed to list", err)
		}
		for _, key := range page.Value {
			if key == nil || key.KID == nil {
				return nil, fmt.Errorf("key version without kid in %v", parent)
			}
			attrs := key.Attributes
			// Disabled versions cannot sign, so they are not listed.
			if attrs != nil && attrs.Enabled != nil && !*attrs.Enabled {
				continue
			}
			var createdAt time.Time
			if attrs != nil && attrs.Created != nil {
				createdAt = *attrs.Created
			}
			versions = append(versions, &signingKeyVersion{
				kv:        v,
				kid:       fmt.Sprintf("%s/%s/%s", parts[0], keyName, path.Base(string(*key.KID))),
				createdAt: createdAt,
			})
		}
	}

	sortNewestFirst(versions)

	out := make([]keys.SigningKeyVersion, 0, len(versions))
	for _, ver := range versions {
		out = append(out, ver)
	}
	return out, nil
}

// sortNewestFirst orders versions by creation time, newest first. Versions
// without a creation time sort last.
func sortNewestFirst(versions []*signingKeyVersion) {
	sort.SliceStable(versions, func(i, j int) bool {
		a, b := versions[i].createdAt, versions[j].createdAt
		if a.IsZero() || b.IsZero() {
			return !a.IsZero() && b.IsZero()
		}
		return a.After(b)
	})
}

// CreateSigningKey creates a signing key under parent, returning its id. If it
// already exists, the existing id is returned.
func (v *KeyVault) CreateSigningKey(ctx context.Context, parent, name string) (string, error) {
	vaultID, err := azureauth.VaultURL(parent)
	if err != nil {
		return "", err
	}
	client, err := v.clients.Get(vaultID)
	if err != nil {
		return "", err
	}
	if _, err := client.GetKey(ctx, name, "", nil); err != nil {
		if vaultStatus(err, vaultID, http.StatusNotFound) {
			// The key does not exist yet; create it. (There is no compare-and-swap
			// in the Key Vault API, so a concurrent create could race here.)
			return v.CreateKeyVersion(ctx, fmt.Sprintf("%s/%s", parent, name))
		}
		return "", azureauth.SafeError(fmt.Sprintf("failed to get key %v", name), err)
	}
	return fmt.Sprintf("%s/%s", parent, name), nil
}

// CreateSigningKeyWithAlgorithm is CreateSigningKey for [keys.ECDSAP256], the
// only algorithm Key Vault can sign with here. Others, including ML-DSA, return
// [keys.ErrUnsupportedAlgorithm]. It is an error if the key already exists with
// another type or curve. Unlike CreateSigningKey, it always returns the id
// without a version, "VAULT/KEY".
func (v *KeyVault) CreateSigningKeyWithAlgorithm(ctx context.Context, parent, name string, alg keys.Algorithm) (string, error) {
	if alg != keys.ECDSAP256 {
		return "", fmt.Errorf("%w: azure key vault cannot use %q", keys.ErrUnsupportedAlgorithm, alg)
	}
	vaultID, err := azureauth.VaultURL(parent)
	if err != nil {
		return "", err
	}
	client, err := v.clients.Get(vaultID)
	if err != nil {
		return "", err
	}
	id := fmt.Sprintf("%s/%s", parent, name)
	resp, err := client.GetKey(ctx, name, "", nil)
	if vaultStatus(err, vaultID, http.StatusNotFound) {
		if _, err := v.CreateKeyVersion(ctx, id); err != nil {
			return "", err
		}
		return id, nil
	}
	if err != nil {
		return "", azureauth.SafeError(fmt.Sprintf("failed to get key %v", name), err)
	}
	if resp.Key == nil || deref(resp.Key.Kty) != azkeys.KeyTypeEC || deref(resp.Key.Crv) != azkeys.CurveNameP256 {
		return "", fmt.Errorf("key %v already exists but is not a P-256 signing key", name)
	}
	return id, nil
}

// keyNameRe matches the names Key Vault accepts for a new key.
var keyNameRe = regexp.MustCompile(`^[0-9a-zA-Z-]+$`)

// CreateKeyVersion creates a new EC P-256 version of the parent "VAULT/KEY".
func (v *KeyVault) CreateKeyVersion(ctx context.Context, parent string) (string, error) {
	parts := strings.SplitN(parent, "/", 2)
	if len(parts) < 2 {
		return "", fmt.Errorf("key must include vaultName, keyName: %v", parent)
	}
	vaultID, err := azureauth.VaultURL(parts[0])
	if err != nil {
		return "", err
	}
	keyName := parts[1]

	if !keyNameRe.MatchString(keyName) {
		return "", fmt.Errorf("invalid key name %q: must be letters, digits or dashes", keyName)
	}

	client, err := v.clients.Get(vaultID)
	if err != nil {
		return "", err
	}
	resp, err := client.CreateKey(ctx, keyName, azkeys.CreateKeyParameters{
		Kty:    to.Ptr(azkeys.KeyTypeEC),
		Curve:  to.Ptr(azkeys.CurveNameP256),
		KeyOps: to.SliceOfPtrs(azkeys.KeyOperationSign, azkeys.KeyOperationVerify),
	}, nil)
	if err != nil {
		return "", azureauth.SafeError("failed to create signing key", err)
	}
	if resp.Key == nil || resp.Key.KID == nil {
		return "", fmt.Errorf("bad response")
	}
	return fmt.Sprintf("%s/%s", parent, path.Base(string(*resp.Key.KID))), nil
}

// DestroyKeyVersion is unsupported on Key Vault.
func (v *KeyVault) DestroyKeyVersion(_ context.Context, _ string) error {
	return fmt.Errorf("keyvault does not support destroying a key version")
}

// Encrypt encrypts plaintext with the key "VAULT/KEY/VERSION", using an
// algorithm chosen by the key's type.
//
// AES-256 keys (oct and oct-HSM) use AES-256-GCM, which authenticates aad. They
// need a version in the key ID and the get permission on keys. Key Vault limits
// plaintext and aad together to 4091 bytes.
//
// RSA keys use RSA-OAEP-256, which is not quantum-safe; the first use logs a
// warning. It has no additional authenticated data, so Encrypt returns an error
// when aad is non-empty rather than silently dropping it. A key ID without a
// version always takes this path.
//
// Key Vault cannot encrypt an empty plaintext, so that is an error.
func (v *KeyVault) Encrypt(ctx context.Context, keyID string, plaintext, aad []byte) ([]byte, error) {
	k, err := parseKeyID(keyID)
	if err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, errors.New("azure key vault cannot encrypt an empty plaintext")
	}
	kd, err := v.keyType(ctx, k)
	if err != nil {
		return nil, err
	}
	if kd == kindAES {
		return v.encryptAES(ctx, k, plaintext, aad)
	}
	if len(aad) > 0 {
		if kd == kindUnknown {
			return nil, errKeyTypeDenied
		}
		return nil, errAADUnsupported
	}
	return v.encryptRSA(ctx, k, plaintext)
}

func (v *KeyVault) encryptAES(ctx context.Context, k *keyID, plaintext, aad []byte) ([]byte, error) {
	if n := len(plaintext) + len(aad); n > maxAESInput {
		return nil, fmt.Errorf("plaintext and aad are %d bytes together, but azure key vault accepts at most %d", n, maxAESInput)
	}
	client, err := v.clients.Get(k.Vault)
	if err != nil {
		return nil, err
	}
	// Key Vault generates the IV.
	res, err := client.Encrypt(ctx, k.Key, k.Version, azkeys.KeyOperationParameters{
		Algorithm:                   to.Ptr(azkeys.EncryptionAlgorithmA256GCM),
		Value:                       plaintext,
		AdditionalAuthenticatedData: envelopeAAD(aad),
	}, nil)
	if err != nil {
		return nil, azureauth.SafeError("unable to encrypt", err)
	}
	// GCM keeps the length, so this also catches a missing value.
	if len(res.Result) != len(plaintext) {
		return nil, errors.New("unable to encrypt: response has the wrong length")
	}
	b, err := sealEnvelope(res.IV, res.AuthenticationTag, res.Result)
	if err != nil {
		return nil, fmt.Errorf("unable to encrypt: %w", err)
	}
	return b, nil
}

func (v *KeyVault) encryptRSA(ctx context.Context, k *keyID, plaintext []byte) ([]byte, error) {
	client, err := v.clients.Get(k.Vault)
	if err != nil {
		return nil, err
	}
	res, err := client.Encrypt(ctx, k.Key, k.Version, azkeys.KeyOperationParameters{
		Algorithm: to.Ptr(azkeys.EncryptionAlgorithmRSAOAEP256),
		Value:     plaintext,
	}, nil)
	if err != nil {
		return nil, azureauth.SafeError("unable to encrypt", err)
	}
	if len(res.Result) == 0 {
		return nil, errors.New("unable to encrypt: response has no value")
	}
	v.warnRSAOnce(ctx)
	return res.Result, nil
}

// Decrypt decrypts ciphertext with the key "VAULT/KEY/VERSION", using the
// algorithm Encrypt uses for the key's type.
//
// For AES-256 keys, ciphertext must come from Encrypt with an AES key, and aad
// must be the same as at encryption.
//
// RSA-OAEP-256 has no additional authenticated data, so aad was never bound to
// the ciphertext. To keep data encrypted by earlier versions
// (which ignored aad) readable, a non-empty aad is ignored for RSA keys and a
// warning is logged once per KeyVault. Use BindsAAD to find out if a key checks
// aad.
func (v *KeyVault) Decrypt(ctx context.Context, keyID string, ciphertext, aad []byte) ([]byte, error) {
	k, err := parseKeyID(keyID)
	if err != nil {
		return nil, err
	}
	kd, err := v.keyType(ctx, k)
	if err != nil {
		return nil, err
	}
	if kd == kindAES {
		return v.decryptAES(ctx, k, ciphertext, aad)
	}
	if len(aad) > 0 {
		v.warnAADOnce(ctx)
	}
	return v.decryptRSA(ctx, k, ciphertext)
}

func (v *KeyVault) decryptAES(ctx context.Context, k *keyID, ciphertext, aad []byte) ([]byte, error) {
	iv, tag, ct, err := openEnvelope(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("unable to decrypt: %w", err)
	}
	client, err := v.clients.Get(k.Vault)
	if err != nil {
		return nil, err
	}
	res, err := client.Decrypt(ctx, k.Key, k.Version, azkeys.KeyOperationParameters{
		Algorithm:                   to.Ptr(azkeys.EncryptionAlgorithmA256GCM),
		Value:                       ct,
		IV:                          iv,
		AuthenticationTag:           tag,
		AdditionalAuthenticatedData: envelopeAAD(aad),
	}, nil)
	if err != nil {
		return nil, azureauth.SafeError("unable to decrypt", err)
	}
	if res.Result == nil || len(res.Result) != len(ct) {
		return nil, errors.New("unable to decrypt: response has the wrong length")
	}
	return res.Result, nil
}

func (v *KeyVault) decryptRSA(ctx context.Context, k *keyID, ciphertext []byte) ([]byte, error) {
	client, err := v.clients.Get(k.Vault)
	if err != nil {
		return nil, err
	}
	res, err := client.Decrypt(ctx, k.Key, k.Version, azkeys.KeyOperationParameters{
		Algorithm: to.Ptr(azkeys.EncryptionAlgorithmRSAOAEP256),
		Value:     ciphertext,
	}, nil)
	if err != nil {
		return nil, azureauth.SafeError("unable to decrypt", err)
	}
	if res.Result == nil {
		return nil, errors.New("unable to decrypt: response has no value")
	}
	return res.Result, nil
}

// warnRSAOnce logs, once per KeyVault, that Encrypt used RSA.
func (v *KeyVault) warnRSAOnce(ctx context.Context) {
	v.rsaWarnOnce.Do(func() {
		logging.FromContext(ctx).Warn("azure key vault: encrypting with an RSA key is deprecated because it is " +
			"not quantum-safe; use an AES-256 key (oct-HSM) with an explicit version")
	})
}

// warnAADOnce logs, once per KeyVault, that Decrypt ignored its aad.
func (v *KeyVault) warnAADOnce(ctx context.Context) {
	v.aadWarnOnce.Do(func() {
		logging.FromContext(ctx).Warn("azure key vault does not support additional authenticated data with RSA keys; " +
			"aad passed to Decrypt is ignored (it was never bound to the ciphertext)")
	})
}

// NewSigner returns a signer for the key "VAULT/KEY/VERSION".
func (v *KeyVault) NewSigner(ctx context.Context, keyID string) (crypto.Signer, error) {
	k, err := parseKeyID(keyID)
	if err != nil {
		return nil, err
	}
	client, err := v.clients.Get(k.Vault)
	if err != nil {
		return nil, err
	}
	return NewSigner(ctx, client, k.Key, k.Version)
}

// Signer is a [crypto.Signer] backed by an Azure Key Vault EC key.
type Signer struct {
	client    *azkeys.Client
	key       string
	version   string
	publicKey *ecdsa.PublicKey
}

// NewSigner creates a signer for a key in the client's vault, fetching its
// public key.
func NewSigner(ctx context.Context, client *azkeys.Client, key, version string) (*Signer, error) {
	if client == nil {
		return nil, fmt.Errorf("missing client")
	}
	if key == "" {
		return nil, fmt.Errorf("missing key")
	}
	if version == "" {
		return nil, fmt.Errorf("missing version")
	}

	s := &Signer{client: client, key: key, version: version}
	publicKey, err := s.getPublicKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get public key: %w", err)
	}
	s.publicKey = publicKey
	return s, nil
}

// Public returns the signer's public key.
func (s *Signer) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs the SHA-256 digest via Key Vault, converting the IEEE-1363
// signature to ASN.1 so it interoperates with the rest of the framework. The
// signature is verified before it is returned.
func (s *Signer) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	if len(digest) != crypto.SHA256.Size() {
		return nil, fmt.Errorf("digest is %d bytes, want a %d-byte SHA-256 digest", len(digest), crypto.SHA256.Size())
	}
	ctx := context.Background()
	result, err := s.client.Sign(ctx, s.key, s.version, azkeys.SignParameters{
		Algorithm: to.Ptr(azkeys.SignatureAlgorithmES256),
		Value:     digest,
	}, nil)
	if err != nil {
		return nil, azureauth.SafeError("failed to sign", err)
	}
	if result.Result == nil {
		return nil, fmt.Errorf("signature is nil")
	}

	b, err := convert1363ToASN1(result.Result)
	if err != nil {
		return nil, fmt.Errorf("failed to convert to asn1: %w", err)
	}
	if !ecdsa.VerifyASN1(s.publicKey, digest, b) {
		return nil, errors.New("remote ECDSA signature does not verify")
	}
	return b, nil
}

func (s *Signer) getPublicKey(ctx context.Context) (*ecdsa.PublicKey, error) {
	bundle, err := s.client.GetKey(ctx, s.key, s.version, nil)
	if err != nil {
		return nil, azureauth.SafeError(fmt.Sprintf("failed to get key %v", s.key), err)
	}
	jsonKey := bundle.Key
	if jsonKey == nil {
		return nil, fmt.Errorf("found %v, but it is not a key", s.key)
	}
	if kty := deref(jsonKey.Kty); kty != azkeys.KeyTypeEC {
		return nil, fmt.Errorf("found %v, but type is not EC: %v", s.key, kty)
	}
	if crv := deref(jsonKey.Crv); crv != azkeys.CurveNameP256 {
		return nil, fmt.Errorf("found %v, but curve is not P256: %v", s.key, crv)
	}
	if jsonKey.X == nil || jsonKey.Y == nil {
		return nil, fmt.Errorf("found %v, but X or Y is nil", s.key)
	}

	publicKey, err := parseP256PublicKey(jsonKey.X, jsonKey.Y)
	if err != nil {
		return nil, fmt.Errorf("found %v, but it is not a valid P256 public key: %w", s.key, err)
	}
	return publicKey, nil
}

// deref returns *p, or the zero value when p is nil.
func deref[T any](p *T) T {
	if p == nil {
		var zero T
		return zero
	}
	return *p
}

// parseP256PublicKey builds a P-256 public key from its big-endian X and Y
// coordinates, left-padding short ones. It rejects points not on the curve.
func parseP256PublicKey(x, y []byte) (*ecdsa.PublicKey, error) {
	const coordLen = 32
	if len(x) > coordLen || len(y) > coordLen {
		return nil, fmt.Errorf("coordinate longer than %d bytes", coordLen)
	}

	// SEC 1 uncompressed point: 0x04 || X || Y.
	point := make([]byte, 1+2*coordLen)
	point[0] = 4
	copy(point[1+coordLen-len(x):1+coordLen], x)
	copy(point[1+2*coordLen-len(y):], y)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
}

// convert1363ToASN1 converts an IEEE-1363 (r||s) signature to ASN.1 DER, so it
// matches the other signers and works with standard tooling.
func convert1363ToASN1(b []byte) ([]byte, error) {
	if len(b) == 0 || len(b)%2 != 0 {
		return nil, fmt.Errorf("invalid 1363 signature length %d", len(b))
	}
	rs := struct {
		R, S *big.Int
	}{
		R: new(big.Int).SetBytes(b[:len(b)/2]),
		S: new(big.Int).SetBytes(b[len(b)/2:]),
	}
	return asn1.Marshal(rs)
}
