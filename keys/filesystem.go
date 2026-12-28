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

package keys

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mikehelmick/go-bananas/internal/mldsamu"
	"github.com/mikehelmick/go-bananas/internal/util"
)

func init() {
	RegisterManager("FILESYSTEM", NewFilesystem)
}

var (
	_ EncryptionKeyManager       = (*Filesystem)(nil)
	_ KeyManager                 = (*Filesystem)(nil)
	_ SigningKeyAlgorithmCreator = (*Filesystem)(nil)
	_ SigningKeyManager          = (*Filesystem)(nil)
)

// Filesystem is a filesystem-backed key manager intended for local development
// and testing. Signing keys are stored as ECDSA P-256 (SEC 1 DER) or ML-DSA
// (PKCS #8 DER) private keys, and encryption keys as 32-byte AES-GCM
// data-encryption keys, under the configured root.
type Filesystem struct {
	root string
	mu   sync.RWMutex
}

// NewFilesystem creates a [KeyManager] backed by the local filesystem. It should
// only be used for development and testing.
//
// If cfg.FilesystemRoot is provided and does not exist, it is created. A
// relative root is relative to the working directory; an empty root places data
// in the working directory.
func NewFilesystem(_ context.Context, cfg *Config) (KeyManager, error) {
	root := cfg.FilesystemRoot
	if root != "" {
		if err := os.MkdirAll(root, 0o700); err != nil {
			return nil, err
		}
	}

	return &Filesystem{root: root}, nil
}

// resolve joins the given path elements onto the key root, rejecting any that
// would escape it (path traversal).
func (k *Filesystem) resolve(parts ...string) (string, error) {
	return util.SafeJoin(k.root, filepath.Join(parts...))
}

// keyID returns the ID of the key at pth, a path that resolve returned or one
// under it. Such a path starts with the cleaned root, which can differ from the
// root as it was configured, such as "./keys".
func (k *Filesystem) keyID(pth string) string {
	root := filepath.Clean(k.root)
	if root == "." {
		return pth
	}
	if id, ok := strings.CutPrefix(pth, k.root); ok {
		return id
	}
	return strings.TrimPrefix(pth, root)
}

// NewSigner returns a signer for the private key stored at keyID, which must use
// the algorithm its signing key was created with. ML-DSA signers sign the whole
// message, so they reject hash options and context strings. ECDSA signers sign a
// digest, and reject an input that is not as long as a SHA-256, SHA-384 or SHA-512
// digest. See [Sign].
func (k *Filesystem) NewSigner(_ context.Context, keyID string) (crypto.Signer, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	pth, err := k.resolve(keyID)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(pth)
	if err != nil {
		return nil, fmt.Errorf("failed to read signing key: %w", err)
	}

	metadata, err := readKeyInfo(filepath.Join(filepath.Dir(pth), "metadata"))
	if errors.Is(err, fs.ErrNotExist) {
		// A key file placed by hand has no metadata to match. As in v1.1, it can
		// be any ECDSA key.
		pk, err := x509.ParseECPrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("failed to parse signing key: %w", err)
		}
		return &filesystemECDSASigner{key: pk}, nil
	}
	if err != nil {
		return nil, err
	}
	alg, err := metadata.signingAlgorithm()
	if err != nil {
		return nil, err
	}
	return parseSigningKey(b, alg)
}

// Encrypt encrypts plaintext (with optional AAD) using the most recent version
// of the named encryption key.
func (k *Filesystem) Encrypt(_ context.Context, keyID string, plaintext, aad []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	// Find the most recent data-encryption key version.
	pth, err := k.resolve(keyID)
	if err != nil {
		return nil, err
	}
	infos, err := os.ReadDir(pth)
	if err != nil {
		return nil, fmt.Errorf("failed to list keys: %w", err)
	}
	// Only numeric names are versions, so stray files (metadata, .DS_Store) are
	// skipped, and versions compare as numbers, not text.
	var latest fs.DirEntry
	var latestVersion uint64
	for _, info := range infos {
		v, ok := parseVersion(info.Name())
		if !ok {
			continue
		}
		if latest == nil || v > latestVersion {
			latest, latestVersion = info, v
		}
	}
	if latest == nil {
		return nil, fmt.Errorf("there are no key versions")
	}

	latestPath := filepath.Join(pth, latest.Name())
	dek, err := os.ReadFile(latestPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read encryption key: %w", err)
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("bad cipher block: %w", err)
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to wrap cipher block: %w", err)
	}
	nonce := make([]byte, aesgcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}
	ciphertext := aesgcm.Seal(nonce, nonce, plaintext, aad)

	// Prepend the version so Decrypt knows which key to use.
	id := []byte(latest.Name() + ":")
	ciphertext = append(id, ciphertext...)

	return ciphertext, nil
}

// Decrypt decrypts ciphertext (with the same AAD used to encrypt it).
func (k *Filesystem) Decrypt(_ context.Context, keyID string, ciphertext, aad []byte) ([]byte, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	// Recover the key version prepended by Encrypt.
	parts := bytes.SplitN(ciphertext, []byte(":"), 2)
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid ciphertext: missing version")
	}
	version, ciphertext := parts[0], parts[1]

	// The version is untrusted input that becomes a path element. Accepting
	// only digits keeps it from naming a file under another key ("../other/1").
	if _, ok := parseVersion(string(version)); !ok {
		return nil, fmt.Errorf("invalid ciphertext: bad version")
	}

	// Read through a root opened on the key's own directory, so the version
	// file can't resolve outside it (even via a swapped-in symlink). The errors
	// don't wrap the OS error, so they don't reveal paths or which files exist.
	keyDir, err := k.resolve(keyID)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(keyDir)
	if err != nil {
		return nil, fmt.Errorf("failed to open encryption key")
	}
	defer root.Close()
	dek, err := root.ReadFile(string(version))
	if err != nil {
		return nil, fmt.Errorf("failed to read encryption key version")
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher from dek: %w", err)
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create gcm from dek: %w", err)
	}

	size := aesgcm.NonceSize()
	if len(ciphertext) < size {
		return nil, fmt.Errorf("malformed ciphertext")
	}
	nonce, ciphertextPortion := ciphertext[:size], ciphertext[size:]

	plaintext, err := aesgcm.Open(nil, nonce, ciphertextPortion, aad)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt ciphertext with dek: %w", err)
	}

	return plaintext, nil
}

// BindsAAD reports that every encryption key checks AAD, because all of them use
// AES-GCM.
func (k *Filesystem) BindsAAD(_ context.Context, _ string) (bool, error) {
	return true, nil
}

// SigningKeyVersions lists the versions of the parent signing key, newest first.
func (k *Filesystem) SigningKeyVersions(_ context.Context, parent string) ([]SigningKeyVersion, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	metadata, err := k.metadataForKey(parent)
	if err != nil {
		return nil, fmt.Errorf("failed to list signing keys: %w", err)
	}
	if metadata.KeyType != "signing" {
		return nil, fmt.Errorf("failed to list signing keys: key is not a signing key type")
	}
	alg, err := metadata.signingAlgorithm()
	if err != nil {
		return nil, fmt.Errorf("failed to list signing keys: %w", err)
	}

	rootDir := k.root
	if rootDir == "" {
		rootDir = "."
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("failed to list signing keys: %w", err)
	}
	defer root.Close()

	pth := filepath.Join(k.root, parent)
	var versions []SigningKeyVersion
	if err := filepath.Walk(pth, func(curr string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			// A directory inside this key's directory is another key.
			if curr != pth {
				return filepath.SkipDir
			}
			return nil
		}
		// Only numeric names are versions; skip metadata and stray files.
		version, ok := parseVersion(info.Name())
		if !ok {
			return nil
		}

		// Read through the root so a swapped-in symlink can't escape it.
		rel, err := filepath.Rel(rootDir, curr)
		if err != nil {
			return err
		}
		b, err := root.ReadFile(rel)
		if err != nil {
			return err
		}

		signer, err := parseSigningKey(b, alg)
		if err != nil {
			return err
		}

		versions = append(versions, &filesystemSigningKey{
			name:    k.keyID(curr),
			version: version,
			created: info.ModTime(),
			signer:  signer,
		})

		return nil
	}); err != nil {
		return nil, fmt.Errorf("failed to list keys: failed to walk: %w", err)
	}

	// Sort descending (numerically) so the newest key is first.
	sort.Slice(versions, func(i, j int) bool {
		return versions[i].(*filesystemSigningKey).version > versions[j].(*filesystemSigningKey).version
	})

	return versions, nil
}

// CreateSigningKey creates an ECDSA P-256 signing key (a directory plus
// metadata). If it already exists, with any algorithm, its id is returned.
func (k *Filesystem) CreateSigningKey(_ context.Context, parent, name string) (string, error) {
	return k.createKey(parent, name, "signing", "")
}

// CreateSigningKeyWithAlgorithm creates a signing key whose versions all use
// alg. If it already exists with that algorithm, its id is returned; with another
// algorithm, it is an error.
func (k *Filesystem) CreateSigningKeyWithAlgorithm(_ context.Context, parent, name string, alg Algorithm) (string, error) {
	if err := checkAlgorithm(alg); err != nil {
		return "", err
	}
	return k.createKey(parent, name, "signing", alg)
}

// CreateEncryptionKey creates an encryption key (a directory plus metadata). If
// it already exists, its id is returned.
func (k *Filesystem) CreateEncryptionKey(_ context.Context, parent, name string) (string, error) {
	return k.createKey(parent, name, "encryption", "")
}

// createKey creates the key directory and metadata for the given key type. For
// signing keys, an empty alg means ECDSA P-256 for a new key and accepts any
// algorithm on an existing one.
func (k *Filesystem) createKey(parent, name, keyType string, alg Algorithm) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	pth, err := k.resolve(parent, name)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(pth, 0o700); err != nil {
		return "", fmt.Errorf("failed to create directory for key: %w", err)
	}

	metadataPath := filepath.Join(pth, "metadata")
	b, err := os.ReadFile(metadataPath)
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("failed to read metadata file: %w", err)
	}
	if len(b) > 0 {
		var metadata filesystemKeyInfo
		if err := json.Unmarshal(b, &metadata); err != nil {
			return "", fmt.Errorf("failed to parse metadata: %w", err)
		}
		if metadata.KeyType != keyType {
			return "", fmt.Errorf("found key, but is not %s type", keyType)
		}
		if keyType == "signing" {
			existing, err := metadata.signingAlgorithm()
			if err != nil {
				return "", err
			}
			if alg != "" && alg != existing {
				return "", fmt.Errorf("found key, but its algorithm is %s, not %s", existing, alg)
			}
		}
		return k.keyID(pth), nil
	}

	// The metadata file does not exist, so create it.
	info := &filesystemKeyInfo{KeyType: keyType}
	if alg != ECDSAP256 {
		// The default is left out, so the file is the same as v1.1 wrote.
		info.Algorithm = alg
	}
	b, err = json.Marshal(info)
	if err != nil {
		return "", fmt.Errorf("failed to generate metadata file: %w", err)
	}
	if err := os.WriteFile(metadataPath, b, 0o600); err != nil {
		return "", fmt.Errorf("failed to create metadata file: %w", err)
	}
	return k.keyID(pth), nil
}

// CreateKeyVersion creates a new version of the parent key, generating a signing
// or encryption key according to the parent's type.
func (k *Filesystem) CreateKeyVersion(_ context.Context, parent string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	metadata, err := k.metadataForKey(parent)
	if err != nil {
		return "", fmt.Errorf("failed to create key version: %w", err)
	}

	switch t := metadata.KeyType; t {
	case "signing":
		alg, err := metadata.signingAlgorithm()
		if err != nil {
			return "", fmt.Errorf("failed to create key version: %w", err)
		}
		b, err := generateSigningKey(alg)
		if err != nil {
			return "", err
		}
		pth := filepath.Join(k.root, parent, strconv.FormatInt(time.Now().UnixNano(), 10))
		if err := os.WriteFile(pth, b, 0o600); err != nil {
			return "", fmt.Errorf("failed to write signing key to disk: %w", err)
		}
		return k.keyID(pth), nil
	case "encryption":
		ek := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, ek); err != nil {
			return "", fmt.Errorf("failed to generate encryption key: %w", err)
		}
		pth := filepath.Join(k.root, parent, strconv.FormatInt(time.Now().UnixNano(), 10))
		if err := os.WriteFile(pth, ek, 0o600); err != nil {
			return "", fmt.Errorf("failed to write encryption key to disk: %w", err)
		}
		return k.keyID(pth), nil
	default:
		return "", fmt.Errorf("unknown key type %q", t)
	}
}

// DestroyKeyVersion removes the given key version file. A missing file is not an
// error.
func (k *Filesystem) DestroyKeyVersion(_ context.Context, id string) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	pth, err := k.resolve(id)
	if err != nil {
		return err
	}
	if err := os.Remove(pth); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to destroy key version: %w", err)
	}
	return nil
}

// parseVersion reports whether name is a key version (a base-10 unsigned
// integer, as written by CreateKeyVersion) and returns its value.
func parseVersion(name string) (uint64, bool) {
	v, err := strconv.ParseUint(name, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

type filesystemSigningKey struct {
	name    string
	version uint64
	created time.Time
	signer  crypto.Signer
}

func (k *filesystemSigningKey) KeyID() string          { return k.name }
func (k *filesystemSigningKey) CreatedAt() time.Time   { return k.created }
func (k *filesystemSigningKey) DestroyedAt() time.Time { return time.Time{} }
func (k *filesystemSigningKey) Signer(_ context.Context) (crypto.Signer, error) {
	return k.signer, nil
}

// generateSigningKey returns a new private key for alg in its file format: SEC 1
// DER for ECDSA P-256, PKCS #8 DER for ML-DSA.
func generateSigningKey(alg Algorithm) ([]byte, error) {
	if params, ok := mldsaParameters(alg); ok {
		pk, err := mldsa.GenerateKey(params)
		if err != nil {
			return nil, fmt.Errorf("failed to generate signing key: %w", err)
		}
		b, err := x509.MarshalPKCS8PrivateKey(pk)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal signing key: %w", err)
		}
		return b, nil
	}
	if alg != ECDSAP256 {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}

	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate signing key: %w", err)
	}
	b, err := x509.MarshalECPrivateKey(pk)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal signing key: %w", err)
	}
	return b, nil
}

// parseSigningKey parses a file written by generateSigningKey for alg. The
// algorithm decides the format; a file holding any other key is an error.
func parseSigningKey(b []byte, alg Algorithm) (crypto.Signer, error) {
	var signer crypto.Signer
	if _, ok := mldsaParameters(alg); ok {
		key, err := x509.ParsePKCS8PrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("failed to parse %s signing key: %w", alg, err)
		}
		pk, ok := key.(*mldsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("signing key is %T, not %s", key, alg)
		}
		signer = &filesystemMLDSASigner{key: pk}
	} else {
		pk, err := x509.ParseECPrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("failed to parse signing key: %w", err)
		}
		signer = &filesystemECDSASigner{key: pk}
	}

	got, err := publicKeyAlgorithm(signer.Public())
	if err != nil {
		return nil, fmt.Errorf("signing key is not %s: %w", alg, err)
	}
	if got != alg {
		return nil, fmt.Errorf("signing key is %s, not %s", got, alg)
	}
	return signer, nil
}

// filesystemECDSASigner is an [ecdsa.PrivateKey] that refuses to sign a message in
// place of a digest. With nil options, the private key would sign only the first
// bytes of it.
type filesystemECDSASigner struct {
	key *ecdsa.PrivateKey
}

func (s *filesystemECDSASigner) Public() crypto.PublicKey { return s.key.Public() }

func (s *filesystemECDSASigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	// With a hash in opts, the private key checks the length itself.
	if opts == nil {
		switch len(digest) {
		case crypto.SHA256.Size(), crypto.SHA384.Size(), crypto.SHA512.Size():
		default:
			return nil, fmt.Errorf("input is %d bytes, not a SHA-256, SHA-384 or SHA-512 digest", len(digest))
		}
	}
	return s.key.Sign(random, digest, opts)
}

// filesystemMLDSASigner narrows [mldsa.PrivateKey] to the options every ML-DSA
// signer in this module accepts.
type filesystemMLDSASigner struct {
	key *mldsa.PrivateKey
}

func (s *filesystemMLDSASigner) Public() crypto.PublicKey { return s.key.Public() }

func (s *filesystemMLDSASigner) Sign(random io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := mldsamu.CheckOpts(opts); err != nil {
		return nil, err
	}
	return s.key.Sign(random, msg, nil)
}

type filesystemKeyInfo struct {
	KeyType string `json:"t"`

	// Algorithm is the signing algorithm. Missing means ECDSA P-256, which is all
	// v1.1 and earlier wrote.
	Algorithm Algorithm `json:"a,omitempty"`
}

// signingAlgorithm returns the algorithm every version of a signing key uses.
func (i *filesystemKeyInfo) signingAlgorithm() (Algorithm, error) {
	if i.Algorithm == "" {
		return ECDSAP256, nil
	}
	if err := checkAlgorithm(i.Algorithm); err != nil {
		return "", err
	}
	return i.Algorithm, nil
}

func (k *Filesystem) metadataForKey(parent string) (*filesystemKeyInfo, error) {
	metadataPath, err := k.resolve(parent, "metadata")
	if err != nil {
		return nil, err
	}
	return readKeyInfo(metadataPath)
}

func readKeyInfo(metadataPath string) (*filesystemKeyInfo, error) {
	b, err := os.ReadFile(metadataPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open metadata (does the key exist?): %w", err)
	}

	var metadata filesystemKeyInfo
	if err := json.Unmarshal(b, &metadata); err != nil {
		return nil, fmt.Errorf("failed to parse metadata: %w", err)
	}
	return &metadata, nil
}
