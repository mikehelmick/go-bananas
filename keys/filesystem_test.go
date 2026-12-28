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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

var mldsaAlgorithms = []Algorithm{MLDSA44, MLDSA65, MLDSA87}

// newFSRoot returns a manager and its root directory.
func newFSRoot(t *testing.T) (*Filesystem, string) {
	t.Helper()
	root := t.TempDir()
	km, err := NewFilesystem(context.Background(), &Config{FilesystemRoot: root})
	if err != nil {
		t.Fatalf("NewFilesystem: %v", err)
	}
	return km.(*Filesystem), root
}

func mustReadFile(t *testing.T, pth string) []byte {
	t.Helper()
	b, err := os.ReadFile(pth)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustWriteFile(t *testing.T, pth string, b []byte) {
	t.Helper()
	if err := os.WriteFile(pth, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// newSigningKey creates realm/signer with one version.
func newSigningKey(t *testing.T, fsm *Filesystem, alg Algorithm) (parent, version string) {
	t.Helper()
	ctx := context.Background()
	parent, err := fsm.CreateSigningKeyWithAlgorithm(ctx, "realm", "signer", alg)
	if err != nil {
		t.Fatalf("CreateSigningKeyWithAlgorithm(%s): %v", alg, err)
	}
	version, err = fsm.CreateKeyVersion(ctx, parent)
	if err != nil {
		t.Fatalf("CreateKeyVersion: %v", err)
	}
	return parent, version
}

// The fixture was written by go-bananas v1.1.5; see its README.txt.
func TestFilesystemReadsV11Key(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fsm, root := newFSRoot(t)
	fixture := filepath.Join("testdata", "v1.1-signing")
	if err := os.CopyFS(root, os.DirFS(fixture)); err != nil {
		t.Fatal(err)
	}
	const parent = "/realm/signer"
	metadata := mustReadFile(t, filepath.Join(root, parent, "metadata"))

	wantIDs := []string{parent + "/1798417132273430000", parent + "/1798417132273255000"}
	list := func() []SigningKeyVersion {
		t.Helper()
		versions, err := fsm.SigningKeyVersions(ctx, parent)
		if err != nil {
			t.Fatalf("SigningKeyVersions: %v", err)
		}
		got := make([]string, 0, len(versions))
		for _, v := range versions {
			got = append(got, v.KeyID())
		}
		if !slices.Equal(got, wantIDs) {
			t.Fatalf("SigningKeyVersions = %v, want %v", got, wantIDs)
		}
		return versions
	}

	checkSigners := func(versions []SigningKeyVersion) {
		t.Helper()
		digest := sha256.Sum256([]byte("message"))
		for _, v := range versions {
			opened, err := fsm.NewSigner(ctx, v.KeyID())
			if err != nil {
				t.Fatalf("NewSigner: %v", err)
			}
			listed, err := v.Signer(ctx)
			if err != nil {
				t.Fatalf("Signer: %v", err)
			}
			for _, signer := range []crypto.Signer{opened, listed} {
				sig, err := signer.Sign(rand.Reader, digest[:], nil)
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				if !ecdsa.VerifyASN1(opened.Public().(*ecdsa.PublicKey), digest[:], sig) {
					t.Fatal("signature verification failed")
				}
			}
		}
	}
	checkSigners(list())

	// Creating it again finds it, under either name for the same algorithm.
	if id, err := fsm.CreateSigningKey(ctx, "realm", "signer"); err != nil || id != parent {
		t.Fatalf("CreateSigningKey = %q, %v", id, err)
	}
	if id, err := fsm.CreateSigningKeyWithAlgorithm(ctx, "realm", "signer", ECDSAP256); err != nil || id != parent {
		t.Fatalf("CreateSigningKeyWithAlgorithm = %q, %v", id, err)
	}

	rotated, err := fsm.CreateKeyVersion(ctx, parent)
	if err != nil {
		t.Fatalf("CreateKeyVersion: %v", err)
	}
	wantIDs = append([]string{rotated}, wantIDs...)
	checkSigners(list())
	if pk, err := x509.ParseECPrivateKey(mustReadFile(t, filepath.Join(root, rotated))); err != nil || pk.Curve != elliptic.P256() {
		t.Fatalf("rotated version is not a SEC 1 P-256 key: %v", err)
	}
	if got := mustReadFile(t, filepath.Join(root, parent, "metadata")); string(got) != string(metadata) {
		t.Fatalf("metadata changed from %s to %s", metadata, got)
	}
}

// v1.1 reads what the default algorithm writes: the same metadata bytes, and
// SEC 1 DER.
func TestFilesystemWritesV11Format(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	want := mustReadFile(t, filepath.Join("testdata", "v1.1-signing", "realm", "signer", "metadata"))
	for name, create := range map[string]func(*Filesystem) (string, error){
		"CreateSigningKey": func(f *Filesystem) (string, error) {
			return f.CreateSigningKey(ctx, "realm", "signer")
		},
		"CreateSigningKeyWithAlgorithm": func(f *Filesystem) (string, error) {
			return f.CreateSigningKeyWithAlgorithm(ctx, "realm", "signer", ECDSAP256)
		},
	} {
		fsm, root := newFSRoot(t)
		parent, err := create(fsm)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := mustReadFile(t, filepath.Join(root, parent, "metadata")); string(got) != string(want) {
			t.Errorf("%s: metadata = %s, want %s", name, got, want)
		}
		version, err := fsm.CreateKeyVersion(ctx, parent)
		if err != nil {
			t.Fatalf("CreateKeyVersion: %v", err)
		}
		if _, err := x509.ParseECPrivateKey(mustReadFile(t, filepath.Join(root, version))); err != nil {
			t.Errorf("%s: version is not SEC 1 DER: %v", name, err)
		}
	}
}

func TestFilesystemMLDSA(t *testing.T) {
	t.Parallel()

	for _, alg := range mldsaAlgorithms {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			fsm, root := newFSRoot(t)
			parent, first := newSigningKey(t, fsm, alg)
			want := `{"t":"signing","a":"` + string(alg) + `"}`
			if got := mustReadFile(t, filepath.Join(root, parent, "metadata")); string(got) != want {
				t.Fatalf("metadata = %s, want %s", got, want)
			}
			key, err := x509.ParsePKCS8PrivateKey(mustReadFile(t, filepath.Join(root, first)))
			if err != nil {
				t.Fatalf("version is not PKCS #8: %v", err)
			}
			if _, ok := key.(*mldsa.PrivateKey); !ok {
				t.Fatalf("version holds a %T", key)
			}

			// Rotation keeps the algorithm, and finding the key again keeps both.
			for _, create := range []func() (string, error){
				func() (string, error) { return fsm.CreateSigningKeyWithAlgorithm(ctx, "realm", "signer", alg) },
				func() (string, error) { return fsm.CreateSigningKey(ctx, "realm", "signer") },
			} {
				if id, err := create(); err != nil || id != parent {
					t.Fatalf("creating an existing key = %q, %v; want %q", id, err, parent)
				}
			}
			second, err := fsm.CreateKeyVersion(ctx, parent)
			if err != nil {
				t.Fatalf("CreateKeyVersion: %v", err)
			}

			versions, err := fsm.SigningKeyVersions(ctx, parent)
			if err != nil {
				t.Fatalf("SigningKeyVersions: %v", err)
			}
			if len(versions) != 2 || versions[0].KeyID() != second || versions[1].KeyID() != first {
				t.Fatalf("SigningKeyVersions returned %d versions, or in the wrong order", len(versions))
			}
			for _, v := range versions {
				listed, err := v.Signer(ctx)
				if err != nil {
					t.Fatalf("Signer: %v", err)
				}
				opened, err := fsm.NewSigner(ctx, v.KeyID())
				if err != nil {
					t.Fatalf("NewSigner: %v", err)
				}
				for _, signer := range []crypto.Signer{listed, opened} {
					sig, err := Sign(signer, []byte("message"))
					if err != nil {
						t.Fatalf("Sign: %v", err)
					}
					if err := Verify(opened.Public(), alg, []byte("message"), sig); err != nil {
						t.Fatalf("Verify: %v", err)
					}
					checkSignerOpts(t, signer)
				}
			}
		})
	}
}

// checkSignerOpts checks that an ML-DSA signer signs only whole messages with no
// context.
func checkSignerOpts(t *testing.T, signer crypto.Signer) {
	t.Helper()
	digest := sha256.Sum256([]byte("message"))
	mu := make([]byte, 64)
	for name, tc := range map[string]struct {
		in   []byte
		opts crypto.SignerOpts
	}{
		"SHA-256": {digest[:], crypto.SHA256},
		"mu":      {mu, crypto.MLDSAMu},
		"context": {[]byte("message"), &mldsa.Options{Context: "app"}},
	} {
		if _, err := signer.Sign(rand.Reader, tc.in, tc.opts); err == nil {
			t.Errorf("Sign accepted %s options", name)
		}
	}
	if _, err := signer.Sign(rand.Reader, []byte("message"), nil); err != nil {
		t.Errorf("Sign with nil options: %v", err)
	}
}

func TestFilesystemRejectsAlgorithmMismatch(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	for _, fileAlg := range allAlgorithms {
		for _, metaAlg := range allAlgorithms {
			if fileAlg == metaAlg {
				continue
			}
			fsm, root := newFSRoot(t)
			_, version := newSigningKey(t, fsm, fileAlg)
			b := mustReadFile(t, filepath.Join(root, version))

			fsm, root = newFSRoot(t)
			parent, version := newSigningKey(t, fsm, metaAlg)
			mustWriteFile(t, filepath.Join(root, version), b)

			if _, err := fsm.SigningKeyVersions(ctx, parent); err == nil {
				t.Errorf("%s version listed under %s metadata", fileAlg, metaAlg)
			}
			if _, err := fsm.NewSigner(ctx, version); err == nil {
				t.Errorf("%s version opened under %s metadata", fileAlg, metaAlg)
			}
		}
	}
}

func TestFilesystemRejectsOtherCurve(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fsm, root := newFSRoot(t)
	parent, version := newSigningKey(t, fsm, ECDSAP256)
	pk, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := x509.MarshalECPrivateKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, version), b)
	if _, err := fsm.SigningKeyVersions(ctx, parent); err == nil {
		t.Error("P-384 version listed as ECDSA_P256")
	}
	if _, err := fsm.NewSigner(ctx, version); err == nil {
		t.Error("P-384 version opened as ECDSA_P256")
	}

	// A bare key file with no metadata has nothing to match, and v1.1 opened it.
	mustWriteFile(t, filepath.Join(root, "bare"), b)
	if _, err := fsm.NewSigner(ctx, "bare"); err != nil {
		t.Errorf("NewSigner on a file without metadata: %v", err)
	}
}

func TestFilesystemCreateRejectsAlgorithm(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fsm, root := newFSRoot(t)
	for _, alg := range []Algorithm{"", "ML_DSA_99"} {
		if _, err := fsm.CreateSigningKeyWithAlgorithm(ctx, "realm", "unknown", alg); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("algorithm %q: got %v, want ErrUnsupportedAlgorithm", alg, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "realm")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a rejected algorithm left a directory behind: %v", err)
	}

	for _, existing := range allAlgorithms {
		for _, alg := range allAlgorithms {
			if alg == existing {
				continue
			}
			fsm, root := newFSRoot(t)
			parent, _ := newSigningKey(t, fsm, existing)
			before := mustReadFile(t, filepath.Join(root, parent, "metadata"))
			if _, err := fsm.CreateSigningKeyWithAlgorithm(ctx, "realm", "signer", alg); err == nil {
				t.Errorf("recreating a %s key as %s succeeded", existing, alg)
			}
			if after := mustReadFile(t, filepath.Join(root, parent, "metadata")); string(after) != string(before) {
				t.Errorf("metadata changed from %s to %s", before, after)
			}
		}
	}

	if _, err := fsm.CreateEncryptionKey(ctx, "realm", "enc"); err != nil {
		t.Fatal(err)
	}
	if _, err := fsm.CreateSigningKeyWithAlgorithm(ctx, "realm", "enc", MLDSA65); err == nil {
		t.Error("an encryption key was accepted as a signing key")
	}
}

func TestFilesystemUnknownMetadataAlgorithm(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fsm, root := newFSRoot(t)
	parent, version := newSigningKey(t, fsm, ECDSAP256)
	metadata := filepath.Join(root, parent, "metadata")

	// The explicit name of the default is valid.
	mustWriteFile(t, metadata, []byte(`{"t":"signing","a":"ECDSA_P256"}`))
	if _, err := fsm.SigningKeyVersions(ctx, parent); err != nil {
		t.Errorf("SigningKeyVersions: %v", err)
	}

	mustWriteFile(t, metadata, []byte(`{"t":"signing","a":"FUTURE"}`))
	_, listErr := fsm.SigningKeyVersions(ctx, parent)
	_, openErr := fsm.NewSigner(ctx, version)
	_, rotateErr := fsm.CreateKeyVersion(ctx, parent)
	_, createErr := fsm.CreateSigningKey(ctx, "realm", "signer")
	for name, err := range map[string]error{
		"list": listErr, "open": openErr, "rotate": rotateErr, "create": createErr,
	} {
		if !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("%s: got %v, want ErrUnsupportedAlgorithm", name, err)
		}
	}
}

// Key IDs are paths, so one key can be the parent of another.
func TestFilesystemListsOnlyOwnVersions(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	for _, childAlg := range allAlgorithms {
		fsm, _ := newFSRoot(t)
		parent, version := newSigningKey(t, fsm, ECDSAP256)
		child, err := fsm.CreateSigningKeyWithAlgorithm(ctx, parent, "child", childAlg)
		if err != nil {
			t.Fatalf("CreateSigningKeyWithAlgorithm: %v", err)
		}
		childVersion, err := fsm.CreateKeyVersion(ctx, child)
		if err != nil {
			t.Fatalf("CreateKeyVersion: %v", err)
		}

		for id, want := range map[string]string{parent: version, child: childVersion} {
			versions, err := fsm.SigningKeyVersions(ctx, id)
			if err != nil {
				t.Errorf("%s child: SigningKeyVersions(%s): %v", childAlg, id, err)
				continue
			}
			if len(versions) != 1 || versions[0].KeyID() != want {
				t.Errorf("%s child: SigningKeyVersions(%s) returned %d versions, want only %s",
					childAlg, id, len(versions), want)
			}
		}
	}
}

// Not parallel: relative roots need a working directory.
func TestFilesystemRootSpelling(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ root, parent, wantID string }{
		{"", "realm", "realm/signer"},
		{".", "realm", "realm/signer"},
		{".", ".realm", ".realm/signer"},
		{"keys", "realm", "/realm/signer"},
		{"keys/", "realm", "realm/signer"},
		{"./keys", "realm", "/realm/signer"},
		{"./keys/", "realm", "/realm/signer"},
		{"x/../keys", "realm", "/realm/signer"},
	} {
		t.Run(tc.root+"_"+tc.parent, func(t *testing.T) {
			t.Chdir(t.TempDir())
			km, err := NewFilesystem(ctx, &Config{FilesystemRoot: tc.root})
			if err != nil {
				t.Fatalf("NewFilesystem: %v", err)
			}
			fsm := km.(*Filesystem)
			id, err := fsm.CreateSigningKey(ctx, tc.parent, "signer")
			if err != nil {
				t.Fatalf("CreateSigningKey: %v", err)
			}
			if id != tc.wantID {
				t.Errorf("CreateSigningKey = %q, want %q", id, tc.wantID)
			}
			version, err := fsm.CreateKeyVersion(ctx, id)
			if err != nil {
				t.Fatalf("CreateKeyVersion(%q): %v", id, err)
			}
			versions, err := fsm.SigningKeyVersions(ctx, id)
			if err != nil {
				t.Fatalf("SigningKeyVersions(%q): %v", id, err)
			}
			if len(versions) != 1 || versions[0].KeyID() != version {
				t.Fatalf("SigningKeyVersions returned %d versions, want only %q", len(versions), version)
			}
			if _, err := fsm.NewSigner(ctx, version); err != nil {
				t.Errorf("NewSigner(%q): %v", version, err)
			}
		})
	}
}

// TestFilesystemSignerRejectsMessage checks that an ECDSA signer refuses a message
// in place of a digest, whatever the options, and still signs digests.
func TestFilesystemSignerRejectsMessage(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	root := t.TempDir()
	km, err := NewFilesystem(ctx, &Config{FilesystemRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	fsm := km.(*Filesystem)
	if _, err := fsm.CreateSigningKey(ctx, "", "made"); err != nil {
		t.Fatal(err)
	}
	made, err := fsm.CreateKeyVersion(ctx, "made")
	if err != nil {
		t.Fatal(err)
	}
	// A key placed by hand, without metadata, takes another path.
	der, err := generateSigningKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "placed"), der, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{made, "placed"} {
		signer, err := fsm.NewSigner(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		pub := signer.Public().(*ecdsa.PublicKey)
		for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0), crypto.SHA256} {
			for _, n := range []int{0, 31, 33, 1000} {
				if sig, err := signer.Sign(rand.Reader, make([]byte, n), opts); err == nil || sig != nil {
					t.Errorf("%s: Sign of %d bytes with options %v = %x, %v; want an error", id, n, opts, sig, err)
				}
			}
		}
		for _, h := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
			digest := bytes.Repeat([]byte{7}, h.Size())
			for _, opts := range []crypto.SignerOpts{nil, h} {
				sig, err := signer.Sign(rand.Reader, digest, opts)
				if err != nil || !ecdsa.VerifyASN1(pub, digest, sig) {
					t.Errorf("%s: Sign of a %v digest with options %v = %x, %v", id, h, opts, sig, err)
				}
			}
		}
	}
}
