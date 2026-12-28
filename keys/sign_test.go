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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"io"
	"testing"
)

// allAlgorithms lists every supported algorithm.
var allAlgorithms = []Algorithm{ECDSAP256, MLDSA44, MLDSA65, MLDSA87}

func testSigner(t *testing.T, alg Algorithm) crypto.Signer {
	t.Helper()
	var signer crypto.Signer
	var err error
	switch alg {
	case ECDSAP256:
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case MLDSA44:
		signer, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case MLDSA65:
		signer, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case MLDSA87:
		signer, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		t.Fatalf("unknown algorithm %q", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestSignVerify(t *testing.T) {
	t.Parallel()

	for _, alg := range allAlgorithms {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()

			signer := testSigner(t, alg)
			for _, msg := range [][]byte{nil, []byte("message"), make([]byte, 1<<20)} {
				sig, err := Sign(signer, msg)
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				if err := Verify(signer.Public(), alg, msg, sig); err != nil {
					t.Errorf("Verify(%d bytes): %v", len(msg), err)
				}
				if err := Verify(testSigner(t, alg).Public(), alg, msg, sig); err == nil {
					t.Error("Verify succeeded with another key")
				}
				corrupt := bytes.Clone(sig)
				corrupt[len(corrupt)-1] ^= 1
				for _, bad := range [][]byte{nil, sig[:len(sig)-1], append(bytes.Clone(sig), 0), corrupt} {
					if err := Verify(signer.Public(), alg, msg, bad); err == nil {
						t.Errorf("Verify accepted a bad signature of %d bytes", len(bad))
					}
				}
			}

			// Messages sharing a digest-sized prefix must not share signatures.
			prefix := bytes.Repeat([]byte("p"), sha256.Size)
			a, b := append(bytes.Clone(prefix), 'a'), append(bytes.Clone(prefix), 'b')
			sig, err := Sign(signer, a)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			for _, other := range [][]byte{b, prefix} {
				if err := Verify(signer.Public(), alg, other, sig); err == nil {
					t.Errorf("signature of %q also verifies for %q", a, other)
				}
			}
		})
	}
}

func TestVerifyIsInteroperable(t *testing.T) {
	t.Parallel()

	msg := []byte("message")
	ec := testSigner(t, ECDSAP256)
	sig, err := Sign(ec, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	digest := sha256.Sum256(msg)
	if !ecdsa.VerifyASN1(ec.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Error("ECDSA signature is not ASN.1 over the SHA-256 digest")
	}

	ml := testSigner(t, MLDSA65)
	sig, err = Sign(ml, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := mldsa.Verify(ml.Public().(*mldsa.PublicKey), msg, sig, nil); err != nil {
		t.Errorf("mldsa.Verify: %v", err)
	}

	// A signature made for another purpose, with a context, is refused.
	sig, err = ml.Sign(nil, msg, &mldsa.Options{Context: "app"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(ml.Public(), MLDSA65, msg, sig); err == nil {
		t.Error("Verify accepted a signature made with a context")
	}
}

func TestVerifyRequiresTheNamedAlgorithm(t *testing.T) {
	t.Parallel()

	msg := []byte("message")
	for _, keyAlg := range allAlgorithms {
		signer := testSigner(t, keyAlg)
		sig, err := Sign(signer, msg)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		for _, alg := range allAlgorithms {
			if alg == keyAlg {
				continue
			}
			if err := Verify(signer.Public(), alg, msg, sig); err == nil {
				t.Errorf("a valid %s signature verified as %s", keyAlg, alg)
			}
		}
		// The key never supplies a missing or unknown algorithm.
		for _, alg := range []Algorithm{"", "none", "ECDSA_P384", "ecdsa_p256"} {
			if err := Verify(signer.Public(), alg, msg, sig); !errors.Is(err, ErrUnsupportedAlgorithm) {
				t.Errorf("Verify(%s key, %q) = %v, want ErrUnsupportedAlgorithm", keyAlg, alg, err)
			}
		}
	}
}

func TestUnsupportedKeys(t *testing.T) {
	t.Parallel()

	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("message")
	digest := sha256.Sum256(msg)
	for name, signer := range map[string]crypto.Signer{"ed25519": ed, "P-384": p384, "RSA": rsaKey} {
		if _, err := Sign(signer, msg); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Errorf("Sign(%s) = %v, want ErrUnsupportedAlgorithm", name, err)
		}
		// Use a signature that is valid for the key, so only the type check can
		// refuse it.
		in, opts := digest[:], crypto.SignerOpts(crypto.SHA256)
		if name == "ed25519" {
			in, opts = msg, crypto.Hash(0)
		}
		sig, err := signer.Sign(rand.Reader, in, opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, alg := range allAlgorithms {
			if err := Verify(signer.Public(), alg, msg, sig); !errors.Is(err, ErrUnsupportedAlgorithm) {
				t.Errorf("Verify(%s, %s) = %v, want ErrUnsupportedAlgorithm", name, alg, err)
			}
		}
	}

	// A well-formed signature, so that Verify gets as far as using the key.
	ecSig, err := Sign(testSigner(t, ECDSAP256), msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	for name, pub := range map[string]crypto.PublicKey{
		"nil":            nil,
		"nil ECDSA":      (*ecdsa.PublicKey)(nil),
		"zero ECDSA":     &ecdsa.PublicKey{},
		"no coordinates": &ecdsa.PublicKey{Curve: elliptic.P256()},
		"nil ML-DSA":     (*mldsa.PublicKey)(nil),
		"zero ML-DSA":    &mldsa.PublicKey{},
	} {
		for _, alg := range allAlgorithms {
			if err := Verify(pub, alg, msg, ecSig); err == nil {
				t.Errorf("Verify(%s key, %s) succeeded", name, alg)
			}
		}
	}

	if _, err := Sign(nil, msg); err == nil {
		t.Error("Sign(nil) succeeded")
	}
}

// failingSigner is a signer whose remote call fails.
type failingSigner struct {
	crypto.Signer
	err error
}

func (s failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, s.err
}

func TestSignReturnsSignerError(t *testing.T) {
	t.Parallel()

	want := errors.New("kms unavailable")
	for _, alg := range allAlgorithms {
		if _, err := Sign(failingSigner{testSigner(t, alg), want}, nil); !errors.Is(err, want) {
			t.Errorf("Sign = %v, want %v", err, want)
		}
	}
}
