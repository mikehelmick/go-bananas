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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"errors"
	"fmt"
)

// Algorithm names a signing algorithm.
type Algorithm string

// The supported signing algorithms. ML-DSA (FIPS 204) is quantum-safe; MLDSA65
// is the recommended parameter set.
const (
	// ECDSAP256 is ECDSA on P-256 over a SHA-256 digest, with ASN.1 signatures.
	ECDSAP256 Algorithm = "ECDSA_P256"
	// MLDSA44 is ML-DSA-44 over the whole message, with an empty context.
	MLDSA44 Algorithm = "ML_DSA_44"
	// MLDSA65 is ML-DSA-65 over the whole message, with an empty context.
	MLDSA65 Algorithm = "ML_DSA_65"
	// MLDSA87 is ML-DSA-87 over the whole message, with an empty context.
	MLDSA87 Algorithm = "ML_DSA_87"
)

// ErrUnsupportedAlgorithm is returned when a provider, or this package, does not
// support a signing algorithm or a kind of key.
var ErrUnsupportedAlgorithm = errors.New("keys: unsupported signing algorithm")

// ErrProtectionLevelUnavailable is returned when a provider cannot hold a key of
// the requested algorithm at the configured protection level, for example in an
// HSM. [SigningKeyAlgorithmCreator] returns it instead of using a weaker level.
var ErrProtectionLevelUnavailable = errors.New("keys: protection level unavailable for algorithm")

// SigningKeyAlgorithmCreator is an optional interface for a [SigningKeyManager]
// that can create signing keys with a chosen algorithm.
type SigningKeyAlgorithmCreator interface {
	// CreateSigningKeyWithAlgorithm creates a new signing key under parent that
	// uses alg for all its versions, returning its id. If it already exists with
	// the same algorithm, the existing id is returned; with another algorithm, it
	// is an error. It returns [ErrUnsupportedAlgorithm] if the provider does not
	// support alg.
	CreateSigningKeyWithAlgorithm(ctx context.Context, parent, name string, alg Algorithm) (string, error)
}

// mldsaParameters returns the parameter set alg names, or false if alg is not an
// ML-DSA algorithm.
func mldsaParameters(alg Algorithm) (mldsa.Parameters, bool) {
	switch alg {
	case MLDSA44:
		return mldsa.MLDSA44(), true
	case MLDSA65:
		return mldsa.MLDSA65(), true
	case MLDSA87:
		return mldsa.MLDSA87(), true
	case ECDSAP256:
	}
	return mldsa.Parameters{}, false
}

// checkAlgorithm returns [ErrUnsupportedAlgorithm] unless alg is a known
// algorithm.
func checkAlgorithm(alg Algorithm) error {
	switch alg {
	case ECDSAP256, MLDSA44, MLDSA65, MLDSA87:
		return nil
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}
}

// publicKeyAlgorithm returns the one algorithm pub can be used with.
func publicKeyAlgorithm(pub crypto.PublicKey) (Algorithm, error) {
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		// crypto/ecdsa panics on nil coordinates.
		if pub == nil || pub.Curve == nil || pub.X == nil || pub.Y == nil { //nolint:staticcheck // SA1019: only compared with nil
			return "", errors.New("keys: empty ECDSA public key")
		}
		if pub.Curve != elliptic.P256() {
			return "", fmt.Errorf("%w: ECDSA on a curve other than P-256", ErrUnsupportedAlgorithm)
		}
		return ECDSAP256, nil
	case *mldsa.PublicKey:
		// Parameters panics on the zero value.
		if pub == nil || *pub == (mldsa.PublicKey{}) {
			return "", errors.New("keys: empty ML-DSA public key")
		}
		switch params := pub.Parameters(); params {
		case mldsa.MLDSA44():
			return MLDSA44, nil
		case mldsa.MLDSA65():
			return MLDSA65, nil
		case mldsa.MLDSA87():
			return MLDSA87, nil
		default:
			return "", fmt.Errorf("%w: %v", ErrUnsupportedAlgorithm, params)
		}
	default:
		return "", fmt.Errorf("%w: public key type %T", ErrUnsupportedAlgorithm, pub)
	}
}
