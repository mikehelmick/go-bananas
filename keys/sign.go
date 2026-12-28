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
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

var errInvalidSignature = errors.New("keys: invalid signature")

// Sign signs msg with signer, hashing it as the signer's key requires: SHA-256
// for ECDSA P-256, and no pre-hashing for ML-DSA. Pass the message itself, not a
// digest. Any other key is [ErrUnsupportedAlgorithm].
//
// Prefer Sign to calling the signer directly. It is easy to pass a signer the
// wrong options, and some ECDSA signers, such as [ecdsa.PrivateKey], sign only the
// first 32 bytes of a message passed with nil options. Check the result with [Verify].
func Sign(signer crypto.Signer, msg []byte) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("keys: nil signer")
	}
	alg, err := publicKeyAlgorithm(signer.Public())
	if err != nil {
		return nil, err
	}

	in, opts := msg, crypto.Hash(0)
	if alg == ECDSAP256 {
		digest := sha256.Sum256(msg)
		in, opts = digest[:], crypto.SHA256
	}
	sig, err := signer.Sign(rand.Reader, in, opts)
	if err != nil {
		return nil, fmt.Errorf("keys: failed to sign with %s: %w", alg, err)
	}
	return sig, nil
}

// Verify checks that sig is a signature of msg by pub using alg, as made by
// [Sign]. It returns nil only if it is.
//
// alg is the algorithm the caller expects. It must come from the caller's own
// configuration, never from the signed data or from the key. Verify fails if pub
// is not exactly the type, curve or parameter set alg names.
//
// Do not use a signature as an ID or to detect replays: anyone can turn a valid
// ECDSA signature into a second one that is also valid for the same message.
func Verify(pub crypto.PublicKey, alg Algorithm, msg, sig []byte) error {
	if err := checkAlgorithm(alg); err != nil {
		return err
	}
	got, err := publicKeyAlgorithm(pub)
	if err != nil {
		return err
	}
	if got != alg {
		return fmt.Errorf("keys: public key is for %s, not %s", got, alg)
	}

	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return errInvalidSignature
		}
		return nil
	case *mldsa.PublicKey:
		if err := mldsa.Verify(pub, msg, sig, nil); err != nil {
			return errInvalidSignature
		}
		return nil
	default:
		return fmt.Errorf("%w: public key type %T", ErrUnsupportedAlgorithm, pub)
	}
}
