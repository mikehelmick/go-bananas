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

// Package mldsamu holds what the ML-DSA signers in keys and its providers
// share: the message representative μ that a remote KMS signs, the signer
// options they accept, and the check of a remote signature.
//
// Every function uses the empty context string.
package mldsamu

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha3"
	"errors"
	"fmt"
)

// Size is the length of μ in bytes.
const Size = 64

// Compute returns μ for msg under pub, as FIPS 204 defines it for pure ML-DSA
// with an empty context:
//
//	SHAKE256(SHAKE256(pub, 64) || 0x00 || 0x00 || msg, 64)
//
// The two zero bytes are the domain separator for a message that is not
// pre-hashed and the length of the context. pub must not be nil.
func Compute(pub *mldsa.PublicKey, msg []byte) []byte {
	// Writing to and reading from a SHAKE never fails.
	h := sha3.NewSHAKE256()
	_, _ = h.Write(sha3.SumSHAKE256(pub.Bytes(), 64))
	_, _ = h.Write([]byte{0, 0})
	_, _ = h.Write(msg)
	mu := make([]byte, Size)
	_, _ = h.Read(mu)
	return mu
}

// CheckOpts returns an error unless opts asks for the whole message to be signed
// with no context. Nil and a zero hash pass. Any hash fails, including
// [crypto.MLDSAMu], so a caller that passes a digest gets an error rather than a
// signature over the digest.
func CheckOpts(opts crypto.SignerOpts) error {
	if opts == nil {
		return nil
	}
	if h := opts.HashFunc(); h != 0 {
		return fmt.Errorf("ML-DSA signs the whole message: use crypto.Hash(0), not %v", h)
	}
	if o, ok := opts.(*mldsa.Options); ok && o != nil && o.Context != "" {
		return errors.New("ML-DSA context strings are not supported")
	}
	return nil
}

// VerifySignature checks a signature returned by a remote KMS against the
// original message. Signers call it before they return the signature, so a
// corrupted response, or one from another key, is an error. The error never
// contains the message or the signature.
func VerifySignature(pub *mldsa.PublicKey, msg, sig []byte) error {
	if pub == nil {
		return errors.New("no ML-DSA public key")
	}
	if err := mldsa.Verify(pub, msg, sig, nil); err != nil {
		return fmt.Errorf("remote ML-DSA signature does not verify: %w", err)
	}
	return nil
}
