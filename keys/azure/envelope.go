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
	"errors"
	"fmt"
)

// Ciphertexts from AES keys are stored as
//
//	"GBAZ" | version (0x01) | IV (12 bytes) | tag (16 bytes) | ciphertext
//
// Apps store this format, so it must never change. A new format needs a new
// version byte.
const (
	envelopeHeader = "GBAZ\x01"
	gcmIVLen       = 12
	gcmTagLen      = 16
	envelopeMinLen = len(envelopeHeader) + gcmIVLen + gcmTagLen

	// maxAESInput is the most plaintext and caller AAD together. Key Vault's limit
	// is 4096 bytes, and envelopeAAD adds the header.
	maxAESInput = 4096 - len(envelopeHeader)
)

var errNotEnvelope = errors.New("ciphertext was not written by an azure key vault AES key, or is truncated")

// sealEnvelope joins the parts of an AES-GCM ciphertext.
func sealEnvelope(iv, tag, ct []byte) ([]byte, error) {
	if len(iv) != gcmIVLen || len(tag) != gcmTagLen {
		return nil, fmt.Errorf("invalid AES-GCM result: %d-byte IV and %d-byte tag, want %d and %d",
			len(iv), len(tag), gcmIVLen, gcmTagLen)
	}
	b := make([]byte, 0, envelopeMinLen+len(ct))
	b = append(b, envelopeHeader...)
	b = append(b, iv...)
	b = append(b, tag...)
	return append(b, ct...), nil
}

// openEnvelope splits a ciphertext made by sealEnvelope. The results share b's
// memory.
func openEnvelope(b []byte) (iv, tag, ct []byte, err error) {
	if len(b) < envelopeMinLen || string(b[:len(envelopeHeader)]) != envelopeHeader {
		return nil, nil, nil, errNotEnvelope
	}
	b = b[len(envelopeHeader):]
	return b[:gcmIVLen], b[gcmIVLen : gcmIVLen+gcmTagLen], b[gcmIVLen+gcmTagLen:], nil
}

// envelopeAAD returns the AAD to send to Key Vault: the header, so that it is
// authenticated too, and then the caller's AAD.
func envelopeAAD(aad []byte) []byte {
	return append([]byte(envelopeHeader), aad...)
}
