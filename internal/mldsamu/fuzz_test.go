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

package mldsamu

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"testing"
)

// Signing the result of Compute gives the same bytes as the standard library
// signing the message itself.
func FuzzMu(f *testing.F) {
	params := []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}
	keys := make([]*mldsa.PrivateKey, 0, len(params))
	for i, p := range params {
		// A fixed key, so that a saved input fails again when it is replayed.
		k, err := mldsa.NewPrivateKey(p, bytes.Repeat([]byte{1}, mldsa.PrivateKeySize))
		if err != nil {
			f.Fatal(err)
		}
		keys = append(keys, k)

		f.Add(uint8(i), []byte(nil))
		f.Add(uint8(i), []byte("message"))
		f.Add(uint8(i), make([]byte, Size))
		// Around the 136-byte block of SHAKE256, less the 66 bytes before msg.
		f.Add(uint8(i), make([]byte, 136-66-1))
		f.Add(uint8(i), make([]byte, 136-66))
	}

	f.Fuzz(func(t *testing.T, which uint8, msg []byte) {
		if len(msg) > 64<<10 {
			t.Skip("input too large")
		}
		key := keys[int(which)%len(keys)]
		mu := Compute(key.PublicKey(), msg)
		if len(mu) != Size {
			t.Fatalf("len(mu) = %d, want %d", len(mu), Size)
		}
		got, err := key.SignDeterministic(mu, crypto.MLDSAMu)
		if err != nil {
			t.Fatalf("signing mu: %v", err)
		}
		want, err := key.SignDeterministic(msg, nil)
		if err != nil {
			t.Fatalf("signing the message: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("mu %x of %q does not give the message's signature", mu, msg)
		}
		if err := VerifySignature(key.PublicKey(), msg, got); err != nil {
			t.Fatalf("VerifySignature: %v", err)
		}
	})
}
