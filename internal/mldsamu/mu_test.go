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
	"crypto/rand"
	"testing"
)

func testKeys(t *testing.T) []*mldsa.PrivateKey {
	t.Helper()
	params := []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()}
	keys := make([]*mldsa.PrivateKey, 0, len(params))
	for _, p := range params {
		k, err := mldsa.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	return keys
}

func TestCompute(t *testing.T) {
	t.Parallel()

	for _, key := range testKeys(t) {
		for _, size := range []int{0, 4 << 10, 1 << 20} {
			msg := make([]byte, size)
			if _, err := rand.Read(msg); err != nil {
				t.Fatal(err)
			}
			mu := Compute(key.PublicKey(), msg)
			if len(mu) != Size {
				t.Fatalf("len(mu) = %d, want %d", len(mu), Size)
			}
			sig, err := key.Sign(nil, mu, crypto.MLDSAMu)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			// mldsa.Verify computes its own mu from the original message.
			if err := mldsa.Verify(key.PublicKey(), msg, sig, nil); err != nil {
				t.Errorf("%v, %d bytes: Verify: %v", key.PublicKey().Parameters(), size, err)
			}
		}
	}
}

// embeddedOpts has a zero hash but is not *mldsa.Options.
type embeddedOpts struct{ crypto.SignerOpts }

func TestCheckOpts(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		opts crypto.SignerOpts
		ok   bool
	}{
		{"nil", nil, true},
		{"zero hash", crypto.Hash(0), true},
		{"empty options", &mldsa.Options{}, true},
		{"nil options", (*mldsa.Options)(nil), true},
		{"custom zero hash", embeddedOpts{crypto.Hash(0)}, true},
		{"sha256", crypto.SHA256, false},
		{"mu", crypto.MLDSAMu, false},
		{"context", &mldsa.Options{Context: "app"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := CheckOpts(tc.opts); (err == nil) != tc.ok {
				t.Errorf("CheckOpts = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

func TestVerifySignature(t *testing.T) {
	t.Parallel()

	msg := []byte("message")
	for _, key := range testKeys(t) {
		sig, err := key.Sign(nil, msg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifySignature(key.PublicKey(), msg, sig); err != nil {
			t.Errorf("VerifySignature: %v", err)
		}

		other, err := mldsa.GenerateKey(key.PublicKey().Parameters())
		if err != nil {
			t.Fatal(err)
		}
		withContext, err := key.Sign(nil, msg, &mldsa.Options{Context: "app"})
		if err != nil {
			t.Fatal(err)
		}
		corrupt := bytes.Clone(sig)
		corrupt[len(corrupt)/2] ^= 1
		for name, err := range map[string]error{
			"wrong key":     VerifySignature(other.PublicKey(), msg, sig),
			"wrong message": VerifySignature(key.PublicKey(), []byte("other"), sig),
			"corrupted":     VerifySignature(key.PublicKey(), msg, corrupt),
			"empty":         VerifySignature(key.PublicKey(), msg, nil),
			"with context":  VerifySignature(key.PublicKey(), msg, withContext),
			"nil key":       VerifySignature(nil, msg, sig),
		} {
			if err == nil {
				t.Errorf("%s: VerifySignature succeeded", name)
			}
		}
	}
}
