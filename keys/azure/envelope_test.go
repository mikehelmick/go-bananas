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
	"bytes"
	"slices"
	"testing"
)

func TestEnvelopeLayout(t *testing.T) {
	t.Parallel()

	iv, tag, ct := bytes.Repeat([]byte{0xaa}, 12), bytes.Repeat([]byte{0xbb}, 16), []byte{1, 2, 3}
	// This layout is stored by apps and must never change.
	want := slices.Concat([]byte{0x47, 0x42, 0x41, 0x5a, 0x01}, iv, tag, ct)

	got, err := sealEnvelope(iv, tag, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("sealEnvelope = %x, want %x", got, want)
	}

	gotIV, gotTag, gotCT, err := openEnvelope(got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotIV, iv) || !bytes.Equal(gotTag, tag) || !bytes.Equal(gotCT, ct) {
		t.Errorf("openEnvelope = %x, %x, %x", gotIV, gotTag, gotCT)
	}
}

func TestSealEnvelopeRejectsBadLengths(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ iv, tag int }{{0, 16}, {11, 16}, {13, 16}, {12, 0}, {12, 15}, {12, 17}} {
		if _, err := sealEnvelope(make([]byte, tc.iv), make([]byte, tc.tag), []byte("ct")); err == nil {
			t.Errorf("sealEnvelope accepted a %d-byte IV and %d-byte tag", tc.iv, tc.tag)
		}
	}
}

func TestOpenEnvelope(t *testing.T) {
	t.Parallel()

	valid, err := sealEnvelope(make([]byte, 12), make([]byte, 16), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(valid) != 33 {
		t.Fatalf("empty envelope is %d bytes, want 33", len(valid))
	}
	if _, _, ct, err := openEnvelope(valid); err != nil || len(ct) != 0 {
		t.Errorf("openEnvelope = %x, %v, want an empty ciphertext", ct, err)
	}

	for n := range valid {
		if _, _, _, err := openEnvelope(valid[:n]); err == nil {
			t.Errorf("openEnvelope accepted %d bytes", n)
		}
	}
	for i := range 5 {
		b := bytes.Clone(valid)
		b[i] ^= 1
		if _, _, _, err := openEnvelope(b); err == nil {
			t.Errorf("openEnvelope accepted a changed header byte %d", i)
		}
	}
	v2 := bytes.Clone(valid)
	v2[4] = 2
	if _, _, _, err := openEnvelope(v2); err == nil {
		t.Error("openEnvelope accepted version 2")
	}
}

func TestEnvelopeAAD(t *testing.T) {
	t.Parallel()

	if got, want := envelopeAAD(nil), []byte("GBAZ\x01"); !bytes.Equal(got, want) {
		t.Errorf("envelopeAAD(nil) = %x, want %x", got, want)
	}
	first := envelopeAAD([]byte("one"))
	second := envelopeAAD([]byte("two"))
	if !bytes.Equal(first, []byte("GBAZ\x01one")) || !bytes.Equal(second, []byte("GBAZ\x01two")) {
		t.Errorf("envelopeAAD = %q, %q", first, second)
	}
}
