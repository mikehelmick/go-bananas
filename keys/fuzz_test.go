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
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// maxFuzzInput is the largest input a target runs.
const maxFuzzInput = 64 << 10

// fuzzSigner returns a key that is the same in every process, so that a saved
// input fails again when it is replayed.
func fuzzSigner(f *testing.F, alg Algorithm, seed byte) crypto.Signer {
	f.Helper()
	secret := bytes.Repeat([]byte{seed}, 32)
	if params, ok := mldsaParameters(alg); ok {
		k, err := mldsa.NewPrivateKey(params, secret)
		if err != nil {
			f.Fatal(err)
		}
		return k
	}
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), secret)
	if err != nil {
		f.Fatal(err)
	}
	return k
}

func FuzzFilesystemDecrypt(f *testing.F) {
	// The fuzz body runs many times per process; the key is created once here,
	// in the outer function, which each fuzz worker process runs once.
	ctx := context.Background()
	km, err := NewFilesystem(ctx, &Config{FilesystemRoot: f.TempDir()})
	if err != nil {
		f.Fatalf("NewFilesystem: %v", err)
	}
	fsm := km.(*Filesystem)
	keyID, err := fsm.CreateEncryptionKey(ctx, "realm", "fuzz")
	if err != nil {
		f.Fatalf("CreateEncryptionKey: %v", err)
	}
	if _, err := fsm.CreateKeyVersion(ctx, keyID); err != nil {
		f.Fatalf("CreateKeyVersion: %v", err)
	}

	f.Add([]byte("secret"), []byte(nil), uint16(0), "abc")
	f.Add([]byte("secret"), []byte("aad"), uint16(7), "../b/1")
	f.Add([]byte(""), []byte(""), uint16(40), "/1")
	f.Add([]byte("hello world"), []byte("ctx"), uint16(65535), "1/2")
	f.Add([]byte{0, 1, 2, 255}, []byte{':'}, uint16(3), "")
	f.Add([]byte("x"), []byte(nil), uint16(1), "12:34")

	f.Fuzz(func(t *testing.T, plaintext, aad []byte, flip uint16, prefix string) {
		ct, err := fsm.Encrypt(ctx, keyID, plaintext, aad)
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}

		// Round trip.
		got, err := fsm.Decrypt(ctx, keyID, bytes.Clone(ct), aad)
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("Decrypt = %q, want %q", got, plaintext)
		}

		// Any single-byte flip is rejected.
		i := int(flip) % len(ct)
		flipped := bytes.Clone(ct)
		flipped[i] ^= 0xff
		if got, err := fsm.Decrypt(ctx, keyID, flipped, aad); err == nil {
			t.Fatalf("Decrypt of ciphertext with byte %d flipped succeeded: %q", i, got)
		}

		// A forged version prefix that is not all digits is rejected before any
		// file is read.
		_, rest, _ := bytes.Cut(ct, []byte(":"))
		forged := append([]byte(prefix+":"), rest...)
		version, _, _ := strings.Cut(prefix, ":")
		if _, ok := parseVersion(version); ok {
			// A numeric version must not panic, whatever the outcome.
			_, _ = fsm.Decrypt(ctx, keyID, forged, aad)
			return
		}
		_, err = fsm.Decrypt(ctx, keyID, forged, aad)
		if err == nil {
			t.Fatalf("Decrypt with version %q succeeded", version)
		}
		if !strings.Contains(err.Error(), "bad version") {
			t.Fatalf("Decrypt with version %q: got %v, want a bad version error", version, err)
		}
	})
}

func FuzzParseECDSAPublicKey(f *testing.F) {
	pemFor := func(pub any) string {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			f.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}
	for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(pemFor(&k.PublicKey))
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pemFor(edPub))
	f.Add("")
	f.Add("-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n")
	f.Add("-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----\n")
	f.Add("not pem")

	f.Fuzz(func(t *testing.T, s string) {
		pub, err := ParseECDSAPublicKey(s)
		if err != nil {
			if pub != nil {
				t.Fatalf("ParseECDSAPublicKey returned a key with error %v", err)
			}
			return
		}
		if pub == nil {
			t.Fatal("ParseECDSAPublicKey returned nil key and nil error")
		}
		// ParseECDSAPublicKey promises an ECDSA key, not a P-256 one: it accepts
		// any curve x509 supports, and callers such as keys/vault check the key
		// type separately. So assert a supported NIST curve and a valid point.
		switch pub.Curve {
		case elliptic.P224():
			// crypto/ecdh has no P-224; x509 already validated the point.
			return
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
		default:
			t.Fatalf("ParseECDSAPublicKey returned unexpected curve %v", pub.Curve.Params().Name)
		}
		if _, err := pub.ECDH(); err != nil {
			t.Fatalf("ParseECDSAPublicKey returned an invalid point: %v", err)
		}
	})
}

func FuzzParseSigningKey(f *testing.F) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(der)
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		k, err := mldsa.GenerateKey(params)
		if err != nil {
			f.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(der)
	}
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, b []byte) {
		// A file opens under at most one algorithm, and signs with that one.
		var opened Algorithm
		for _, alg := range allAlgorithms {
			signer, err := parseSigningKey(b, alg)
			if err != nil {
				continue
			}
			if opened != "" {
				t.Fatalf("key opened as both %s and %s", opened, alg)
			}
			opened = alg
			sig, err := Sign(signer, b)
			if err != nil {
				t.Fatalf("Sign with a %s key: %v", alg, err)
			}
			if err := Verify(signer.Public(), alg, b, sig); err != nil {
				t.Fatalf("Verify with a %s key: %v", alg, err)
			}
		}
	})
}

// A signature that Sign returned verifies for that message, key and algorithm
// only, and not after any single bit of it changes.
//
// That is not the same as "one signature per message". By the definition of
// ECDSA, (r, n-s) verifies whenever (r, s) does, so anyone can turn one valid
// signature into a second one for the same message and key. One flipped bit gives
// that twin only if s is (n-1)/2 or (n+1)/2, which a random s is not. Any other
// flip either breaks the DER encoding, whose integers and lengths have one valid
// form, or changes r or s to an unrelated number.
func FuzzSignVerify(f *testing.F) {
	signers := make([]crypto.Signer, 0, len(allAlgorithms))
	others := make([]crypto.PublicKey, 0, len(allAlgorithms))
	for _, alg := range allAlgorithms {
		signers = append(signers, fuzzSigner(f, alg, 1))
		others = append(others, fuzzSigner(f, alg, 2).Public())
	}

	// An ECDSA signature is short enough to try every bit once.
	sig, err := Sign(signers[0], []byte("message"))
	if err != nil {
		f.Fatalf("Sign: %v", err)
	}
	for bit := range len(sig) * 8 {
		if err := Verify(signers[0].Public(), ECDSAP256, []byte("message"), flipBit(sig, bit)); err == nil {
			f.Fatalf("Verify accepted signature %x with bit %d flipped", sig, bit)
		}
	}

	digest := sha256.Sum256([]byte("message"))
	for i := range allAlgorithms {
		f.Add(uint8(i), []byte("message"), []byte("massage"), uint32(0))
		f.Add(uint8(i), []byte("message"), digest[:], uint32(1<<20))
		f.Add(uint8(i), []byte(nil), []byte{0}, uint32(300))
		// The same first 32 bytes, which is all some ECDSA signers sign.
		f.Add(uint8(i), bytes.Repeat([]byte("p"), 33), bytes.Repeat([]byte("p"), 32), uint32(77))
	}

	f.Fuzz(func(t *testing.T, which uint8, msg, otherMsg []byte, flip uint32) {
		if len(msg)+len(otherMsg) > maxFuzzInput {
			t.Skip("input too large")
		}
		i := int(which) % len(allAlgorithms)
		alg, pub := allAlgorithms[i], signers[i].Public()

		sig, err := Sign(signers[i], msg)
		if err != nil {
			t.Fatalf("Sign with %s: %v", alg, err)
		}
		if err := Verify(pub, alg, msg, sig); err != nil {
			t.Fatalf("Verify with %s: %v", alg, err)
		}

		if !bytes.Equal(msg, otherMsg) && Verify(pub, alg, otherMsg, sig) == nil {
			t.Fatalf("%s signature of %q verified for %q", alg, msg, otherMsg)
		}
		if Verify(others[i], alg, msg, sig) == nil {
			t.Fatalf("%s signature verified with another key", alg)
		}
		for j, other := range allAlgorithms {
			if j == i {
				continue
			}
			if Verify(pub, other, msg, sig) == nil {
				t.Fatalf("%s signature verified as %s", alg, other)
			}
			if Verify(signers[j].Public(), other, msg, sig) == nil {
				t.Fatalf("%s signature verified with a %s key", alg, other)
			}
		}

		bit := int(flip % uint32(len(sig)*8))
		if Verify(pub, alg, msg, flipBit(sig, bit)) == nil {
			t.Fatalf("%s signature %x verified with bit %d flipped", alg, sig, bit)
		}
		if Verify(pub, alg, msg, sig[:len(sig)-1]) == nil {
			t.Fatalf("%s signature %x verified without its last byte", alg, sig)
		}
		if Verify(pub, alg, msg, append(bytes.Clone(sig), byte(flip))) == nil {
			t.Fatalf("%s signature %x verified with a byte added", alg, sig)
		}
	})
}

// flipBit returns a copy of b with one bit changed.
func flipBit(b []byte, bit int) []byte {
	b = bytes.Clone(b)
	b[bit/8] ^= 1 << (bit % 8)
	return b
}

// Nobody can sign without the private key, so bytes from anywhere else never
// verify. No seed is close to a valid signature by the keys under test: mutating
// one could then give a valid signature, which would not be a bug.
func FuzzVerifyArbitrary(f *testing.F) {
	pubs := make([]crypto.PublicKey, 0, len(allAlgorithms))
	msg := []byte("message")
	for i, alg := range allAlgorithms {
		pubs = append(pubs, fuzzSigner(f, alg, 1).Public())

		// A valid signature by another key is well formed, so it gets past the
		// parser to the check itself.
		other := fuzzSigner(f, alg, 2)
		sig, err := Sign(other, msg)
		if err != nil {
			f.Fatalf("Sign: %v", err)
		}
		if err := Verify(other.Public(), alg, msg, sig); err != nil {
			f.Fatalf("the %s seed is not a valid signature: %v", alg, err)
		}
		f.Add(uint8(i), msg, sig)
		f.Add(uint8(i), msg, make([]byte, len(sig)))
		f.Add(uint8(i), msg, bytes.Repeat([]byte{0xff}, len(sig)))
		f.Add(uint8(i), []byte(nil), []byte(nil))
	}
	// ECDSA edge cases: r and s of 0, 1, -1 and the group order, and no DER.
	order := elliptic.P256().Params().N.Bytes()
	f.Add(uint8(0), msg, []byte("\x30\x06\x02\x01\x00\x02\x01\x00"))
	f.Add(uint8(0), msg, []byte("\x30\x06\x02\x01\x01\x02\x01\x01"))
	f.Add(uint8(0), msg, []byte("\x30\x06\x02\x01\xff\x02\x01\xff"))
	f.Add(uint8(0), msg, []byte("\x30\x46\x02\x21\x00"+string(order)+"\x02\x21\x00"+string(order)))
	f.Add(uint8(0), msg, []byte("\x30\x84\xff\xff\xff\xff"))
	f.Add(uint8(0), msg, bytes.Repeat([]byte{1}, 64))

	f.Fuzz(func(t *testing.T, which uint8, msg, sig []byte) {
		if len(msg)+len(sig) > maxFuzzInput {
			t.Skip("input too large")
		}
		i := int(which) % len(allAlgorithms)
		if Verify(pubs[i], allAlgorithms[i], msg, sig) == nil {
			t.Fatalf("Verify accepted %x as a %s signature of %q", sig, allAlgorithms[i], msg)
		}
	})
}

// memKey is a key of memManager.
type memKey struct {
	secret    byte // keys with the same secret decrypt the same data
	checksAAD bool
	unknown   bool // BindsAAD cannot tell
}

// memKeys are the keys FuzzDecryptAny lists. "missing" has no entry.
var (
	memKeyIDs = []string{"bound", "bound2", "bound-copy", "unbound", "unbound-copy", "unknown", "unknown-bound", "missing"}
	memKeys   = map[string]memKey{
		"bound":         {secret: 1, checksAAD: true},
		"bound2":        {secret: 2, checksAAD: true},
		"bound-copy":    {secret: 1, checksAAD: true},
		"unbound":       {secret: 3},
		"unbound-copy":  {secret: 3},
		"unknown":       {secret: 4, unknown: true},
		"unknown-bound": {secret: 5, checksAAD: true, unknown: true},
	}
)

// memManager encrypts with AES-GCM in memory. Like Vault with a key that is not
// derived, a key that does not check AAD ignores it without an error.
type memManager struct {
	KeyManager
	calls []decryptCall
}

func (m *memManager) gcm(id string, aad []byte) (cipher.AEAD, []byte, error) {
	k, ok := memKeys[id]
	if !ok {
		return nil, nil, errors.New("provider-secret-detail")
	}
	if !k.checksAAD {
		aad = nil
	}
	block, err := aes.NewCipher(bytes.Repeat([]byte{k.secret}, 32))
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	return gcm, aad, err
}

func (m *memManager) Encrypt(_ context.Context, id string, plaintext, aad []byte) ([]byte, error) {
	gcm, aad, err := m.gcm(id, aad)
	if err != nil {
		return nil, err
	}
	// A fixed nonce keeps saved inputs reproducible. The keys protect nothing.
	return gcm.Seal(nil, make([]byte, gcm.NonceSize()), plaintext, aad), nil
}

func (m *memManager) Decrypt(_ context.Context, id string, ciphertext, aad []byte) ([]byte, error) {
	m.calls = append(m.calls, decryptCall{id: id, aad: aad})
	gcm, aad, err := m.gcm(id, aad)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, make([]byte, gcm.NonceSize()), ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("provider-secret-detail: %w", err)
	}
	return plaintext, nil
}

// memBinder adds AADBinder to memManager.
type memBinder struct{ *memManager }

func (memBinder) BindsAAD(_ context.Context, id string) (bool, error) {
	k, ok := memKeys[id]
	if !ok || k.unknown {
		// true with an error must still not be trusted.
		return true, ErrKeyTypeUnknown
	}
	return k.checksAAD, nil
}

func FuzzDecryptAny(f *testing.F) {
	const (
		noAAD    = 0x80 // in a byte of list: set DecryptKey.NoAAD
		noBinder = 0x80 // in writer: hide BindsAAD
	)

	// check returns the ID of the key that matched, if any.
	check := func(t testing.TB, writer uint8, list, plaintext, writeAAD, readAAD []byte) string {
		t.Helper()
		m := &memManager{}
		hasBinder := writer&noBinder == 0
		var km KeyManager = m
		if hasBinder {
			km = memBinder{m}
		}
		// Every key but the last, "missing", can encrypt.
		writerID := memKeyIDs[int(writer&^noBinder)%(len(memKeyIDs)-1)]
		wrote := memKeys[writerID]
		ciphertext, err := m.Encrypt(t.Context(), writerID, plaintext, writeAAD)
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}

		try := make([]DecryptKey, 0, len(list))
		for _, b := range list {
			try = append(try, DecryptKey{ID: memKeyIDs[int(b&^noAAD)%len(memKeyIDs)], NoAAD: b&noAAD != 0})
		}
		got, id, err := DecryptAny(t.Context(), km, ciphertext, readAAD, try...)
		if err != nil && (got != nil || id != "") {
			t.Fatalf("DecryptAny returned %q and key %q with error %v", got, id, err)
		}

		if len(try) < 1 || len(try) > 8 {
			if err == nil || errors.Is(err, ErrNoKeyMatched) || len(m.calls) != 0 {
				t.Fatalf("%d keys: err = %v after %d calls, want a usage error and none", len(try), err, len(m.calls))
			}
			return ""
		}

		// allowed holds the calls DecryptAny may make, in order, up to and
		// including the first one that works.
		var allowed []decryptCall
		wantID := ""
		for _, k := range try {
			key := memKeys[k.ID]
			call := decryptCall{id: k.ID}
			if len(readAAD) > 0 && !k.NoAAD {
				if !hasBinder || !key.checksAAD || key.unknown {
					continue
				}
				call.aad = readAAD
			}
			allowed = append(allowed, call)
			if key.secret == wrote.secret && (!wrote.checksAAD || bytes.Equal(call.aad, writeAAD)) {
				wantID = k.ID
				break
			}
		}

		if len(m.calls) != len(allowed) {
			t.Fatalf("DecryptAny called %q, want %q", m.calls, allowed)
		}
		for i, c := range m.calls {
			if c.id != allowed[i].id || !bytes.Equal(c.aad, allowed[i].aad) {
				t.Fatalf("DecryptAny called %q, want %q", m.calls, allowed)
			}
		}
		if wantID == "" {
			if !errors.Is(err, ErrNoKeyMatched) {
				t.Fatalf("err = %v, want ErrNoKeyMatched", err)
			}
			if strings.Contains(err.Error(), "provider-secret-detail") {
				t.Fatalf("error contains a provider error: %v", err)
			}
			return ""
		}
		if err != nil {
			t.Fatalf("DecryptAny with key %q listed: %v", wantID, err)
		}
		if id != wantID || !bytes.Equal(got, plaintext) {
			t.Fatalf("DecryptAny = %q, key %q; want %q, key %q", got, id, plaintext, wantID)
		}
		return id
	}

	aad, other := []byte("row-1"), []byte("row-2")
	for _, s := range []struct {
		writer            uint8
		list              []byte
		writeAAD, readAAD []byte
		want              string
	}{
		{0, []byte{1, 0}, aad, aad, "bound"},
		{0, []byte{1, 2, 0}, aad, aad, "bound-copy"},
		{0, []byte{0}, aad, other, ""},
		{0, []byte{0}, aad, nil, ""},
		{0, []byte{0}, nil, aad, ""},
		{0, []byte{0, 0 | noAAD}, nil, aad, "bound"},
		{0, []byte{0 | noAAD}, aad, aad, ""},
		{0 | noBinder, []byte{0}, aad, aad, ""},
		{0 | noBinder, []byte{0 | noAAD}, nil, aad, "bound"},
		{3, []byte{3}, aad, aad, ""},
		{3, []byte{3, 4 | noAAD}, nil, aad, "unbound-copy"},
		{3, []byte{7, 3}, nil, nil, "unbound"},
		{5, []byte{5}, nil, aad, ""},
		{6, []byte{6}, aad, aad, ""},
		{0, []byte{1, 1, 1, 1, 1, 1, 1, 0}, nil, nil, "bound"},
		{0, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0}, nil, nil, ""},
		{0, nil, nil, nil, ""},
	} {
		if got := check(f, s.writer, s.list, []byte("secret"), s.writeAAD, s.readAAD); got != s.want {
			f.Fatalf("writer %#x, list %v: key %q matched, want %q", s.writer, s.list, got, s.want)
		}
		f.Add(s.writer, s.list, []byte("secret"), s.writeAAD, s.readAAD)
	}

	f.Fuzz(func(t *testing.T, writer uint8, list, plaintext, writeAAD, readAAD []byte) {
		if len(list) > 16 || len(plaintext)+len(writeAAD)+len(readAAD) > maxFuzzInput {
			t.Skip("input too large")
		}
		check(t, writer, list, plaintext, writeAAD, readAAD)
	})
}

// Whatever is in a key's files, opening it gives an error or a key of the
// algorithm its metadata states. Without metadata, it is an ECDSA key.
//
// One case is not a rule here: NewSigner does not look at the metadata's key
// type, so an ECDSA key file put by hand under "encryption" metadata opens.
// SigningKeyVersions refuses it. The package never writes such a file.
func FuzzFilesystemMetadata(f *testing.F) {
	ctx := context.Background()
	root := f.TempDir()
	km, err := NewFilesystem(ctx, &Config{FilesystemRoot: root})
	if err != nil {
		f.Fatalf("NewFilesystem: %v", err)
	}
	fsm := km.(*Filesystem)
	const parent, version = "/realm/signer", "/realm/signer/1"
	metadataPath, versionPath := filepath.Join(root, parent, "metadata"), filepath.Join(root, version)
	if err := os.MkdirAll(filepath.Dir(versionPath), 0o700); err != nil {
		f.Fatal(err)
	}

	// check returns whether NewSigner opened the key.
	check := func(t testing.TB, hasMetadata bool, metadata, key []byte) bool {
		t.Helper()
		if err := os.WriteFile(versionPath, key, 0o600); err != nil {
			t.Fatal(err)
		}
		if hasMetadata {
			if err := os.WriteFile(metadataPath, metadata, 0o600); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Remove(metadataPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}

		signer, openErr := fsm.NewSigner(ctx, version)
		versions, listErr := fsm.SigningKeyVersions(ctx, parent)
		// Only the length makes a file an AES key.
		if ct, err := fsm.Encrypt(ctx, parent, []byte("secret"), nil); err == nil {
			if n := len(key); n != 16 && n != 24 && n != 32 {
				t.Fatalf("Encrypt used a key file of %d bytes", n)
			}
			if got, err := fsm.Decrypt(ctx, parent, ct, nil); err != nil || string(got) != "secret" {
				t.Fatalf("Decrypt = %q, %v", got, err)
			}
		}

		if !hasMetadata {
			if listErr == nil {
				t.Fatal("SigningKeyVersions listed a key without metadata")
			}
			if openErr != nil {
				return false
			}
			if _, ok := signer.Public().(*ecdsa.PublicKey); !ok {
				t.Fatalf("a key without metadata opened as %T", signer)
			}
			return true
		}

		var info struct {
			Type string `json:"t"`
			Alg  string `json:"a"`
		}
		valid := json.Unmarshal(metadata, &info) == nil
		stated := Algorithm(info.Alg)
		if stated == "" {
			stated = ECDSAP256
		}
		checkSigner := func(signer crypto.Signer) {
			t.Helper()
			if !valid {
				t.Fatalf("a key opened with invalid metadata %q", metadata)
			}
			sig, err := Sign(signer, metadata)
			if err != nil {
				t.Fatalf("Sign under metadata %q: %v", metadata, err)
			}
			if err := Verify(signer.Public(), stated, metadata, sig); err != nil {
				t.Fatalf("the key under metadata %q is not %s: %v", metadata, stated, err)
			}
		}

		if openErr == nil {
			checkSigner(signer)
		}
		signing := valid && info.Type == "signing"
		if want := signing && openErr == nil; (listErr == nil) != want {
			t.Fatalf("metadata %q: SigningKeyVersions error %v, NewSigner error %v", metadata, listErr, openErr)
		}
		if listErr == nil {
			if len(versions) != 1 || versions[0].KeyID() != version {
				t.Fatalf("SigningKeyVersions returned %d versions, want only %s", len(versions), version)
			}
			listed, err := versions[0].Signer(ctx)
			if err != nil {
				t.Fatalf("Signer: %v", err)
			}
			if !listed.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(signer.Public()) {
				t.Fatal("SigningKeyVersions and NewSigner opened different keys")
			}
		}

		// A new version keeps the algorithm.
		if rotated, err := fsm.CreateKeyVersion(ctx, parent); err == nil {
			if signing {
				s, err := fsm.NewSigner(ctx, rotated)
				if err != nil {
					t.Fatalf("NewSigner on a new version under metadata %q: %v", metadata, err)
				}
				checkSigner(s)
			} else if info.Type != "encryption" {
				t.Fatalf("CreateKeyVersion made a version under metadata %q", metadata)
			}
			if err := fsm.DestroyKeyVersion(ctx, rotated); err != nil {
				t.Fatalf("DestroyKeyVersion: %v", err)
			}
		}

		// Creating the key again never changes what it is. An empty file is a key
		// whose creation did not finish.
		_, err := fsm.CreateSigningKeyWithAlgorithm(ctx, "realm", "signer", MLDSA65)
		if len(metadata) == 0 {
			if err != nil {
				t.Fatalf("CreateSigningKeyWithAlgorithm over empty metadata: %v", err)
			}
			return openErr == nil
		}
		if want := signing && stated == MLDSA65; (err == nil) != want {
			t.Fatalf("CreateSigningKeyWithAlgorithm over metadata %q: %v", metadata, err)
		}
		if after, err := os.ReadFile(metadataPath); err != nil || !bytes.Equal(after, metadata) {
			t.Fatalf("metadata changed from %q to %q, %v", metadata, after, err)
		}
		return openErr == nil
	}

	seed := func(hasMetadata bool, metadata string, key []byte, wantOpen bool) {
		f.Helper()
		if got := check(f, hasMetadata, []byte(metadata), key); got != wantOpen {
			f.Fatalf("metadata %t %q with a key file of %d bytes: opened = %t, want %t", hasMetadata, metadata, len(key), got, wantOpen)
		}
		f.Add(hasMetadata, []byte(metadata), key)
	}
	for _, alg := range allAlgorithms {
		var der []byte
		var err error
		switch k := fuzzSigner(f, alg, 1).(type) {
		case *ecdsa.PrivateKey:
			der, err = x509.MarshalECPrivateKey(k)
		default:
			der, err = x509.MarshalPKCS8PrivateKey(k)
		}
		if err != nil {
			f.Fatal(err)
		}
		seed(false, "", der, alg == ECDSAP256)
		seed(true, `{"t":"signing"}`, der, alg == ECDSAP256)
		for _, stated := range allAlgorithms {
			seed(true, `{"t":"signing","a":"`+string(stated)+`"}`, der, alg == stated)
		}
		for _, metadata := range []string{"", "{", "[]", `{"t":"signing","a":"FUTURE"}`, `{"t":"signing","a":1}`} {
			seed(true, metadata, der, false)
		}
	}
	// An ECDSA key that is not a signing key is not listed. Whether NewSigner
	// opens it is left open here; see above.
	ecDER, err := x509.MarshalECPrivateKey(fuzzSigner(f, ECDSAP256, 1).(*ecdsa.PrivateKey))
	if err != nil {
		f.Fatal(err)
	}
	for _, metadata := range []string{`{"t":"encryption"}`, `{}`, `null`} {
		check(f, true, []byte(metadata), ecDER)
		f.Add(true, []byte(metadata), ecDER)
	}
	p384, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), bytes.Repeat([]byte{1}, 48))
	if err != nil {
		f.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(p384)
	if err != nil {
		f.Fatal(err)
	}
	seed(false, "", der, true) // as documented, any curve
	seed(true, `{"t":"signing"}`, der, false)
	aesKey := bytes.Repeat([]byte{1}, 32)
	seed(false, "", aesKey, false)
	seed(true, `{"t":"encryption"}`, aesKey, false)
	seed(true, `{"t":"signing"}`, aesKey, false)

	f.Fuzz(func(t *testing.T, hasMetadata bool, metadata, key []byte) {
		if len(metadata)+len(key) > maxFuzzInput {
			t.Skip("input too large")
		}
		check(t, hasMetadata, metadata, key)
	})
}

// Every ID the manager returns works when it is passed back, names that key
// only, and nothing is written outside the root.
func FuzzFilesystemKeyID(f *testing.F) {
	ctx := context.Background()
	base := f.TempDir()
	// Ways to write the same root in configuration.
	roots := []string{"/keys", "/keys/", "/./keys", "/keys/../keys", "//keys"}

	// check returns whether the key was created.
	check := func(t testing.TB, rootStyle uint8, parent, name string) bool {
		t.Helper()
		dir, err := os.MkdirTemp(base, "")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		root := dir + roots[int(rootStyle)%len(roots)]
		km, err := NewFilesystem(ctx, &Config{FilesystemRoot: root})
		if err != nil {
			t.Fatalf("NewFilesystem: %v", err)
		}
		fsm := km.(*Filesystem)

		id, err := fsm.CreateSigningKey(ctx, parent, name)
		entries, readErr := os.ReadDir(dir)
		if readErr != nil || len(entries) != 1 {
			t.Fatalf("CreateSigningKey(%q, %q) wrote outside the root: %v, %v", parent, name, entries, readErr)
		}
		if err != nil {
			return false
		}

		version, err := fsm.CreateKeyVersion(ctx, id)
		if err != nil {
			t.Fatalf("root %q: CreateKeyVersion(%q): %v", root, id, err)
		}
		signer, err := fsm.NewSigner(ctx, version)
		if err != nil {
			t.Fatalf("root %q: NewSigner(%q): %v", root, version, err)
		}

		// A key inside this key's directory is another key.
		child, err := fsm.CreateSigningKey(ctx, id, "child")
		if err != nil {
			t.Fatalf("CreateSigningKey(%q, child): %v", id, err)
		}
		if _, err := fsm.CreateKeyVersion(ctx, child); err != nil {
			t.Fatalf("CreateKeyVersion(%q): %v", child, err)
		}

		versions, err := fsm.SigningKeyVersions(ctx, id)
		if err != nil {
			t.Fatalf("SigningKeyVersions(%q): %v", id, err)
		}
		if len(versions) != 1 || versions[0].KeyID() != version {
			t.Fatalf("SigningKeyVersions(%q) returned %d versions, want only %q", id, len(versions), version)
		}
		listed, err := versions[0].Signer(ctx)
		if err != nil {
			t.Fatalf("Signer: %v", err)
		}
		if !signer.Public().(*ecdsa.PublicKey).Equal(listed.Public()) {
			t.Fatal("SigningKeyVersions and NewSigner opened different keys")
		}

		if err := fsm.DestroyKeyVersion(ctx, version); err != nil {
			t.Fatalf("DestroyKeyVersion(%q): %v", version, err)
		}
		if _, err := fsm.NewSigner(ctx, version); err == nil {
			t.Fatalf("NewSigner(%q) opened a destroyed version", version)
		}
		return true
	}

	for _, s := range []struct {
		parent, name string
		created      bool
	}{
		{"realm", "signer", true},
		{"/realm/", "signer/", true},
		{"", "", true},
		{"realm", "../other", true},
		{"realm", "metadata", true},
		{"1", "2", true},
		{"..", "signer", false},
		{"realm", "../../keys2", false},
		{"/", "../x", true}, // the slash stops the dots
		{"realm", "a\x00b", false},
	} {
		for style := range roots {
			if got := check(f, uint8(style), s.parent, s.name); got != s.created {
				f.Fatalf("CreateSigningKey(%q, %q) created a key: %t, want %t", s.parent, s.name, got, s.created)
			}
			f.Add(uint8(style), s.parent, s.name)
		}
	}

	f.Fuzz(func(t *testing.T, rootStyle uint8, parent, name string) {
		// Longer paths can fit for the key but not for its versions.
		if len(parent)+len(name) > 200 {
			t.Skip("path too long")
		}
		check(t, rootStyle, parent, name)
	})
}
