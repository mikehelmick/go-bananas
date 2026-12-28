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
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mikehelmick/go-bananas/internal/util"
	"github.com/mikehelmick/go-bananas/keys"
	"github.com/mikehelmick/go-bananas/logging"
)

func FuzzEnvelope(f *testing.F) {
	valid, err := sealEnvelope(make([]byte, 12), make([]byte, 16), []byte("ciphertext"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(nil))
	f.Add([]byte("GBAZ\x01"))
	f.Add(valid)
	f.Add(valid[:33])
	f.Add(valid[:32])
	f.Add(append([]byte("GBAZ\x02"), valid[5:]...))

	f.Fuzz(func(t *testing.T, b []byte) {
		wellFormed := len(b) >= 33 && string(b[:5]) == "GBAZ\x01"
		iv, tag, ct, err := openEnvelope(b)
		if (err == nil) != wellFormed {
			t.Fatalf("openEnvelope(%x) = %v, well-formed %t", b, err, wellFormed)
		}
		if err != nil {
			return
		}
		got, err := sealEnvelope(iv, tag, ct)
		if err != nil {
			t.Fatalf("sealEnvelope: %v", err)
		}
		if !bytes.Equal(got, b) {
			t.Fatalf("resealed %x as %x", b, got)
		}
	})
}

func FuzzConvert1363ToASN1(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{1})
	f.Add([]byte{0, 0})
	f.Add([]byte{0x80, 0xff})
	f.Add(bytes.Repeat([]byte{0xff}, 64))
	f.Add(append(bytes.Repeat([]byte{0}, 32), bytes.Repeat([]byte{0x7f}, 32)...))
	f.Add(bytes.Repeat([]byte{0xab}, 63))

	f.Fuzz(func(t *testing.T, b []byte) {
		der, err := convert1363ToASN1(b)
		if err != nil {
			if len(b) != 0 && len(b)%2 == 0 {
				t.Fatalf("convert1363ToASN1 rejected even length %d: %v", len(b), err)
			}
			return
		}

		var rs struct{ R, S *big.Int }
		rest, err := asn1.Unmarshal(der, &rs)
		if err != nil {
			t.Fatalf("asn1.Unmarshal of convert1363ToASN1(%x): %v", b, err)
		}
		if len(rest) != 0 {
			t.Fatalf("convert1363ToASN1(%x) left %d trailing bytes", b, len(rest))
		}
		half := len(b) / 2
		if want := new(big.Int).SetBytes(b[:half]); rs.R.Cmp(want) != 0 {
			t.Fatalf("R = %v, want %v", rs.R, want)
		}
		if want := new(big.Int).SetBytes(b[half:]); rs.S.Cmp(want) != 0 {
			t.Fatalf("S = %v, want %v", rs.S, want)
		}
	})
}

func FuzzParseP256PublicKey(f *testing.F) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	point, err := k.PublicKey.Bytes()
	if err != nil {
		f.Fatal(err)
	}
	x, y := point[1:33], point[33:]
	f.Add(x, y)
	f.Add(bytes.TrimLeft(x, "\x00"), bytes.TrimLeft(y, "\x00"))
	f.Add(x, append(bytes.Clone(y[:31]), y[31]^1))
	f.Add([]byte(nil), []byte(nil))
	f.Add([]byte{0}, []byte{0})
	f.Add(bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0xff}, 32))
	f.Add(bytes.Repeat([]byte{1}, 33), y)

	f.Fuzz(func(t *testing.T, x, y []byte) {
		pub, err := parseP256PublicKey(x, y)

		// Independent oracle: crypto/ecdh validates the same uncompressed point.
		valid := false
		pt := make([]byte, 65)
		if len(x) <= 32 && len(y) <= 32 {
			pt[0] = 4
			copy(pt[33-len(x):33], x)
			copy(pt[65-len(y):], y)
			_, oerr := ecdh.P256().NewPublicKey(pt)
			valid = oerr == nil
		}

		if !valid {
			if err == nil {
				t.Fatalf("parseP256PublicKey(%x, %x) accepted a point that is off the curve or malformed", x, y)
			}
			return
		}
		if err != nil {
			t.Fatalf("parseP256PublicKey(%x, %x) rejected a valid point: %v", x, y, err)
		}
		if pub.Curve != elliptic.P256() {
			t.Fatalf("parseP256PublicKey returned curve %v", pub.Curve.Params().Name)
		}
		got, err := pub.Bytes()
		if err != nil {
			t.Fatalf("Bytes: %v", err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("parseP256PublicKey(%x, %x) returned point %x, want %x", x, y, got, pt)
		}
	})
}

const (
	// canary stands for a secret. It is the plaintext and is in every reply, and
	// must not reach an error or a log. It is not valid base64.
	canary = "CANARY!c4f1d0!plaintext"

	// maxFuzzInput is the largest input the target tries.
	maxFuzzInput = 64 << 10
)

// The operations of FuzzAzureReply. Each input names one, and the reply answers
// that operation's main request.
const (
	opEncryptAES = iota
	opEncryptRSA
	opDecryptAES
	opDecryptRSA
	opSign
	opNewSigner
	opBindsAAD
	opListVersions
	opCreateSigningKey
	opCreateWithAlgorithm
	opCreateKeyVersion
	opCount

	// opPlain, added to an operation, sends the body without adding the canary.
	opPlain = 0x80
)

// replyVault is a Key Vault that answers one operation with a fuzzed reply, and
// looks up the types of the keys "aes" and "rsa" correctly.
type replyVault struct {
	*KeyVault
	key       *ecdsa.PrivateKey
	digest    [sha256.Size]byte
	signReply string // the valid reply to a request to sign digest

	status  int
	body    string
	honest  bool // sign with key instead of sending the reply
	replies int  // how many times the reply was sent
}

func newReplyVault(tb testing.TB) *replyVault {
	tb.Helper()

	// The key is fixed, and a nil reader makes the signature deterministic, so
	// that seeds are valid in every fuzz worker process.
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		tb.Fatal(err)
	}
	v := &replyVault{key: key, digest: sha256.Sum256([]byte("message"))}
	der, err := key.Sign(nil, v.digest[:], crypto.SHA256)
	if err != nil {
		tb.Fatal(err)
	}
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &rs); err != nil {
		tb.Fatal(err)
	}
	sig := append(rs.R.FillBytes(make([]byte, 32)), rs.S.FillBytes(make([]byte, 32))...)
	v.signReply = `{"value":"` + base64.RawURLEncoding.EncodeToString(sig) + `"}`

	v.KeyVault = newFakeKeyVault(fakeTransport(func(r *http.Request) (int, string) {
		switch {
		case r.URL.Path == "/keys/aes/v1":
			return http.StatusOK, keyBundle(r.URL.Path, "oct-HSM", 256)
		case r.URL.Path == "/keys/rsa/v1":
			return http.StatusOK, keyBundle(r.URL.Path, "RSA", 0)
		case v.honest:
			return http.StatusOK, v.signReply
		case v.replies > 0:
			return http.StatusOK, `{}` // Ends a list whose reply has a next page.
		}
		v.replies++
		return v.status, v.body
	}))
	return v
}

// keyReply is a valid reply to a read of the signing key.
func (v *replyVault) keyReply(tb testing.TB) string {
	tb.Helper()
	point, err := v.key.PublicKey.Bytes()
	if err != nil {
		tb.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return fmt.Sprintf(`{"key":{"kid":"%s/keys/k/1","kty":"EC","crv":"P-256","x":%q,"y":%q}}`, testVaultURL, enc(point[1:33]), enc(point[33:]))
}

// checkSign signs with s and fails unless the result is an error or a signature
// by the key that s advertises.
func (v *replyVault) checkSign(tb testing.TB, s crypto.Signer) error {
	tb.Helper()
	sig, err := s.Sign(nil, v.digest[:], crypto.SHA256)
	if err != nil {
		if sig != nil {
			tb.Fatalf("Sign returned a signature with the error %v", err)
		}
		return err
	}
	if !ecdsa.VerifyASN1(s.Public().(*ecdsa.PublicKey), v.digest[:], sig) {
		tb.Fatalf("Sign returned %x, which does not verify", sig)
	}
	return nil
}

// value returns the decoded value field of the reply, and whether it is valid.
// Like the SDK, it also accepts a bare number or word as base64.
func (v *replyVault) value() ([]byte, bool) {
	var reply struct {
		Value json.RawMessage `json:"value"`
	}
	_ = json.Unmarshal([]byte(v.body), &reply)
	raw := string(reply.Value)
	if raw == "" || raw == "null" {
		return nil, false
	}
	b, err := util.Base64Decode(strings.Trim(raw, `"`))
	return b, err == nil
}

// run performs op against the reply and checks the rules. It returns the
// operation's error.
func (v *replyVault) run(tb testing.TB, op uint8, status uint16, body []byte) error {
	tb.Helper()

	var log bytes.Buffer
	ctx := logging.WithLogger(tb.Context(), slog.New(slog.NewTextHandler(&log, nil)))
	v.status, v.body, v.replies = 100+int(status)%500, string(body), 0
	if op&opPlain == 0 {
		v.body = withCanary(v.body)
	}
	v.keyTypes = keyTypeCache{}
	v.rsaWarnOnce, v.aadWarnOnce = sync.Once{}, sync.Once{}

	var err error
	switch op &^ opPlain % opCount {
	case opEncryptAES:
		var got []byte
		got, err = v.Encrypt(ctx, aesKeyID, []byte(canary), nil)
		if (err == nil) != (len(got) > 0) {
			tb.Fatalf("Encrypt = %q, %v", got, err)
		}
		if want := 5 + 12 + 16 + len(canary); err == nil && len(got) != want {
			tb.Fatalf("Encrypt = %x, want %d bytes: header, IV, tag and ciphertext", got, want)
		}
	case opEncryptRSA:
		var got []byte
		got, err = v.Encrypt(ctx, rsaKeyID, []byte(canary), nil)
		if (err == nil) != (len(got) > 0) {
			tb.Fatalf("Encrypt = %q, %v", got, err)
		}
	case opDecryptAES, opDecryptRSA:
		id := rsaKeyID
		ciphertext := []byte("c")
		if op&^opPlain%opCount == opDecryptAES {
			id = aesKeyID
			ciphertext = append([]byte("GBAZ\x01"), make([]byte, 12+16+len(canary))...)
		}
		var got []byte
		got, err = v.Decrypt(ctx, id, ciphertext, []byte(canary))
		if err != nil && got != nil {
			tb.Fatalf("Decrypt returned a plaintext with the error %v", err)
		}
		if want, ok := v.value(); err == nil && (!ok || !bytes.Equal(got, want)) {
			tb.Fatalf("Decrypt = %q, but the value field is %q (valid: %t)", got, want, ok)
		}
	case opSign:
		client, cerr := v.clients.Get(testVaultURL)
		if cerr != nil {
			tb.Fatal(cerr)
		}
		err = v.checkSign(tb, &Signer{client: client, key: "k", version: "1", publicKey: &v.key.PublicKey})
	case opNewSigner:
		var s crypto.Signer
		if s, err = v.NewSigner(ctx, "myvault/k/1"); err == nil {
			// The key came from the reply, but the signature is by the real one.
			v.honest = true
			_ = v.checkSign(tb, s)
			v.honest = false
		}
	case opBindsAAD:
		_, err = v.BindsAAD(ctx, "myvault/k/1")
	case opListVersions:
		_, err = v.SigningKeyVersions(ctx, "myvault/k")
	case opCreateSigningKey:
		_, err = v.CreateSigningKey(ctx, "myvault", "k")
	case opCreateWithAlgorithm:
		_, err = v.CreateSigningKeyWithAlgorithm(ctx, "myvault", "k", keys.ECDSAP256)
	case opCreateKeyVersion:
		_, err = v.CreateKeyVersion(ctx, "myvault/k")
	}

	if v.replies == 0 {
		tb.Fatal("the reply was not sent")
	}
	if err != nil && hasCanary(err.Error()) && !v.canaryInMetadata() {
		tb.Fatalf("error has the canary: %v", err)
	}
	if hasCanary(log.String()) {
		tb.Fatalf("log has the canary: %s", log.String())
	}
	return err
}

// canaryInMetadata reports whether the fuzzer moved the canary into the error
// code, or the key's type or curve. Errors name those on purpose.
func (v *replyVault) canaryInMetadata() bool {
	var reply struct {
		Key struct {
			Kty, Crv string
		}
		Error struct {
			Code string
		}
		Code string
	}
	_ = json.Unmarshal([]byte(v.body), &reply)
	return hasCanary(reply.Key.Kty) || hasCanary(reply.Key.Crv) || hasCanary(reply.Error.Code) || hasCanary(reply.Code)
}

func hasCanary(s string) bool {
	return strings.Contains(s, canary) || strings.Contains(s, base64.RawURLEncoding.EncodeToString([]byte(canary)))
}

// withCanary adds the canary to body: as a field if it looks like an object, or
// else at the end.
func withCanary(body string) string {
	rest, ok := strings.CutPrefix(body, "{")
	if !ok {
		return body + canary
	}
	field := `{"extra":"` + canary + `"`
	if !strings.HasPrefix(strings.TrimSpace(rest), "}") {
		field += ","
	}
	return field + rest
}

// FuzzAzureReply checks each operation against any reply: it must not panic,
// report success without a result, return a signature that does not verify, or
// put the reply or the plaintext in an error or a log.
func FuzzAzureReply(f *testing.F) {
	v := newReplyVault(f)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(canary))
	iv, tag := strings.Repeat("A", 16), strings.Repeat("A", 22)

	// Status 200 is input 100, and so on.
	const ok, badRequest, forbidden, notFound, unavailable = 100, 300, 303, 304, 403
	for _, seed := range []struct {
		op      uint8
		status  uint16
		body    string
		success bool
	}{
		{opEncryptAES, ok, `{"iv":"` + iv + `","tag":"` + tag + `","value":"` + encoded + `"}`, true},
		{opEncryptRSA, ok, `{"value":"` + encoded + `"}`, true},
		{opDecryptAES, ok, `{"value":"` + encoded + `"}`, true},
		{opDecryptRSA, ok, `{"value":"` + encoded + `"}`, true},
		{opDecryptRSA, ok, `{"value":""}`, true},
		{opDecryptRSA, ok, `{"value":10}`, true},
		{opSign, ok, v.signReply, true},
		{opNewSigner, ok, v.keyReply(f), true},
		{opBindsAAD, ok, keyBundle("/keys/k/1", "oct", 256), true},
		{opListVersions, ok, `{"value":[{"kid":"` + testVaultURL + `/keys/k/1","attributes":{"created":1700000000}}],"nextLink":"` + testVaultURL + `/keys/k/versions?page=2"}`, true},
		{opCreateSigningKey, ok, v.keyReply(f), true},
		{opCreateWithAlgorithm, ok, v.keyReply(f), true},
		{opCreateKeyVersion, ok, v.keyReply(f), true},

		{opEncryptAES, ok, `{"iv":"AAAA","tag":"` + tag + `","value":"` + encoded + `"}`, false},
		{opEncryptAES, ok, `{"iv":"` + iv + `","tag":"` + tag + `"}`, false},
		{opEncryptRSA, ok, `{"value":""}`, false},
		{opEncryptRSA, badRequest, `{"error":{"code":"BadParameter","message":"` + canary + `"}}`, false},
		{opEncryptRSA | opPlain, ok, ``, false},
		{opDecryptAES, ok, `{"value":""}`, false},
		{opDecryptRSA, ok, `{}`, false},
		{opDecryptRSA, ok, `{"value":"` + canary + `"}`, false},
		{opDecryptRSA, unavailable, canary, false},
		{opSign, ok, `{"value":"` + encoded + `"}`, false},
		{opSign, ok, `{"value":"` + strings.Repeat("A", 86) + `"}`, false}, // 64 zero bytes
		{opNewSigner, ok, `{"key":{"kty":"EC","crv":"P-256","x":"` + encoded + `","y":"` + encoded + `"}}`, false},
		{opBindsAAD, ok, keyBundle("/keys/other/1", "oct", 256), false},
		{opBindsAAD, forbidden, `{"error":{"code":"Forbidden","message":"` + canary + `"}}`, false},
		{opListVersions, ok, `{"value":[null]}`, false},
		{opCreateSigningKey, notFound, `{"error":{"code":"KeyNotFound"}}`, false},
		{opCreateKeyVersion, ok, `{"key":{}}`, false},
	} {
		if err := v.run(f, seed.op, seed.status, []byte(seed.body)); (err == nil) != seed.success {
			f.Fatalf("seed %d %q: error %v, want success %t", seed.op, seed.body, err, seed.success)
		}
		f.Add(seed.op, seed.status, []byte(seed.body))
	}

	f.Fuzz(func(t *testing.T, op uint8, status uint16, body []byte) {
		if len(body) > maxFuzzInput {
			t.Skip("too large")
		}
		_ = v.run(t, op, status, body)
	})
}
