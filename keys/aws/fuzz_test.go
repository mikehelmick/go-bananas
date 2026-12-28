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

package aws

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const (
	// canary stands for a secret. It is the plaintext and is in every reply, and
	// must not reach an error. It is not valid base64.
	canary = "CANARY!c4f1d0!plaintext"

	// maxFuzzInput is the largest input the target tries.
	maxFuzzInput = 64 << 10
)

// The operations of FuzzAWSReply. Each input names one, and the reply answers
// that operation's request.
const (
	opEncrypt = iota
	opDecrypt
	opSignECDSA
	opSignMLDSA
	opNewSigner
	opCount

	// opPlain, added to an operation, sends the body without adding the canary.
	opPlain = 0x80
)

// kmsReply is the reply to one KMS operation.
type kmsReply struct {
	status int
	body   string
}

// replyKMS is a KMS endpoint that answers one operation with a fuzzed reply, and
// the others with valid ones.
type replyKMS struct {
	*KMS
	digest       [sha256.Size]byte
	ecdsa, mldsa crypto.Signer // open signers for the fixed keys

	replies  map[string]kmsReply
	requests int
}

// The fixed message that signers sign: ECDSA signs its digest.
var fuzzMessage = []byte("message")

// jsonReply returns a reply with status 200.
func jsonReply(tb testing.TB, fields map[string]any) kmsReply {
	tb.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		tb.Fatal(err)
	}
	return kmsReply{http.StatusOK, string(b)}
}

// newReplyKMS returns the endpoint and the valid replies to GetPublicKey and
// Sign, for ECDSA and then ML-DSA.
func newReplyKMS(tb testing.TB) (k *replyKMS, public, signature [2]kmsReply) {
	tb.Helper()

	k = &replyKMS{digest: sha256.Sum256(fuzzMessage), replies: make(map[string]kmsReply)}
	k.KMS = replyingKMS(func(operation string) (int, string) {
		k.requests++
		r := k.replies[operation]
		return r.status, r.body
	})

	// The keys are fixed, and nil readers make the signatures deterministic, so
	// that seeds are valid in every fuzz worker process.
	ecKey, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		tb.Fatal(err)
	}
	mlKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		tb.Fatal(err)
	}
	for i, key := range []struct {
		private   crypto.Signer
		spec, alg string
		signed    []byte
		opts      crypto.SignerOpts
	}{
		{ecKey, "ECC_NIST_P256", "ECDSA_SHA_256", k.digest[:], crypto.SHA256},
		{mlKey, "ML_DSA_44", "ML_DSA_SHAKE_256", fuzzMessage, crypto.Hash(0)},
	} {
		sig, err := key.private.Sign(nil, key.signed, key.opts)
		if err != nil {
			tb.Fatal(err)
		}
		signature[i] = jsonReply(tb, map[string]any{"KeyId": testKeyARN, "Signature": sig, "SigningAlgorithm": key.alg})
		public[i] = jsonReply(tb, map[string]any{
			"KeyId": testKeyARN, "KeySpec": key.spec, "KeyUsage": "SIGN_VERIFY",
			"PublicKey": marshalPublicKey(tb, key.private.Public()), "SigningAlgorithms": []string{key.alg},
		})
	}

	open := func(reply kmsReply) crypto.Signer {
		k.replies["GetPublicKey"] = reply
		s, err := k.NewSigner(tb.Context(), testKeyARN)
		if err != nil {
			tb.Fatal(err)
		}
		return s
	}
	k.ecdsa, k.mldsa = open(public[0]), open(public[1])
	return k, public, signature
}

// checkSign signs with s and fails unless the result is an error or a signature
// by the key that s advertises.
func (k *replyKMS) checkSign(tb testing.TB, s crypto.Signer) error {
	tb.Helper()

	var sig []byte
	var err error
	valid := false
	switch pub := s.Public().(type) {
	case *ecdsa.PublicKey:
		if sig, err = s.Sign(nil, k.digest[:], crypto.SHA256); err == nil {
			valid = ecdsa.VerifyASN1(pub, k.digest[:], sig)
		}
	case *mldsa.PublicKey:
		if sig, err = s.Sign(nil, fuzzMessage, crypto.Hash(0)); err == nil {
			valid = mldsa.Verify(pub, fuzzMessage, sig, nil) == nil
		}
	default:
		// The provider does not verify RSA signatures.
		return nil
	}
	if err != nil && sig != nil {
		tb.Fatalf("Sign returned a signature with the error %v", err)
	}
	if err == nil && !valid {
		tb.Fatalf("Sign returned %x, which does not verify", sig)
	}
	return err
}

// run performs op against a reply and checks the rules. signature holds the
// valid replies to Sign. It returns the operation's error.
func (k *replyKMS) run(tb testing.TB, signature [2]kmsReply, op uint8, status uint16, body []byte) error {
	tb.Helper()
	ctx := tb.Context()
	reply := kmsReply{100 + int(status)%500, string(body)}
	if op&opPlain == 0 {
		reply.body = withCanary(reply.body)
	}
	clear(k.replies)
	k.requests = 0

	var err error
	switch op &^ opPlain % opCount {
	case opEncrypt:
		k.replies["Encrypt"] = reply
		var got []byte
		got, err = k.Encrypt(ctx, testKeyARN, []byte(canary), nil)
		if (err == nil) != (len(got) > 0) {
			tb.Fatalf("Encrypt = %q, %v", got, err)
		}
	case opDecrypt:
		k.replies["Decrypt"] = reply
		var got []byte
		got, err = k.Decrypt(ctx, testKeyARN, []byte("c"), nil)
		if err != nil && got != nil {
			tb.Fatalf("Decrypt returned a plaintext with the error %v", err)
		}
		if err == nil {
			field, ok := replyFields(reply.body)["Plaintext"].(string)
			if want, derr := base64.StdEncoding.DecodeString(field); !ok || derr != nil || !bytes.Equal(got, want) {
				tb.Fatalf("Decrypt = %q, but the plaintext field is %q (present: %t)", got, field, ok)
			}
		}
	case opSignECDSA:
		k.replies["Sign"] = reply
		err = k.checkSign(tb, k.ecdsa)
	case opSignMLDSA:
		k.replies["Sign"] = reply
		err = k.checkSign(tb, k.mldsa)
	case opNewSigner:
		k.replies["GetPublicKey"] = reply
		var s crypto.Signer
		if s, err = k.NewSigner(ctx, testKeyARN); err == nil {
			// The key came from the reply, but the signatures are by the real ones.
			for _, r := range signature {
				k.replies["Sign"] = r
				_ = k.checkSign(tb, s)
			}
		}
	}

	if k.requests == 0 {
		tb.Fatal("no request reached the fake KMS")
	}
	if err != nil && hasCanary(err.Error()) && !canaryInMetadata(reply.body) {
		tb.Fatalf("error has the canary: %v", err)
	}
	return err
}

// replyFields returns the fields of a reply.
func replyFields(body string) map[string]any {
	var fields map[string]any
	_ = json.NewDecoder(strings.NewReader(body)).Decode(&fields)
	return fields
}

// canaryInMetadata reports whether the canary is in a field that errors quote on
// purpose: the code and message of an error reply, which AWS writes for the
// caller, and what identifies a key.
func canaryInMetadata(body string) bool {
	for name, value := range replyFields(body) {
		quoted := slices.Contains([]string{"__type", "code", "message", "keyid", "keyspec", "keyusage"}, strings.ToLower(name))
		if s, ok := value.(string); ok && quoted && hasCanary(s) {
			return true
		}
	}
	return false
}

func hasCanary(s string) bool {
	return strings.Contains(s, canary) || strings.Contains(s, base64.StdEncoding.EncodeToString([]byte(canary)))
}

// withCanary adds the canary to body: as a field if it looks like an object, or
// else at the end.
func withCanary(body string) string {
	rest, ok := strings.CutPrefix(body, "{")
	if !ok {
		return body + canary
	}
	field := `{"Extra":"` + canary + `"`
	if !strings.HasPrefix(strings.TrimSpace(rest), "}") {
		field += ","
	}
	return field + rest
}

// FuzzAWSReply checks each operation against any reply: it must not panic,
// report success without a result, return an ECDSA or ML-DSA signature that does
// not verify, or put the reply or the plaintext in an error. The code and
// message of an error reply are the exception: they say what to fix.
func FuzzAWSReply(f *testing.F) {
	k, public, signature := newReplyKMS(f)
	encoded := base64.StdEncoding.EncodeToString([]byte(canary))
	p384, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), bytes.Repeat([]byte{7}, 48))
	if err != nil {
		f.Fatal(err)
	}
	p384DER, err := x509.MarshalPKIXPublicKey(p384.Public())
	if err != nil {
		f.Fatal(err)
	}

	// Status 200 is input 100, and so on.
	const ok, badRequest, unavailable = 100, 300, 403
	for _, seed := range []struct {
		op      uint8
		status  uint16
		body    string
		success bool
	}{
		{opEncrypt, ok, `{"CiphertextBlob":"` + encoded + `"}`, true},
		{opDecrypt, ok, `{"Plaintext":"` + encoded + `"}`, true},
		{opDecrypt, ok, `{"Plaintext":""}`, true},
		{opSignECDSA, ok, signature[0].body, true},
		{opSignMLDSA, ok, signature[1].body, true},
		{opNewSigner, ok, public[0].body, true},
		{opNewSigner, ok, public[1].body, true},
		{opNewSigner, ok, jsonReply(f, map[string]any{
			"KeyId": testKeyARN, "KeySpec": "ECC_NIST_P384", "KeyUsage": "SIGN_VERIFY",
			"PublicKey": p384DER, "SigningAlgorithms": []string{"ECDSA_SHA_256"},
		}).body, true},

		{opEncrypt | opPlain, ok, ``, false},
		{opEncrypt, ok, `{"CiphertextBlob":""}`, false},
		{opEncrypt, badRequest, `{"__type":"DisabledException","message":"key is disabled","Plaintext":"` + canary + `"}`, false},
		{opEncrypt, unavailable, canary, false},
		{opDecrypt | opPlain, ok, `{}`, false},
		{opDecrypt, ok, `{"Plaintext":null}`, false},
		{opDecrypt, ok, `{"Plaintext":"` + canary + `"}`, false},
		{opDecrypt, ok, `{"Plaintext":{"x":"` + canary + `"}}`, false},
		{opSignECDSA, ok, signature[1].body, false},
		{opSignMLDSA, ok, signature[0].body, false},
		{opSignECDSA, ok, `{"Signature":"` + encoded + `"}`, false},
		{opNewSigner, ok, strings.Replace(public[0].body, "KeyId", "NoKeyId", 1), false},
		{opNewSigner, ok, `{"KeyId":"` + testKeyARN + `","KeyUsage":"SIGN_VERIFY","PublicKey":"` + encoded + `"}`, false},
	} {
		if err := k.run(f, signature, seed.op, seed.status, []byte(seed.body)); (err == nil) != seed.success {
			f.Fatalf("seed %d %q: error %v, want success %t", seed.op, seed.body, err, seed.success)
		}
		f.Add(seed.op, seed.status, []byte(seed.body))
	}

	f.Fuzz(func(t *testing.T, op uint8, status uint16, body []byte) {
		if len(body) > maxFuzzInput {
			t.Skip("too large")
		}
		_ = k.run(t, signature, op, status, body)
	})
}
