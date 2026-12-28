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

package gcp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/mikehelmick/go-bananas/keys"
	grpccodes "google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	// canary stands for a secret. It is the plaintext and is in every reply, and
	// must not reach an error.
	canary = "CANARY!c4f1d0!plaintext"

	// maxFuzzInput is the largest input the target tries.
	maxFuzzInput = 64 << 10

	fuzzVersion = testRing + "/cryptoKeys/k/cryptoKeyVersions/1"
)

// The operations of FuzzGCPReply. Each input names one, and the reply answers
// that operation's first kind of request.
const (
	opEncrypt = iota
	opDecrypt
	opSignECDSA
	opSignMLDSA
	opNewSigner
	opListVersions
	opCreateSigningKey
	opCreateExistingKey
	opCreateKeyVersion
	opDestroyKeyVersion
	opCount
)

// The fixed message that signers sign: ECDSA signs its digest.
var fuzzMessage = []byte("message")

// replyKMS is a Cloud KMS that answers one kind of request with a fuzzed reply,
// and the others with valid ones.
type replyKMS struct {
	*GoogleCloudKMS
	digest       [sha256.Size]byte
	ecdsa, mldsa crypto.Signer // open signers for the fixed keys

	reply    func(req, resp proto.Message) error
	requests int
}

// validReplies holds valid replies for the fixed keys: ECDSA, then ML-DSA.
type validReplies struct {
	public [2]*kmspb.PublicKey
	sign   [2]*kmspb.AsymmetricSignResponse
}

func newReplyKMS(tb testing.TB) (*replyKMS, *validReplies) {
	tb.Helper()

	k := &replyKMS{digest: sha256.Sum256(fuzzMessage)}
	k.GoogleCloudKMS = replyingKMS(tb, func(req, resp proto.Message) error {
		k.requests++
		return k.reply(req, resp)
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
	der, err := x509.MarshalPKIXPublicKey(ecKey.Public())
	if err != nil {
		tb.Fatal(err)
	}
	ecSig, err := ecKey.Sign(nil, k.digest[:], crypto.SHA256)
	if err != nil {
		tb.Fatal(err)
	}
	mlSig, err := mlKey.Sign(nil, fuzzMessage, crypto.Hash(0))
	if err != nil {
		tb.Fatal(err)
	}
	mlPublic := mlKey.PublicKey().Bytes()
	valid := &validReplies{
		public: [2]*kmspb.PublicKey{
			{
				Name: fuzzVersion, Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
				Pem: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
			},
			{
				Name: fuzzVersion, Algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU,
				PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
				PublicKey:       &kmspb.ChecksummedData{Data: mlPublic, Crc32CChecksum: testCRC(mlPublic)},
			},
		},
		sign: [2]*kmspb.AsymmetricSignResponse{
			{Name: fuzzVersion, Signature: ecSig, SignatureCrc32C: testCRC(ecSig)},
			{Name: fuzzVersion, Signature: mlSig, SignatureCrc32C: testCRC(mlSig), VerifiedDigestCrc32C: true},
		},
	}

	open := func(public proto.Message) crypto.Signer {
		k.reply = func(_, resp proto.Message) error { proto.Merge(resp, public); return nil }
		s, err := k.NewSigner(tb.Context(), fuzzVersion)
		if err != nil {
			tb.Fatal(err)
		}
		return s
	}
	k.ecdsa, k.mldsa = open(valid.public[0]), open(valid.public[1])
	return k, valid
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

// run performs op against a reply and checks the rules. It returns the
// operation's error.
func (k *replyKMS) run(tb testing.TB, valid *validReplies, op uint8, status uint16, body []byte) error {
	tb.Helper()
	ctx := tb.Context()

	// The canary goes in a field that the client does not know.
	body = protowire.AppendTag(bytes.Clone(body), 15000, protowire.BytesType)
	body = protowire.AppendString(body, canary)
	fuzzed := func(resp proto.Message) error {
		// Cloud KMS writes the message of a status for the caller, so errors have it.
		if code := grpccodes.Code(status % 17); code != grpccodes.OK {
			return grpcstatus.Error(code, "from KMS")
		}
		if err := proto.Unmarshal(body, resp); err != nil {
			return grpcstatus.Error(grpccodes.Internal, "failed to unmarshal the received message")
		}
		return nil
	}
	k.requests = 0
	k.reply = func(_, resp proto.Message) error { return fuzzed(resp) }

	var err error
	switch op % opCount {
	case opEncrypt:
		var got []byte
		got, err = k.Encrypt(ctx, "k", []byte(canary), nil)
		if (err == nil) != (len(got) > 0) {
			tb.Fatalf("Encrypt = %q, %v", got, err)
		}
	case opDecrypt:
		var got []byte
		got, err = k.Decrypt(ctx, "k", []byte("c"), nil)
		if err != nil && got != nil {
			tb.Fatalf("Decrypt returned a plaintext with the error %v", err)
		}
		// A proto3 reply without the field is the same as one with an empty
		// plaintext, which Cloud KMS can encrypt. Only the checksum tells them apart.
		var want kmspb.DecryptResponse
		if uerr := proto.Unmarshal(body, &want); err == nil && (uerr != nil || !bytes.Equal(got, want.GetPlaintext())) {
			tb.Fatalf("Decrypt = %q, but the field is %q (%v)", got, want.GetPlaintext(), uerr)
		}
		crc := want.GetPlaintextCrc32C()
		if err == nil && (crc == nil && len(got) == 0 || crc != nil && crc.GetValue() != testCRC(got).GetValue()) {
			tb.Fatalf("Decrypt = %q with checksum %v", got, crc)
		}
	case opSignECDSA:
		err = k.checkSign(tb, k.ecdsa)
		_ = k.checkSign(tb, k.ecdsa.(*ecdsaSigner).WithContext(ctx))
	case opSignMLDSA:
		err = k.checkSign(tb, k.mldsa)
	case opNewSigner:
		var s crypto.Signer
		if s, err = k.NewSigner(ctx, fuzzVersion); err == nil {
			// The key came from the reply, but the signatures are by the real ones.
			for _, sign := range valid.sign {
				k.reply = func(_, resp proto.Message) error { proto.Merge(resp, sign); return nil }
				_ = k.checkSign(tb, s)
			}
		}
	case opListVersions:
		first := true
		k.reply = func(_, resp proto.Message) error {
			if !first {
				return nil // The last page, so that a page token does not repeat forever.
			}
			first = false
			return fuzzed(resp)
		}
		_, err = k.SigningKeyVersions(ctx, testRing+"/cryptoKeys/k")
	case opCreateSigningKey:
		_, err = k.CreateSigningKey(ctx, testRing, "k")
	case opCreateExistingKey:
		k.reply = func(req, resp proto.Message) error {
			if _, ok := req.(*kmspb.CreateCryptoKeyRequest); ok {
				return grpcstatus.Error(grpccodes.AlreadyExists, "already exists")
			}
			return fuzzed(resp)
		}
		if _, err = k.CreateSigningKeyWithAlgorithm(ctx, testRing, "k", keys.MLDSA65); err == nil {
			var key kmspb.CryptoKey
			if uerr := proto.Unmarshal(body, &key); uerr != nil || key.GetVersionTemplate().GetAlgorithm() != kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU {
				tb.Fatalf("CreateSigningKeyWithAlgorithm accepted an existing key with %s (%v)", key.GetVersionTemplate().GetAlgorithm(), uerr)
			}
		}
	case opCreateKeyVersion:
		k.reply = func(req, resp proto.Message) error {
			if _, ok := req.(*kmspb.GetCryptoKeyVersionRequest); ok {
				// Any other state makes the provider wait and ask again.
				proto.Merge(resp, &kmspb.CryptoKeyVersion{State: kmspb.CryptoKeyVersion_ENABLED})
				return nil
			}
			return fuzzed(resp)
		}
		_, err = k.CreateKeyVersion(ctx, testRing+"/cryptoKeys/k")
	case opDestroyKeyVersion:
		err = k.DestroyKeyVersion(ctx, fuzzVersion)
	}

	if k.requests == 0 {
		tb.Fatal("no request reached the fake KMS")
	}
	if err != nil && (strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), base64.StdEncoding.EncodeToString([]byte(canary)))) {
		tb.Fatalf("error has the canary: %v", err)
	}
	return err
}

// FuzzGCPReply checks each operation against any reply: it must not panic,
// encrypt to an empty ciphertext, return an ECDSA or ML-DSA signature that does
// not verify, or put the reply or the plaintext in an error.
func FuzzGCPReply(f *testing.F) {
	k, valid := newReplyKMS(f)
	badCRC := proto.CloneOf(valid.sign[1])
	badCRC.SignatureCrc32C.Value++
	badSignature := proto.CloneOf(valid.sign[1])
	badSignature.Signature[0] ^= 1
	badSignature.SignatureCrc32C = testCRC(badSignature.Signature)

	for _, seed := range []struct {
		op      uint8
		code    grpccodes.Code
		reply   proto.Message
		success bool
	}{
		{opEncrypt, grpccodes.OK, &kmspb.EncryptResponse{Name: "k", Ciphertext: []byte("c")}, true},
		{opDecrypt, grpccodes.OK, &kmspb.DecryptResponse{Plaintext: []byte(canary)}, true},
		{opDecrypt, grpccodes.OK, &kmspb.DecryptResponse{Plaintext: []byte(canary), PlaintextCrc32C: testCRC([]byte(canary))}, true},
		{opDecrypt, grpccodes.OK, &kmspb.DecryptResponse{PlaintextCrc32C: testCRC(nil)}, true},
		{opSignECDSA, grpccodes.OK, valid.sign[0], true},
		{opSignMLDSA, grpccodes.OK, valid.sign[1], true},
		{opNewSigner, grpccodes.OK, valid.public[0], true},
		{opNewSigner, grpccodes.OK, valid.public[1], true},
		{opListVersions, grpccodes.OK, &kmspb.ListCryptoKeyVersionsResponse{
			CryptoKeyVersions: []*kmspb.CryptoKeyVersion{{Name: fuzzVersion}}, NextPageToken: "next",
		}, true},
		{opCreateSigningKey, grpccodes.OK, &kmspb.CryptoKey{Name: "k"}, true},
		{opCreateExistingKey, grpccodes.OK, &kmspb.CryptoKey{
			Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU},
		}, true},
		{opCreateKeyVersion, grpccodes.OK, &kmspb.CryptoKeyVersion{Name: fuzzVersion}, true},
		{opDestroyKeyVersion, grpccodes.OK, &kmspb.CryptoKeyVersion{Name: fuzzVersion}, true},

		{opEncrypt, grpccodes.OK, &kmspb.EncryptResponse{Name: "k"}, false},
		{opEncrypt, grpccodes.Unavailable, &kmspb.EncryptResponse{}, false},
		{opDecrypt, grpccodes.OK, &kmspb.DecryptResponse{}, false},
		{opDecrypt, grpccodes.OK, &kmspb.DecryptResponse{PlaintextCrc32C: testCRC([]byte(canary))}, false},
		{opDecrypt, grpccodes.OK, &kmspb.DecryptResponse{Plaintext: []byte(canary), PlaintextCrc32C: testCRC(nil)}, false},
		{opDecrypt, grpccodes.InvalidArgument, &kmspb.DecryptResponse{Plaintext: []byte(canary)}, false},
		{opSignECDSA, grpccodes.OK, valid.sign[1], false},
		{opSignECDSA, grpccodes.OK, &kmspb.AsymmetricSignResponse{Signature: []byte(canary)}, false},
		{opSignMLDSA, grpccodes.OK, valid.sign[0], false},
		{opSignMLDSA, grpccodes.OK, badCRC, false},
		{opSignMLDSA, grpccodes.OK, badSignature, false},
		{opNewSigner, grpccodes.OK, &kmspb.PublicKey{Name: fuzzVersion, Pem: canary, Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256}, false},
		{opNewSigner, grpccodes.Unimplemented, &kmspb.PublicKey{}, false},
		{opListVersions, grpccodes.PermissionDenied, &kmspb.ListCryptoKeyVersionsResponse{}, false},
		{opCreateExistingKey, grpccodes.OK, &kmspb.CryptoKey{Name: canary}, false},
	} {
		body, err := proto.Marshal(seed.reply)
		if err != nil {
			f.Fatal(err)
		}
		if err := k.run(f, valid, seed.op, uint16(seed.code), body); (err == nil) != seed.success {
			f.Fatalf("seed %d %v: error %v, want success %t", seed.op, seed.reply, err, seed.success)
		}
		f.Add(seed.op, uint16(seed.code), body)
	}

	f.Fuzz(func(t *testing.T, op uint8, status uint16, body []byte) {
		if len(body) > maxFuzzInput {
			t.Skip("too large")
		}
		_ = k.run(t, valid, op, status, body)
	})
}
