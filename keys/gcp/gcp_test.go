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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"hash/crc32"
	"net"
	"strings"
	"sync"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/mikehelmick/go-bananas/keys"
	"github.com/sethvargo/go-gcpkms/pkg/gcpkms"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	grpccodes "google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const testRing = "projects/p/locations/l/keyRings/r"

var mldsaCases = []struct {
	alg    keys.Algorithm
	kmsAlg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
	params mldsa.Parameters
}{
	{keys.MLDSA44, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU, mldsa.MLDSA44()},
	{keys.MLDSA65, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU, mldsa.MLDSA65()},
	{keys.MLDSA87, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU, mldsa.MLDSA87()},
}

func testCRC(b []byte) *wrapperspb.Int64Value {
	return wrapperspb.Int64(int64(crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli))))
}

// fakeKMS is an in-process Cloud KMS that signs with real keys. It follows the
// documented rules for GetPublicKey: without a format, a PQC key is an error and
// any other key is returned in pem; NIST_PQC works only for PQC keys. The status
// code of the first error is not documented, so pqcFormatCode varies it.
type fakeKMS struct {
	kmspb.UnimplementedKeyManagementServiceServer

	pqcFormatCode grpccodes.Code
	getKeyErr     error
	publicKeyErr  error
	editPublicKey func(*kmspb.PublicKey)
	editSign      func(*kmspb.AsymmetricSignResponse)

	mu       sync.Mutex
	requests []proto.Message
	keys     map[string]*kmspb.CryptoKey
	versions map[string]*fakeVersion
}

type fakeVersion struct {
	alg    kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
	signer crypto.Signer
}

func (f *fakeKMS) record(m proto.Message) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, m)
}

// calls returns the requests received so far and forgets them.
func (f *fakeKMS) calls() []proto.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.requests
	f.requests = nil
	return r
}

func newFakeSigner(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) (crypto.Signer, error) {
	switch alg { //nolint:exhaustive // only the algorithms the tests use
	case kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU:
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, grpcstatus.Errorf(grpccodes.InvalidArgument, "fake: algorithm %s", alg)
	}
}

func (f *fakeKMS) CreateCryptoKey(_ context.Context, req *kmspb.CreateCryptoKeyRequest) (*kmspb.CryptoKey, error) {
	f.record(req)
	tmpl := req.GetCryptoKey().GetVersionTemplate()
	signer, err := newFakeSigner(tmpl.GetAlgorithm())
	if err != nil {
		return nil, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	name := req.GetParent() + "/cryptoKeys/" + req.GetCryptoKeyId()
	if _, ok := f.keys[name]; ok {
		return nil, grpcstatus.Error(grpccodes.AlreadyExists, "already exists")
	}
	key := &kmspb.CryptoKey{Name: name, Purpose: req.GetCryptoKey().GetPurpose(), VersionTemplate: tmpl}
	f.keys[name] = key
	f.versions[name+"/cryptoKeyVersions/1"] = &fakeVersion{alg: tmpl.GetAlgorithm(), signer: signer}
	return key, nil
}

func (f *fakeKMS) GetCryptoKey(_ context.Context, req *kmspb.GetCryptoKeyRequest) (*kmspb.CryptoKey, error) {
	f.record(req)
	if f.getKeyErr != nil {
		return nil, f.getKeyErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if key, ok := f.keys[req.GetName()]; ok {
		return key, nil
	}
	return nil, grpcstatus.Error(grpccodes.NotFound, "not found")
}

func (f *fakeKMS) version(name string) (*fakeVersion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.versions[name]; ok {
		return v, nil
	}
	return nil, grpcstatus.Error(grpccodes.NotFound, "not found")
}

func (f *fakeKMS) GetPublicKey(_ context.Context, req *kmspb.GetPublicKeyRequest) (*kmspb.PublicKey, error) {
	f.record(req)
	if f.publicKeyErr != nil {
		return nil, f.publicKeyErr
	}
	v, err := f.version(req.GetName())
	if err != nil {
		return nil, err
	}

	pk := &kmspb.PublicKey{
		Name:            req.GetName(),
		Algorithm:       v.alg,
		ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE,
		PublicKeyFormat: req.GetPublicKeyFormat(),
	}
	pub, isMLDSA := v.signer.Public().(*mldsa.PublicKey)
	switch format := req.GetPublicKeyFormat(); {
	case isMLDSA && format == kmspb.PublicKey_NIST_PQC:
		pk.PublicKey = &kmspb.ChecksummedData{Data: pub.Bytes(), Crc32CChecksum: testCRC(pub.Bytes())}
	case !isMLDSA && format == kmspb.PublicKey_PUBLIC_KEY_FORMAT_UNSPECIFIED:
		der, err := x509.MarshalPKIXPublicKey(v.signer.Public())
		if err != nil {
			return nil, err
		}
		pk.Pem = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		pk.PemCrc32C = testCRC([]byte(pk.Pem))
	default:
		return nil, grpcstatus.Errorf(f.pqcFormatCode, "public key format %s", format)
	}
	if f.editPublicKey != nil {
		f.editPublicKey(pk)
	}
	return pk, nil
}

func (f *fakeKMS) AsymmetricSign(_ context.Context, req *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
	f.record(req)
	v, err := f.version(req.GetName())
	if err != nil {
		return nil, err
	}

	in, opts := req.GetDigest().GetSha256(), crypto.SignerOpts(crypto.SHA256)
	if _, ok := v.signer.(*mldsa.PrivateKey); ok {
		in, opts = req.GetDigest().GetExternalMu(), crypto.MLDSAMu
	}
	if c := req.GetDigestCrc32C(); c != nil && c.GetValue() != testCRC(in).GetValue() {
		return nil, grpcstatus.Error(grpccodes.InvalidArgument, "digest checksum mismatch")
	}
	sig, err := v.signer.Sign(rand.Reader, in, opts)
	if err != nil {
		return nil, grpcstatus.Errorf(grpccodes.InvalidArgument, "sign: %v", err)
	}
	resp := &kmspb.AsymmetricSignResponse{
		Name:                 req.GetName(),
		Signature:            sig,
		SignatureCrc32C:      testCRC(sig),
		VerifiedDigestCrc32C: req.GetDigestCrc32C() != nil,
	}
	if f.editSign != nil {
		f.editSign(resp)
	}
	return resp, nil
}

// newFake starts f and returns a manager connected to it.
func newFake(t *testing.T, f *fakeKMS) *GoogleCloudKMS {
	t.Helper()
	f.keys = make(map[string]*kmspb.CryptoKey)
	f.versions = make(map[string]*fakeVersion)
	if f.pqcFormatCode == grpccodes.OK {
		f.pqcFormatCode = grpccodes.InvalidArgument
	}

	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	kmspb.RegisterKeyManagementServiceServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	client, err := kms.NewKeyManagementClient(t.Context(), option.WithGRPCConn(conn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return &GoogleCloudKMS{client: client}
}

// mustCreate creates a key and returns the name of its first version.
func mustCreate(t *testing.T, k *GoogleCloudKMS, f *fakeKMS, name string, alg keys.Algorithm) string {
	t.Helper()
	id, err := k.CreateSigningKeyWithAlgorithm(t.Context(), testRing, name, alg)
	if err != nil {
		t.Fatalf("CreateSigningKeyWithAlgorithm(%s): %v", alg, err)
	}
	f.calls()
	return id + "/cryptoKeyVersions/1"
}

func wantCreate(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, level kmspb.ProtectionLevel) *kmspb.CreateCryptoKeyRequest {
	return &kmspb.CreateCryptoKeyRequest{
		Parent:      testRing,
		CryptoKeyId: "k",
		CryptoKey: &kmspb.CryptoKey{
			Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{ProtectionLevel: level, Algorithm: alg},
		},
	}
}

func checkCalls(t *testing.T, f *fakeKMS, want ...proto.Message) {
	t.Helper()
	got := f.calls()
	if len(got) != len(want) {
		t.Fatalf("got %d calls %v, want %d", len(got), got, len(want))
	}
	for i := range got {
		if !proto.Equal(got[i], want[i]) {
			t.Errorf("call %d = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestCreateSigningKeyWithAlgorithm(t *testing.T) {
	t.Parallel()

	cases := map[keys.Algorithm]kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm{
		keys.ECDSAP256: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
	}
	for _, tc := range mldsaCases {
		cases[tc.alg] = tc.kmsAlg
	}

	for alg, kmsAlg := range cases {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			f := &fakeKMS{}
			k := newFake(t, f)

			id, err := k.CreateSigningKeyWithAlgorithm(t.Context(), testRing, "k", alg)
			if err != nil {
				t.Fatal(err)
			}
			if want := testRing + "/cryptoKeys/k"; id != want {
				t.Errorf("id = %q, want %q", id, want)
			}
			checkCalls(t, f, wantCreate(kmsAlg, kmspb.ProtectionLevel_SOFTWARE))

			// Creating it again returns the same id.
			again, err := k.CreateSigningKeyWithAlgorithm(t.Context(), testRing, "k", alg)
			if err != nil || again != id {
				t.Errorf("second create = %q, %v; want %q", again, err, id)
			}
		})
	}
}

func TestCreateSigningKeyWithAlgorithm_HSM(t *testing.T) {
	t.Parallel()
	f := &fakeKMS{}
	k := newFake(t, f)
	k.useHSM = true

	for _, tc := range mldsaCases {
		id, err := k.CreateSigningKeyWithAlgorithm(t.Context(), testRing, "k", tc.alg)
		if !errors.Is(err, keys.ErrProtectionLevelUnavailable) || id != "" {
			t.Errorf("%s = %q, %v; want ErrProtectionLevelUnavailable", tc.alg, id, err)
		}
	}
	checkCalls(t, f)

	if _, err := k.CreateSigningKeyWithAlgorithm(t.Context(), testRing, "k", keys.ECDSAP256); err != nil {
		t.Fatal(err)
	}
	checkCalls(t, f, wantCreate(kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, kmspb.ProtectionLevel_HSM))
}

func TestCreateSigningKeyWithAlgorithm_Unsupported(t *testing.T) {
	t.Parallel()
	f := &fakeKMS{}
	k := newFake(t, f)

	for _, alg := range []keys.Algorithm{"", "RSA", "ml_dsa_65"} {
		if _, err := k.CreateSigningKeyWithAlgorithm(t.Context(), testRing, "k", alg); !errors.Is(err, keys.ErrUnsupportedAlgorithm) {
			t.Errorf("%q: %v, want ErrUnsupportedAlgorithm", alg, err)
		}
	}
	checkCalls(t, f)
}

func TestCreateSigningKeyWithAlgorithm_Existing(t *testing.T) {
	t.Parallel()

	sign := kmspb.CryptoKey_ASYMMETRIC_SIGN
	cases := []struct {
		name    string
		purpose kmspb.CryptoKey_CryptoKeyPurpose
		have    kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		alg     keys.Algorithm
	}{
		{"ecdsa as mldsa", sign, kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, keys.MLDSA65},
		{"mldsa as ecdsa", sign, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU, keys.ECDSAP256},
		{"other parameter set", sign, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU, keys.MLDSA65},
		{"not external mu", sign, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65, keys.MLDSA65},
		{"other curve", sign, kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384, keys.ECDSAP256},
		{"encryption key", kmspb.CryptoKey_ENCRYPT_DECRYPT, kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION, keys.MLDSA65},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeKMS{}
			k := newFake(t, f)
			name := testRing + "/cryptoKeys/k"
			f.keys[name] = &kmspb.CryptoKey{
				Name: name, Purpose: tc.purpose,
				VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: tc.have},
			}

			id, err := k.CreateSigningKeyWithAlgorithm(t.Context(), testRing, "k", tc.alg)
			if err == nil || id != "" || !strings.Contains(err.Error(), tc.have.String()) {
				t.Errorf("got %q, %v; want an error naming %s", id, err, tc.have)
			}

			// CreateSigningKey returns any existing key, with no extra call.
			f.calls()
			if id, err := k.CreateSigningKey(t.Context(), testRing, "k"); err != nil || id != name {
				t.Errorf("CreateSigningKey = %q, %v; want %q", id, err, name)
			}
			checkCalls(t, f, wantCreate(kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, kmspb.ProtectionLevel_SOFTWARE))
		})
	}
}

func TestCreateSigningKeyWithAlgorithm_ExistingUnreadable(t *testing.T) {
	t.Parallel()
	f := &fakeKMS{getKeyErr: grpcstatus.Error(grpccodes.PermissionDenied, "denied")}
	k := newFake(t, f)
	mustCreate(t, k, f, "k", keys.MLDSA65)

	id, err := k.CreateSigningKeyWithAlgorithm(t.Context(), testRing, "k", keys.MLDSA65)
	if grpcstatus.Code(err) != grpccodes.PermissionDenied || id != "" {
		t.Errorf("got %q, %v; want PermissionDenied", id, err)
	}
}

func TestCreateSigningKey_RequestUnchanged(t *testing.T) {
	t.Parallel()
	for _, hsm := range []bool{false, true} {
		f := &fakeKMS{}
		k := newFake(t, f)
		k.useHSM = hsm
		if _, err := k.CreateSigningKey(t.Context(), testRing, "k"); err != nil {
			t.Fatal(err)
		}
		level := kmspb.ProtectionLevel_SOFTWARE
		if hsm {
			level = kmspb.ProtectionLevel_HSM
		}
		checkCalls(t, f, wantCreate(kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, level))
	}
}

func TestMLDSASigner(t *testing.T) {
	t.Parallel()

	for _, tc := range mldsaCases {
		t.Run(string(tc.alg), func(t *testing.T) {
			t.Parallel()
			f := &fakeKMS{}
			k := newFake(t, f)
			version := mustCreate(t, k, f, "k", tc.alg)

			signer, err := k.NewSigner(t.Context(), version)
			if err != nil {
				t.Fatal(err)
			}
			checkCalls(t, f,
				&kmspb.GetPublicKeyRequest{Name: version},
				&kmspb.GetPublicKeyRequest{Name: version, PublicKeyFormat: kmspb.PublicKey_NIST_PQC})
			if !f.versions[version].signer.Public().(*mldsa.PublicKey).Equal(signer.Public()) {
				t.Error("Public is not the key's public key")
			}

			for _, size := range []int{0, 4 << 10, 1 << 20} {
				msg := bytes.Repeat([]byte{'m'}, size)
				sig, err := keys.Sign(signer, msg)
				if err != nil {
					t.Fatalf("%d bytes: %v", size, err)
				}
				if err := keys.Verify(signer.Public(), tc.alg, msg, sig); err != nil {
					t.Errorf("%d bytes: %v", size, err)
				}

				calls := f.calls()
				if len(calls) != 1 {
					t.Fatalf("got %d calls, want 1", len(calls))
				}
				req := calls[0].(*kmspb.AsymmetricSignRequest)
				if req.GetName() != version || len(req.GetDigest().GetExternalMu()) != 64 || req.GetDigestCrc32C() == nil || req.GetData() != nil {
					t.Errorf("sign request = %v", req)
				}
			}
		})
	}
}

func TestMLDSASigner_RejectsOptions(t *testing.T) {
	t.Parallel()
	f := &fakeKMS{}
	k := newFake(t, f)
	signer, err := k.NewSigner(t.Context(), mustCreate(t, k, f, "k", keys.MLDSA65))
	if err != nil {
		t.Fatal(err)
	}
	f.calls()

	digest := sha256.Sum256([]byte("msg"))
	for _, opts := range []crypto.SignerOpts{crypto.SHA256, crypto.MLDSAMu, &mldsa.Options{Context: "c"}} {
		if sig, err := signer.Sign(rand.Reader, digest[:], opts); err == nil || sig != nil {
			t.Errorf("Sign with %v = %d bytes, %v; want an error", opts, len(sig), err)
		}
	}
	checkCalls(t, f)
}

func TestMLDSASigner_BadSignResponse(t *testing.T) {
	t.Parallel()

	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	otherSig, err := other.Sign(nil, []byte("msg"), crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*kmspb.AsymmetricSignResponse){
		"wrong checksum":      func(r *kmspb.AsymmetricSignResponse) { r.SignatureCrc32C.Value++ },
		"no checksum":         func(r *kmspb.AsymmetricSignResponse) { r.SignatureCrc32C = nil },
		"digest not verified": func(r *kmspb.AsymmetricSignResponse) { r.VerifiedDigestCrc32C = false },
		"other version":       func(r *kmspb.AsymmetricSignResponse) { r.Name = strings.TrimSuffix(r.Name, "1") + "2" },
		"no name":             func(r *kmspb.AsymmetricSignResponse) { r.Name = "" },
		"corrupted signature": func(r *kmspb.AsymmetricSignResponse) {
			r.Signature[10] ^= 1
			r.SignatureCrc32C = testCRC(r.Signature)
		},
		"signature by another key": func(r *kmspb.AsymmetricSignResponse) {
			r.Signature, r.SignatureCrc32C = otherSig, testCRC(otherSig)
		},
		"empty signature": func(r *kmspb.AsymmetricSignResponse) { r.Signature, r.SignatureCrc32C = nil, testCRC(nil) },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeKMS{editSign: edit}
			k := newFake(t, f)
			signer, err := k.NewSigner(t.Context(), mustCreate(t, k, f, "k", keys.MLDSA65))
			if err != nil {
				t.Fatal(err)
			}
			if sig, err := signer.Sign(nil, []byte("msg"), nil); err == nil || sig != nil {
				t.Errorf("Sign = %d bytes, %v; want an error", len(sig), err)
			}
		})
	}
}

func TestMLDSASigner_BadPublicKey(t *testing.T) {
	t.Parallel()

	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	set := func(r *kmspb.PublicKey, b []byte) {
		r.PublicKey = &kmspb.ChecksummedData{Data: b, Crc32CChecksum: testCRC(b)}
	}
	cases := map[string]func(*kmspb.PublicKey){
		"wrong checksum": func(r *kmspb.PublicKey) { r.PublicKey.Crc32CChecksum.Value++ },
		"no checksum":    func(r *kmspb.PublicKey) { r.PublicKey.Crc32CChecksum = nil },
		"no key":         func(r *kmspb.PublicKey) { r.PublicKey = nil },
		"other version":  func(r *kmspb.PublicKey) { r.Name = strings.TrimSuffix(r.Name, "1") + "2" },
		"no name":        func(r *kmspb.PublicKey) { r.Name = "" },
		"truncated":      func(r *kmspb.PublicKey) { set(r, r.PublicKey.Data[1:]) },
		"other parameter set": func(r *kmspb.PublicKey) {
			r.Algorithm = kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeKMS{editPublicKey: edit}
			k := newFake(t, f)
			if signer, err := k.NewSigner(t.Context(), mustCreate(t, k, f, "k", keys.MLDSA65)); err == nil || signer != nil {
				t.Errorf("NewSigner = %v, %v; want an error", signer, err)
			}
		})
	}

	// A well-formed key that is not the one KMS signs with fails when signing.
	t.Run("wrong key", func(t *testing.T) {
		t.Parallel()
		f := &fakeKMS{editPublicKey: func(r *kmspb.PublicKey) { set(r, other.PublicKey().Bytes()) }}
		k := newFake(t, f)
		signer, err := k.NewSigner(t.Context(), mustCreate(t, k, f, "k", keys.MLDSA65))
		if err != nil {
			t.Fatal(err)
		}
		if sig, err := keys.Sign(signer, []byte("msg")); err == nil || sig != nil {
			t.Errorf("Sign = %d bytes, %v; want an error", len(sig), err)
		}
	})
}

func TestNewSigner_NotExternalMu(t *testing.T) {
	t.Parallel()
	f := &fakeKMS{}
	k := newFake(t, f)
	alg := kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65
	key, err := newFakeSigner(alg)
	if err != nil {
		t.Fatal(err)
	}
	version := testRing + "/cryptoKeys/k/cryptoKeyVersions/1"
	f.versions[version] = &fakeVersion{alg: alg, signer: key}

	signer, err := k.NewSigner(t.Context(), version)
	if !errors.Is(err, keys.ErrUnsupportedAlgorithm) || signer != nil {
		t.Fatalf("NewSigner = %v, %v; want ErrUnsupportedAlgorithm", signer, err)
	}
	if !strings.Contains(err.Error(), "PQ_SIGN_ML_DSA_65_EXTERNAL_MU") {
		t.Errorf("error does not name the algorithm to use: %v", err)
	}
}

// The status code KMS uses for a PQC key without a format is not documented.
func TestNewSigner_AnyFormatErrorCode(t *testing.T) {
	t.Parallel()
	for _, code := range []grpccodes.Code{
		grpccodes.InvalidArgument, grpccodes.FailedPrecondition, grpccodes.Unimplemented,
		grpccodes.Internal, grpccodes.Unknown, grpccodes.OutOfRange,
	} {
		f := &fakeKMS{pqcFormatCode: code}
		k := newFake(t, f)
		if _, err := k.NewSigner(t.Context(), mustCreate(t, k, f, "k", keys.MLDSA65)); err != nil {
			t.Errorf("%s: %v", code, err)
		}
	}
}

func TestNewSigner_ECDSAUnchanged(t *testing.T) {
	t.Parallel()
	f := &fakeKMS{}
	k := newFake(t, f)
	version := mustCreate(t, k, f, "k", keys.ECDSAP256)

	signer, err := k.NewSigner(t.Context(), version)
	if err != nil {
		t.Fatal(err)
	}
	// The methods of *gcpkms.Signer are still there.
	if _, ok := signer.(interface {
		DigestAlgorithm() crypto.Hash
		WithContext(ctx context.Context) *gcpkms.Signer
	}); !ok {
		t.Errorf("signer %T lacks the methods of *gcpkms.Signer", signer)
	}
	checkCalls(t, f, &kmspb.GetPublicKeyRequest{Name: version})

	digest := sha256.Sum256([]byte("msg"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	checkCalls(t, f, &kmspb.AsymmetricSignRequest{
		Name:   version,
		Digest: &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: digest[:]}},
	})
	if err := keys.Verify(signer.Public(), keys.ECDSAP256, []byte("msg"), sig); err != nil {
		t.Error(err)
	}
}

// Errors are the ones gcpkms returns, and errors that cannot mean "this is a PQC
// key" cost no second call.
func TestNewSigner_ErrorsUnchanged(t *testing.T) {
	t.Parallel()

	version := testRing + "/cryptoKeys/k/cryptoKeyVersions/1"
	cases := []struct {
		name  string
		keyID string
		code  grpccodes.Code
		calls int
	}{
		{"not found", version, grpccodes.NotFound, 1},
		{"permission denied", version, grpccodes.PermissionDenied, 1},
		{"unauthenticated", version, grpccodes.Unauthenticated, 1},
		{"quota", version, grpccodes.ResourceExhausted, 1},
		{"no version", testRing + "/cryptoKeys/k", grpccodes.InvalidArgument, 1},
		{"disabled", version, grpccodes.FailedPrecondition, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeKMS{publicKeyErr: grpcstatus.Error(tc.code, "from KMS")}
			k := newFake(t, f)

			_, want := gcpkms.NewSigner(t.Context(), k.client, tc.keyID)
			f.calls()
			signer, err := k.NewSigner(t.Context(), tc.keyID)
			if err == nil || signer != nil || err.Error() != want.Error() || grpcstatus.Code(err) != tc.code {
				t.Errorf("NewSigner = %v, %v; want %v", signer, err, want)
			}
			if got := len(f.calls()); got != tc.calls {
				t.Errorf("got %d calls, want %d", got, tc.calls)
			}
		})
	}
}

// TestCreateSigningKeyWithAlgorithm_ExistingLevel checks that an existing
// software key is not returned to a caller that asked for HSM keys.
func TestCreateSigningKeyWithAlgorithm_ExistingLevel(t *testing.T) {
	t.Parallel()

	for level, ok := range map[kmspb.ProtectionLevel]bool{
		kmspb.ProtectionLevel_SOFTWARE:          false,
		kmspb.ProtectionLevel_HSM:               true,
		kmspb.ProtectionLevel_HSM_SINGLE_TENANT: true,
	} {
		f := &fakeKMS{}
		k := newFake(t, f)
		k.useHSM = true
		name := testRing + "/cryptoKeys/k"
		f.keys[name] = &kmspb.CryptoKey{
			Name: name, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
				Algorithm: kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, ProtectionLevel: level,
			},
		}
		id, err := k.CreateSigningKeyWithAlgorithm(t.Context(), testRing, "k", keys.ECDSAP256)
		if ok && (err != nil || id != name) {
			t.Errorf("%s: got %q, %v; want %q", level, id, err, name)
		}
		if !ok && !errors.Is(err, keys.ErrProtectionLevelUnavailable) {
			t.Errorf("%s: got %q, %v; want ErrProtectionLevelUnavailable", level, id, err)
		}
	}
}

func TestECDSASigner_BadSignature(t *testing.T) {
	t.Parallel()

	other, err := newFakeSigner(kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("msg"))
	otherSig, err := other.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*kmspb.AsymmetricSignResponse){
		"corrupted":   func(r *kmspb.AsymmetricSignResponse) { r.Signature[len(r.Signature)-1] ^= 1 },
		"empty":       func(r *kmspb.AsymmetricSignResponse) { r.Signature = nil },
		"another key": func(r *kmspb.AsymmetricSignResponse) { r.Signature = otherSig },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := &fakeKMS{editSign: edit}
			k := newFake(t, f)
			signer, err := k.NewSigner(t.Context(), mustCreate(t, k, f, "k", keys.ECDSAP256))
			if err != nil {
				t.Fatal(err)
			}
			sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
			if err == nil || sig != nil || !strings.Contains(err.Error(), "does not verify") {
				t.Errorf("Sign = %x, %v; want a verification failure", sig, err)
			}
		})
	}
}

func TestECDSASigner_WrongDigestLength(t *testing.T) {
	t.Parallel()
	f := &fakeKMS{}
	k := newFake(t, f)
	signer, err := k.NewSigner(t.Context(), mustCreate(t, k, f, "k", keys.ECDSAP256))
	if err != nil {
		t.Fatal(err)
	}
	f.calls()
	for _, n := range []int{0, 31, 33, 64} {
		if sig, err := signer.Sign(rand.Reader, make([]byte, n), crypto.SHA256); err == nil || sig != nil {
			t.Errorf("Sign of %d bytes = %x, %v; want an error", n, sig, err)
		}
	}
	checkCalls(t, f)
}
