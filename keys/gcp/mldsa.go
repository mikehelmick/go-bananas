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
	"context"
	"crypto"
	"crypto/mldsa"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"regexp"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/mikehelmick/go-bananas/internal/mldsamu"
	"github.com/mikehelmick/go-bananas/keys"
	grpccodes "google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// keyVersionName matches the full resource name of one key version.
var keyVersionName = regexp.MustCompile(`^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+/cryptoKeyVersions/[^/]+$`)

var crc32c = crc32.MakeTable(crc32.Castagnoli)

// kmsAlgorithm returns the Cloud KMS algorithm for new keys that use alg.
func kmsAlgorithm(alg keys.Algorithm) (kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, error) {
	switch alg {
	case keys.ECDSAP256:
		return kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256, nil
	case keys.MLDSA44:
		return kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU, nil
	case keys.MLDSA65:
		return kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU, nil
	case keys.MLDSA87:
		return kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU, nil
	default:
		return 0, fmt.Errorf("%w: %q", keys.ErrUnsupportedAlgorithm, alg)
	}
}

// mldsaParameters returns the parameter set of an external-μ algorithm.
func mldsaParameters(alg kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) (mldsa.Parameters, error) {
	switch alg { //nolint:exhaustive // every other algorithm is unsupported
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44_EXTERNAL_MU:
		return mldsa.MLDSA44(), nil
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU:
		return mldsa.MLDSA65(), nil
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87_EXTERNAL_MU:
		return mldsa.MLDSA87(), nil
	case kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_44,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
		kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_87:
		return mldsa.Parameters{}, fmt.Errorf("%w: key uses %s, create it with %s_EXTERNAL_MU", keys.ErrUnsupportedAlgorithm, alg, alg)
	default:
		return mldsa.Parameters{}, fmt.Errorf("%w: key uses %s", keys.ErrUnsupportedAlgorithm, alg)
	}
}

// mldsaSigner signs with one version of a Cloud KMS ML-DSA key. The message
// never leaves the process: only μ is sent.
type mldsaSigner struct {
	client  *kms.KeyManagementClient
	version string
	pub     *mldsa.PublicKey
}

// mayBePQC reports whether err, from fetching the public key of keyID without a
// format, could mean that the key is a post-quantum one. Cloud KMS documents
// that as an error but not its status code, so this rules out the codes that
// mean something else.
func mayBePQC(ctx context.Context, keyID string, err error) bool {
	if ctx.Err() != nil || !keyVersionName.MatchString(keyID) {
		return false
	}
	switch grpcstatus.Code(err) { //nolint:exhaustive // see above
	case grpccodes.Canceled, grpccodes.DeadlineExceeded, grpccodes.NotFound,
		grpccodes.PermissionDenied, grpccodes.ResourceExhausted,
		grpccodes.Unavailable, grpccodes.Unauthenticated:
		return false
	default:
		return true
	}
}

// getPQCPublicKey fetches the public key of a post-quantum key version. It
// fails for any other key.
func getPQCPublicKey(ctx context.Context, client *kms.KeyManagementClient, version string) (*kmspb.PublicKey, error) {
	return client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
		Name:            version,
		PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
	})
}

// newMLDSASigner checks a public key fetched for version and returns its signer.
func newMLDSASigner(client *kms.KeyManagementClient, version string, resp *kmspb.PublicKey) (*mldsaSigner, error) {
	if resp.GetName() != version {
		return nil, errors.New("public key response is for another key version")
	}
	params, err := mldsaParameters(resp.GetAlgorithm())
	if err != nil {
		return nil, err
	}
	data := resp.GetPublicKey().GetData()
	if !validCRC32C(data, resp.GetPublicKey().GetCrc32CChecksum()) {
		return nil, errors.New("public key response is corrupted: checksum mismatch")
	}
	pub, err := mldsa.NewPublicKey(params, data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse %s public key: %w", params, err)
	}
	return &mldsaSigner{client: client, version: version, pub: pub}, nil
}

// Public returns the key version's *mldsa.PublicKey.
func (s *mldsaSigner) Public() crypto.PublicKey { return s.pub }

// Sign signs msg, which is the whole message and not a digest. opts must be nil
// or have a zero hash and no context. The reader is not used.
//
// Like the ECDSA signer, it does not use the context passed to NewSigner, which
// may have ended by now. The client applies its own timeout.
func (s *mldsaSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := mldsamu.CheckOpts(opts); err != nil {
		return nil, err
	}

	mu := mldsamu.Compute(s.pub, msg)
	resp, err := s.client.AsymmetricSign(context.Background(), &kmspb.AsymmetricSignRequest{
		Name:         s.version,
		Digest:       &kmspb.Digest{Digest: &kmspb.Digest_ExternalMu{ExternalMu: mu}},
		DigestCrc32C: wrapperspb.Int64(checksum(mu)),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %w", err)
	}
	if resp.GetName() != s.version {
		return nil, errors.New("sign response is from another key version")
	}
	if !resp.GetVerifiedDigestCrc32C() {
		return nil, errors.New("sign request was corrupted: digest checksum not verified")
	}
	if !validCRC32C(resp.GetSignature(), resp.GetSignatureCrc32C()) {
		return nil, errors.New("sign response is corrupted: checksum mismatch")
	}
	if err := mldsamu.VerifySignature(s.pub, msg, resp.GetSignature()); err != nil {
		return nil, err
	}
	return resp.GetSignature(), nil
}

func checksum(b []byte) int64 { return int64(crc32.Checksum(b, crc32c)) }

// validCRC32C reports whether want is present and is the checksum of b.
func validCRC32C(b []byte, want *wrapperspb.Int64Value) bool {
	return want != nil && want.GetValue() == checksum(b)
}
