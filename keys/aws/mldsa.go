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
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/lstoll/awskms"
	"github.com/mikehelmick/go-bananas/internal/awserr"
	"github.com/mikehelmick/go-bananas/internal/mldsamu"
)

var errNoKeyARN = errors.New("KMS returned no key ARN")

// mldsaKeySpecs are the KMS key specs that [mldsaSigner] handles.
var mldsaKeySpecs = map[types.KeySpec]mldsa.Parameters{
	types.KeySpecMlDsa44: mldsa.MLDSA44(),
	types.KeySpecMlDsa65: mldsa.MLDSA65(),
	types.KeySpecMlDsa87: mldsa.MLDSA87(),
}

// mldsaSigner is a [crypto.Signer] for one ML-DSA key in KMS.
type mldsaSigner struct {
	client *kms.Client
	keyARN string
	public *mldsa.PublicKey
}

// newMLDSASigner returns a signer for the key described by key, whose spec
// names params.
func newMLDSASigner(client *kms.Client, key *kms.GetPublicKeyOutput, params mldsa.Parameters) (crypto.Signer, error) {
	if key.KeyUsage != types.KeyUsageTypeSignVerify {
		return nil, fmt.Errorf("key usage must be %s, not %s", types.KeyUsageTypeSignVerify, key.KeyUsage)
	}
	if !slices.Contains(key.SigningAlgorithms, types.SigningAlgorithmSpecMlDsaShake256) {
		return nil, fmt.Errorf("key does not support %s", types.SigningAlgorithmSpecMlDsaShake256)
	}

	// The signer is pinned to this ARN, so it must not be an alias.
	if key.KeyId == nil {
		return nil, errNoKeyARN
	}
	parsed, err := arn.Parse(*key.KeyId)
	if err != nil || !strings.HasPrefix(parsed.Resource, "key/") {
		return nil, fmt.Errorf("KMS returned %q, which is not a key ARN", *key.KeyId)
	}

	pub, err := x509.ParsePKIXPublicKey(key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	public, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key spec is %s but the public key is %T", key.KeySpec, pub)
	}
	if got := public.Parameters(); got != params {
		return nil, fmt.Errorf("key spec is %s but the public key is %s", key.KeySpec, got)
	}
	return &mldsaSigner{client: client, keyARN: *key.KeyId, public: public}, nil
}

// Public returns the key's [*mldsa.PublicKey].
func (s *mldsaSigner) Public() crypto.PublicKey {
	return s.public
}

// Sign signs message, which must not be hashed. KMS receives only μ, and the
// signature is verified before it is returned. The reader is unused.
//
// As with the signers from awskms, the request uses [context.Background] unless
// opts is an [awskms.SignerOpts] with a context.
func (s *mldsaSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx := context.Background()
	// Unwrap first: awskms.SignerOpts panics if asked for its hash.
	if o, ok := opts.(*awskms.SignerOpts); ok {
		if o.Context != nil {
			ctx = o.Context
		}
		if o.Options == nil {
			return nil, errors.New("the Options field on SignerOpts can not be nil")
		}
		opts = o.Options
	}
	if err := mldsamu.CheckOpts(opts); err != nil {
		return nil, err
	}

	output, err := s.client.Sign(ctx, &kms.SignInput{
		KeyId:            &s.keyARN,
		Message:          mldsamu.Compute(s.public, message),
		MessageType:      types.MessageTypeExternalMu,
		SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %w", awserr.Safe(err))
	}
	if err := mldsamu.VerifySignature(s.public, message, output.Signature); err != nil {
		return nil, err
	}
	return output.Signature, nil
}
