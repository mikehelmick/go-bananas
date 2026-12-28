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

// Package aws provides an AWS KMS backed
// [github.com/mikehelmick/go-bananas/keys.KeyManager].
//
// Blank-import this package to register the "AWS_KMS" provider:
//
//	import _ "github.com/mikehelmick/go-bananas/keys/aws"
//
// The AWS SDK (v2) is imported only here, so binaries that do not use this
// provider never compile or link it.
package aws

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/lstoll/awskms"
	"github.com/mikehelmick/go-bananas/internal/awserr"
	"github.com/mikehelmick/go-bananas/keys"
)

func init() {
	keys.RegisterManager("AWS_KMS", NewKMS)
}

var (
	_ keys.AADBinder  = (*KMS)(nil)
	_ keys.KeyManager = (*KMS)(nil)
)

// KMS is a [github.com/mikehelmick/go-bananas/keys.KeyManager] backed by AWS
// KMS.
type KMS struct {
	client *kms.Client
}

// NewKMS creates a new AWS KMS client using the default AWS configuration
// (environment, shared config, IAM role, etc.).
func NewKMS(ctx context.Context, _ *keys.Config) (keys.KeyManager, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}
	return &KMS{client: kms.NewFromConfig(cfg)}, nil
}

// NewSigner returns a signer for the given KMS key. It needs the
// kms:GetPublicKey permission, and signing needs kms:Sign.
//
// For a key whose spec is ML_DSA_44, ML_DSA_65 or ML_DSA_87, the signer signs
// the whole message, of any size, and accepts only crypto.Hash(0);
// [keys.Sign] does this for every key. The message is not sent to KMS. The
// signer stays on the key that keyID named when it was opened, even if keyID is
// an alias that later moves. Create these keys in AWS: this package does not.
//
// An ECDSA or RSA signer signs a digest. ECDSA and ML-DSA signatures are
// verified before they are returned.
//
// Signing does not use ctx. To set a context for one signature, pass
// [awskms.SignerOpts] to Sign.
func (s *KMS) NewSigner(ctx context.Context, keyID string) (crypto.Signer, error) {
	key, err := s.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: &keyID})
	if err == nil {
		if params, ok := mldsaKeySpecs[key.KeySpec]; ok {
			return newMLDSASigner(s.client, key, params)
		}
		if key.KeyId == nil {
			return nil, errNoKeyARN // awskms does not check.
		}
	}
	// awskms handles every other key, and a failed request, as it always has.
	client := &signerClient{Client: s.client, key: key, err: awserr.Safe(err)}
	signer, err := awskms.NewSigner(ctx, client, keyID)
	if err != nil {
		return nil, err
	}
	client.public = signer.Public()
	return signer, nil
}

// signerClient is the KMS client of one signer from awskms. It answers
// GetPublicKey with a result already received, so that awskms does not request
// it a second time, and it checks each signature, which awskms does not.
type signerClient struct {
	*kms.Client
	key    *kms.GetPublicKeyOutput
	err    error
	public crypto.PublicKey
}

// GetPublicKey returns the result already received.
func (c *signerClient) GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	return c.key, c.err
}

// Sign signs the digest in in. It returns an error if the digest has the wrong
// length for the algorithm, or if an ECDSA signature does not verify.
func (c *signerClient) Sign(ctx context.Context, in *kms.SignInput, opts ...func(*kms.Options)) (*kms.SignOutput, error) {
	if want := digestSize(in.SigningAlgorithm); len(in.Message) != want {
		return nil, fmt.Errorf("digest is %d bytes, want %d for %s", len(in.Message), want, in.SigningAlgorithm)
	}
	out, err := c.Client.Sign(ctx, in, opts...)
	if err != nil {
		return nil, awserr.Safe(err)
	}
	if pub, ok := c.public.(*ecdsa.PublicKey); ok && !ecdsa.VerifyASN1(pub, in.Message, out.Signature) {
		return nil, errors.New("remote ECDSA signature does not verify")
	}
	return out, nil
}

// digestSize returns the length of the digest that alg signs. Every algorithm
// that awskms uses names its hash at the end.
func digestSize(alg types.SigningAlgorithmSpec) int {
	switch s := string(alg); {
	case strings.HasSuffix(s, "_SHA_256"):
		return crypto.SHA256.Size()
	case strings.HasSuffix(s, "_SHA_384"):
		return crypto.SHA384.Size()
	default:
		return crypto.SHA512.Size()
	}
}

// Encrypt encrypts plaintext with the named key, binding the AAD via the KMS
// encryption context.
func (s *KMS) Encrypt(ctx context.Context, keyID string, plaintext, aad []byte) ([]byte, error) {
	output, err := s.client.Encrypt(ctx, &kms.EncryptInput{
		KeyId: &keyID,
		EncryptionContext: map[string]string{
			"aad": base64.StdEncoding.EncodeToString(aad),
		},
		Plaintext: plaintext,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt: %w", awserr.Safe(err))
	}
	if len(output.CiphertextBlob) == 0 {
		return nil, errors.New("failed to encrypt: response has no ciphertext")
	}
	return output.CiphertextBlob, nil
}

// Decrypt decrypts ciphertext with the named key and matching AAD.
func (s *KMS) Decrypt(ctx context.Context, keyID string, ciphertext, aad []byte) ([]byte, error) {
	output, err := s.client.Decrypt(ctx, &kms.DecryptInput{
		KeyId: &keyID,
		EncryptionContext: map[string]string{
			"aad": base64.StdEncoding.EncodeToString(aad),
		},
		CiphertextBlob: ciphertext,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt: %w", awserr.Safe(err))
	}
	if output.Plaintext == nil {
		return nil, errors.New("failed to decrypt: response has no plaintext")
	}
	return output.Plaintext, nil
}

// BindsAAD reports that every key checks AAD: it is sent as the KMS encryption
// context, which must match to decrypt.
func (s *KMS) BindsAAD(_ context.Context, _ string) (bool, error) {
	return true, nil
}
