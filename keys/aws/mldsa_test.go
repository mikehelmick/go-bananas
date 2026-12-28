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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/lstoll/awskms"
	"github.com/mikehelmick/go-bananas/internal/mldsamu"
	"github.com/mikehelmick/go-bananas/keys"
)

const (
	testKeyARN   = "arn:aws:kms:us-east-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	testKeyAlias = "alias/signing"
)

// kmsRequest holds the request fields the fake reads, for both operations.
type kmsRequest struct {
	Operation        string `json:"-"`
	KeyID            string `json:"KeyId"`
	Message          []byte
	MessageType      string
	SigningAlgorithm string
}

// fakeKMS is an AWS KMS endpoint with one key, which signs for real. Set the
// fields before the first request.
type fakeKMS struct {
	arn        string
	keySpec    string
	keyUsage   string
	algorithms []string
	publicKey  []byte
	private    crypto.Signer

	// denied is an operation that fails with AccessDeniedException.
	denied string
	// tamper, when set, changes each signature.
	tamper func([]byte) []byte

	mu       sync.Mutex
	requests []kmsRequest
}

func newFakeKMS(tb testing.TB, keySpec string, private crypto.Signer, algorithms ...string) *fakeKMS {
	tb.Helper()

	return &fakeKMS{
		arn:        testKeyARN,
		keySpec:    keySpec,
		keyUsage:   "SIGN_VERIFY",
		algorithms: algorithms,
		publicKey:  marshalPublicKey(tb, private.Public()),
		private:    private,
	}
}

func newFakeMLDSA(tb testing.TB, params mldsa.Parameters) *fakeKMS {
	tb.Helper()

	keySpec := strings.ReplaceAll(params.String(), "-", "_")
	return newFakeKMS(tb, keySpec, generateMLDSA(tb, params), "ML_DSA_SHAKE_256")
}

func newFakeECDSA(tb testing.TB) *fakeKMS {
	tb.Helper()

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return newFakeKMS(tb, "ECC_NIST_P256", private, "ECDSA_SHA_256")
}

func generateMLDSA(tb testing.TB, params mldsa.Parameters) *mldsa.PrivateKey {
	tb.Helper()

	private, err := mldsa.GenerateKey(params)
	if err != nil {
		tb.Fatal(err)
	}
	return private
}

func marshalPublicKey(tb testing.TB, pub crypto.PublicKey) []byte {
	tb.Helper()

	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		tb.Fatal(err)
	}
	return der
}

// client returns a KMS client that talks only to the fake.
func (f *fakeKMS) client(tb testing.TB) *kms.Client {
	tb.Helper()

	srv := httptest.NewServer(f)
	tb.Cleanup(srv.Close)
	return kms.New(kms.Options{
		Region:           "us-east-2",
		BaseEndpoint:     &srv.URL,
		RetryMaxAttempts: 1,
		Credentials: awssdk.CredentialsProviderFunc(func(context.Context) (awssdk.Credentials, error) {
			return awssdk.Credentials{AccessKeyID: "fake", SecretAccessKey: "fake"}, nil
		}),
	})
}

// calls returns the requests received for operation.
func (f *fakeKMS) calls(operation string) []kmsRequest {
	f.mu.Lock()
	defer f.mu.Unlock()

	var got []kmsRequest
	for _, r := range f.requests {
		if r.Operation == operation {
			got = append(got, r)
		}
	}
	return got
}

func (f *fakeKMS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req kmsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeKMSError(w, "SerializationException", err.Error())
		return
	}
	req.Operation = strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")

	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.mu.Unlock()

	if req.Operation == f.denied {
		writeKMSError(w, "AccessDeniedException", "not authorized to perform "+req.Operation)
		return
	}
	if req.KeyID != f.arn && req.KeyID != testKeyAlias {
		writeKMSError(w, "NotFoundException", "no such key")
		return
	}

	switch req.Operation {
	case "GetPublicKey":
		writeKMSResponse(w, map[string]any{
			"KeyId":             f.arn,
			"KeySpec":           f.keySpec,
			"KeyUsage":          f.keyUsage,
			"PublicKey":         f.publicKey,
			"SigningAlgorithms": f.algorithms,
		})
	case "Sign":
		if !slices.Contains(f.algorithms, req.SigningAlgorithm) {
			writeKMSError(w, "InvalidKeyUsageException", "wrong signing algorithm")
			return
		}
		var hash crypto.Hash
		switch {
		case req.MessageType == "EXTERNAL_MU" && len(req.Message) == mldsamu.Size:
			hash = crypto.MLDSAMu
		case req.MessageType == "DIGEST" && len(req.Message) == sha256.Size:
			hash = crypto.SHA256
		default:
			writeKMSError(w, "ValidationException", "wrong message type or length")
			return
		}
		sig, err := f.private.Sign(rand.Reader, req.Message, hash)
		if err != nil {
			writeKMSError(w, "KMSInternalException", err.Error())
			return
		}
		if f.tamper != nil {
			sig = f.tamper(sig)
		}
		writeKMSResponse(w, map[string]any{
			"KeyId":            f.arn,
			"Signature":        sig,
			"SigningAlgorithm": req.SigningAlgorithm,
		})
	default:
		writeKMSError(w, "UnknownOperationException", req.Operation)
	}
}

func writeKMSResponse(w http.ResponseWriter, body map[string]any) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_ = json.NewEncoder(w).Encode(body)
}

func writeKMSError(w http.ResponseWriter, code, message string) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": code, "message": message})
}

func TestMLDSASigner(t *testing.T) {
	t.Parallel()

	cases := []struct {
		alg    keys.Algorithm
		params mldsa.Parameters
	}{
		{keys.MLDSA44, mldsa.MLDSA44()},
		{keys.MLDSA65, mldsa.MLDSA65()},
		{keys.MLDSA87, mldsa.MLDSA87()},
	}
	for _, tc := range cases {
		t.Run(string(tc.alg), func(t *testing.T) {
			t.Parallel()

			fake := newFakeMLDSA(t, tc.params)
			km := &KMS{client: fake.client(t)}

			// Opened by alias, which could later point at another key.
			signer, err := km.NewSigner(t.Context(), testKeyAlias)
			if err != nil {
				t.Fatal(err)
			}

			for _, size := range []int{0, 4 << 10, 1 << 20} {
				msg := bytes.Repeat([]byte("m"), size)
				sig, err := keys.Sign(signer, msg)
				if err != nil {
					t.Fatalf("%d bytes: %v", size, err)
				}
				if err := keys.Verify(fake.private.Public(), tc.alg, msg, sig); err != nil {
					t.Errorf("%d bytes: %v", size, err)
				}
			}

			gets := fake.calls("GetPublicKey")
			if len(gets) != 1 || gets[0].KeyID != testKeyAlias {
				t.Errorf("GetPublicKey calls = %+v, want one for %q", gets, testKeyAlias)
			}
			signs := fake.calls("Sign")
			if len(signs) != 3 {
				t.Fatalf("got %d Sign calls, want 3", len(signs))
			}
			for _, r := range signs {
				if r.KeyID != testKeyARN {
					t.Errorf("signed with key %q, want %q", r.KeyID, testKeyARN)
				}
				if r.MessageType != "EXTERNAL_MU" || r.SigningAlgorithm != "ML_DSA_SHAKE_256" {
					t.Errorf("signed with %s and %s", r.MessageType, r.SigningAlgorithm)
				}
			}
		})
	}
}

func TestMLDSASigner_BadSignature(t *testing.T) {
	t.Parallel()

	other := generateMLDSA(t, mldsa.MLDSA65())
	cases := map[string]func(*fakeKMS){
		"corrupted": func(f *fakeKMS) {
			f.tamper = func(sig []byte) []byte { sig[0] ^= 1; return sig }
		},
		"truncated": func(f *fakeKMS) {
			f.tamper = func(sig []byte) []byte { return sig[:len(sig)-1] }
		},
		"empty": func(f *fakeKMS) {
			f.tamper = func([]byte) []byte { return nil }
		},
		"another key": func(f *fakeKMS) { f.private = other },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeMLDSA(t, mldsa.MLDSA65())
			change(fake)
			signer, err := (&KMS{client: fake.client(t)}).NewSigner(t.Context(), testKeyARN)
			if err != nil {
				t.Fatal(err)
			}

			sig, err := signer.Sign(rand.Reader, []byte("message"), crypto.Hash(0))
			if err == nil || !strings.Contains(err.Error(), "does not verify") {
				t.Errorf("got error %v, want a verification failure", err)
			}
			if sig != nil {
				t.Error("got a signature with the error")
			}
		})
	}
}

func TestMLDSASigner_Options(t *testing.T) {
	t.Parallel()

	fake := newFakeMLDSA(t, mldsa.MLDSA65())
	signer, err := (&KMS{client: fake.client(t)}).NewSigner(t.Context(), testKeyARN)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("message"))

	rejected := map[string]crypto.SignerOpts{
		"SHA-256":           crypto.SHA256,
		"mu":                crypto.MLDSAMu,
		"context string":    &mldsa.Options{Context: "app"},
		"wrapped SHA-256":   &awskms.SignerOpts{Options: crypto.SHA256},
		"wrapped, no inner": &awskms.SignerOpts{},
	}
	for name, opts := range rejected {
		if _, err := signer.Sign(rand.Reader, digest[:], opts); err == nil {
			t.Errorf("%s: got no error", name)
		}
	}
	if got := fake.calls("Sign"); len(got) != 0 {
		t.Errorf("rejected options reached KMS: %+v", got)
	}

	accepted := map[string]crypto.SignerOpts{
		"nil":               nil,
		"zero hash":         crypto.Hash(0),
		"empty options":     &mldsa.Options{},
		"wrapped zero hash": &awskms.SignerOpts{Options: crypto.Hash(0)},
	}
	for name, opts := range accepted {
		sig, err := signer.Sign(rand.Reader, []byte("message"), opts)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := keys.Verify(signer.Public(), keys.MLDSA65, []byte("message"), sig); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMLDSASigner_Context(t *testing.T) {
	t.Parallel()

	fake := newFakeMLDSA(t, mldsa.MLDSA65())
	km := &KMS{client: fake.client(t)}

	// The context given to NewSigner does not limit later signatures.
	ctx, cancel := context.WithCancel(t.Context())
	signer, err := km.NewSigner(ctx, testKeyARN)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := keys.Sign(signer, []byte("message")); err != nil {
		t.Errorf("after the NewSigner context ended: %v", err)
	}

	opts := &awskms.SignerOpts{Context: ctx, Options: crypto.Hash(0)}
	if _, err := signer.Sign(rand.Reader, []byte("message"), opts); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
}

func TestMLDSASigner_SignDenied(t *testing.T) {
	t.Parallel()

	fake := newFakeMLDSA(t, mldsa.MLDSA65())
	fake.denied = "Sign"
	signer, err := (&KMS{client: fake.client(t)}).NewSigner(t.Context(), testKeyARN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Sign(signer, []byte("message")); err == nil || !strings.Contains(err.Error(), "AccessDeniedException") {
		t.Errorf("got %v, want AccessDeniedException", err)
	}
}

func TestNewSigner_RejectsMLDSAKey(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		change func(testing.TB, *fakeKMS)
		want   string
	}{
		"key usage": {
			func(_ testing.TB, f *fakeKMS) { f.keyUsage = "KEY_AGREEMENT" },
			"key usage",
		},
		"no algorithms": {
			func(_ testing.TB, f *fakeKMS) { f.algorithms = nil },
			"ML_DSA_SHAKE_256",
		},
		"other algorithm": {
			func(_ testing.TB, f *fakeKMS) { f.algorithms = []string{"ECDSA_SHA_256"} },
			"ML_DSA_SHAKE_256",
		},
		"other parameter set": {
			func(tb testing.TB, f *fakeKMS) {
				f.publicKey = marshalPublicKey(tb, generateMLDSA(tb, mldsa.MLDSA44()).Public())
			},
			"ML-DSA-44",
		},
		"ECDSA public key": {
			func(tb testing.TB, f *fakeKMS) { f.publicKey = newFakeECDSA(tb).publicKey },
			"*ecdsa.PublicKey",
		},
		"malformed public key": {
			func(_ testing.TB, f *fakeKMS) { f.publicKey = f.publicKey[1:] },
			"parse public key",
		},
		"alias instead of key ARN": {
			func(_ testing.TB, f *fakeKMS) { f.arn = "arn:aws:kms:us-east-2:111122223333:" + testKeyAlias },
			"key ARN",
		},
		"no key ARN": {
			func(_ testing.TB, f *fakeKMS) { f.arn = "" },
			"key ARN",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeMLDSA(t, mldsa.MLDSA65())
			tc.change(t, fake)
			signer, err := (&KMS{client: fake.client(t)}).NewSigner(t.Context(), testKeyAlias)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got error %v, want one containing %q", err, tc.want)
			}
			if signer != nil {
				t.Errorf("got signer %T with the error", signer)
			}
		})
	}
}

// TestNewSigner_ECDSAUnchanged compares the requests with those awskms makes on
// its own, which is what v1.1 did.
func TestNewSigner_ECDSAUnchanged(t *testing.T) {
	t.Parallel()

	digest := sha256.Sum256([]byte("message"))
	use := func(fake *fakeKMS, signer crypto.Signer) {
		s, ok := signer.(*awskms.Signer)
		if !ok {
			t.Fatalf("got signer %T, want *awskms.Signer", signer)
		}
		if got := s.KeyInfo(); got.ARN != testKeyARN || got.Alias != "signing" {
			t.Errorf("unexpected key info %+v", got)
		}
		sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if err := keys.Verify(fake.private.Public(), keys.ECDSAP256, []byte("message"), sig); err != nil {
			t.Error(err)
		}
	}

	direct := newFakeECDSA(t)
	want, err := awskms.NewSigner(t.Context(), direct.client(t), testKeyAlias)
	if err != nil {
		t.Fatal(err)
	}
	use(direct, want)

	fake := newFakeECDSA(t)
	got, err := (&KMS{client: fake.client(t)}).NewSigner(t.Context(), testKeyAlias)
	if err != nil {
		t.Fatal(err)
	}
	use(fake, got)

	if !slices.EqualFunc(fake.requests, direct.requests, func(a, b kmsRequest) bool {
		return a.Operation == b.Operation && a.KeyID == b.KeyID && a.MessageType == b.MessageType &&
			a.SigningAlgorithm == b.SigningAlgorithm && bytes.Equal(a.Message, b.Message)
	}) {
		t.Errorf("requests = %+v, want %+v", fake.requests, direct.requests)
	}
}

func TestNewSigner_ECDSAErrorsUnchanged(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*fakeKMS){
		"denied":        func(f *fakeKMS) { f.denied = "GetPublicKey" },
		"key usage":     func(f *fakeKMS) { f.keyUsage = "KEY_AGREEMENT" },
		"no algorithms": func(f *fakeKMS) { f.algorithms = nil },
		"public key":    func(f *fakeKMS) { f.publicKey = nil },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeECDSA(t)
			change(fake)
			client := fake.client(t)

			_, want := awskms.NewSigner(t.Context(), client, testKeyAlias)
			_, got := (&KMS{client: client}).NewSigner(t.Context(), testKeyAlias)
			if want == nil || got == nil {
				t.Fatalf("got error %v, awskms error %v", got, want)
			}
			if got.Error() != want.Error() {
				t.Errorf("got error %q, want %q", got, want)
			}
			var gotDenied, wantDenied interface{ ErrorCode() string }
			if errors.As(got, &gotDenied) != errors.As(want, &wantDenied) {
				t.Errorf("errors unwrap differently: %v and %v", got, want)
			}
			if n := len(fake.calls("GetPublicKey")); n != 2 {
				t.Errorf("got %d GetPublicKey calls, want one each", n)
			}
		})
	}
}

func TestNewSigner_ECDSAWithoutKeyARN(t *testing.T) {
	t.Parallel()

	fake := newFakeECDSA(t)
	key := base64.StdEncoding.EncodeToString(fake.publicKey)
	km := replyingKMS(func(string) (int, string) {
		return http.StatusOK, `{"KeySpec":"ECC_NIST_P256","KeyUsage":"SIGN_VERIFY","SigningAlgorithms":["ECDSA_SHA_256"],"PublicKey":"` + key + `"}`
	})
	if signer, err := km.NewSigner(t.Context(), testKeyAlias); !errors.Is(err, errNoKeyARN) || signer != nil {
		t.Errorf("NewSigner = %v, %v; want %v", signer, err, errNoKeyARN)
	}
}

func TestECDSASigner_BadSignature(t *testing.T) {
	t.Parallel()

	other := newFakeECDSA(t).private
	cases := map[string]func(*fakeKMS){
		"corrupted": func(f *fakeKMS) {
			f.tamper = func(sig []byte) []byte { sig[len(sig)-1] ^= 1; return sig }
		},
		"empty": func(f *fakeKMS) {
			f.tamper = func([]byte) []byte { return nil }
		},
		"another key": func(f *fakeKMS) { f.private = other },
	}
	digest := sha256.Sum256([]byte("message"))
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake := newFakeECDSA(t)
			change(fake)
			signer, err := (&KMS{client: fake.client(t)}).NewSigner(t.Context(), testKeyARN)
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

	fake := newFakeECDSA(t)
	signer, err := (&KMS{client: fake.client(t)}).NewSigner(t.Context(), testKeyARN)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 31, 33, 48} {
		if sig, err := signer.Sign(rand.Reader, make([]byte, n), crypto.SHA256); err == nil || sig != nil {
			t.Errorf("Sign of %d bytes = %x, %v; want an error", n, sig, err)
		}
	}
	if got := fake.calls("Sign"); len(got) != 0 {
		t.Errorf("wrong digests reached KMS: %+v", got)
	}
}

// Each algorithm that awskms uses must have the length of its own hash.
func TestDigestSize(t *testing.T) {
	t.Parallel()

	for alg, want := range map[types.SigningAlgorithmSpec]int{
		types.SigningAlgorithmSpecEcdsaSha256:          32,
		types.SigningAlgorithmSpecEcdsaSha384:          48,
		types.SigningAlgorithmSpecEcdsaSha512:          64,
		types.SigningAlgorithmSpecRsassaPssSha256:      32,
		types.SigningAlgorithmSpecRsassaPssSha384:      48,
		types.SigningAlgorithmSpecRsassaPssSha512:      64,
		types.SigningAlgorithmSpecRsassaPkcs1V15Sha256: 32,
		types.SigningAlgorithmSpecRsassaPkcs1V15Sha384: 48,
		types.SigningAlgorithmSpecRsassaPkcs1V15Sha512: 64,
	} {
		if got := digestSize(alg); got != want {
			t.Errorf("digestSize(%s) = %d, want %d", alg, got, want)
		}
	}
}
