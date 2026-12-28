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
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// replyFunc is an HTTP client that answers each KMS operation in memory.
type replyFunc func(operation string) (status int, body string)

func (f replyFunc) Do(r *http.Request) (*http.Response, error) {
	status, body := f(strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService."))
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/x-amz-json-1.1"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

// replyingKMS returns a manager that gets its replies from f, without retries.
func replyingKMS(f replyFunc) *KMS {
	return &KMS{client: kms.New(kms.Options{
		Region:     "us-east-2",
		HTTPClient: f,
		Retryer:    awssdk.NopRetryer{},
		Credentials: awssdk.CredentialsProviderFunc(func(context.Context) (awssdk.Credentials, error) {
			return awssdk.Credentials{AccessKeyID: "fake", SecretAccessKey: "fake"}, nil
		}),
	})}
}

func TestEncryptWithoutCiphertext(t *testing.T) {
	t.Parallel()

	for _, body := range []string{`{}`, `{"CiphertextBlob":null}`, `{"CiphertextBlob":""}`} {
		km := replyingKMS(func(string) (int, string) { return http.StatusOK, body })
		if got, err := km.Encrypt(t.Context(), "k", []byte("p"), nil); err == nil || got != nil {
			t.Errorf("%s: Encrypt = %q, %v; want an error", body, got, err)
		}
	}
}

func TestDecryptWithoutPlaintext(t *testing.T) {
	t.Parallel()

	for body, ok := range map[string]bool{
		`{}`:                 false,
		`{"Plaintext":null}`: false,
		`{"Plaintext":""}`:   true,
	} {
		km := replyingKMS(func(string) (int, string) { return http.StatusOK, body })
		got, err := km.Decrypt(t.Context(), "k", []byte("c"), nil)
		if (err == nil) != ok || len(got) != 0 {
			t.Errorf("%s: Decrypt = %q, %v; want success %t", body, got, err, ok)
		}
	}
}

// The SDK quotes a response of the wrong shape in its error. An error that AWS
// reports keeps its text.
func TestErrorText(t *testing.T) {
	t.Parallel()

	status, body := http.StatusOK, `"secret-body"`
	km := replyingKMS(func(string) (int, string) { return status, body })
	call := func() map[string]error {
		errs := make(map[string]error)
		_, errs["Encrypt"] = km.Encrypt(t.Context(), "k", []byte("p"), nil)
		_, errs["Decrypt"] = km.Decrypt(t.Context(), "k", []byte("c"), nil)
		_, errs["NewSigner"] = km.NewSigner(t.Context(), "k")
		return errs
	}
	for op, err := range call() {
		if err == nil || strings.Contains(err.Error(), "secret-body") || !strings.Contains(err.Error(), "status 200") {
			t.Errorf("%s = %v; want an error with the status and without the body", op, err)
		}
		if _, ok := errors.AsType[*awshttp.ResponseError](err); !ok {
			t.Errorf("%s: the SDK's error is not in the error chain", op)
		}
	}

	status, body = http.StatusBadRequest, `{"__type":"DisabledException","message":"key is disabled"}`
	for op, err := range call() {
		if err == nil || !strings.Contains(err.Error(), "DisabledException: key is disabled") {
			t.Errorf("%s = %v; want the code and message from AWS", op, err)
		}
	}
}

// TestSignErrorsLeaveOutReply checks that both signers replace the SDK's error
// for a reply it cannot read, whose text can quote the reply.
func TestSignErrorsLeaveOutReply(t *testing.T) {
	t.Parallel()

	k, _, _ := newReplyKMS(t)
	k.replies["Sign"] = kmsReply{http.StatusServiceUnavailable, "not JSON"}
	for name, s := range map[string]crypto.Signer{"ECDSA": k.ecdsa, "ML-DSA": k.mldsa} {
		if err := k.checkSign(t, s); err == nil || !strings.Contains(err.Error(), "a response that cannot be read") {
			t.Errorf("%s: Sign error = %v; want the one from awserr", name, err)
		}
	}
}
