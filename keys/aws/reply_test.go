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
	"io"
	"net/http"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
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
