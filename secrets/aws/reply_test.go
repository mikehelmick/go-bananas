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

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// replyFunc is an HTTP client that answers every request in memory.
type replyFunc func() (status int, body string)

func (f replyFunc) Do(r *http.Request) (*http.Response, error) {
	status, body := f()
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/x-amz-json-1.1"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

// replyingManager returns a manager that gets its replies from f, without
// retries.
func replyingManager(f replyFunc) *SecretsManager {
	return &SecretsManager{client: secretsmanager.New(secretsmanager.Options{
		Region:     "us-east-2",
		HTTPClient: f,
		Retryer:    aws.NopRetryer{},
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "fake", SecretAccessKey: "fake"}, nil
		}),
	})}
}

func TestGetSecretValue(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		body, want string
		ok         bool
	}{
		{`{"SecretString":"s3cret"}`, "s3cret", true},
		{`{"SecretBinary":"czNjcmV0"}`, "s3cret", true},
		{`{"SecretString":""}`, "", true},
		{`{"Name":"n"}`, "", false},
		{`{"SecretString":null}`, "", false},
	} {
		sm := replyingManager(func() (int, string) { return http.StatusOK, tc.body })
		got, err := sm.GetSecretValue(t.Context(), "n")
		if got != tc.want || (err == nil) != tc.ok {
			t.Errorf("%s: GetSecretValue = %q, %v; want %q and success %t", tc.body, got, err, tc.want, tc.ok)
		}
	}
}

// The SDK quotes a response of the wrong shape in its error. An error that AWS
// reports keeps its text.
func TestErrorText(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		status     int
		body, want string
	}{
		{http.StatusOK, `"secret-body"`, "status 200"},
		{http.StatusBadRequest, `{"__type":"ResourceNotFoundException","message":"no such secret"}`, "ResourceNotFoundException: no such secret"},
	} {
		sm := replyingManager(func() (int, string) { return tc.status, tc.body })
		_, err := sm.GetSecretValue(t.Context(), "n")
		if err == nil || strings.Contains(err.Error(), "secret-body") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: GetSecretValue = %v; want an error with %q and without the body", tc.body, err, tc.want)
		}
	}
}
