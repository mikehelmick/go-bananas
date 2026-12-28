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

package azureauth

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// serviceError is an error response from Key Vault, without its URL and body.
type serviceError struct {
	op     string
	status int
	code   string
}

func (e *serviceError) Error() string {
	if e.code == "" {
		return fmt.Sprintf("%s: azure key vault returned status %d", e.op, e.status)
	}
	return fmt.Sprintf("%s: azure key vault returned status %d (%s)", e.op, e.status, e.code)
}

// authError is a failure to get a token, without the response. status is 0 when
// the SDK reports none.
type authError struct {
	credential string
	status     int
}

func (e *authError) Error() string {
	if e.status == 0 {
		return fmt.Sprintf("azure %s authentication failed without a response status; "+
			"check the credential's configuration and network access", e.credential)
	}
	return fmt.Sprintf("azure %s authentication failed with status %d", e.credential, e.status)
}

// NonRetriable marks the error for the SDK, which must not retry a request
// because authentication failed. azidentity has already retried.
func (e *authError) NonRetriable() {}

// SafeError adds op to err. The SDK's response errors print the request URL and
// the response body, so they are replaced by the status and error code (or, for
// authentication, the credential type and status) and are not in the result's
// error chain. A network error loses its URL, which names the vault and key or
// secret. Other errors are wrapped. It returns nil when err is nil.
func SafeError(op string, err error) error {
	if err == nil {
		return nil
	}

	var respErr *azcore.ResponseError
	if errors.As(err, &respErr) {
		return &serviceError{op: op, status: respErr.StatusCode, code: respErr.ErrorCode}
	}
	var authFailed *azidentity.AuthenticationFailedError
	if errors.As(err, &authFailed) {
		err = &authError{credential: credentialType(authFailed), status: StatusCode(authFailed)}
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	return fmt.Errorf("%s: %w", op, err)
}

// credentialType returns the credential type err names. The SDK exposes it only
// as the first word of the message.
func credentialType(err *azidentity.AuthenticationFailedError) string {
	word, _, _ := strings.Cut(err.Error(), " ")
	word = strings.TrimSuffix(word, ":")
	if !strings.HasSuffix(word, "Credential") {
		return "credential"
	}
	return word
}

// StatusCode returns the HTTP status of the response that caused err, or 0 when
// it is unknown. It works on SDK errors and on the result of [SafeError].
func StatusCode(err error) int {
	var (
		svcErr     *serviceError
		tokenErr   *authError
		respErr    *azcore.ResponseError
		authFailed *azidentity.AuthenticationFailedError
	)
	switch {
	case errors.As(err, &svcErr):
		return svcErr.status
	case errors.As(err, &tokenErr):
		return tokenErr.status
	case errors.As(err, &respErr):
		return respErr.StatusCode
	case errors.As(err, &authFailed) && authFailed.RawResponse != nil:
		return authFailed.RawResponse.StatusCode
	}
	return 0
}
