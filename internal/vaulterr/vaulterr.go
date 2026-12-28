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

// Package vaulterr describes errors from the HashiCorp Vault client without the
// response body, which the client puts in its error text. The providers for keys
// and secrets share it.
package vaulterr

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	vaultapi "github.com/hashicorp/vault/api"
)

// vaultError is an error from the Vault client. Its text leaves out what the
// client says, which can include the response body.
type vaultError struct {
	text string
	err  error
}

func (e *vaultError) Error() string { return e.text }

// Unwrap returns the client's error, so that callers can still use errors.As
// with [vaultapi.ResponseError]. The text of that error has the response body.
func (e *vaultError) Unwrap() error { return e.err }

// Wrap adds op to err, which must be from the Vault client. The text has the
// status of an error response but not its body. Network errors and context
// errors keep their text. It returns nil when err is nil.
func Wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	if respErr, ok := errors.AsType[*vaultapi.ResponseError](err); ok {
		return &vaultError{text: fmt.Sprintf("%s: vault returned status %d", op, respErr.StatusCode), err: err}
	}
	_, isURL := errors.AsType[*url.Error](err)
	if isURL || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", op, err)
	}
	// The client returns the "errors" field of some responses as a plain error,
	// so an error of an unknown type can hold part of the body.
	return &vaultError{text: op + ": vault request failed or its response is invalid; unwrap this error for the cause", err: err}
}
