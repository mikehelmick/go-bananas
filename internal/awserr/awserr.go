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

// Package awserr keeps response bodies out of the text of AWS errors. The
// providers for keys and secrets share it.
package awserr

import (
	"errors"
	"fmt"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
)

// responseError is a response that the SDK could not read. The SDK's text can
// quote the response body.
type responseError struct {
	status int
	err    error
}

func (e *responseError) Error() string {
	return fmt.Sprintf("aws returned status %d with a response that cannot be read; unwrap this error for the cause", e.status)
}

// Unwrap returns the SDK's error, whose text can quote the response body.
func (e *responseError) Unwrap() error { return e.err }

// Safe returns err, or if err comes from a response that the SDK could not read,
// an error that wraps it and does not quote the response. An error that AWS
// reports, with a code and a message, is returned unchanged.
func Safe(err error) error {
	respErr, ok := errors.AsType[*awshttp.ResponseError](err)
	if !ok {
		return err
	}
	// The method set of smithy.APIError.
	if _, ok := errors.AsType[interface {
		error
		ErrorCode() string
		ErrorMessage() string
	}](err); ok {
		return err
	}
	return &responseError{status: respErr.HTTPStatusCode(), err: err}
}
