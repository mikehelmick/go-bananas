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

package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
)

type emptyValueKey struct{}

// withEmptyValue marks a request whose "value" is empty, for emptyValuePolicy.
func withEmptyValue(ctx context.Context) context.Context {
	return context.WithValue(ctx, emptyValueKey{}, true)
}

// emptyValuePolicy adds "value": "" to requests marked by withEmptyValue. Key
// Vault requires the field, but the SDK leaves it out when it is empty.
type emptyValuePolicy struct{}

func (emptyValuePolicy) Do(req *policy.Request) (*http.Response, error) {
	if req.Raw().Context().Value(emptyValueKey{}) == nil {
		return req.Next()
	}

	body, err := io.ReadAll(req.Body())
	if err != nil {
		return nil, fmt.Errorf("failed to read request: %w", err)
	}
	fields := make(map[string]json.RawMessage)
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, fmt.Errorf("failed to parse request: %w", err)
	}
	fields["value"] = json.RawMessage(`""`)
	if body, err = json.Marshal(fields); err != nil {
		return nil, fmt.Errorf("failed to encode request: %w", err)
	}
	if err := req.SetBody(streaming.NopCloser(bytes.NewReader(body)), "application/json"); err != nil {
		return nil, fmt.Errorf("failed to set request: %w", err)
	}
	return req.Next()
}
