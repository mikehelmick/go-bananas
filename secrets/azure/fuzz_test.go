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
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/mikehelmick/go-bananas/logging"
)

const (
	// canary stands for a secret. It is in every reply, and must not reach an
	// error or a log.
	canary = "CANARY!c4f1d0!secret"

	// maxFuzzInput is the largest input the target tries.
	maxFuzzInput = 64 << 10
)

// getSecret reads a secret from a vault that sends the reply, and checks the
// rules. It returns the error from GetSecretValue.
func getSecret(tb testing.TB, fake *fakeVault, kv *KeyVault, status uint16, body []byte, plain bool) error {
	tb.Helper()

	fake.status, fake.body = 100+int(status)%500, string(body)
	if !plain {
		fake.body = withCanary(fake.body)
	}
	fake.hosts, fake.paths, fake.challenged = nil, nil, nil

	var log bytes.Buffer
	ctx := logging.WithLogger(tb.Context(), slog.New(slog.NewTextHandler(&log, nil)))
	got, err := kv.GetSecretValue(ctx, "my-vault/api-key/1")
	if len(fake.hosts) == 0 {
		tb.Fatal("no request reached the fake vault")
	}
	if hasCanary(log.String()) {
		tb.Fatalf("log has the canary: %s", log.String())
	}

	var reply struct {
		Value any
		Code  string
		Error struct{ Code string }
	}
	jsonErr := json.Unmarshal([]byte(fake.body), &reply)
	if err != nil {
		if got != "" {
			tb.Fatalf("GetSecretValue returned a value with the error %v", err)
		}
		// The error names the error code on purpose.
		if hasCanary(err.Error()) && !hasCanary(reply.Code) && !hasCanary(reply.Error.Code) {
			tb.Fatalf("error has the canary: %v", err)
		}
		return err
	}
	if want, ok := reply.Value.(string); jsonErr != nil || !ok || got != want {
		tb.Fatalf("GetSecretValue = %q, but the value field is %v (%v)", got, reply.Value, jsonErr)
	}
	return nil
}

func hasCanary(s string) bool {
	return strings.Contains(s, canary) || strings.Contains(s, base64.StdEncoding.EncodeToString([]byte(canary)))
}

// withCanary adds the canary to body: as a field if it looks like an object, or
// else at the end.
func withCanary(body string) string {
	rest, ok := strings.CutPrefix(body, "{")
	if !ok {
		return body + canary
	}
	field := `{"extra":"` + canary + `"`
	if !strings.HasPrefix(strings.TrimSpace(rest), "}") {
		field += ","
	}
	return field + rest
}

// FuzzSecretReply reads a secret from a vault that sends any reply. It must not
// panic, return a value that is not in the reply, or put the reply in an error or
// a log.
func FuzzSecretReply(f *testing.F) {
	fake := &fakeVault{}
	kv := newFakeKeyVault(fake)

	// Status 200 is input 100, and so on.
	const ok, forbidden, unavailable = 100, 303, 403
	for _, seed := range []struct {
		status  uint16
		body    string
		plain   bool
		success bool
	}{
		{ok, `{"value":"` + canary + `","id":"https://my-vault.vault.azure.net/secrets/api-key/1"}`, false, true},
		{ok, `{"value":""}`, false, true},
		{ok, `{}`, true, false},
		{ok, `{"value":null}`, false, false},
		{ok, `{"value":["` + canary + `"]}`, false, false},
		{ok, `{"value":"x","attributes":{"created":"` + canary + `"}}`, false, false},
		{ok, `{"value":"` + canary, false, false},
		{ok, ``, true, false},
		{forbidden, `{"error":{"code":"Forbidden","message":"` + canary + `"}}`, false, false},
		{unavailable, canary, false, false},
	} {
		if err := getSecret(f, fake, kv, seed.status, []byte(seed.body), seed.plain); (err == nil) != seed.success {
			f.Fatalf("seed %q: error %v, want success %t", seed.body, err, seed.success)
		}
		f.Add(seed.status, []byte(seed.body), seed.plain)
	}

	f.Fuzz(func(t *testing.T, status uint16, body []byte, plain bool) {
		if len(body) > maxFuzzInput {
			t.Skip("too large")
		}
		_ = getSecret(t, fake, kv, status, body, plain)
	})
}
