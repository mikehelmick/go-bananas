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
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const (
	// canary stands for a secret. It is in every reply, and must not reach an
	// error.
	canary = "CANARY!c4f1d0!secret"

	// maxFuzzInput is the largest input the target tries.
	maxFuzzInput = 64 << 10
)

func FuzzParseRef(f *testing.F) {
	for _, s := range []string{
		"n",
		"n@v#AWSPREVIOUS",
		"n@v",
		"n#AWSCURRENT",
		"arn:aws:secretsmanager:us-east-1:123456789012:secret:n",
		"a@b#c@d",
		"\xff@\xfe",
		"",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, name string) {
		id, version, stage := parseRef(name)
		id2, version2, stage2 := parseRef(name)
		if id != id2 || version != version2 || stage != stage2 {
			t.Fatalf("unstable parse of %q", name)
		}
		for _, part := range []string{id, version, stage} {
			if strings.ContainsAny(part, "@#") {
				t.Fatalf("parseRef(%q) part %q contains a separator", name, part)
			}
		}
		want := len(name) - strings.Count(name, "@") - strings.Count(name, "#")
		if got := len(id) + len(version) + len(stage); got != want {
			t.Fatalf("parseRef(%q) lost or gained bytes: %d != %d", name, got, want)
		}
	})
}

// fuzzedManager is a manager whose replies have a fuzzed status and body.
type fuzzedManager struct {
	*SecretsManager
	status   int
	body     string
	requests int
}

func newFuzzedManager() *fuzzedManager {
	m := &fuzzedManager{}
	m.SecretsManager = replyingManager(func() (int, string) {
		m.requests++
		return m.status, m.body
	})
	return m
}

// run reads a secret and checks the rules. It returns the error from
// GetSecretValue.
func (m *fuzzedManager) run(tb testing.TB, status uint16, body []byte, plain bool) error {
	tb.Helper()

	m.status, m.body, m.requests = 100+int(status)%500, string(body), 0
	if !plain {
		m.body = withCanary(m.body)
	}
	got, err := m.GetSecretValue(tb.Context(), "n")
	if m.requests == 0 {
		tb.Fatal("no request reached the fake Secrets Manager")
	}

	var fields map[string]any
	jsonErr := json.NewDecoder(strings.NewReader(m.body)).Decode(&fields)
	if err != nil {
		if got != "" {
			tb.Fatalf("GetSecretValue returned a value with the error %v", err)
		}
		if hasCanary(err.Error()) && !canaryInMessage(fields) {
			tb.Fatalf("error has the canary: %v", err)
		}
		return err
	}
	text, isText := fields["SecretString"].(string)
	encoded, isBinary := fields["SecretBinary"].(string)
	binary, _ := base64.StdEncoding.DecodeString(encoded)
	if jsonErr != nil || (!isText && !isBinary) || (validText(got) != text && got != string(binary)) {
		tb.Fatalf("GetSecretValue = %q, but the reply is %q (%v)", got, m.body, jsonErr)
	}
	return nil
}

// validText replaces each invalid UTF-8 byte the way encoding/json does. The SDK
// returns such bytes unchanged.
func validText(s string) string { return string([]rune(s)) }

// canaryInMessage reports whether the canary is in the code or message of an
// error reply, which AWS writes for the caller. Errors have those on purpose.
func canaryInMessage(fields map[string]any) bool {
	for name, value := range fields {
		quoted := slices.Contains([]string{"__type", "code", "message"}, strings.ToLower(name))
		if s, ok := value.(string); ok && quoted && hasCanary(s) {
			return true
		}
	}
	return false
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

// FuzzSecretReply reads a secret with any reply. It must not panic, return a
// value that is not in the reply, or put the reply in an error. The code and
// message of an error reply are the exception: they say what to fix.
func FuzzSecretReply(f *testing.F) {
	m := newFuzzedManager()
	encoded := base64.StdEncoding.EncodeToString([]byte(canary))

	// Status 200 is input 100, and so on.
	const ok, badRequest, unavailable = 100, 300, 403
	for _, seed := range []struct {
		status  uint16
		body    string
		plain   bool
		success bool
	}{
		{ok, `{"Name":"n","SecretString":"` + canary + `"}`, false, true},
		{ok, `{"Name":"n","SecretBinary":"` + encoded + `"}`, false, true},
		{ok, `{"SecretString":""}`, false, true},
		{ok, "{\"SecretString\":\"\xb3\"}", false, true},
		{ok, `{}`, true, false},
		{ok, ``, true, false},
		{ok, `{"SecretString":null}`, false, false},
		{ok, `"` + encoded + `"`, true, false},
		{ok, `{"SecretString":{"x":"` + canary + `"}}`, false, false},
		{ok, `{"SecretBinary":"` + canary + `"}`, false, false},
		{ok, `{"SecretString":"x","CreatedDate":"` + canary + `"}`, false, false},
		{badRequest, `{"__type":"ResourceNotFoundException","message":"no such secret","SecretString":"` + canary + `"}`, false, false},
		{unavailable, canary, false, false},
	} {
		if err := m.run(f, seed.status, []byte(seed.body), seed.plain); (err == nil) != seed.success {
			f.Fatalf("seed %q: error %v, want success %t", seed.body, err, seed.success)
		}
		f.Add(seed.status, []byte(seed.body), seed.plain)
	}

	f.Fuzz(func(t *testing.T, status uint16, body []byte, plain bool) {
		if len(body) > maxFuzzInput {
			t.Skip("too large")
		}
		_ = m.run(t, status, body, plain)
	})
}
