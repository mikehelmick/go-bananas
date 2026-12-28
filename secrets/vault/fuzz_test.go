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

package vault

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"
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
		"secret/data/x",
		"secret/data/x?version=3",
		"secret/data/x?version=",
		"secret/data/x?version=1&version=2",
		"secret/%zz",
		"https://evil.example/x",
		"//evil.example/x",
		"secret/x#frag",
		"?version=1",
		"",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, name string) {
		pth, params, err := parseRef(name)
		pth2, params2, err2 := parseRef(name)
		if (err == nil) != (err2 == nil) || pth != pth2 || !reflect.DeepEqual(params, params2) {
			t.Fatalf("unstable parse of %q", name)
		}
		if err != nil {
			return
		}
		if u, err := url.Parse(name); err != nil || u.Scheme != "" || u.Host != "" || u.Fragment != "" {
			t.Fatalf("parseRef(%q) accepted a scheme, host or fragment", name)
		}
		if params == nil {
			return
		}
		v, ok := params["version"]
		if len(params) != 1 || !ok || len(v) != 1 || v[0] == "" {
			t.Fatalf("parseRef(%q) params = %v, want exactly one non-empty version", name, params)
		}
	})
}

// roundTripFunc is an [http.RoundTripper] that answers in memory.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fuzzedVault is a manager whose replies have a fuzzed status and body.
type fuzzedVault struct {
	*HashiCorpVault
	status   int
	body     string
	requests int
}

func newFuzzedVault(tb testing.TB) *fuzzedVault {
	tb.Helper()

	v := &fuzzedVault{}
	cfg := vaultapi.DefaultConfig()
	cfg.Address = "http://vault.invalid"
	cfg.MaxRetries = 0
	cfg.HttpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		v.requests++
		return &http.Response{StatusCode: v.status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(v.body)), Request: r}, nil
	})}
	client, err := vaultapi.NewClient(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	client.SetToken("test")
	v.HashiCorpVault = &HashiCorpVault{client: client}
	return v
}

// run reads a secret and checks the rules. It returns the error from
// GetSecretValue.
func (v *fuzzedVault) run(tb testing.TB, status uint16, body []byte, plain bool) error {
	tb.Helper()

	v.status, v.body, v.requests = 100+int(status)%500, string(body), 0
	if !plain {
		v.body = withCanary(v.body)
	}
	got, err := v.GetSecretValue(tb.Context(), "secret/data/x")
	if v.requests == 0 {
		tb.Fatal("no request reached the fake Vault")
	}
	if err != nil {
		if got != "" {
			tb.Fatalf("GetSecretValue returned a value with the error %v", err)
		}
		if hasCanary(err.Error()) {
			tb.Fatalf("error has the canary: %v", err)
		}
		return err
	}

	var reply struct {
		Data struct {
			Data map[string]any
		}
	}
	dec := json.NewDecoder(strings.NewReader(v.body))
	dec.UseNumber()
	jsonErr := dec.Decode(&reply)
	var want string
	ok := true
	switch value := reply.Data.Data["value"].(type) {
	case string:
		want = value
	case json.Number:
		want = value.String()
	case bool:
		want = map[bool]string{true: "true", false: "false"}[value]
	default:
		ok = false
	}
	if jsonErr != nil || !ok || got != want {
		tb.Fatalf("GetSecretValue = %q, but the reply is %q (%v)", got, v.body, jsonErr)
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

// FuzzSecretReply reads a secret from a Vault that sends any reply. It must not
// panic, return a value that is not in the reply, or put the reply in an error.
func FuzzSecretReply(f *testing.F) {
	v := newFuzzedVault(f)

	// Status 200 is input 100, and so on.
	const ok, noContent, forbidden, notFound, unavailable = 100, 104, 303, 304, 403
	for _, seed := range []struct {
		status  uint16
		body    string
		plain   bool
		success bool
	}{
		{ok, `{"data":{"data":{"value":"` + canary + `"},"metadata":{"version":1}}}`, false, true},
		{ok, `{"data":{"data":{"value":""}}}`, false, true},
		{ok, `{"data":{"data":{"value":12}}}`, false, true},
		{ok, `{"data":{"data":{"value":true}}}`, false, true},
		{ok, `{"data":{"data":{"value":null}}}`, false, false},
		{ok, `{"data":{"data":{"value":["` + canary + `"]}}}`, false, false},
		{ok, `{"data":{"data":"` + canary + `"}}`, false, false},
		{ok, `{"data":{"data":{}}}`, false, false},
		{ok, `{"data":{}}`, false, false},
		{ok, `{"errors":["` + canary + `"]}`, false, false},
		{ok, `{"lease_duration":"` + canary + `"}`, false, false},
		{noContent, ``, true, false},
		{forbidden, `{"errors":["` + canary + `"]}`, false, false},
		{notFound, `{"data":{"data":null,"metadata":{"deletion_time":"x"}}}`, false, false},
		{unavailable, canary, false, false},
	} {
		if err := v.run(f, seed.status, []byte(seed.body), seed.plain); (err == nil) != seed.success {
			f.Fatalf("seed %q: error %v, want success %t", seed.body, err, seed.success)
		}
		f.Add(seed.status, []byte(seed.body), seed.plain)
	}

	f.Fuzz(func(t *testing.T, status uint16, body []byte, plain bool) {
		if len(body) > maxFuzzInput {
			t.Skip("too large")
		}
		_ = v.run(t, status, body, plain)
	})
}
