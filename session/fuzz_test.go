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

package session

import (
	"bytes"
	"encoding/gob"
	"testing"
	"time"

	"github.com/gorilla/sessions"
)

// maxFuzzInput is the largest input a target looks at.
const maxFuzzInput = 64 << 10

// fuzzValueKinds is the number of types fuzzValue can return.
const fuzzValueKinds = 14

// fuzzValue returns a session value of a type chosen by kind. Apart from nil,
// every type is one that gob can put in a cookie: a basic type, or one that the
// framework registers.
func fuzzValue(kind uint8, s string, n int64) any {
	switch kind % fuzzValueKinds {
	case 0:
		return s
	case 1:
		return []byte(s)
	case 2:
		return n
	case 3:
		return int(n)
	case 4:
		return uint64(n) //nolint:gosec // wrapping is fine, any value will do
	case 5:
		return int32(n) //nolint:gosec // wrapping is fine, any value will do
	case 6:
		return float64(n)
	case 7:
		return n%2 == 0
	case 8:
		return complex(float64(n), 1)
	case 9:
		return []string{s}
	case 10:
		return []int64{n}
	case 11:
		return sessionKey(s)
	case 12:
		return map[string]struct{}{s: {}}
	default:
		return nil
	}
}

// gobRoundTrip returns values as a cookie store would load them.
func gobRoundTrip(tb testing.TB, values map[any]any) map[any]any {
	tb.Helper()
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(values); err != nil {
		tb.Fatalf("gob encode %v: %v", values, err)
	}
	got := make(map[any]any)
	if err := gob.NewDecoder(&buf).Decode(&got); err != nil {
		tb.Fatalf("gob decode: %v", err)
	}
	return got
}

// FuzzSessionGetters stores a value of any type under every session key. A
// getter must return the value if it has the documented type, and the zero value
// if not. The stores must then work on top of whatever was there.
func FuzzSessionGetters(f *testing.F) {
	for kind := range uint8(fuzzValueKinds) {
		f.Add(kind, "value", int64(1735689600))
	}
	f.Add(uint8(0), "", int64(0))
	f.Add(uint8(1), "", int64(0))
	f.Add(uint8(2), "\xff\x00", int64(-1))
	f.Add(uint8(2), "", int64(-1<<63))
	f.Add(uint8(2), "", int64(1<<63-1))

	f.Fuzz(func(t *testing.T, kind uint8, s string, n int64) {
		if len(s) > maxFuzzInput {
			t.Skip("input too large")
		}

		value := fuzzValue(kind, s, n)
		values := make(map[any]any)
		for _, k := range []sessionKey{
			sessionKeyCreatedAt, sessionKeyCSRFToken, sessionKeyLastActivity,
			sessionKeyNonce, sessionKeyRegion,
		} {
			values[k] = value
		}
		// gob cannot encode a nil interface value, so nil stays in memory.
		if value != nil {
			values = gobRoundTrip(t, values)
		}
		session := &sessions.Session{Values: values}

		// The expected results come from the input, not from the session.
		var wantToken []byte
		var wantString string
		var wantUnix int64
		switch v := value.(type) {
		case []byte:
			wantToken = v
		case string:
			wantString = v
		case int64:
			wantUnix = v
		}

		if got := CSRFToken(session); !bytes.Equal(got, wantToken) {
			t.Errorf("CSRFToken with a stored %T = %q, want %q", value, got, wantToken)
		}
		if got := Nonce(session); got != wantString {
			t.Errorf("Nonce with a stored %T = %q, want %q", value, got, wantString)
		}
		if got := Region(session); got != wantString {
			t.Errorf("Region with a stored %T = %q, want %q", value, got, wantString)
		}
		for name, get := range map[string]func(*sessions.Session) time.Time{
			"CreatedAt": CreatedAt, "LastActivity": LastActivity,
		} {
			got := get(session)
			if wantUnix == 0 && !got.IsZero() {
				t.Errorf("%s with a stored %T = %v, want the zero time", name, value, got)
			}
			if wantUnix != 0 && got.Unix() != wantUnix {
				t.Errorf("%s with a stored %d = %d", name, wantUnix, got.Unix())
			}
		}

		// Malformed tokens and times are documented to be cleared. A nil value
		// reads as absent, so it may stay.
		if _, ok := value.([]byte); !ok && value != nil {
			if _, ok := session.Values[sessionKeyCSRFToken]; ok {
				t.Errorf("a malformed CSRF token of type %T was not cleared", value)
			}
		}
		if wantUnix == 0 && value != nil {
			for _, k := range []sessionKey{sessionKeyCreatedAt, sessionKeyLastActivity} {
				if _, ok := session.Values[k]; ok {
					t.Errorf("a malformed %s of type %T was not cleared", k, value)
				}
			}
		}

		checkStores(t, session, s, n)
		checkStores(t, &sessions.Session{}, s, n)

		// Every accessor tolerates a nil session.
		storeAll(nil, s, n)
		clearAll(nil)
		if CSRFToken(nil) != nil || Nonce(nil) != "" || Region(nil) != "" ||
			!CreatedAt(nil).IsZero() || !LastActivity(nil).IsZero() {
			t.Error("a getter returned a value for a nil session")
		}
	})
}

func storeAll(session *sessions.Session, s string, n int64) {
	StoreCSRFToken(session, []byte(s))
	StoreNonce(session, s)
	StoreRegion(session, s)
	StoreLastActivity(session, time.Unix(n, 0))
	StoreCreatedAt(session, time.Unix(n, 0))
}

func clearAll(session *sessions.Session) {
	ClearCSRFToken(session)
	ClearNonce(session)
	ClearRegion(session)
	ClearLastActivity(session)
}

// checkStores checks that every value stored on session reads back, and that
// clearing removes it.
func checkStores(t *testing.T, session *sessions.Session, s string, n int64) {
	t.Helper()

	clearAll(session)
	storeAll(session, s, n)
	if got := CSRFToken(session); !bytes.Equal(got, []byte(s)) {
		t.Errorf("CSRFToken after storing %q = %q", s, got)
	}
	if got := Nonce(session); got != s {
		t.Errorf("Nonce after storing %q = %q", s, got)
	}
	if got := Region(session); got != s {
		t.Errorf("Region after storing %q = %q", s, got)
	}
	// The Unix epoch is not distinguishable from "not set".
	if n != 0 {
		if got := LastActivity(session).Unix(); got != n {
			t.Errorf("LastActivity after storing %d = %d", n, got)
		}
		if got := CreatedAt(session).Unix(); got != n {
			t.Errorf("CreatedAt after storing %d = %d", n, got)
		}
	}

	clearAll(session)
	if CSRFToken(session) != nil || Nonce(session) != "" || Region(session) != "" ||
		!LastActivity(session).IsZero() {
		t.Error("a getter returned a value after it was cleared")
	}
}
