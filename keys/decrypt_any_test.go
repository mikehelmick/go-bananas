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

package keys

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"slices"
	"strings"
	"testing"
)

// decryptCall records one Decrypt call made to a fake manager.
type decryptCall struct {
	id  string
	aad []byte
}

// fakeManager decrypts with the keys in plaintexts and fails for all others.
// It does not implement AADBinder.
type fakeManager struct {
	KeyManager
	plaintexts map[string]string
	onDecrypt  func()
	calls      []decryptCall
}

func (m *fakeManager) NewSigner(context.Context, string) (crypto.Signer, error) {
	return nil, errors.New("not used")
}

func (m *fakeManager) Decrypt(_ context.Context, id string, _, aad []byte) ([]byte, error) {
	m.calls = append(m.calls, decryptCall{id: id, aad: aad})
	if m.onDecrypt != nil {
		m.onDecrypt()
	}
	p, ok := m.plaintexts[id]
	if !ok {
		return nil, errors.New("provider-secret-detail")
	}
	return []byte(p), nil
}

func (m *fakeManager) calledIDs() []string {
	ids := make([]string, 0, len(m.calls))
	for _, c := range m.calls {
		ids = append(ids, c.id)
	}
	return ids
}

// fakeBinder adds AADBinder to fakeManager. Keys missing from binds are unknown.
type fakeBinder struct {
	fakeManager
	binds   map[string]bool
	onBinds func()
}

func (m *fakeBinder) BindsAAD(_ context.Context, id string) (bool, error) {
	if m.onBinds != nil {
		m.onBinds()
	}
	b, ok := m.binds[id]
	if !ok {
		// true with an error must still not be trusted.
		return true, ErrKeyTypeUnknown
	}
	return b, nil
}

func TestDecryptAny(t *testing.T) {
	t.Parallel()

	aad := []byte("row-1")
	cases := []struct {
		name       string
		noBinder   bool
		plaintexts map[string]string
		binds      map[string]bool
		aad        []byte
		try        []DecryptKey
		wantKey    string // empty means ErrNoKeyMatched
		wantCalls  []decryptCall
	}{
		{
			name:       "first_match_stops",
			plaintexts: map[string]string{"a": "pa", "b": "pb"},
			try:        []DecryptKey{{ID: "a"}, {ID: "b"}},
			wantKey:    "a",
			wantCalls:  []decryptCall{{id: "a"}},
		},
		{
			name:       "second_after_first_fails",
			plaintexts: map[string]string{"b": "pb"},
			try:        []DecryptKey{{ID: "a"}, {ID: "b"}},
			wantKey:    "b",
			wantCalls:  []decryptCall{{id: "a"}, {id: "b"}},
		},
		{
			name:       "aad_passed_to_binding_key",
			plaintexts: map[string]string{"a": "pa"},
			binds:      map[string]bool{"a": true},
			aad:        aad,
			try:        []DecryptKey{{ID: "a"}},
			wantKey:    "a",
			wantCalls:  []decryptCall{{id: "a", aad: aad}},
		},
		{
			name:       "aad_skips_unbound_and_unknown_keys",
			plaintexts: map[string]string{"unbound": "p", "unknown": "p", "bound": "pb"},
			binds:      map[string]bool{"unbound": false, "bound": true},
			aad:        aad,
			try:        []DecryptKey{{ID: "unbound"}, {ID: "unknown"}, {ID: "bound"}},
			wantKey:    "bound",
			wantCalls:  []decryptCall{{id: "bound", aad: aad}},
		},
		{
			name:       "aad_without_binder_calls_nothing",
			noBinder:   true,
			plaintexts: map[string]string{"a": "pa"},
			aad:        aad,
			try:        []DecryptKey{{ID: "a"}},
		},
		{
			name:       "no_aad_key_gets_nil_aad",
			plaintexts: map[string]string{"old": "po"},
			binds:      map[string]bool{"new": true, "old": false},
			aad:        aad,
			try:        []DecryptKey{{ID: "new"}, {ID: "old", NoAAD: true}},
			wantKey:    "old",
			wantCalls:  []decryptCall{{id: "new", aad: aad}, {id: "old"}},
		},
		{
			name:       "no_aad_key_without_binder",
			noBinder:   true,
			plaintexts: map[string]string{"old": "po"},
			aad:        aad,
			try:        []DecryptKey{{ID: "old", NoAAD: true}},
			wantKey:    "old",
			wantCalls:  []decryptCall{{id: "old"}},
		},
		{
			name:      "without_aad_every_key_is_called",
			binds:     map[string]bool{"unbound": false},
			aad:       []byte{},
			try:       []DecryptKey{{ID: "unbound"}, {ID: "unknown"}},
			wantCalls: []decryptCall{{id: "unbound"}, {id: "unknown"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			b := &fakeBinder{fakeManager: fakeManager{plaintexts: tc.plaintexts}, binds: tc.binds}
			var km KeyManager = b
			if tc.noBinder {
				km = &b.fakeManager
			}

			got, id, err := DecryptAny(t.Context(), km, []byte("ct"), tc.aad, tc.try...)
			if tc.wantKey == "" {
				if !errors.Is(err, ErrNoKeyMatched) {
					t.Errorf("err = %v, want ErrNoKeyMatched", err)
				}
			} else if err != nil {
				t.Errorf("DecryptAny: %v", err)
			}
			if id != tc.wantKey {
				t.Errorf("key ID = %q, want %q", id, tc.wantKey)
			}
			if want := tc.plaintexts[tc.wantKey]; string(got) != want {
				t.Errorf("plaintext = %q, want %q", got, want)
			}
			if !slices.EqualFunc(b.calls, tc.wantCalls, func(x, y decryptCall) bool {
				return x.id == y.id && bytes.Equal(x.aad, y.aad)
			}) {
				t.Errorf("Decrypt calls = %q, want %q", b.calls, tc.wantCalls)
			}
			for _, c := range b.calls {
				if len(c.aad) == 0 && c.aad != nil {
					t.Errorf("key %q got empty AAD, want nil", c.id)
				}
			}
		})
	}
}

func TestDecryptAnyKeyCount(t *testing.T) {
	t.Parallel()

	for _, n := range []int{0, 9} {
		m := &fakeManager{plaintexts: map[string]string{"": "p"}}
		_, _, err := DecryptAny(t.Context(), m, []byte("ct"), nil, make([]DecryptKey, n)...)
		if err == nil {
			t.Errorf("%d keys: want an error", n)
		}
		if errors.Is(err, ErrNoKeyMatched) {
			t.Errorf("%d keys: got ErrNoKeyMatched, want a usage error", n)
		}
		if len(m.calls) != 0 {
			t.Errorf("%d keys: made %d calls, want none", n, len(m.calls))
		}
	}

	// Eight is the documented maximum, and all eight are tried.
	m := &fakeManager{}
	if _, _, err := DecryptAny(t.Context(), m, []byte("ct"), nil, make([]DecryptKey, 8)...); !errors.Is(err, ErrNoKeyMatched) {
		t.Errorf("8 keys: err = %v, want ErrNoKeyMatched", err)
	}
	if len(m.calls) != 8 {
		t.Errorf("8 keys: made %d calls, want 8", len(m.calls))
	}
}

func TestDecryptAnyFailureCounts(t *testing.T) {
	t.Parallel()

	m := &fakeBinder{binds: map[string]bool{"bound": true, "unbound": false}}
	_, _, err := DecryptAny(t.Context(), m, []byte("ct"), []byte("aad"),
		DecryptKey{ID: "bound"}, DecryptKey{ID: "unbound"}, DecryptKey{ID: "unknown"}, DecryptKey{ID: "old", NoAAD: true})
	if !errors.Is(err, ErrNoKeyMatched) {
		t.Fatalf("err = %v, want ErrNoKeyMatched", err)
	}
	for _, want := range []string{"2 tried", "2 skipped"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	for _, leak := range []string{"provider-secret-detail", ErrKeyTypeUnknown.Error()} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error %q contains per-key text %q", err, leak)
		}
	}
}

func TestDecryptAnyContext(t *testing.T) {
	t.Parallel()

	try := []DecryptKey{{ID: "a"}, {ID: "b"}}

	t.Run("before", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		m := &fakeManager{plaintexts: map[string]string{"a": "pa"}}
		_, _, err := DecryptAny(ctx, m, []byte("ct"), nil, try...)
		if err != context.Canceled { //nolint:errorlint // The error must be returned as it is.
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if len(m.calls) != 0 {
			t.Errorf("called %q, want none", m.calledIDs())
		}
	})

	t.Run("during_decrypt", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		m := &fakeManager{onDecrypt: cancel}
		_, _, err := DecryptAny(ctx, m, []byte("ct"), nil, try[:1]...)
		if err != context.Canceled { //nolint:errorlint // The error must be returned as it is.
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})

	t.Run("during_binds_aad", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		m := &fakeBinder{onBinds: cancel}
		_, _, err := DecryptAny(ctx, m, []byte("ct"), []byte("aad"), try[:1]...)
		if err != context.Canceled { //nolint:errorlint // The error must be returned as it is.
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
}

func TestDecryptAnyFilesystem(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	km := newFS(t)
	ekm := km.(EncryptionKeyManager)
	ids := make([]string, 0, 2)
	for _, name := range []string{"new", "old"} {
		id, err := ekm.CreateEncryptionKey(ctx, "app", name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ekm.CreateKeyVersion(ctx, id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	newKey, oldKey := ids[0], ids[1]
	aad := []byte("row-1")

	bound, err := km.Encrypt(ctx, oldKey, []byte("bound"), aad)
	if err != nil {
		t.Fatal(err)
	}
	unbound, err := km.Encrypt(ctx, oldKey, []byte("unbound"), nil)
	if err != nil {
		t.Fatal(err)
	}

	got, id, err := DecryptAny(ctx, km, bound, aad, DecryptKey{ID: newKey}, DecryptKey{ID: oldKey})
	if err != nil || string(got) != "bound" || id != oldKey {
		t.Errorf("DecryptAny = %q, %q, %v; want %q, %q", got, id, err, "bound", oldKey)
	}
	if _, _, err := DecryptAny(ctx, km, bound, []byte("row-2"), DecryptKey{ID: newKey}, DecryptKey{ID: oldKey}); !errors.Is(err, ErrNoKeyMatched) {
		t.Errorf("wrong AAD: err = %v, want ErrNoKeyMatched", err)
	}

	// Data written without AAD needs NoAAD once the caller passes AAD.
	if _, _, err := DecryptAny(ctx, km, unbound, aad, DecryptKey{ID: oldKey}); !errors.Is(err, ErrNoKeyMatched) {
		t.Errorf("without NoAAD: err = %v, want ErrNoKeyMatched", err)
	}
	got, id, err = DecryptAny(ctx, km, unbound, aad, DecryptKey{ID: newKey}, DecryptKey{ID: oldKey, NoAAD: true})
	if err != nil || string(got) != "unbound" || id != oldKey {
		t.Errorf("DecryptAny with NoAAD = %q, %q, %v; want %q, %q", got, id, err, "unbound", oldKey)
	}
}
