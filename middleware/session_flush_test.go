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

package middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestSessionSavedBeforeFlush checks that a handler that flushes before its
// first write still sends the session cookie.
func TestSessionSavedBeforeFlush(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(RequireSession(cacheTestStore(nil), nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("Flush: %v", err)
		}
		_, _ = w.Write([]byte("ok"))
	})))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(resp.Cookies()) == 0 {
		t.Errorf("status = %d with %d cookies, want 200 with the session cookie", resp.StatusCode, len(resp.Cookies()))
	}
}

// TestSessionSaveFailureOnFlush checks that a flush does not commit a success
// status when the session can't be saved.
func TestSessionSaveFailureOnFlush(t *testing.T) {
	t.Parallel()

	store := cacheTestStore(func() ([][]byte, error) { return nil, errors.New("no keys") })
	w := httptest.NewRecorder()
	RequireSession(store, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := http.NewResponseController(w).Flush(); err == nil {
			t.Error("Flush succeeded although the session was not saved")
		}
	})).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", w.Code)
	}
}
