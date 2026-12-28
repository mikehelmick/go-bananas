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
	"net/http"
	"strings"
)

// forbidSharedCaching rewrites Cache-Control so that no shared cache (a CDN or
// proxy) may store the response. It is for responses that set a session cookie:
// a shared cache that stored one could hand the session to other visitors.
//
// "public" and "s-maxage" are dropped and "private" is added; everything else,
// such as max-age, is kept, so browsers cache as before. The headers that only
// shared caches read are removed.
func forbidSharedCaching(h http.Header) {
	dropCDNHeaders(h)

	directives, ok := splitDirectives(strings.Join(h.Values("Cache-Control"), ", "))
	if !ok {
		// Caches may read a malformed value differently than we do.
		h.Set("Cache-Control", "private")
		return
	}

	kept := append(make([]string, 0, len(directives)+1), "private")
	for _, d := range directives {
		name, _, _ := strings.Cut(d, "=")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "public", "s-maxage", "private":
			// private="field" protects only that field, so it is replaced too.
		default:
			kept = append(kept, d)
		}
	}
	h.Set("Cache-Control", strings.Join(kept, ", "))
}

// dropCDNHeaders removes the headers that some CDNs and proxies obey instead of
// Cache-Control: CDN-Cache-Control (RFC 9213) and its vendor variants,
// Surrogate-Control, and X-Accel-Expires.
func dropCDNHeaders(h http.Header) {
	for name := range h {
		switch lower := strings.ToLower(name); {
		case strings.HasSuffix(lower, "cdn-cache-control"), lower == "surrogate-control", lower == "x-accel-expires":
			delete(h, name)
		}
	}
}

// splitDirectives splits a Cache-Control value on the commas outside quoted
// strings and trims each part. It reports false if a quoted string is not
// closed.
func splitDirectives(v string) ([]string, bool) {
	var (
		out             []string
		start           int
		quoted, escaped bool
	)
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	for i := range len(v) {
		switch c := v[i]; {
		case escaped:
			escaped = false
		case quoted && c == '\\':
			escaped = true
		case c == '"':
			quoted = !quoted
		case c == ',' && !quoted:
			add(v[start:i])
			start = i + 1
		}
	}
	add(v[start:])
	return out, !quoted
}
