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

	"github.com/unrolled/secure"
)

// secureConfig holds the settings for [SecureHeaders]. It wraps the
// unrolled/secure options so that type is not part of this package's API.
type secureConfig struct {
	opts secure.Options
}

// SecureOption customizes [SecureHeaders]. Options are applied after the
// defaults, in order.
type SecureOption func(*secureConfig)

// WithTrustedHostHeaders makes [SecureHeaders] take the request host from the
// first non-empty header in headers (for example "X-Forwarded-Host") instead of
// the Host header. That host is used for the HTTPS redirect, so only trust a
// header that your proxy always sets or strips.
//
// It must be combined with [WithAllowedHosts] (or [WithSSLHost]); otherwise a
// client that reaches the server with a forged header controls the redirect
// target.
func WithTrustedHostHeaders(headers ...string) SecureOption {
	return func(c *secureConfig) {
		c.opts.HostsProxyHeaders = append([]string(nil), headers...)
	}
}

// WithHSTSPreload adds the "preload" directive to Strict-Transport-Security.
// Only enable it once the domain, and every subdomain, is HTTPS-only and you
// intend to submit it to the browser preload list; removal is slow.
func WithHSTSPreload() SecureOption {
	return func(c *secureConfig) {
		c.opts.STSPreload = true
	}
}

// WithSSLHost sets the host used in HTTP-to-HTTPS redirects, instead of the
// request's host. Use it to pin redirects to the canonical host.
func WithSSLHost(host string) SecureOption {
	return func(c *secureConfig) {
		c.opts.SSLHost = host
	}
}

// WithAllowedHosts rejects requests whose host (after [WithTrustedHostHeaders],
// if set) is not one of hosts, compared case-insensitively, with 400 Bad
// Request. Entries must match the host exactly, including any port. The check
// is skipped in dev mode.
//
// Its semantics differ from [TemplateConfig.AllowedHosts], which usually lists
// the same hosts: this option is proxy-aware (it honors
// [WithTrustedHostHeaders]) and rejects an unlisted host with 400, while
// TemplateConfig.AllowedHosts reads r.Host only and never rejects; it falls
// back to the first entry for the rendered endpoint.
func WithAllowedHosts(hosts ...string) SecureOption {
	return func(c *secureConfig) {
		c.opts.AllowedHosts = append([]string(nil), hosts...)
	}
}

// WithCrossOriginOpenerPolicy sets the Cross-Origin-Opener-Policy header to
// policy on every response from a route behind [SecureHeaders]. The router's own
// 404 and 405 pages have it only if the app wraps those handlers too.
// "same-origin" stops pages of other origins that open, or are opened by, this
// app from holding a reference to its window. An empty policy sends no header,
// which is the default. The value is not checked.
//
// "same-origin" also cuts the link between a page and a pop-up that visits
// another origin, such as a sign-in window at an identity provider.
func WithCrossOriginOpenerPolicy(policy string) SecureOption {
	return func(c *secureConfig) {
		c.opts.CrossOriginOpenerPolicy = policy
	}
}

// WithPermissionsPolicy sets the Permissions-Policy header to policy on every
// response from a route behind [SecureHeaders], with the same exception as
// [WithCrossOriginOpenerPolicy]. Use it to turn off browser features the app does
// not need, for example "camera=(), geolocation=(), microphone=()". An empty policy sends no
// header, which is the default. The value is not checked, and browsers ignore
// a header they cannot parse.
func WithPermissionsPolicy(policy string) SecureOption {
	return func(c *secureConfig) {
		c.opts.PermissionsPolicy = policy
	}
}

// DefaultCSRFMaxBodyBytes is the default request body limit [HandleCSRF]
// applies when it must read the token from the form (1 MiB).
const DefaultCSRFMaxBodyBytes int64 = 1 << 20

// csrfConfig holds the settings for [HandleCSRF].
type csrfConfig struct {
	maxBodyBytes int64

	// crossOrigin is nil when the cross-origin check is off. crossOriginNil
	// records that the caller asked for it with a nil value.
	crossOrigin    *http.CrossOriginProtection
	crossOriginNil bool
}

// CSRFOption customizes [HandleCSRF].
type CSRFOption func(*csrfConfig)

// WithCSRFMaxBodyBytes sets the request body limit [HandleCSRF] applies to
// non-safe requests without a [CSRFHeaderField] header, whose token must be
// read from the form. The limit covers the whole body, so it also applies to
// handlers that read it. A request whose form exceeds it gets 413. Requests
// carrying the header token are not limited by HandleCSRF. Values less than or
// equal to zero keep [DefaultCSRFMaxBodyBytes].
//
// To accept larger uploads, mount the upload routes on a subrouter with its own
// HandleCSRF and a higher limit, rather than raising it for every route.
func WithCSRFMaxBodyBytes(n int64) CSRFOption {
	return func(c *csrfConfig) {
		if n > 0 {
			c.maxBodyBytes = n
		}
	}
}

// WithCrossOriginProtection makes [HandleCSRF] also refuse non-safe requests
// that a browser sent from another origin, as reported by
// [http.CrossOriginProtection.Check]. It is off by default.
//
// The check adds to the token check and does not replace it: a request with
// neither a Sec-Fetch-Site nor an Origin header passes it, and a request it
// allows still needs a token. It covers a case the token cannot: a hostile
// subdomain that plants its own session cookie and the matching token.
//
// The check runs before the token check and before the body is read. A refused
// request gets the same 401 response as one with a bad token; only the log
// tells them apart. A handler set with SetDenyHandler is therefore never
// called, and HandleCSRF cannot warn about one, because p does not reveal it.
//
// Trusted origins and bypass patterns on p apply to every route behind this
// HandleCSRF. Behind a proxy that changes the Host header, add the public
// origin with AddTrustedOrigin; browsers without Sec-Fetch-Site are refused
// otherwise. Bypass patterns see the method set by [MutateMethod].
//
// A nil p leaves the check off and logs a warning at startup.
func WithCrossOriginProtection(p *http.CrossOriginProtection) CSRFOption {
	return func(c *csrfConfig) {
		c.crossOrigin = p
		c.crossOriginNil = p == nil
	}
}
