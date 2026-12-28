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

	"github.com/NYTimes/gziphandler"
	"github.com/gorilla/mux"
)

// GzipResponse gzip-compresses responses for clients that advertise gzip support
// via the Accept-Encoding header.
func GzipResponse() mux.MiddlewareFunc {
	return func(next http.Handler) http.Handler {
		return gziphandler.GzipHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(sendInformational(w), r)
		}))
	}
}

// sendInformational wraps a gziphandler writer so that interim (1xx) statuses
// are sent at once. gziphandler holds back the first status it is given and
// ignores the rest, so an interim status would replace the final one. Any other
// writer is returned unchanged.
func sendInformational(w http.ResponseWriter) http.ResponseWriter {
	// The wrappers embed the concrete types to keep their optional interfaces,
	// such as http.Flusher.
	switch gw := w.(type) {
	case *gziphandler.GzipResponseWriter:
		return gzipWriter{gw}
	case gziphandler.GzipResponseWriterWithCloseNotify:
		return gzipCloseNotifyWriter{gw}
	default:
		return w
	}
}

type gzipWriter struct {
	*gziphandler.GzipResponseWriter
}

func (w gzipWriter) WriteHeader(code int) {
	writeGzipHeader(w.GzipResponseWriter, code)
}

type gzipCloseNotifyWriter struct {
	gziphandler.GzipResponseWriterWithCloseNotify
}

func (w gzipCloseNotifyWriter) WriteHeader(code int) {
	writeGzipHeader(w.GzipResponseWriter, code)
}

func writeGzipHeader(w *gziphandler.GzipResponseWriter, code int) {
	if isInformational(code) {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	w.WriteHeader(code)
}
