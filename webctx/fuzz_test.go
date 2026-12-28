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

package webctx

import (
	"context"
	"fmt"
	"html/template"
	"regexp"
	"strings"
	"testing"
)

// maxFuzzInput is the largest input a target looks at.
const maxFuzzInput = 64 << 10

// fuzzWideVerb matches formats that may have a width of 1000 or more.
var fuzzWideVerb = regexp.MustCompile(`[0-9]{4}`)

var fuzzTitleTmpl = template.Must(template.New("title").Parse(`<title>{{.title}}</title>`))

// FuzzTemplateMapTitle checks how titles are built and that they stay escaped:
// a page title often carries user text, such as a display name.
func FuzzTemplateMapTitle(f *testing.F) {
	f.Add("Home", "", "", uint8(0))
	f.Add("", "ignored", "Site", uint8(1))
	f.Add("100% %s %d", "", "Site", uint8(1))
	f.Add("User %s", `</title><script>alert("x")</script>&'`, "Site", uint8(1))
	f.Add("%d %[3]s %!", "x", "<b>Site</b>", uint8(2))
	f.Add("Home", "", "Site", uint8(3))
	f.Add("Home", "", "Site", uint8(4))
	f.Add("\xff", "\x00", "\xfe", uint8(1))

	f.Fuzz(func(t *testing.T, format, arg, existing string, kind uint8) {
		if len(format)+len(arg)+len(existing) > maxFuzzInput {
			t.Skip("input too large")
		}
		// A width or precision, as in %999999d, makes fmt write that much
		// padding. Formats are the developer's, so that is not a finding.
		if len(format) > 1<<10 || fuzzWideVerb.MatchString(format) {
			t.Skip("format may ask for a lot of padding")
		}

		// The app can put any type under "title" before calling Title.
		var current any
		switch kind % 5 {
		case 0: // no title yet
		case 1:
			current = existing
		case 2:
			current = template.HTML(existing) //nolint:gosec // hostile on purpose
		case 3:
			current = []string{existing}
		case 4:
			current = map[string]any{existing: nil}
		}

		for _, args := range [][]any{nil, {arg}} {
			// A map from the context is always writable, also if the app stored
			// a nil one.
			ctx := context.Background()
			if len(args) > 0 {
				ctx = WithTemplateMap(ctx, nil)
			}
			m := TemplateMapFromContext(ctx)
			if current != nil {
				m["title"] = current
			}
			m.Title(format, args...)

			if format == "" {
				// A no-op. Compare the text, because the value may be a slice.
				if got, ok := m["title"]; ok != (current != nil) || fmt.Sprint(got) != fmt.Sprint(current) {
					t.Fatalf("Title(%q) changed the title from %v to %v", format, current, got)
				}
				continue
			}

			got, ok := m["title"].(string)
			if !ok {
				t.Fatalf("title is a %T, want a plain string, which templates escape", m["title"])
			}
			// Without arguments the format is used as it is.
			want := format
			if len(args) > 0 {
				want = fmt.Sprintf(format, args...)
			}
			if current != nil && fmt.Sprint(current) != "" {
				want += " | " + fmt.Sprint(current)
			} else if current != nil {
				// An empty title of another type than string still counts as one.
				if _, isString := current.(string); !isString {
					want += " | "
				}
			}
			if got != want {
				t.Fatalf("Title(%q, %q) on %v = %q, want %q", format, args, current, got, want)
			}

			var page strings.Builder
			if err := fuzzTitleTmpl.Execute(&page, m); err != nil {
				t.Fatalf("render: %v", err)
			}
			text := strings.TrimSuffix(strings.TrimPrefix(page.String(), "<title>"), "</title>")
			if strings.ContainsAny(text, `<>"'`) {
				t.Fatalf("title %q rendered unescaped: %q", got, text)
			}
		}
	})
}
