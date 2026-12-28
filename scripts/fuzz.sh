#!/usr/bin/env bash
# Copyright 2026 the go-bananas authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Runs the native Go fuzz targets of the root module and examples/ssr-oidc, one
# at a time because -fuzz accepts a single package and target. It runs all of
# them, then fails if any failed.
#
#   FUZZTIME     time per target (default 30s)
#   FUZZ_FILTER  only targets whose "package name" matches this regular expression
#   FUZZ_SHARD   i/n: only every n-th target, starting with the i-th (default 1/1)
#   FUZZ_QUIET   1: print only the package, target and result. Use it where logs
#                are public: the full output holds the input that found the bug.
#   FUZZ_LIST    1: print the selected targets and exit

set -euo pipefail
cd "$(dirname "$0")/.."

fuzztime="${FUZZTIME:-30s}"
filter="${FUZZ_FILTER:-.}"
shard="${FUZZ_SHARD:-1/1}"
if ! [[ "$shard" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] || ((BASH_REMATCH[1] > BASH_REMATCH[2])); then
  echo "FUZZ_SHARD must be i/n with 1 <= i <= n, got \"$shard\"" >&2
  exit 2
fi
index="${BASH_REMATCH[1]}"
count="${BASH_REMATCH[2]}"

# list prints "dir package target" for each target of the module in $1.
list() {
  local out
  if ! out="$(cd "$1" && go test -tags=google -list '^Fuzz' ./... 2>&1)"; then
    echo "$out" >&2
    return 1
  fi
  awk -v dir="$1" '
    /^Fuzz/ { names[++n] = $1; next }
    /^ok/   { for (i = 1; i <= n; i++) print dir, $2, names[i]; n = 0 }' <<<"$out"
}

root="$(list .)"
example="$(list ./examples/ssr-oidc)"
targets="$(printf '%s\n%s\n' "$root" "$example" | sed '/^$/d' | LC_ALL=C sort |
  awk -v re="$filter" '($2 " " $3) ~ re' | awk -v i="$index" -v n="$count" '(NR - 1) % n == i - 1')"
if [[ -z "$targets" ]]; then
  echo "no fuzz targets selected" >&2
  exit 1
fi
if [[ "${FUZZ_LIST:-}" == 1 ]]; then
  echo "$targets"
  exit 0
fi

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
failed=()

while read -r dir pkg name; do
  echo "==> $pkg $name"
  # Minimization is capped so a crasher does not stall the run.
  cmd=(go test -tags=google -run '^$' -fuzz "^$name\$" -fuzztime "$fuzztime" -fuzzminimizetime 5s "$pkg")
  if [[ "${FUZZ_QUIET:-}" == 1 ]]; then
    if (cd "$dir" && "${cmd[@]}") >"$log" 2>&1 </dev/null; then echo "ok"; else failed+=("$pkg $name"); echo "FAIL"; fi
  else
    (cd "$dir" && "${cmd[@]}") </dev/null || failed+=("$pkg $name")
  fi
done <<<"$targets"

if ((${#failed[@]} > 0)); then
  printf '\n%d fuzz target(s) failed:\n' "${#failed[@]}"
  printf '  %s\n' "${failed[@]}"
  exit 1
fi
