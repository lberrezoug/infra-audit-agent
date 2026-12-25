#!/usr/bin/env bash
# One-command security check of the agent, run before every release.
# Every tool runs inside a throwaway Docker container; nothing is installed on the host.
# The Go vulnerability database is downloaded once a day and read locally:
# neither our code nor the list of our modules is sent anywhere.
# Exit code: 0 when every check passes, 1 otherwise.
set -uo pipefail
cd "$(dirname "$0")"

# Pinned by digest: a tag can be moved. Bump both together.
IMAGE="golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f"
# Tool versions are pinned; bump them on purpose, never automatically.
GOVULNCHECK="golang.org/x/vuln/cmd/govulncheck@v1.10.0"
STATICCHECK="honnef.co/go/tools/cmd/staticcheck@v0.8.2"
GOSEC="github.com/securego/gosec/v2/cmd/gosec@v2.30.0"
VULNDB_URL="https://vuln.go.dev/vulndb.zip"

run() {
  docker run --rm -u "$(id -u):$(id -g)" \
    -e HOME=/tmp -e GOCACHE=/src/.cache/build -e GOMODCACHE=/src/.cache/mod \
    -e GOBIN=/src/.cache/bin -e GOTOOLCHAIN=local -e GOFLAGS=-trimpath \
    -e CGO_ENABLED="${CGO:-0}" \
    -v "$PWD":/src -w /src "$IMAGE" "$@"
}

failed=()
step() {
  local name="$1"; shift
  echo "==> $name"
  if "$@"; then echo "    ok"; else echo "    FAILED"; failed+=("$name"); fi
}

fmt_check() {
  local out
  out="$(run gofmt -l cmd internal)" || return 1
  [ -z "$out" ] || { echo "$out"; return 1; }
}

install_tools() {
  run sh -c "go install $GOVULNCHECK && go install $STATICCHECK && go install $GOSEC"
}

# Refresh the local copy of the Go vulnerability database (at most once a day).
vulndb_sync() {
  local stamp=".cache/vulndb/.fetched"
  if [ -f "$stamp" ] && [ -n "$(find "$stamp" -mmin -1440)" ]; then return 0; fi
  run sh -c "set -e; rm -rf .cache/vulndb.new; mkdir -p .cache/vulndb.new
    curl -fsSL --proto '=https' --max-time 300 -o .cache/vulndb.new/db.zip '$VULNDB_URL'
    cd .cache/vulndb.new && python3 -m zipfile -e db.zip . && rm db.zip
    test -f index/modules.json.gz || test -f index/modules.json" || return 1
  rm -rf .cache/vulndb && mv .cache/vulndb.new .cache/vulndb && touch "$stamp"
}

GITLEAKS_IMAGE="zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
# Secrets in the whole git history; reviewed false positives are in .gitleaksignore.
secrets_check() {
  docker run --rm -u "$(id -u):$(id -g)" -v "$PWD":/repo:ro "$GITLEAKS_IMAGE" \
    git /repo --redact --no-banner --log-level warn
}
# Forbidden words (such as a person's name) in the whole history. The list stays
# outside the repository, one word per line, in $FORBIDDEN_WORDS_FILE.
words_check() {
  local list="${FORBIDDEN_WORDS_FILE:-}"
  if [ -z "$list" ] || [ ! -f "$list" ]; then echo "    skipped: FORBIDDEN_WORDS_FILE not set"; return 0; fi
  local hits
  hits="$(git log --all -p --format='commit %H %an %ae' | grep -i -c -F -f "$list")" || true
  [ "${hits:-0}" -eq 0 ] || { echo "    $hits line(s) of the history contain a forbidden word"; return 1; }
}

step "gofmt" fmt_check
step "go vet" run go vet ./...
race_tests() { CGO=1 run go test -race -count=1 ./...; }
step "tests with the race detector" race_tests
step "install pinned tools" install_tools
step "staticcheck" run .cache/bin/staticcheck ./...
step "gosec" run .cache/bin/gosec -quiet -exclude-generated -tests=false -exclude-dir=.cache -exclude-dir=testdata ./cmd/... ./internal/...
step "Go vulnerability database (local copy)" vulndb_sync
step "govulncheck (offline)" run .cache/bin/govulncheck -db file:///src/.cache/vulndb ./...
step "secrets in the git history (gitleaks)" secrets_check
step "forbidden words in the git history" words_check

echo
if [ "${#failed[@]}" -eq 0 ]; then
  echo "Security check passed."
else
  echo "Security check FAILED: ${failed[*]}"
  exit 1
fi
