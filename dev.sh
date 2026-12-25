#!/usr/bin/env bash
# Development helper: every Go tool runs inside the official Docker image.
set -euo pipefail
cd "$(dirname "$0")"
# Pinned by digest: a tag can be moved. Bump both together.
IMAGE="golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f"
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
run() {
  docker run --rm -u "$(id -u):$(id -g)" \
    -e HOME=/tmp -e GOCACHE=/src/.cache/build -e GOMODCACHE=/src/.cache/mod \
    -e GOTOOLCHAIN=local -e CGO_ENABLED=0 -e GOFLAGS=-trimpath \
    -v "$PWD":/src -w /src "$IMAGE" "$@"
}
case "${1:-}" in
  test)  shift; run go test ./... "$@" ;;
  vet)   run go vet ./... ;;
  fmt)   run gofmt -l -w cmd internal ;;
  build) run go build -ldflags "-s -w -X agent/internal/buildinfo.Version=${VERSION}" -o dist/agent-linux-amd64 ./cmd/agent ;;
  *)     echo "usage: $0 test|vet|fmt|build" >&2; exit 2 ;;
esac
