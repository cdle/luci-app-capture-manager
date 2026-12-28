#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
command -v go >/dev/null 2>&1 || PATH="$HOME/.local/go/bin:$PATH"
if ! command -v go >/dev/null 2>&1; then
  echo 'Go 1.23+ is required' >&2
  exit 2
fi
if [ "${CM_TEST_PG_PORT:-}" != "" ]; then
  case "$CM_TEST_PG_PORT" in *[!0-9]*) echo 'CM_TEST_PG_PORT must be numeric' >&2; exit 2 ;; esac
fi
TMPDIR="$(mktemp -d /tmp/capture-manager-test.XXXXXX)"
export TMPDIR
trap 'rm -rf "$TMPDIR"' EXIT
export GOCACHE="${GOCACHE:-$TMPDIR/go-build}"
export GOFLAGS=-mod=readonly
cd capture-manager/src
printf '== gofmt ==\n'
if [ -n "$(find . -name '*.go' -exec gofmt -l {} +)" ]; then
  find . -name '*.go' -exec gofmt -d {} +
  exit 1
fi
printf '== go vet ==\n'
go vet ./...
printf '== go test ==\n'
go test -count=1 ./...
printf '== module verify ==\n'
go mod verify
