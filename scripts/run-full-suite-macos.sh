#!/usr/bin/env bash
set -euo pipefail

# Run the full MacEmu Go unit and race suite on a local Apple Silicon Mac.
# Results validate host-side Darwin behavior only; they are not Cloud guest evidence.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "Run the full Darwin suite on an Apple Silicon Mac (Darwin arm64)." >&2
  exit 2
fi

go_version="$(go version)"
case "${go_version}" in
  *"go1.26.5 "*) ;;
  *)
    echo "MacEmu validation requires Go 1.26.5; select the pinned toolchain first." >&2
    exit 2
    ;;
esac

if [[ "$(go env CGO_ENABLED)" != "1" ]]; then
  echo "The Go race detector requires CGO_ENABLED=1 on Darwin." >&2
  exit 2
fi
if ! xcrun --find clang >/dev/null 2>&1; then
  echo "Install the Xcode Command Line Tools before running the race suite." >&2
  exit 2
fi

printf 'Host: %s/%s\nGo: %s\n' "$(uname -s)" "$(uname -m)" "${go_version}"
go test -race -timeout=300s ./...
go vet ./...
