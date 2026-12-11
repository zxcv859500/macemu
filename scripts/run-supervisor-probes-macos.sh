#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "Run this process-group qualification on an Apple Silicon Mac (Darwin arm64)." >&2
  exit 2
fi

go_version="$(go version)"
case "$go_version" in
  *"go1.26.5 "*) ;;
  *)
    echo "This repository requires Go 1.26.5; select the pinned toolchain before running." >&2
    exit 2
    ;;
esac

go test -race ./internal/qmp ./internal/supervisor
go vet ./internal/qmp ./internal/supervisor
