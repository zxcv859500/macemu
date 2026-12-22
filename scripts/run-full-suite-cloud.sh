#!/usr/bin/env bash
set -euo pipefail

# Run the Linux host-side checks without filling the writable workspace overlay.
# These checks do not establish actual macOS guest execution.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "Run the Cloud verification suite on Linux; use run-full-suite-macos.sh on Apple Silicon." >&2
  exit 2
fi

scratch_root="${MACEMU_CLOUD_TMP:-/dev/shm}"
if [[ "${scratch_root}" != /* || ! -d "${scratch_root}" || ! -w "${scratch_root}" ]]; then
  echo "Set MACEMU_CLOUD_TMP to an existing writable short-path temporary filesystem." >&2
  exit 2
fi
scratch_root="$(cd "${scratch_root}" && pwd -P)"

go_bin="${MACEMU_GO_BIN:-$(command -v go || true)}"
go_version=""
if [[ -n "${go_bin}" ]]; then
  go_version="$("${go_bin}" version 2>/dev/null || true)"
fi
if [[ -z "${MACEMU_GO_BIN:-}" && "${go_version}" != *"go1.26.5 "* ]]; then
  cached_go="${scratch_root}/macemu-go1.26.5/bin/go"
  if [[ -x "${cached_go}" ]]; then
    go_bin="${cached_go}"
    go_version="$("${go_bin}" version 2>/dev/null || true)"
  fi
fi
if [[ -z "${go_bin}" || "${go_bin}" != /* || ! -x "${go_bin}" ]]; then
  echo "Set MACEMU_GO_BIN to the pinned Go 1.26.5 executable." >&2
  exit 2
fi
resolved_go_bin="$(readlink -f -- "${go_bin}")"
if [[ -z "${resolved_go_bin}" || ! -x "${resolved_go_bin}" ]]; then
  echo "Cannot resolve the selected Go 1.26.5 executable: ${go_bin}." >&2
  exit 2
fi
go_bin="${resolved_go_bin}"
case "${go_version}" in
  *"go1.26.5 "*) ;;
  *)
    echo "MacEmu validation requires Go 1.26.5; selected ${go_bin}: ${go_version:-version unavailable}." >&2
    exit 2
    ;;
esac
PATH="$(dirname "${go_bin}"):${PATH}"
export PATH

if (( ${#scratch_root} > 16 )); then
  echo "MACEMU_CLOUD_TMP must be a short path so Unix-domain socket tests fit their address limit." >&2
  exit 2
fi

# Keep Unix-domain socket test paths short and move Go's compiler/test temporaries
# and caches off the workspace overlay. MACEMU_CLOUD_* overrides are available
# for Cloud environments with different tmpfs mount points.
export TMPDIR="${scratch_root}"
export GOTMPDIR="${scratch_root}"
if [[ -n "${MACEMU_BUILD_CACHE_ROOT:-}" ]]; then
  build_cache_root="${MACEMU_BUILD_CACHE_ROOT}"
  if [[ "${build_cache_root}" != /* || "${build_cache_root}" == *$'\n'* || "${build_cache_root}" == *$'\r'* || ! -d "${build_cache_root}" || -L "${build_cache_root}" || ! -w "${build_cache_root}" ]]; then
    echo "MACEMU_BUILD_CACHE_ROOT must name an existing writable private directory." >&2
    exit 2
  fi
  build_cache_root="$(cd "${build_cache_root}" && pwd -P)"
  build_cache_mode="$(stat -c '%a' -- "${build_cache_root}")"
  if (( (8#${build_cache_mode} & 077) != 0 )); then
    echo "MACEMU_BUILD_CACHE_ROOT must not be accessible by group or other users." >&2
    exit 2
  fi
  export GOCACHE="${MACEMU_CLOUD_GOCACHE:-${build_cache_root}/build-cache/go}"
  export GOMODCACHE="${MACEMU_CLOUD_GOMODCACHE:-${build_cache_root}/build-cache/golang-modcache}"
else
  export GOCACHE="${MACEMU_CLOUD_GOCACHE:-${scratch_root}/macemu-go-cache}"
  export GOMODCACHE="${MACEMU_CLOUD_GOMODCACHE:-${scratch_root}/macemu-go-modcache}"
fi
export GOTOOLCHAIN=local
mkdir -p "${GOCACHE}" "${GOMODCACHE}"

darwin_test_binary="${scratch_root}/macemu-supervisor-darwin.test"
trap 'rm -f "${darwin_test_binary}"' EXIT

printf 'Host: %s/%s\nGo: %s\nScratch: %s\n' "$(uname -s)" "$(uname -m)" "${go_version}" "${scratch_root}"
go test -race -timeout=180s ./...
go vet ./...
CGO_ENABLED=0 go build ./...
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build ./...
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go test -c -o "${darwin_test_binary}" ./internal/supervisor
