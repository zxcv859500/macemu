#!/usr/bin/env bash
set -euo pipefail

readonly IPSW_URL='https://updates.cdn-apple.com/2024SummerFCS/fullrestores/062-52859/932E0A8F-6644-4759-82DA-F8FA8DEA806A/UniversalMac_14.6.1_23G93_Restore.ipsw'
readonly IPSW_LENGTH=14790601661
readonly IPSW_ETAG='"4a28235d44e83fb53c986b9f8d2383af-1764"'
readonly IPSW_SHA256='e387251e63387150ba76cf784bdb97d2016e5d43c6f809c90a115eb067a097b8'

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/macemu-ipsw-metadata.XXXXXX")
trap 'rm -rf -- "$work_dir"' EXIT

header_value() {
	local file=$1 name=$2
	awk -v wanted="$name" '
		index($0, ":") == 0 { next }
		{
			colon = index($0, ":")
			field = substr($0, 1, colon - 1)
			if (tolower(field) == tolower(wanted)) {
				value = substr($0, colon + 1)
				sub(/^[[:space:]]+/, "", value)
				sub(/\r$/, "", value)
			}
		}
		END { print value }
	' "$file"
}

head_headers="$work_dir/head.headers"
head_status=$(curl --fail --silent --show-error --location --head --max-time 30 \
	--dump-header "$head_headers" --output /dev/null --write-out '%{http_code}' "$IPSW_URL")
if [[ $head_status != 200 ]]; then
	echo "IPSW HEAD returned HTTP $head_status, expected 200" >&2
	exit 1
fi

if [[ $(header_value "$head_headers" content-length) != "$IPSW_LENGTH" ]]; then
	echo 'IPSW Content-Length changed' >&2
	exit 1
fi
if [[ $(header_value "$head_headers" etag) != "$IPSW_ETAG" ]]; then
	echo 'IPSW ETag changed' >&2
	exit 1
fi
if [[ $(header_value "$head_headers" x-amz-meta-digest-sha256) != "$IPSW_SHA256" ]]; then
	echo 'IPSW CDN SHA-256 metadata changed or is missing' >&2
	exit 1
fi

for offset in 0 1048576 14790601660; do
	headers="$work_dir/range-$offset.headers"
	response=$(curl --fail --silent --show-error --location --max-time 30 \
		--dump-header "$headers" --output /dev/null \
		--header "Range: bytes=$offset-$offset" \
		--header "If-Match: $IPSW_ETAG" \
		--write-out '%{http_code} %{size_download}' "$IPSW_URL")
	if [[ $response != '206 1' ]]; then
		echo "range $offset response was $response, expected HTTP 206 and one byte" >&2
		exit 1
	fi
	if [[ $(header_value "$headers" content-range) != "bytes $offset-$offset/$IPSW_LENGTH" ]]; then
		echo "range $offset returned an unexpected Content-Range" >&2
		exit 1
	fi
	if [[ $(header_value "$headers" etag) != "$IPSW_ETAG" || \
		$(header_value "$headers" x-amz-meta-digest-sha256) != "$IPSW_SHA256" ]]; then
		echo "range $offset returned different object metadata" >&2
		exit 1
	fi
done

printf 'status=metadata-matched\nhead_http_status=%s\nlength=%s\netag=%s\ncdn_sha256_metadata=%s\n' \
	"$head_status" "$IPSW_LENGTH" "$IPSW_ETAG" "$IPSW_SHA256"
echo 'body_sha256_recomputed=false; only three one-byte ranges were read'
