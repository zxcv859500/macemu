#!/bin/bash
set -Eeuo pipefail

toolchain_ramdisk_unexpected_error() {
	status_code="$1"
	error_line="$2"
	trap - ERR
	printf 'macemu toolchain RAM disk: command failed at line %s (status %s)\n' "$error_line" "$status_code" >&2
	exit "$status_code"
}
trap 'toolchain_ramdisk_unexpected_error "$?" "$LINENO"' ERR

fail() {
	printf 'macemu toolchain RAM disk: %s\n' "$1" >&2
	exit 1
}

if [[ "$(/usr/bin/id -u)" != '0' ]]; then
	fail 'must run as root inside the macOS guest'
fi
if [[ $# -ne 1 || ! "$1" =~ ^[a-z][a-z0-9_-]{0,30}$ ]]; then
	fail 'usage: bootstrap-macos-toolchain-ramdisk.sh <guest-username>'
fi

username="$1"
uid="$(/usr/bin/id -u "$username")"
if [[ ! "$uid" =~ ^[0-9]+$ || "$uid" -lt 500 ]]; then
	fail 'guest account does not have a supported local UID'
fi

mount_point='/Volumes/MacEmuBuild'
if ! /sbin/mount | /usr/bin/grep -F " on $mount_point (apfs," >/dev/null; then
	# hdiutil prints the device followed by tab-separated empty columns on
	# current macOS builds (for example, "/dev/disk4\t\t"). Match the first
	# field so harmless trailing columns do not strand an attached RAM disk.
	device="$(/usr/bin/hdiutil attach -nomount ram://4194304 | /usr/bin/awk '$1 ~ /^\/dev\/disk[0-9]+$/ { print $1; exit }')"
	if [[ ! "$device" =~ ^/dev/disk[0-9]+$ ]]; then
		fail 'hdiutil did not return a RAM disk device'
	fi
	if ! /usr/sbin/diskutil eraseDisk APFS MacEmuBuild GPT "$device" >/dev/null; then
		/usr/bin/hdiutil detach "$device" >/dev/null 2>&1 || true
		fail 'could not format the 2 GiB RAM disk as APFS'
	fi
fi

if ! /sbin/mount | /usr/bin/grep -F " on $mount_point (apfs," >/dev/null; then
	fail 'APFS RAM disk did not mount at the pinned toolchain path'
fi
/usr/sbin/chown "$uid":20 "$mount_point"
/bin/chmod 0755 "$mount_point"
if [[ ! -w "$mount_point" ]]; then
	fail 'guest account cannot write to the toolchain RAM volume'
fi

printf 'volume=%s\nsize_bytes=%s\nowner=%s\n' "$mount_point" 2147483648 "$username"
