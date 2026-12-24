#!/bin/bash
set -Eeuo pipefail

toolchain_volume_unexpected_error() {
	status_code="$1"
	error_line="$2"
	trap - ERR
	printf 'macemu toolchain build volume: command failed at line %s (status %s)\n' "$error_line" "$status_code" >&2
	exit "$status_code"
}
trap 'toolchain_volume_unexpected_error "$?" "$LINENO"' ERR

fail() {
	printf 'macemu toolchain build volume: %s\n' "$1" >&2
	exit 1
}

if [[ "$(/usr/bin/id -u)" != '0' ]]; then
	fail 'must run as root inside the macOS guest'
fi
if [[ $# -ne 1 || ! "$1" =~ ^[a-z][a-z0-9_-]{0,30}$ ]]; then
	fail 'usage: bootstrap-macos-toolchain-ramdisk.sh <guest-username>'
fi

export LC_ALL=C
username="$1"
uid="$(/usr/bin/id -u "$username")"
if [[ ! "$uid" =~ ^[0-9]+$ || "$uid" -lt 500 ]]; then
	fail 'guest account does not have a supported local UID'
fi

mount_point='/Volumes/MacEmuBuild'
support_dir='/Library/MacEmu'
build_image="$support_dir/toolchain-build.sparseimage"
marker_file="$mount_point/.macemu-build-volume-v1"
marker_text='MacEmu guest-root APFS sparse build volume v1'
installed_script="$support_dir/bootstrap-macos-toolchain-ramdisk.sh"
launch_daemon='/Library/LaunchDaemons/com.macemu.toolchain-ramdisk.plist'
lock_dir='/var/run/com.macemu.toolchain-volume.lock'
stage_dir=''
lock_owned=false

cleanup() {
	if [[ -n "$stage_dir" && -d "$stage_dir" ]]; then
		/bin/rm -rf "$stage_dir"
	fi
	if [[ "$lock_owned" == 'true' ]]; then
		/bin/rmdir "$lock_dir" 2>/dev/null || true
	fi
}
trap cleanup EXIT

/bin/mkdir -p -m 0755 "$support_dir" /Library/LaunchDaemons /Volumes

volume_is_ready() {
	/sbin/mount | /usr/bin/grep -F " on $mount_point (apfs," >/dev/null &&
		[[ -f "$build_image" && -f "$marker_file" ]] &&
		/usr/bin/grep -Fqx "$marker_text" "$marker_file"
}

attempt=0
while (( attempt < 120 )); do
	if /bin/mkdir -m 0700 "$lock_dir" 2>/dev/null; then
		lock_owned=true
		break
	fi
	if volume_is_ready; then
		break
	fi
	attempt=$((attempt + 1))
	/bin/sleep 1
done
if [[ "$lock_owned" != 'true' ]] && ! volume_is_ready; then
	fail 'timed out waiting for the persistent APFS build volume setup'
fi

if [[ "$lock_owned" == 'true' ]] && ! volume_is_ready; then
	if /sbin/mount | /usr/bin/grep -F " on $mount_point (" >/dev/null; then
		if ! /sbin/mount | /usr/bin/grep -F " on $mount_point (apfs," >/dev/null; then
			fail 'refusing to replace a non-APFS volume mounted at the reserved build path'
		fi
		if [[ -f "$marker_file" ]] || [[ -f "$build_image" ]]; then
			# A managed sparse image that is already attached must have its marker.
			# Preserve an unknown or incomplete image instead of detaching it.
			fail 'an unmarked APFS volume or build image already exists; refusing to replace it'
		fi

		device_info="$(/usr/sbin/diskutil info "$mount_point")"
		volume_name="$(printf '%s\n' "$device_info" | /usr/bin/awk -F: '$1 ~ /^[[:space:]]*Volume Name[[:space:]]*$/ { sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit }')"
		whole_disk="$(printf '%s\n' "$device_info" | /usr/bin/awk -F: '$1 ~ /^[[:space:]]*Part of Whole[[:space:]]*$/ { sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit }')"
		if [[ "$volume_name" != 'MacEmuBuild' || ! "$whole_disk" =~ ^disk[0-9]+$ ]]; then
			fail 'the existing APFS build mount does not match the expected MacEmuBuild disk'
		fi

		legacy_info="$(/usr/bin/hdiutil info)"
		if ! printf '%s\n' "$legacy_info" | /usr/bin/awk -v device="/dev/$whole_disk" '
			/^[[:space:]]*image-path[[:space:]]*:/ {
				legacy_ram = index($0, "ram://4194304") > 0
			}
			$1 == device && legacy_ram { found = 1 }
			END { exit !found }
		'; then
			fail 'the existing unmarked build mount is not the known 2 GiB legacy RAM disk'
		fi

		/usr/sbin/diskutil unmount "$mount_point" >/dev/null
		/usr/bin/hdiutil detach "/dev/$whole_disk" >/dev/null
	fi

	if [[ ! -f "$build_image" ]]; then
		stage_dir="$(/usr/bin/mktemp -d "$support_dir/.toolchain-build.XXXXXX")"
		stage_image="$stage_dir/toolchain-build.sparseimage"
		/usr/bin/hdiutil create -quiet -size 2g -fs APFS -volname MacEmuBuild -type SPARSE "$stage_image"
		if [[ ! -s "$stage_image" ]]; then
			fail 'hdiutil did not create the bounded sparse APFS image'
		fi
		/usr/sbin/chown root:wheel "$stage_image"
		/bin/chmod 0600 "$stage_image"
		/bin/mv "$stage_image" "$build_image"
		/bin/rmdir "$stage_dir"
		stage_dir=''
	fi

	/bin/mkdir -p "$mount_point"
	/usr/bin/hdiutil attach -quiet -nobrowse -mountpoint "$mount_point" "$build_image" >/dev/null
	if ! /sbin/mount | /usr/bin/grep -F " on $mount_point (apfs," >/dev/null; then
		fail 'the sparse APFS build image did not mount at the pinned path'
	fi
	if [[ ! -f "$marker_file" ]]; then
		/usr/bin/printf '%s\n' "$marker_text" > "$marker_file"
		/bin/chmod 0444 "$marker_file"
	fi
	if ! volume_is_ready; then
		fail 'the persistent APFS build volume marker or backing image is invalid'
	fi
fi

/usr/sbin/chown "$uid":20 "$mount_point"
/bin/chmod 0755 "$mount_point"
if [[ ! -w "$mount_point" ]]; then
	fail 'guest account cannot write to the persistent build volume'
fi

# The sparse APFS image is bounded to 2 GiB but allocates guest-root storage
# only as package and compiler files are written. Reattach it before each boot.
/bin/mkdir -p -m 0755 "$support_dir" /Library/LaunchDaemons
if [[ "$0" != "$installed_script" ]]; then
	/usr/bin/install -o root -g wheel -m 0755 "$0" "$installed_script"
fi
/bin/cat > "$launch_daemon" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.macemu.toolchain-ramdisk</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/bash</string>
		<string>$installed_script</string>
		<string>$username</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>10</integer>
</dict>
</plist>
PLIST
/usr/sbin/chown root:wheel "$launch_daemon"
/bin/chmod 0644 "$launch_daemon"
/usr/bin/plutil -lint "$launch_daemon" >/dev/null
if ! /bin/launchctl print system/com.macemu.toolchain-ramdisk >/dev/null 2>&1; then
	/bin/launchctl bootstrap system "$launch_daemon"
fi

printf 'volume=%s\nmax_bytes=%s\nstorage=%s\nowner=%s\n' \
	"$mount_point" 2147483648 'guest-root-apfs-sparse-image' "$username"
