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
if [[ $# -lt 1 || $# -gt 2 || ! "$1" =~ ^[a-z][a-z0-9_-]{0,30}$ ]]; then
	fail 'usage: bootstrap-macos-toolchain-ramdisk.sh <guest-username> [ram|sparse]'
fi

export LC_ALL=C
username="$1"
mode="${2:-sparse}"
if [[ "$mode" != 'ram' && "$mode" != 'sparse' ]]; then
	fail 'build-volume mode must be ram or sparse'
fi
uid="$(/usr/bin/id -u "$username")"
if [[ ! "$uid" =~ ^[0-9]+$ || "$uid" -lt 500 ]]; then
	fail 'guest account does not have a supported local UID'
fi

mount_point='/Volumes/MacEmuBuild'
support_dir='/Library/MacEmu'
build_image="$support_dir/toolchain-build.sparseimage"
marker_file="$mount_point/.macemu-build-volume-v1"
sparse_marker_v1='MacEmu guest-root APFS sparse build volume v1'
sparse_marker_v2='MacEmu guest-root APFS sparse build volume v2'
ram_marker_v2='MacEmu guest RAM APFS build volume v2'
ram_image='ram://4194304'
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

apfs_mounted() {
	/sbin/mount | /usr/bin/grep -F " on $mount_point (apfs," >/dev/null
}

mounted_storage() {
	local device_info volume_name whole_disk image_info marker_text
	apfs_mounted || return 1
	device_info="$(/usr/sbin/diskutil info "$mount_point")" || return 1
	volume_name="$(printf '%s\n' "$device_info" | /usr/bin/awk -F: '$1 ~ /^[[:space:]]*Volume Name[[:space:]]*$/ { sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit }')"
	whole_disk="$(printf '%s\n' "$device_info" | /usr/bin/awk -F: '$1 ~ /^[[:space:]]*Part of Whole[[:space:]]*$/ { sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit }')"
	if [[ "$volume_name" != 'MacEmuBuild' || ! "$whole_disk" =~ ^disk[0-9]+$ ]]; then
		return 1
	fi
	marker_text=''
	if [[ -f "$marker_file" ]]; then
		marker_text="$(/bin/cat "$marker_file")"
	fi
	image_info="$(/usr/bin/hdiutil info)" || return 1
	if printf '%s\n' "$image_info" | /usr/bin/awk -v device="/dev/$whole_disk" -v ram="$ram_image" '
		/^[[:space:]]*image-path[[:space:]]*:/ {
			path = $0
			sub(/^[^:]*:[[:space:]]*/, "", path)
			is_ram = path == ram
		}
		$1 == device && is_ram { found = 1 }
		END { exit !found }
	'; then
		if [[ -z "$marker_text" || "$marker_text" == "$ram_marker_v2" ]]; then
			printf 'ram\n'
			return 0
		fi
		return 1
	fi
	if [[ -f "$build_image" ]] && printf '%s\n' "$image_info" | /usr/bin/awk -v device="/dev/$whole_disk" -v expected="$build_image" '
		/^[[:space:]]*image-path[[:space:]]*:/ {
			path = $0
			sub(/^[^:]*:[[:space:]]*/, "", path)
			is_expected = path == expected
		}
		$1 == device && is_expected { found = 1 }
		END { exit !found }
	'; then
		if [[ "$marker_text" == "$sparse_marker_v1" || "$marker_text" == "$sparse_marker_v2" ]]; then
			printf 'sparse\n'
			return 0
		fi
	fi
	return 1
}

write_marker() {
	local marker_text previous_marker
	if [[ "$mode" == 'ram' ]]; then
		marker_text="$ram_marker_v2"
	else
		marker_text="$sparse_marker_v2"
	fi
	if [[ -L "$marker_file" ]]; then
		fail 'build-volume marker must not be a symbolic link'
	fi
	if [[ -e "$marker_file" ]]; then
		previous_marker="$(/bin/cat "$marker_file")"
		if [[ "$previous_marker" != "$sparse_marker_v1" && "$previous_marker" != "$sparse_marker_v2" && "$previous_marker" != "$ram_marker_v2" ]]; then
			fail 'refusing to replace an unknown build-volume marker'
		fi
		/bin/rm -f "$marker_file"
	fi
	/usr/bin/printf '%s\n' "$marker_text" > "$marker_file"
	/bin/chmod 0444 "$marker_file"
}

volume_is_ready() {
	local current_storage marker_text
	current_storage="$(mounted_storage)" || return 1
	[[ "$current_storage" == "$mode" && -f "$marker_file" ]] || return 1
	marker_text="$(/bin/cat "$marker_file")" || return 1
	if [[ "$mode" == 'ram' ]]; then
		[[ "$marker_text" == "$ram_marker_v2" ]]
	else
		[[ "$marker_text" == "$sparse_marker_v2" && -f "$build_image" ]]
	fi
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
	fail 'timed out waiting for the requested APFS build volume setup'
fi

if [[ "$lock_owned" == 'true' ]] && ! volume_is_ready; then
	if /sbin/mount | /usr/bin/grep -F " on $mount_point (" >/dev/null; then
		if ! apfs_mounted; then
			fail 'refusing to replace a non-APFS volume mounted at the reserved build path'
		fi
		current_storage="$(mounted_storage)" || fail 'the APFS build mount is not a verified MacEmu disk'
		device_info="$(/usr/sbin/diskutil info "$mount_point")"
		whole_disk="$(printf '%s\n' "$device_info" | /usr/bin/awk -F: '$1 ~ /^[[:space:]]*Part of Whole[[:space:]]*$/ { sub(/^[[:space:]]+/, "", $2); sub(/[[:space:]]+$/, "", $2); print $2; exit }')"
		/usr/sbin/diskutil unmount "$mount_point" >/dev/null
		/usr/bin/hdiutil detach "/dev/$whole_disk" >/dev/null
		if [[ "$current_storage" == 'sparse' && "$mode" == 'ram' ]]; then
			# The mounted marker and hdiutil path proved this is MacEmu's own
			# provisioning image. Remove it so a subsequent root compaction can
			# reclaim the toolchain bytes from the guest-root overlay.
			/bin/rm -f "$build_image"
		fi
	fi

	if [[ "$mode" == 'ram' ]]; then
		device="$(/usr/bin/hdiutil attach -nomount "$ram_image" | /usr/bin/awk '$1 ~ /^\/dev\/disk[0-9]+$/ { print $1; exit }')"
		if [[ ! "$device" =~ ^/dev/disk[0-9]+$ ]]; then
			fail 'hdiutil did not return a RAM disk device'
		fi
		if ! /usr/sbin/diskutil eraseDisk APFS MacEmuBuild GPT "$device" >/dev/null; then
			/usr/bin/hdiutil detach "$device" >/dev/null 2>&1 || true
			fail 'could not format the 2 GiB RAM disk as APFS'
		fi
	else
		if [[ ! -f "$build_image" ]]; then
			stage_dir="$(/usr/bin/mktemp -d "$support_dir/.toolchain-build.XXXXXX")"
			stage_image="$stage_dir/toolchain-build.sparseimage"
			/usr/bin/hdiutil create -quiet -size 2g -fs APFS -volname MacEmuBuild -type SPARSE "$stage_image"
			if [[ ! -s "$stage_image" ]]; then
				fail 'hdiutil did not create the bounded APFS sparse image'
			fi
			/usr/sbin/chown root:wheel "$stage_image"
			/bin/chmod 0600 "$stage_image"
			/bin/mv "$stage_image" "$build_image"
			/bin/rmdir "$stage_dir"
			stage_dir=''
		fi
		/usr/bin/hdiutil attach -quiet -nobrowse -mountpoint "$mount_point" "$build_image" >/dev/null
	fi
	if ! apfs_mounted; then
		fail 'the selected APFS build volume did not mount at the pinned path'
	fi
	write_marker
	if ! volume_is_ready; then
		fail 'the selected APFS build volume marker or backing store is invalid'
	fi
fi

/usr/sbin/chown "$uid":20 "$mount_point"
/bin/chmod 0755 "$mount_point"
if [[ ! -w "$mount_point" ]]; then
	fail 'guest account cannot write to the selected APFS build volume'
fi

# RAM mode consumes only guest memory and is recreated after poweroff. Sparse
# mode preserves the selected tree in the guest root across reboots.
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
		<string>$mode</string>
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

storage='guest-root-apfs-sparse-image'
if [[ "$mode" == 'ram' ]]; then
	storage='guest-ram-apfs'
fi
printf 'volume=%s\nmax_bytes=%s\nstorage=%s\nowner=%s\n' \
	"$mount_point" 2147483648 "$storage" "$username"
