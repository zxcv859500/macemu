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
support_dir='/Library/MacEmu'
installed_script="$support_dir/bootstrap-macos-toolchain-ramdisk.sh"
launch_daemon='/Library/LaunchDaemons/com.macemu.toolchain-ramdisk.plist'
lock_dir='/var/run/com.macemu.toolchain-ramdisk.lock'

if ! /sbin/mount | /usr/bin/grep -F " on $mount_point (apfs," >/dev/null; then
	locked=false
	if /bin/mkdir -m 0700 "$lock_dir" 2>/dev/null; then
		locked=true
	else
		attempt=0
		while (( attempt < 60 )); do
			if /sbin/mount | /usr/bin/grep -F " on $mount_point (apfs," >/dev/null; then
				break
			fi
			attempt=$((attempt + 1))
			/bin/sleep 1
		done
		if ! /sbin/mount | /usr/bin/grep -F " on $mount_point (apfs," >/dev/null; then
			fail 'timed out waiting for the boot-time RAM disk setup'
		fi
	fi
	if [[ "$locked" == 'true' ]]; then
		trap 'rmdir "$lock_dir" 2>/dev/null || true' EXIT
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
fi

if ! /sbin/mount | /usr/bin/grep -F " on $mount_point (apfs," >/dev/null; then
	fail 'APFS RAM disk did not mount at the pinned toolchain path'
fi
/usr/sbin/chown "$uid":20 "$mount_point"
/bin/chmod 0755 "$mount_point"
if [[ ! -w "$mount_point" ]]; then
	fail 'guest account cannot write to the toolchain RAM volume'
fi

# The APFS RAM disk vanishes when the guest powers off. Install a narrow
# system LaunchDaemon so every later boot recreates it before provisioning
# needs the bounded in-memory toolchain workspace.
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

printf 'volume=%s\nsize_bytes=%s\nowner=%s\n' "$mount_point" 2147483648 "$username"
