#!/bin/bash
set -euo pipefail

fail() {
	printf 'macemu first-boot SSH: %s\n' "$1" >&2
	exit 1
}

if [[ "$(/usr/bin/id -u)" != '0' ]]; then
	fail 'must run as root inside the macOS guest'
fi
if [[ $# -ne 2 ]]; then
	fail 'usage: bootstrap-macos-firstboot-ssh.sh <public-key-file> <completion-marker>'
fi

public_key_file="$1"
completion_marker="$2"
launch_daemon='/Library/LaunchDaemons/com.macemu.firstboot-ssh.plist'
log_file='/Library/MacEmu/firstboot-ssh.log'

exec >>"$log_file" 2>&1
printf 'first-boot SSH bootstrap started at %s\n' "$(/bin/date -u '+%Y-%m-%dT%H:%M:%SZ')"

if [[ -e "$completion_marker" ]]; then
	printf 'completion marker exists; nothing to do\n'
	exit 0
fi
if [[ ! -f "$public_key_file" || ! -r "$public_key_file" ]]; then
	fail 'public key file is missing or unreadable'
fi
key_count="$(/usr/bin/awk 'NF && $1 !~ /^#/ { count++ } END { print count + 0 }' "$public_key_file")"
if [[ "$key_count" != '1' ]] || ! /usr/bin/ssh-keygen -l -f "$public_key_file" >/dev/null; then
	fail 'public key file must contain exactly one valid SSH public key'
fi

root_ssh='/private/var/root/.ssh'
/bin/mkdir -p /private/etc/ssh
/bin/mkdir -p "$root_ssh"
/usr/sbin/chown root:wheel /private/var/root "$root_ssh"
/bin/chmod 0700 "$root_ssh"
/usr/bin/install -o root -g wheel -m 0600 "$public_key_file" "$root_ssh/authorized_keys"

# OpenDirectory is available only after normal launchd startup. Generate the
# guest host key here instead of in single-user mode, where getpwuid(0) has no
# Directory Services backend.
/usr/bin/ssh-keygen -A
/usr/sbin/systemsetup -setremotelogin on
/bin/launchctl enable system/com.openssh.sshd
/bin/launchctl kickstart -k system/com.openssh.sshd

remote_login="$(/usr/sbin/systemsetup -getremotelogin)"
if [[ "$remote_login" != *On* ]]; then
	fail 'Remote Login did not report On'
fi
/bin/launchctl print system/com.openssh.sshd >/dev/null
/bin/mkdir -p "$(/usr/bin/dirname "$completion_marker")"
/usr/bin/install -o root -g wheel -m 0600 /dev/null "$completion_marker"

# The bootstrap is a one-shot. Remove the plist before unloading this job:
# launchd may terminate the job as soon as bootout succeeds. The completion
# marker lets an operator safely rerun the script.
/bin/rm -f "$launch_daemon"
printf 'root_key=installed\nremote_login=%s\nsshd=enabled\n' "$remote_login"
/bin/launchctl bootout system/com.macemu.firstboot-ssh >/dev/null 2>&1 || true
