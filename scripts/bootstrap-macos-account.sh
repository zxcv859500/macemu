#!/bin/bash
set -Eeuo pipefail

account_bootstrap_unexpected_error() {
	status_code="$1"
	error_line="$2"
	trap - ERR
	printf 'macemu account bootstrap: command failed at line %s (status %s)\n' "$error_line" "$status_code" >&2
	exit "$status_code"
}
trap 'account_bootstrap_unexpected_error "$?" "$LINENO"' ERR

fail() {
	printf 'macemu account bootstrap: %s\n' "$1" >&2
	exit 1
}

if [[ "$(/usr/bin/id -u)" != "0" ]]; then
	fail 'must run as root inside the macOS guest'
fi

if [[ $# -lt 3 || $# -gt 5 ]]; then
	fail 'usage: bootstrap-macos-account.sh <username> <full-name> <public-key-file> [admin|standard] [ram|sparse]'
fi

username="$1"
full_name="$2"
public_key_file="$3"
account_kind="${4:-admin}"
build_volume_mode="${5:-sparse}"

if [[ ! "$username" =~ ^[a-z][a-z0-9_-]{0,30}$ ]]; then
	fail 'username must use lowercase ASCII letters, digits, underscore, or hyphen'
fi
if [[ "$username" == 'root' || -z "$full_name" ]]; then
	fail 'root cannot be provisioned and full name cannot be empty'
fi
if [[ "$account_kind" != 'admin' && "$account_kind" != 'standard' ]]; then
	fail 'account type must be admin or standard'
fi
if [[ "$build_volume_mode" != 'ram' && "$build_volume_mode" != 'sparse' ]]; then
	fail 'toolchain build-volume mode must be ram or sparse'
fi
if [[ ! -f "$public_key_file" || ! -r "$public_key_file" ]]; then
	fail 'public key file is missing or unreadable'
fi

# This runs before the first account exists. On a pristine restore,
# ssh-keygen -l may fail while resolving uid 0 through OpenDirectory even
# though the staged key is valid. Validate the key envelope without NSS.
if ! /usr/bin/awk '
	NF && $1 !~ /^#/ {
		count++
		if (count > 1 || NF < 2 || $1 !~ /^(ssh-|ecdsa-|sk-)/) exit 1
		print $2
	}
	END { if (count != 1) exit 1 }
' "$public_key_file" | /usr/bin/base64 -D >/dev/null 2>&1; then
	fail 'public key file must contain exactly one SSH key with valid base64 data'
fi

local_node='/Local/Default'
record="/Users/$username"
home="/Users/$username"
created='no'

if /usr/bin/dscl "$local_node" -read "$record" RecordName >/dev/null 2>&1; then
	uid="$(/usr/bin/dscl "$local_node" -read "$record" UniqueID | /usr/bin/awk 'NR == 1 { print $2 }')"
	record_home="$(/usr/bin/dscl "$local_node" -read "$record" NFSHomeDirectory | /usr/bin/awk 'NR == 1 { print $2 }')"
	if [[ ! "$uid" =~ ^[0-9]+$ || "$uid" -lt 500 || "$record_home" != "$home" ]]; then
		fail 'existing account has an unexpected UID or home directory'
	fi
else
	uid=''
	candidate=501
	while [[ "$candidate" -lt 600 ]]; do
		if ! /usr/bin/dscl "$local_node" -list /Users UniqueID | /usr/bin/awk -v target="$candidate" '$2 == target { found = 1 } END { exit !found }'; then
			uid="$candidate"
			break
		fi
		candidate=$((candidate + 1))
	done
	if [[ -z "$uid" ]]; then
		fail 'no free local UID in the supported 501–599 range'
	fi

	/usr/bin/dscl "$local_node" -create "$record"
	/usr/bin/dscl "$local_node" -create "$record" RealName "$full_name"
	/usr/bin/dscl "$local_node" -create "$record" UniqueID "$uid"
	/usr/bin/dscl "$local_node" -create "$record" PrimaryGroupID 20
	/usr/bin/dscl "$local_node" -create "$record" NFSHomeDirectory "$home"
	/usr/bin/dscl "$local_node" -create "$record" UserShell /bin/zsh
	# OpenDirectory generates the local record GUID; it is not a writable field.
	# Keep the bootstrap account key-only. Headless local-node password writes
	# return eDSPermissionError on the current restored image; SSH public-key
	# authentication works without setting an empty or guessed password.
	created='yes'
fi

/bin/mkdir -p "$home/.ssh"
/usr/sbin/chown "$uid":20 "$home"
/usr/sbin/chown "$uid":20 "$home/.ssh"
/bin/chmod 0755 "$home"
/bin/chmod 0700 "$home/.ssh"

authorized_keys="$home/.ssh/authorized_keys"
if ! /usr/bin/grep -Fqx -- "$(/bin/cat "$public_key_file")" "$authorized_keys" 2>/dev/null; then
	temporary_keys="$home/.ssh/.authorized_keys.$$.tmp"
	if [[ -f "$authorized_keys" ]]; then
		/bin/cat "$authorized_keys" > "$temporary_keys"
		printf '\n' >> "$temporary_keys"
	fi
	/bin/cat "$public_key_file" >> "$temporary_keys"
	/usr/sbin/chown "$uid":20 "$temporary_keys"
	/bin/chmod 0600 "$temporary_keys"
	/bin/mv -f "$temporary_keys" "$authorized_keys"
fi
/usr/sbin/chown "$uid":20 "$authorized_keys"
/bin/chmod 0600 "$authorized_keys"

if [[ "$account_kind" == 'admin' ]]; then
	if ! /usr/bin/dscl "$local_node" -read /Groups/admin GroupMembership | /usr/bin/awk -v target="$username" '$1 == "GroupMembership:" { for (i = 2; i <= NF; i++) if ($i == target) found = 1 } END { exit !found }'; then
		/usr/bin/dscl "$local_node" -append /Groups/admin GroupMembership "$username"
	fi
	if ! /usr/bin/id -Gn "$username" | /usr/bin/tr ' ' '\n' | /usr/bin/grep -qx admin; then
		fail 'Directory Services did not report the requested admin membership'
	fi
fi

script_dir="$(cd -- "$(/usr/bin/dirname -- "${BASH_SOURCE[0]}")" && /bin/pwd -P)"
ramdisk_script="$script_dir/bootstrap-macos-toolchain-ramdisk.sh"
if [[ ! -x "$ramdisk_script" ]]; then
	fail 'toolchain RAM disk bootstrap script is missing or not executable'
fi
if [[ "${MACEMU_SKIP_TOOLCHAIN_RAMDISK:-false}" != 'true' ]]; then
	"$ramdisk_script" "$username" "$build_volume_mode"
fi

remote_login_status="$(/usr/sbin/systemsetup -getremotelogin 2>&1 || true)"
remote_login='Remote Login: Off'
if [[ "$remote_login_status" == *On* ]]; then
	remote_login='Remote Login: On'
fi

# systemsetup is protected by macOS Full Disk Access and may reject even a
# root SSH session. The first-boot coordinator starts its launchd sshd after
# the account exists; standalone provisioning can verify the listener here.
if [[ "${MACEMU_SKIP_SSH_BANNER:-false}" != 'true' ]]; then
	sshd_banner=''
	attempt=0
	while (( attempt < 8 )); do
		attempt=$((attempt + 1))
		sshd_banner="$(/usr/bin/nc -n -w 1 127.0.0.1 22 </dev/null 2>/dev/null | /usr/bin/head -n 1 || true)"
		if [[ "$sshd_banner" == SSH-2.0-* ]]; then
			break
		fi
		printf 'OpenSSH has not returned a protocol banner; retry %d/8\n' "$attempt"
		/bin/sleep 1
	done
	if [[ "$sshd_banner" != SSH-2.0-* ]]; then
		fail 'OpenSSH did not return an SSH protocol banner'
	fi
fi

printf 'account=%s\nuid=%s\ncreated=%s\naccount_kind=%s\n%s\n' \
	"$username" "$uid" "$created" "$account_kind" "$remote_login"
if [[ "${MACEMU_SKIP_SSH_BANNER:-false}" == 'true' ]]; then
	printf 'SSH service: deferred to first-boot coordinator\n'
else
	printf 'SSH service: On\n'
fi
