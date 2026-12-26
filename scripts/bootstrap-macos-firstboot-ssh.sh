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
direct_sshd_plist='/Library/MacEmu/com.macemu.sshd.plist'
direct_sshd_daemon='/Library/LaunchDaemons/com.macemu.sshd.plist'
direct_sshd_log='/Library/MacEmu/sshd-direct.log'
direct_sshd_config='/Library/MacEmu/sshd_config'

exec > >(/usr/bin/tee -a "$log_file" /dev/console) 2>&1
printf 'first-boot SSH bootstrap started at %s\n' "$(/bin/date -u '+%Y-%m-%dT%H:%M:%SZ')"

if [[ -e "$completion_marker" ]]; then
	printf 'completion marker exists; nothing to do\n'
	exit 0
fi
if [[ ! -f "$public_key_file" || ! -r "$public_key_file" ]]; then
	fail 'public key file is missing or unreadable'
fi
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

root_ssh='/private/var/root/.ssh'
/bin/mkdir -p /private/etc/ssh
/bin/mkdir -p "$root_ssh"
/usr/sbin/chown 0:0 /private/var/root "$root_ssh"
/bin/chmod 0700 "$root_ssh"
umask 077
/bin/cat "$public_key_file" > "$root_ssh/authorized_keys"
/usr/sbin/chown 0:0 "$root_ssh/authorized_keys"
/bin/chmod 0600 "$root_ssh/authorized_keys"

# A pristine restore has no local login account yet. Create the key-only admin
# from the normal system boot launchd context before asking OpenDirectory to
# generate host keys or start SSH. Defer the build RAM disk until the managed
# SSH provisioning step so firstboot doesn't reserve guest memory too early.
account_ready=false
attempt=0
while (( attempt < 30 )); do
	attempt=$((attempt + 1))
	if MACEMU_SKIP_REMOTE_LOGIN=true MACEMU_SKIP_TOOLCHAIN_RAMDISK=true MACEMU_SKIP_SSH_BANNER=true /bin/bash \
		/Library/MacEmu/bootstrap-macos-account.sh macemu 'MacEmu Cloud' "$public_key_file" admin; then
		account_ready=true
		break
	fi
	printf 'OpenDirectory has not completed first-account setup; retry %d/30\n' "$attempt"
	/bin/sleep 2
done
if [[ "$account_ready" != 'true' ]]; then
	fail 'OpenDirectory did not create the first Cloud admin account'
fi
printf 'account=macemu admin key installed\n'

# RunAtLoad can precede OpenDirectory and SystemConfiguration readiness on a
# cold boot. Retry their host-key and Remote Login operations instead of
# failing once and leaving the first account inaccessible until another boot.
host_keys_ready=false
attempt=0
while (( attempt < 30 )); do
	attempt=$((attempt + 1))
	if /usr/bin/ssh-keygen -A; then
		host_keys_ready=true
		break
	fi
	printf 'OpenDirectory is not ready for SSH host keys; retry %d/30\n' "$attempt"
	/bin/sleep 2
done
if [[ "$host_keys_ready" != 'true' ]]; then
	fail 'OpenDirectory did not become ready for SSH host-key generation'
fi

# Publish only the public Ed25519 host key on the virtual console. The host
# can verify this out-of-band value and enroll a per-run known_hosts pin before
# opening SSH, without accepting an unverified network key.
host_key_public_file='/private/etc/ssh/ssh_host_ed25519_key.pub'
if [[ ! -r "$host_key_public_file" ]]; then
	fail 'OpenSSH Ed25519 host public key is missing after host-key generation'
fi
host_key_public="$(/usr/bin/awk 'NF >= 2 && $1 == "ssh-ed25519" { print $1 " " $2; count++ } END { if (count != 1) exit 1 }' "$host_key_public_file")" ||
	fail 'OpenSSH Ed25519 host public key is malformed'
printf 'MACEMU_FIRSTBOOT_SSH_HOSTKEY %s\n' "$host_key_public"

# Make the already-staged root key usable before changing Remote Login.
# systemsetup may require Full Disk Access even from root, so the actual SSH
# listener and pinned key authentication are verified separately below.
sshd_ready=false
attempt=0
while (( attempt < 15 )); do
	attempt=$((attempt + 1))
	if /bin/launchctl enable system/com.openssh.sshd; then
		if ! /bin/launchctl print system/com.openssh.sshd >/dev/null 2>&1; then
			/bin/launchctl bootstrap system /System/Library/LaunchDaemons/ssh.plist || true
		fi
		# sshd is socket activated. Leave it waiting for a TCP connection instead
		# of forcing a launch without the listener's accepted socket descriptors.
		if /bin/launchctl print system/com.openssh.sshd >/dev/null; then
			sshd_ready=true
			break
		fi
	fi
	printf 'launchd has not exposed the OpenSSH service; retry %d/15\n' "$attempt"
	/bin/sleep 2
done
if [[ "$sshd_ready" != 'true' ]]; then
	printf 'launchd did not expose the stock OpenSSH service; continuing with the standalone MacEmu sshd\n'
fi
printf 'stock_sshd_service=%s\n' "$sshd_ready"

remote_login_status="$(/usr/sbin/systemsetup -getremotelogin 2>&1 || true)"
remote_login='off'
if [[ "$remote_login_status" == *On* ]]; then
	remote_login='on'
else
	remote_login_set_output="$(/usr/sbin/systemsetup -setremotelogin on 2>&1 || true)"
	remote_login_status="$(/usr/sbin/systemsetup -getremotelogin 2>&1 || true)"
	if [[ "$remote_login_status" == *On* ]]; then
		remote_login='on'
	elif [[ "$remote_login_set_output" == *'Full Disk Access'* ]]; then
		printf 'systemsetup requires Full Disk Access; continuing with direct SSH service verification\n'
	else
		printf 'Remote Login preference is unavailable; continuing with direct SSH service verification\n'
	fi
fi

# QEMU user networking uses 10.0.2.2 as the guest gateway. The interface can
# come up after this RunAtLoad job starts. Retry briefly; restrict=on still
# filters guest egress at the QEMU boundary.
printf 'requesting DHCP on en0 for QEMU user networking\n'
/usr/sbin/ipconfig set en0 DHCP 2>&1 || true
route_ready=false
attempt=0
while (( attempt < 30 )); do
	attempt=$((attempt + 1))
	if /sbin/ifconfig en0 2>/dev/null | /usr/bin/grep -Eq 'inet 10\.0\.2\.[0-9]+'; then
		if /sbin/route -n get default >/dev/null 2>&1; then
			route_ready=true
			printf 'default route already present\n'
			break
		fi
		if /sbin/route -n add default 10.0.2.2; then
			route_ready=true
			printf 'default route=10.0.2.2 added for restricted QEMU user network\n'
			break
		fi
	fi
	printf 'QEMU network route is not ready; retry %d/30\n' "$attempt"
	/bin/sleep 2
done
if [[ "$route_ready" != 'true' ]]; then
	printf 'default route remains unavailable after bounded retry\n'
fi

# A loaded launchd service or Remote Login preference does not prove that sshd
# is accepting connections. Require the guest TCP listener to return its SSH
# protocol banner before recording firstboot completion; otherwise diagnose
# the system socket service and try a regular long-running LaunchDaemon.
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
	printf 'OpenSSH banner probe failed; trying standalone sshd before slower diagnostics\n'
	/bin/launchctl print system/com.openssh.sshd 2>&1 | /usr/bin/sed -n '1,80p' || true
	printf 'OpenSSH launchd disable overrides:\n'
	/bin/launchctl print-disabled system 2>&1 | /usr/bin/grep -F 'com.openssh.sshd' || true
	printf 'OpenSSH processes:\n'
	/usr/bin/pgrep -alf sshd 2>&1 || true
	printf 'TCP/22 listeners:\n'
	/usr/sbin/lsof -nP -iTCP:22 -sTCP:LISTEN 2>&1 || true
	printf 'en0 configuration:\n'
	/sbin/ifconfig en0 2>&1 | /usr/bin/sed -n '1,24p' || true
	printf 'default route:\n'
	/sbin/route -n get default 2>&1 | /usr/bin/sed -n '1,16p' || true
	printf 'IPv4 route table:\n'
	/usr/sbin/netstat -rn -f inet 2>&1 | /usr/bin/sed -n '1,24p' || true

	# The stock macOS sshd is socket activated. A manual kickstart can exit
	# before a client socket is attached, so refresh the conventional foreground
	# LaunchDaemon from the staged plist, including after a previous failed run.
	if [[ -f "$direct_sshd_plist" ]]; then
		# The socket-activated stock service can retain TCP/22 even when it has no
		# sshd process or useful banner. Release that listener before starting the
		# standalone daemon, otherwise sshd -D fails with EADDRINUSE.
		/bin/launchctl disable system/com.openssh.sshd || true
		/bin/launchctl bootout system/com.openssh.sshd >/dev/null 2>&1 || true
		if /bin/launchctl print system/com.macemu.sshd >/dev/null 2>&1; then
			/bin/launchctl bootout system/com.macemu.sshd || true
		fi
		/bin/cp "$direct_sshd_plist" "$direct_sshd_daemon"
		/usr/sbin/chown 0:0 "$direct_sshd_daemon"
		/bin/chmod 0644 "$direct_sshd_daemon"
		: > "$direct_sshd_log"
		/usr/sbin/chown 0:0 "$direct_sshd_log"
		/bin/chmod 0600 "$direct_sshd_log"
		/usr/sbin/chown 0:0 "$direct_sshd_config"
		/bin/chmod 0600 "$direct_sshd_config"
		if ! /usr/bin/plutil -lint "$direct_sshd_daemon"; then
			printf 'standalone sshd LaunchDaemon plist validation failed\n'
		elif ! /usr/sbin/sshd -t -f "$direct_sshd_config"; then
			printf 'standalone sshd configuration validation failed\n'
		else
			/bin/launchctl bootstrap system "$direct_sshd_daemon" || true
		fi
		attempt=0
		while (( attempt < 15 )); do
			attempt=$((attempt + 1))
			sshd_banner="$(/usr/bin/nc -n -w 1 127.0.0.1 22 </dev/null 2>/dev/null | /usr/bin/head -n 1 || true)"
			if [[ "$sshd_banner" == SSH-2.0-* ]]; then
				break
			fi
			printf 'standalone OpenSSH has not returned a protocol banner; retry %d/15\n' "$attempt"
			/bin/sleep 1
		done
		if [[ "$sshd_banner" != SSH-2.0-* ]]; then
			printf 'Standalone OpenSSH launchd state:\n'
			/bin/launchctl print system/com.macemu.sshd 2>&1 | /usr/bin/sed -n '1,80p' || true
			printf 'Standalone OpenSSH log:\n'
			/usr/bin/tail -n 80 "$direct_sshd_log" 2>&1 || true
		fi
	fi
	if [[ "$sshd_banner" != SSH-2.0-* ]]; then
		fail 'OpenSSH did not return an SSH protocol banner from the system or standalone daemon'
	fi
fi

# QEMU hostfwd connects to the guest's en0 address, not guest loopback. Keep a
# dedicated launchd service enabled for that interface across guest reboots;
# the one-shot bootstrap job itself is removed after it succeeds.
guest_ipv4="$(/sbin/ifconfig en0 2>/dev/null | /usr/bin/awk '$1 == "inet" && $2 !~ /^127\./ { print $2; exit }')"
if [[ ! "$guest_ipv4" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
	fail 'en0 did not have a guest IPv4 address for QEMU host forwarding'
fi

if [[ ! -f "$direct_sshd_plist" || ! -f "$direct_sshd_config" ]]; then
	fail 'standalone SSH daemon files are missing'
fi
/bin/launchctl disable system/com.openssh.sshd || true
/bin/launchctl bootout system/com.openssh.sshd >/dev/null 2>&1 || true
/bin/launchctl bootout system/com.macemu.sshd >/dev/null 2>&1 || true
/bin/cp "$direct_sshd_plist" "$direct_sshd_daemon"
/usr/sbin/chown 0:0 "$direct_sshd_daemon"
/bin/chmod 0644 "$direct_sshd_daemon"
: > "$direct_sshd_log"
/usr/sbin/chown 0:0 "$direct_sshd_log"
/bin/chmod 0600 "$direct_sshd_log"
/usr/sbin/chown 0:0 "$direct_sshd_config"
/bin/chmod 0600 "$direct_sshd_config"
if ! /usr/bin/plutil -lint "$direct_sshd_daemon"; then
	fail 'standalone SSH LaunchDaemon plist validation failed'
fi
if ! /usr/sbin/sshd -t -f "$direct_sshd_config"; then
	fail 'standalone SSH daemon configuration validation failed'
fi
/bin/launchctl enable system/com.macemu.sshd || true
/bin/launchctl bootstrap system "$direct_sshd_daemon" || true

guest_sshd_banner=''
attempt=0
while (( attempt < 20 )); do
	attempt=$((attempt + 1))
	guest_sshd_banner="$(/usr/bin/nc -n -w 1 "$guest_ipv4" 22 </dev/null 2>/dev/null | /usr/bin/head -n 1 || true)"
	if [[ "$guest_sshd_banner" == SSH-2.0-* ]]; then
		break
	fi
	printf 'Persistent OpenSSH has not returned a guest-interface banner; retry %d/20\n' "$attempt"
	/bin/sleep 1
done

if [[ "$guest_sshd_banner" != SSH-2.0-* ]]; then
	printf 'Guest interface and route:\n'
	/sbin/ifconfig en0 2>&1 | /usr/bin/sed -n '1,24p' || true
	printf 'TCP/22 listeners:\n'
	/usr/sbin/lsof -nP -iTCP:22 -sTCP:LISTEN 2>&1 || true
	printf 'Standalone OpenSSH launchd state:\n'
	/bin/launchctl print system/com.macemu.sshd 2>&1 | /usr/bin/sed -n '1,80p' || true
	printf 'Standalone OpenSSH log:\n'
	/usr/bin/tail -n 80 "$direct_sshd_log" 2>&1 || true
	fail 'persistent OpenSSH did not return a protocol banner on the QEMU guest interface'
fi
printf 'ssh_guest_interface=%s banner=%s\n' "$guest_ipv4" "${guest_sshd_banner%% *}"

# A banner proves only that a server is listening. Verify a full key-authenticated
# command for the first admin account before marking bootstrap complete. The
# disposable key never leaves the guest and is removed from authorized_keys on
# every exit path.
auth_probe_dir="/Library/MacEmu/ssh-auth-probe.$$"
/bin/mkdir -m 0700 "$auth_probe_dir"
auth_probe_key="$auth_probe_dir/id_ed25519"
auth_probe_public="$auth_probe_key.pub"
auth_probe_keys='/Users/macemu/.ssh/authorized_keys'
auth_probe_line=''
auth_probe_uid=''

auth_probe_cleanup() (
	set +e
	if [[ -n "$auth_probe_line" && -f "$auth_probe_keys" ]]; then
		cleanup_keys="${auth_probe_keys}.macemu-cleanup.$$"
		/usr/bin/grep -Fvx -- "$auth_probe_line" "$auth_probe_keys" > "$cleanup_keys"
		if [[ -f "$cleanup_keys" ]]; then
			/usr/sbin/chown "$auth_probe_uid":20 "$cleanup_keys"
			/bin/chmod 0600 "$cleanup_keys"
			/bin/mv -f "$cleanup_keys" "$auth_probe_keys"
		fi
	fi
	/bin/rm -rf "$auth_probe_dir"
)
trap auth_probe_cleanup EXIT

auth_probe_uid="$(/usr/bin/id -u macemu)"
if [[ ! "$auth_probe_uid" =~ ^[0-9]+$ ]]; then
	fail 'could not resolve the first admin account UID for the SSH authentication probe'
fi
if [[ ! -f "$auth_probe_keys" ]]; then
	fail 'macemu authorized_keys is missing before the SSH authentication probe'
fi
if ! /usr/bin/ssh-keygen -q -t ed25519 -N '' -f "$auth_probe_key" >/dev/null 2>&1; then
	fail 'could not create a disposable SSH authentication probe key'
fi
auth_probe_line="$(/bin/cat "$auth_probe_public")"
auth_probe_staged="${auth_probe_keys}.macemu-probe.$$"
/bin/cat "$auth_probe_keys" > "$auth_probe_staged"
printf '\n%s\n' "$auth_probe_line" >> "$auth_probe_staged"
/usr/sbin/chown "$auth_probe_uid":20 "$auth_probe_staged"
/bin/chmod 0600 "$auth_probe_staged"
/bin/mv -f "$auth_probe_staged" "$auth_probe_keys"

auth_probe_output=''
auth_probe_ok=false
attempt=0
while (( attempt < 10 )); do
	attempt=$((attempt + 1))
	if auth_probe_output="$(/usr/bin/ssh -F /dev/null \
		-o BatchMode=yes \
		-o ConnectTimeout=5 \
		-o IdentitiesOnly=yes \
		-o LogLevel=ERROR \
		-o StrictHostKeyChecking=no \
		-o UserKnownHostsFile=/dev/null \
		-i "$auth_probe_key" "macemu@$guest_ipv4" '/usr/bin/id -u' 2>&1)" &&
		[[ "$auth_probe_output" == "$auth_probe_uid" ]]; then
		auth_probe_ok=true
		break
	fi
	printf 'SSH public-key command has not succeeded; retry %d/10\n' "$attempt"
	/bin/sleep 2
done
if [[ "$auth_probe_ok" != 'true' ]]; then
	printf 'SSH authentication probe output: %s\n' "$auth_probe_output"
	if [[ -f "$direct_sshd_log" ]]; then
		printf 'Standalone OpenSSH log after authentication probe:\n'
		/usr/bin/tail -n 80 "$direct_sshd_log" 2>&1 || true
	fi
	fail 'key-authenticated SSH command did not succeed for the macemu account'
fi
printf 'ssh_auth=publickey uid=%s\n' "$auth_probe_uid"
auth_probe_cleanup
trap - EXIT

/bin/mkdir -p "$(/usr/bin/dirname "$completion_marker")"
: > "$completion_marker"
/usr/sbin/chown 0:0 "$completion_marker"
/bin/chmod 0600 "$completion_marker"

# The bootstrap is a one-shot. Remove the plist before unloading this job:
# launchd may terminate the job as soon as bootout succeeds. The completion
# marker lets an operator safely rerun the script.
/bin/rm -f "$launch_daemon"
printf 'root_key=installed\nremote_login=%s\nsshd=enabled\nssh_banner=%s\n' "$remote_login" "${sshd_banner%% *}"
/bin/launchctl bootout system/com.macemu.firstboot-ssh >/dev/null 2>&1 || true
