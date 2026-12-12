# Guest command runner protocol

`cmd/macemu-guest-runner` is the pinned ARM64/macOS helper intended for private
deployment into one run's job directory. The host can now copy and handshake
with it over strict SFTP/SSH. The command-streaming adapter and supervisor
integration remain follow-up work; this document describes the runner's
current protocol contract.

## Handshake

The host uploads the binary to a nonce-named private directory under
`/private/tmp` with SFTP, changes the directory and executable to mode 0700,
then invokes the copied executable with `--handshake NONCE` over SSH. `NONCE`
is a host-generated 64-character lowercase hexadecimal value. The runner
writes one JSON line containing `protocol_version: 1` and the same nonce. The
host checks both before reporting deployment success.

## Command session

The host invokes the fixed executable as `macemu-guest-runner --run JOB_ROOT`.
The SSH remote command contains only this fixed executable path, mode, and the
private job-root path. User command values travel as a bounded JSON line on
stdin and are never joined into a remote shell string.

The runner emits `MACEMU-GUEST-RUNNER/1\n`, then binary frames. Each frame is a
one-byte type, a four-byte big-endian payload length, and a payload no larger
than 64 KiB. The host sends one JSON command request with protocol version,
run/job/request identity, nonce, canonical spec digest, command index, argv,
working directory, environment, secret-reference names, and timeout.

The first response is an ACK frame that repeats the job ticket identity. The
host must durably record the matching guest acknowledgment before sending the
one-byte `COMMIT` control. `ABORT` ends the session without running the child.
This two-phase exchange lets a supervisor preserve the start intent and guest
acknowledgment before any user command executes.

After `COMMIT`, stdout and stderr are separate streamed frames. Their combined
captured prefix is capped at 64 MiB; the final result reports captured and
discarded byte counts. The final JSON result carries the same identity, command
index, completion state, actual exit code or signal, and a stable reason code.
An explicit `CANCEL`, an invalid control byte, a closed SSH input channel, or a
supervisor signal interrupts the child. The child runs as an argv vector in a
new process group; timeout and cancellation signal the group, then force-kill
it after a bounded grace period.

## Validation and limits

The runner rejects duplicate/unknown JSON fields, invalid ticket values,
traversal paths, symlink-resolved working directories or relative executables
outside the private job root, reserved environment keys, and unresolved secret
references. It does not invoke a shell. Secret-value delivery, source archive
transfer/extraction in the guest, host-side command-frame decoding, supervisor
wiring, and actual macOS execution are not implemented by this protocol slice.

Linux shim tests exercise control flow and command-result framing. Darwin/arm64
checks are compile-only and do not qualify the runner on a macOS guest.
