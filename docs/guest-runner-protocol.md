# Guest command runner protocol

`cmd/macemu-guest-runner` is the pinned ARM64/macOS helper intended for private
deployment into one run's job directory. The host can copy and handshake with
it over strict SFTP/SSH. `guestprobe.RunGuestCommand` now streams commands over
the same pinned SSH policy, validates ACK/result frames, and sends COMMIT only
after `DurableJobAcknowledger` records the matching job identity. A separate
SFTP/SSH operation transfers a spec-bound source archive and asks the runner
to verify and safely extract it. The run-owned supervisor and CLI now coordinate
job dispatch, secrets, artifact collection, and remote job-tree cleanup. Those
host-side integrations still require actual macOS guest evidence.

## Handshake

The host uploads the binary to `/Library/MacEmu/macemu-runner-v1-<nonce>` with
SFTP, changes the directory and executable to mode 0700, then invokes the
copied executable with `--handshake NONCE` over SSH. This account-bootstrap
staging directory is writable in the managed guest; `/private/tmp` was absent
during its observed boot path. `NONCE` is a host-generated 64-character
lowercase hexadecimal value. The runner writes one JSON line containing
`protocol_version: 1` and the same nonce. The host checks both before reporting
deployment success. Cleanup accepts only the exact staged directory and nonce.

## Source archive transfer

The CLI passes the caller-owned archive path to the run-owned supervisor. The
supervisor checks its file type, size, and spec-declared SHA-256 while copying
it into the request-scoped private run directory. It reports the staged file's
physical block allocation against the configured run storage budget during
the copy, then uploads it through batch SFTP to the nonce-derived runner
directory with mode 0600. Source paths inside the archive are relative,
traversal-free, and cannot collide with the runner or `.macemu-job`.

The host invokes `macemu-guest-runner --extract RUN_ROOT` through the pinned
SSH session and sends a bounded JSON request containing the dispatch ticket
and canonical job spec. The runner calls the shared bounded tar/gzip-tar
extractor, which rechecks the archive digest and filesystem-space budget and
creates a new mode-0700 `.macemu-job` tree. A bounded response binds the
archive digest, byte count, extraction root, and ticket identity. The host
checks the response before removing the uploaded archive and its temporary
parent directories. A partial SFTP upload triggers best-effort removal.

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

## Host command adapter

The host invokes only the nonce-derived fixed runner and job-root paths in the
SSH remote command. The bounded command JSON travels on SSH stdin. The adapter
requires the exact preamble and a strict identity-matching ACK, then calls the
durable acknowledgment callback before writing `COMMIT`. Invalid ACKs and
storage failures send `ABORT`. After commit, stdout/stderr frames stream to
separate host writers; the adapter checks the final ticket and captured-byte
count before returning the guest exit code or signal. Context cancellation
sends `CANCEL` and allows bounded guest shutdown before killing the local SSH
client if the channel does not close.

## Validation and limits

The runner rejects duplicate/unknown JSON fields, invalid ticket values,
traversal paths, symlink-resolved working directories or relative executables
outside the private job root, reserved environment keys, and unresolved secret
references. It does not invoke a shell. Source archive transfer and safe guest
extraction are connected to supervisor and CLI orchestration. Host-side secret
delivery, artifact inspection/collection, and remote job-tree cleanup are also
integrated; actual macOS execution remains unverified.

Linux subprocess shims exercise strict host SSH flags, structured request
framing, durable ACK-before-COMMIT ordering, ABORT on mismatch or storage
failure, output streaming, result validation, and cancellation delivery. They
do not establish that an actual SSH connection or guest command succeeds.
Darwin/arm64 checks are compile-only and do not qualify the runner on a macOS
guest. Source transfer tests use SFTP/SSH subprocess shims; the runner's local
extraction-mode test exercises the real safe archive extractor. No SFTP/SSH
guest connection occurred. Supervisor/CLI wiring, artifact transfer, remote
job-tree cleanup, and secret-value delivery have host-side tests but remain
unqualified on a real macOS guest.
