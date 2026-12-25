# Synchronous `vm start`

`macemu vm start` prepares one managed run, launches the detached supervisor,
and waits for the configured readiness target. `os-probe` success means the
supervisor recorded authenticated SSH, the expected macOS version/build and
ARM64 architecture, and guest file I/O in the run journal. `native-smoke` also
requires the fixed Swift source to compile and execute inside the guest with all
versioned assertions passing; the collected executable and evidence are
recorded before `VALIDATION_READY`. QEMU process creation or QMP readiness
alone is not success.

The first candidate qualification run can retain EACS state with a fresh root
and the verified image AUX. When neither `--resume-eacs-run` nor
`--seed-eacs-aux-run` is supplied, the supervisor copies the normalized AUX
from the immutable image and retains the resulting root/AUX pair after exit.
Use an AUX seed when a qualification intentionally reuses existing NVRAM state
with a fresh root.

## Split qualification boot from provisioning

For a long Cloud boot, start the retained candidate with private SSH references
but without a provisioning manifest. This records supervisor-owned `OS_READY`
while keeping guest networking in restricted offline-validation mode (loopback
SSH forwarding only). The supervisor validates the pinned macOS identity for
this explicitly unverified candidate and waits at `OS_READY`; native validation
does not start until `vm provision` finishes the native toolchain probe and
signals it. The client returns after QEMU launch, so poll `vm status` until the
run journal reports `OS_READY` before provisioning:

```sh
macemu vm start --config /private/runtime.json --qualification \
  --retain-for-eacs --resume-eacs-run run-previous \
  --qualification-ssh-credential-ref secret://macemu/bootstrap \
  --qualification-ssh-host-key-ref hostkey://macemu/guest \
  --qualification-write-budget-bytes 4294967296 --json

macemu vm status --run run-new --json
```

Then run the existing private manifest against that durable `OS_READY` run:

```sh
MACEMU_RUN_ROOT=/private/runs \
MACEMU_TOOLCHAIN_RESOURCE_ROOT=/workspace/zxcv859500/macemu \
macemu vm provision --run run-new \
  --provisioning-manifest /private/provisioning/native-smoke.json --json
```

`vm provision` first tries the fixed ARM64 Swift/SDK compile and run. If that
passes, it reuses the installed toolchain. Otherwise, it streams the pinned
CLT/SDK subsets over host-key-pinned SSH; the guest remains offline. A
successful response means the supervisor accepted the native validation start,
not that `VALIDATION_READY` passed. Read `vm status --run run-new --json` for
that durable result. A failed provisioning attempt leaves the guest available
at `OS_READY` for diagnosis or retry.

For an exploratory display/backend comparison, a disposable qualification fork
may explicitly reuse retained EACS disk state across backend IDs:
`--fork-eacs-run RUN --qualification-allow-cross-backend-eacs-fork`. The
supervisor still verifies the imported root, AUX, ECID, and guest-build identity
before creating a child overlay. This flag does not qualify the destination
backend or make it eligible for promotion; it keeps the source run unchanged.

## Invocation

```sh
MACEMU_BACKEND_PROFILE=/private/macemu/backend.json \
MACEMU_IMAGE_STORE=/private/macemu/images \
MACEMU_RUN_ROOT=/private/macemu/runs \
MACEMU_SECRET_ROOT=/private/macemu/secrets \
MACEMU_SECRET_INDEX=/private/macemu/secrets/index.json \
macemu vm start --config /private/macemu/runtime.json --json
```

The backend profile, image store, run root, secret root, and secret index are
required absolute paths. The run root and secret root must already exist as
private directories. Runtime and backend-profile JSON files must be private;
the profile reader rejects symlinks, unknown or duplicate fields, trailing
JSON, and files over 64 KiB. `MACEMU_SUPERVISOR_PROGRAM` optionally selects an
absolute executable path; otherwise `macemu-supervisor` is resolved beside the
`macemu` executable.

Use [`backend-profile.md`](backend-profile.md) to create and verify the private
backend profile.

The backend profile requires the following fields and may also include the
paired runtime-library fields shown below:

```json
{
  "id": "backend-id",
  "qemu_program": "/absolute/path/to/qemu-system-aarch64",
  "qemu_program_sha256": "64 lowercase hexadecimal characters",
  "qemu_img": "/absolute/path/to/qemu-img",
  "qemu_img_sha256": "64 lowercase hexadecimal characters",
  "qemu_data_dir": "/absolute/path/to/qemu-data",
  "qemu_data_dir_sha256": "64 lowercase hexadecimal characters",
  "qemu_runtime_lib_dir": "/absolute/path/to/private/runtime-libs",
  "qemu_runtime_lib_dir_sha256": "64 lowercase hexadecimal characters",
  "firmware": "/absolute/path/to/ambrosia.bin",
  "firmware_sha256": "64 lowercase hexadecimal characters"
}
```

The runtime-library directory and its digest are an optional pair. When set,
the resolver checks the complete regular-file tree, rejects symlinks and
group/world-writable entries, and passes that single directory as
`LD_LIBRARY_PATH` on Linux or `DYLD_LIBRARY_PATH` on macOS. This supports
backend builds whose shared libraries are not installed on the host. The other
values describe the schema, not a usable backend tuple. The resolver checks
the executable, firmware, and data-directory hashes against the profile before
creating a run.

## Start an unverified image for first-boot qualification

A restore import is deliberately `unverified`, and a new guest has no SSH
identity yet. Use qualification mode to start that image inside Cloud:

```sh
MACEMU_BACKEND_PROFILE=/private/macemu/backend.json \
MACEMU_IMAGE_STORE=/private/macemu/images \
MACEMU_RUN_ROOT=/private/macemu/runs \
macemu vm start --config /private/macemu/runtime.json --qualification --json
```

This mode requires an unverified macOS/arm64 tuple with an ECID. By default it
does not read SSH secrets, configure guest networking, or wait for OS
readiness. `--bootstrap-host HOST` opts into proxying only the named exact
hostnames through the controlled Cloud provisioning proxy and opening the
matching host SSH forward; it does not establish guest readiness, an account,
or guest SSH credentials. It caps root-overlay growth at 1 GiB. When the immutable root uses striped storage, the
writable QCOW2 overlay uses only selected backing filesystems with more than
64 MiB of headroom beyond their recorded per-shard floors. A separate run
filesystem is not added as a writable shard unless its reserve is represented
in the placement plan; preflight still accounts for all unique storage
filesystems. It returns the run ID plus the private serial-log path after QMP process
startup. Inspect it with `vm status --run RUN_ID --json`
and stop it with `vm stop --run RUN_ID --json`. The response states that QMP
startup is the evidence boundary. It does not claim macOS boot, OS identity,
account creation, SSH, or native execution. Guest display/input, any network
needed for activation, and automated Setup Assistant/bootstrap remain open.
Qualification runs create the `macemu-pre-eacs` internal snapshot on their
writable QCOW2 overlay before QEMU starts and retain the striped descriptor and
shards after QEMU exits when sync and NBD shutdown succeed. Initial overlay
placement excludes immutable-root filesystems that have 64 MiB or less beyond
their recorded retained-free floor. Free space on untouched excluded filesystems
still contributes to the supervisor's aggregate retained-space floor. A QMP
launch still does not prove a guest boot, and retained files do not establish
that EACS or Setup Assistant finished. Resuming a retained EACS state moves
its descriptor and AUX file to the next run when the existing root capacity is
large enough. If that transferred run fails before QEMU launches, MacEmu must
sync and retain the moved pair and record it as resumable; it must not delete
the only copy. If the current run has no valid pair, a fallback source is used
only after its own descriptor and AUX verify.

## Response and exit status

`--json` writes one versioned JSON object to stdout. On success it includes the
run ID, supervisor PID, process state, `OS_READY` evidence, the selected
validation evidence when requested, and the journal state. Use
`macemu vm status --run RUN_ID --json` to inspect the run later. Start readiness
does not execute a user job.

The CLI uses the SPEC exit-code classes: `0` for readiness success, `2` for
invalid input, `3` for an unavailable prerequisite/capability, `4` for an
infrastructure or supervisor error, `6` for readiness timeout, and `7` for
caller cancellation. A cancellation request waits for supervisor stop and
returns an error if process exit cannot be confirmed.

## Current limits

- `native-smoke` returns a blocked or failed readiness result if the selected
  guest lacks the required toolchain or any fixed assertion fails. A timed-out
  validation phase reports `NATIVE_SMOKE_TIMEOUT`.
- The selected image must already be a private, hash-verified, qualified tuple
  compatible with the backend. Image import/qualification and backend build or
  discovery are separate operations.
- SSH credentials and enrolled host keys are resolved through the local
  private index described in [secret-reference-store.md](secret-reference-store.md).
  A production Cloud secret provider is not integrated.
- The boot deadline begins with QEMU startup and covers QMP and OS readiness.
  The native readiness deadline starts after OS_READY. Resource and storage
  preflight happen before QEMU starts.
- The Cloud image store currently contains an unverified, non-promotable
  candidate tuple. It has reached authenticated OS_READY and native-smoke
  VALIDATION_READY in live Cloud runs, but those results do not qualify the
  image. A latest readiness run had no user job and therefore finalized as
  `BLOCKED`; job/artifact lifecycle and base-integrity evidence remain separate
  gates. Unit tests still use synthetic files, journals, and local QMP shims;
  they are not macOS boot evidence.
