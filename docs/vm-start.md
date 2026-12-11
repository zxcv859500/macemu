# Synchronous `vm start`

`macemu vm start` prepares one managed run, launches the detached supervisor,
and waits for the configured readiness target. With the currently implemented
`os-probe` profile, success means the supervisor recorded authenticated SSH,
the expected macOS version/build and ARM64 architecture, and guest file I/O in
the run journal. QEMU process creation or QMP readiness alone is not success.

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

## Response and exit status

`--json` writes one versioned JSON object to stdout. On success it includes the
run ID, supervisor PID, process state, `OS_READY` evidence, and the journal
state. Use `macemu vm status --run RUN_ID --json` to inspect the run later.
Starting an OS-ready VM does not execute a user job or claim native compiler
readiness.

The CLI uses the SPEC exit-code classes: `0` for readiness success, `2` for
invalid input, `3` for an unavailable prerequisite/capability, `4` for an
infrastructure or supervisor error, `6` for readiness timeout, and `7` for
caller cancellation. A cancellation request waits for supervisor stop and
returns an error if process exit cannot be confirmed.

## Current limits

- `os-probe` is the only supported start target. `native-smoke` returns
  `CAPABILITY_UNAVAILABLE` until guest toolchain assertions and
  `VALIDATION_READY` are implemented.
- The selected image must already be a private, hash-verified, qualified tuple
  compatible with the backend. Image import/qualification and backend build or
  discovery are separate operations.
- SSH credentials and enrolled host keys are resolved through the local
  private index described in [secret-reference-store.md](secret-reference-store.md).
  A production Cloud secret provider is not integrated.
- The boot deadline begins with QEMU startup and includes QMP connection and
  guest readiness. Resource and storage preflight happen before QEMU starts.
- The current Cloud image store has no qualified guest tuple, so the complete
  command has not yet been run against a guest. Unit tests use synthetic files,
  journals, and local QMP shims; they are not macOS boot evidence.
