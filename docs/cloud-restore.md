# Cloud range-backed restore

`macemu image restore` is the Cloud/Linux path from a range-pinned IPSW through the striped root store and image importer. It never downloads the whole IPSW. It does not qualify the resulting tuple or configure the guest's first account.

## Build the pinned restore executable

The validation script fetches the locked `reims-vgpu` source, verifies the archive and tracked patch hashes, and runs its Linux checks. Set `MACEMU_RESTORE_BINARY_OUTPUT` to an absolute path that does not exist to also build and publish the pinned release executable. The output's SHA-256 is printed after the build. Set the pinned QEMU variables used by the validation script:

```sh
export MACEMU_CLOUD_TMP=/dev/shm
export MACEMU_QEMU_IMG=/workspace/zxcv859500/macemu-private/backend/ambrosia-vmapple-tcg-candidate/bin/qemu-img
export MACEMU_QEMU_NBD=/workspace/zxcv859500/macemu-private/backend/ambrosia-vmapple-tcg-candidate/bin/qemu-nbd
export MACEMU_RESTORE_BINARY_OUTPUT=/workspace/zxcv859500/macemu-private/tools/reims-restore
scripts/run-restore-validation-linux.sh
```

The script's tests and executable build use synthetic data only. Building the restore program does not contact Apple or produce an image. With the pinned nightly toolchain already installed, build just the executable without reconstructing the multi-gigabyte test target:

```sh
export MACEMU_RESTORE_BUILD_ONLY=1
export MACEMU_RESTORE_BINARY_OUTPUT=/workspace/zxcv859500/macemu-private/tools/reims-restore
scripts/run-restore-validation-linux.sh
```

If Rustup is unavailable, the script uses the pinned nightly under `RUSTUP_HOME` (or `${HOME}/.rustup`) directly. QEMU runtime libraries must be on `LD_LIBRARY_PATH` when they are not system-installed. Full Rust tests and all-target checks run by default; build-only mode skips them.

## Prepare private output and shard roots

Create a new empty restore output directory and an owner-only empty shard root on durable workspace storage. A single shard keeps the entire tuple on that filesystem. If a restore needs more physical capacity than one durable filesystem provides, additional shard roots must be on distinct filesystems. `/dev/shm` is useful for same-session work but is not durable across a Cloud restart.

```sh
install -d -m 700 /workspace/zxcv859500/macemu-private/restore/14.6.1 \
  /workspace/zxcv859500/macemu-private/shards/restore-a \
  /workspace/zxcv859500/macemu-private/images
```

Use one root when its durable filesystem has enough physical capacity. When multiple roots are needed, put each on a distinct filesystem. Do not reuse a shard directory that already contains a planned shard file. A shard on `/dev/shm` makes the resulting tuple session-local.

## Run a restore

The pinned macOS 14.6.1 (23G93) IPSW metadata is a 14,790,601,661-byte object with the strong ETag shown below. The Apple CDN's SHA-256 is published metadata and was not recomputed from the full object.

```sh
MACEMU_QEMU_IMG=/workspace/zxcv859500/macemu-private/backend/ambrosia-vmapple-tcg-candidate/bin/qemu-img \
MACEMU_TSS_URL='http://gs.apple.com/TSS/controller?action=2' \
MACEMU_QEMU_NBD=/workspace/zxcv859500/macemu-private/backend/ambrosia-vmapple-tcg-candidate/bin/qemu-nbd \
LD_LIBRARY_PATH=/workspace/zxcv859500/macemu-private/backend/ambrosia-vmapple-tcg-candidate/runtime-libs \
macemu image restore \
  --restore-program /workspace/zxcv859500/macemu-private/tools/reims-restore \
  --ipsw-url 'https://updates.cdn-apple.com/2024SummerFCS/fullrestores/062-52859/932E0A8F-6644-4759-82DA-F8FA8DEA806A/UniversalMac_14.6.1_23G93_Restore.ipsw' \
  --ipsw-length 14790601661 \
  --ipsw-etag '"4a28235d44e83fb53c986b9f8d2383af-1764"' \
  --restore-output /workspace/zxcv859500/macemu-private/restore/14.6.1 \
  --image-store /workspace/zxcv859500/macemu-private/images \
  --image-id macos-14.6.1-23G93-candidate \
  --guest-version 14.6.1 --guest-build 23G93 \
  --disk-gib 32 \
  --retained-free-bytes 1073741824 \
  --image-retained-free-bytes 1073741824 \
  --shard-root /workspace/zxcv859500/macemu-private/shards/restore-a \
  --json
```

The Go orchestrator writes `disk.stripes.json`, starts the NBD service, and holds the shard store until the Rust restore exits. It then syncs/closes the store and calls the existing importer. A successful result is always `unverified`; ordinary `vm start` still requires a qualified tuple and SSH references. Restore stdout and stderr remain in mode-0600 log files under the restore output directory.

The restore client defaults to HTTPS TSS. D-234 adds an explicit `MACEMU_TSS_URL` override that accepts only the default HTTPS endpoint or Apple's exact `http://gs.apple.com/TSS/controller?action=2` endpoint; it rejects all other URLs and rejects combining HTTP with `MACEMU_TSS_EXTRA_CA_FILE`. In this Cloud environment, the HTTPS proxy route returned 503 before Apple, while the opt-in HTTP route reached Apple's TSS service and signed a live VM restore's tickets. Keep the override unset unless the caller intentionally selects that route.

## Physical storage and failure behavior

Sparse shards provide the logical guest disk size without preallocating 32 GiB. Each NBD write is still checked against its shard's persisted minimum-free threshold. The local restore process separately preflights its auxiliary/EACS files and retained margin. If actual QCOW2 allocation exceeds available bytes, the write can stop at `ErrCapacityReserve` or filesystem `ENOSPC`; sparse sizing does not make those bytes fit. The command preserves partial outputs and shard roots on failure for diagnosis. Use new empty shard roots for a retry, and do not remove shard files after a successful import while the tuple refers to them.

The D-229 evidence snapshot had two independent blockers: the trusted proxy route returned HTTP 503 before Apple TSS responded, and the recorded filesystems were below the 3,288,334,336-byte QCOW2 lower bound. D-234 changed the route and D-233 reclaimed durable space; the current real restore now passes Apple ticket signing and is still processing the system volume. That restore has not yet completed through this command.

## D-230 capacity snapshot (superseded by D-233)

The D-230 snapshot had about 3.7 GB free on durable workspace overlay and 3.2 GB on `/dev/shm`. A single-shard layout keeps the output on durable workspace storage; a shard on `/dev/shm` is session-local. The 14.79 GB IPSW is read through pinned HTTP ranges, so no full archive is stored. QCOW2 compression and direct NBD output avoid a second image staging copy. Full restore allocation had not been measured, so the persisted free-space reserve could still be reached and a write could fail with ENOSPC.

## Current Cloud constraints (D-234)

After removing only the generated REIMS static and shared library link outputs, durable workspace free space is 4,097,847,296 bytes. This clears the 3,288,334,336-byte QCOW2 lower bound by 809,512,960 bytes. The exact QEMU binary, source tree, headers, and runtime libraries remain. `/dev/shm` has 3,384,549,376 bytes free but remains session-local and is not the durable tuple shard. The QCOW2 lower bound is a preflight threshold, not a measured completed restore size; actual writes can still reach the retained floor or ENOSPC.

The IPSW CDN still supports conditional range reads. Through the configured proxy, the domain-pinned HTTPS route returns HTTP 503 before Apple, and direct TCP/443 to the tested Apple address is refused. The allowlisted HTTP TSS endpoint now returns valid Apple signatures; the live restore passed ticket and LocalPolicy signing and is currently sealing/writing the system volume. No completed restore output or imported tuple has been observed yet.

D-232 adds `macemu vm start --qualification` for an imported unverified tuple, with serial capture and no SSH prerequisite. It returns after QMP process startup, disables guest networking, and caps writable root growth; it is not macOS boot evidence. The REIMS QEMU process loads lavapipe, but the blank-firmware QMP screenshot was black. Guest display/input, any activation network, Setup Assistant automation, account creation, Remote Login, and host-key enrollment remain Cloud implementation work. No external Mac is a prerequisite.
