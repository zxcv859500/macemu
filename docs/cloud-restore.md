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

Create a new empty restore output directory and owner-only empty shard roots. Each root must be on a distinct filesystem. `/dev/shm` and `/run` can add session-local capacity, but any tuple whose shards use them remains dependent on those filesystems until the guest has finished using the image or the shards have been migrated to durable storage. Reclaiming space and splitting writes across filesystems changes usable capacity; it does not make a session-local shard durable. In the current Cloud executor, `/run` itself is root-owned mode 0755, so the agent cannot create a child there; use an existing agent-owned private subtree such as `/run/codex-browser-auth`.

```sh
install -d -m 700 /workspace/zxcv859500/macemu-private/restore/14.6.1 \
  /workspace/zxcv859500/macemu-private/shards/restore-a \
  /dev/shm/macemu-shards/restore-b \
  /run/codex-browser-auth/macemu-shards/restore-c \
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
  --shard-root /dev/shm/macemu-shards/restore-b \
  --shard-root /run/codex-browser-auth/macemu-shards/restore-c \
  --json
```

The Go orchestrator writes `disk.stripes.json`, starts the NBD service, and holds the shard store until the Rust restore exits. It then syncs/closes the store and calls the existing importer. A successful result is always `unverified`; ordinary `vm start` still requires a qualified tuple and SSH references. Restore stdout and stderr remain in mode-0600 log files under the restore output directory.

The restore client defaults to HTTPS TSS. D-234 adds an explicit `MACEMU_TSS_URL` override that accepts only the default HTTPS endpoint or Apple's exact `http://gs.apple.com/TSS/controller?action=2` endpoint; it rejects all other URLs and rejects combining HTTP with `MACEMU_TSS_EXTRA_CA_FILE`. In this Cloud environment, the HTTPS proxy route returned 503 before Apple, while the opt-in HTTP route reached Apple's TSS service and signed a live VM restore's tickets. Keep the override unset unless the caller intentionally selects that route.

## Physical storage and failure behavior

Sparse shards provide the logical guest disk size without preallocating 32 GiB. Each NBD write is still checked against its shard's persisted minimum-free threshold. Multi-filesystem layout v3 weights stripe cycles by each filesystem's writable capacity after its reserve; descriptor v2 continues to use the original equal-stripe map. D-240 apportions the full 256-weight budget from usable capacity. Attempt 05 showed that largest-remainder rounding can still over-assign a small root when live capacity changes. D-241 uses discrete maximin allocation: for each remaining stripe, it chooses the root with the greatest `usable_capacity / next_weight` ratio. The planner also accounts for the image-store floor when that directory shares a backing filesystem. The local restore process separately preflights its auxiliary/EACS files and retained margin. If actual QCOW2 allocation exceeds available bytes, the write can stop at `ErrCapacityReserve` or filesystem `ENOSPC`; sparse sizing does not make those bytes fit. NBD write, flush, and trim failures now carry their underlying storage error through server shutdown and the restore result. The command preserves partial outputs and shard roots on failure for diagnosis. Use fresh output and empty shard paths for a retry, and do not remove shard files after a successful import while the tuple refers to them.

The D-229 evidence snapshot had two independent blockers: the trusted proxy route returned HTTP 503 before Apple TSS responded, and the recorded filesystems were below the QCOW2 lower bound. D-234 changed the TSS route and live restores received valid Apple signatures. Attempt 03 failed at NBD offset `6,895,481,856`, length `4,608`, with `write would consume the retained filesystem reserve`, after 6,895,493,120 allocated shard bytes. D-239 added `/run` and preflighted 8,395,884,032 writable bytes across workspace, `/dev/shm`, and the private subtree on the distinct `/run` tmpfs. Attempt 04 passed the attempt 03 boundary but failed at offset `7,633,580,032`, length `4,608`; its 64:186:6 weights exhausted `/run` while 758,679,040 aggregate bytes remained above the configured floors. D-240 adjusted the measured attempt 04 capacities to 64:187:5. Attempt 05's changed workspace capacity yielded 63:187:6 and was stopped after 4 KiB of restore allocation, before main-container writes. D-241 uses maximin integer apportionment; the captured attempt 05 snapshot selects 63:188:5 and models 8,344,928,256 writable bytes. Attempt 06 must verify the actual restore. The full IPSW was not saved and no tuple was imported.

## D-230 capacity snapshot (superseded by D-233)

The D-230 snapshot had about 3.7 GB free on durable workspace overlay and 3.2 GB on `/dev/shm`. A single-shard layout keeps the output on durable workspace storage; a shard on `/dev/shm` is session-local. The 14.79 GB IPSW is read through pinned HTTP ranges, so no full archive is stored. QCOW2 compression and direct NBD output avoid a second image staging copy. Full restore allocation had not been measured, so the persisted free-space reserve could still be reached and a write could fail with ENOSPC.

## Current Cloud constraints (D-234–D-242)

The first live restore had 3,878,592,512 workspace bytes free and 3,384,483,840 `/dev/shm` bytes free. Equal 64 KiB striping allocated 2,663,714,816 bytes on workspace and 2,663,690,240 bytes on `/dev/shm`; the latter stopped at its 536,870,912-byte floor while workspace still had 1,186,557,952 bytes available. Attempt 03 matched its 49:207 weighted map, then hit the workspace 1 GiB floor after 6,895,493,120 allocated shard bytes. Attempt 04 added `/run`, passed that limit, and failed at 7,633,592,320 allocated bytes because the 64:186:6 weights assigned too much to the smallest filesystem. D-240 uses all 256 weights in the capacity apportionment, producing 64:187:5. This raises the modeled writable range to 8,354,840,576 bytes while preserving all floors. Attempt 05 will establish whether that capacity completes the restore. D-237 sums distinct filesystem capacity for the writable root overlay and stores its data on striped NBD. Recheck the aggregate retained floor and 1 GiB root-growth allowance after tuple import. Sparse files and persisted floors do not create or reserve physical blocks.

The IPSW CDN supports conditional range reads. Attempts 01, 03, and 04 confirmed valid Apple TSS signatures. Attempt 05 reached signing and disk setup but was stopped before main-container writes. Attempt 06 used `62:189:5`, passed the 7,633,592,320-byte attempt-04 boundary, and failed at NBD offset `8,301,477,888`, length 4,096, with the retained-filesystem-reserve error after 8,079,323,136 allocated shard bytes. The descriptor maps this offset to `/dev/shm`; after shutdown, 165,026,304 bytes remained above that root's configured floor, so the exact in-process free-space observation is unresolved. No completed restore output or imported tuple exists. D-242 records the failure and adds per-root free-space values to future reserve errors.
The full 14.79 GB IPSW is not saved. After preserving attempt 06 evidence, its failed shard output and about 939 MB of `/dev/shm` Cargo git/registry caches were removed while retaining the compiled restore executable. Current available space above configured floors is 9,292,109,312 bytes; attempt 07 will use a fresh plan. Do not lower configured floors until measured evidence supports a safe change. Apple software-use status remains separate and undetermined; Cloud-only boot remains the target.

D-232 adds `macemu vm start --qualification` for an imported unverified tuple, with serial capture and no SSH prerequisite. D-235 enables `vmapple,graphics=on` and `reims-graphics-pci` in that mode, pins the lavapipe ICD and library inside the hashed backend runtime, and permits QMP screen capture and input events while keeping the VM headless. D-237 backs its bounded writable QCOW2 root with striped NBD across the immutable base and run filesystems, with aggregate preflight and runtime monitoring. The pinned-QEMU graph reached QMP `prelaunch` and passed block-pattern I/O; no guest instruction ran. A separate blank-firmware screenshot was black. Actual guest display/input, activation networking, Setup Assistant automation, account creation, Remote Login, and host-key enrollment remain Cloud implementation tasks. No external Mac is a prerequisite.
