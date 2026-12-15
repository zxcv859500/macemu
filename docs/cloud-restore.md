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

Choose a new restore output path that does not exist yet, and create only its parent plus owner-only empty shard roots. The orchestrator creates the output directory itself; pre-creating it makes restore setup fail. Each shard root must be on a distinct filesystem. `/dev/shm` and `/run` can add session-local capacity, but any tuple whose shards use them remains dependent on those filesystems until the guest has finished using the image or the shards have been migrated to durable storage. Reclaiming space and splitting writes across filesystems changes usable capacity; it does not make a session-local shard durable. In the current Cloud executor, `/run` is a particularly small 512 MiB tmpfs; attempt 10 exhausted its retained floor during Preboot, so the active layout omits `/run` and uses workspace and `/dev/shm`.

```sh
install -d -m 700 /workspace/zxcv859500/macemu-private/restore \
  /workspace/zxcv859500/macemu-private/shards/m0-http-shard-11 \
  /dev/shm/macemu-m0-http-shard-11 \
  /workspace/zxcv859500/macemu-private/images
```

Use one root when its durable filesystem has enough physical capacity. When multiple roots are needed, put each on a distinct filesystem. Do not reuse a shard directory that already contains a planned shard file. A shard on `/dev/shm` makes the resulting tuple session-local.

## Attempt 17 restore and restart reference

As of the latest attempt-17 checkpoint, attempts 11–17 have not produced an imported tuple. Attempt 16 received Apple ticket and LocalPolicy signatures, then its Rust helper exited 1 with `Input/output error` during main-container writes. The Go CLI was killed across executor reconnect while it owned the striped NBD listener. A manually rebound listener did not reconnect the helper's existing `qemu-nbd` backend; the precise underlying NBD error was lost. **Historical recovery instructions (superseded by active attempt 17):** D-253 preserves attempt 16's evidence and changes the process model for attempt 17. Preserve attempt 16's logs and descriptor, confirm there is no active writer and no imported tuple, and deallocate only incomplete shard extents before a fresh whole-restore restart. Do not resume partial image contents.

Attempt 17 uses the existing attempt-16 descriptor and a fresh output directory. Its CLI is wrapped in a detached `setsid` session, with stdout/stderr redirected and an atomic status file recording the complete Go CLI exit code. This keeps the Go process that owns the striped NBD server alive across a terminal disconnect. The project wrapper is [`scripts/run-cloud-restore-supervisor.sh`](../scripts/run-cloud-restore-supervisor.sh). Attempt 17 was launched using an identical private copy of that script; inspect `supervisor.status.json` and the CLI logs before deciding whether the restore completed.

**Current state:** attempt 17 is already running. Do not rerun the block below while its supervisor status is `running`: the first commands deallocate sparse shard extents. These commands document the launch sequence and may only be used for a future fresh attempt after all restore/NBD writers have exited and no imported tuple references those shards.

```sh
fallocate -d /workspace/zxcv859500/macemu-private/shards/m0-http-shard-11/macemu-disk-00.shard
fallocate -d /dev/shm/macemu-m0-http-shard-11/macemu-disk-01.shard
mkdir -m 700 -p /workspace/zxcv859500/macemu-private/restore/m0-http-tss-attempt-17-supervisor
nohup setsid /bin/bash /workspace/zxcv859500/macemu/scripts/run-cloud-restore-supervisor.sh \
  /workspace/zxcv859500/macemu-private/restore/m0-http-tss-attempt-17-supervisor -- \
  env -u MACEMU_TSS_EXTRA_CA_FILE \
  MACEMU_QEMU_IMG=/workspace/zxcv859500/macemu-private/backend/ambrosia-vmapple-tcg-candidate/bin/qemu-img \
  MACEMU_TSS_URL='http://gs.apple.com/TSS/controller?action=2' \
  MACEMU_QEMU_NBD=/workspace/zxcv859500/macemu-private/backend/ambrosia-vmapple-tcg-candidate/bin/qemu-nbd \
  LD_LIBRARY_PATH=/workspace/zxcv859500/macemu-private/backend/ambrosia-vmapple-tcg-candidate/runtime-libs \
  /workspace/zxcv859500/macemu-private/tools/macemu-cloud-attempt15 image restore \
    --restore-program /workspace/zxcv859500/macemu-private/tools/reims-restore-http-tss-attempt-15 \
    --ipsw-url 'https://updates.cdn-apple.com/2024SummerFCS/fullrestores/062-52859/932E0A8F-6644-4759-82DA-F8FA8DEA806A/UniversalMac_14.6.1_23G93_Restore.ipsw' \
    --ipsw-length 14790601661 \
    --ipsw-etag '"4a28235d44e83fb53c986b9f8d2383af-1764"' \
    --restore-output /workspace/zxcv859500/macemu-private/restore/m0-http-tss-attempt-17 \
    --restore-output-retained-free-bytes 268435456 \
    --image-store /workspace/zxcv859500/macemu-private/images \
    --image-id macos-14.6.1-23G93-cloud-attempt-17 \
    --guest-version 14.6.1 --guest-build 23G93 \
    --disk-gib 32 \
    --retained-free-bytes 1342177280 \
    --image-retained-free-bytes 268435456 \
    --resume-descriptor /workspace/zxcv859500/macemu-private/restore/m0-http-tss-attempt-16/disk.stripes.json \
    --json </dev/null >/dev/null 2>&1 &
printf '%s\n' "$!" > /workspace/zxcv859500/macemu-private/restore/m0-http-tss-attempt-17-supervisor/launcher.pid
```

The attempt-16 descriptor has two sparse roots on separate filesystems, logical disk size 32 GiB, stripe weights `97:159`, and 640 MiB retained per root. Check the descriptor's exact shard paths and sizes, ensure `fallocate -d` succeeded, and confirm filesystem free space before launch. Do not clean any shard referenced by an imported tuple. The wrapper writes `restore-cli.stdout.log`, `restore-cli.stderr.log`, `supervisor.command`, `supervisor.pid`, and `supervisor.status.json` under the separate `m0-http-tss-attempt-17-supervisor` directory; the CLI creates `m0-http-tss-attempt-17` as its restore output. During execution the status is `running`; after the CLI exits, the file is replaced atomically with `state=finished` and its exit code. A detached process can still be terminated by Cloud instance shutdown, so a missing terminal status is an interrupted run, never success.

Build the current `cmd/macemu` binary before using `--resume-descriptor` and `--restore-output-retained-free-bytes`. The Go orchestrator reopens the descriptor's sparse shards, takes an exclusive resume lock, starts the NBD service, invokes the Rust helper, syncs and closes the store, then imports only after successful restore. A successful result is always `unverified`; ordinary `vm start` still requires a qualified tuple and SSH references. Import only after the supervisor records exit code zero, the restore output is complete, and tuple contents/hashes validate. Record per-root allocated/free bytes and the full JSON result.

The restore client defaults to HTTPS TSS. D-234 adds an explicit `MACEMU_TSS_URL` override restricted to the default HTTPS Apple URL or Apple's exact official `http://gs.apple.com/TSS/controller?action=2` endpoint; other URLs are rejected, and HTTP cannot be combined with a custom CA file. Attempt 07's default HTTPS request failed with `UnknownIssuer`, while attempts 08–16 using the official HTTP endpoint received ticket and LocalPolicy signatures. The full 14.79 GB IPSW remains range-read and is not saved. Apple image-use terms remain a separate, undetermined question.

## Physical storage and failure behavior

Sparse shards provide the logical guest disk size without preallocating 32 GiB. Each NBD write is still checked against its shard's persisted minimum-free threshold. Multi-filesystem layout v3 weights stripe cycles by each filesystem's writable capacity after its reserve; descriptor v2 continues to use the original equal-stripe map. D-240 apportions the full 256-weight budget from usable capacity. Attempt 05 showed that largest-remainder rounding can still over-assign a small root when live capacity changes. D-241 uses discrete maximin allocation: for each remaining stripe, it chooses the root with the greatest `usable_capacity / next_weight` ratio. The planner also accounts for the image-store floor when that directory shares a backing filesystem. The local restore process separately preflights its auxiliary/EACS files and retained margin. If actual QCOW2 allocation exceeds available bytes, the write can stop at `ErrCapacityReserve` or filesystem `ENOSPC`; sparse sizing does not make those bytes fit. NBD write, flush, and trim failures now carry their underlying storage error through server shutdown and the restore result. The command preserves partial outputs and shard roots on failure for diagnosis. `--resume-descriptor` restarts a whole restore against the existing shards, reinitializes the QCOW2 root, and begins the pinned IPSW read again. An exclusive descriptor lock prevents two restore processes from writing the same shards. Do not remove shard files after a successful import while the tuple refers to them.

The D-229 evidence snapshot had two independent blockers: the trusted proxy route returned HTTP 503 before Apple TSS responded, and the recorded filesystems were below the QCOW2 lower bound. D-234 changed the TSS route and live restores received valid Apple signatures. Attempts 03–06 exercised weighted restore capacity; attempt 09 stopped at the workspace floor after 9,228,865,536 allocated bytes. Attempt 10 failed at `/run` after 11,458,666,496 allocated bytes, so attempt 11 removes that small root and tests a maximin `97:159` plan across workspace and `/dev/shm`. The full IPSW was not saved, and no tuple has yet been imported.

## D-230 capacity snapshot (superseded by D-233)

The D-230 snapshot had about 3.7 GB free on durable workspace overlay and 3.2 GB on `/dev/shm`. A single-shard layout keeps the output on durable workspace storage; a shard on `/dev/shm` is session-local. The 14.79 GB IPSW is read through pinned HTTP ranges, so no full archive is stored. QCOW2 compression and direct NBD output avoid a second image staging copy. Full restore allocation had not been measured, so the persisted free-space reserve could still be reached and a write could fail with ENOSPC.

## Current Cloud constraints (D-234–D-254)

Attempts 03–14 exposed and isolated per-root capacity and duplicate output-monitor floors. Attempt 15 used the `97:159` workspace/`/dev/shm` stripe map, 640 MiB per-root floors, a 256 MiB image-store floor, and the explicit 256 MiB Rust output-monitor floor. It obtained TSS signatures but was interrupted across executor reconnect; after reconnect the workspace shard had 143,360 allocated bytes and the `/dev/shm` shard was missing. The final CLI status and peak capacities are unknown; no tuple exists. At 01:03 UTC, post-reconnect free space was 5,565,911,040 bytes on workspace and 9,441,304,576 bytes on `/dev/shm`. Attempt 16 later received Apple signatures but lost its Go CLI/NBD owner across reconnect and ended with a generic helper EIO; its exact lower-level cause is unknown. Attempt 17 reuses the two-root layout under a detached whole-CLI supervisor. At 04:37 UTC, attempt 17 remained supervised and had advanced to main-container writes. A 30.2-second sample from 04:35:40.738 to 04:36:10.951 UTC measured 61,034,496 new allocated bytes across the workspace and `/dev/shm` shards. At 04:37 UTC, their filesystems reported 5,075,546,112 and 8,575,844,352 available bytes, respectively. This is write activity, not an IPSW-body byte count, completed tuple, or capacity-fit guarantee. See D-253–D-254 and private checkpoint `../macemu-private/evidence/mv001-attempt17-container-write-progress-2026-12-15-01.md`. D-237 sums distinct filesystem capacity for the writable root overlay and stores its data on striped NBD. After restore/import, recheck the aggregate retained floor and 1 GiB root-growth allowance before boot. Sparse files and persisted floors do not create or reserve physical blocks.

The IPSW CDN supports conditional range reads; the full 14.79 GB archive is not saved. Attempts 08–12 and 15–17 confirmed valid Apple TSS signatures over the explicitly selected official HTTP endpoint. The HTTPS certificate error from attempt 07 is isolated from this route. D-242 records per-root reserve values in write errors. Attempt 10's precise `/run` reserve failure is in D-244. Attempts 15–16 are preserved as incomplete/interrupted history in D-252–D-253; attempt 17 must preserve the final CLI result and per-root capacity measurements. Keep configured floors until measured evidence supports a safe change. Apple software-use status remains separate and undetermined; Cloud-only boot remains the target.

D-232 initially added `macemu vm start --qualification` for an imported unverified tuple, with serial capture and no SSH prerequisite. D-247 supersedes its original networking/display defaults: qualification now defaults to `graphics=off`, and `--bootstrap-host HOST` enables only exact-host traffic through the managed restricted proxy plus host SSH forwarding. D-235's optional graphics path pins lavapipe and QMP capture/input, but its `reims-graphics-pci` device is absent from the available candidate. The pinned `reims-ctl view` source is the Setup Assistant interaction path; build the locked REIMS-enabled QEMU inside Cloud after restore storage is safe. D-237 backs the bounded writable QCOW2 root with striped NBD across the immutable base and run filesystems. The pinned-QEMU graph reached QMP `prelaunch` and passed block-pattern I/O; no guest instruction ran. A separate blank-firmware screenshot was black. Actual guest display/input, activation networking, Setup Assistant, account creation, Remote Login, and host-key enrollment remain Cloud implementation work, not external prerequisites.

### Attempts 12–14: reserve replan, preflight, and clean restart (2026-12-14)

Attempt 12 reused attempt 11's `97:159` workspace/`/dev/shm` stripes, passed the prior EIO point, and reached Preboot writes. It then failed at offset `12,351,425,536`, length `4,608`. The outer CLI preserved `NBD command 1 ... striped NBD: write would consume the retained filesystem reserve`: workspace available bytes equaled its configured 1,073,741,824-byte floor. `/dev/shm` still had 1,116,065,792 bytes free. The Rust restore utility surfaced this rejection as generic EIO; the underlying error is a per-root reserve guard, not a kernel I/O error or global ENOSPC. The attempt did not produce an imported tuple. The IPSW remains range-read.

Attempt 13 kept the existing shard paths, stripe sizes, and `97:159` weights and recalculated persisted floors from current capacity. It assigned 640 MiB per root and requested a 256 MiB image-store floor, but stopped at output preflight before restore writes. The tool required 1,832,910,848 bytes in the workspace output directory with 1,073,266,688 available. No tuple was imported. The previous shard payload was incomplete and had never been imported. After saving descriptors/logs and taking the exclusive restore lock, its allocated sectors were punched to holes while preserving the 13,019,119,616-byte and 21,340,618,752-byte shard file lengths and paths. This reclaimed 4,682,145,792 bytes in workspace and 7,669,284,864 bytes in `/dev/shm`; these writes were wholly disposable failed-restore state. Attempt 14 reused the descriptor, passed output preflight, and received Apple ticket and LocalPolicy signatures, then failed during Preboot when the Rust output monitor required 1,073,741,824 free bytes but observed 1,072,803,840. This was a second, local output threshold; each NBD root separately retained its 671,088,640-byte floor. No tuple was imported. D-251 makes the Rust monitor floor explicit and passes 268,435,456 bytes for attempt 15 while preserving the per-root and image-store floors. Private attempt-14 evidence: `../macemu-private/evidence/mv001-attempt14-output-monitor-floor-2026-12-14-01.log`.

### D-251 · Tie the restore output monitor to Cloud capacity planning

The attempt-14 error was a measurable 937,984-byte shortfall against a hard-coded 1 GiB output monitor floor. The pinned Rust helper now accepts a positive `MACEMU_RESTORE_RETAINED_FREE_BYTES` override and retains 1 GiB as its standalone default. `macemu image restore` requires `--restore-output-retained-free-bytes`, and the orchestrator replaces any inherited environment value before launching the helper. Attempt 15 set that floor to 256 MiB; the descriptor continues to enforce 640 MiB on each shard and the image-store monitor keeps its 256 MiB reserve. This shares the actual filesystem policy with the helper instead of moving output to another capacity pool. Focused Go tests/vet and pinned Rust tests/QEMU synthetic integrations/all-target checks passed. Attempt 15 was then interrupted before a final restore result; see D-252.

### D-252 · Preserve attempt 15 and repeat the restore in the attached Cloud session

Attempt 15's Go CLI and Rust helper were absent after the 01:03 UTC executor reconnect. The runner JSONL and stdout were empty; helper stderr ended during System-volume sealing without an error or completion. Workspace held 143,360 allocated bytes in its 13,019,119,616-byte shard; its `/dev/shm` companion was gone. The 00:32 snapshot had observed Apple signatures and 36,793,655 received bytes on a four-second proxy TLS socket trace, but no bulk shard output. The exact interruption cause and peak allocation are unknown. No tuple was imported.

**Historical next step (superseded by D-253):** the prior attempt-15/16 retry instructions are retained in the decision history. Current live work is attempt 17 under `scripts/run-cloud-restore-supervisor.sh`; monitor its durable supervisor status and logs, then record the structured CLI result and per-root free/allocated bytes. Import only after restore completion and output hashes validate. The IPSW remains conditionally range-read; no full archive is saved. The observed executor interruptions are process-lifecycle failures, not evidence that Apple TSS failed or that an external Mac is required.
