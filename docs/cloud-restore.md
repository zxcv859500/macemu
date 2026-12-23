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

## Attempt 17–19 reserve failures

Attempt 17 finished at 2026-12-15T05:13:58Z with supervisor exit code 4. Apple ticket and LocalPolicy signing, volume sealing, and main-container writes completed. The helper failed while writing Preboot files; the Go CLI preserved the NBD error at virtual offset `12,469,484,032`, length `4,608`: the workspace shard had `671,092,736` bytes available against its `671,088,640`-byte floor, so the write would cross the retained reserve by 512 bytes. No tuple was imported. The attempt-17 M2 watcher recorded that no qualification boot started. This is a per-filesystem capacity failure, not an Apple TSS failure.

Attempt-17 descriptor, CLI result, full logs, supervisor status, watcher failure, and pre-punch shard hashes remain in `../macemu-private/`. After verifying there were no active writers and no tuple in the image store, the incomplete shard files were fully hole-punched while preserving their logical lengths. `fallocate -d` alone reclaimed only existing zero extents; the full-range hole-punch was required to reclaim the restored-data clusters. Do not reuse the incomplete shard contents.

The root-specific reserve support in `internal/stripenbd` and `macemu image restore` now permits a small third filesystem to retain a smaller explicit floor without lowering workspace or `/dev/shm` floors. The plan-only attempt-18 descriptor uses a 32 GiB logical disk, 64 KiB stripes, weights `93:155:8`, and floors of 640 MiB, 640 MiB, and 64 MiB on workspace, `/dev/shm`, and `/run`. Its shard sizes are 12,482,248,704; 20,803,747,840; and 1,073,741,824 bytes. The storage preflight used `/bin/false` as the helper, produced no Apple request or shard allocations, and kept its descriptor under `restore/m0-http-tss-attempt-18-plan/`.

**Attempt 18 result:** the detached restore exited 4 at 06:17:46 UTC after TSS/LocalPolicy signing and main-container writes. A 512-byte NBD write at offset 35,840 was rejected on workspace with 619,991,040 bytes available against its 671,088,640-byte retained floor, a 51,097,600-byte shortfall. No tuple was imported. The post-exit df capacity differed from the NBD-time reserve measurement by about 3.12 GB. A short-lived Docker VFS container was created and destroyed in the same second as the supervisor's second-resolution exit time; this correlation is not proof of the cause. The exact failure and shard hashes are preserved in the private evidence record.

**Attempt 19 result:** the fresh restore started at 06:28:51 UTC under the detached whole-CLI supervisor, with workspace, `/dev/shm`, and `/run` shards weighted 92:156:8 and retained floors 640 MiB, 640 MiB, and 64 MiB. It passed IPSW parsing and Apple ticket/LocalPolicy signing, then exited 4 at 07:43:04 UTC while writing Preboot. The outer CLI preserved the cause: NBD offset `13,496,205,824`, length `4,608`, would cross `/dev/shm/macemu-m0-http-shard-19`'s 671,088,640-byte floor while the filesystem had exactly 671,088,640 bytes available. At shutdown, shard allocations were 4,853,604,352 bytes on workspace, 8,221,085,696 on `/dev/shm`, and 421,527,552 on `/run` (13,496,217,600 total). The image store is empty, and the M2 watcher recorded no qualification launch. No tuple/import or guest boot exists. The full archive is not saved.

### Attempt 20: reclaim Cloud-local capacity and rebalance stripes

After retaining attempt-19 logs/descriptors and confirming no writer, no imported image, and no VM, only the failed attempt's incomplete shard payloads were hole-punched. An unused Rust OCI image with no containers was removed by digest; workspace-overlay free space increased by 3,314,765,824 bytes. Eighteen generated Go test executables and the regenerable Go build cache were removed as well. Post-cleanup free space measured 9,257,852,928 bytes on workspace, 8,892,174,336 on `/dev/shm`, and 536,788,992 on `/run`. The image-use terms and technical restore path remain separate.

Attempt 20 started at 08:05:32 UTC with the same `127:122:7` plan and passed Apple signing, but `nohup` did not detach its supervisor/Go CLI from the launcher shell's process group. That group ended after the command returned; the Rust helper and `qemu-nbd` survived unsupervised during System-volume sealing. Their session/process-group IDs, empty CLI outputs, stale status JSON, and missing raw-NBD listener were recorded. The helper and NBD child were stopped before main-container writes, attempt-20 shard bytes were not imported or reused, and no QEMU guest launched. See private records `../macemu-private/evidence/mv001-attempt20-supervision-interruption-2026-12-15-01.md` (SHA-256 `79ebd24f437c0fa67de65bf10c770d01fef6336c4e70a1a991b071d487392997`) and `../macemu-private/evidence/mv001-attempt20-stopped-after-supervisor-loss-2026-12-15-01.md` (SHA-256 `b1346d90b8f682bd656a951e2f29b9afcb871a523ff26a399e1531614b9fa44b`).

### Attempt 21: completed M0 restore under detached supervision

Attempt 21 ran from 08:18:28 to 09:37:08 UTC on 2026-12-15 and its restore supervisor recorded exit code 0. It used the capacity-derived three-root plan with weights `127:122:7`, retained separate workspace, `/dev/shm`, and `/run` floors, and kept the restore process independent of the launching command session. TSS ticket and LocalPolicy signing and System-volume sealing were observed before completion. The output was imported into the Cloud image lineage; later first-boot and native evidence is recorded in D-405, D-406, D-423, and D-433. Attempt 21 is historical and is no longer active.

The restore client defaults to HTTPS TSS. D-234 adds an explicit `MACEMU_TSS_URL` override restricted to the default HTTPS Apple URL or Apple's exact official `http://gs.apple.com/TSS/controller?action=2` endpoint; other URLs are rejected, and HTTP cannot be combined with a custom CA file. Attempt 07's default HTTPS request failed with `UnknownIssuer`, while attempts 08–16 using the official HTTP endpoint received ticket and LocalPolicy signatures. The full 14.79 GB IPSW remains range-read and is not saved. Apple image-use terms remain a separate, undetermined question.

## Physical storage and failure behavior

Sparse shards provide the logical guest disk size without preallocating 32 GiB. Each NBD write is still checked against its shard's persisted minimum-free threshold. Multi-filesystem layout v3 weights stripe cycles by each filesystem's writable capacity after its reserve; descriptor v2 continues to use the original equal-stripe map. D-240 apportions the full 256-weight budget from usable capacity. Attempt 05 showed that largest-remainder rounding can still over-assign a small root when live capacity changes. D-241 uses discrete maximin allocation: for each remaining stripe, it chooses the root with the greatest `usable_capacity / next_weight` ratio. The planner also accounts for the image-store floor when that directory shares a backing filesystem. The local restore process separately preflights its auxiliary/EACS files and retained margin. If actual QCOW2 allocation exceeds available bytes, the write can stop at `ErrCapacityReserve` or filesystem `ENOSPC`; sparse sizing does not make those bytes fit. NBD write, flush, and trim failures now carry their underlying storage error through server shutdown and the restore result. The command preserves partial outputs and shard roots on failure for diagnosis. `--resume-descriptor` restarts a whole restore against the existing shards, reinitializes the QCOW2 root, and begins the pinned IPSW read again. An exclusive descriptor lock prevents two restore processes from writing the same shards. Do not remove shard files after a successful import while the tuple refers to them.

The D-229 evidence snapshot had two independent blockers: the trusted proxy route returned HTTP 503 before Apple TSS responded, and the recorded filesystems were below the QCOW2 lower bound. D-234 changed the TSS route and live restores received valid Apple signatures. Attempts 03–06 exercised weighted restore capacity; attempt 09 stopped at the workspace floor after 9,228,865,536 allocated bytes. Attempt 10 failed at `/run` after 11,458,666,496 allocated bytes, and attempt 17 later hit the workspace floor after a 4,608-byte write request with 4,096 bytes of reserve headroom. Attempt 18 adds `/run` back with a 64 MiB floor while retaining 640 MiB on each larger root. The full IPSW is not saved; no tuple has yet been imported.

## D-230 capacity snapshot (superseded by D-233)

The D-230 snapshot had about 3.7 GB free on durable workspace overlay and 3.2 GB on `/dev/shm`. A single-shard layout keeps the output on durable workspace storage; a shard on `/dev/shm` is session-local. The 14.79 GB IPSW is read through pinned HTTP ranges, so no full archive is stored. QCOW2 compression and direct NBD output avoid a second image staging copy. Full restore allocation had not been measured, so the persisted free-space reserve could still be reached and a write could fail with ENOSPC.

## Historical Cloud constraints (D-234–D-259)

Attempts 03–20 exposed and isolated per-root capacity, output-monitor, and process-lifecycle failures. Attempt 19 passed TSS signing and failed at the `/dev/shm` reserve during Preboot; the exact NBD request and per-root allocations are in D-261. Removing an unused Rust OCI image, regenerable Go outputs, and only the failed unimported attempt-19 shards increased measured capacity. Attempt 20 showed that `nohup` alone does not isolate a process from the short-lived `exec_command` group. Attempt 21 uses the recalculated 127:122:7 map and `setsid`; both supervisor and M2 watcher remained alive in separate sessions after the launch command returned. This is a Cloud resource/process-lifecycle constraint that the project is addressing, not an external-Mac dependency or proof that another Cloud design cannot work. D-237 stores the QCOW2 root on striped NBD.

The IPSW CDN supports conditional range reads; the full 14.79 GB archive is not saved. Attempts 08–12 and 15–19 confirmed valid Apple TSS signatures over the explicitly selected official HTTP endpoint. Attempt 19 passed signing; its restore later hit the `/dev/shm` reserve during Preboot. The HTTPS certificate error from attempt 07 is isolated from this working route. D-242 records per-root reserve values in write errors. Attempt 10's `/run` reserve failure is in D-244; attempts 17–19 had workspace or `/dev/shm` reserve rejections in D-259 through D-261. Keep configured floors unless a fresh measured plan safely changes them. Apple software-use status remains separate and undetermined; Cloud-only boot remains the target.

D-232 initially added `macemu vm start --qualification` for an imported unverified tuple, with serial capture and no SSH prerequisite. D-247 supersedes its original networking/display defaults: qualification now defaults to `graphics=off`, and `--bootstrap-host HOST` enables only exact-host traffic through the managed restricted proxy plus host SSH forwarding. D-235's optional graphics path pins lavapipe and QMP capture/input, but its `reims-graphics-pci` device is absent from the available candidate. The pinned `reims-ctl view` source is the Setup Assistant interaction path; build the locked REIMS-enabled QEMU inside Cloud after restore storage is safe. D-237 backs the bounded writable QCOW2 root with striped NBD across the immutable base and run filesystems. The pinned-QEMU graph reached QMP `prelaunch` and passed block-pattern I/O; no guest instruction ran. A separate blank-firmware screenshot was black. Actual guest display/input, activation networking, Setup Assistant, account creation, Remote Login, and host-key enrollment remain Cloud implementation work, not external prerequisites.

### Attempts 12–14: reserve replan, preflight, and clean restart (2026-12-14)

Attempt 12 reused attempt 11's `97:159` workspace/`/dev/shm` stripes, passed the prior EIO point, and reached Preboot writes. It then failed at offset `12,351,425,536`, length `4,608`. The outer CLI preserved `NBD command 1 ... striped NBD: write would consume the retained filesystem reserve`: workspace available bytes equaled its configured 1,073,741,824-byte floor. `/dev/shm` still had 1,116,065,792 bytes free. The Rust restore utility surfaced this rejection as generic EIO; the underlying error is a per-root reserve guard, not a kernel I/O error or global ENOSPC. The attempt did not produce an imported tuple. The IPSW remains range-read.

Attempt 13 kept the existing shard paths, stripe sizes, and `97:159` weights and recalculated persisted floors from current capacity. It assigned 640 MiB per root and requested a 256 MiB image-store floor, but stopped at output preflight before restore writes. The tool required 1,832,910,848 bytes in the workspace output directory with 1,073,266,688 available. No tuple was imported. The previous shard payload was incomplete and had never been imported. After saving descriptors/logs and taking the exclusive restore lock, its allocated sectors were punched to holes while preserving the 13,019,119,616-byte and 21,340,618,752-byte shard file lengths and paths. This reclaimed 4,682,145,792 bytes in workspace and 7,669,284,864 bytes in `/dev/shm`; these writes were wholly disposable failed-restore state. Attempt 14 reused the descriptor, passed output preflight, and received Apple ticket and LocalPolicy signatures, then failed during Preboot when the Rust output monitor required 1,073,741,824 free bytes but observed 1,072,803,840. This was a second, local output threshold; each NBD root separately retained its 671,088,640-byte floor. No tuple was imported. D-251 makes the Rust monitor floor explicit and passes 268,435,456 bytes for attempt 15 while preserving the per-root and image-store floors. Private attempt-14 evidence: `../macemu-private/evidence/mv001-attempt14-output-monitor-floor-2026-12-14-01.log`.

### D-251 · Tie the restore output monitor to Cloud capacity planning

The attempt-14 error was a measurable 937,984-byte shortfall against a hard-coded 1 GiB output monitor floor. The pinned Rust helper now accepts a positive `MACEMU_RESTORE_RETAINED_FREE_BYTES` override and retains 1 GiB as its standalone default. `macemu image restore` requires `--restore-output-retained-free-bytes`, and the orchestrator replaces any inherited environment value before launching the helper. Attempt 15 set that floor to 256 MiB; the descriptor continues to enforce 640 MiB on each shard and the image-store monitor keeps its 256 MiB reserve. This shares the actual filesystem policy with the helper instead of moving output to another capacity pool. Focused Go tests/vet and pinned Rust tests/QEMU synthetic integrations/all-target checks passed. Attempt 15 was then interrupted before a final restore result; see D-252.

### D-252 · Preserve attempt 15 and repeat the restore in the attached Cloud session

Attempt 15's Go CLI and Rust helper were absent after the 01:03 UTC executor reconnect. The runner JSONL and stdout were empty; helper stderr ended during System-volume sealing without an error or completion. Workspace held 143,360 allocated bytes in its 13,019,119,616-byte shard; its `/dev/shm` companion was gone. The 00:32 snapshot had observed Apple signatures and 36,793,655 received bytes on a four-second proxy TLS socket trace, but no bulk shard output. The exact interruption cause and peak allocation are unknown. No tuple was imported.

**Historical next step (D-263):** attempt 21 was still active when this checkpoint was written. Its supervisor later finished successfully; its status is summarized above.

**Current technical work (D-433):** Cloud macOS 14.6.1/23G93 ARM64 resumed from retained EACS, authenticated over SSH, streamed the pinned CLT/SDK subsets, passed all 15 native-readiness assertions, completed an ARM64 guest job with 34,296 bytes of required artifacts, and shut down cleanly. The measured post-restore `images` plus run allocation was about 3.07 GiB; this does not establish simultaneous full-restore high-water. Continue the pristine fresh-restore first-account path and restore-wide storage measurement inside Cloud using bounded IPSW range reads. No external Mac is a prerequisite.
