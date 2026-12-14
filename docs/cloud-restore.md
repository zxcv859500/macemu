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

The script's tests and executable build use synthetic data only. Building the restore program does not contact Apple or produce an image. The selected Cloud container must have Rustup/Cargo available on `PATH`; QEMU runtime libraries must be on `LD_LIBRARY_PATH` when they are not system-installed.

## Prepare private output and shard roots

Create a new empty restore output directory and owner-only empty shard roots on distinct filesystems. Keep both shard roots on storage that survives for the full life of the image tuple: the descriptor stores their absolute paths and the root QCOW2 data stays in those files. `/dev/shm` is useful for transient tests but is not durable across a Cloud restart.

```sh
install -d -m 700 /workspace/zxcv859500/macemu-private/restore/14.6.1 \
  /workspace/zxcv859500/macemu-private/shards/restore-a \
  /dev/shm/macemu-restore-shard-b \
  /workspace/zxcv859500/macemu-private/images
```

Use directories on distinct filesystems for `--shard-root`. Do not reuse a shard directory that already contains a planned shard file. Choose a durable second filesystem for actual tuples; the example's `/dev/shm` path is only suitable for a same-session experiment.

## Run a restore

The pinned macOS 14.6.1 (23G93) IPSW metadata is a 14,790,601,661-byte object with the strong ETag shown below. The Apple CDN's SHA-256 is published metadata and was not recomputed from the full object.

```sh
MACEMU_QEMU_IMG=/workspace/zxcv859500/macemu-private/backend/ambrosia-vmapple-tcg-candidate/bin/qemu-img \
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
  --shard-root /dev/shm/macemu-restore-shard-b \
  --json
```

The Go orchestrator writes `disk.stripes.json`, starts the NBD service, and holds the shard store until the Rust restore exits. It then syncs/closes the store and calls the existing importer. A successful result is always `unverified`; ordinary `vm start` still requires a qualified tuple and SSH references. Restore stdout and stderr remain in mode-0600 log files under the restore output directory.

## Physical storage and failure behavior

Sparse shards provide the logical guest disk size without preallocating 32 GiB. Each NBD write is still checked against its shard's persisted minimum-free threshold. The local restore process separately preflights its auxiliary/EACS files and retained margin. If actual QCOW2 allocation exceeds available bytes, the write can stop at `ErrCapacityReserve` or filesystem `ENOSPC`; sparse sizing does not make those bytes fit. The command preserves partial outputs and shard roots on failure for diagnosis. Use new empty shard roots for a retry, and do not remove shard files after a successful import while the tuple refers to them.

The current Cloud evidence still has two independent real blockers: the trusted proxy route returned HTTP 503 before Apple TSS responded, and the recorded filesystems were below the 3,288,334,336-byte QCOW2 lower bound. Those observations do not prove all routes or future Cloud capacity are impossible. No restore has yet completed through this command.
