# Import restore output into the private image store

`macemu image import-restore` turns the fixed output names from the pinned restore adapter into a create-only image tuple. The importer identifies raw or QCOW2 root disks, preserves the original aux image, writes a separately normalized `aux.img.trimmed`, extracts the ECID from `machine-identifier.bin`, hashes the stored files, and writes a private manifest last.

```sh
macemu image import-restore \
  --restore-output /private/macemu/restore-output \
  --image-store /private/macemu/images \
  --image-id macos-14.6.1-candidate \
  --guest-version 14.6.1 \
  --guest-build 23G93 \
  --source-uri 'https://updates.cdn-apple.com/example.ipsw' \
  --usage-review-ref private-review-record-001 \
  --max-image-data-bytes 50000000000 \
  --retained-free-bytes 1073741824 \
  --consume \
  --json
```

Both paths must be absolute and clean. The restore-output and image-store directories must be private and must not overlap. Image IDs are create-only; an existing ID is never overwritten. The guest version and both storage byte bounds are required. `--max-image-data-bytes` is the operator's upper bound for filesystem blocks newly allocated by the import. Root and aux copies, normalized aux output, machine identifier, and manifest allocations count toward it. When `--consume` successfully moves root and original aux files on the same filesystem, their existing data blocks are not counted as new allocation; a cross-filesystem fallback copy is counted. The CLI checks that bound plus `--retained-free-bytes` against available space before importing, then monitors allocated blocks and stops with cleanup if allocation exceeds the bound or the retained margin cannot be kept. Choose a bound for the actual restore output and filesystem behavior; a logical disk size or a small synthetic estimate is not proof that the bound is sufficient.

`--consume` allows same-filesystem moves of `disk.img` and `aux.img` into the tuple to avoid duplicate disk allocation. If a move cannot be used, the importer copies the file instead. On success, consume mode removes those two files from the restore-output directory; it leaves `machine-identifier.bin` there. Without `--consume`, all source files are preserved. Failed ordinary imports roll moved files back and remove the partial tuple.

`--source-uri` and `--usage-review-ref` are optional provenance metadata. A review reference is only a record identifier; it does not establish permission to download, execute, or redistribute software. The importer does not prove a source IPSW digest-to-output relationship, so `source.digest` remains `null`. Every imported manifest is `unverified`, has no compatible backend IDs, and is not executable by `vm start`. A later qualification step must establish the required image, backend, guest, bootstrap, and flush evidence.

The CLI emits one versioned JSON response. It returns the image ID, private tuple and manifest paths, guest version/build, root format, and the storage estimate without printing the private manifest or ECID to stdout.

## Run the local restore and import together

On Apple Silicon, `scripts/run-and-import-live-restore-macos.sh` runs the pinned conditional-range restore and then imports its output with `--consume`. Set the three required paths/identity first:

```sh
export MACEMU_RESTORE_OUTPUT_DIR=/Volumes/macemu/restore-output
export MACEMU_IMAGE_STORE_DIR=/Volumes/macemu/images
export MACEMU_IMAGE_ID=macos-14.6.1-candidate
export MACEMU_QEMU_TOOLS_DIR=/private/macemu/qemu-restore-tools
scripts/run-and-import-live-restore-macos.sh
```

The output and image store must be private directories on the same filesystem. The script creates missing directories with owner-only permissions and verifies the paths before downloading build sources or contacting Apple. Python 3 is required for checked space arithmetic. For QCOW2, it builds the pinned QEMU tools if the selected output path does not exist; this also requires Xcode Command Line Tools, Ninja, and Homebrew `glib`, `zstd`, and `pkg-config`. It needs the pinned nightly Rust toolchain used by the restore runner and Go 1.26.5 for import. It defaults to macOS 14.6.1 (23G93), a 64 MiB new-allocation cap, and a 1 GiB retained-space margin. Before restore starts, the combined script reserves the image allocation cap plus any amount by which the requested final margin exceeds 1 GiB. This lets restore hand off enough free bytes for import and still retain the requested margin. The standalone restore runner accepts `MACEMU_RESTORE_EXTRA_RETAINED_FREE_BYTES` for the same additional reserve. Override the guest and storage values with `MACEMU_GUEST_VERSION`, `MACEMU_GUEST_BUILD`, `MACEMU_MAX_IMAGE_ALLOCATION_BYTES`, and `MACEMU_RETAINED_FREE_BYTES` when needed. A failed restore leaves its output for diagnosis; a failed import rolls back ordinary moves so the output can be retried. A successful import still creates an `unverified` tuple and does not boot macOS.

## Cloud sparse restore with an on-demand root

`macemu image restore --range-backed` selects the sparse raw restore path. The pinned restore writes source-backed aligned ranges as holes and records their IPSW byte extents in a provenance sidecar; the Go importer builds bounded private Deflate indexes, packs verified local extents, and pins the map hash in the image manifest. It does not store the full IPSW or materialize omitted source ranges during import. Restore output and the image tuple may be on different filesystems: the importer creates the sparse root identity anchor and durable pack in the image store, copies only the compressed local pack and required metadata across the filesystem boundary, then reclaims the temporary raw root after the tuple is published. This allows the range-backed restore output to live on session-local `/dev/shm` while the immutable tuple stays on durable storage. At first boot, the tuple-pinned map is served through strict read-only NBD under the normal writable QCOW2 overlay. Missing or invalid ranges fail reads instead of silently returning zeros.

The restore output and image store must be private, non-overlapping directories. They may use separate filesystems for `--range-backed`; the image store must be durable if the imported tuple will survive the Cloud session. A typical invocation is:

```sh
macemu image restore \
  --restore-program /private/macemu/bin/reims-restore \
  --ipsw-url https://updates.cdn-apple.com/path/to/pinned.ipsw \
  --ipsw-length 14790601661 \
  --ipsw-etag '"strong-etag-from-pinned-metadata"' \
  --restore-output /private/macemu/restore-output \
  --restore-output-retained-free-bytes 1073741824 \
  --image-store /private/macemu/images \
  --image-id macos-14.6.1-range-backed \
  --guest-version 14.6.1 \
  --retained-free-bytes 1073741824 \
  --image-retained-free-bytes 1073741824 \
  --range-backed \
  --json
```

The command writes the restore provenance and range map only after restore completes, then imports them with consume semantics. A failed import rolls moved restore outputs back. The resulting tuple is still `unverified`; range-map integrity and restore completion do not qualify the image or establish that macOS has booted. Actual Cloud boot, SSH, native execution, and shutdown evidence are separate qualification steps. This path is under active validation; no completed real sparse restore has yet been imported through it.
