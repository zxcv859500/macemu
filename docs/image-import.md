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
