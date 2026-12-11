# Backend profile workflow

`macemu backend profile create` hashes a local QEMU backend bundle and writes
the private profile consumed by `macemu vm start`. `verify` recomputes the
artifact hashes before a profile is used or shared with another local step.
Both operations emit one versioned JSON response.

## Create

```sh
macemu backend profile create \
  --id ambrosia-vmapple-tcg-candidate \
  --qemu /private/macemu/backend/bin/qemu-system-aarch64 \
  --qemu-img /private/macemu/backend/bin/qemu-img \
  --data-dir /private/macemu/backend/qemu-data \
  --runtime-lib-dir /private/macemu/backend/runtime-libs \
  --firmware /private/macemu/backend/ambrosia.bin \
  --output /private/macemu/backend/backend.json \
  --json
```

All input paths and the output path must be absolute. The output directory must
already exist as a private, non-symlink directory. Creation is create-only: an
existing profile is preserved. The profile is written with mode `0600`; the
complete artifact trees are hashed and validated before the file is written.
Omit `--runtime-lib-dir` when the QEMU build needs no private shared libraries.

## Verify

```sh
macemu backend profile verify \
  --profile /private/macemu/backend/backend.json \
  --json
```

Verification checks the private profile schema, executable and firmware files,
QEMU data tree, and optional runtime-library tree. It rejects symlinks and
group/world-writable directory entries. It reports the profile and backend
artifact digests. It does not start QEMU or a guest.

## Use with `vm start`

```sh
MACEMU_BACKEND_PROFILE=/private/macemu/backend/backend.json \
MACEMU_IMAGE_STORE=/private/macemu/images \
MACEMU_RUN_ROOT=/private/macemu/runs \
MACEMU_SECRET_ROOT=/private/macemu/secrets \
MACEMU_SECRET_INDEX=/private/macemu/secrets/index.json \
macemu vm start --config /private/macemu/runtime.json --json
```

The profile pins content digests for the paths supplied at creation time. It
does not compare those bytes with `sources.lock.json`, establish source
provenance, qualify a backend/image combination, or grant image-use rights.
Those checks remain separate gates in the M0/M1/M2 workflow.
