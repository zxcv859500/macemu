# Backend profile workflow

`macemu backend profile create` hashes a local QEMU backend bundle and writes
the private profile consumed by `macemu vm start`. `verify` recomputes the
artifact hashes before a profile is used or shared with another local step.
`list` discovers profiles in a private directory and verifies each candidate.
All operations emit one versioned JSON response.

## Build a native Apple Silicon backend

`scripts/build-vmapple-backend-macos.sh` fetches the pinned QEMU and Ambrosia
source archives, checks their hashes, applies the pinned clean-shutdown patch,
and builds TCG-only `aarch64-softmmu` QEMU plus the matching firmware. It then
runs the QEMU guest-poweroff/flush probe with a pinned Alpine Linux test guest,
runs the synthetic VMapple disk-graph test paused at QMP `prelaunch`, and
creates and verifies a private backend profile. The prelaunch test does not
execute guest instructions. The script does not restore or boot macOS.

The local host needs Xcode Command Line Tools, Go 1.26.5, Rustup with Rust
1.99.1, `llvm-tools`, `aarch64-unknown-none`, Python 3.12, Ninja,
`pkg-config`, `jq`, and the Homebrew libraries `glib`, `gnutls`, `libslirp`,
`pixman`, and `zstd`. The Rust compiler commit is checked against
`sources.lock.json`; native QEMU and firmware digests are recorded in the
bundle manifest.

```sh
brew install glib gnutls libslirp pixman zstd pkg-config ninja python@3.12 jq
rustup toolchain install 1.99.1 --component llvm-tools --target aarch64-unknown-none
mkdir -m 700 "$HOME/.macemu"
MACEMU_VMAPLE_BACKEND_DIR="$HOME/.macemu/vmapple-backend" \
  scripts/build-vmapple-backend-macos.sh
```

The output directory must be new and its parent must be a mode-0700 directory
owned by the current user. It contains `backend.json`, `build-manifest.json`,
QEMU binaries and data, Ambrosia firmware, and probe records. The Alpine probe
downloads only its pinned kernel and initramfs; it does not download an IPSW.

## Create

```sh
macemu backend profile create \
  --id ambrosia-vmapple-tcg-candidate \
  --qemu /private/macemu/backend/bin/qemu-system-aarch64 \
  --qemu-img /private/macemu/backend/bin/qemu-img \
  --data-dir /private/macemu/backend/qemu-data \
  --runtime-lib-dir /private/macemu/backend/runtime-libs \
  --firmware /private/macemu/backend/ambrosia.bin \
  --flush-evidence /private/macemu/backend/qemu-flush-probe.json \
  --output /private/macemu/backend/backend.json \
  --json
```

All input paths and the output path must be absolute. The output directory must
already exist as a private, non-symlink directory. Creation is create-only: an
existing profile is preserved. The profile is written with mode `0600`; the
complete artifact trees are hashed and validated before the file is written.
Omit `--runtime-lib-dir` when the QEMU build needs no private shared libraries.
Create the report with the pinned guest-poweroff probe, using the same QEMU
binary supplied above:

```sh
python3 scripts/probe-qemu-guest-poweroff.py \
  /private/macemu/backend/bin/qemu-system-aarch64 \
  > /private/macemu/backend/qemu-flush-probe.json
```

Profile creation requires a successful schema-v1 report. It checks the pinned
Alpine input digests, guest shutdown and persisted test write in both cases,
normal exit 0, injected flush-failure exit 1 and diagnostic, and matching QEMU
SHA-256. The exact report bytes and digest are embedded in the private profile;
profile loading checks them again before `vm start` can proceed.

## Verify

```sh
macemu backend profile verify \
  --profile /private/macemu/backend/backend.json \
  --json
```

Verification checks the private profile schema, executable and firmware files,
QEMU data tree, and optional runtime-library tree. It rejects symlinks and
group/world-writable directory entries. It reports the profile and backend
artifact digests and revalidates the embedded flush report. It does not start
QEMU or a guest. The report is an unsigned local probe record: the profile
pins its contents and QEMU digest but does not provide cryptographic
attestation against a profile creator who fabricates the report.

## List

```sh
macemu backend profile list \
  --directory /private/macemu/backend \
  --json
```

The directory must be absolute, private, and not a symlink. The command scans
only direct `.json` children in filename order. It verifies each regular,
private profile and its referenced QEMU files before marking it `verified`.
The response includes the profile filename, backend ID, and profile digest for
verified entries. Unsafe or invalid entries are retained with a stable reason
code, while absolute paths and parser details are omitted. An empty directory
returns `profiles: []`. The command does not start QEMU or establish guest boot
or image qualification.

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
provenance, qualify a macOS root/aux image tuple, establish end-to-end baseline
flush safety, or grant image-use rights. Those checks remain separate gates in
the M0/M1/M2 workflow.
