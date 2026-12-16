# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

Cloud restored the 14.79 GB macOS 14.6.1 (23G93) IPSW through conditional range reads and official TSS personalization; the archive was not saved as a full file. After recovering the retained EACS/BootPolicy state, QEMU TCG booted the actual Darwin 23.6.0 `RELEASE_ARM64_VMAPPLE` guest inside Cloud. A Cloud-built Ambrosia candidate now sets Apple Silicon `lp-sip0` to the `CSR_ALLOW_UNRESTRICTED_FS` bit, and a guest write probe succeeded in the protected Data timezone directory. The next normal boot still fails APFS firmlink stitching: Data is mounted, but `setup_rosv_data` reports `c002` after an `EEXIST` symlink collision, and `tzinit` falls back to the System partition. M0, stable M2 boot/session, first account, authenticated SSH/file I/O, and M3 in-guest toolchain/build/run remain open. No physical/remote Mac or macOS CI is a prerequisite under SPEC R-001/R-005; Apple image-use applicability remains undetermined and separate. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), [Cloud restore](docs/cloud-restore.md), and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.

See [restore-output image import](docs/image-import.md) for the local restore-to-image-store CLI flow and its storage and verification requirements.
