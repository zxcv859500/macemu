# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

The pinned QEMU TCG backend and matching Ambrosia firmware have been built on Linux, and a paused `vmapple` machine initialization was reproduced without KVM, GPU devices, or a privileged container. The candidate `reims-restore` 0.1.0 utility also builds from its pinned source and Cargo lock. These are backend and toolchain results, not macOS boot evidence.

M0 remains in progress. The 14.79 GB macOS 14.6.1 (23G93) IPSW is conditionally range-read; the archive is not saved as a full file. Attempt 19 passed IPSW/TSS signing but hit `/dev/shm`'s retained floor during Preboot. Reclaiming an unused Rust OCI image recovered 3.31 GB on the workspace overlay; attempt 20 then lost its supervisor because it was not detached into its own session, so its partial output was stopped and not reused. Attempt 21 now runs under `setsid` with supervisor and M2 watcher verified in independent sessions, using the new 127:122:7 stripe map. TSS/LocalPolicy signing passed, and substantial shard writes began by 08:44:08 UTC while the helper reported `Sealing the system volume and writing the main container`. At 08:58:40 UTC the three shards held 2,322,141,184 / 2,230,714,368 / 127,942,656 allocated bytes, with 6,933,811,200 / 6,661,459,968 / 408,846,336 bytes still free and all retained floors intact. The M2 watcher now derives the overlay-growth cap from measured post-restore capacity, retaining 1 GiB plus AUX and extra margin; no QEMU launch has occurred. SPEC R-001/R-005 keep preparation, restore, first boot, account setup, SSH, SDK/compiler installation, and validation inside Cloud; physical or remote Macs and macOS CI are not prerequisites. Apple's image-use status remains undetermined and separate from technical feasibility. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), [Cloud restore](docs/cloud-restore.md), and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.

See [restore-output image import](docs/image-import.md) for the local restore-to-image-store CLI flow and its storage and verification requirements.
