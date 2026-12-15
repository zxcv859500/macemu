# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

The pinned QEMU TCG backend and matching Ambrosia firmware have been built on Linux, and a paused `vmapple` machine initialization was reproduced without KVM, GPU devices, or a privileged container. The candidate `reims-restore` 0.1.0 utility also builds from its pinned source and Cargo lock. These are backend and toolchain results, not macOS boot evidence.

M0 remains in progress. The 14.79 GB IPSW is range-read; the archive is not saved as a full file. Attempt 15 received Apple ticket and LocalPolicy signatures and streamed data through the proxy TLS route, but it was interrupted across an executor reconnect before a final CLI result. The last preserved stderr ends during System-volume sealing; the workspace shard has only 143,360 allocated bytes and the `/dev/shm` shard is missing. There is no complete or imported tuple and no macOS guest run. Next is a full foreground restore retry with fresh output and sparse shards. The Cloud candidate has the managed NIC needed for the headless path; its missing REIMS graphics device must be built inside Cloud for Setup Assistant interaction through `reims-ctl view`, then first-account and SSH setup. SPEC R-001/R-005 keep preparation, restore, first boot, account setup, SSH, SDK/compiler installation, and validation inside Cloud. Apple's image-use status remains undetermined and separate from technical feasibility. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), [Cloud restore](docs/cloud-restore.md), and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.

See [restore-output image import](docs/image-import.md) for the local restore-to-image-store CLI flow and its storage and verification requirements.
