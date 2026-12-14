# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

The pinned QEMU TCG backend and matching Ambrosia firmware have been built on Linux, and a paused `vmapple` machine initialization was reproduced without KVM, GPU devices, or a privileged container. The candidate `reims-restore` 0.1.0 utility also builds from its pinned source and Cargo lock. These are backend and toolchain results, not macOS boot evidence.

M0 remains in progress. Attempt 10 received valid TSS signatures and used the pinned QEMU runtime, but failed while writing Preboot: its `/run` shard reached the retained-filesystem floor at NBD offset `11,458,657,280`. This is a measured per-filesystem capacity limit, not an external-Mac requirement. Attempt 11 is now running in Cloud with only workspace and `/dev/shm`; its generated descriptor uses weights `97:159`, and restore has reached system-volume sealing. Two 3-second syscall samples observed 29.4 MB and 35.7 MB received through the configured proxy during sealing; shard allocation has since increased to 578.1 MB as bulk image writes begin. The 14.79 GB IPSW is not stored as a full archive. No tuple has been imported and no macOS guest has run. The qualification profile also references a missing REIMS-enabled QEMU; the available candidate lacks the graphics and managed-network devices needed for first-boot setup and SSH. After restore, build the Linux backend and provide a restricted Cloud network/proxy path, or validate a headless bootstrap alternative. SPEC R-001/R-005 keep image preparation, restore, first boot, account setup, SDK/compiler installation, and validation inside Cloud. Apple's image-use status remains undetermined and separate from technical feasibility. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), [Cloud restore](docs/cloud-restore.md), and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.

See [restore-output image import](docs/image-import.md) for the local restore-to-image-store CLI flow and its storage and verification requirements.
