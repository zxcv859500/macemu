# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

The pinned QEMU TCG backend and matching Ambrosia firmware have been built on Linux, and a paused `vmapple` machine initialization was reproduced without KVM, GPU devices, or a privileged container. The candidate `reims-restore` 0.1.0 utility also builds from its pinned source and Cargo lock. These are backend and toolchain results, not macOS boot evidence.

M0 remains in progress. The 14.79 GB IPSW is range-read; the archive is not saved as a full file. Attempts 08–12 obtained Apple ticket and LocalPolicy signatures over the selected official HTTP TSS route. Attempt 12 reached Preboot, then the NBD server refused a 4,608-byte write at offset 12,351,425,536 because the workspace shard had exactly 1 GiB free against its 1 GiB reserve; the CLI identified `ErrCapacityReserve`. Attempt 13 replanned the same `97:159` shard map but stopped before restore writes because output preflight required 1.83 GiB on workspace with 1.0 GiB available. The incomplete, never-imported shard data from attempts 11–12 were then reclaimed while preserving descriptors and logs. Attempt 14 failed during Preboot because the Rust output monitor imposed a second 1 GiB retained-space floor while workspace had 1,072,803,840 bytes free; the shard's independent 640 MiB reserve was still enforced. D-251 makes the local output floor an explicit Cloud request value (256 MiB for attempt 15), and Rust/Go validation passed. Attempt 15 is prepared, but no tuple has been imported and no macOS guest has run. The existing QEMU candidate has managed `virtio-net-pci`/`e1000` devices for a headless M2 attempt, but lacks REIMS graphics; M2's headless path does not require it. SPEC R-001/R-005 keep image preparation, restore, first boot, account setup, SSH, SDK/compiler installation, and validation inside Cloud. Apple's image-use status remains undetermined and separate from technical feasibility. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), [Cloud restore](docs/cloud-restore.md), and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.

See [restore-output image import](docs/image-import.md) for the local restore-to-image-store CLI flow and its storage and verification requirements.
