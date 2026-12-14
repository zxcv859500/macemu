# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

The pinned QEMU TCG backend and matching Ambrosia firmware have been built on Linux, and a paused `vmapple` machine initialization was reproduced without KVM, GPU devices, or a privileged container. The candidate `reims-restore` 0.1.0 utility also builds from its pinned source and Cargo lock. These are backend and toolchain results, not macOS boot evidence.

M0 is still in progress. Cloud reached Apple's official TSS endpoint and received ticket and LocalPolicy signatures for a range-backed macOS 14.6.1 (23G93) restore; the full IPSW archive was not stored. Attempt 03 wrote about 6.9 GB before NBD stopped at the workspace filesystem's 1 GiB retained-space floor. After preserving that failure and removing its incomplete shards and generated QEMU build tree, the production storage planner assigned a three-filesystem attempt 04 layout with 8,395,884,032 writable bytes after its persisted floors. `/run` is reached through this executor's private writable subtree because the `/run` root itself is not writable by the agent. This is a measured preflight, not a restore result; attempt 04 still needs to produce a complete tuple. First boot, account and SSH setup, and native build/run remain Cloud engineering tasks. No physical Mac, Apple Silicon host, external Mac server, or macOS CI runner is a prerequisite. Apple's image-use status remains undetermined and separate from technical feasibility. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.

See [restore-output image import](docs/image-import.md) for the local restore-to-image-store CLI flow and its storage and verification requirements.
