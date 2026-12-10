# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

The pinned QEMU TCG backend and matching Ambrosia firmware have been built on Linux, and a paused `vmapple` machine initialization was reproduced without KVM, GPU devices, or a privileged container. The candidate `reims-restore` 0.1.0 utility also builds from its pinned source and Cargo lock. These are build results only: no macOS image was downloaded or restored and no guest instruction was executed.

M0 remains blocked. Ambrosia's pinned README reports macOS 14.6.1 TCG support, and `reims-restore` builds from a pinned Linux source; neither result is local guest-boot evidence. Apple's official terms have been inspected; the Cloud host's authorization is unknown, TSS/key personalization is unverified, and the documented restore path ends at Setup Assistant without a found headless account/SSH bootstrap. No image tuple exists, and current storage does not meet the conservative image budget. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[AGENTS.md](AGENTS.md) defines the implementation workflow. [TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.
