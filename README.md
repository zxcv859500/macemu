# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

Implementation has not started beyond the M0 feasibility record. No emulator has been built, no macOS image has been downloaded, and no guest has booted. The first gate is blocked because an authorized, bootable macOS 14.6.1 ARM64 image tuple and its supply conditions have not been resolved.

The project does not claim that Linux tests, an emulator process, or an open SSH port demonstrate macOS execution. See [the M0 input and resource record](docs/m0-inputs.md) and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [SPEC.md](SPEC.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

Work follows the dependency gates and one-work-item-per-PR review process in [AGENTS.md](AGENTS.md). The TODO records blockers and keeps unverified requirements open.
