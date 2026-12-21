# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

Cloud restored and imported macOS 14.6.1 (23G93) from the official 14.79 GB IPSW using bounded HTTP range reads and TSS personalization; the archive was not saved in full. QEMU TCG has booted the actual Darwin 23.6.0 `RELEASE_ARM64_VMAPPLE` guest inside Cloud. Recent EACS restarts verified ARM64 OS/build identity, strict authenticated SSH, guest file I/O, and Swift 6.1.2/SDK 15.5 native compile and execution with all 15 smoke assertions passing. Space-aware compaction first reclaimed 849.8 MB from a 1.229 GB overlay while preserving 128 MiB, and a later restart from the compressed root again reached `VALIDATION_READY`; image store + retained root + AUX allocate 3.72 GiB. The latest run has no guest job and correctly remains `BLOCKED`; the image is unverified/non-promotable. Remaining work includes guest job/artifact lifecycle, pristine account creation, Cloud workspace recovery, full restore peak, and the other SPEC gates. No physical/remote Mac or macOS CI is a prerequisite under SPEC R-001/R-005; Apple software-use applicability remains undetermined and separate. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), [Cloud restore](docs/cloud-restore.md), and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.

See [restore-output image import](docs/image-import.md) for the local restore-to-image-store CLI flow and its storage and verification requirements.
