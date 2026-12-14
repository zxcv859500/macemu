# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

The pinned QEMU TCG backend and matching Ambrosia firmware have been built on Linux, and a paused `vmapple` machine initialization was reproduced without KVM, GPU devices, or a privileged container. The candidate `reims-restore` 0.1.0 utility also builds from its pinned source and Cargo lock. These are backend and toolchain results, not macOS boot evidence.

M0 remains in progress. Attempts 07–09 isolated three distinct issues: the default HTTPS TSS route failed certificate validation (`UnknownIssuer`); the following HTTP TSS attempt signed tickets but lacked the pinned `qemu-img` runtime environment; and attempt 09 reached Preboot before the workspace shard hit its retained floor after 9,228,865,536 allocated bytes. These are separate route, invocation, and capacity findings. Attempt 10 has valid TSS signatures, the pinned QEMU tools and runtime libraries, and a fresh maximin stripe plan (`86:166:4`) across workspace, `/dev/shm`, and `/run`. It is still sealing the system volume and writing the main container; no tuple or guest execution exists yet. At launch the roots had 10,965,964,288 bytes available above configured floors. MacEmu reads the 14.79 GB IPSW by validated ranges and does not store the archive. The next proof is a completed restore and imported tuple, followed by actual macOS boot, account/SSH setup, and native guest build/run entirely in Cloud. No physical Mac, Apple Silicon host, external Mac server, or macOS CI runner is a prerequisite. Apple's image-use status remains undetermined and separate from technical feasibility. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), [Cloud restore](docs/cloud-restore.md), and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.

See [restore-output image import](docs/image-import.md) for the local restore-to-image-store CLI flow and its storage and verification requirements.
