# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

The pinned QEMU TCG backend and matching Ambrosia firmware have been built on Linux, and a paused `vmapple` machine initialization was reproduced without KVM, GPU devices, or a privileged container. The candidate `reims-restore` 0.1.0 utility also builds from its pinned source and Cargo lock. These are backend and toolchain results, not macOS boot evidence.

M0 is still in progress. Cloud reached Apple's official TSS endpoint and received ticket and LocalPolicy signatures for a range-backed macOS 14.6.1 (23G93) restore; the full IPSW archive was not stored. Attempt 04 wrote 7,633,592,320 shard bytes, passed attempt 03's workspace-capacity boundary, then stopped because the static 64:186:6 stripe ratio exhausted the small `/run` shard while 758,679,040 bytes remained above all configured floors. D-240 corrected the measured attempt 04 ratio to 64:187:5. Attempt 05's fresh capacity snapshot shifted the descriptor to 63:187:6; it reached signing and disk setup but was stopped after only 4 KiB of restore allocation because that ratio would overuse `/run` again. D-241 replaces largest-remainder rounding with maximin integer apportionment; focused tests, vet, and a Linux CLI build pass. Attempt 06 used the maximin planner, passed the prior 7,633,592,320-byte boundary, then failed at NBD offset 8,301,477,888 after 8,079,323,136 shard bytes. After preserving its evidence, MacEmu removed the failed shards and about 939 MB of disposable Cargo caches; 9,292,109,312 bytes remain above configured floors for attempt 07. D-242 adds per-root reserve diagnostics. No tuple has been produced. First boot, account and SSH setup, and native build/run remain Cloud engineering tasks. No physical Mac, Apple Silicon host, external Mac server, or macOS CI runner is a prerequisite. Apple's image-use status remains undetermined and separate from technical feasibility. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), and [the work plan](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.

See [restore-output image import](docs/image-import.md) for the local restore-to-image-store CLI flow and its storage and verification requirements.
