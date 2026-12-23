# macOS Emulation and Validation Environment

`macemu` is the working name for a standalone project that aims to execute actual macOS inside a Linux environment and use it for native software validation. The final product name is undecided.

## Current status

Cloud restored and imported macOS 14.6.1 (23G93) from the official 14.79 GB IPSW through bounded HTTP ranges and TSS personalization without saving the full archive. D-433 run `run-20261223T011914Z-3356b32fab5a602c` resumed retained EACS inside Cloud, reached the actual Darwin 23.6.0 `RELEASE_ARM64_VMAPPLE` ARM64 guest over authenticated SSH, passed all 15 `VALIDATION_READY` assertions with Swift 6.1.2/SDK 15.5, compiled and ran an ARM64 Swift binary, completed D-423 job `job-190056cf7f08c4f5568a74891aaf3db5`, collected both required artifacts (34,296 bytes), and shut down cleanly with QEMU exit 0 and no forced stop. Strict-range telemetry recorded 71,879 guest reads, 5,633 HTTP range requests, 5,906,628,608 response bytes, 20,070,572,032 verified source-extent bytes, and no unmapped reads, cache corruption, or write errors. The image store and retained run allocated 3,301,425,152 bytes (3.07 GiB) after shutdown; this is not a whole-restore high-water measurement. Fresh-restore first-account repeatability and full restore/workspace peak are still open, and a new range-backed restore is measuring them inside Cloud. No physical/remote Mac or macOS CI is a prerequisite under SPEC R-001/R-005; Apple software-use applicability remains undetermined and separate. See [implementation progress](docs/PROGRESS.md), [M0 inputs and resources](docs/m0-inputs.md), [Cloud restore](docs/cloud-restore.md), and [the work plan](TODO.md).

A further independent cold-cache fork, D-413 run `run-20261222T132911Z-3fcd754f9ff43486`, repeated the authenticated boot and native-smoke on the same D409 tuple, then passed native guest job `job-7ff8b01d2c9bb9aa192fd725020dd15a`. It collected the same pinned ARM64 artifact pair and shut down cleanly. The three passed native CLI jobs now include the original D-412 job plus two independent forks; this advances repeatability but does not qualify the image or close the remaining SPEC gates. D-413 range telemetry shows a 512 MiB persistent page-cache ceiling, 1,629 evictions, zero corruptions/write errors/unmapped reads, and a 2.60 GiB post-restore image-plus-retained-run allocation after cache reclamation. The run's resident Deflate-region cache reached 1,124,973,839 bytes, which remains an important RAM optimization target. See [D-413 implementation progress](docs/PROGRESS.md) and [private run evidence](../macemu-private/evidence/d409-native-job-and-forked-repeat-d413-2026-12-22/README.md).

D-414 then added an aggregate 128 MiB cap for indexed-Deflate decoded-region caches and verified it in another real Cloud run. macOS again reached authenticated ARM64 readiness, passed 15 native-smoke assertions, compiled and ran a Swift guest job, and shut down cleanly. Decoder-cache residency measured 99,440,173 bytes versus D-413's 1,124,973,839 bytes; the lower cap caused more decode loads and this run's observed boot interval was longer, so a middle budget still needs a matched cold-run comparison. Reclaiming the regenerable source-page cache restored the shared cache allocation to zero and passed retained-root comparison plus `qemu-img check`. The 2.60 GiB figure remains a post-restore sample and excludes the full restore peak. D-414 evidence and all remaining SPEC gates are tracked in [implementation progress](docs/PROGRESS.md) and [TODO.md](TODO.md).

## Scope

- **P0:** reproduce a headless TCG boot, authenticated SSH, OS identification, and file I/O.
- **V1:** run native headless jobs with bounded lifecycle, cancellation, result collection, and recovery.
- **V2:** research GPU-free GUI execution as a separate, unpromised stage.

The authoritative implementation contract is [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md). The project does not delegate execution to a user-operated Mac or claim GUI, physical hardware, or performance behavior without matching evidence.

## Project workflow

[TODO.md](TODO.md) tracks gates and work items; [docs/PROGRESS.md](docs/PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) retain implementation state and decisions; [sources.lock.json](sources.lock.json) records pinned source, toolchain, dependency, and build identities.

See [restore-output image import](docs/image-import.md) for the local restore-to-image-store CLI flow and its storage and verification requirements.
