# Implementation decisions

This file records consequential implementation choices. Each decision lists its status and scope; a candidate decision is not an acceptance result.

## D-001 · Keep the specified macOS target

- **Date:** 2026-12-10
- **Status:** active
- **Decision:** retain macOS 14.6.1 ARM64 as the proposed target while its image source is unresolved.
- **Reason:** using a different OS version would not satisfy the specification. A Ventura/macOS 13.x image may only be considered as a separately labeled diagnostic candidate.
- **Affected contracts:** SPEC §§3.3, 6, 19–20; M0/M2.
- **Open evidence:** authorized image source and usage conditions, exact build/digest, matched root/aux/ECID tuple, SSH preparation, and storage budget.

## D-002 · Build the pinned backend in managed rootless Docker

- **Date:** 2026-12-10
- **Status:** accepted for M1 build; guest qualification remains open
- **Decision:** use the selected Cloud environment's managed rootless Docker service for Linux builds. Keep QEMU TCG-only and headless, and build Ambrosia from its pinned Rust toolchain and lockfile.
- **Reason:** the host lacks KVM, GPU devices, and candidate build tools. The managed Docker service is rootless; the build container was unprivileged and had no device mappings. M1 reproduced both builds and a paused `vmapple` initialization.
- **Affected contracts:** SPEC §§2.1, 7, 18–19; R-002 and R-004; M1.
- **Open evidence:** compatible image tuple, actual macOS boot, SSH, native execution, and lifecycle recovery. The successful machine probe is not guest evidence.

## D-003 · Keep detailed runtime evidence outside the public source tree

- **Date:** 2026-12-10
- **Status:** active
- **Decision:** retain images, run state, credentials, and detailed logs under the workspace-private `../macemu-private/` directory. Publish only minimum summaries, identities, hashes, and acceptance boundaries.
- **Reason:** the public repository must not contain private images, credentials, or detailed runtime state.
- **Affected contracts:** SPEC §§6, 9, 13, 16, 22; public evidence and artifact-export boundaries.
- **Open evidence:** final directory and artifact retention behavior on Cloud restart remain environment-specific.

## D-004 · Use a separate pinned Python image for the QEMU build

- **Date:** 2026-12-10
- **Status:** active for M1
- **Decision:** build QEMU in `python:3.12-slim-bookworm` pinned by its Linux/amd64 manifest digest, while building Ambrosia in the Rust 1.99.1 Bookworm image.
- **Reason:** the Rust image provides Python 3.11, but the pinned QEMU source requires Python 3.12 or newer. The digest-pinned Python image provides Python 3.12.16 and preserves Debian Bookworm libraries; the selected interpreter and Python package wheels are pinned and recorded in `sources.lock.json`.
- **Affected contracts:** SPEC §§7, 18–19; R-004; M1.
- **Open evidence:** re-run from a clean Cloud instance, then confirm the image tuple and perform M2 boot.

## D-005 · Evaluate Apple's IPSW restore route as the M0 candidate

- **Date:** 2026-12-10
- **Status:** candidate only; M0 blocked
- **Decision:** investigate `steelbrain/reims-vgpu`'s `reims-restore` source as a possible no-Mac route for producing the target root disk, aux image, and ECID from an Apple IPSW on Linux.
- **Reason:** the pinned Ambrosia README reports 14.6.1 (23G93) TCG support, while the restore design says it performs file I/O and HTTPS without running a VM or Apple's restore code. The 0.1.0 release utility built from its pinned archive and Cargo.lock. This confirms the tool build, not the image route's terms, use, restore, or boot.
- **Affected contracts:** SPEC §§3.3, 6, 7, 19–20; R-001, R-002, R-005; M0/M2.
- **Open evidence:** applicable Apple host/service authorization; functional TSS/key-service access; exact IPSW digest; resulting tuple and storage peak; headless completion of EACS/Setup Assistant and account/SSH bootstrap; actual TCG boot. The restore's documented output reaches Setup Assistant. HEAD requests to the legal PDF and IPSW return 200, but no IPSW body was downloaded. The overlay supports sparse files, but the pinned restore preflight needs `system + images + 2 GiB + 64 MiB` after the IPSW; the current free-space observation would leave only 40,432,707 bytes for `system + images`. Those target payload sizes are unmeasured.

## D-006 · Require an authorized Apple host/use route before image restore

- **Date:** 2026-12-10
- **Status:** blocking; authorization not established
- **Decision:** do not restore or boot a macOS image until the host and service use are supported by applicable Apple permission.
- **Reason:** Apple's official macOS Sonoma Software License Agreement is titled “For use on Apple-branded Systems.” Sections 2A, 2B(iii), and 2J contain Apple-branded hardware restrictions; Section 3 describes a permitted developer-service lease subject to specific conditions. The Cloud physical host identity is unavailable, and no lease or separate written permission has been provided. This records the source requirements without determining whether the current deployment qualifies.
- **Affected contracts:** SPEC §§3.3, 6, 19–20; R-001, R-005; M0/M2.
- **Open evidence:** the Cloud host's physical hardware identity and the applicable ownership/control, Section 3 lease, or separate written authorization; user acceptance of applicable terms; storage and functional personalization route.

## D-007 · Treat terminal Setup Assistant viewing as an unqualified bootstrap candidate

- **Date:** 2026-12-10
- **Status:** candidate only; current M0 blocker remains
- **Decision:** record the pinned `reims-vgpu` repository's `reims-ctl start --headless` plus `reims-ctl view` flow as a possible interactive way to complete Setup Assistant, but do not treat it as available in the selected backend.
- **Reason:** the source documents terminal-rendered guest display and keyboard/mouse/text input before Remote Login is enabled. The M1 build explicitly disabled `reims-vgpu`, initialized `vmapple` with `graphics=off`, and exposed no display controller in its QMP device graph. Separate rootless-container probes reproduced Mesa lavapipe enumeration and a primitive `VK_EXT_external_memory_host` import/fill/readback using aligned heap and `MAP_SHARED` memfd mappings without `/dev/dri`; they did not test the selected runtime, `reims-vgpu`, rendering, or QEMU guest memory.
- **Affected contracts:** SPEC §§2, 6, 7, 9, 19–20; M0/M2.
- **Open evidence:** a matching CPU-only QEMU/display configuration, `reims-vgpu` operation on lavapipe, guest memory-copy behavior without `/dev/udmabuf`, Setup Assistant interaction and account creation, Remote Login enablement, SSH server-key enrollment, and no-host-GPU qualification. The pinned source calls the runtime's host-pointer importer and has Linux dma-buf/copy fallbacks; its guest pages still use `/dev/udmabuf`, and its documented `pool_host_memory=1` configuration can fail on Linux without udmabuf. Neither source inspection nor a standalone Vulkan import of a generic memfd mapping is a boot or bootstrap result.

## D-008 · Keep the initial QMP client narrow and dependency-free

- **Date:** 2026-12-10
- **Status:** protocol unit implemented; QEMU process exchange reproduced; supervisor integration pending
- **Decision:** implement QMP greeting, capability handshake, request correlation, event delivery, errors, deadlines, and cancellation-aware writes in a standard-library Go package before adding process supervision.
- **Reason:** SPEC §4.2 proposes Go for the host CLI/supervisor to combine process control, timeouts, JSON, SSH, and QMP in one executable. The Go standard library supplies the QMP-side JSON, Unix sockets, contexts, and concurrency without third-party dependencies. A bounded event queue closes the transport on overflow so an unconsumed lifecycle event is never silently treated as absent. Unit tests can verify protocol handling without representing a Linux fake guest as M2 evidence.
- **Scope:** this package implements only the QMP transport. It does not implement the host CLI, full supervisor, or guest runner. SPEC §4.2's proposed Go guest runner remains unverified; M3 must confirm that a guest executable actually runs on macOS.
- **Affected contracts:** SPEC §§4, 8, 10, 14, 18–19; MV-006.
- **Open evidence:** process ownership and lifetime across CLI exit, socket permissions/policy, journal/recovery, monotonic deadlines, event-driven lifecycle, supervisor/job cancellation, clean guest shutdown, forced termination, cleanup, M2 dependency, and M3 guest-runner execution. The optional QEMU-process probe verifies QMP exchange and process exit only; it does not run guest instructions.
