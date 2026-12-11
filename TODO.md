# macemu work plan

`macos-cloud-emulator-spec.en.md` is the authoritative product contract. Work item IDs below come from its standalone project breakdown and are not borrowed from another repository. A checked box means its stated completion evidence exists; source inspection alone is not boot or native-execution evidence.

## Current gates

- [ ] **M0 — Inputs available** · `외부 환경 필요`
  - **Remaining gates:** the Cloud provider status does not expose physical host identity or applicable Apple authorization, so neither license compliance nor violation can be determined. The live TSS requests fail before an Apple response because the Cloud TLS proxy presents an untrusted issuer. This is a current network-path constraint, not a reason to stop emulator or restore-protocol development. The range-backed restore-input probe opened the 14.6.1 (23G93) OS/APFS path and measured 10,233,856,000 bytes of allocated System blocks; the pinned preflight needs at least 21,965,008,714 bytes total, exceeding the prior 17,045,471,232-byte free-space observation by 4,919,537,482 bytes. No immutable IPSW digest, restore output tuple, EACS completion, or qualified account/Remote Login bootstrap exists. See [M0 inputs and resources](docs/m0-inputs.md).
  - Current evidence and next steps: [M0 inputs and resources](docs/m0-inputs.md).
- [x] **M1 — Backend built on Linux** · `accepted` — pinned QEMU/Ambrosia builds and a no-KVM/no-GPU `vmapple` initialization probe are recorded in [implementation progress](docs/PROGRESS.md). No guest was booted.
- [ ] **M2 — Actual macOS boot** · `외부 환경 필요`
- [ ] **M3 — Native validation available** · `외부 환경 필요`
- [ ] **M4 — V1 accepted** · `대기`
- [ ] **M5 — GUI scope expanded** · `대기` (research stage)

## Work items

- [ ] **MV-001 · Resources, sources, image supply, permissions, digests, bootstrap** · `진행 중`
  - Completion evidence: M0 checklist, storage estimate, and a supply route that does not require a user-operated Mac.
  - Exact QEMU/Ambrosia and `reims-restore` archive, dependency, toolchain, and build identities are recorded in [sources.lock.json](sources.lock.json). Host authorization remains unverified, not presumed violated. The live TSS path is blocked by Cloud proxy certificate validation; AEA key retrieval is not required for the inspected 14.6.1 restore OS and Cryptex SystemOS members. The IPSW digest, restore output tuple, post-restore bootstrap, and storage capacity remain unresolved.
  - Latest Cloud status is connected with unrestricted networking enforced. The environment status does not expose physical host make/model or lease authorization. Earlier host limits were 4 CPU quota units (cpuset `0-4`), 16 GiB memory, and 17,045,712,896 bytes free; `/dev/kvm`, `/dev/dri`, and `/dev/udmabuf` are absent. The terminal viewer candidate depends on `reims-vgpu`; the selected M1 build has `graphics=off` and no display controller. See [M0 inputs](docs/m0-inputs.md) and decision D-007.
  - Storage: a 32 GiB logical file is sparse on this overlay. Range reads avoid storing the 14.79 GB IPSW, but the live APFS probe measured 10,233,856,000 bytes of allocated System blocks. With 9,516,560,202 bytes of copied images and 2,214,592,512 bytes of fixed overhead, the restore preflight needs 21,965,008,714 bytes. This exceeds the earlier free-space observation by 4,919,537,482 bytes; writable growth and output margin are additional unknowns. No restore was attempted. See [M0 inputs](docs/m0-inputs.md) and private evidence `../macemu-private/evidence/mv001-ranged-restore-probe-2026-12-11-01.md`.
  - Ranged IPSW implementation: the pinned `reims-restore` patch validates strong ETag, content length, `If-Match`, `Content-Range`, and response ETag, uses bounded 1 MiB blocks, and supports `inspect` and restore inputs. Rust unit tests and read-only live range inspection pass; no IPSW archive was saved. Five live TSS ticket requests failed before an Apple response with `UnknownIssuer`. The local Apple Silicon probe script is `scripts/run-live-restore-probes-macos.sh`; its Darwin/arm64 path has not been run.
  - Automation boundary: continue range inspection, restore preflight, protocol tests, output hashing, QEMU work, and emulator implementation independently. The actual Apple image-use/guest-execution status is unverified, and the selected M1 build still lacks a qualified Setup Assistant and account/Remote Login path.
  - Initial M0 report merged in [PR #1](https://github.com/zxcv859500/macemu/pull/1), merge commit `eebdf32b570066bd69ea6f5a6b4ba208f399dc0e`; source and environment follow-up merged in [PR #2](https://github.com/zxcv859500/macemu/pull/2), merge commit `87c76efb8dc1d057e811c24f56b00d8dea665916` (2026-12-10). M0 remains blocked.
- [x] **MV-002 · Pinned QEMU/Ambrosia Linux build** · `accepted`
  - QEMU `11.1.50` and Ambrosia firmware built from the locked sources; binary and firmware hashes are recorded in [sources.lock.json](sources.lock.json).
  - QEMU exposes TCG only; the pinned `vmapple` machine initialized with graphics disabled in an unprivileged container with no KVM/GPU devices. QMP reported `prelaunch`; guest instructions were not executed. See [implementation progress](docs/PROGRESS.md).
  - M1 acceptance does not close M0, M2, or actual macOS execution.
- [ ] **MV-003 · Image importer, aux normalization, tuple manifest** · `진행 중`
  - Depends on MV-001. Requires importer, immutability, and normalization-provenance evidence.
  - Partial implementation: `internal/imagemanifest` validates the SPEC v1 manifest shape, rejects unknown/missing/duplicate fields and unsafe paths, validates decimal uint64 ECIDs and aux normalization provenance, stores create-only manifests with private modes, verifies root/aux hashes beneath the tuple directory, and requires explicit qualification/backend match before use. Go race tests pass. This is metadata/file-integrity validation only; no image importer, aux byte normalizer, source digest, qualified tuple, or guest boot has been produced. See [implementation progress](docs/PROGRESS.md), decision D-017, and private evidence `../macemu-private/evidence/mv003-image-manifest-2026-12-11-01.md`.
- [ ] **MV-004 · Actual macOS P0 boot** · `외부 환경 필요`
  - Depends on MV-002 and MV-003. Requires serial logs, authenticated SSH, OS build/architecture, and guest file-I/O evidence.
- [ ] **MV-005 · Guest bootstrap, toolchain, native smoke** · `외부 환경 필요`
  - Depends on MV-004. Requires the fixed native smoke binary, assertions, and guest results.
- [ ] **MV-006 · Supervisor, QMP, deadlines, cancellation, storage recovery** · `진행 중`
  - Depends on MV-004. Requires lifecycle, failure, clean-shutdown, and forced-shutdown tests.
  - Partial implementation: `internal/supervisor` owns a QEMU child in a dedicated process group, captures private stdout/stderr, structured QMP JSONL, and optional serial output with 64 MiB default caps and truncation counts, starts QEMU with an explicit environment allowlist and run-private HOME/TMP/cwd, queries status, and escalates powerdown → QMP quit → checked process-group TERM/KILL under bounded deadlines. Serial bytes flow through a private Unix chardev socket; bytes beyond the configured cap are drained and counted. `internal/supervisor/journal.go` fsyncs validated lifecycle transitions and atomically finalizes per-run results; read-only recovery inspection detects missing, uncommitted, mismatched, and truncated records. `RunDaemon` journals strict-config preflight, preparation, QMP-ready BOOTING, shutdown, and final cancellation/timeout/infrastructure outcome. A successful run-scoped control `stop` records STOPPING and a finalized result before replying; the detached daemon stays available for idempotent status/stop queries until signaled. Control stop and supervisor cancellation serialize the lifecycle journal so they cannot race the same terminal transition; a race-instrumented concurrent-stop test passed three consecutive runs. Linux tests verify normal stop, startup cancellation and deadline finalization, and QEMU-start failure; the pinned-QEMU run through the built `cmd/macemu-supervisor` verified active and terminal journals. Each QEMU phase timeout is capped at 10 minutes; daemon cleanup allowance is derived from the stop escalation windows. If QEMU exit remains unconfirmed, the daemon retains ownership instead of exiting and deliberately orphaning it. The pinned QEMU/firmware hashes matched; QMP reported `prelaunch`, the serial socket chardev connected, the allowlisted environment excluded sentinel secrets and used run-private HOME/TMPDIR/cwd, and forced QMP quit confirmed process exit. The no-network probe uses blank flash, `-S`, and `-nic none`; it emitted no serial bytes and executed no guest instructions. It does not qualify Cloud interruption recovery, guest serial output, graceful macOS shutdown, or Apple Silicon runtime behavior. `scripts/run-supervisor-probes-macos.sh` remains the Darwin/arm64 execution probe; cross-builds passed, but native qualification did not run. Still missing: Cloud survival and restart recovery, process adoption, full monotonic phase deadlines and policy wiring, job API/cancellation, job result/artifact cleanup and failure integration, guest serial-data and graceful guest-shutdown verification, Darwin/arm64 execution, and M2 guest evidence. See [implementation progress](docs/PROGRESS.md) and decisions D-011–D-016.
- [ ] **MV-007 · Job API, file transfer, artifacts, JSON results** · `대기`
  - Depends on MV-005 and MV-006. Requires correct success, failure, uncertainty, and collection behavior.
- [ ] **MV-008 · V1 repeated validation and delivery documentation** · `대기`
  - Depends on MV-007. Requires all applicable T01–T27 checks and three independent clean runs from one baseline.
- [ ] **MV-009 · CPU graphics backend research** · `대기` (optional after MV-004)
  - Requires GPU-free WindowServer/frame/input feasibility evidence; a failure does not invalidate V1 evidence.
- [ ] **MV-010 · GUI profiles, capture, permission scenarios** · `대기`
  - Depends on successful MV-009 and requires scenario-specific guest evidence.

## Evidence rules

- Keep source inspection, Linux build, QEMU process creation, SSH reachability, actual macOS execution, native compile/run, and GUI evidence distinct.
- Do not count skipped or unavailable requirements as passes. A Linux fake guest can validate controller behavior only.
- Preserve unresolved inputs and external-environment requirements. Do not mark a gate or work item complete until its completion evidence is recorded.
