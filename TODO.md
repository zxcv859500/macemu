# macemu work plan

`macos-cloud-emulator-spec.en.md` is the authoritative product contract. Work item IDs below come from its standalone project breakdown and are not borrowed from another repository. A checked box means its stated completion evidence exists; source inspection alone is not boot or native-execution evidence.

## Current gates

- [ ] **M0 — Inputs available** · `외부 환경 필요`
  - **Blocker:** `reims-restore` is built and Ambrosia reports 14.6.1 TCG support, but the official Sonoma terms require an authorized Apple-branded host or applicable developer-service permission; the Cloud host/use basis is unknown. The IPSW URL responds, but TSS/key personalization is unverified. The pinned repository documents an interactive terminal viewer for headless Setup Assistant, but it depends on `reims-vgpu`; the selected M1 build disabled that device and has no display controller. A separate CPU-only lavapipe probe enumerated `llvmpipe`, imported aligned heap and MAP_SHARED memfd pointers, and verified a Vulkan buffer fill, but did not test reims-vgpu, rendering, or actual guest-memory sharing. No qualified account/Remote Login bootstrap, immutable IPSW digest, or generated output tuple exists; Cloud storage is below the conservative estimate.
  - Current evidence and next steps: [M0 inputs and resources](docs/m0-inputs.md).
- [x] **M1 — Backend built on Linux** · `accepted` — pinned QEMU/Ambrosia builds and a no-KVM/no-GPU `vmapple` initialization probe are recorded in [implementation progress](docs/PROGRESS.md). No guest was booted.
- [ ] **M2 — Actual macOS boot** · `외부 환경 필요`
- [ ] **M3 — Native validation available** · `외부 환경 필요`
- [ ] **M4 — V1 accepted** · `대기`
- [ ] **M5 — GUI scope expanded** · `대기` (research stage)

## Work items

- [ ] **MV-001 · Resources, sources, image supply, permissions, digests, bootstrap** · `진행 중`
  - Completion evidence: M0 checklist, storage estimate, and a supply route that does not require a user-operated Mac.
  - Exact QEMU/Ambrosia and `reims-restore` archive, dependency, toolchain, and build identities are recorded in [sources.lock.json](sources.lock.json). The official macOS Sonoma terms are source-inspected; applicable host/service authorization, functional TSS/key access, immutable IPSW digest, generated image tuple, headless Setup Assistant/account bootstrap, and storage bound remain unresolved.
  - Latest Cloud recheck: connected/unrestricted networking; 4 CPU quota units (cpuset `0-4`), 16 GiB memory, and 17,045,712,896 bytes free (15.88 GiB). `/dev/kvm`, `/dev/dri`, and `/dev/udmabuf` are absent. The terminal viewer candidate is source-inspected but not compatible with the current `graphics=off` build without a separately qualified display path; see [M0 inputs](docs/m0-inputs.md) and decision D-007.
  - Sparse-storage probe: a 32 GiB logical file on the overlay allocated 0 bytes after truncate and 12,288 bytes after three 4 KiB writes. The pinned restore source then requires `system + images + 2 GiB + 64 MiB` after the IPSW; with the IPSW already present, current free space leaves only about 38.6 MiB for `system + images`. The target payload size remains unmeasured, so no restore was attempted; see [M0 inputs](docs/m0-inputs.md).
  - Initial M0 report merged in [PR #1](https://github.com/zxcv859500/macemu/pull/1), merge commit `eebdf32b570066bd69ea6f5a6b4ba208f399dc0e`; source and environment follow-up merged in [PR #2](https://github.com/zxcv859500/macemu/pull/2), merge commit `87c76efb8dc1d057e811c24f56b00d8dea665916` (2026-12-10). M0 remains blocked.
- [x] **MV-002 · Pinned QEMU/Ambrosia Linux build** · `accepted`
  - QEMU `11.1.50` and Ambrosia firmware built from the locked sources; binary and firmware hashes are recorded in [sources.lock.json](sources.lock.json).
  - QEMU exposes TCG only; the pinned `vmapple` machine initialized with graphics disabled in an unprivileged container with no KVM/GPU devices. QMP reported `prelaunch`; guest instructions were not executed. See [implementation progress](docs/PROGRESS.md).
  - M1 acceptance does not close M0, M2, or actual macOS execution.
- [ ] **MV-003 · Image importer, aux normalization, tuple manifest** · `대기`
  - Depends on MV-001. Requires importer, immutability, and normalization-provenance evidence.
- [ ] **MV-004 · Actual macOS P0 boot** · `외부 환경 필요`
  - Depends on MV-002 and MV-003. Requires serial logs, authenticated SSH, OS build/architecture, and guest file-I/O evidence.
- [ ] **MV-005 · Guest bootstrap, toolchain, native smoke** · `외부 환경 필요`
  - Depends on MV-004. Requires the fixed native smoke binary, assertions, and guest results.
- [ ] **MV-006 · Supervisor, QMP, deadlines, cancellation, storage recovery** · `진행 중`
  - Depends on MV-004. Requires lifecycle, failure, clean-shutdown, and forced-shutdown tests.
  - Partial preparation only: the standard-library QMP client passes protocol unit tests and an optional integration with the pinned QEMU process (`query-status=prelaunch`, QMP `quit`, exit 0). The probe holds QEMU before guest instructions and uses blank pflash files. No run-owned supervisor, lifecycle journal, phase deadlines, or guest shutdown is verified; acceptance remains blocked on M2.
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
