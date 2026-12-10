# macemu work plan

`SPEC.md` is the authoritative product contract. Work item IDs below come from its standalone project breakdown and are not borrowed from another repository. A checked box means its stated completion evidence exists; source inspection alone is not boot or native-execution evidence.

## Current gates

- [ ] **M0 — Inputs available** · `외부 환경 필요`
  - **Blocker:** no authorized, compatible macOS 14.6.1 ARM64 image source and immutable digest have been established. The matched root/aux/ECID tuple, SSH setup and trusted host-key enrollment, image usage conditions, and bounded storage estimate are unresolved.
  - Current evidence and next steps: [M0 inputs and resources](docs/m0-inputs.md).
- [ ] **M1 — Backend built on Linux** · `대기`
- [ ] **M2 — Actual macOS boot** · `외부 환경 필요`
- [ ] **M3 — Native validation available** · `외부 환경 필요`
- [ ] **M4 — V1 accepted** · `대기`
- [ ] **M5 — GUI scope expanded** · `대기` (research stage)

## Work items

- [ ] **MV-001 · Resources, sources, image supply, permissions, digests, bootstrap** · `진행 중`
  - Completion evidence: M0 checklist, storage estimate, and a supply route that does not require a user-operated Mac.
  - This initial record confirms two candidate source commits and current host limits. It does not resolve the required image tuple or close M0.
  - Initial M0 report merged in [PR #1](https://github.com/zxcv859500/macemu/pull/1), merge commit `eebdf32b570066bd69ea6f5a6b4ba208f399dc0e` (2026-12-10). M0 remains blocked.
- [ ] **MV-002 · Pinned QEMU/Ambrosia Linux build** · `대기`
  - Depends on source and resource findings from MV-001. Must record the selected features, no-GPU machine path, and successful Linux build separately from guest boot.
- [ ] **MV-003 · Image importer, aux normalization, tuple manifest** · `대기`
  - Depends on MV-001. Requires importer, immutability, and normalization-provenance evidence.
- [ ] **MV-004 · Actual macOS P0 boot** · `외부 환경 필요`
  - Depends on MV-002 and MV-003. Requires serial logs, authenticated SSH, OS build/architecture, and guest file-I/O evidence.
- [ ] **MV-005 · Guest bootstrap, toolchain, native smoke** · `외부 환경 필요`
  - Depends on MV-004. Requires the fixed native smoke binary, assertions, and guest results.
- [ ] **MV-006 · Supervisor, QMP, deadlines, cancellation, storage recovery** · `대기`
  - Depends on MV-004. Requires lifecycle, failure, clean-shutdown, and forced-shutdown tests.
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
