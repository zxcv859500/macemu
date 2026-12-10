# M0 inputs and resource record

**Assessment date:** 2026-12-10 (Asia/Seoul)

**Gate status:** `BLOCKED` — M0 is not complete.

**Work item:** MV-001.

M0 must resolve pinned sources, a matched image tuple, authentication and SSH preparation, image usage conditions, network access, and storage estimates. A public source or a documented image route alone does not satisfy the gate. No image download, emulator build, guest boot, application run, or GUI test has been performed for this project.

## Findings

| Input | Finding | Evidence level | M0 status |
|---|---|---|---|
| Host architecture | Linux `x86_64`; the intended ARM64 guest would require TCG | `reproduced` (host inspection; [retained evidence](../evidence/m0-host-inspection-2026-12-10.txt)) | Recorded |
| CPU and memory | Cgroup quota `400000 / 100000` (4 CPUs); `memory.max` is 17,179,869,184 bytes (16 GiB) | `reproduced` (host inspection; [retained evidence](../evidence/m0-host-inspection-2026-12-10.txt)) | Recorded |
| Workspace storage | Overlay reports 33,770,192,896 bytes total and 32,031,059,968 bytes available (about 29.83 GiB free) | `reproduced` (host inspection; [retained evidence](../evidence/m0-host-inspection-2026-12-10.txt)) | Insufficient evidence for image capacity |
| Acceleration and graphics | `/dev/kvm`, `/dev/dri`, and `/dev/udmabuf` are absent | `reproduced` (host inspection; [retained evidence](../evidence/m0-host-inspection-2026-12-10.txt)) | P0/V1 must use the software/headless path |
| Build tools | QEMU, `rustc`, and `cargo` are absent; Go, GCC, and Docker are present | `reproduced` (host inspection; [retained evidence](../evidence/m0-host-inspection-2026-12-10.txt)) | Not a build result |
| Network and portals | Cloud network policy is restricted; GitHub API access worked. No inbound portals were reported. The image/artifact source path has not been checked. | `reproduced` (environment inspection; [retained evidence](../evidence/m0-host-inspection-2026-12-10.txt)) | Source access unresolved |
| QEMU source | Candidate revision `b95dc452f7087ec21c9bb3787518a81aee53e62a` exists in `steelbrain/qemu-reims-vgpu` | `source-inspected` (GitHub API resolved the exact SHA) | Candidate only; no build |
| Ambrosia source | Candidate revision `db6aa658fef8f20097d6a24fe85536bfecfc15d8` exists in `steelbrain/ambrosia` | `source-inspected` (GitHub API resolved the exact SHA) | Candidate only; no build |
| Candidate backend compatibility | The pinned Ambrosia commit message describes macOS 27.2.1 (26B131) under TCG and HVF. This does not establish compatibility with the proposed macOS 14.6.1 target. | `source-inspected` | Unresolved |
| Image source, OS build, digest | No source has been selected for an authorized, bootable macOS 14.6.1 ARM64 image. Root, aux/NVRAM, ECID, and immutable digests are unknown. | `unverified` | **Blocking** |
| Image use and continued availability | Applicable use conditions and availability have not been established. Public accessibility alone is not evidence of permission to use or redistribute. | `unverified` | **Blocking** |
| Initial guest state | Setup Assistant completion, clean shutdown, known account, Remote Login, FileVault state, and initial authentication are unknown. | `unverified` | **Blocking** |
| SSH identity | No trustworthy enrollment path for the guest server key has been established. | `unverified` | **Blocking** |
| No-Mac supply route | It is not yet established that a compatible installed image can be obtained without asking the user to prepare a separate Mac. | `unverified` | **Blocking** |
| Peak storage | Image size, expansion size, copy strategy, per-run growth, and artifact limits are unresolved. | `unverified` | `RESOURCE_ESTIMATE_REQUIRED` |

The host figures are observations for the selected Cloud instance on this date, not guarantees for another environment. The currently available space is not declared sufficient. Until all size bounds and copy behavior are known, the storage estimate remains `RESOURCE_ESTIMATE_REQUIRED` as required by SPEC §5.3.

## Candidate source pins

| Component | Candidate | Resolution | Remaining evidence |
|---|---|---|---|
| QEMU fork | [`steelbrain/qemu-reims-vgpu` at `b95dc452f7087ec21c9bb3787518a81aee53e62a`](https://github.com/steelbrain/qemu-reims-vgpu/commit/b95dc452f7087ec21c9bb3787518a81aee53e62a) | Exact commit exists | Complete archive/submodule/dependency/toolchain lock; Linux build; no-KVM/no-GPU probes |
| Ambrosia firmware | [`steelbrain/ambrosia` at `db6aa658fef8f20097d6a24fe85536bfecfc15d8`](https://github.com/steelbrain/ambrosia/commit/db6aa658fef8f20097d6a24fe85536bfecfc15d8) | Exact commit exists | Complete source and Rust dependency lock; Linux build; compatibility with selected image |
| Image route | Orchard/Tart acquisition is an investigation lead described by SPEC, not an approved input | No immutable image digest or matched tuple established | Provenance, usage conditions, exact OS build, root/aux format, ECID, SSH preparation, size, and source availability |

The Ambrosia repository metadata reports `NOASSERTION` for its license. That metadata does not resolve the macOS image's usage conditions. The pinned source commits are not binaries, and source resolution is not build or boot evidence.

The proposed target remains macOS 14.6.1 ARM64. A Ventura/macOS 13.x image, if later evaluated, is diagnostic only and cannot satisfy the 14.6.1 support gate. The source and guest policy are recorded in [SPEC.md](../SPEC.md), §§3 and 6.

## Storage estimate

The required peak is still unknown:

```text
upper-bound image storage
+ peak download and extraction overlap
+ build/toolchain data
+ per-run root/aux copy or qualified writable growth
+ source and artifact budgets
+ retained free-space margin
```

Until each component has a defensible bound, do not download an image, start a build that competes with a VM for the shared memory budget, or call the available 29.83 GiB sufficient. Full disk copies remain the conservative assumption until a copy/overlay strategy is qualified for the selected backend.

## Required next evidence

1. Select an authorized image source that can supply the target OS without a user-operated Mac; preserve its source metadata and applicable usage conditions.
2. Resolve the exact OS build and immutable source digest, then identify a matched root/aux/ECID tuple and its formats without modifying the original.
3. Verify the guest's SSH enablement, initial authentication, and trustworthy server-key enrollment path.
4. Verify access to every required artifact host under the current network policy.
5. Measure or conservatively bound download, extraction, build, root/aux copy, run-growth, and artifact sizes; keep the storage result blocked until all terms are known.
6. Recheck current Cloud resource limits before any image import or backend build.

No requirement above is marked complete by this record. A confirmed need for a separately prepared Mac must be recorded as `BOOTSTRAP_BLOCKED`; that conclusion has not yet been established.
