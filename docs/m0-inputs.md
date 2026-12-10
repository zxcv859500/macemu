# M0 inputs and resource record

**Assessment date:** 2026-12-10 (Asia/Seoul)
**Gate status:** `BLOCKED` — M0 is not complete.
**Work item:** MV-001.

M0 must resolve pinned sources, a matched image tuple, authentication and SSH preparation, image usage conditions, network access, and storage estimates. A documented supply route alone does not satisfy the gate. No macOS image has been downloaded, no guest has been booted, and no application or GUI run has been performed. The independent M1 backend build is recorded in [implementation progress](PROGRESS.md).

## Findings

| Input | Finding | Evidence label | M0 status |
|---|---|---|---|
| Host architecture | Linux `x86_64`; the intended ARM64 guest requires TCG. Physical system vendor/model fields are unavailable through the inspected DMI interface. | `reproduced` (private host and endpoint log) | Recorded; Apple-branded host status unresolved |
| CPU and memory | Cgroup quota `400000 / 100000` (4 CPUs); `memory.max` is 17,179,869,184 bytes (16 GiB). | `reproduced` (private host log) | Recorded |
| Workspace storage | Overlay filesystem total is 33,770,192,896 bytes (about 31.45 GiB); available space at the endpoint check was 21,938,720,768 bytes (about 20.43 GiB). | `reproduced` (private host and endpoint log) | Insufficient for the conservative IPSW plus installed-disk budget below |
| Acceleration and graphics | `/dev/kvm`, `/dev/dri`, and `/dev/udmabuf` are absent. | `reproduced` (private host log) | P0/V1 must use software CPU execution and headless devices |
| Build tools | QEMU, `rustc`, and `cargo` are absent on the host; the pinned container builds are recorded for M1. | `reproduced` (private host and M1 logs) | Not an image or guest result |
| Network and portals | A later current environment status reports `unrestricted` with policy state `enforced`; no inbound portals are configured. HEAD requests to Apple's Sonoma license PDF and the exact 14.6.1 IPSW URL returned HTTP 200. A HEAD to the TSS endpoint returned 503, and a placeholder key-service URL returned 403; neither is a functional protocol check. | `reproduced` (private endpoint logs and current environment status) | License/IPSW endpoints reachable; personalization protocol access unresolved |
| QEMU source and backend | Candidate revision `b95dc452f7087ec21c9bb3787518a81aee53e62a` was built as QEMU `11.1.50`; TCG is the only accelerator and `vmapple` initialized in a paused QMP probe. | `reproduced` for M1; hashes in [sources.lock.json](../sources.lock.json) | Build gate resolved; no guest boot |
| Ambrosia source and firmware | Candidate revision `db6aa658fef8f20097d6a24fe85536bfecfc15d8` produced a 225,880-byte firmware image using its pinned Rust toolchain. | `reproduced` for M1; hashes in [sources.lock.json](../sources.lock.json) | Build gate resolved; no guest boot |
| Ambrosia guest support | The pinned README reports macOS 14.6.1 (23G93) booting under TCG and says the result was checked with `csrutil status` over SSH. | `reported` | Relevant external compatibility evidence; this Cloud combination remains unbooted |
| Official macOS usage terms | Apple's Sonoma SLA is titled “For use on Apple-branded Systems.” §§2A, 2B(iii), and 2J limit installations and virtual instances to Apple-branded computers; §3 permits certain developer-service leases only under stated conditions, including a 24-hour minimum, exclusive lessee use/control, acceptance of applicable terms, and advance notice to Apple. The Cloud physical host and applicable authorization are unknown. | `source-inspected` (official PDF digest in [sources.lock.json](../sources.lock.json)) | **Blocking:** no basis established that this Cloud host/use satisfies the terms or a separate written agreement |
| IPSW restore candidate | `steelbrain/reims-vgpu` documents `reims-restore`, which reads an IPSW, obtains personalization data from Apple's services, and writes the restore output using file I/O and HTTPS. The documentation says no VM or Apple restore code runs and that the tool works on any host; the project documents x86_64 Linux ARM64 TCG use. | `source-inspected` | No-Mac route candidate; no image was restored, and use conditions remain unresolved |
| Restore utility build | `reims-restore` 0.1.0 built in release mode from the pinned 20,043,961-byte source archive using its Cargo lock and Rust 1.99.1. The binary is 36,569,328 bytes; hashes and log are in [sources.lock.json](../sources.lock.json). | `reproduced` | Build only; no IPSW was inspected, downloaded, or restored |
| Target IPSW metadata | A pinned Henge source file lists 14,106 MiB for macOS 14.6.1 (23G93) and estimates a 26 GiB installed disk. Apple's exact URL returned HTTP 200 to HEAD with `Content-Length: 14,790,601,661`, `Last-Modified: 2024-08-05`, and an opaque multipart ETag. | `source-inspected` and `reproduced` | The body and SHA-256 were not downloaded or verified; an ETag is not treated as a content digest |
| Orchard/Tart candidate | Orchard documents a macOS 13 Ventura image, its own `apple-vm`/AVPBooter machine path, and an approximately 40 GB disk requirement. Its README warns that Apple's license permits virtualization only on Apple-branded hardware; the official Sonoma terms are now inspected separately. | `source-inspected` | Not selected: wrong target OS/backend contract |
| Image source, OS build, digest | No image source has been selected as authorized for this Cloud use. Root, aux/NVRAM, ECID, and immutable digests are unknown. | — | **Blocking** |
| Image use and continued availability | Official Sonoma terms were inspected, but the Cloud physical host identity and any applicable ownership, lease, or written authorization have not been established. Public accessibility is not evidence of permission. | `source-inspected` | **Blocking** |
| Initial guest state | The documented `reims-restore` flow makes the first-boot Data volume, runs `finish-eacs`, and then reaches Setup Assistant. No account/Remote Login provisioning interface was found in the inspected restore source. Clean shutdown, known account, Remote Login, FileVault state, and initial authentication remain unknown. | `source-inspected` | **Blocking:** no qualified headless/no-Mac bootstrap is established |
| SSH identity | No trustworthy enrollment path for the guest server key has been established. | — | **Blocking** |
| No-Mac supply route | `reims-restore` is a documented and built Linux-capable candidate that consumes an Apple IPSW. Its documented flow reaches Setup Assistant after EACS; no headless account/SSH setup is documented in the inspected restore source. No output tuple exists, and use conditions are unresolved. | `source-inspected` and `reproduced` for utility build only | Candidate found; M0 requirement not met |
| Peak storage | The restore design requires a disk of at least 32 GiB. Apple's HEAD response gives the IPSW as 13.77 GiB; Henge estimates a 26 GiB installed disk. A conservative full-allocation budget is about 45.77 GiB for a 32 GiB disk plus the IPSW, before tools, temporary files, artifacts, and free-space margin. | `source-inspected` and `reproduced` | Current 31.45 GiB total / 20.43 GiB free cannot meet the conservative budget; sparse allocation is not measured |

The first endpoint check, while the policy was restricted, is retained at `../macemu-private/evidence/m0-apple-endpoint-check-2026-12-10-01.log` and recorded proxy `CONNECT` 403 responses. The access-change request did not complete. A later current environment status reported unrestricted networking with policy state enforced; the legal and IPSW HEAD checks are retained in `../macemu-private/evidence/m0-apple-endpoint-check-2026-12-10-02.log` and `../macemu-private/evidence/m0-ipsw-head-details-2026-12-10-01.log`. The IPSW response was HTTP 200 with a 14,790,601,661-byte content length; the returned ETag is treated as opaque metadata, not as a digest. The TSS and placeholder key-service requests returned 503 and 403 respectively, and their required signed protocols have not been tested. The macOS Sonoma license was downloaded and inspected from Apple's official URL; its SHA-256 and relevant clauses are recorded in [sources.lock.json](../sources.lock.json) and private evidence. No IPSW content was downloaded.

The host resource figures are observations for this selected Cloud instance, not guarantees for another environment. Detailed host/build logs and artifacts remain outside the public repository under `../macemu-private/`. The storage estimate is not accepted: the 32 GiB restore disk is a logical minimum, and the restore tool supports sparse files, but actual allocated image size, IPSW transfer size from Apple, temporary-file peak, copies, writable growth, and artifact budget have not been reproduced. The conservative estimate therefore remains controlling until a larger workspace or a qualified lower-peak strategy is available.

## Candidate source pins

| Component | Candidate | Resolution | Remaining evidence |
|---|---|---|---|
| QEMU fork | [`steelbrain/qemu-reims-vgpu` at `b95dc452f7087ec21c9bb3787518a81aee53e62a`](https://github.com/steelbrain/qemu-reims-vgpu/commit/b95dc452f7087ec21c9bb3787518a81aee53e62a) | Linux build and `vmapple` TCG initialization reproduced; full identities in `sources.lock.json` | Actual 14.6.1 boot and guest checks |
| Ambrosia firmware | [`steelbrain/ambrosia` at `db6aa658fef8f20097d6a24fe85536bfecfc15d8`](https://github.com/steelbrain/ambrosia/commit/db6aa658fef8f20097d6a24fe85536bfecfc15d8) | Linux firmware build reproduced; its README reports 14.6.1 TCG support | Actual boot of this Cloud image tuple |
| IPSW restore utility | [`steelbrain/reims-vgpu` at `a096219de829868f33d649270a6c69d62907efa1`](https://github.com/steelbrain/reims-vgpu/tree/a096219de829868f33d649270a6c69d62907efa1), `crates/reims-restore` | Source inspected and release build reproduced; archive, Cargo.lock, toolchain, and binary identities in `sources.lock.json` | Host/use authorization; functional personalization; headless EACS/Setup Assistant and account/SSH bootstrap; exact IPSW digest and tuple; storage; boot |
| 14.6.1 IPSW URL | [`Leviidev/Henge` at `7b557301195f130f900b1b4cd105c9ecf0fbc109`](https://github.com/Leviidev/Henge/blob/7b557301195f130f900b1b4cd105c9ecf0fbc109/ios/Henge/Installer.swift) lists the Apple CDN URL | Third-party source metadata inspected; Apple HEAD returned HTTP 200 and exact content length | Content SHA-256, authorization, and download remain unresolved |
| Apple macOS use terms | [Official macOS Sonoma Software License Agreement](https://www.apple.com/legal/sla/docs/macOSSonoma.pdf) | PDF downloaded and source-inspected; SHA-256 in `sources.lock.json` | Cloud hardware identity and any applicable Section 3 lease or separate authorization unresolved |
| Orchard/Tart image | [Orchard README](https://github.com/yaelliethy/orchard/blob/main/README.md) documents a Ventura source route | Source inspected; target uses a different OS build and machine contract | Not a candidate for the 14.6.1 gate |

The Ambrosia repository's license metadata and the macOS image's usage conditions are separate questions. The source report and successful M1 build do not establish rights to use an image or prove a local guest boot.

## Storage estimate

```text
at least 32 GiB logical restore disk
+ 14,790,601,661-byte IPSW archive (Apple HEAD metadata, body not downloaded)
+ build and restore toolchain not already stored
+ temporary restore data and any independent image copies
+ per-run writable growth and artifacts
+ retained free-space margin
```

The 32 GiB disk may be sparse, but the installed image is reported as about 26 GiB and no sparse allocation result exists for this Cloud filesystem. The conservative 45.77 GiB full-allocation figure is already above both current free space and the overlay's total capacity. Even the third-party 26 GiB installed estimate plus Apple's IPSW length is about 39.77 GiB. Do not download or provision an image in this overlay unless a new resource observation and measured/qualified strategy establish a bounded peak.

## Required next evidence

1. Establish an authorized use path consistent with the official macOS terms. Verify whether the Cloud host is Apple-branded and whether ownership/control or the developer-service lease conditions apply, or provide another written Apple authorization.
2. Verify functional access to the IPSW signing and key-service protocols, then capture the exact target IPSW response metadata and digest without substituting another release.
3. Secure an environment with at least 50 GiB free for the conservative IPSW-plus-disk estimate and retained margin, or reproduce a lower-peak sparse strategy before any image download.
4. If the route remains permitted, use the pinned `reims-restore` build to generate the exact 14.6.1 output set and record every digest without modifying the original output.
5. Demonstrate a no-Mac, no-GPU way to complete the restore's first boot and Setup Assistant, create a known account with Remote Login, and enroll a trustworthy server key. If no such path exists, record `BOOTSTRAP_BLOCKED` rather than assuming an interactive setup path.
6. Perform the narrow M2 TCG boot experiment only after M0's authorization, source, tuple, and storage prerequisites are satisfied.

No M0 requirement is marked complete by this record. A separately prepared Mac is not required by the documented and built `reims-restore` tool, but its legality and practical operation in the selected Cloud environment have not been established. If no permitted host/use route can satisfy the target, record `BOOTSTRAP_BLOCKED`; that conclusion is not yet established.
