# macOS Emulation and Validation Environment for Codex Cloud

**Implementation specification — version 0.1**

- Date: 2026-12-10, Asia/Seoul.
- Audience: implementation agents and human reviewers.
- Status: implementation in progress. Cloud has performed a range-backed restore/import without saving the full 14.79 GB IPSW, actual ARM64 macOS boots, first-account/SSH bootstrap, managed `VALIDATION_READY`, ARM64 Swift compile/run with artifact collection, graceful shutdown, and same-lineage restart revalidation. D-433 measured a 3,301,425,152-byte (3.07 GiB) image-store plus retained-run allocation after shutdown; this is not a whole-restore high-water measurement. Indexed Deflate source mapping, bounded caches, sparse striped restore output, and 4,827,926,528 bytes of regenerable build-cache recovery are implemented. Host-side automatic build-cache GC is directly probed, but a real low-space managed-run trigger is unverified. Reference-aware image-store GC is implemented; its first live deletion remains blocked by one unreadable retained evidence file. A fresh range-backed restore is underway to measure simultaneous workspace high-water and repeat the fresh-root account/SSH path. Safe image reclamation under complete reference access, GUI/Setup Assistant qualification, and other SPEC requirements remain open.
- Runtime status: **M2/M3 evidence:** D-433 run `run-20261223T011914Z-3356b32fab5a602c` resumed retained EACS inside Cloud and booted macOS 14.6.1 (23G93), Darwin 23.6.0 `RELEASE_ARM64_VMAPPLE`, arm64. Strict authenticated SSH passed all 15 `VALIDATION_READY` assertions using Swift 6.1.2/SDK 15.5; an ARM64 Swift binary compiled and ran, D-423 job `job-190056cf7f08c4f5568a74891aaf3db5` returned both required artifacts (34,296 bytes), and the guest shut down cleanly with QEMU exit 0 and no forced stop. Strict-range telemetry recorded 71,879 guest reads, 5,633 HTTP range requests, 5,906,628,608 response bytes, and 20,070,572,032 verified source-extent bytes, with no unmapped reads, cache corruption, or write errors. The first-account Cloud path and D-406 same-lineage restart evidence are recorded separately; clean-workspace bootstrap repeatability, whole-restore high-water/recovery, GUI/Setup Assistant evidence, and remaining SPEC gates are open.
- Scope: a standalone environment project, independent of any application repository.
- Working name: `macemu`; the final product name is undecided.
- This English document is the authoritative implementation specification for this version.

The goal is to execute actual macOS inside the Linux environment provided by Codex Cloud and validate programs without requiring the user to operate a separate physical Mac or Mac server. The initial implementation integrates QEMU CPU emulation with publicly available macOS boot firmware. It does not require writing a new general-purpose CPU emulator. Headless operating-system execution and a graphical desktop are separate delivery stages.

## 1. Normative language and evidence rules

**MUST** and **MUST NOT** identify mandatory implementation contracts. **SHOULD** identifies a recommended choice; a deviation requires a recorded reason and equivalent acceptance evidence. **MAY** identifies an optional capability. A **proposed default** is an initial design value, not a measured result. **Unverified** means that no successful reproduction has been recorded in the selected Cloud environment.

| Evidence level | Meaning | Claim it does not support |
|---|---|---|
| `reported` | An external project published a result | The same result works in this Cloud environment |
| `source-inspected` | Relevant source, configuration, or scripts were inspected | A build or boot was reproduced |
| `reproduced` | Execution in this Cloud environment produced retained inputs, environment details, and logs | Repeated execution and failure recovery are reliable |
| `accepted` | The applicable acceptance gate in this specification passed | Hardware or GUI behavior outside that gate also passed |

The implementation MUST distinguish document completion, emulator compilation, QEMU process creation, an open SSH port, actual macOS execution, and successful native compilation. Failure, non-execution, an unavailable capability, and a skipped requirement MUST NOT be reported as a pass.

This document describes intended software and contracts. Commands and JSON examples are design inputs, not records of executed tests. Examples containing `null` for mandatory resolved values MUST be rejected for execution until those values are supplied.

## 2. Product goals and scope

### 2.1 Required user experience

The user prepares the environment in Linux Cloud, selects a macOS image and a job, and receives the exit status, logs, build artifacts, and validation scope produced inside the macOS guest. The runner boots the VM, transfers source files, executes the job, collects results, and stops the VM. A subsequent run can start from the same immutable baseline.

| Requirement | Contract |
|---|---|
| R-001 | The environment MUST NOT delegate execution to a user-operated Mac over SSH or a separate Mac CI runner. |
| R-002 | P0 and V1 MUST NOT require host KVM, a GPU, `/dev/udmabuf`, a host kernel module, or a privileged container. |
| R-003 | The guest MUST execute actual macOS kernel and user-space components. Linux host outputs MUST NOT substitute for macOS execution evidence. |
| R-004 | The emulator and boot firmware MUST be buildable on Linux, or supplied as verified binaries tied to pinned sources. |
| R-005 | The image supply workflow MUST NOT hide a required step in which the user must prepare a separate Mac. |
| R-006 | Shutdown, cancellation, timeouts, uncertain execution, and artifact-collection failures MUST have explicit outcomes. |
| R-007 | Each supported combination MUST identify the image, backend, firmware, machine configuration, and relevant toolchains. |
| R-008 | Unverified graphical and physical-hardware behavior MUST remain outside a headless validation claim. |

### 2.2 Delivery stages

| Stage | Delivered capability | Permitted completion claim |
|---|---|---|
| P0: boot feasibility | TCG macOS boot, authenticated SSH, OS identification, file I/O | The specified guest image runs in the specified Cloud environment |
| V1: headless validation runner | Source transfer, native build/run, repeatable runs, result collection, cancellation and recovery | macOS software validation within supported profiles |
| V2: GUI research | CPU graphics backend, WindowServer, login session, frames and input | Only the GUI, capture, and permission scenarios actually accepted |

P0 and V1 are implementation targets. V2 is a research stage intended to broaden the user's eventual validation coverage; its success is not promised. V1 completion MUST NOT be labeled completion of a full macOS GUI validation environment.

### 2.3 Initial exclusions

- Writing a general-purpose CPU translation engine from scratch.
- Reimplementing the macOS operating system or all Apple frameworks.
- Guaranteeing the behavior of physical Apple M-series GPUs, media engines, Secure Enclave, displays, lids, or power hardware.
- Measuring physical-Mac execution speed, input latency, battery, thermal behavior, or hardware encoding performance.
- FileVault preboot input, Apple Account login, iCloud, or reimplementation of Apple's restore/signing services.
- A public service that runs mutually hostile VMs for multiple users.
- Adding macOS to the Codex Cloud platform's operating-system selection interface. This project is software running on the provided Linux host.

## 3. Evidence and technology selection

### 3.1 Findings at specification time

| Subject | Finding | Evidence level |
|---|---|---|
| QEMU TCG | Executes a software CPU model without requiring KVM [S1] | `source-inspected` |
| Ambrosia | Boots an installed ARM macOS guest on a modified QEMU `vmapple` machine [S2] | `source-inspected` |
| Headless boot | Ambrosia documents OS services and SSH without a GPU, while a GUI login session does not start [S2] | `reported` |
| Linux ARM macOS experiment | TCG boot, SSH, and GPU-assisted desktop results were published for x86_64 Linux [S3] | `reported` |
| QEMU fork | The inspected revision permits TCG for `vmapple` [S4] | `source-inspected` |
| Orchard | Source and a workflow exist for obtaining a public VM image and running it on Linux [S5, S6] | `source-inspected` |
| Ambrosia 14.6.1 support | The pinned README reports macOS 14.6.1 (23G93) booting under TCG, checked through `csrutil status` over SSH [S2] | `reported` |
| IPSW restore route | `reims-restore` documents disk, aux, machine identity, and Ambrosia configuration generation from an IPSW on Linux without running a VM; its pinned 0.1.0 release utility built in this Cloud environment [S15, S16, sources.lock.json] | `source-inspected` for the route; `reproduced` for the utility build only |
| Boot in this Cloud | QEMU initialized `vmapple` under TCG and stopped at QMP `prelaunch`; no macOS guest instruction ran [the implementation record](docs/PROGRESS.md) | `reproduced` for machine initialization only |
| Orchard image with Ambrosia | Image normalization and exact boot compatibility require confirmation | Unverified |
| CPU-only GUI in this Cloud | No working reproduction exists in this task | Unverified |

External boot times, frame counts, and success rates MUST NOT be presented as performance targets already met by this environment.

### 3.2 Initial backend candidate

| Component | Candidate | Input to pin |
|---|---|---|
| CPU and devices | Modified QEMU from `steelbrain/qemu-reims-vgpu` | Commit `b95dc452f7087ec21c9bb3787518a81aee53e62a` |
| Boot firmware | `steelbrain/ambrosia` | Commit `db6aa658fef8f20097d6a24fe85536bfecfc15d8` |
| CPU execution | QEMU TCG | `tcg`; ARM64 guest; x86_64 host |
| Machine | Ambrosia-compatible `vmapple` | Memory layout, CPU options, and device list in the backend lock |
| Default graphics | None | V1 MUST NOT require GPU initialization |
| Control | QMP Unix socket, serial log, SSH | Runtime protocol version |
| Image | Installed macOS disk, matching aux/NVRAM, matching ECID | Provenance, digests, OS build, normalization rules |

These commits have been built together as an M1 candidate bundle, and its paused machine initialization was reproduced. The guest combination has not been booted locally. M2 determines guest qualification and adoption. Build-time graphics dependencies and runtime GPU requirements MUST be distinguished. Unnecessary graphics components SHOULD be excluded from the headless build.

QEMU and Ambrosia MUST be managed as one backend bundle. The implementation MUST NOT automatically replace them with a default branch's latest revision. Source archives, submodules, Rust toolchain, Cargo dependencies, and local patches MUST also be pinned.

### 3.3 Guest OS policy

- The proposed V1 target is **macOS 14.6.1, ARM64**. External Ambrosia boot reports motivate this choice; obtaining a compatible image remains a prerequisite.
- The exact OS build and image digest have not been selected. M0 MUST resolve them.
- The pinned Ambrosia README reports macOS 14.6.1 (23G93) under TCG, with `csrutil status` checked over SSH [S2]. This is an external report, not local boot evidence. Ambrosia also reports macOS 13.6, and Orchard documents a public `cirruslabs/macos-ventura-base` acquisition route. The Orchard image's currently obtainable build, digest, availability, and Ambrosia compatibility have **not** been established. These observations MUST NOT be conflated.
- `reims-restore` documents generating the root disk, aux storage, and ECID from an Apple IPSW on Linux through file I/O and HTTPS [S15, S16]. It is a candidate no-Mac supply route, not a selected or authorized image tuple. The applicable Apple usage terms, Apple endpoint access, target IPSW digest, and storage peak remain unresolved.
- A Ventura image MAY be evaluated as a diagnostic candidate after M0 resolves its actual metadata. A successful 13.x boot MUST NOT be recorded as 14.6.1 support.
- An application requiring another minimum macOS version needs a separately registered and qualified image/backend combination.
- ARM64 guest execution does not imply emulation of a particular physical M2, M3, M4, or later Mac.

## 4. Architecture

```mermaid
flowchart TB
    U[User or Codex] --> C[macemu CLI and supervisor]
    C --> P[Host preflight]
    C --> I[Image importer and private catalog]
    C --> B[Pinned Linux build]
    I --> D[Per-run disk, aux, machine metadata]
    B --> Q[QEMU TCG and vmapple]
    D --> Q
    F[Ambrosia firmware] --> Q
    Q --> M[Actual ARM macOS]
    C -->|QMP Unix socket| Q
    C -->|Loopback SSH| M
    M --> J[Guest job runner]
    J --> R[Output, exit status, artifacts]
    Q --> L[Serial, process, resource logs]
    R --> A[Result manifest]
    L --> A
```

### 4.1 Responsibilities

| Component | Responsibility | Prohibited shortcut |
|---|---|---|
| CLI | Validate input, submit operations, emit structured results | Interpolate user arguments directly into SSH shell commands |
| Supervisor | Own states, deadlines, processes, ports, cancellation, shutdown | Infer successful macOS execution from a process being alive |
| Backend adapter | Generate qualified QEMU argv, handle QMP, gather boot evidence | Permit arbitrary unvalidated QEMU options in V1 |
| Image importer | Verify provenance and digests, identify formats, normalize aux, register matched tuples | Guess an unknown layout and modify it |
| Run storage | Preserve immutable bases and manage per-run writable state | Mix root and aux from different runs |
| Guest runner | Execute argv-based jobs, manage job processes, collect status and files | Use host credentials or an SSH agent |
| Report writer | Record outcomes, failure reasons, scope, input hashes | Convert missing results into a pass |

### 4.2 Proposed implementation languages

- Host CLI/supervisor: Go, combining process, timeout, JSON, SSH, and QMP control in one executable.
- Emulator: upstream/fork C code plus the smallest necessary local patch set.
- Firmware: Ambrosia Rust source and its pinned toolchain.
- Guest runner: initially evaluate a Linux-cross-built ARM64 macOS Go executable with `CGO_ENABLED=0`. M3 MUST confirm that it actually executes in the guest.
- Initial guest bootstrap: use confirmed macOS facilities such as `sshd`, SFTP, and `/bin/sh`. Python, GNU timeout, Linux `setsid`, and Homebrew MUST NOT be assumed present.

The final Go, Rust, and C compiler versions MUST be recorded in `sources.lock.json` after successful builds. A documented toolchain pin is not evidence that it has been downloaded or built in this Cloud environment.

## 5. Host resources and execution limits

### 5.1 Observed environment

The following values were inspected in the selected Cloud instance on 2026-12-10. They MUST be checked again for another instance or after relevant environment changes.

| Item | Observation | Consequence |
|---|---|---|
| Architecture | x86_64 | ARM guest runs through TCG |
| Cgroup CPU quota | `400000 / 100000` = 4 CPUs | Use effective quota rather than total host CPU count |
| Cgroup memory limit | 17,179,869,184 bytes = 16 GiB | Shared limit for guest, QEMU, builders, and other processes |
| Workspace free space | Approximately 20.43 GiB after M1 build artifacts; overlay total approximately 31.45 GiB | The conservative restore candidate estimate exceeds this filesystem; see [M0 inputs](docs/m0-inputs.md) |
| `/dev/kvm` | Absent | Use TCG |
| `/dev/dri`, `/dev/nvidia0` | Absent | No hardware graphics backend is available |
| `/dev/udmabuf` | Absent | A graphics path requiring it cannot be used unchanged |
| QEMU, Vulkan tools and ICDs | Not installed | Separate build/package preparation is required |
| Outbound network | Restricted; package-managers preset enforced | Verify actual access to each image/toolchain source |
| Inbound portals | None | V1 can use host-loopback SSH without an inbound portal |

### 5.2 Proposed budgets

| Item | Initial value | Policy |
|---|---|---|
| Concurrent VMs | 1 | V1 MUST reject a second concurrent VM |
| Guest vCPUs | 4 | At or below effective quota; compare 2 vCPUs only if investigation warrants it |
| Guest RAM | 8 GiB | Adjust only with evidence for the pinned combination |
| QEMU and supervisor runtime budget | 12 GiB | Target at least 4 GiB headroom; verify available enforcement |
| Build concurrency | 2 | Do not overlap large builds with a VM |
| Native smoke job timeout | 300 seconds | Host monotonic clock |
| General job timeout | Default ceiling 1,800 seconds | Explicit per-job value; no unbounded waits |
| Boot to `OS_READY` | 900 seconds | Initial investigation budget, not a performance promise |
| `OS_READY` to `VALIDATION_READY` | 600 seconds | Toolchain downloading/installing belongs to provisioning |
| Pre-job idle deadline | 300 seconds after readiness | Proposed bound; stop an unclaimed ready VM |
| Guest graceful shutdown | 30 seconds | Attempt orderly guest halt first |
| Forced shutdown escalation | QMP quit: 5 seconds; TERM: 10 seconds; then KILL | Only the owned run's process group |

Budgets from external GPU-assisted experiments MUST NOT be reused as local measurements. If nested cgroup delegation is unavailable, report the actual host limit and supervisory monitoring policy rather than pretending a hard child limit exists. Monitoring is not a complete replacement for the host OOM killer.

### 5.3 Storage calculation

Before downloading, compute a conservative peak estimate:

```text
Required free space = upper bound for newly stored base image data
                    + peak overlapping download/extraction data
                    + build/toolchain data not already present
                    + per-run root/aux copy or writable-growth budget
                    + job source and artifact budget
                    + minimum retained free-space margin
```

- Record both logical size and allocated size of sparse files.
- Until reflink or an overlay strategy is qualified, budget for full copies.
- Firmware and pflash paths can read raw disks directly. Do not assume qcow2 can replace every disk path.
- Unknown size bounds MUST produce `RESOURCE_ESTIMATE_REQUIRED`; do not substitute an optimistic estimate.
- A workspace in the 100 GiB class is an initial operational recommendation, not a measured minimum.
- The observed approximately 20.43 GiB of free space after M1 MUST NOT be declared sufficient without resolving the image, restore, and copy strategy. The current `reims-restore` candidate's conservative IPSW-plus-disk estimate is about 45.77 GiB before margins.
- Monitor space during downloads, cloning, and jobs, and terminate safely before exhausting the filesystem.

## 6. Image supply and integrity contract

### 6.1 Installed-image prerequisite

The initial backend boots an installed macOS system. An IPSW or recovery image alone is not a bootable VM input; an installation/restore pipeline must produce the root disk, corresponding aux/NVRAM state, matching ECID, and any required firmware configuration. The input MUST contain a bootable tuple.

Candidate source categories, subject to technical source and provenance verification, are:

1. A public preinstalled VM artifact whose provenance and usage conditions have been evaluated.
2. An artifact repository containing a VM bundle the user is authorized to use.
3. An Apple IPSW with a validated restore tool that runs without requiring the user to operate a separate Mac and that can complete the required first-boot and bootstrap steps under the no-GPU/no-KVM profile. `reims-restore` 0.1.0 is a source-inspected candidate whose Linux release build was reproduced; no IPSW has been restored.

The inspected `reims-restore` flow first boots the guest to create its Data volume, resets, runs `finish-eacs`, and then proceeds to Setup Assistant [S16]. No headless account or Remote Login provisioning path was found in the inspected utility. This route does not meet the initial-image requirement until a no-Mac, no-GPU path completes Setup Assistant and configures the initial account and SSH state.

Image-use status and technical feasibility are separate questions. Unknown terms or host details establish neither compliance nor violation and MUST NOT gate emulator implementation, QEMU and virtual-hardware work, IPSW analysis, restore-protocol implementation, or technical tests. Scope any verified restriction to the actual macOS execution step it affects, while continuing independent work.

A workflow that requires the user to install macOS on a separate Mac and copy the files fails the project's operating constraint and MUST be reported as `BOOTSTRAP_BLOCKED`. Reusing an externally prepared image does not mean this project has reimplemented the official macOS installation process or created macOS from scratch.

The initial image MUST have Setup Assistant completed, a clean shutdown, a known user, Remote Login enabled, and FileVault disabled. The headless path does not support completing graphical Setup Assistant or entering a FileVault password through a GUI. Upstream also identifies FileVault-enabled guests as untested [S13].

### 6.2 Import pipeline

```text
Resolve source URI and immutable digest
  -> preflight provenance, size, and network access; record external use-status separately
  -> download into a bounded temporary directory
  -> validate archive entries, expansion limits, and digests
  -> identify root, aux, ECID, and OS metadata
  -> normalize with an explicit source-format adapter
  -> record normalized digests and provenance
  -> register SSH/bootstrap/toolchain qualification requirements
  -> publish an immutable imported base
```

- A mutable `latest` tag MUST NOT remain an execution input. Resolve it once to an immutable digest and use that digest thereafter.
- A changed digest creates a new image identity. Do not overwrite an existing ID's contents.
- Missing sources or digest mismatches MUST NOT trigger automatic substitution of another image.
- Reject absolute archive paths, `..` traversal, escaping symlinks/hardlinks, device nodes, and expansion beyond limits.
- Registry credentials belong only to the host download operation and MUST NOT enter the guest.
- Record source-download authorization separately from macOS use and redistribution conditions. A public URL alone does not establish those rights.
- The first Tart adapter is limited to the inspected disk-v2 LZ4 chunk format. ASIF or a future disk format requires a separate adapter and qualification [S7].

### 6.3 Root, aux, and ECID form one tuple

Root and aux MUST be cloned, reset, and promoted together. ECID MUST come from the matched source metadata. Store the uint64 ECID as a decimal string in JSON to avoid precision loss.

**Known normalization hazard:** Orchard's importer can remove the 16 KiB outer aux header while retaining the filename `aux.img`. Ambrosia's launcher removes the first 16 KiB from `aux.img` when `aux.img.trimmed` does not exist. Combining these operations unchanged can strip the header twice [S7, S8].

The importer MUST:

- Identify the actual supported header and CHRP NVRAM layout using documented structure, offsets, checksums, and source-adapter conditions. Filename or file length alone is insufficient.
- Preserve the original read-only and write a separate normalized file.
- Record `aux_format`, `header_removed_bytes`, `normalizer_version`, and original/normalized digests.
- Be idempotent: importing an already normalized input MUST NOT change its bytes.
- Hand the Ambrosia adapter an explicitly normalized file and prevent the launcher's automatic trim from running again.
- Return `IMAGE_FORMAT_AMBIGUOUS` for an unknown or ambiguous layout instead of trying arbitrary byte offsets until something boots.

### 6.4 Prevent mixed backend contracts

Orchard's `apple-vm`/AVPBooter path and Ambrosia's `vmapple` path have different machine and boot contracts. The inspected Ambrosia combination requires dedicated machine changes, including RAM starting at the 4 GiB physical address [S9].

The importer MAY reuse the concept of Orchard's image acquisition path. It MUST NOT mix Orchard's machine arguments, firmware, or CPU options with Ambrosia's. Reuse of root/aux/ECID itself requires M2 qualification for the exact image.

A supported combination is identified by:

```text
backend_id + image_digest + firmware_digest + machine_config_digest
```

### 6.5 Image-manifest example

This illustrates the contract. Mandatory unresolved `null` values make it non-executable until M0 resolves them.

```json
{
  "schema_version": 1,
  "image_id": "macos-14.6.1-arm64-candidate",
  "status": "unverified",
  "source": {"uri": null, "digest": null, "usage_review_ref": null},
  "guest": {"os": "macos", "version": "14.6.1", "build": null, "arch": "arm64"},
  "root": {"path": "disk.raw", "format": "raw", "sha256": null},
  "aux": {
    "path": "aux.img.trimmed",
    "format": "normalized-chrp-nvram",
    "sha256": null,
    "source_sha256": null,
    "header_removed_bytes": null,
    "normalizer_version": null
  },
  "machine": {"ecid_decimal": null, "compatible_backend_ids": []},
  "bootstrap": {
    "ssh_enabled": null,
    "credential_ref": null,
    "host_key_enrollment": null
  },
  "capabilities": {"native_toolchain": "unknown", "gui_session": "unknown"},
  "qualification": null
}
```

ECID, credential references, and full acquisition metadata belong in the private manifest. Public reports MUST remove unnecessary identifying data.

An optional `lineage` object on an unverified derived snapshot records its parent image ID and manifest digest, the finalized run ID and result digest, the backend-profile and authentication-rotation evidence digests, and the retained root/AUX disk digests. The authentication record MUST match the parent baseline's public bootstrap identity, the run ID and the guest host-key enrollment, and MUST confirm the temporary private key was removed from the run directory. A snapshot with this lineage remains `unverified`, MUST have no compatible-backend entries or bootstrap credential references, and MUST NOT be used as a run base until section 16.1 qualification succeeds.

The optional `qualification` object is required when `status` is `qualified` and is forbidden on an `unverified` tuple. It records `kind: baseline-seal-v1`; parent image ID and manifest digest; run ID and final-result digest; backend ID, backend-profile and backend flush-report digests; guest-validation, supplier-authentication-audit and public bootstrap-identity digests; sealed root/AUX digests; guest OS version/build/architecture; and the supplier-authentication-removed, bootstrap-identity-rotated, root/AUX-flush-confirmed, guest-initiated-shutdown and QEMU-exit-code outcomes. `bootstrap_identity_sha256` is SHA-256 over the canonical OpenSSH public-key text (`key-type`, one space, base64 key blob; no comment or newline). The object MUST match the manifest's guest identity, root/AUX hashes and compatible backend list. These digests are private evidence references, not signatures. A seal operation MUST verify the referenced evidence bytes and their contents before writing a `qualified` manifest; structural manifest validation alone MUST NOT be treated as that verification.

## 7. Building and probing the backend

### 7.1 Build contract

1. Validate full commits for all repositories/submodules and digests for local patches against the source lock.
2. Resolve host packages and Rust/C toolchains without automatic upgrades.
3. Build Ambrosia on Linux.
4. Build QEMU on Linux with TCG and the matching `vmapple` machine.
5. Record executable and firmware digests and build logs.
6. Inspect feature enumeration and machine initialization with no GPU or KVM available.

Implementation contracts, schemas, identifiers, and developer documentation SHOULD be in English for agent consumption. User-facing text MAY be localized. External logs MUST retain their original text.

### 7.2 Inspected headless-build path

The pinned QEMU fork includes `--disable-reims-vgpu` and conditionally compiles the graphics library. Its `vmapple` implementation does not create a GPU by default [S11]. Therefore V1 does not need to make reims-vgpu, metal2vulkan, Vulkan hardware, or guest graphics modules mandatory. Actual Linux build success remains an M1 requirement.

Candidate configuration, supported by inspected options but **not executed in this Cloud**:

```sh
../configure \
  --target-list=aarch64-softmmu \
  --enable-tcg --disable-kvm --disable-hvf \
  --enable-slirp --enable-gnutls \
  --disable-reims-vgpu \
  --disable-gtk --disable-sdl --disable-spice --disable-opengl \
  --disable-docs
```

- Preserve normal device defaults during initial bring-up. Minimize default USB, virtio, and other dependencies only after understanding them.
- The VM's AES device requires an actual crypto backend. A headless build MUST retain a supported GnuTLS/nettle/libgcrypt path. The candidate above chooses GnuTLS [S11].
- Debian dependency candidates include a C toolchain, make, Meson, Ninja, pkgconf, Python 3/venv, Git, bison/flex, GLib/libffi/libfdt/pixman development files, libslirp, GnuTLS development files, and archive tools. M1 resolves exact packages and versions.
- The inspected Ambrosia revision pins Rust `1.99.1`, target `aarch64-unknown-none`, and `llvm-tools`. M1 MUST verify acquisition and Linux build availability. `make CARGO_FLAGS=--locked` is the candidate build command [S12].
- The base firmware does not require a macOS SDK. Optional example kexts that require an SDK MUST NOT become a V1 firmware-build prerequisite.

### 7.3 Required capability probes

- Is the `tcg` accelerator included?
- Does the required `vmapple` machine exist?
- Does the headless path avoid opening HVF, KVM, `/dev/udmabuf`, and real Vulkan GPU devices?
- Does firmware use the expected memory map and device interfaces?
- Are required CPU features, PAC handling, and timer behavior present for the guest version?
- Do default CPU features conflict with the guest? Investigate the documented macOS 14 SME difference [S3].
- Does the actual device graph omit graphics initialization? `-display none` alone is not proof.
- Does execution avoid silently falling back to a different backend or accelerator?

The adapter MUST generate a qualified argument set. Copying `-accel tcg,thread=multi` and other documented flags does not establish that a guest works. Record the resolved argv and selection rationale in build/run manifests, with secrets and private identifiers excluded from public exports.

### 7.4 Inspected launch and device contract

The pinned Ambrosia launcher exposes this headless interface [S8]. This is a reproduction candidate, not the implemented product CLI. Use it only when aux has been validated and prepared as `aux.img.trimmed`.

```sh
scripts/run-guest.sh \
  -t -e "$MACEMU_ECID" \
  -q /path/to/qemu-system-aarch64 \
  -f /path/to/ambrosia.bin \
  -m 8G -c 4 -p 10022 \
  -s /path/to/serial.log \
  /path/to/run-vm
```

- `-t` selects TCG. The value passed through `-M vmapple,uuid=...` is the image's ECID, not a newly generated generic UUID.
- The basic path uses `-bios ambrosia.bin`, `-display none`, and loopback SSH forwarding.
- Raw aux and root disks are attached both as firmware pflash inputs and as `vmapple-virtio-blk-pci` devices.
- Firmware pflash ordering is mandatory: **aux first, root second**.
- The Ambrosia machine requires RAM base `0x100000000`, a 24 MHz timer, necessary RTC/DMA-doorbell/PAC behavior, and compatible version-specific CPU features [S9].
- Basic headless boot MUST NOT add graphics devices, `Config.cpio`, or GPU memory backends unnecessarily.
- The upstream launcher is not the final supervisor. The product adapter MUST preserve its boot contract while implementing QMP ownership, networking restrictions, deadlines, and cleanup.

## 8. Lifecycle and readiness

### 8.1 State model

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> PREFLIGHT
    PREFLIGHT --> PREPARING
    PREPARING --> BOOTING
    BOOTING --> OS_READY
    OS_READY --> VALIDATING_CAPABILITIES
    VALIDATING_CAPABILITIES --> VALIDATION_READY
    VALIDATION_READY --> JOB_RUNNING
    JOB_RUNNING --> COLLECTING
    COLLECTING --> STOPPING
    STOPPING --> FINISHED
```

Failure, cancellation, and timeout MAY transition from any active state to collection/cleanup as applicable. `FINISHED` is a terminal lifecycle state, not a successful outcome. `BLOCKED` is an outcome; preflight can finalize a blocked run without starting QEMU.

V1 MUST permit **at most one user validation job per VM run**. Readiness and provisioning probes are internal operations, not user jobs. Job completion or cancellation MUST collect available results and stop the VM. Another user job requires a new run. A VM awaiting a user job MUST have a bounded idle deadline. `vm stop` can terminate a ready VM before a job is submitted.

### 8.2 Entry conditions

| State or gate | Required evidence |
|---|---|
| Preflight passed | Resources, storage, input digests, network policy, and a permitted backend/image qualification mode |
| Preparation complete | Run-owned root/aux, permissions, private sockets, and secret references resolved |
| `BOOTING` | Owned QEMU PID/process group, serial capture, and QMP capture established |
| `OS_READY` | Authenticated SSH, `sw_vers` version/build, `uname -m`, guest file create/read, and boot identity |
| `VALIDATION_READY` | Selected profile's toolchain/API capabilities and the versioned native readiness assertions passed |
| `JOB_RUNNING` | Guest runner acknowledged the matching job ID and nonce |
| `COLLECTING` | Actual guest completion state and artifact list, or an explicit uncertainty reason |
| `FINISHED` | Atomically finalized result, termination reason, and process/port/storage cleanup status |

An open TCP port MUST NOT imply `OS_READY`. SSH success MUST NOT imply `VALIDATION_READY`. P0's OS probe does not claim native-build readiness. Qualification mode MUST be explicit: it can run an unqualified candidate to gather evidence, whereas ordinary V1 jobs MUST require a qualified combination.

### 8.3 Timeouts and reboots

- All deadlines use the host monotonic clock. Guest time is diagnostic only.
- The boot deadline starts when QEMU starts and MUST NOT reset after a guest reboot.
- A V1 qualified baseline MUST have completed first-boot installation/setup work.
- Image qualification MAY allow up to five expected initial reboots under a separate policy with a proposed total qualification deadline of 1,800 seconds.
- An unexpected reboot during a V1 user job is an infrastructure failure.
- Automatic retry defaults to zero. A requested retry creates a new run ID and retains the prior failure.
- If SSH drops and completion cannot be recovered, record `RESULT_UNKNOWN`. Do not automatically repeat the job.

## 9. SSH and guest bootstrap

### 9.1 Connections

- Use QEMU user-mode networking and host forwarding to bind guest SSH to host loopback only.
- Select a free port, for example starting at 10022, and record it. Do not assume a globally fixed port is available.
- Avoid Cloud-reserved ports 22, 8000, 8001, 8080–8083, 8085, 9222, 31460, and 50002.
- QMP MUST use a Unix socket in a run-private directory with mode 0700.
- SSH agent forwarding, host-home sharing, and Cloud-token forwarding are prohibited.

### 9.2 Initial image trust and authentication

The image MUST document whether SSH is enabled and how initial authentication works. Images requiring graphical login or an Apple Account step to enable SSH are not V1 inputs.

Supplier credentials MUST be provided through runtime secret references, never hardcoded into the implementation or documentation. If initial qualification uses a public image's default password, it MUST do so only over the private loopback path with restricted guest networking. The qualification process MUST replace that supplier authentication and verify the replacement before sealing a baseline.

SSH server identity MUST be enrolled from a pinned public host key in trusted image metadata or from the specific isolated VM's authenticated serial/provisioning evidence. Subsequent connections MUST verify the enrolled key. Permanent `StrictHostKeyChecking=no` is prohibited. If no trustworthy enrollment path exists, return `SSH_TRUST_UNRESOLVED` rather than silently trusting an unknown server.

### 9.3 Baseline and per-run authentication lifecycle

This lifecycle is mandatory so that clean-clone execution remains possible after supplier credentials are disabled.

1. During qualification, generate a **per-baseline bootstrap client key pair**. Retain its private key in a host-side secret store outside the image and exported artifacts.
2. Install only its public key in the qualified guest's authorized keys. Remove or disable supplier/default authentication, verify the bootstrap key, and record the guest server-key fingerprint.
3. Seal the qualified baseline only after clean guest shutdown as defined in section 16. The baseline MUST NOT contain the bootstrap client private key, a per-run client private key, or host credentials.
4. For each fresh run clone, use the external baseline bootstrap key over the isolated loopback connection to install a new per-run client public key.
5. Establish and verify a new connection with the per-run key **before** removing bootstrap authorization from that run's writable clone. The immutable baseline retains the bootstrap public key for future clones.
6. Jobs MUST use the per-run connection. The bootstrap private key MUST NOT be passed to guest jobs or the QEMU environment.
7. On cleanup, delete the per-run private key. The host secret store retains the baseline bootstrap private key only while that baseline remains usable.
8. Resealing a baseline MUST rotate its bootstrap client identity and secret reference. Old keys MUST remain only as long as explicitly retained older baselines require them.

When a run explicitly requests promotion retention, the runtime MUST supply a distinct replacement baseline credential reference. After the guest job passes and before QEMU shutdown, the supervisor MUST verify that the old baseline key is rejected, the replacement key authenticates over the enrolled host-key pin, and the guest clone authorizes only that replacement key. It MUST keep the replacement private key outside the image and run directory. The run disks may be retained only after this handoff and clean guest-initiated QEMU exit; after QEMU exits, the supervisor MUST remove the per-run private key and persist the matching bootstrap-identity audit before the run is finalized.

Guest SSH server keys are separate from client bootstrap keys. A per-baseline guest SSH server key pair MAY remain inside the **private qualified image**, because sshd needs its private server key; its public fingerprint MUST be pinned in the manifest. This permission does not allow embedding the host's bootstrap client private key, per-run client private keys, or job secrets. Server identity and any rotation MUST be recorded and verified. The qualified baseline is private and MUST NOT be included in the distributable product release.

### 9.4 Guest runner deployment

- Copy the pinned ARM64 runner through a confirmed transfer facility such as SFTP into the run's job root.
- Verify that it executes and returns the expected protocol version and nonce.
- Send structured argv and working-directory data. Do not concatenate them into an SSH shell command.
- The runner MUST create and own a per-job process group and manage children using behavior verified on macOS.
- If it cannot execute, return `GUEST_RUNNER_UNAVAILABLE`; do not execute the job on Linux as a fallback.

## 10. CLI contract

These are proposed commands; they have not been implemented.

```text
macemu doctor --json
macemu backend build --lock sources.lock.json --json
macemu image inspect --manifest image.json --json
macemu image import --manifest image.json --json
macemu image qualify --image IMAGE_ID --json
macemu vm start --config runtime.json --json
macemu vm status --run RUN_ID --json
macemu job run --run RUN_ID --spec job.json --json
macemu job cancel --run RUN_ID --job JOB_ID --json
macemu vm stop --run RUN_ID --json
macemu artifacts export --run RUN_ID --output result.tar --json
macemu gc --dry-run --json
```

- `--json` MUST produce one versioned final JSON object on stdout. Progress belongs on stderr.
- Operations MUST be scoped to a run ID or explicit image/backend identity.
- `gc` MUST default to dry-run. Deletion requires an explicit single-run selection and `--delete`; only complete finalized journals with no active run-root lock or managed-config reference are eligible. GC MUST NOT delete immutable image or backend stores.
- Successful `vm start` means the configured readiness target was reached; PID creation is insufficient.
- Ordinary `job run` requires `VALIDATION_READY`. Internal capability discovery uses a separate path.
- `job run` completion, failure, timeout, or cancellation MUST trigger collection and VM shutdown. V1 does not reuse the same run for another user job.
- `stop` and `cancel` MUST be idempotent for the same target. If it already ended, return its existing result.
- GC defaults to dry-run and MUST NOT delete active runs or referenced bases.

V1 command execution is synchronous from the caller's perspective: `vm start` waits for the configured readiness gate or a terminal preparation failure; `job run` waits through job execution, collection, and VM cleanup before returning the final run result. A run-owned supervisor MUST remain alive independently of the submitting CLI after `vm start` returns. Its ownership, private control socket, and journal MUST allow a later CLI to inspect or cancel that run. The implementation MUST qualify this process lifetime on the actual Cloud executor rather than assume that child processes survive a CLI exit. A client disconnect does not itself cancel a dispatched job: the supervisor continues within its deadlines, and a caller can reconnect with the existing IDs. Explicit `job cancel` or `vm stop` requests cancellation; V1 has no separate asynchronous submission option.

Ctrl-C handled by a waiting `vm start` or `job run` CLI MUST send one explicit cancellation request and wait within a bounded shutdown deadline for the final result. A forcibly killed client or an unhandled connection loss is a disconnect, not evidence that cancellation reached the supervisor. Report an unconfirmed cancellation as such; the caller can query the run by ID.

Management-command success and the target run's outcome are separate. A successful `status`, idempotent `stop`/`cancel`, `image inspect`, or `artifacts export` returns CLI exit 0 even when the inspected run previously failed or was cancelled. Its JSON MUST expose both operation status and the unchanged run outcome. A management-command error uses the applicable nonzero code. `job run` instead maps the final run outcome to the exit-code table below. `vm start` maps readiness success to 0 and a failure to reach readiness to the appropriate error code; it never claims that a user job passed.

### 10.1 Durable submission deduplication

The deduplication key is `(run_id, request_id)`, paired with a digest of the canonical validated job specification.

- The same key and the same specification digest MUST return the original job ID and known state/result.
- The same key with a different digest MUST return `REQUEST_CONFLICT` without dispatching another job.
- The supervisor MUST durably record the accepted job and start intent before sending it to the guest.
- Guest runner acknowledgment MUST carry the job ID and nonce. Recovery MUST query that identity when possible.
- A crash or lost response that leaves execution ambiguous MUST NOT trigger automatic redispatch. Return `RESULT_UNKNOWN` if the original state cannot be established.

### 10.2 CLI exit codes

| Code | Meaning |
|---|---|
| 0 | Requested operation succeeded; validation jobs met their profile criteria |
| 2 | Input/schema error, including a conflicting request |
| 3 | Unmet prerequisite or unavailable capability |
| 4 | Infrastructure error or unknown execution/result |
| 5 | Actual guest validation failure |
| 6 | Timeout |
| 7 | User cancellation |

The guest's actual exit status MUST appear separately as `guest_exit_code`. SSH exit 255 and host-process exit codes MUST NOT be mistaken for guest-test results.

## 11. Runtime and job configuration

### 11.1 Runtime example

```json
{
  "schema_version": 1,
  "backend_id": "ambrosia-vmapple-tcg-candidate",
  "image_id": "macos-14.6.1-arm64-candidate",
  "resources": {"vcpus": 4, "guest_memory_mib": 8192},
  "graphics": "none",
  "network": {"guest_egress": "deny", "ssh_bind": "127.0.0.1"},
  "storage": {"reset_policy": "fresh-root-and-aux", "copy_mode": "qualified-backend-default", "retain_for_promotion": false},
  "readiness": {"profile": "native-smoke", "version": 1},
  "timeouts_seconds": {"boot": 900, "readiness": 600, "idle": 300, "shutdown": 30},
  "retry_count": 0
}
```

`qualified-backend-default` MUST resolve to one copy strategy qualified for this backend/image pair: raw copy, reflink, or a specifically supported overlay. It does not permit arbitrary format selection. Unresolved strategy means execution is blocked.

`retain_for_promotion` is optional and defaults to `false`. When `true`, `promotion_bootstrap_credential_ref` MUST name a distinct replacement client identity in the private external secret store. The supervisor uses that identity to replace the parent bootstrap authorization in the guest clone before QEMU shutdown, and verifies the old, per-run, and replacement identities against the enrolled host key. It keeps the replacement private key outside the image and run directory. Readiness MUST use native-smoke v1 and storage preflight MUST reserve a full root/aux baseline copy in addition to the run disks. The supervisor MAY retain the writable pair only after the key handoff succeeds, the guest job passes, and QEMU exits after guest-initiated shutdown with status 0. Retention marks a private promotion candidate; it does not qualify or promote the pair. Promotion MUST still require a final run outcome of `PASSED` and satisfy all evidence in section 16.1.

The `storage` object accepts the optional `promotion_bootstrap_credential_ref` field only when `retain_for_promotion` is `true`. It MUST use the `secret://` scheme and MUST differ from the selected image's bootstrap credential reference. Its identity file and the corresponding pinned host-key enrollment are resolved from the same private secret index used for the parent image.

### 11.2 Job example

```json
{
  "schema_version": 1,
  "request_id": "user-generated-unique-id",
  "profile": {"name": "native-cli", "version": 1},
  "source": {"archive": "source.tar", "sha256": null},
  "working_directory": "project",
  "commands": [
    {"argv": ["/usr/bin/xcrun", "swiftc", "Smoke.swift", "-o", "smoke"], "timeout_seconds": 180},
    {"argv": ["./smoke"], "timeout_seconds": 30}
  ],
  "environment": {"LANG": "en_US.UTF-8"},
  "secret_refs": [],
  "artifacts": [{"path": "project/smoke", "required": true}],
  "artifact_limit_mib": 512,
  "timeout_seconds": 300
}
```

- This is not an executed job. `source.sha256` MUST be filled before validation passes.
- `working_directory` and each `artifact.path` are relative to the source archive's extraction root. In the example, `project/smoke` is collected from that root.
- A relative executable in `argv[0]` resolves against `working_directory`. Other command arguments retain their normal process-relative interpretation.
- Resolve paths beneath owned roots and reject traversal or symlink escapes during extraction, execution preparation, and collection.
- Inspect and record the toolchain selected by `xcrun swiftc` inside the guest. Do not assume it exists.
- Execute commands sequentially and stop at the first failure. Collection and cleanup still run.
- Record each command separately: zero-based index, status (`not_started`, `running`, `exited`, `signaled`, or `unknown`), actual exit code or null, termination signal or null, host-observed start/end timestamps and duration, and stdout/stderr artifact paths. Commands after the first failure MUST be recorded as `not_started`.
- Pass no secrets by default. In V1, each entry in `secret_refs` MUST be used as the exact value of one or more `environment` entries; the environment-variable name is the binding. Reject a reference that is not bound before dispatch.
- Resolve only the explicitly bound references from the host's private secret store. The private index maps each reference to a relative file below its private root; secret files MUST be regular, non-symlink, mode 0600, UTF-8, non-empty, and bounded to 16 KiB each and 64 KiB total.
- Keep secret values out of the canonical request, durable job record, QEMU environment, results, and diagnostics. After the guest runner's ACK is durable, deliver values in a separate bounded secret frame over the authenticated SSH runner stream, before command commit. The guest runner MUST expose them only as command environment variables.
- Redact exact secret values from stdout and stderr before persisting command logs, including values split across protocol frames. Secret bytes MUST NOT enter logs.
- Validate failure propagation with intentionally broken source, nonzero runtime exit, and artifact-tampering fixtures.

For example, a job binds a reference to an environment variable without placing its value in the job document:

```json
{
  "environment": {"BUILD_TOKEN": "vault://team/build-token"},
  "secret_refs": ["vault://team/build-token"]
}
```

The private secret index includes a `job_values` entry that maps this reference to a private relative file, such as `"vault://team/build-token": "job-values/build-token"`. The file contains the value; neither the job document nor the index contains it.

### 11.3 Schema invariants

- Schemas MUST reject unknown major versions and missing mandatory fields.
- Identifiers MUST use a bounded, path-safe character set and MUST NOT be used as unchecked filesystem paths.
- Digests MUST identify both algorithm and content, or use explicitly named SHA-256 fields with 64 hexadecimal characters.
- ECID MUST parse losslessly as an unsigned 64-bit decimal string.
- Timeouts, memory, CPU counts, archive sizes, and artifact limits MUST be positive and bounded by policy.
- V1 graphics MUST be `none`; unsupported graphics values return a capability error.
- Empty argv, embedded NUL characters, unresolved secret references, and contradictory configuration MUST be rejected before dispatch.
- The canonicalization algorithm used for request deduplication MUST have a version and deterministic encoding; ordinary JSON field order MUST NOT change the job identity.

## 12. Validation profiles and capabilities

| Profile | Prerequisites | Minimum validation | Availability |
|---|---|---|---|
| `os-probe` | SSH | OS/build/architecture, boot identity, file create/read | P0 |
| `native-smoke` version 1 | Swift compiler and macOS SDK | Fixed readiness program compiled and executed in guest with fixed assertions | V1 readiness requirement |
| `native-cli` version 1 | Required compiler/SDK | User-declared sequential native commands, exit status, required artifacts | V1 |
| `foundation` | Swift/Foundation SDK | Selected headless file, serialization, and process APIs | Optional qualified capability |
| `project-tests` | Project-specific tools and commands | Actual test results and artifacts for declared commands | Within supported command scope |
| `keychain-headless` | Defined keychain and access policy | Isolated scenarios requiring no GUI | Separate qualification |
| `gui-app` | WindowServer and login session | Actual window, input, and frame evidence | V2 |
| `screen-capture` | GUI, virtual display, TCC | Captured guest frames agree with actual changing guest content | V2 |
| `hardware-media` | Physical Apple hardware | Hardware encoder function/performance | Not provided |

Capability states are `available`, `unavailable`, `unknown`, and `failed`. A missing required capability produces `BLOCKED`; skips MUST NOT be counted as passes.

### 12.1 Versioned native-readiness assertions

`native-smoke` version 1 MUST be a built-in, versioned profile with checked-in source and assertion definitions. It MUST NOT rely on user-supplied arbitrary expressions to decide environment readiness.

The profile MUST:

1. Record compiler version, SDK identity/path, guest OS build, and architecture.
2. Transfer fixed source whose digest is part of the profile definition.
3. Compile and link it **inside the macOS guest** into an ARM64 native executable.
4. Execute it and assert actual exit code 0.
5. Assert exact stdout `MACEMU_NATIVE_SMOKE_V1_OK\n` and empty stderr for that execution.
6. Have the program create, read, verify, and remove a file in its run-owned directory before printing the success token.
7. Collect the executable, source digest, compiler output, actual stdout/stderr, exit status, and individual assertion outcomes.

The token is fixed literal profile output; readiness MUST NOT be granted merely because some command exits zero. Failure of any required assertion prevents `VALIDATION_READY`. A profile change affecting source, expected output, or semantics requires a new profile version.

`native-cli` version 1 passes only if all declared commands actually complete with exit 0 and all required artifacts are collected and hashed. It does not imply application correctness beyond those declared checks. Project-test profiles MUST define their concrete pass conditions and parser versions separately.

### 12.2 Native toolchain supply

- Even when bundled in an image, record toolchain version, SDK path, and OS compatibility.
- Additional toolchains MUST come from an accessible authorized artifact source with pinned inputs.
- A mandatory Apple Account login, GUI installation, or separate-Mac preparation step fails the no-user-operated-Mac constraint for that supply route.
- Headless OS boot and Xcode/Command Line Tools availability MUST be tracked independently.
- Full Xcode is not a universal V1 prerequisite. Require only the tools needed by the selected profile.

## 13. Results and evidence

### 13.1 Outcomes

The final outcome enum is:

```text
PASSED
FAILED
BLOCKED
TIMED_OUT
CANCELLED
INFRASTRUCTURE_ERROR
RESULT_UNKNOWN
HOST_INTERRUPTED
```

`PASSED` requires every mandatory command, profile assertion, and artifact collection step. A failed user test uses `FAILED`; broken infrastructure uses `INFRASTRUCTURE_ERROR`; unavailable prerequisites use `BLOCKED`; uncertain guest execution uses `RESULT_UNKNOWN`. `HOST_INTERRUPTED` records that the host or Cloud executor disappeared while a run was active; it never implies guest success or failure. If an in-flight guest job's completion is unknown, `RESULT_UNKNOWN` takes precedence and `HOST_INTERRUPTED` is retained in the run's interruption reason.

Cleanup failures MUST be recorded and MUST prevent an overall successful run. Preserve the observed guest job outcome separately so a successful guest program followed by failed cleanup is distinguishable from a program failure. A timeout or cancellation MUST retain its primary reason even when cleanup also encounters errors.

Artifact classification MUST distinguish a guest contract failure from failed collection:

- A required artifact confirmed absent through a successful guest-side inspection is `FAILED` with `REQUIRED_ARTIFACT_MISSING`, even when all command exit codes are 0.
- A required artifact whose transfer, hashing, or integrity verification fails is `INFRASTRUCTURE_ERROR` with a collection reason. Do not invent a missing-file or guest-test failure when collection could not establish it.
- If guest completion itself cannot be established, use `RESULT_UNKNOWN`; successful transfer of some files does not establish the job's exit status.
- An absent or uncollectable optional artifact is a recorded warning and does not by itself fail an otherwise accepted run. A broader transport or cleanup failure remains subject to its own failure rule.
- Preserve observed command exits, profile assertion outcomes, guest-job status, and collection status separately. Cancellation and timeout keep their primary outcome while retaining secondary artifact/cleanup errors.

For completed execution outside cancellation/timeout, an unknown guest completion takes precedence over collection errors and yields `RESULT_UNKNOWN`. If guest completion is known, any required collection or cleanup infrastructure failure yields overall `INFRASTRUCTURE_ERROR`, while preserving any already observed guest failure. Otherwise a failed command, failed required assertion, or confirmed missing required artifact yields `FAILED`; only satisfied mandatory requirements yield `PASSED`. A missing prerequisite discovered before execution remains `BLOCKED`.

The aggregate `guest_exit_code` is 0 only when all submitted commands actually exited normally with 0. It is the first failing command's actual nonzero normal-exit code when such a failure stops the sequence. It is null when no commands ran, termination was by signal, or the relevant completion is unknown. Signal termination MUST be represented separately as `termination_signal`, never fabricated as a normal exit code. Artifact or assertion failure can therefore produce overall `FAILED` while the recorded process aggregate remains 0.

### 13.2 Mandatory result fields

| Field group | Required information |
|---|---|
| Schema/identity | Schema version, run ID, job ID when submitted, request ID, canonical job-spec digest |
| Time | Host UTC start/end timestamps, host monotonic durations, phase deadlines/timeouts |
| Inputs | Backend/image/runtime/profile digests; source archive digest for a job |
| Host | Architecture, effective CPU quota, memory limit, relevant resource observations |
| Guest | OS version/build, architecture, boot identity; explicit nulls if not reached |
| Result | Final outcome, primary reason code, guest-job outcome, actual guest exit code or null |
| Commands | Ordered command records: execution status, actual exit or signal, timing, stdout/stderr paths; aggregate exit/signal according to section 13.1 |
| Assertions | Profile/version, each required assertion, observed value, pass/fail/unknown |
| Failures | Transport error, infrastructure error, timeout/cancellation phase, uncertainty reason |
| Collection | Required artifacts, per-file digest/size/status, truncation and collection errors |
| Cleanup | Shutdown mode, QEMU exit evidence, process/port cleanup, base integrity, cleanup errors |
| Scope | Evidence level, capabilities, validation limitations |

### 13.3 Result example

This is an unexecuted, blocked example, not boot evidence. Final schemas MUST include the field groups above even where this compact example omits their expanded structure.

```json
{
  "schema_version": 1,
  "run_id": "example-only",
  "job_id": null,
  "outcome": "BLOCKED",
  "reason_code": "IMAGE_NOT_QUALIFIED",
  "evidence_level": "source-inspected",
  "host": {"arch": "x86_64", "cpu_quota": 4, "memory_limit_bytes": 17179869184},
  "guest": {"os_version": null, "os_build": null, "arch": null},
  "backend_manifest_sha256": null,
  "image_manifest_sha256": null,
  "guest_exit_code": null,
  "transport_error": null,
  "infrastructure_error": null,
  "capabilities": {"native_toolchain": "unknown", "gui_session": "unknown"},
  "artifacts": [],
  "limitations": ["No macOS boot has been reproduced in this Cloud environment."]
}
```

### 13.4 Minimum artifact layout

```text
runs/<run-id>/
  result.json
  host-preflight.json
  build-manifest.json
  runtime-resolved.json
  events.jsonl
  qemu.stderr.log
  serial.log
  qmp-events.jsonl
  guest-info.json
  jobs/<job-id>/
    job.json
    stdout.log
    stderr.log
    exit.json
    assertions.json
    artifacts-manifest.json
    artifacts/
  private/
    image-private.json
    known_hosts
    ssh-key
```

- Public export MUST exclude `private/`, root/aux disks, and authentication material. Configuration files MUST be sanitized before export.
The archive produced by `macemu artifacts export` MUST materialize the per-job layout above. The private run MAY retain stdout/stderr as per-command chunks; export MUST concatenate captured chunks in command-index order and verify each chunk against the finalized command digest while streaming, without storing a second private copy. The archive contains aggregate logs once; `exit.json` MUST locate each command's bytes in those logs using its relative path, offset, size, and digest. Per-command source chunks remain in the private run and are not duplicated in the archive. `job.json` is a sanitized identity document containing the spec digest, profile, source digest, command count, timeout, and declared artifact paths; it MUST omit raw command arguments, environment values, and secret references. `exit.json` contains the finalized job outcome and command termination records. `assertions.json` contains the profile and assertion outcomes. The export MUST create these records from the finalized job result, including empty logs and arrays when execution did not start.

- Record relative path, size, SHA-256, and collection status for every artifact.
- `host-preflight.json` records the requested CPU/memory, measured host capacity, storage estimate, and each check's status and reason code. It MUST NOT include private host paths or unfiltered error text.
- `build-manifest.json` records the resolved backend profile and verified executable, firmware, data-tree, and runtime-library digests. It MUST state separately whether source revisions are known; artifact digests MUST NOT be presented as source provenance.
- `runtime-resolved.json` records the validated runtime document and the resolved runtime, backend, image-manifest, root, and AUX digests, plus selected readiness and timeout values. It MUST omit private configuration paths and credentials.
- `guest-info.json` is projected from the finalized run result. Guest OS/build/architecture/boot identity and authentication/file-I/O checks remain null or unavailable when not observed. Authentication paths, key material, and known-hosts material MUST be excluded.
- The exporter MUST emit all four top-level records. When a record was not produced, export an explicit `unavailable` state with no invented measurements; this cannot count as passed preflight, resolved configuration, source identity, or guest evidence.
- Stream logs to bounded storage. Proposed defaults are 64 MiB for serial, 64 MiB for QEMU logs, and 64 MiB combined stdout/stderr per job.
- At a limit, record truncation and discarded-byte count. Missing mandatory evidence produces failure or uncertainty according to the profile; it cannot silently pass.
- Write final results and indexes through a temporary file, flush as supported, and atomically rename. A durable journal MUST distinguish incomplete finalization after a crash.
- Record UTC host timestamps and monotonic host durations. User-facing times MAY be displayed in Asia/Seoul.
- Emulated execution time MUST NOT be represented as physical-Mac performance.

## 14. Cancellation, failure, and cleanup

### 14.1 Shutdown sequence

1. Reject new jobs and journal the termination reason.
2. If a job is running, request cancellation of that specific job through the guest runner.
3. Attempt bounded job termination and collection of available results.
4. Request a graceful operating-system shutdown through a qualified guest command or supported guest agent. Verify that the selected machine actually supports the chosen path.
5. Observe guest shutdown, disk-flush completion through the qualified backend contract, and guest-initiated QEMU exit. Do not infer a clean halt from SSH disconnecting.
6. If the graceful deadline expires, escalate to forced QMP quit, then TERM and KILL for the owned process group under bounded deadlines.
7. Verify actual process exit and clean up ports, sockets, locks, and temporary files.
8. Verify base-image integrity and finalize outcome plus cleanup status.

**QMP quit is a forced VM termination, not proof of a clean macOS shutdown.** A QMP request alone, SSH disconnect, host `sync`, TERM, KILL, or process disappearance does not prove that the guest flushed its filesystems.

Do not use process-name-wide commands such as `killall qemu`. Validate PID, process start time, and run ownership together. A PID reused by an unrelated process MUST NOT be killed.

### 14.2 Cloud interruption and supervisor recovery

- Do not promise automatic restoration of a running VM after Cloud interruption. V1 does not support RAM-snapshot resume.
- Before admitting a VM, hold the shared run-root lock, scan its unfinished journals, and check each run's owned processes.
- If a process disappeared, record `HOST_INTERRUPTED` and preserve existing logs. Do not infer success. If a dispatched guest job's completion cannot be established, use `RESULT_UNKNOWN` as the outcome and retain `HOST_INTERRUPTED` in the interruption reason, as required by section 10.1.
- A verified orphan belonging to the same run MAY be adopted or stopped. Unrelated processes MUST remain untouched.
- After QMP stop, verify the dedicated process group has no live members before finalizing recovery or admitting another run. If a member remains, leave it untouched and block new-run admission.
- Before QMP-stopping a live verified Linux orphan, snapshot its live descendants by PID and process start time, including descendants in a different session or process group, and refresh the snapshot while waiting for QEMU exit. After the QEMU process group exits, require every captured process instance to exit; leave a surviving descendant untouched and block admission. Descendants already reparented before recovery begins, or between the last scan and QEMU exit, cannot be attributed by this snapshot.
- After process-group exit is verified, remove stale QMP/control Unix socket paths only when a local connection probe reports the path absent or connection-refused. Leave paths that accept connections, non-socket files, and paths that cannot be safely inspected untouched and record cleanup as unverified.
- If `result.json` exists without a committed `FINISHED` journal record, validate its schema and run identity, preserve the original under a content-addressed uncommitted-result name, and do not use its outcome to infer success. Finalize the run as `HOST_INTERRUPTED` or `RESULT_UNKNOWN` as applicable. Malformed or mismatched uncommitted results MUST remain untouched and block admission.
- Distinguish reconnecting to preserved workspace files from loss of the workspace itself. Do not promise permanent evidence retention without durable storage.
- Ambiguous job execution after recovery MUST NOT be redispatched automatically; apply section 10.1.

### 14.3 Storage cleanup

- Base images MUST be read-only and MUST NOT be used directly as writable run disks.
- Successful runs retain results and normally remove mutable root and aux together.
- Preserve failed-run disks only when explicitly requested and budgeted. `retain_for_promotion` explicitly requests a private candidate pair, subject to native-smoke and clean guest-shutdown gates; a candidate from a run whose final outcome is not `PASSED` MUST NOT be promoted. Logs and manifests are retained by default.
- A preserved full disk may contain source and guest secrets; classify it as private and exclude it from automatic public export.
- GC MUST validate references, active locks, and owned paths, and MUST NOT delete outside its storage root.
- A root/aux pair from forced termination, timeout, crash, or interrupted shutdown MUST NOT be promoted to a baseline.

## 15. Networking and isolation

### 15.1 Threat model

Public VM images and test programs can contain untrusted code. QEMU execution does not establish a perfect security boundary against the host. V1 is limited to a single-user development environment rather than a hostile public multitenant service.

- Run QEMU and runners as an ordinary user wherever possible.
- Do not mount or copy host home directories, SSH-agent sockets, Docker sockets, Cloud credentials, or repository tokens into the guest.
- Guest shared directories are disabled by default; use explicit file transfer.
- QMP and serial sockets belong in private directories, with no externally exposed TCP management interface.
- Verify source/image digests and do not execute unreviewed scripts as root.
- Construct an explicit environment-variable allowlist; do not pass the host's secret environment wholesale to QEMU or the guest.

### 15.2 Network modes

| Mode | Purpose | Policy |
|---|---|---|
| `offline-validation` | Repeated validation | Deny guest external egress; permit required loopback SSH forwarding |
| `provisioning` | Prepare toolchains and dependencies | Use predefined sources while preserving Cloud outbound policy |
| `network-test` | Explicit network testing | Separate profile and targets; outside V1 defaults |

Verify that user-mode networking restrictions and host forwarding work together as intended. Guest NAT MUST NOT bypass Cloud outbound policy. Provisioning access MUST NOT silently remain enabled for validation.

## 16. Reproducibility and image lifecycle

### 16.1 Baseline qualification and sealing

The explicit sequence is:

```text
Import original image
  -> boot qualification
  -> establish trusted SSH and baseline bootstrap public key
  -> remove supplier authentication
  -> provision required headless toolchain/capabilities
  -> validate reconnect and native smoke
  -> guest graceful shutdown
  -> verify guest halt, disk-flush contract, and guest-initiated QEMU exit
  -> seal root, aux, and machine metadata together
```

The qualified baseline receives a new identity, digest set, and provenance distinct from the supplier image. Record account, key, package, and setting changes. Client private keys and host runtime secrets MUST remain outside the baseline. The baseline retains the public bootstrap authorization needed for future isolated clones, as specified in section 9.3.

Baseline promotion MUST require positive evidence of orderly guest shutdown, completion of the backend's qualified disk-flush path, and guest-initiated QEMU exit. A clean-shutdown flag MUST NOT be set merely because a process exited with status 0. If the guest or backend cannot expose sufficient evidence, baseline promotion is blocked until that contract is implemented and verified.

Every qualified manifest MUST bind the qualification run, source tuple, backend profile/flush report, guest validation, authentication audit, public bootstrap identity, and final root/AUX digests in its `qualification` object. The seal implementation MUST validate each referenced private evidence file against its recorded digest and validate its contents against the final run, selected backend, guest identity, and published tuple. Missing or mismatched evidence MUST fail closed. Creating or validating the object's shape alone does not prove these events occurred.

QMP quit, TERM, KILL, timeout, host interruption, or a crash during shutdown disqualifies the writable root/aux pair from promotion. Successful job output does not override that rule. A later filesystem check alone does not retroactively prove the interrupted run was a clean baseline source.

Resealing MUST rotate the baseline bootstrap client identity and preserve explicit lineage to the prior baseline. Routine validation jobs MUST NOT silently reseal or modify a base.

An implementation MAY freeze a retained run pair as an immutable audit snapshot before all qualification evidence is available. Such a snapshot MUST remain `unverified`, carry explicit parent/run lineage, and MUST NOT be treated as baseline promotion or accepted by VM startup. A snapshot operation alone MUST NOT create a `qualified` manifest.

### 16.2 Per-run reset

- Clone root and aux together from the same qualified baseline.
- Disable or detect guest OS updates through qualification policy. A changed OS build requires requalification of the combination.
- Guest setting changes made by a job MUST NOT propagate to the next run.
- RAM snapshots and live migration are outside V1.
- Enable reflink/overlay optimizations only after verifying base immutability and reset with the exact firmware/device path.
- When an image or backend changes, retain old evidence under its original input tuple.

## 17. GUI extension research

### 17.1 Objective

Preserve the no-host-GPU Cloud constraint while starting actual macOS WindowServer and a login session, then observe frames and input behavior from a native guest application.

One candidate connects reims-vgpu's Apple graphics-command handling to a CPU Vulkan implementation. Paths requiring hardware Vulkan or `/dev/udmabuf` need additional engineering, such as a supported copy-based memory path. External reports identify instability in software-Vulkan configurations [S10]. They do not establish that the current Cloud can display a stable desktop.

### 17.2 Research work

1. Specify the graphics library's GPU, external-memory, and device requirements.
2. Map unsupported CPU-Vulkan features to guest graphics-protocol requirements.
3. Separate direct guest-memory import from a CPU-compatible copy/mapping path.
4. Implement headless framebuffer acquisition without requiring a visible host desktop window.
5. Confirm WindowServer, login session, native windows, and input together.
6. Qualify required APIs such as ScreenCaptureKit and TCC separately for each guest OS combination.

### 17.3 Proposed GUI acceptance

- Reproduce boot and execution with no KVM or GPU in the same Cloud class.
- A boot logo is not desktop success.
- Verify a real login session and WindowServer; have a native application draw a known sequence of different patterns.
- Confirm pattern sequence, dimensions, and changes in acquired frames.
- Confirm that keyboard and pointer input changes the guest application's state.
- Initial stability criterion: at least ten minutes continuously and the same basic scenario in three independent clean runs.
- Graphics crashes, guest panics, black frames, and nonfunctional input are failures.
- Basic UI success does not establish capture permission, hardware encoding, or support for all macOS APIs.

A failed or prolonged V2 investigation does not invalidate accepted V1 headless evidence. If a host GPU proves indispensable, record that V2 does not meet the current user constraint; do not silently replace it with a separate Mac or GPU server.

## 18. Tests and acceptance evidence

These tests are requirements for implementation. They were **not run while writing this document**.

| ID | Test | Required result |
|---|---|---|
| T01 | Host lacks KVM and GPU | Headless preflight does not reject unnecessary devices |
| T02 | Insufficient memory or disk | Report required and missing capacity before download/boot |
| T03 | Image digest mismatch | Reject import; do not register incomplete data |
| T04 | Wrapped, normalized, and corrupt aux | Normalize once, preserve already-normalized bytes, reject corruption |
| T05 | Mismatched root/aux/ECID | Fail qualification; do not register support |
| T06 | Backend pin or memory-map mismatch | Reject before execution or fail explicit qualification |
| T07 | Actual guest boot | Serial, SSH, OS/build/architecture, file-I/O evidence |
| T08 | SSH reachable but readiness fails | Do not grant unsupported readiness states |
| T09 | Guest native compile/run | Native binary, expected output/assertions, actual exit 0 |
| T10 | Compile error and program exit 7 | Record guest failure and preserve actual exit status |
| T11 | Missing toolchain | Capability blocked; no Linux-build substitution |
| T12 | SSH disconnect, QEMU crash, guest panic | Infrastructure/unknown result; no pass |
| T13 | Job timeout and cancellation | Bounded job/VM cleanup and preserved reason |
| T14 | Duplicate request ID | Same spec returns original job; changed spec returns conflict |
| T15 | Traversal archive and escaping artifact symlink | No access outside owned roots |
| T16 | Log/artifact limit exceeded | Enforce limits; record truncation/failure |
| T17 | Base-image immutability | Base hashes unchanged; reset root and aux together |
| T18 | Three independent clean runs | Native smoke passes; no leftover owned process or port |
| T19 | Supervisor restart/host interruption | Identify orphans, recover records, never infer success |
| T20 | Offline-validation networking | Deny guest external egress while SSH forwarding works |
| T21 | SSH server key changes | Fail verification; no silent trust update |
| T22 | Missing required artifact, failed transfer/hash, optional-artifact failure | Distinguish guest contract failure, infrastructure failure, and warning; retain prior guest outcome |
| T23 | Baseline auth lifecycle | Clone reconnect works; per-run key replaces bootstrap authorization only in clone |
| T24 | Forced shutdown during baseline preparation | Reject promotion even if preceding native smoke passed |
| T25 | Response lost after job dispatch | Recover original state or report uncertainty; no duplicate execution |
| T26 | Native-smoke assertion mismatch with exit 0 | Readiness fails and records the failed assertion |
| T27 | Multi-command success, early nonzero exit, and signal termination | Preserve each command result; later commands not started; aggregate exit/signal follows section 13.1 |

Meaningful unit tests belong around manifests/parsers, normalization, state transitions, path restrictions, and result classification. A Linux fake guest establishes controller behavior only. Evidence of macOS execution MUST come from the actual emulated macOS guest.

## 19. Work breakdown and gates

These IDs belong to this standalone project and do not reuse application-specific task IDs. All work is unstarted at specification time.

| Work item | Scope | Dependencies | Completion evidence |
|---|---|---|---|
| MV-001 | Resources, sources, image supply, digests, bootstrap, external use-status record | None | M0 technical checklist, storage estimate, supply route requiring no user-operated Mac, and a separate documented use-status assessment |
| MV-002 | Pinned QEMU/Ambrosia Linux build | MV-001 source/resource findings | M1 manifest, features, no-GPU machine path |
| MV-003 | Image importer, aux normalization, tuple manifest | MV-001 | Importer tests, immutability, normalization provenance |
| MV-004 | Actual macOS P0 boot | MV-002, MV-003 | M2 serial, SSH, OS identity, file I/O |
| MV-005 | Guest bootstrap, toolchain, native smoke | MV-004 | M3 native compile/run and assertions |
| MV-006 | Supervisor, QMP, deadlines, cancellation, storage recovery | MV-004 | Lifecycle, failure, clean/forced shutdown tests |
| MV-007 | Job API, file transfer, artifacts, JSON results | MV-005, MV-006 | Correct success/failure/uncertainty and collection behavior |
| MV-008 | V1 repeated validation and delivery documentation | MV-007 | M4 tests, three clean runs, limitations |
| MV-009 | CPU graphics backend research | Optional after MV-004 | GPU-free WindowServer/frame/input feasibility evidence |
| MV-010 | GUI profiles, capture, permission scenarios | Successful MV-009 | M5 scenario-specific guest evidence |

### M0 — Inputs available

Resolve source pins, a candidate matched image tuple, authentication and SSH preparation, network access, and storage estimates; record external image-use status separately. Missing technical inputs block boot commitments. An unknown legal status is not a technical blocker for source analysis, restore implementation, or non-execution tests. Public source access alone does not complete M0. Compatibility remains to be demonstrated in M2.

### M1 — Backend built on Linux

Build QEMU and Ambrosia on Linux and establish the no-GPU/no-KVM execution path. Lock machine, CPU, and device arguments. Binary generation is distinct from guest boot.

### M2 — Actual macOS boot

Reach `OS_READY` for the exact candidate combination. Kernel entry without a functioning guest is partial progress. Required evidence includes OS build, architecture, authenticated SSH, file-I/O results, and serial logs.

### M3 — Native validation available

Confirm the guest compiler and SDK; compile and execute the fixed ARM64 native smoke profile in the guest. Recover its assertions and artifacts. Deliberate compiler and runtime failures must be classified correctly.

### M4 — V1 accepted

Pass all applicable V1 tests T01–T27 and three independent clean runs from the same baseline. Any scope reduction requires an explicit specification revision. Skipped mandatory checks cannot be treated as completion.

### M5 — GUI scope expanded

Meet section 17's GPU-free GUI criteria and document exact supported OS/API combinations. Each native API claim requires its own relevant evidence.

Implementation agents MUST work through these gates in dependency order. They MAY develop parsers/controller units before successful boot, but MUST NOT label simulated-controller results as M2/M3 evidence. If an input is blocked, record the blocker and continue independent technical work; do not fabricate replacement evidence or silently weaken the user constraints.

## 20. Open decisions and failure handling

| Item | Current status | Decision gate | If unresolved or failed |
|---|---|---|---|
| Compatible 14.6.1 image, exact build/digest | Unresolved | M0 | Block or explicitly revise target; another version is not equivalent |
| Image usage conditions and continued availability | Official macOS Sonoma terms source-inspected; applicability to this Cloud host/use unresolved | Separate external-status record | Record as undetermined; do not infer compliance or violation. Continue technical restore work and tests. If verified facts constrain actual guest execution, isolate only that execution step |
| Headless Setup Assistant and initial account | A Cloud-local `dscl` account/bootstrap script now creates a key-only account in an actual guest | Integrate it into first-boot orchestration; no Setup Assistant/GUI or SecureToken is established |
| SSH and trustworthy host-key enrollment | Strict host-key-verified root and key-only user SSH plus file I/O reproduced inside Cloud | Automate root-key seed/enrollment and first-boot invocation; test the Remote Login off-to-on path |
| QEMU fork's no-GPU build/runtime | Source-supported candidate | M1 | Isolate headless components or reassess backend |
| Orchard image with Ambrosia | Unverified | M2 | Record incompatibility; obtain a qualified matching tuple |
| Disk copy/reflink/overlay path | Unresolved | M0/M2 | Budget full copy; do not apply qcow2 arbitrarily |
| Boot within limits on 4 CPUs/16 GiB | Unverified | M2 | Measure and revise budgets transparently; do not promise success |
| Toolchain supply without a separate Mac | Apple-signed CLT 16.4/Swift 6.1.2 and SDK 15.5 subsets streamed and used for an actual guest-native ARM64 Clang build/run | Continue the fixed Swift smoke inside Cloud; 527.49-second Swift TCG compile produced no executable |
| CPU graphics/Metal coverage | Research | MV-009 | Retain V1; do not claim GUI completion |
| Artifact persistence after Cloud restart | Environment-specific | M0/M4 | Document retention limits and support explicit export |

## 21. Validation boundaries

Actual macOS user-space execution does not reproduce every property of physical Apple hardware. Ambrosia and the machine layer adjust parts of boot, CPU/hypercall, and kernel behavior [S2, S9].

Every accepted result MUST identify:

- Guest OS build, image digest, QEMU revision, firmware, and patched configuration.
- The actual profiles, programs, commands, assertions, and exit results.
- GUI session, Metal, TCC, Keychain, and other relevant capability status.
- Boot/kernel changes that may alter security semantics relative to a physical Mac.
- Differences between virtual devices and Apple hardware.
- Limitations of emulated timing, guest clocks, and graphics translation.

A reported `SIP enabled` string does not establish equivalence to Apple's physical boot trust, kernel protection, or Secure Enclave. Unexecuted UI and permission scenarios MUST remain unverified.

## 22. Deliverables and versioning

V1 deliverables are:

1. Host CLI/supervisor and guest-runner source.
2. Dependency/source locks and Linux-build reproduction instructions.
3. Backend adapters, image importer, and versioned schema definitions.
4. A distribution package excluding macOS itself, with required open-source license notices.
5. Image input contracts, references for applicable usage conditions, and qualification records.
6. Actual Cloud boot/native-test evidence bundles for each supported combination.
7. CLI, failure-code, cancellation, recovery, and storage-management documentation.
8. Local Apple Silicon scripts for host-side tests unavailable in Cloud; local results remain separate from Cloud guest-execution acceptance.

Schemas and backend contracts MUST be versioned. Unknown schema major versions MUST NOT be interpreted heuristically. Migrations MUST preserve originals and record changes.

Approval of this specification does not eliminate M0–M2 feasibility gates. Before the first reproduced boot, do not guarantee an implementation completion date, cost, GUI success rate, or achieved runtime performance.

## 23. Sources and research limitations

The following sources informed the 2026-12-10 investigation. Mutable external pages can change. Implementation MUST preserve exact commits, content digests, and relevant source snapshots in its lock/evidence records. External success reports are not local reproduction evidence.

- **[S1] QEMU system emulation and TCG:** <https://github.com/qemu/qemu/blob/master/docs/system/introduction.rst\>
- **[S2] Ambrosia at the inspected commit:** <https://github.com/steelbrain/ambrosia/blob/db6aa658fef8f20097d6a24fe85536bfecfc15d8/README.md\>
- **[S3] ARM macOS TCG experiment on Linux x86_64:** <https://github.com/steelbrain/experiment-macOS-arm64-on-linux-x86\>
- **[S4] Pinned QEMU machine configuration allowing TCG:** <https://github.com/steelbrain/qemu-reims-vgpu/blob/b95dc452f7087ec21c9bb3787518a81aee53e62a/hw/vmapple/Kconfig\>
- **[S5] Orchard image acquisition and Linux TCG workflow:** <https://github.com/yaelliethy/orchard\>
- **[S6] Orchard technical details and known problems:** <https://github.com/yaelliethy/orchard/blob/main/TECHNICAL.md\>
- **[S7] Orchard image importer:** <https://github.com/yaelliethy/orchard/blob/main/scripts/fetch-tart-image.py\>
- **[S8] Ambrosia guest launcher:** <https://github.com/steelbrain/ambrosia/blob/db6aa658fef8f20097d6a24fe85536bfecfc15d8/scripts/run-guest.sh\>
- **[S9] Ambrosia machine requirements:** <https://github.com/steelbrain/ambrosia/blob/db6aa658fef8f20097d6a24fe85536bfecfc15d8/docs/machine.md\>
- **[S10] External CPU-graphics status report:** <https://github.com/JeanxPereira/GoldenGate-VM/blob/main/docs/STATUS.md\>
- **[S11] QEMU headless build options and dependencies:** [configure option mapping](https://github.com/steelbrain/qemu-reims-vgpu/blob/b95dc452f7087ec21c9bb3787518a81aee53e62a/scripts/meson-buildoptions.sh), [Meson dependencies](https://github.com/steelbrain/qemu-reims-vgpu/blob/b95dc452f7087ec21c9bb3787518a81aee53e62a/meson.build), [graphics source gating](https://github.com/steelbrain/qemu-reims-vgpu/blob/b95dc452f7087ec21c9bb3787518a81aee53e62a/hw/display/meson.build), [AES backend](https://github.com/steelbrain/qemu-reims-vgpu/blob/b95dc452f7087ec21c9bb3787518a81aee53e62a/hw/vmapple/aes.c).
- **[S12] Ambrosia Linux build:** [build guide](https://github.com/steelbrain/ambrosia/blob/db6aa658fef8f20097d6a24fe85536bfecfc15d8/docs/building.md), [Rust toolchain](https://github.com/steelbrain/ambrosia/blob/db6aa658fef8f20097d6a24fe85536bfecfc15d8/rust-toolchain.toml), [Makefile](https://github.com/steelbrain/ambrosia/blob/db6aa658fef8f20097d6a24fe85536bfecfc15d8/Makefile).
- **[S13] Installed guest preparation requirements:** <https://github.com/steelbrain/ambrosia/blob/db6aa658fef8f20097d6a24fe85536bfecfc15d8/docs/how-to/install-a-guest.md\>
- **[S14] Ambrosia TCG execution guide:** <https://github.com/steelbrain/ambrosia/blob/db6aa658fef8f20097d6a24fe85536bfecfc15d8/docs/how-to/run-under-tcg.md\>
- **[S15] reims-vgpu Linux TCG and IPSW restore workflow:** <https://github.com/steelbrain/reims-vgpu/tree/a096219de829868f33d649270a6c69d62907efa1> and <https://github.com/steelbrain/reims-vgpu/blob/a096219de829868f33d649270a6c69d62907efa1/docs/qemu.md\>
- **[S16] reims-restore output tuple, storage minimum, and restore process:** <https://github.com/steelbrain/reims-vgpu/blob/a096219de829868f33d649270a6c69d62907efa1/crates/reims-restore/docs/design.md\>
- **[S17] Third-party macOS 14.6.1 IPSW URL/size metadata:** <https://github.com/Leviidev/Henge/blob/7b557301195f130f900b1b4cd105c9ecf0fbc109/ios/Henge/Installer.swift\>. This is source metadata, not an Apple response verified in this Cloud instance.
- **[S18] Official macOS Sonoma Software License Agreement:** <https://www.apple.com/legal/sla/docs/macOSSonoma.pdf>. The PDF was downloaded and source-inspected; its digest and relevant provisions are recorded in [sources.lock.json](sources.lock.json). Applicability to the selected Cloud host remains unresolved.

Current implementation status: the original design research and progress are distinguished in [implementation progress](docs/PROGRESS.md). Actual Cloud M2/M3 evidence includes a normal-boot first UID 501 account, strict authenticated SSH, OS/build/ARM64 identity and guest file I/O, streamed Apple CLT/Swift 6.1.2 and SDK 15.5, managed 15/15 `VALIDATION_READY`, an ARM64 Swift guest job with artifact collection, graceful shutdown, and same-lineage restart/native revalidation. The latest indexed-Deflate tuple also booted and completed a native job with 20,365,234,176 source extent bytes verified and no unmapped reads, cache corruption, or write errors. Attempt 10's full range-backed restore recorded 2,380,328,960 bytes of output allocation at its measured peak; this is not whole-workspace high-water. D-427 reclaimed 4,827,926,528 bytes of regenerable build caches while preserving images, run/evidence history, the pinned Rust toolchain, and restore binary. D-428 implements host-side preflight GC for seven allowlisted Go/Cargo cache directories, with a direct Cloud probe; the real low-space managed-run trigger remains unverified. D-429 adds explicit reference-aware image-store GC; live removal remains blocked until an unreadable evidence reference can be inspected. Remaining work includes full restore high-water, fresh-restore bootstrap repeatability, whole-workspace recovery, GUI qualification, and all remaining SPEC requirements. No external Mac or macOS CI is a prerequisite; Apple software-use applicability remains undetermined and separate.

## Change history

- **2026-12-10:** Reconciled the implementation status after the M1 build; added the external Ambrosia 14.6.1 TCG report, built `reims-restore` candidate, official Apple terms, and the candidate's Setup Assistant/bootstrap limitation. The target and user-facing scope did not change; M0 technical evidence and candidate-route constraints are clarified. M0 remains incomplete on functional personalization, headless bootstrap, image digest and tuple, and storage. Cloud host identity and applicable authorization remain unknown as a separate external status.
- **2026-12-12:** D-080 defines V1 job-secret bindings and delivery: references bind to environment variables, values come from a private indexed file store, travel in a separate authenticated runner frame after durable ACK, and are redacted from persisted command logs. This completes the previously unspecified connection between `secret_refs` and command environments; it does not change the macOS guest target.
- **2026-12-12:** D-081 clarifies that `artifacts export` materializes the SPEC per-job directory from the finalized result, including an artifact manifest for pre-execution failures. When collection did not run, each declared artifact is marked `GUEST_ARTIFACT_STATE_UNKNOWN`; an empty declaration produces an empty complete collection. This defines result projection only and does not change runtime qualification criteria.
- **2026-12-12:** D-082 specifies the `gc` deletion path: dry-run is the default, and deletion requires an explicit single finalized run with no active lock or managed-config reference. Immutable image and backend stores are not GC targets.
- **2026-12-12:** D-083 defines sanitized top-level run evidence. Resolved runtime/backend digests and values are persisted, preflight records measured resource/storage checks, and guest information is projected from the final result. Missing evidence is exported as explicitly unavailable and cannot imply acceptance.
- **2026-12-12:** D-084 hardens persisted command-log redaction so overlapping secret values and matches split across output writes cannot expose unmatched suffix bytes. This does not change the guest target or acceptance criteria.
- **2026-12-12:** D-085 enforces the VMapple run-root overlay's measured physical allocation against its storage component bound, stopping and finalizing QEMU on an overrun. The synthetic process test does not establish macOS guest execution or change the acceptance criteria.
- **2026-12-12:** D-086 records the SHA-256 value published in Apple CDN object metadata and adds a probe that confirms it across conditional one-byte ranges without downloading the IPSW. The value is not a locally recomputed body hash and does not establish restore-output provenance.
- **2026-12-12:** D-087 moves source-archive staging into the run-owned supervisor so physical allocation can be checked against the configured job-source storage bound during copying and released after cleanup. This implements existing SPEC §5.3 accounting; it does not change M4 guest-execution acceptance.
- **2026-12-12:** D-088 measures staged source-archive allocation every 1 MiB, reducing the maximum unmeasured copy interval after D-087. A synthetic regression test confirms that a component overrun stops and cleans a partial copy.
- **2026-12-12:** D-089 separates unknown Apple image-use status from technical implementation gates. Unresolved authorization does not stop emulator, QEMU, IPSW-analysis, restore-protocol, or test work; any evidenced constraint on actual macOS execution is scoped to that step.
- **2026-12-12:** D-090 adds a pinned local Apple Silicon test script for the host-side Go race suite and static analysis. Its results remain distinct from Cloud guest-execution evidence.
- **2026-12-12:** D-091 makes the source-archive storage-sampling bound independent of upstream write sizes by splitting large writes at 1 MiB before measuring allocation. The regression uses synthetic Linux data and does not establish guest execution.
- **2026-12-12:** D-095 replaces the ambiguous guest-permission boolean with separate technical-readiness and undetermined Apple image-use fields, and clarifies that image-use uncertainty does not gate independent engineering work.
- **2026-12-12:** D-096 adds `HOST_INTERRUPTED` to the run-outcome enum required by §14.2 and clarifies its precedence against an ambiguous guest job's `RESULT_UNKNOWN` outcome.
- **2026-12-12:** D-098 removes host-authorization investigation language as an implementation instruction; image-use status stays separate from technical feasibility, with any verified restriction scoped to actual macOS execution.
- **2026-12-12:** D-099 scans unfinished run journals before admitting a VM, stops only a process with a verified run-owned identity and QMP socket, and preserves interruption or unknown-job outcomes without redispatch.
- **2026-12-12:** D-101 removes inactive run-owned QMP/control sockets after recovery while preserving active or unsafe paths and recording unverified cleanup.
- **2026-12-12:** D-102 preserves valid uncommitted result files as separate evidence and recovers the run as interrupted without treating the uncommitted outcome as success.
- **2026-12-12:** D-103 retries Linux process command-line inspection across brief QEMU exec/exit transitions while retaining fail-closed identity checks.
- **2026-12-12:** D-104 snapshots live Linux QEMU descendants before recovery stop and blocks admission if the same process instances survive after the dedicated process group exits.
- **2026-12-12:** D-105 propagates the configured idle timeout to the supervisor and stops a ready VM when the bounded pre-job wait expires.
- **2026-12-12:** D-106 rejects new job requests before durable acceptance until `VALIDATION_READY`, while preserving idempotent replies for existing jobs.
- **2026-12-12:** D-107 adds a run-owned supervisor integration regression for idle timeout finalization and QEMU cleanup using synthetic readiness evidence.
- **2026-12-12:** D-108 records configured OS readiness and global job deadlines alongside their host-monotonic execution contexts.
- **2026-12-12:** D-109 makes `job cancel` wait for terminal job evidence and run finalization within the bounded shutdown wait.
- **2026-12-12:** D-110 lets bounded artifact collection continue after user job cancellation while preserving the global job deadline and supervisor shutdown cancellation.
- **2026-12-12:** D-111 records regression coverage that passes job cleanup failure to run finalization while retaining the observed guest outcome; full run-journal integration remains unqualified.
- **2026-12-15:** D-274 records the first Cloud run with Darwin 23.6 ARM64_VMAPPLE and core services executing without root-disk I/O errors, while keeping M2 acceptance open. It adds the missing per-run QCOW2 pre-EACS snapshot and accounts for its metadata before qualification boot. External-Mac execution remains outside the product requirements; account/SSH provisioning and native M3 execution remain to be completed inside Cloud.
- **2026-12-15:** D-275 records the EACS Data-volume boot's measured `/run` shard reserve failure and filters filesystems without 64 MiB beyond their persisted floor from initial overlay placement. The fix has passed host and pinned-QEMU checks; a fresh guest boot with the fix, Setup Assistant, SSH, and native M3 execution remain open inside Cloud.

- **2026-12-17:** D-292 records authenticated Cloud P0 macOS readiness and a real SDK-backed C build/run. The result closes M2 P0 but leaves Swift native-smoke v1/M3 open; an unrecognized generic VirtIO sidecar is excluded from the storage path.
- **2026-12-17:** D-293 records a Cloud-local `dscl` account/SSH bootstrap and a real guest-native Apple Clang/SDK C build/run. The fixed Swift profile remained open.
- **2026-12-17:** D-294 records matched Apple CLT 16.4/SDK 15.5 streaming in Cloud, a successful Clang 17 native ARM64 build/run, and the 527.49-second fixed Swift compile limit under TCG. A direct CLT `swiftc` path was added because the selective CLT tree has no `xcrun`; Swift M3 remains open, with no external-Mac prerequisite.
- **2026-12-17:** D-296 records a corrected fixed Swift native-smoke ARM64 compile and run inside the real Cloud macOS guest. Managed cache preparation, first-boot account/SSH integration, stable APFS first-run services, and a durable `VALIDATION_READY` transition remain open; the SPEC's 300/600-second readiness budgets are unchanged.
