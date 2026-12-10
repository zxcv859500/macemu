# Implementation progress

**Updated:** 2026-12-10 (Asia/Seoul)
**Active work item:** MV-001
**Status:** `in_progress`
**Gate:** M0 — inputs available; blocked on authorized host/service use, functional IPSW personalization, a qualified post-restore bootstrap, image tuple/digest, and storage bounds.

## MV-002 · Pinned QEMU/Ambrosia Linux build — accepted

**Scope:** build the pinned QEMU TCG/vmapple backend and Ambrosia firmware on Linux, then check machine initialization without host KVM or GPU devices. A build and machine initialization are distinct from guest boot.

**Prerequisites:** exact candidate QEMU and Ambrosia source commits were resolved. The unresolved M0 image tuple does not block the independent M1 build; M1 does not close M0 or permit a macOS execution claim.

**Source and toolchain identities:**

- QEMU `steelbrain/qemu-reims-vgpu`, commit `b95dc452f7087ec21c9bb3787518a81aee53e62a`, archive SHA-256 `336fe6c4c1146574be87f7291be00d20ee7b6527fe13fb6fcd0184caff432b06`, version `11.1.50`.
- Ambrosia `steelbrain/ambrosia`, commit `db6aa658fef8f20097d6a24fe85536bfecfc15d8`, archive SHA-256 `6d6a9ac732edb224451b195524f2551e1bad72d4495d6be601061767a53eb3c5`.
- QEMU's 15 gitlink commits were resolved against GitLab; three Meson wrap subprojects used by the build were separately pinned by exact commit and source tree hash. QEMU vendored Python wheels, three PyPI wheels, Cargo.lock, and the Ambrosia toolchain file are hashed in [sources.lock.json](../sources.lock.json).
- The pinned Ambrosia README reports macOS 14.6.1 (23G93) under TCG and says `csrutil status` was checked over SSH. This is labeled `reported`; it does not reproduce a guest boot in this Cloud environment.
- Ambrosia Rust compiler `1.99.1` (`58cf8f9c35b355199727627d07ae34a4e2846d67`), Cargo `1.99.1`, target `aarch64-unknown-none`, and components `clippy`, `llvm-tools`, `rustfmt`.
- Ambrosia build container: `rust:1.99.1-bookworm@sha256:4715c3ad743951a3cea90e8b432f2a17e0ef5f3f3c3abf75108879e783b396f0`, `linux/amd64`.
- QEMU build container: `python:3.12-slim-bookworm@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d`, `linux/amd64`, Python `3.12.16`. Debian package inventories and all exact package versions are in [sources.lock.json](../sources.lock.json).

**Environment:** Linux `x86_64`; cgroup CPU quota 4 CPUs, cpuset `0-4`, memory limit 16 GiB. The managed Docker service is rootless; the build container had `privileged=false`, no device mappings, and no `/dev/kvm`, `/dev/dri`, or `/dev/udmabuf`. The M1 build record measured 21,938,761,728 bytes free; a later M0 endpoint check measured 21,938,720,768 bytes. Neither observation bounds future guest-image use.

**Commands and results:**

- QEMU configure: `--target-list=aarch64-softmmu --enable-tcg --disable-kvm --disable-hvf --enable-slirp --enable-gnutls --disable-reims-vgpu --disable-gtk --disable-sdl --disable-spice --disable-opengl --disable-docs --python=/usr/local/bin/python3` (also `--prefix=/usr/local`).
- QEMU build: `ninja -j2` completed all 3,367 build targets. QEMU version is `11.1.50`; binary SHA-256 `0513684f23c3adb2926e3374b02e72e94b436b90ce4f05c67a98471e06ad8d08`, size 123,122,224 bytes.
- Build configuration reports TCG enabled; KVM, HVF, reims-vgpu, GTK, SDL, SPICE, OpenGL, and documentation build support disabled. Slirp `4.7.0` and GnuTLS `3.7.9` are enabled. `-accel help` lists `tcg` only; `-machine help` lists `vmapple`.
- Firmware: `make -C /private/unpacked/ambrosia image CARGO_FLAGS=--locked` succeeded. `target/ambrosia.bin` is 225,880 bytes, SHA-256 `247af2a0ee079325c749146f15f958973aa97620365ba9457c2aee8dda07a6ef`.
- Machine initialization probe used `-machine vmapple,uuid=1,graphics=off -accel tcg -m 1G -smp 1 -bios <Ambrosia firmware>`, two blank 1 MiB pflash files, `-display none`, and `-S`. QMP reported `status=prelaunch`, `running=false`, returned a PCI device graph with no display controller, accepted `quit`, and QEMU exited `0`. The CPU was held before guest instructions; the blank disks do not represent a macOS image.

**Evidence and run ID:** `m1-linux-2026-12-10-01`. Detailed logs, package inventories, the probe script, and output artifacts are outside the repository under `../macemu-private/evidence/`, `../macemu-private/build/`, and `../macemu-private/unpacked/`. Public identities and hashes are in [sources.lock.json](../sources.lock.json).

**Partial failures retained:**

- The Rust Bookworm image's system Python is `3.11`, below this QEMU revision's `3.12` minimum. The build used a separately digest-pinned Python 3.12 image and explicitly selected `/usr/local/bin/python3`.
- The first Python dependency download failed certificate validation until the Cloud proxy CA was mounted read-only and added to the container trust store. TLS verification remained enabled.
- The first QEMU configure stopped because Git was absent and Meson needed the pinned `keycodemapdb` wrap. Pinned Debian Git was installed and configure then completed.
- The first QMP client expected the paused state; QEMU correctly reported `prelaunch` under `-S`. The probe was corrected to verify `prelaunch` and `running=false`; the successful rerun confirms machine initialization only.

**Acceptance boundary:** M1 and MV-002 are accepted. No macOS image was imported; no guest instructions ran; no SSH, macOS OS/build identity, native compiler, file I/O, or GUI capability was tested. `execution_allowed` remains `false` until M0 is resolved.

The paused machine probe did not consume or boot a guest. It establishes the software TCG/vmapple process path only. The external 14.6.1 compatibility report in Ambrosia's README is recorded separately from this M1 reproduction.

## MV-001 · Resources, image supply, permissions, digests, bootstrap — in progress

**Required gate:** M0. **Status:** blocked on use authorization, Apple endpoint access, image provenance, and a complete resource estimate.

**Resolved:** candidate QEMU/Ambrosia source archives and source dependencies are pinned; the independent M1 backend build is reproduced; Ambrosia's pinned README reports 14.6.1 (23G93) TCG boot support; `reims-restore` is source-inspected and its release binary is built from a pinned archive and Cargo lock; current host CPU, memory, device, network, and free-space observations are recorded.

**Still missing:** confirmation that the Cloud host/service use satisfies Apple's Sonoma terms or separate written permission; functional TSS/key-service access; a qualified way to complete the restore flow's EACS/Setup Assistant and create the initial account; a generated restore output set (`disk.img`, `aux.img`, `aux.img.trimmed`, `machine-identifier.bin`, and `config.cpio`) with digests; Remote Login, FileVault and SSH trust bootstrap; actual restore allocation; copy/writable-growth bounds; artifact limits. The pinned repository has a source-inspected terminal viewer for a headless VM, but it depends on `reims-vgpu`; the selected M1 build disabled that device and has no display controller. A fresh isolated host probe reproduced CPU-only lavapipe enumeration and a primitive `VK_EXT_external_memory_host` import/fill/readback for both aligned heap memory and a `MAP_SHARED` memfd mapping without `/dev/dri`. It did not initialize `reims-vgpu`, import a QEMU memory region, render a frame, or test guest-memory sharing or a no-`/dev/udmabuf` guest path. The utility build and primitive Vulkan imports are reproduced; the no-Mac image restore and guest boot are not. A separate sparse-file probe reproduced 32 GiB logical sparse allocation on this overlay (0 bytes after truncate, 12,288 bytes after three 4 KiB writes). At pinned `reims-restore` commit `a096219de829868f33d649270a6c69d62907efa1`, the restore preflight requires `system + images + 2 GiB + 64 MiB` after the IPSW; with the 14,790,601,661-byte IPSW stored on this overlay, current free space leaves only 40,432,707 bytes for `system + images`. Those target values and the full restore peak remain unmeasured, so this does not qualify M0 storage.

**Latest environment recheck:** network status remains connected and `unrestricted` (`enforced`, observations current); the workspace has 17,045,712,896 bytes free (15.88 GiB), 4 CPU quota units (cpuset `0-4`), and a 16 GiB memory limit. `/dev/kvm`, `/dev/dri`, and `/dev/udmabuf` remain absent. Details are in [M0 inputs and resources](m0-inputs.md) and private run `m0-environment-and-bootstrap-inspection-2026-12-10-03`.

**Next action:** establish the authorized host/service route and secure enough storage for the actual preflight: the pinned restore needs the IPSW plus `system + images + 2 GiB + 64 MiB`, and this overlay leaves only 40,432,707 bytes for `system + images`. The sparse-file probe verifies holes, not the target restore's data extents. Determine whether `reims-vgpu` can use the source-inspected CPU Vulkan ICD and a supported memory-copy path to display and control Setup Assistant while preserving the no-host-GPU constraint, or identify a separate no-Mac bootstrap route. The heap and memfd probes test Vulkan imports, not QEMU's guest-memory region, the selected runtime's import path, or the CPU renderer. Earlier HEAD requests to the legal PDF and IPSW URL returned 200 while TSS and a placeholder key-service request returned 503/403; these were not functional protocol checks. Do not download or boot the image until the usage basis, functional personalization route, and storage bound are established.

## MV-006 · QMP transport layer — partial implementation

**Required gate:** M2. **Status:** in progress; the dependency is not met and no supervisor acceptance is claimed.

**Implemented:** [`internal/qmp`](../internal/qmp/client.go) provides QMP greeting/capability handshake, request-ID correlation, asynchronous event delivery, typed QMP command errors, context deadlines, cancellation-aware writes, and connection failure propagation. The bounded event queue fails closed on overflow instead of dropping lifecycle events silently. The implementation uses only the Go standard library; `go.mod` pins Go 1.26.5.

**Verification:** pinned image `golang:1.26.5-bookworm@sha256:0d327c83532d3cdeeeebab56ce85962bf09cb89545355b10207c7771b0c3713f`, linux/amd64, reported `go1.26.5`. `gofmt`, `go test -race ./internal/qmp`, `go vet ./internal/qmp`, and a static test-binary build succeeded. Unit tests cover greeting/capabilities, event delivery around a reply, fail-closed event-queue overflow, QMP errors, late replies after timeout, cancellation during a blocked write, immediate connection close after `quit`, and greeting deadlines. A separate optional integration run (`mv-006-qmp-qemu-process-2026-12-10-05`) launched the pinned QEMU 11.1.50/Ambrosia build in a pinned Python 3.12 runtime with the locked QEMU shared libraries. The QMP client completed capabilities, observed `query-status={status:"prelaunch",running:false}`, sent `quit`, received its reply, and observed QEMU exit 0.

**Acceptance boundary:** unit tests use `net.Pipe`; the separate integration connects to a real QEMU process but starts it with blank pflash files and `-S`, before guest instructions. It proves the client can handshake, query QEMU's held prelaunch state, and request process exit. No guest image or macOS boot is attempted. Run-owned process supervision, socket permissions/policy, lifecycle journal, monotonic phase deadlines, event-to-lifecycle handling, job cancellation, guest shutdown, cleanup, and recovery remain unimplemented or unverified. This result is not M2 evidence.
