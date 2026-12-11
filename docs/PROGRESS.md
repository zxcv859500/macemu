# Implementation progress

**Updated:** 2026-12-11 (Asia/Seoul)
**Active work item:** MV-006
**Status:** `in_progress`
**Gate:** M0 — inputs available; incomplete. Cloud provider status does not expose the physical host identity or an applicable Apple authorization, so license compliance and violation are both undetermined. Technical development continues independently. Current concrete constraints are a TSS TLS failure before Apple responds, a 4.58 GiB preflight shortfall at the prior clean free-space observation, and an unqualified post-restore bootstrap.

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

**Required gate:** M0. **Status:** in progress; external image-use status is unverified, the live TSS route is blocked by Cloud proxy TLS, and current storage does not meet the restore preflight.

**Resolved:** candidate QEMU/Ambrosia source archives and source dependencies are pinned; the independent M1 backend build is reproduced; Ambrosia's pinned README reports 14.6.1 (23G93) TCG boot support; `reims-restore` is source-inspected and its release binary is built from a pinned archive and Cargo lock; current host CPU, memory, device, network, and free-space observations are recorded.

**Still missing:** a verified host/permission basis for actual image use; a working live TSS path; a qualified EACS/Setup Assistant route and initial account; output tuple and digests; Remote Login/FileVault/SSH trust bootstrap; writable-growth bounds; and artifacts limits. Cloud status is connected with unrestricted networking enforced, but neither it nor the inspected DMI data exposes the physical Apple host identity, so compliance or violation cannot be determined. The live restore-input test opened the 14.6.1 OS/APFS path from conditional ranges and measured 10,233,856,000 allocated System bytes. The inspected OS and Cryptex1,SystemOS members do not begin with AEA1, so the key service is not a prerequisite for those paths. The TSS client tried five ticket requests; all failed before an Apple response with `UnknownIssuer` from the Cloud TLS proxy. No TLS check was weakened. No IPSW or image body was saved; the restore CLI stopped at space preflight before TSS or output creation, and no guest instructions ran.

**Latest environment recheck:** environment status is connected with `unrestricted` networking enforced and no host identity, hardware inventory, inbound portal, or external authorization details. The prior clean storage observation was 17,045,471,232 bytes free; the latest post-verification reading is 14,945,771,520 bytes. Earlier host limits were 4 CPU quota units (cpuset `0-4`) and 16 GiB memory; `/dev/kvm`, `/dev/dri`, and `/dev/udmabuf` remain absent. Details are in [M0 inputs and resources](m0-inputs.md), private run `m0-environment-and-bootstrap-inspection-2026-12-10-03`, and the latest private follow-up record.

**Storage and protocol result:** the tracked conditional-range patch passed Rust unit tests and read-only `inspect`. A live range-backed probe opened the restore OS/APFS container and reported 10,233,856,000 allocated System bytes; the selected copied images total 9,516,560,202 bytes and fixed overhead is 2,214,592,512 bytes. The resulting preflight minimum is 21,965,008,714 bytes, exceeding the previous clean free-space observation by 4,919,537,482 bytes (4.58 GiB). At the latest 14,945,771,520-byte free-space reading, the shortfall is 7,019,237,194 bytes (6.54 GiB). The release CLI itself stopped on this preflight before TSS or output creation; see the private integration log. Range reads avoid the 14.79 GB IPSW archive, but do not yet make this restore fit. The live TSS attempts failed before any Apple response because the pinned TLS verifier rejected the Cloud proxy certificate. A local Apple Silicon probe script is provided; it has not been run on macOS. See [M0 inputs](m0-inputs.md), [sources.lock.json](../sources.lock.json), and private evidence `../macemu-private/evidence/mv001-ranged-restore-probe-2026-12-11-01.md`.

**Automation boundary:** range inspection, restore preflight calculations, TSS requests, output hashing, QEMU changes, and protocol tests can run in software. This Cloud egress route cannot currently complete TSS without changing the client's Apple-root validation; the provided local script targets Apple Silicon for that external network check. The pinned Setup Assistant flow is interactive and its upstream README lists KVM, Vulkan, and `/dev/udmabuf`; the selected M1 build has no display device, and no unattended account or Remote Login path was found. This is independent of the unresolved host license facts.

**Next action:** continue emulator and restore-protocol work, and use the local Apple Silicon script to retry live TSS and range-backed image probes on a direct Apple-trusted network. Investigate bounded storage alternatives against the measured 21.97 GB preflight and preserve the current Cloud failure evidence. Separately qualify EACS recovery and a no-host-GPU path through Setup Assistant and account/SSH bootstrap. The actual restore and guest run remain separate from the current technical work until their environment and use conditions are established.

## MV-006 · QMP transport and process supervision — partial implementation

**Required gate:** M2. **Status:** in progress; the dependency is not met and no supervisor acceptance is claimed.

**Implemented:** [`internal/qmp`](../internal/qmp/client.go) provides QMP greeting/capability handshake, request-ID correlation, asynchronous event delivery, typed QMP command errors, context deadlines, cancellation-aware writes, and connection failure propagation. The bounded event queue fails closed on overflow instead of dropping lifecycle events silently. The implementation uses only the Go standard library; `go.mod` pins Go 1.26.5.

**Verification:** pinned image `golang:1.26.5-bookworm@sha256:0d327c83532d3cdeeeebab56ce85962bf09cb89545355b10207c7771b0c3713f`, linux/amd64, reported `go1.26.5`. `gofmt`, `go test -race ./internal/qmp`, `go vet ./internal/qmp`, and a static test-binary build succeeded. Unit tests cover greeting/capabilities, event delivery around a reply, fail-closed event-queue overflow, QMP errors, late replies after timeout, cancellation during a blocked write, immediate connection close after `quit`, and greeting deadlines. A separate optional integration run (`mv-006-qmp-qemu-process-2026-12-10-05`) launched the pinned QEMU 11.1.50/Ambrosia build in a pinned Python 3.12 runtime with the locked QEMU shared libraries. The QMP client completed capabilities, observed `query-status={status:"prelaunch",running:false}`, sent `quit`, received its reply, and observed QEMU exit 0.

**Acceptance boundary:** QMP transport unit tests use `net.Pipe`; the separate integration connects to real QEMU but starts it with blank pflash files and `-S`, before guest instructions. New supervisor tests use a local protocol shim, not a guest. The private status/stop socket is implemented as a library service, but there is no dedicated supervisor executable/launcher, journal integration, or Cloud process-lifetime qualification. Process adoption/restart, full monotonic phase deadlines, job API, guest-runner cancellation, result collection, and storage recovery are also missing. The journal supports durable recording and read-only recovery inspection, but is not wired to a run process or startup recovery. Serial capture is bounded and tested with the local protocol shim; QEMU chardev compatibility and actual QEMU serial output are not yet verified. macOS process-group behavior and real QEMU graceful shutdown remain unverified. This result is not M2 evidence.

### QEMU process controller — in progress

**Implemented:** [`internal/supervisor`](../internal/supervisor/qemu.go) starts one child in a dedicated process group, requires a private QMP socket directory, and creates exclusive mode-0600 stdout/stderr and QMP JSONL logs. Stdout/stderr share a 64 MiB default cap; QMP JSONL has a 64 MiB default cap and writes a final truncation record with discarded-record byte count. Both limits are configurable. The controller records the QMP greeting, commands, replies, and events, and provides a `query-status` probe. Optional serial output uses a Unix socket chardev in the private QMP directory and a mode-0600 file; the 64 MiB default cap is configurable, and excess bytes are drained and counted. `Stop` is idempotent after process exit and follows guest `system_powerdown`, QMP `quit` (5-second default), TERM (10-second default), then KILL (3-second default). Before TERM/KILL it checks that the child still has the expected PID-matching process group. It only marks a guest-shutdown signal when a QMP `SHUTDOWN` event contains both `guest=true` and `reason="guest-shutdown"`; QMP quit or an unconfirmed reason is not counted. A cancelled stop still runs bounded cleanup.

**Verification:** the full Go race suite and `go vet ./...` passed in the pinned Go 1.26.5 Linux/amd64 container. Supervisor tests launch a separate copy of the test binary as a local QMP protocol shim. They cover private process-group setup and log mode, status query, guest/host/unconfirmed shutdown reasons, idempotent stop, QMP quit, TERM/KILL escalation, cancelled-stop cleanup, bounded stdout/stderr, bounded QMP and serial logs with discarded-byte accounting, QEMU serial-client argument escaping, existing socket rejection, private socket-directory enforcement, and QMP startup-timeout cleanup. This checks process control only. The Apple Silicon script [`scripts/run-supervisor-probes-macos.sh`](../scripts/run-supervisor-probes-macos.sh) runs race tests and `go vet` on Darwin/arm64; it has not been run because this Cloud executor is Linux.

### Private management socket — partial implementation

[`internal/supervisor/control.go`](../internal/supervisor/control.go) transfers ownership of a QEMU process to a versioned Unix-socket status/stop service. The socket is mode 0600 under a private directory; requests are bounded, run-ID scoped, and limited to 16 concurrent connections. A client disconnect does not cancel a dispatched stop. Stop remains idempotent, and server shutdown attempts bounded process cleanup and reports unconfirmed exit. Linux tests cover status, a disconnected client, invalid operations/run IDs, oversized requests, repeated stop, and socket cleanup. This is an in-process service component: no dedicated `macemu-supervisor` executable or detached launcher exists, and the service has not been qualified across submitter exit or Cloud interruption. It is not yet connected to the lifecycle journal.

### Bounded serial capture — partial implementation

Optional serial output uses QEMU's Unix socket chardev client connected to a listener in the private QMP directory. The supervisor creates an exclusive mode-0600 log, stores at most the configured limit (64 MiB by default), drains additional bytes to avoid blocking QEMU, and records stored/discarded byte counts and truncation in `StopResult`. Linux tests use a local socket-writing helper, not QEMU or a guest. QEMU parser/runtime behavior and Darwin/arm64 qualification remain unverified.

### Lifecycle journal — partial implementation

[`internal/supervisor/journal.go`](../internal/supervisor/journal.go) creates exclusive mode-0600 per-run JSONL journals under mode-0700 directories, validates lifecycle transitions, and fsyncs each append. `Finish` writes `result.json` through a private temporary file, fsync, and atomic rename before appending a FINISHED record with the result digest. `ReadJournal` validates sequence, transitions, monotonic elapsed offsets, private file modes, final-result hash, missing/uncommitted results, and incomplete trailing records. It does not reopen a run for mutation, locate/adopt a QEMU process, or resume deadlines after an executor restart. Journal tests exercise full and blocked lifecycles, invalid transitions/IDs, atomic finalization, missing and uncommitted results, and truncated tails; these tests do not represent a VM run.
