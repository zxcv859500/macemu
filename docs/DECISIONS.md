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
- **Open evidence:** applicable host/use terms for actual image use; a live TSS ticket response; exact IPSW digest; resulting tuple and storage peak; headless completion of EACS/Setup Assistant and account/SSH bootstrap; actual TCG boot. The range-backed probe opened the 14.6.1 restore OS/APFS path and measured 10,233,856,000 allocated System bytes. The current minimum preflight is 21,965,008,714 bytes; the prior clean workspace observation is short by 4,919,537,482 bytes. The initial five live TSS requests failed TLS with `UnknownIssuer`; adding the explicitly mounted proxy CA completed TLS but the proxy returned HTTP 503 upstream failures for all five requests before Apple responded. The Cryptex1,SystemOS and restore OS members do not use AEA. See private evidence `../macemu-private/evidence/mv001-ranged-restore-probe-2026-12-11-01.md`.

## D-006 · Gate actual image use on verified use conditions

- **Date:** 2026-12-10
- **Status:** actual image-use/guest-execution gate unresolved; technical work proceeds
- **Decision:** keep actual macOS image materialization and guest execution separate from emulator, QEMU, IPSW-analysis, and restore-protocol development.
- **Reason:** Apple's official macOS Sonoma Software License Agreement is titled “For use on Apple-branded Systems.” Sections 2A, 2B(iii), and 2J address Apple-branded hardware; Section 3 describes a developer-service lease under specific conditions. Current Cloud status and inspected DMI data do not expose the physical host identity or applicable lease/authorization. This establishes neither compliance nor a violation. Per the user's direction, the unresolved host/use question does not block independent technical work.
- **Affected contracts:** SPEC §§3.3, 6, 19–20; R-001, R-005; M0/M2.
- **Open evidence:** physical host identity and any applicable ownership/control, Section 3 lease, or separate written authorization; user acceptance of applicable terms. The separate technical gates include TSS response, storage, and bootstrap.

## D-007 · Treat terminal Setup Assistant viewing as an unqualified bootstrap candidate

- **Date:** 2026-12-10
- **Status:** candidate only; current M0 blocker remains
- **Decision:** record the pinned `reims-vgpu` repository's `reims-ctl start --headless` plus `reims-ctl view` flow as a possible interactive way to complete Setup Assistant, but do not treat it as available in the selected backend.
- **Reason:** the source documents terminal-rendered guest display and keyboard/mouse/text input before Remote Login is enabled. The M1 build explicitly disabled `reims-vgpu`, initialized `vmapple` with `graphics=off`, and exposed no display controller in its QMP device graph. Separate rootless-container probes reproduced Mesa lavapipe enumeration and a primitive `VK_EXT_external_memory_host` import/fill/readback using aligned heap and `MAP_SHARED` memfd mappings without `/dev/dri`; they did not test the selected runtime, `reims-vgpu`, rendering, or QEMU guest memory.
- **Affected contracts:** SPEC §§2, 6, 7, 9, 19–20; M0/M2.
- **Open evidence:** a matching CPU-only QEMU/display configuration, `reims-vgpu` operation on lavapipe, guest memory-copy behavior without `/dev/udmabuf`, Setup Assistant interaction and account creation, Remote Login enablement, SSH server-key enrollment, and no-host-GPU qualification. The pinned source calls the runtime's host-pointer importer and has Linux dma-buf/copy fallbacks; its guest pages still use `/dev/udmabuf`, and its documented `pool_host_memory=1` configuration can fail on Linux without udmabuf. Neither source inspection nor a standalone Vulkan import of a generic memfd mapping is a boot or bootstrap result.

## D-008 · Keep the initial QMP client narrow and dependency-free

- **Date:** 2026-12-10
- **Status:** protocol unit implemented; QEMU process exchange reproduced; run lifecycle integration pending
- **Decision:** implement QMP greeting, capability handshake, request correlation, event delivery, errors, deadlines, and cancellation-aware writes in a standard-library Go package before adding process supervision.
- **Reason:** SPEC §4.2 proposes Go for the host CLI/supervisor to combine process control, timeouts, JSON, SSH, and QMP in one executable. The Go standard library supplies the QMP-side JSON, Unix sockets, contexts, and concurrency without third-party dependencies. A bounded event queue closes the transport on overflow so an unconsumed lifecycle event is never silently treated as absent. Unit tests can verify protocol handling without representing a Linux fake guest as M2 evidence.
- **Scope:** this package implements only the QMP transport. It does not implement the host CLI, full supervisor, or guest runner. SPEC §4.2's proposed Go guest runner remains unverified; M3 must confirm that a guest executable actually runs on macOS.
- **Affected contracts:** SPEC §§4, 8, 10, 14, 18–19; MV-006.
- **Open evidence:** process ownership and lifetime across CLI exit, socket permissions/policy, journal/recovery, monotonic deadlines, event-driven lifecycle, supervisor/job cancellation, clean guest shutdown, forced termination, cleanup, M2 dependency, and M3 guest-runner execution. The optional QEMU-process probe verifies QMP exchange and process exit only; it does not run guest instructions.

## D-009 · Evaluate a range-backed IPSW and QCOW2 EACS base

- **Date:** 2026-12-11
- **Status:** ranged IPSW source implemented; restore OS/APFS opened; storage preflight fails in current Cloud workspace
- **Decision:** evaluate reading the pinned Apple IPSW by conditional HTTP ranges and replacing `disk.pre-eacs`'s full raw disk copy with an immutable raw base plus disposable QCOW2 root overlays. Keep pflash raw unless its own path is qualified.
- **Reason:** the Apple CDN returned matching `If-Match`/ETag range responses at three offsets. A live Rust probe opened the 14.6.1 restore OS/APFS path without saving the IPSW or image body; the APFS System allocation is 10,233,856,000 bytes and copied images total 9,516,560,202 bytes. With fixed overhead, the preflight requires 21,965,008,714 free bytes, more than the previous clean observation by 4,919,537,482 bytes. QEMU 11.1.50 separately initialized a paused `vmapple` with raw pflash and a QCOW2 root overlay; a 4 KiB QEMU I/O probe left the raw backing unchanged.
- **Affected contracts:** SPEC §§3, 6, 7, 9, 19–20; R-001, R-002, R-005; MV-001, MV-003, MV-004, MV-006.
- **Evidence:** the tracked patch at `patches/reims-restore-conditional-range.patch` wires conditional ranges into the pinned restore/inspect source. It requires the pinned positive length and strong ETag, sends `If-Match` on every request, verifies returned ETag and `Content-Range`, uses a bounded 1 MiB block cache, and configures ureq to use the platform verifier without disabling TLS checks. A `--locked --release` build and read-only `inspect` identified macOS 14.6.1 (23G93); details and hashes are in `sources.lock.json` and the private run log.
- **Open evidence:** verify actual image-use conditions independently; obtain a TSS ticket response on a directly trusted network; find enough storage; qualify EACS rollback/reset with the exact firmware/device path; measure writable growth; finish Setup Assistant/bootstrap. The actual restore and guest boot have not run; no IPSW archive or restore tuple was saved, and the paused QEMU probe did not execute guest instructions or test EACS.

## D-010 · Separate license status from technical feasibility

- **Date:** 2026-12-11
- **Status:** active working rule per explicit user instruction
- **Decision:** continue emulator implementation, QEMU and virtual-hardware work, IPSW analysis, and restore-protocol testing while the actual macOS image-use question is unresolved. Report the Cloud host/use status as unknown unless provider evidence establishes it; do not infer a license violation from missing facts.
- **Reason:** the current Cloud environment status reports provider and network readiness but no physical hardware identity or Apple lease/authorization. This is not enough to establish compliance or noncompliance. Actual image materialization and guest execution remain separately unverified; their status does not suspend independent technical work.
- **Affected contracts:** SPEC §§3, 5–7, 19–20; MV-001 through MV-006.
- **Evidence:** live range-backed APFS opening, pinned TSS failure, license-source inspection, and current Cloud status are recorded in `../macemu-private/evidence/mv001-ranged-restore-probe-2026-12-11-01.md`.

## D-011 · Give each QEMU run an owned process group and control log

- **Date:** 2026-12-11
- **Status:** partial implementation; platform and run-lifecycle qualification pending
- **Decision:** the supervisor controller starts QEMU in a PID-matching process group, uses a private QMP socket directory and exclusive mode-0600 output logs, records structured QMP requests/replies/events, and escalates stop requests through guest powerdown, QMP quit, TERM, and KILL with bounded timeouts.
- **Reason:** the SPEC requires explicit process ownership, QMP/serial capture, bounded shutdown, and a clear distinction between a guest shutdown event and forced termination. Before signaling a process group, the controller checks that its PID is still the expected group leader. A QMP quit is recorded as forced and is not treated as a guest shutdown. Local protocol-shim tests check the controller's state decisions without claiming that a guest ran.
- **Affected contracts:** SPEC §§8, 10, 14; MV-006.
- **Open evidence:** serial bytes produced by a guest; Darwin/arm64 process-group behavior; actual graceful guest shutdown; Cloud supervisor lifetime; process adoption/recovery; phase-deadline policy; lifecycle/job integration; and M2 guest execution. Pinned QEMU 11.1.50 parsed the serial chardev arguments, connected to the private listener, reported `prelaunch`, and exited through forced QMP quit on Linux. The local Apple Silicon test script is `scripts/run-supervisor-probes-macos.sh`.

## D-012 · Journal lifecycle changes before exposing a run result

- **Date:** 2026-12-11
- **Status:** daemon lifecycle and control-stop integration reproduced on Linux; restart recovery pending
- **Decision:** write each run's lifecycle changes to an exclusive mode-0600 JSONL log under a private mode-0700 directory, fsync each record, and atomically rename the final result before committing a FINISHED record that includes its digest.
- **Reason:** the SPEC requires results and indexes to be atomically finalized and a durable journal to distinguish a crash during finalization. `ReadJournal` checks state sequence, legal transitions, monotonic elapsed offsets, file privacy, final-result hashes, missing/uncommitted results, and incomplete trailing records. `RunDaemon` writes PREFLIGHT and PREPARING after strict config validation, records BOOTING after QMP readiness, and routes successful control stops through STOPPING and FINISHED before replying. Supervisor shutdown without a completed control stop finalizes cancellation, startup timeout, or infrastructure failure after cleanup. A shared shutdown lock serializes those paths so concurrent cancellation cannot duplicate a control stop's terminal journal transition. These states establish host-side process control only; they do not claim guest or macOS readiness.
- **Affected contracts:** SPEC §§8, 10, 14; MV-006, MV-007.
- **Evidence:** the Linux race suite verified journal state through a local QMP-shim daemon, finalized infrastructure failure when QEMU exited before QMP readiness, and separately finalized startup cancellation and timeout as `CANCELLED` and `TIMED_OUT`. It also verified that successful control-stop completes the journal before replying and leaves the socket available for repeated idempotent stop. A race-instrumented control-stop-versus-cancellation test passed three repeated runs and confirmed one complete terminal result. The built `cmd/macemu-supervisor` ran pinned QEMU 11.1.50 and likewise finalized `CANCELLED` before returning the control-stop response, recording forced QMP quit and `guest_shutdown=false`. QEMU used blank pflash, `-S`, and `-nic none`; no guest instructions ran. Commands, hashes, and private logs are recorded in `sources.lock.json`, `../macemu-private/evidence/mv006-daemon-journal-2026-12-11-01.md`, and `../macemu-private/evidence/mv006-control-stop-race-2026-12-11-01.md`.
- **Open evidence:** verify restart-time process ownership and interruption handling; preserve deadlines through recovery; and qualify the real Cloud executor lifecycle. No process adoption or Cloud interruption recovery is implemented.

## D-013 · Bound serial capture through a private Unix socket

- **Date:** 2026-12-11
- **Status:** bounded capture implemented; QEMU and Darwin qualification pending
- **Decision:** route optional QEMU serial output through a Unix socket chardev to a supervisor-owned listener and cap the private serial log at 64 MiB by default. Continue draining and count bytes after the cap so a full evidence file does not block the VM.
- **Reason:** QEMU's direct `file:` serial backend has no size bound. The Unix socket reader lets the supervisor enforce the limit while separating serial bytes from QEMU diagnostics. The listener lives beside QMP in the run-private directory; the file and socket use restrictive permissions.
- **Affected contracts:** SPEC §§8, 9, 14, 16; R-006; MV-006.
- **Evidence:** Linux race tests use a local Unix-socket protocol helper and verify a 128-byte test limit, 1,920 discarded bytes, private file/socket modes and socket cleanup, and escaped QEMU client arguments. Test results and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-bounded-serial-2026-12-11-01.md`.
- **Open evidence:** verify serial bytes produced by a guest and run the process-group test on Darwin/arm64. Pinned QEMU option parsing and chardev socket connection passed with a paused no-guest machine; no guest ran.


## D-014 · Keep run management behind a private versioned socket

- **Date:** 2026-12-11
- **Status:** status/stop service, idempotent stop-to-journal finalization, and standalone executable implemented; Cloud lifetime qualification pending
- **Decision:** expose run-scoped `status` and idempotent `stop` requests over a Unix socket in a private directory. The service owns the QEMU `Process`; client disconnects do not cancel it, and service shutdown attempts bounded QEMU cleanup.
- **Reason:** the SPEC requires management to reconnect by run ID after a client disconnect, separate operation success from run/process state, and avoid broad process-name signaling. A local socket with a private directory and mode-0600 socket limits access to the run's OS user. Versioned bounded JSON requests provide a stable adapter surface for a later CLI.
- **Affected contracts:** SPEC §§8, 10, 14; R-006; MV-006, MV-007.
- **Evidence:** Linux race tests cover QMP status, run identity and protocol version, invalid operation and oversized-request rejection, client disconnect, repeated stop, private socket permissions, and owned-process cleanup. The daemon finalizes the journal before a successful stop response and keeps the socket available for idempotent requests. A race-instrumented control-stop-versus-cancellation test passed three repeated runs. The same stop-to-journal behavior passed with pinned QEMU through the built executable. Exact source hashes and test commands are in `sources.lock.json`; details are in `../macemu-private/evidence/mv006-control-socket-2026-12-11-01.md`, `../macemu-private/evidence/mv006-control-stop-journal-2026-12-11-01.md`, and `../macemu-private/evidence/mv006-control-stop-race-2026-12-11-01.md`.
- **Open evidence:** qualify process lifetime across Cloud interruption. The Linux caller-exit test uses a local QMP shim; it is not Cloud interruption or guest evidence.

## D-015 · Restrict the QEMU child environment

- **Date:** 2026-12-11
- **Status:** environment allowlist implemented; pinned-QEMU Linux runtime compatibility reproduced; Darwin runtime qualification pending
- **Decision:** do not inherit the supervisor's environment wholesale. Use a fixed system `PATH`, pass only non-secret locale/timezone values from the host, set `HOME` and temporary paths inside the private run directory, and allow explicit overrides only for reviewed locale and dynamic-library path names. Require an absolute QEMU executable and keep its working directory inside the private run directory.
- **User-visible behavior and invariants:** QEMU receives no inherited `OPENAI_API_KEY`, GitHub/Cloud token, `SSH_AUTH_SOCK`, host `HOME`, or host `TMPDIR`. Explicit `Config.Env` entries outside the allowlist are rejected before process creation. Dynamic library paths remain available through explicit configuration for the pinned runtime.
- **Threat model:** a malicious guest may exploit QEMU or inspect its process environment. This change removes ambient credential/agent variables and host-home defaults from that child. It does not prevent a QEMU compromise from reading other files accessible to the same host user, and it does not establish a complete sandbox.
- **Performance impact:** environment construction adds negligible startup work and no runtime data-path cost.
- **Regression risk:** QEMU builds may need a dynamic-library variable or other runtime setting absent from the initial allowlist. Linux QEMU 11.1.50 started and answered QMP without explicit library-path overrides in the locked runtime image. Darwin may have different `DYLD_LIBRARY_PATH` needs. Add only source-reviewed, non-secret names with evidence; do not restore wholesale inheritance.
- **Affected contracts:** SPEC §§9.3, 15.1, 18; R-002, R-006; MV-006.
- **Evidence:** unit tests set sentinel API/GitHub/Cloud tokens and `SSH_AUTH_SOCK`, verify exclusion and private `HOME`/`TMP`/cwd, and reject unreviewed variables and external working directories. The pinned QEMU/firmware hashes then matched their lock entries and the built supervisor launched QEMU in a no-network, cap-dropped Linux container. `/proc` confirmed the actual QEMU child lacked the sentinels and host `HOME`/`TMPDIR`, with private `HOME`/`TMPDIR`/cwd. QMP status and forced QMP quit succeeded; no guest instructions ran. Exact runtime package versions, commands, source hashes, and evidence are recorded in `sources.lock.json` and `../macemu-private/evidence/mv006-pinned-qemu-supervisor-2026-12-11-03.log`.
- **Open evidence:** execute the same qualification on Darwin/arm64, inspect runtime-library requirements there, and retain the exclusion tests. Linux does not establish a full sandbox or guest-level behavior.

## D-016 · Run QEMU under a detached, run-owned supervisor

- **Date:** 2026-12-11
- **Status:** standalone executable, daemon journal integration, local caller-exit test, and pinned-QEMU Linux no-guest runtime test implemented; Cloud and Darwin qualification pending
- **Decision:** serialize one run's inputs to a bounded, strict JSON config created exclusively with mode 0600 inside the mode-0700 run directory. `macemu-supervisor` reads that config, starts QEMU, owns the private status/stop socket, and stays alive until signaled or the control service ends. Each configured QEMU phase timeout is capped at ten minutes, and daemon shutdown waits for the sum of configured stop/escalation windows plus a margin. `Launch` starts the executable in a new OS session with private standard streams and a run-private environment, and reports its PID only after a run-ID-scoped status request receives a successful QMP status response. Treat that response as supervisor/QMP availability, never as guest readiness. On startup failure, signal only the daemon PID and wait within a bound; if exit is unconfirmed, report it and do not kill the owner because its QEMU child could be orphaned.
- **User-visible behavior and invariants:** caller cancellation after successful `Launch` does not cancel the VM. The returned PID identifies only the supervisor. Status and stop remain available over the run socket; stop is idempotent. Startup success proves QMP connectivity and `query-status`, not an executed guest instruction, booted macOS, or validation readiness. If QEMU remains alive after forced cleanup, the supervisor keeps ownership until the child exits; during this exceptional wait, its control socket has already closed.
- **Threat model:** config, logs, sockets, QEMU, and supervisor are scoped to the same private run directory and OS user. The config parser rejects unknown fields, trailing JSON, symlinks, broad file permissions, non-absolute executables, external output paths, and conflicting run paths. The launcher does not inherit the submitter's complete environment or terminal descriptors. This reduces cross-run and ambient-credential exposure; it does not sandbox a compromised QEMU/supervisor from other files accessible to that OS user, protect against the same user modifying its own run files, or establish Cloud executor survival guarantees.
- **Performance impact:** one additional process start and a bounded number of local Unix-socket status probes occur before `Launch` returns. There is no added VM data-path work.
- **Regression risk:** `setsid`/signal behavior may differ on Darwin, startup/cleanup bounds may need adjustment after guest and Darwin measurements, and an unkillable QEMU can keep its supervisor waiting indefinitely after the control socket closes. KILLing that daemon would risk orphaning QEMU, so the current failure mode retains the owner and reports an unconfirmed exit to the launcher. Linux pinned-QEMU testing covered the built CLI but stayed paused with blank flash; it does not qualify guest behavior or Cloud job interruption handling.
- **Affected contracts:** SPEC §§8, 9, 10, 14, 18; R-002, R-006; MV-006, MV-007.
- **Evidence:** Linux integration verifies the launching caller exits while the supervisor remains reachable, QMP status succeeds, repeated stop returns the same result, SIGTERM removes the socket after cleanup, and daemon lifecycle results finalize atomically before a successful stop response. A no-network test launched the built CLI with pinned QEMU, confirmed QMP `prelaunch`, private process environment, serial-socket connection, active and terminal journal states, then observed forced QMP quit and process exit. Pinned Docker race/vet/build checks and Darwin/arm64 cross-builds pass. Full commands, source hashes, and boundaries are recorded in `sources.lock.json`, `../macemu-private/evidence/mv006-standalone-supervisor-2026-12-11-01.md`, `../macemu-private/evidence/mv006-pinned-qemu-supervisor-2026-12-11-01.md`, `../macemu-private/evidence/mv006-daemon-journal-2026-12-11-01.md`, and `../macemu-private/evidence/mv006-control-stop-journal-2026-12-11-01.md`, and `../macemu-private/evidence/mv006-control-stop-race-2026-12-11-01.md`.
- **Open evidence:** qualify Cloud executor interruption and Darwin runtime behavior; implement recovery/adoption. Guest boot, macOS readiness, and M2 evidence remain separate and unproven.

## D-017 · Validate image tuples through a strict versioned manifest

- **Date:** 2026-12-11
- **Status:** schema, private create-only storage, file-integrity checks, synthetic restore-output importer, and pinned aux adapter implemented; actual output provenance and tuple qualification pending
- **Decision:** implement the SPEC v1 manifest in `internal/imagemanifest`. Require every schema field, reject unknown and duplicate JSON keys, use a decimal string for ECID, constrain paths beneath the image directory, record aux source/normalized digests and normalization metadata, and verify root/aux SHA-256 values before tuple use. A separate gate requires status `qualified` and an explicit compatible backend ID.
- **Reason:** manifests must not lose uint64 ECID precision, select files through traversal/symlink escapes, silently accept schema drift, or equate parseable metadata with a qualified boot image. Create-only private storage prevents the API from replacing an existing image ID. Hash checks establish file identity only; guest boot and backend qualification remain separate evidence.
- **Affected contracts:** SPEC §§6.1–6.5, 16; MV-001, MV-003.
- **Evidence:** the SPEC example round-trips. Race-instrumented tests cover required/unknown/duplicate fields, null objects, unsafe paths, credential-bearing source URIs, uint64 ECID bounds, aux normalization metadata, create-only private storage, root/aux hashes, escaping symlinks, cancellation, and backend/status gating. Commands, source hashes, and failed-then-corrected null-object validation logs are in `sources.lock.json` and `../macemu-private/evidence/mv003-image-manifest-2026-12-11-01.md`.
- **Open evidence:** apply the importer to actual restore output; establish the IPSW digest-to-output relationship, source provenance and applicable use conditions; verify a real root/aux/ECID tuple; complete bootstrap and M2. Synthetic fixtures are not image or guest evidence.

## D-018 · Normalize only the pinned restore aux layout

- **Date:** 2026-12-11
- **Status:** strict adapter implemented and reproduced against a synthetic fixture; actual restore payload unavailable
- **Decision:** support the 16 KiB VZ wrapper plus 32 MiB aux payload produced by `reims-restore` commit `a096219de829868f33d649270a6c69d62907efa1`, and an already-normalized 32 MiB payload. Validate exact wrapper markers when present, fresh-restore CHRP bank positions/generations/checksums/partition layout and required keys, and the EAN aptk entry and CRCs. Require all unassigned ranges to be zero. Stream the payload without modifying the source, recording source and normalized digests; detect a source change between validation and copy. Validated normalized input is copied unchanged and reports zero removed header bytes. Do not infer a header offset from file size or strip unknown formats.
- **Reason:** Ambrosia's launcher removes the first 16 KiB from `aux.img`, but its path-based behavior alone does not establish that an arbitrary aux file has that wrapper or a valid NVRAM layout. The locked restore adapter documents and implements specific header and storage bytes, so normalization can be guarded by those structure and checksum invariants.
- **Affected contracts:** SPEC §§6.1–6.3, 16; MV-001, MV-003.
- **Evidence:** `internal/auxnormalize` validates synthetic restore-shaped inputs and rejects malformed VZ/CHRP/EAN headers, checksums, offsets, missing keys, divergent banks, nonzero reserved regions, source mutation, cancellation, and output errors. Pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. Exact upstream source paths/hash, implementation hashes, commands, and failed test attempts are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv003-aux-normalizer-2026-12-11-01.md`.
- **Open evidence:** obtain an actual authorized restore output and run the adapter against it; compare its measured source and normalized digests with the import manifest; qualify the root/aux/ECID tuple and guest separately. Synthetic fixture agreement does not show that Apple restore output conforms or boots.

## D-019 · Read ECID from the pinned binary machine identifier

- **Date:** 2026-12-11
- **Status:** strict one-key binary plist reader implemented; actual restore file unavailable
- **Decision:** parse only the binary plist `{ECID: uint64}` emitted by the pinned `reims-restore` pipeline. Require one `ECID` dictionary entry with an unsigned value, validate trailer/table/object bounds and references, and return decimal text without float conversion or precision loss. Do not accept an arbitrary caller ECID as provenance.
- **Reason:** SPEC §6.3 binds ECID to the matched root/aux source. The restore output writes a binary `machine-identifier.bin`; the importer needs a bounded way to read that exact metadata and preserve the complete uint64 range.
- **Affected contracts:** SPEC §§6.2–6.3, 16; MV-003.
- **Evidence:** tests cover 1/2/4/8/16-byte integer encodings, Python `plistlib` standard binary fixtures (including `uint64` maximum), malformed trailer/object/reference/key/value cases, and the manifest package. Full pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. Source and implementation hashes, commands, and failed-then-corrected test logs are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv003-machine-identifier-2026-12-11-01.md`.
- **Open evidence:** compare against a `machine-identifier.bin` actually emitted by the pinned Rust plist writer; integrate it with real restore outputs and source digest; qualify the matched tuple and guest separately. Standard plist fixtures do not prove the actual importer or boot.

## D-020 · Import restore output into an unverified immutable tuple

- **Date:** 2026-12-11
- **Status:** importer implemented and validated with synthetic restore-shaped fixtures; actual output unavailable
- **Decision:** `ImportRestoreOutput` accepts only fixed regular files in a private restore directory, copies the root disk sparsely while hashing it, preserves the original aux image read-only, writes a separately validated normalized aux image, extracts and retains the binary-plist ECID, and writes an unverified manifest last into a create-only private image directory. Partial image directories are removed on error. The source digest remains null because the importer cannot establish that a particular IPSW digest produced the output files. Unknown aux sizes/layouts return the stable `IMAGE_FORMAT_AMBIGUOUS` classification. Already-normalized aux input is validated and copied unchanged.
- **Reason:** connect the existing metadata, ECID, and normalization validators to restore file outputs without overstating image provenance or qualification. Sparse copying bounds allocated storage while preserving the root's logical bytes; manifest-last publication keeps incomplete tuples out of the image store.
- **Affected contracts:** SPEC §§6.1–6.5, 16; MV-001, MV-003.
- **Verification:** race tests cover sparse fixture allocation and hashes, original/normalized aux outputs, uint64 ECID, read-only payload modes, already-normalized idempotency, ambiguous input classification, existing-ID refusal, and failure cleanup. Full pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. Run logs and implementation hashes are recorded in `sources.lock.json` and `../macemu-private/evidence/mv003-image-importer-2026-12-11-01.md`.
- **Open evidence:** apply to actual restore outputs; prove source IPSW digest linkage, compare against the pinned Rust plist writer's real output, establish use conditions, and qualify the complete tuple and guest. Synthetic output import is not M2 evidence.

## D-021 · Lock native-smoke v1 source and readiness assertions

- **Date:** 2026-12-11
- **Status:** fixed source, command builder, and evaluator implemented; Swift compilation and guest execution not yet reproduced
- **Decision:** check in one Swift source file for native-smoke v1 and lock its SHA-256, ARM64/macOS deployment target, and exact success token. The program must exclusively create, write, sync, read, verify, and remove a file in its run-owned directory before it emits that token. The evaluator requires recorded compiler/SDK and guest identity, the exact source digest and target, an ARM64 executable digest, normal zero exits, exact stdout, and empty stderr. It accepts no user-defined expressions. A local Apple Silicon script compiles and runs the same source.
- **Reason:** meet SPEC §12.1's versioned fixed-program contract while keeping missing capabilities and failed assertions visible instead of granting readiness from an arbitrary zero exit.
- **Affected contracts:** SPEC §§8.2, 12.1–12.2, 13; MV-005.
- **Verification:** race tests check source immutability/digest, fixed commands, and all thirteen assertions, including signal exit, wrong target/architecture, source mismatch, nonzero status, output drift, and stderr. The full Go race suite, vet, Linux build, Darwin/arm64 cross-build, and local-probe shell syntax check passed. Source hashes and logs are in `sources.lock.json` and `../macemu-private/evidence/mv005-native-smoke-2026-12-11-01.md`.
- **Open evidence:** run the local script on Apple Silicon and compile/execute the profile inside an actual macOS guest; collect real compiler, SDK, guest build, binary, stdout/stderr, and file-I/O evidence. Current Linux Cloud lacks `swiftc`; no native-readiness or M3 claim is made.

## D-022 · Canonicalize strict V1 job requests before dispatch

- **Date:** 2026-12-11
- **Status:** bounded strict parser and deterministic request identity implemented; archive validation, guest execution, and result collection pending
- **Decision:** accept only the versioned V1 `native-cli` job request shape. Reject duplicate, unknown, missing, or null fields and enforce fixed limits for command count, arguments, environment, secret references, timeouts, artifact paths, archive bytes, and artifact sizes. Require a SHA-256 source digest in the request and compute a separate dedup identity from canonical JSON with a versioned domain separator. Resolve only secret-reference names before dispatch; secret values do not enter the request model or identity.
- **Reason:** reject malformed or over-budget work before it reaches a guest, and give equivalent JSON encodings one stable identity for deduplication while keeping credential values out of logs and request records.
- **Affected contracts:** SPEC §§8–10, 12–13; MV-007.
- **Verification:** tests cover field-order/whitespace/map-order normalization, digest hex case, duplicate and unknown keys, null/missing fields, unsafe paths, NUL values, invalid environment keys, timeout/size bounds, duplicate references/artifacts, unsupported profiles, archive size, secret-reference resolution, and oversized request bodies. Pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. Commands, hashes, and logs are recorded in `sources.lock.json` and `../macemu-private/evidence/mv007-job-spec-2026-12-11-01.md`.
- **Open evidence:** guest source transfer and dispatch, connecting the one-job store and command sequencer to an authenticated runner, artifact collection/tamper verification, and final JSON results remain open. The later archive-hash/extraction work is recorded separately in D-023. Parser and dedup identity checks do not demonstrate guest execution or a complete MV-007 job lifecycle.

## D-023 · Verify and safely extract bounded job source archives

- **Date:** 2026-12-11
- **Status:** tar/gzip-tar hash verification and private extraction implemented; guest transfer and dynamic storage preflight pending
- **Decision:** open the request archive only beneath a private source root, verify its raw-byte SHA-256 and exact byte count, and extract tar or one gzip-compressed tar member into a new create-only private directory. Enforce a 4 GiB compressed archive cap, 8 GiB expanded-stream cap, and 100,000-entry cap. Use rooted filesystem operations; accept directories, regular files, lexically confined symlinks, and hardlinks to regular entries in the same archive. Apply executable permission only to the owner, ignore archive ownership and other permission bits, reject special files and path/link conflicts, and remove partial output on any error.
- **Reason:** bind source bytes to the request digest and prevent archive metadata from escaping the run-owned directory, overwriting existing content, creating device nodes, or exceeding fixed extraction bounds.
- **Affected contracts:** SPEC §§5.3, 6.2, 11.2–11.3; MV-007.
- **Verification:** race tests cover raw and gzip-tar imports, exact digest success/failure, expansion/archive/entry bounds, absolute/traversal paths, symlink escape and ancestor conflicts, hardlink source constraints, special types, destination preservation, private modes, cancellation, and cleanup. Full pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. Commands, source hashes, and logs are recorded in `sources.lock.json` and `../macemu-private/evidence/mv007-source-archive-2026-12-11-01.md`.
- **Open evidence:** measure workspace free-space requirements before materializing extracted data and transfer only validated source files to the guest. The one-job store exists separately in D-024 but is not wired into the supervisor. The host-monotonic command sequencer exists separately in D-026 but has no authenticated guest runner. Artifact collection and final JSON results remain open. No guest transfer or execution was performed.

## D-024 · Durably accept at most one job per run

- **Date:** 2026-12-11
- **Status:** private run-scoped store, process ownership lock, canonical request deduplication, start intent, nonce acknowledgment, and terminal result persistence implemented; supervisor/guest integration pending
- **Decision:** keep a single job record per run under a mode-0700 run directory. Hold a mode-0600 advisory file lock for the store lifetime. Persist canonical spec bytes, digest, generated job ID, and a cryptographically random 256-bit nonce before accepting. Same `(run_id, request_id, digest)` retries return the original record; same request ID with a different digest is a conflict; any second request ID is rejected. Fsync a `dispatching` start-intent state and its directory before returning the dispatch ticket. Require matching job ID and nonce for acknowledgment/completion. Persist bounded canonical JSON results with a digest, or `RESULT_UNKNOWN`; after reopening, `dispatching` and `running` states cannot be dispatched again automatically.
- **Reason:** prevent duplicate guest executions after retries or lost client responses, establish the durable intent before crossing the guest boundary, and preserve uncertainty when the supervisor cannot recover the original execution state.
- **Affected contracts:** SPEC §§8.2, 10.1, 11.2, 13.1; MV-007.
- **Verification:** race tests cover concurrent duplicate submissions, second-store lock conflict, one-job-per-run rejection, canonical retry identity, conflicting specs, durable dispatch intent, nonce validation, idempotent result replay, reopening after dispatch, unknown recovery, and corrupt/tampered records. Full pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. Commands and hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-job-store-2026-12-11-01.md`.
- **Open evidence:** connect the store to the run supervisor and authenticated guest runner, query the guest by job ID/nonce after restart before deciding completion, persist command records and reconcile them with the separately implemented D-026 sequencer, integrate the artifact collector from D-025, produce the full SPEC result schema, and run it on an actual macOS guest. The store itself does not dispatch or execute commands.

## D-025 · Preserve artifact evidence and verify collected bytes

- **Date:** 2026-12-11
- **Status:** evidence validator, bounded per-file collector, SHA-256/size verification, and private output storage implemented; authenticated guest transport pending
- **Decision:** require a guest observation for every declared artifact. Distinguish `present`, confirmed `missing`, and `unknown`; a required confirmed absence produces a `REQUIRED_ARTIFACT_MISSING` guest-contract failure, optional absence/unavailability is a warning, and unknown inspection or required transfer failure is infrastructure. For present files, stream to a new private result directory and compare exact byte count and SHA-256 against guest evidence before publishing each file. Enforce the declared aggregate artifact budget, reject symlink paths and file/directory prefix conflicts, and retain verified artifacts when another item fails.
- **Reason:** a guest-confirmed absence is a test result, while failed inspection, transfer, or integrity checks cannot establish that the guest omitted the file. Keeping those states separate prevents collection failures from being reported as test failures.
- **Affected contracts:** SPEC §§11.2, 13.1–13.2; MV-007.
- **Verification:** race tests cover verified regular files, private destination modes, required and optional missing states, unknown/omitted evidence, guest-present but untransferable files, digest tampering after guest observation, symlink rejection, size limits, conflicting paths, and preservation of an existing destination. Full pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. Commands and hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-artifacts-2026-12-11-01.md`.
- **Open evidence:** add an authenticated guest-side inspector/transport, connect stdout/stderr logs and command results to artifact records, finalize the full V1 result schema and cleanup outcome, and run against an actual macOS guest. The local filesystem adapter is a test surface, not guest transfer evidence.

## D-026 · Sequence guest commands under bounded host deadlines

- **Date:** 2026-12-11
- **Status:** host-side sequencer and bounded log capture implemented and reproduced with an injected test runner; guest transport pending
- **Decision:** submit commands sequentially as explicit argv vectors through a `GuestCommandRunner` interface with the canonical job ticket, working directory, environment, and secret-reference names. Use one host-monotonic job deadline and per-command deadlines. Stop after the first observed failure or interruption, preserve subsequent commands as `not_started`, and keep guest exit/signal evidence distinct from transport/protocol uncertainty. Capture a prefix of stdout/stderr to private files under a combined 64 MiB default output cap; hash exactly the stored bytes and count discarded bytes.
- **Reason:** implement SPEC §§11.2, 13.1, 13.2, and 7.4's bounded job-output contract while keeping deadlines host-controlled and ensuring transport loss cannot be fabricated into a normal guest exit.
- **Affected contracts:** SPEC §§7.4, 8.2, 11.2, 13.1–13.2; MV-007.
- **Verification:** tests cover ordered argv requests and identity, output cap/truncation and stored-byte hashes, early nonzero exit, signal termination, unknown transport completion, preservation of a known guest failure alongside a transport error, malformed runner observations, job/command deadlines, timeout/cancellation precedence over context errors, unresolved secrets, ticket mismatch, cancellation before start, and output collision. Full pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. Commands, implementation hashes, and logs are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-command-sequencer-2026-12-11-01.md`.
- **Open evidence:** the fake runner validates only the host coordinator. Wire an authenticated SSH/guest agent transport and separate secret channel, connect dispatch to `Store`/`RunDaemon`/CLI, durably persist live/final command records, integrate output with artifact collection and the full result/cleanup precedence, then run the contracts inside actual macOS. No guest command was executed.

## D-027 · Apply job outcome precedence without losing guest evidence

- **Date:** 2026-12-11
- **Status:** pure job-level outcome resolver implemented and reproduced with constructed host-side evidence; persistent result integration pending
- **Decision:** assess blocking reason, job/phase interruption, guest command completion, required/optional assertions, artifact collection evidence, and cleanup reason codes as separate inputs. Preserve guest outcome, exit/signal, secondary infrastructure reasons, and warnings. Follow SPEC §13.1: `BLOCKED` for unmet pre-execution prerequisites; retain timeout/cancellation as primary; `RESULT_UNKNOWN` when guest completion is unknown; use `INFRASTRUCTURE_ERROR` for known-completion collection/cleanup failures; otherwise report required guest failures as `FAILED` and report `PASSED` only when commands and mandatory evidence pass. Validate collection records against the declared artifact set so missing or foreign records cannot be mistaken for guest failure.
- **Reason:** command execution, artifact transfer, and cleanup can fail independently. One precedence function prevents a missing log from becoming a guest test failure, a transport loss from becoming exit 0, or a cleanup failure from erasing an already observed guest result.
- **Affected contracts:** SPEC §§10.2, 11.2, 13.1–13.3, 14; MV-007.
- **Verification:** tests cover every outcome family, unknown-completion precedence, interruption reason retention, cleanup failures with observed guest pass/fail, required versus optional artifact/assertion evidence, incomplete/malformed collection records, and invalid evidence shapes. Full pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. Commands, implementation hashes, and logs are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-outcome-resolver-2026-12-11-01.md`.
- **Open evidence:** connect the resolver to authenticated guest command and artifact adapters, persist command/assertion/collection/cleanup records through the job store and run journal, complete the SPEC versioned result schema, verify CLI exit mapping, and exercise it on actual macOS. Host-constructed tests are not guest or M2 evidence.

## D-028 · Persist a versioned job result and uncertain completion evidence

- **Date:** 2026-12-11
- **Status:** deterministic job-level result builder and durable `Store` integration implemented and reproduced with constructed host-side evidence; run-level aggregation and guest integration pending
- **Decision:** serialize outcome-resolver evidence into schema-version-1 job JSON bound to the dispatch ticket and canonical job-spec digest. Include profile/source identity, host UTC timestamps and monotonic duration, command timeouts/results/output accounting, assertions, collection evidence, cleanup reasons, and secondary infrastructure warnings. Persist known outcomes through the store's bounded canonical completion path. Persist `RESULT_UNKNOWN` together with its JSON and SHA-256 while preserving its non-redispatch state; a later matching acknowledgment clears that unresolved snapshot, and a later known completion replaces it. Do not finalize a dispatched job as `BLOCKED`.
- **Reason:** the outcome resolver and durable one-job store previously had separate contracts. Persisting the same versioned evidence that was assessed makes completion auditable and preserves uncertainty through restart without treating a retry as another execution.
- **Affected contracts:** SPEC §§8.2, 11.2, 13.1–13.4; MV-007.
- **Verification:** tests cover deterministic result encoding, required identity/outcome/timing/command/assertion/collection fields, JSON null values, timestamp ordering, output accounting, canonical durable completion, idempotent completion, unknown-result reopen and digest validation, late acknowledgment and known-result reconciliation, blocked-state protection, and ticket/spec identity rejection. Full pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. Commands, source hashes, test log, and evidence are recorded in `sources.lock.json` and `../macemu-private/evidence/mv007-job-result-2026-12-11-01.md`.
- **Open evidence:** this is a nested job-level result, not the full SPEC run-level result. Aggregate host/backend/image/guest/capability/phase-deadline/shutdown evidence; connect `RunDaemon`, the CLI, guest transport, artifact adapter, and cleanup; verify exit mapping and atomic final `result.json`; then run on actual macOS and native Apple Silicon. No guest command or macOS runtime was exercised.

## D-029 · Persist a SPEC-shaped run-level result

- **Date:** 2026-12-11
- **Status:** schema-version-1 run result and journal validation implemented and reproduced with host-side supervisor tests; orchestration and guest evidence pending
- **Decision:** make final `result.json` carry the mandatory SPEC §13.2 groups, including explicit nulls for unreached guest, input, job, and cleanup values; record host architecture, effective CPU count, cgroup-v2 quota/memory observations and cpuset; aggregate a supplied D-028 job result into run-level command, assertion, artifact, collection, and guest-outcome fields; preserve atomic result write and digest-linked journal finalization. Reject malformed or incomplete schema groups and require full guest, input, capability, and cleanup evidence before accepting `PASSED`.
- **Reason:** the prior durable job result did not establish the run's host/backend/image/guest identity or shutdown state. A versioned envelope lets recovery and later orchestration distinguish missing evidence from successful execution without manufacturing values.
- **Affected contracts:** SPEC §§8.2, 13.1–13.3, 14; MV-006, MV-007.
- **Verification:** supervisor journal race tests cover mandatory top-level/nested groups, explicit nulls, nested job projection, rejection of missing required capability/resource-observation entries, rejection of the non-SPEC `HOST_INTERRUPTED` result enum value, and refusal to finalize unqualified `PASSED`. Full pinned Go race suite, vet, Linux build, and Darwin/arm64 cross-build passed. The cross-build is compile-only. Commands, source hashes, and logs are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-run-result-2026-12-11-01.md`.
- **Open evidence:** `RunDaemon` still calls the compatibility `Finish` path and does not pass configured phase deadlines or `StopResult` cleanup into `FinishWithEvidence`; job execution, CLI result mapping, authenticated guest transport, artifact transfer, and startup recovery remain unintegrated. No actual macOS guest, native Apple Silicon runtime, or guest shutdown was exercised.

## D-030 · Persist RunDaemon phase deadlines and shutdown evidence

- **Date:** 2026-12-11
- **Status:** configured QEMU phase timing and structured stop/cleanup evidence wired into `RunDaemon`; reproduced with Linux supervisor tests
- **Decision:** record each QEMU phase timeout from the validated, defaulted config and stamp an absolute UTC deadline when the QMP-connect or bounded shutdown phase actually starts. Include any caller lifetime deadline. Embed the complete `StopResult` under run cleanup, map QEMU exit/guest shutdown/process-group/socket observations separately, and preserve log capture/truncation counters and errors. Treat a running context deadline as `TIMED_OUT`; keep cancellation/timeout outcome and reason primary when cleanup has secondary errors.
- **Reason:** D-029 supplied the schema but its normal daemon path left phase and shutdown evidence empty. Recording observed deadlines and the existing `StopResult` connects controller behavior to the durable final result without inferring guest success from QEMU process exit.
- **Affected contracts:** SPEC §§8.2, 13.1–13.3, 14; MV-006, MV-007.
- **Verification:** pinned Go race tests cover startup cancellation/timeout phase fields, run-lifetime timeout mapping, actual QMP-connect and shutdown deadlines, full `StopResult` projection before control-stop response, process-group verification, Unix-socket verification after daemon shutdown, and explicit unknown control-socket/base-integrity evidence. Full race suite, vet, Linux build, and Darwin/arm64 cross-build passed; cross-build is compile-only. Commands, source hashes, and private logs are in `sources.lock.json` and `../macemu-private/evidence/mv006-run-daemon-evidence-2026-12-11-01.md`.
- **Open evidence:** control `stop` finalizes before its response, so the still-open control socket remains null at that commit; base-image integrity is null because the daemon has no base tuple input. A QEMU start error after process spawn still does not return `StopResult`. Readiness/job deadlines, process recovery/adoption, job/CLI integration, actual guest shutdown, and Cloud interruption survival remain unverified.

## D-031 · Preflight and monitor job archive extraction space

- **Date:** 2026-12-11
- **Status:** bounded job-source extraction space estimate and runtime capacity guard implemented; reproduced with Linux tests
- **Decision:** validate and hash the complete tar/gzip-tar archive in a read-only pass before creating the extraction directory. Estimate regular-file allocation using the destination filesystem block size, reserve 64 KiB per archive path component for metadata, and retain a minimum 1 GiB free-space margin. Reject insufficient capacity with a structured available/required/missing estimate; reject unavailable or overflowing bounds with `RESOURCE_ESTIMATE_REQUIRED`. Revalidate on the extraction pass and check capacity before writes and every 64 MiB of payload; remove partial output if capacity drops below the remaining estimate. Use `statfs` on Linux and Darwin and fail closed on other platforms.
- **Reason:** archive size and expanded-byte caps bound input but do not ensure the destination filesystem can hold extracted files. A full read-only first pass permits a measured conservative decision before any extraction output is created.
- **Affected contracts:** SPEC §§5.3, 8, 10, 11, 13; MV-007; T02.
- **Verification:** focused archive space-preflight race tests cover insufficient capacity before output, unknown capacity, runtime space decrease and partial-output cleanup, block rounding, metadata budget, and arithmetic bounds. Full race suite, vet, Linux static build, Darwin/arm64 cross-build, formatting, host `git diff --check`, and source-lock JSON validation passed. The Darwin build is compile-only. Commands, hashes, and private logs are in `sources.lock.json` and `../macemu-private/evidence/mv007-job-space-preflight-2026-12-11-01.md`.
- **Open evidence:** this guards extraction after the source archive is already present; it does not prevent prior archive acquisition from consuming storage and is not the full SPEC §5.3 image/restore/build/run/artifact peak estimate. Supervisor/CLI integration, run-level result serialization, full storage recovery, Darwin runtime execution, and actual macOS guest validation remain open.

## D-032 · Add an explicit optional TSS proxy CA

- **Date:** 2026-12-11
- **Status:** additive trust configuration and Rust tests reproduced; live TLS to the Cloud proxy succeeds, but its TSS upstream returns HTTP 503 before Apple responds
- **Decision:** keep Apple Root CA as the default pinned TSS root. If `MACEMU_TSS_EXTRA_CA_FILE` is set, accept one explicitly supplied PEM certificate from an absolute regular file no larger than 64 KiB and add it alongside Apple's root. Continue certificate and hostname verification. Use this constructor in the restore pipeline and ignored live TSS test; do not commit the Cloud CA.
- **Reason:** the earlier `UnknownIssuer` was caused by the Cloud proxy's re-signed certificate. Allowing an operator-provided root distinguishes TLS verification from upstream reachability while retaining authenticated TLS to the explicitly configured peer. This does not establish end-to-end TLS to Apple or Apple authorization.
- **Affected contracts:** SPEC §§3, 5–7, 19–20; MV-001; local Apple Silicon restore probes.
- **Verification:** reconstructed the pinned source using the range patch followed by the new TSS patch; both modified source hashes matched the tested tree. Pinned `nightly-2026-11-03` `cargo test --locked --lib` passed 138 tests, with 2 ignored. The live five-ticket test completed TLS to the explicitly trusted proxy but received HTTP 503 `upstream connect error or disconnect/reset before headers. reset reason: remote connection failure` for all requests after retries; zero tickets and no Apple application response. The updated Darwin/arm64 script was shell-syntax checked but not run on macOS. Hashes, command, results, and private evidence are in `sources.lock.json` and `../macemu-private/evidence/m0-tss-extra-ca-2026-12-11-01.md`.
- **Open evidence:** a successful Apple TSS response, ticket validation, restore output and digest, actual image-use basis, and macOS guest execution remain unverified. The Cloud proxy upstream failure is an environmental network constraint; continue independent emulator and protocol work.

## D-033 · Calculate the full SPEC §5.3 storage budget

- **Date:** 2026-12-11
- **Status:** reusable storage estimate and filesystem preflight implemented; workspace-specific inputs and orchestration integration remain open
- **Decision:** require explicit known upper bounds for new base-image data, peak download/extraction overlap, build/toolchain bytes not already present, root/aux copies, writable growth, job archive, extracted source, artifacts, and retained free-space margin. Sum every component with overflow checks; reject any unknown bound as `RESOURCE_ESTIMATE_REQUIRED`. Record sparse-file logical and allocated sizes independently. Compare the total with measured filesystem free bytes before work begins.
- **Reason:** SPEC §5.3 calls for a conservative sum of simultaneous storage stages, full copies until sparse/reflink/overlay strategies are qualified, and fail-closed behavior when any bound is unknown. The existing D-031 guard covers archive extraction only.
- **Affected contracts:** SPEC §§5.3, 8, 10–11, 13; MV-001, MV-006, MV-007; T02.
- **Verification:** focused storage package race tests, full repository race suite, vet, static Linux build, and Darwin/arm64 cross-build passed with pinned Go 1.26.5. Tests cover every component, unknown bounds, overflow, structured shortfall, exact-capacity pass, sparse logical/allocated observations, and a live filesystem preflight in a temporary directory. The Darwin result is compile-only. Commands, hashes, and private logs are in `sources.lock.json` and `../macemu-private/evidence/mv007-storage-budget-2026-12-11-01.md`.
- **Open evidence:** no workspace-specific complete budget is yet wired to restore, download, build, VM, or job phases; active-phase capacity monitoring and safe cleanup remain open. Current measured 14.6.1 restore values and Cloud capacity do not provide bounds for output growth, build/toolchain deltas, or the whole-job peak.

## D-034 · Monitor storage high-water usage by phase

- **Date:** 2026-12-11
- **Status:** thread-safe phase monitor API implemented and race-tested; orchestration wiring remains open
- **Decision:** after a full-budget filesystem preflight, keep each bounded component reserved until its phase starts and reports cumulative allocated high-water usage. Recheck free space against the unconsumed bounds plus retained margin on every report. Reject unknown phases, regressing reports, and growth beyond a bound. On phase completion, record final allocation and release unused reservation; report insufficient capacity immediately so the caller can stop before more writes.
- **Reason:** one startup estimate does not protect the filesystem if downloads, copies, writes, or jobs grow beyond their planned phase. High-water reports remain conservative during phases that create and remove temporary files, while phase completion accounts for cleanup before later work starts.
- **Affected contracts:** SPEC §§5.3, 8, 10–11, 13; MV-006, MV-007; T02.
- **Verification:** focused storage race tests and full pinned Go 1.26.5 repository race suite passed; vet, static Linux build, and Darwin/arm64 cross-build passed. Tests cover initial shortfall, reserved remaining capacity, monotonic high-water updates, phase completion after temporary cleanup, capacity loss, unknown phases, over-bound growth, and post-completion updates. Darwin is compile-only. Logs and hashes are in `sources.lock.json` and `../macemu-private/evidence/mv007-storage-monitor-2026-12-11-01.md`.
- **Open evidence:** restore/download/build/clone/run/job callers do not yet report progress through this API. Callers must measure allocated bytes and stop or clean up safely on returned errors; production lifecycle and interruption behavior remain unqualified.

## D-035 · Gate QEMU startup on measured storage preflight

- **Date:** 2026-12-11
- **Status:** daemon configuration v2 requires a complete storage budget; RunDaemon journals and blocks insufficient capacity before QEMU startup
- **Decision:** require a private daemon config to name an absolute storage directory and provide every known SPEC §5.3 component upper bound. Validate the sum at config read/write, then measure actual free space through `storage.Preflight` before transitioning to preparation or starting QEMU. On insufficient or unmeasurable capacity, finalize the run as `BLOCKED` with `INSUFFICIENT_SPACE` or `RESOURCE_ESTIMATE_REQUIRED`; on success, journal planned peak, available bytes, and retained margin in the PREFLIGHT event.
- **Reason:** a validated estimate is ineffective if the supervisor starts a VM without measuring the filesystem that will hold its run data. Persisting the preflight result makes a block explainable and proves QEMU was never launched.
- **Affected contracts:** SPEC §§5.3, 8, 10, 11, 13; MV-006, MV-007; T02.
- **Verification:** supervisor tests cover config v2 round-trip, rejection of a relative storage directory and unknown bound, and a `uint64`-maximum planned peak that deterministically finalizes `BLOCKED` before QEMU. Full pinned Go 1.26.5 race suite, vet, static Linux build, and Darwin/arm64 cross-build passed. Darwin is compile-only. Commands, hashes, and private logs are in `sources.lock.json` and `../macemu-private/evidence/mv006-storage-preflight-2026-12-11-01.md`.
- **Open evidence:** actual restore/download/build/clone/job phases still do not report allocation progress through the component monitor, and the repository has no production config creator supplying measured workspace-specific values. D-036 adds a retained-margin watchdog, but per-phase remaining-budget enforcement remains open.

## D-036 · Stop QEMU when the retained storage reserve is lost

- **Date:** 2026-12-11
- **Status:** RunDaemon polls filesystem availability while QEMU is owned and performs bounded shutdown if the retained reserve is unavailable or cannot be measured
- **Decision:** after QEMU and the control socket are established, check available bytes once per second against the configured retained free-space margin. If capacity falls below the margin, or a later capacity probe fails, record `STOPPING`, close the control server so its bounded QEMU shutdown path runs, finalize an `INFRASTRUCTURE_ERROR` result with `INSUFFICIENT_SPACE` or `RESOURCE_ESTIMATE_REQUIRED`, and return the storage error.
- **Reason:** startup preflight alone cannot protect the host from later external space loss. A reserve-only watch provides a conservative emergency floor even before restore, download, build, image-copy, and job phases report their allocated high-water progress.
- **Affected contracts:** SPEC §§5.3, 8, 10–11, 13; MV-006, MV-007; T02.
- **Verification:** storage tests verify exact retained-margin acceptance and structured shortfall. Supervisor integration tests inject both a shortfall and an unavailable-capacity error, then verify bounded graceful QEMU shutdown and finalized infrastructure results with the corresponding reason code. Full pinned Go 1.26.5 race suite, vet, static Linux build, and Darwin/arm64 cross-build passed; Darwin is compile-only. Commands, hashes, and private logs are in `sources.lock.json` and `../macemu-private/evidence/mv006-storage-watchdog-2026-12-11-01.md`.
- **Open evidence:** the watchdog only protects the retained floor. It does not measure per-phase growth or reserve remaining bounds dynamically; callers still need to report component allocations through `storage.Monitor`, and a production budget builder with qualified bounds remains absent.

## D-037 · Consume same-filesystem restore outputs during import

- **Date:** 2026-12-11
- **Status:** importer has an explicit consume mode that moves root and original aux outputs into the private immutable tuple when a same-filesystem rename is possible
- **Decision:** leave the existing copy-preserving behavior as the default. When `ImportRequest.ConsumeRestoreOutput` is true, move `disk.img` and `aux.img` into the new image tuple with rename instead of allocating a second root copy. If the paths are on different filesystems, fall back to the current sparse-root and bounded aux copy. Hash the moved root and keep the required separate normalized aux output. On ordinary import errors, restore moved source files and their original permissions before removing the partial tuple.
- **Reason:** the root disk is the largest storage component. Keeping a second copy during import can add roughly the entire allocated root size to peak storage even though the final immutable tuple can own the same file.
- **Affected contracts:** SPEC §§5.3, 6.2–6.3, 13; MV-001, MV-003; T03–T04.
- **Verification:** synthetic same-filesystem import confirmed byte-identical root and original aux files in the final tuple and their removal from the restore output directory. A forced later import error confirmed both source files and original permissions were restored and the partial tuple was removed. Existing importer and aux normalization race tests passed; full pinned Go 1.26.5 race suite, vet, static Linux build, and Darwin/arm64 cross-build passed. Darwin is compile-only. Evidence and hashes are in `sources.lock.json` and `../macemu-private/evidence/mv003-consume-restore-output-2026-12-11-01.md`.
- **Open evidence:** the Cloud has no actual restore output tuple, so this has only been exercised with synthetic files. Cross-filesystem fallback was source-checked but not tested with a second mounted filesystem. The consume option is opt-in and must be selected by a future restore orchestration path. A process interruption during the consuming rename sequence has no automatic recovery record; files remain in the private restore or partial image directory for manual recovery.

## D-038 · Report image-import allocation progress

- **Date:** 2026-12-11
- **Status:** `ImportRestoreOutput` can report measured allocated bytes to the base-image phase monitor while copying, moving, and normalizing a tuple
- **Decision:** accept an optional `storage.Monitor` in `ImportRequest`, require its directory to match the private image store, and measure regular output files' allocated blocks during writes. Report cumulative base-image allocation as root, original aux, normalized aux, machine identifier, and manifest files are created. Complete the component after a durable tuple is written; after an ordinary failure, measure remaining files after cleanup and reset the phase so a retry can reserve its full bound again.
- **Reason:** the shared high-water monitor otherwise has no caller for base-image import. Tracking allocated blocks instead of logical file lengths accounts for sparse root disks and lets the monitor preserve remaining component budgets during importer writes.
- **Affected contracts:** SPEC §§5.3, 6.2–6.3, 13; MV-001, MV-003; T03–T04.
- **Verification:** Linux tests measure allocated blocks, verify the importer completes a monitored consume-mode tuple, reject an over-bound write before publishing a tuple, and verify failed-import cleanup resets base-image progress. Full pinned Go 1.26.5 race suite, vet, static Linux build, and Darwin/arm64 cross-build passed; the Darwin build is compile-only. Evidence and hashes are in `sources.lock.json` and `../macemu-private/evidence/mv003-import-storage-monitor-2026-12-11-01.md`.
- **Open evidence:** runtime allocation measurement was exercised on Linux only. The Darwin implementation was cross-compiled but not run on a Mac. The monitor must be initialized on the exact image-store path, and actual Apple restore output and production budget values remain unavailable.

## D-039 · Monitor job-source extraction allocation

- **Date:** 2026-12-11
- **Status:** archive extraction can report allocated regular-file bytes to the job-source-extraction storage phase
- **Decision:** add an opt-in `ExtractSourceArchiveWithMonitor` entry point. Require the monitor to target the exact private extraction parent, measure physical allocation for completed files and during large-file writes, complete the component only after archive integrity checks, and reset its progress after ordinary partial-output cleanup.
- **Reason:** archive extraction already had a conservative preflight and free-space guard, but did not decrement the shared SPEC §5.3 component budget as files were written.
- **Affected contracts:** SPEC §§5.3, 8, 10–11, 13; MV-007; T02.
- **Verification:** synthetic archive tests prove successful phase completion, rejection and cleanup when actual file allocation exceeds the configured component bound, retry progress reset, and refusal when the monitor targets another directory. The full pinned Go 1.26.5 race suite, vet, static Linux build, and Darwin/arm64 cross-build passed; Darwin is compile-only. Evidence and hashes are in `sources.lock.json` and `../macemu-private/evidence/mv007-archive-storage-monitor-2026-12-11-01.md`.
- **Open evidence:** physical file allocation was exercised on Linux only. The monitor counts regular-file blocks; directory and link metadata remain bounded by the archive preflight guard but are not included in phase reports. Darwin is compile-only, and no production job orchestrator calls this API yet.

## D-040 · Reject QCOW2 conversion as an unqualified restore-space fix

- **Date:** 2026-12-11
- **Status:** QEMU 11.1.50 accepts QCOW2-backed pflash, but its normal write path does not compress newly written clusters
- **Decision:** keep the pinned restore's sparse raw output contract. Do not count `compression_type=zstd` at QCOW2 creation as a space-saving restore path. `qemu-img convert -c` compresses an existing image, but needs a separate output file and has not been qualified with the target macOS image or restore peak.
- **Reason:** the measured restore minimum is 21,965,008,714 bytes, above the current 13,000,884,224-byte free-space observation. A direct QCOW2 restore would still write uncompressed data and would not remove this gap.
- **Affected contracts:** SPEC §§5.3, 6, 7; M0, M2; MV-001, MV-002, MV-004.
- **Verification:** pinned QEMU 11.1.50 initialized paused `vmapple` with blank QCOW2 pflash files and returned QMP `prelaunch`; QMP `quit` exited 0 and no guest instructions ran. Writing a 16 MiB repeated-byte pattern with `qemu-io` left a 17,104,896-byte QCOW2 file, while offline `qemu-img convert -c` produced a 348,160-byte file. Commands, binary hashes, container identity, and private logs are in `sources.lock.json` and `../macemu-private/evidence/mv001-qcow2-storage-probe-2026-12-11-01.md`.
- **Open evidence:** D-042 proves the pinned QEMU `compress` block filter can write compressed clusters directly, but the repeated-byte pattern says nothing about the compressibility of macOS restore data. The restore utility still writes raw files and is not connected to this filter. QCOW2 pflash initialization is not a guest boot or full disk-format qualification. Restore integration, real-data compression, EACS recovery, and boot remain open before this can count toward the storage budget.

## D-041 · Monitor job artifact collection allocation

- **Date:** 2026-12-11
- **Status:** verified-file collection can report measured allocation to the job-artifact storage phase
- **Decision:** add `CollectArtifactsWithMonitor` as an opt-in path bound to the exact private destination parent. Report regular-file allocation every 64 MiB during transfer and after sync, verify size and digest before publishing, and complete the phase with retained verified-file allocation. If the storage bound is exceeded, remove the unverified temporary file, reset progress to the retained allocation, and stop collecting further artifacts.
- **Reason:** artifact transfer was the remaining MV-007 phase with a defined storage component but no progress-aware collection entry point.
- **Affected contracts:** SPEC §§5.3, 8–13; MV-007; T02.
- **Verification:** tests cover monitored completion, over-bound cleanup and phase finalization, retention of earlier verified files, rejection during a large transfer, and monitor-directory mismatch. The full pinned Go 1.26.5 race suite, vet, static Linux build, and Darwin/arm64 cross-build passed; Darwin is compile-only. Evidence and hashes are in `sources.lock.json` and `../macemu-private/evidence/mv007-artifact-storage-monitor-2026-12-11-01.md`.
- **Open evidence:** file allocation was measured on Linux only; directory metadata is not reported. No production job orchestrator invokes this API, and authenticated guest artifact inspection and transport remain open.

## D-042 · Validate QEMU's direct compressed-write filter

- **Date:** 2026-12-11
- **Status:** synthetic direct writes and NBD streaming through the pinned QEMU compression filter passed
- **Decision:** use QEMU's `compress` block filter over a QCOW2 image created with `compression_type=zstd` as the next restore-output candidate. A local QEMU NBD server can export this graph and store aligned writes as compressed clusters without a raw intermediate. Partial updates to an already-compressed cluster fail with EIO; a full-cluster read/modify, NBD `TRIM`, and full-cluster rewrite passed, so the restore adapter must coalesce and safely replace whole clusters.
- **Reason:** the earlier D-040 test only exercised ordinary QCOW2 writes, which QEMU correctly stores uncompressed. The built-in filter explicitly requests compressed block writes and can avoid the separate raw-to-QCOW2 conversion peak.
- **Affected contracts:** SPEC §§5.3, 6–8, 14; MV-001, MV-003, MV-004; T02, T04.
- **Verification:** with pinned QEMU 11.1.50, a synthetic 16 MiB stream written through `qemu-nbd` into a Zstandard QCOW2 produced a 332,800-byte logical file with 274,432 allocated bytes; readback matched and `qemu-img check` found 256 compressed clusters and zero errors. Two QCOW2 pflash drives wrapped in the filter opened under `vmapple` and QMP reported `prelaunch`; QMP quit exited 0 without guest instructions. A 4 KiB partial update failed until the compressed cluster was trimmed and rewritten in full; the readback and image check then passed. Hashes and commands are in `sources.lock.json` and `../macemu-private/evidence/mv001-qcow2-compress-filter-2026-12-11-01.md`.
- **Open evidence:** all data was synthetic. `reims-restore` still writes sparse raw output and has not been adapted to the NBD sink. Compression ratio for the target macOS output, bounded cluster-cache usage, interrupted-write cleanup, EACS operations, pflash guest writes, full restore storage peak, and actual boot are unverified. Current measured workspace capacity remains below the conservative restore minimum.

## D-043 · Add a bounded QCOW2 compressed-stream NBD writer

- **Date:** 2026-12-11
- **Status:** bounded Go writer and pinned-QEMU integration reproduced; restore integration pending
- **Decision:** add `internal/qcow2stream.Disk`, a Unix-domain fixed-newstyle NBD client implementing `io.ReaderAt`, `io.WriterAt`, `Sync`, and `Close`. Buffer partial writes in an LRU with cluster data capped at 64 MiB and at most 8192 entries, then replace complete QCOW2 clusters with `NBD_CMD_TRIM` followed by `NBD_CMD_WRITE`, and flush before returning success. Require a power-of-two cluster size from 512 bytes through 2 MiB, a cluster-aligned export size, and NBD FLUSH/TRIM support.
- **Reason:** D-042 confirmed that compressed QCOW2 clusters cannot be overwritten in place. The QEMU `compress` filter also sets request alignment to the underlying QCOW2 cluster size; QEMU rejects virtual export lengths that are not a multiple of that alignment. Enforcing this in configuration catches mismatches before dialing. A 4 KiB QCOW2 cluster supports the tested 64 MiB + 4 KiB synthetic export; the exact restore output's size and preferred cluster size still need qualification.
- **Affected contracts:** SPEC §§5.3, 6–8, 14; MV-001, MV-003, MV-004; T02, T04.
- **Verification:** fake-NBD race tests cover partial-write merging, full-cluster replacement, bounded cache eviction, short reads, bounds, invalid cache budgets, excessive cache entries, and rejection of unaligned exports. An integration test ran pinned QEMU 11.1.50 `qemu-nbd` and `qemu-img` in a networkless, read-only, unprivileged container. It wrote and read back a 16 MiB repeated-byte pattern and a partial update within the final aligned 4 KiB cluster; `qemu-img check` reported compressed clusters and zero errors, and the QCOW2 stayed below 1 MiB. Full pinned Go 1.26.5 race tests, `go vet`, static Linux builds, Darwin/arm64 cross-builds, and gofmt checks passed. Exact hashes, commands, outcomes, and the first rejected 64 KiB-misaligned experiment are in `sources.lock.json` and `../macemu-private/evidence/mv001-qcow2-nbd-stream-writer-2026-12-11-01.md`.
- **Open evidence:** this Go writer is not connected to the Rust `reims-restore` output path. The test payload is synthetic; target macOS compression ratio, real restore size alignment, QEMU/QCOW2 cache and metadata growth, interrupted stream cleanup, restore peak, EACS operations, guest pflash writes, and boot remain unverified. No storage shortfall is claimed solved.

## D-044 · Add the Rust restore disk NBD adapter

- **Date:** 2026-12-11
- **Status:** reusable Rust adapter implemented and QEMU-tested; restore and EACS wiring remains the next work unit
- **Decision:** add `reims_restore::qcow2::Disk` to the pinned restore source through `patches/reims-restore-qcow2-nbd.patch`. It serializes fixed-newstyle NBD requests over a Unix socket and implements `Read`, `Write`, `Seek`, Unix `FileExt`, and the APFS `Source` trait. The LRU caps data at 64 MiB and 8192 clusters. Dirty clusters are replaced with TRIM then full-cluster WRITE and an NBD FLUSH. Cluster sizes must be powers of two from 512 bytes to 2 MiB, and the export length must align to the cluster size.
- **Reason:** D-043's Go writer proves the transport and compressed-write behavior, but the restore pipeline and APFS code are Rust and need a `Read`/`Write`/`Seek` source for EACS and container operations.
- **Affected contracts:** SPEC §§5.3, 6–8, 14; MV-001, MV-003, MV-004; T02, T04.
- **Verification:** the patch dry-run, Rust 1.99.1 format check and locked library check passed. The full Rust library suite passed (143 passed, 0 failed, 2 live Apple-service tests ignored). The QEMU integration ran pinned QEMU 11.1.50 in a networkless, read-only, unprivileged container and passed 16 MiB write/readback, a final-cluster partial update, and `qemu-img check` with compressed clusters and zero errors. The adapter-only stage emits dead-code warnings until the next work unit wires it into restore/EACS. Hashes, commands, and boundaries are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-rust-qcow2-nbd-adapter-2026-12-11-01.md`.
- **Open evidence:** restore output and EACS still use raw files; no Apple data was written, no compression ratio or storage peak has been measured, and pflash guest writes and boot remain unverified. The current free-space shortfall is not claimed solved.

## D-045 · Integrate compressed QCOW2 into restore and EACS

- **Date:** 2026-12-11
- **Status:** opt-in restore and EACS paths compile and pass synthetic QEMU integration
- **Decision:** add `DiskFormat::{Raw,Qcow2}` to the pinned `reims-restore` patch series. Keep sparse raw output as the default. When `restore --disk-format qcow2` is selected, create a 4 KiB-cluster Zstandard QCOW2 image and stream restore writes through the bounded NBD adapter and QEMU `compress` filter, without a raw intermediate. Detect QCOW2 by its header when EACS opens an existing disk, and use read-only NBD/APFS access to inspect its state before mutation.
- **Reason:** D-044 provided the bounded NBD disk interface but had not connected it to restore output or EACS. The direct compressed writer avoids allocating a second full-size raw image during an explicitly selected restore.
- **Affected contracts:** SPEC §§5.3, 6–8, 14; MV-001, MV-003, MV-004; T02, T04.
- **Verification:** the D-045 patch applies on top of the pinned range, TSS CA, and D-044 patches. Locked all-target checks passed for `reims-restore` and `reims-ctl`; the restore library suite passed (145 passed, 0 failed, 2 live Apple-service tests ignored). Three pinned-QEMU tests passed in a networkless, read-only, unprivileged container: compressed NBD round trip, restore disk read/write, and APFS EACS state discovery from QCOW2. `bash -n` passed for the updated local Apple Silicon probe script. Evidence and patch hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-rust-qcow2-restore-output-2026-12-11-02.md`.
- **Open evidence:** the Apple restore payload was not run through this path; compression ratio, QCOW2 metadata growth, peak allocation, interrupted restore cleanup, and restore-to-output digest correspondence remain unmeasured. The current free space is 12,844,830,720 bytes against the 21,965,008,714-byte conservative raw restore minimum. The MacEmu guest launch path does not yet open the compressed QCOW2 through the matching filter graph, so runtime writes and boot are not qualified. The host's Apple-use status remains undetermined.

## D-046 · Preserve QCOW2 format in image import

- **Date:** 2026-12-11
- **Status:** raw and QCOW2 imports preserve their detected format; runtime writes still need a run-private overlay
- **Decision:** inspect `disk.img` before import. Keep raw roots as `disk.raw` with `root.format=raw`; preserve QCOW2 containers as `disk.qcow2` with `root.format=qcow2`. Validate QCOW2 header version, cluster-bit range, nonzero 4 KiB-aligned virtual size, and 256 GiB limits for both the physical container and virtual disk. `VerifyFiles` compares manifest format to the file header and reports physical and virtual sizes separately. Include either possible root filename in storage-allocation measurements.
- **Reason:** D-045 introduced an opt-in compressed QCOW2 restore path, while the importer previously copied every restore root to `disk.raw` and declared it raw. That could make the manifest lie about the container format and provide no safe way for the guest launcher to select its block graph.
- **Affected contracts:** SPEC §§5.3, 6, 7.3–7.4, 14; MV-001, MV-003, MV-004; T02, T04.
- **Verification:** the full pinned Go 1.26.5 race suite, `go vet ./...`, and Darwin/arm64 cross-build passed. A restricted pinned-QEMU integration created a 64 MiB Zstandard QCOW2, wrote 16 MiB through QEMU's compressed block filter, consumed it into the private image tuple, and confirmed the imported file with `qemu-img check` (zero check errors and corruptions) and a 16 MiB `qemu-io` read. Copy and same-filesystem consume tests preserve exact bytes; format mismatch, malformed headers, unsupported clusters, and oversized physical/virtual roots are rejected. Evidence is in `sources.lock.json` and private note `../macemu-private/evidence/mv001-qcow2-image-import-2026-12-11-01.md`.
- **Open evidence:** the QEMU input was synthetic, not an Apple restore output. Header checks and a test-only `qemu-img check` do not qualify arbitrary imported disks or guest boot. Imported files remain immutable mode `0400`; the QEMU read test confirmed write access is denied. Implement a disposable per-run QCOW2 overlay and matching root block graph before the guest can write. No macOS boot or Apple-use authorization was established.

## D-047 · Stage per-run writable disks for vmapple

- **Date:** 2026-12-11
- **Status:** run-disk staging and the QCOW2 vmapple block graph passed synthetic QEMU integration; D-048 connects them to RunDaemon
- **Decision:** require a qualified, backend-compatible image tuple before preparing runtime disks. Verify its root and normalized aux digests, require QCOW2 bases to be self-contained, stage a private writable 32 MiB aux copy, and create a 4 KiB-cluster Zstandard QCOW2 root overlay backed by the immutable raw or QCOW2 root. Attach aux first and the immutable root base read-only second as pflash; attach the writable aux copy and the root overlay as the corresponding `vmapple-virtio-blk-pci` devices. Route the overlay through QEMU's `compress` filter. Remove both run files only after QEMU has exited.
- **Reason:** imported root and normalized aux files are immutable mode `0400`. The pinned vmapple backdoor uses its pflash root for iBoot reads and does not implement writes. Opening one QCOW2 overlay through separate pflash and virtio graphs fails with QEMU's write-lock conflict. Pointing the read-only pflash path at the base and the guest-visible virtio path at a QCOW2 COW overlay preserves iBoot's base view while allowing macOS to write to its disposable root.
- **Affected contracts:** SPEC §§5.3, 6.2, 7.4, 14; MV-001, MV-003, MV-004; T02, T04.
- **Verification:** unit tests reject unqualified or incompatible tuples, QCOW2 external backing chains, writable bases, unsafe run directories, timeouts, and pre-existing output; they verify mode-0600 overlay/AUX staging, cleanup, and malformed qemu-img metadata handling. Pinned QEMU 11.1.50 opened the QCOW2 base/overlay vmapple graph at QMP `prelaunch` with `-S` in a no-network, read-only-root, unprivileged container. After QEMU exited, qemu-io read inherited base data, wrote/read a compressed cluster, and qemu-img check found compressed clusters with zero errors or corruptions; the root base SHA-256 stayed unchanged. A separate pinned-tools test passed the same overlay read/write and image check with a raw base. The full pinned Go 1.26.5 race suite, `go vet ./...`, and Darwin/arm64 cross-build passed. Commands, binary hashes, and outcomes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-qcow2-run-overlay-2026-12-11-01.md`.
- **Open evidence:** tests use synthetic image bytes and a synthetic qualified manifest. The guest was paused before instruction execution, so no macOS disk I/O, shutdown/reopen, or boot was tested. The real raw-base machine graph, an Apple restore output, target-data compression ratio, and actual peak allocation remain unmeasured. D-048 adds lifecycle-owned cleanup and a conservative prelaunch disk-growth check; production workspace budget/config generation and allocation high-water monitoring remain open. Cloud host authorization remains undetermined.

## D-048 · Wire prepared vmapple disks into RunDaemon

- **Date:** 2026-12-11
- **Status:** optional daemon disk config, capacity checks, QEMU block graph, and post-exit cleanup pass pinned synthetic integration
- **Decision:** add `vmapple_disks` to daemon config v3. Require exactly one `vmapple` machine argument and reject user-supplied managed disk options. After the initial storage preflight, verify the qualified tuple and stage its private aux copy and root QCOW2 overlay; append the generated pflash/virtio graph to QEMU arguments. Before QEMU starts, require capacity for at least the 32 MiB aux staging copy, then check remaining free space against the full root virtual size and configured retained margin. Remove run disks after QEMU exit is confirmed; retain them if process exit is unconfirmed.
- **Reason:** D-047 proved the image verification, overlay and argument APIs independently. Connecting them to the daemon lifecycle makes prepared disks available to the supervised QEMU process and ties their cleanup to owned-process exit. Storage checks must cover both temporary AUX staging and worst-case root overlay growth.
- **Affected contracts:** SPEC §§5.3, 6.2, 7.4, 14; MV-001, MV-004, MV-006; T02, T04.
- **Verification:** supervisor tests cover config round-trip, machine/disk-option conflicts, and storage-bound calculation. A networkless, read-only-root, unprivileged pinned-QEMU integration used a synthetic qualified tuple and QEMU `-S`; the supervisor created the verified overlay and aux copy, QMP reported `prelaunch`, QEMU's arguments referenced only the immutable root and run-private disks, stop confirmed QEMU exit, both run files were removed, and the root hash was unchanged. The full Go race suite, `go vet ./...`, and Darwin/arm64 cross-build passed. Hashes and commands are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-vmapple-daemon-wiring-2026-12-11-01.md`.
- **Open evidence:** the synthetic tuple does not establish macOS bootability or compatibility; `-S` prevented guest instructions from executing. No guest I/O, Apple restore output, target-data compression, allocation high-water, shutdown/reopen, local Apple Silicon execution, or host authorization was verified. The daemon accepts an explicit storage budget but no production budget/config builder supplies qualified workspace values yet. Actual guest boot remains a separate unverified gate.

## D-049 · Bind vmapple machine identity to tuple ECID

- **Date:** 2026-12-11
- **Status:** supervisor derives the vmapple machine UUID from the verified image manifest ECID
- **Decision:** expose the verified decimal ECID with the prepared overlay. Before QEMU starts, bind it to the sole `-machine`/`-M vmapple` argument as `uuid=<ECID>`. Add the property when absent, accept a supplied value only when it exactly matches the manifest, and reject duplicate or malformed UUID properties and a separate global `-uuid` option.
- **Reason:** SPEC §7.4 defines the value passed to `vmapple,uuid=` as the ECID from the matched image tuple, not an arbitrary generated UUID. Disk verification and ECID identity must travel together into launch arguments.
- **Affected contracts:** SPEC §§6.3, 7.4, 14; MV-001, MV-004; T02, T05.
- **Verification:** unit tests cover missing-value injection, matching short/equal forms, `uint64`-maximum ECID, mismatches, duplicate properties/options, other machine types, and caller-argument immutability. The pinned daemon/QEMU integration omitted `uuid` from its configured machine string; QEMU opened the generated graph at `prelaunch` and `/proc` confirmed `uuid=1` came from the synthetic manifest ECID. The full Go race suite, `go vet ./...`, and Darwin/arm64 cross-build passed. Hashes and commands are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-vmapple-ecid-binding-2026-12-11-01.md`.
- **Open evidence:** all values and disk data were synthetic and QEMU stayed paused with `-S`. This checks argument binding, not ECID provenance from an Apple restore output, guest activation, macOS boot, Apple-use conditions, or host authorization.

## D-050 · Add run-scoped QMP resume control

- **Date:** 2026-12-11
- **Status:** the private supervisor control socket can safely continue a paused QEMU guest
- **Decision:** add the versioned `resume` operation. `Process.Resume` serializes with stop, queries QMP before acting, returns success without another command if QEMU is already running, sends `cont` only from `prelaunch` or `paused`, and verifies `running=true` afterward. Calls after stop or process exit, and QEMU states such as `shutdown`, fail without sending `cont`.
- **Reason:** the pinned QEMU launch path is held with `-S` for prelaunch inspection. The run-scoped control API had status and stop but no operation to authorize progression from that checkpoint.
- **Affected contracts:** SPEC §§7.4, 8, 14; MV-004, MV-006.
- **Verification:** fake-QMP tests cover prelaunch resume, idempotent resume, stop/resume serialization, rejection after stop, and rejection of a non-resumable QEMU state. A pinned-QEMU test resumed the blank-flash vmapple process, observed `running=true`, then confirmed process exit after stop. The focused race tests passed repeatedly; the full Go 1.26.5 repository race suite, `go vet ./...`, and Darwin/arm64 cross-build passed, with the latter compile-only. Source hashes and commands are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-qmp-resume-2026-12-11-01.md`.
- **Open evidence:** the pinned integration uses only blank pflash and firmware; no macOS image or macOS OS was present. It does not establish macOS boot, guest I/O, activation, host authorization, or Apple-use status.

## D-051 · Generate the offline-validation network policy

- **Date:** 2026-12-11
- **Status:** daemon config v4 generates disabled or restricted offline-validation QEMU networking
- **Decision:** require an explicit network mode. `disabled` generates `-nic none`. `offline-validation` generates a QEMU user backend with `restrict=on`, IPv6 disabled, a single SSH forward bound to `127.0.0.1`, and the managed virtio-net device. The SSH host port must be in the unprivileged range 1024–65535. The supervisor rejects caller-provided `-nic`, `-net`, `-netdev`, network device models, and `-readconfig`, which could bypass the selected policy. Port and mode validation happens before launch.
- **Reason:** the existing daemon accepted raw network options, so a run intended for offline validation could accidentally get guest outbound access or expose SSH on non-loopback interfaces. The SPEC requires offline validation to block guest egress while retaining loopback SSH forwarding.
- **Affected contracts:** SPEC §§7.4, 8, 15.2; MV-001, MV-004, MV-006.
- **Verification:** unit tests cover generated args, mode/port bounds, and rejection of common QEMU network devices and config-file injection. Pinned QEMU 11.1.50 launched the generated `restrict=on`/loopback-forward graph at QMP `prelaunch`; the test inspected QEMU's actual argv and confirmed it released the forwarded port after exit. Pinned QEMU source documents that `restrict=on` blocks guest access to the host and outbound IP routing while preserving explicitly configured forwarding. This verifies configuration and parser behavior, not guest packet behavior. Full Go race tests, vet, and Darwin/arm64 cross-build passed; Darwin is compile-only. Evidence and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-network-policy-2026-12-11-01.md`.
- **Open evidence:** D-114 reproduced the SSH forward and denied external TCP from a temporary Alpine ARM64 guest using QEMU's offline-validation user network. The probe used a Linux `virt` guest, not macOS/VMapple, so T20 remains open for the actual macOS execution path. Provisioning mode and its Cloud egress policy remain unsupported; a separate explicit profile is required before enabling it.

## D-052 · Add run-control JSON CLI

- **Date:** 2026-12-11
- **Status:** a private-config management CLI can query, resume, and stop an existing supervisor-owned QEMU run
- **Decision:** add `macemu vm status|resume|stop --config <absolute-private-daemon-config> --json`. Resolve the run identity and Unix socket from the strictly validated daemon config rather than accepting a separate caller-provided run ID. Combine the versioned control reply with `ReadJournal` output. If the control socket has disappeared, allow `status` and idempotent `stop` to succeed only when the journal has a complete, integrity-checked FINISHED result; `resume` requires the live control socket.
- **Reason:** the supervisor already owns a run-scoped status/stop/resume protocol, but it lacked a user-facing executable that could safely reach it and report the durable result.
- **Affected contracts:** SPEC §§8, 10, 13; MV-006, MV-007.
- **Verification:** CLI tests use a fake Unix control peer and real mode-0600 configs/journals to cover status composition, the one-object versioned JSON contract, invalid input, and completed-journal fallback for status/stop. Repository race tests, vet, and Darwin/arm64 cross-build pass; Darwin is compile-only. Evidence and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-run-control-cli-2026-12-11-01.md`.
- **Open evidence:** this internal management surface uses `--config`, not the SPEC's public `--run` interface. It does not start a VM, wait for `OS_READY`, run/cancel jobs, perform authenticated guest I/O, or export artifacts. No QEMU process or macOS guest was launched by this work unit; Cloud supervisor survival and native Darwin execution remain unverified.

## D-053 · Resolve management commands by run ID

- **Date:** 2026-12-11
- **Status:** management commands accept the SPEC's run-scoped identifier and resolve only within an explicit private run root
- **Decision:** support `macemu vm status|resume|stop --run RUN_ID --json`, locating `daemon.json` at `$MACEMU_RUN_ROOT/RUN_ID/daemon.json`. Require an absolute, existing, private, non-symlink run root; reject path-unsafe IDs before path construction; require the per-run directory/config to pass existing private-config validation; and confirm that the config run ID equals the requested ID. Keep `--config` as an internal/direct path for tests and operators. Do not silently create a root or assume a machine-specific default.
- **Reason:** the SPEC's management commands are scoped by `--run`, while the lower-level supervisor config is private and the SPEC does not define a persistent run-store root.
- **Affected contracts:** SPEC §§8, 10; MV-006, MV-007.
- **Verification:** tests exercise status, resume, and stop through `--run` using a private `MACEMU_RUN_ROOT`; they reject missing/shared roots and traversal IDs, and check completed-journal fallback. Full repository race tests, vet, and Darwin/arm64 cross-build pass; Darwin is compile-only. Evidence and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-run-id-cli-2026-12-11-01.md`.
- **Open evidence:** `MACEMU_RUN_ROOT` is an implementation-specific required setting until the runtime config contract defines a standard root. This does not add `vm start`, OS_READY detection, job commands, guest transport, or artifact export. No QEMU or guest was launched.

## D-054 · Parse V1 runtime configuration

- **Date:** 2026-12-11
- **Status:** SPEC §11.1 runtime JSON has a strict standalone parser and policy validator
- **Decision:** define typed V1 runtime, resource, network, storage, readiness, and timeout values. Require all top-level fields; reject duplicate keys at any nesting depth, unknown fields, null mandatory objects, trailing JSON values, oversized inputs, unsafe IDs, non-headless graphics, outbound networking, non-loopback SSH, unsupported reset/copy policy, unsupported readiness profiles, out-of-policy CPU/memory/timeouts, and negative retry counts. Accept only OS probe or native-smoke version 1 in this implementation. Do not treat parsing as run authorization or execution readiness.
- **Reason:** the user-facing `vm start --config runtime.json` contract needs a validated host runtime document before resource preflight or QEMU arguments can be built.
- **Affected contracts:** SPEC §§5, 8, 10, 11; MV-001, MV-006, MV-007.
- **Verification:** unit tests parse the SPEC example and cover mandatory/unknown/null/duplicate/trailing input, ID/policy/resource/timeout bounds, file symlinks and size limits, and JSON marshal round trips. Repository race tests, vet, and Darwin/arm64 cross-build pass; Darwin is compile-only. Evidence and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-runtime-config-2026-12-11-01.md`.
- **Open evidence:** this package is not called by the CLI or supervisor. It does not inspect live host resource limits, resolve backend/image qualification, qualify a copy strategy, enforce concurrent VM count, start a run, or verify a guest.

## D-055 · Measure effective host resources

- **Date:** 2026-12-11
- **Status:** runtime requests can be checked against current CPU quota/cpuset and available memory
- **Decision:** probe Linux cgroup v1/v2 quota, cpuset, memory limit and current usage, with `/proc/meminfo` fallback for unlimited memory. On Darwin, get logical CPU count from `sysctl hw.ncpu` and available page counts from `vm_stat` using a sanitized child environment. Fail closed when a platform cannot provide resource values. Compare configured vCPU count to effective integer quota and require guest RAM plus the SPEC's 4 GiB runtime headroom to fit currently available memory.
- **Reason:** configured limits alone do not show whether the current Cloud executor can admit a run after other builders or processes consume memory; the check must reflect quota and current usage.
- **Affected contracts:** SPEC §§5.1–5.2, 8.2; MV-001, MV-006.
- **Verification:** synthetic tests cover Linux cgroup v1/v2, cpusets, unlimited memory fallback, sub-vCPU and malformed limit rejection, and configured host-capacity failures. Two live Cloud snapshots observed 4 effective vCPUs and 11,614,822,400 then 9,787,867,136 available bytes; the example runtime needs 12,884,901,888 bytes including headroom and was rejected at both snapshots. Full repository race tests, vet, and Darwin/arm64 cross-build pass; Darwin is compile-only. Evidence and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-host-resource-preflight-2026-12-11-01.md`.
- **Open evidence:** D-057 connects resource admission to supervisor startup, but the SPEC runtime JSON is not yet converted into a daemon config by `vm start`. Darwin runtime measurements were not executed. The observed memory availability is time-varying; these snapshots do not establish steady-state capacity. No macOS guest run occurred.

## D-056 · Enforce one active VM per run root

- **Date:** 2026-12-11
- **Status:** cooperating `RunDaemon` processes sharing one private run root cannot concurrently start QEMU
- **Decision:** create a persistent mode-0600 `active.lock` in the private parent of a run directory, reject symlinks and shared directories, and take a nonblocking Unix advisory lock before storage preflight. Retain it until QEMU has exited and run-disk cleanup has completed. When another run owns the lock, create a finalized `BLOCKED` journal with primary reason `VM_ALREADY_ACTIVE` and return without creating QMP or starting QEMU. Treat other lock-setup failures as blocked preflight.
- **Reason:** SPEC §5.2 limits V1 to one concurrent VM. Per-run storage and VM jobs must not race for the same Cloud CPU/memory budget.
- **Affected contracts:** SPEC §§5.2, 8.2, 15; MV-006, MV-007.
- **Verification:** race tests verify lock contention, exactly one winner among 12 concurrent run IDs, restrictive file/root permissions, symlink rejection, and release. A `RunDaemon` integration starts the first run using a local QMP shim, blocks a second run in the shared root before QMP creation, checks its durable result, and confirms lock reacquisition after stop. Focused race tests pass three repetitions; repository race suite, vet, Linux build, and Darwin/arm64 build/test compilation pass. No actual QEMU or guest is used by this work unit. Evidence and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-single-vm-lock-2026-12-11-01.md`.
- **Open evidence:** this lock only coordinates runs under the same configured root and does not adopt an orphaned QEMU after supervisor failure. Cross-root/global admission, Cloud restart recovery, and native Darwin execution remain open.

## D-057 · Admit supervisor resources before QEMU startup

- **Date:** 2026-12-11
- **Status:** daemon config v5 carries explicit V1 vCPU and guest-memory requests; `RunDaemon` blocks before QEMU when current host quota or memory headroom cannot satisfy them
- **Decision:** require bounded resources in the strict private daemon config, derive QEMU `-smp` and `-m` arguments from those values, and reject caller-supplied resource overrides. After taking the shared-root active lock, read current host limits and require the requested vCPU quota plus guest memory and 4 GiB headroom. Persist a terminal `BLOCKED` journal with `HOST_CAPACITY_INSUFFICIENT` or `HOST_CAPACITY_UNAVAILABLE` when admission fails.
- **Reason:** the SPEC runtime parser and host probes were not connected to QEMU process creation; a config could otherwise claim one memory/CPU request while QEMU started with another or exceeded current Cloud capacity.
- **Affected contracts:** SPEC §§5.1–5.2, 8.2, 11.1, 15; MV-006.
- **Verification:** unit tests cover exact 12 GiB boundary admission, CPU and memory rejection, resource argument generation, and attempts to override `-m`/`-smp`. Daemon integration tests inject CPU shortfall, memory-headroom shortfall, and an unavailable probe, verifying durable `FINISHED/BLOCKED` results and no QMP socket. Full race tests, vet, Linux build, and Darwin/arm64 cross-build are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-host-capacity-admission-2026-12-11-01.md`.
- **Open evidence:** D-058 adds an input resolver but does not yet connect it to `vm start` or wait for OS_READY. The check measures current Cloud limits, not steady-state capacity. Darwin was compile-only, and no guest boot occurred.

## D-058 · Resolve runtime policy into a managed QEMU config

- **Date:** 2026-12-11
- **Status:** a strict resolver maps runtime values and verified local backend/image inputs into a validated supervisor daemon config
- **Decision:** require the runtime backend ID to match the resolved backend profile; verify QEMU, qemu-img, firmware, and the QEMU data-directory tree against pinned SHA-256 values; load a private qualified image manifest and verify root/AUX digests; and derive vmapple, TCG, resource, loopback SSH, storage, socket, and log settings from the validated inputs. Reserve the larger of the AUX file and 32 MiB, the root virtual size, and a 1 GiB retained free-space floor. Preserve readiness profile and boot/readiness/idle deadlines in the resolver result. Reject nonzero retry counts until retries create a new run.
- **Reason:** parser and host-admission work did not yet turn the SPEC runtime document into an execution-ready supervisor configuration. Arbitrary QEMU args or unverified paths would bypass the backend/image pairing and policy checks.
- **Affected contracts:** SPEC §§5, 6, 8–11; MV-001, MV-006.
- **Verification:** synthetic qualified-image fixtures verify runtime-to-daemon translation, strict ID and digest matching, QEMU data-directory hashing, path safety, storage budgets, readiness/deadline preservation, and the private config round trip. Full race suite, vet, Linux build, Darwin/arm64 build and test-binary compilation passed; Darwin was compile-only. See [D-058](DECISIONS.md#d-058--resolve-runtime-policy-into-a-managed-qemu-config), [sources.lock.json](../sources.lock.json), and private evidence `../macemu-private/evidence/mv006-runtime-config-resolution-2026-12-11-01.md`.
- **Open evidence:** no `vm start` CLI path calls this resolver yet, no resolved config was launched, and no SSH/OS_READY check ran. The Cloud private image store has no image manifest, so the tuple test was synthetic. The resolver profile is supplied by its caller; backend-profile file resolution, explicit qualification mode, secret resolution, guest readiness, and actual macOS execution remain open. Runtime example backend ID now matches the current source-lock candidate ID. No Apple license conclusion was made.

## D-059 · Verify OS_READY through pinned OpenSSH

- **Date:** 2026-12-11
- **Status:** a host-side probe enforces the SPEC OS_READY checks over authenticated loopback SSH
- **Decision:** use OpenSSH with one explicit private identity and a private `known_hosts` file, `StrictHostKeyChecking=yes`, and user/global SSH configuration, agent, default `~/.ssh` identities, password authentication, forwarding, and TTY disabled. Run only a fixed guest probe that collects `sw_vers`, `uname -m`, and `kern.boottime`, then creates, reads, verifies, and removes a nonce file under `/private/tmp`. Require the observed OS version/build/architecture to match the selected image manifest and ARM64. Bound the command by the host context deadline and cap captured output.
- **Reason:** QEMU process creation, a responsive QMP socket, an open SSH port, and SSH authentication alone do not establish a usable macOS guest.
- **Affected contracts:** SPEC §§8.2, 9, 10; MV-006.
- **Verification:** an executable SSH test shim covers valid guest evidence, host-key and authentication failures, unavailable forwarding, identity mismatch, malformed output, timeout, unsafe key modes/symlinks, and argument policy. The system OpenSSH `-G` parser confirmed that `IdentityFile=none` leaves only the explicit identity and no default `~/.ssh` candidates. Full race suite, vet, Linux build, and Darwin/arm64 compile checks are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-os-ready-ssh-probe-2026-12-11-01.md`; Darwin was compile-only.
- **Open evidence:** no real SSH connection to macOS ran because the Cloud image store has no guest tuple. D-061 adds strict local resolution for the manifest credential and host-key references; `vm start` does not yet call it. Native-smoke and `VALIDATION_READY` remain separate gates. No Apple license conclusion was made.

## D-060 · Supervisor-owned OS_READY probing

- **Date:** 2026-12-11
- **Status:** managed VMapple daemon configs require readiness inputs; the supervisor probes the guest, matches the qualified image, and journals OS_READY only after success
- **Decision:** keep the SSH probe inside the supervisor process instead of accepting caller-submitted readiness claims. Daemon config v6 pins the system OpenSSH path, private identity and known-host file paths, and the boot-to-OS_READY deadline. Validate credential file privacy and executables before QEMU startup. After QMP readiness, retry only transient loopback SSH unavailability until the deadline; reject authentication, host-key, guest identity, and probe failures. Match reported OS version/build/ARM64 to the private qualified image manifest and require the configured restricted SSH-forward port. Fsync the structured observation alongside the OS_READY event and preserve it in recovered status and final guest evidence. A caller stop cancels the in-flight readiness operation.
- **Reason:** the supervisor is the process owner and must establish readiness itself; same-user control clients must not be able to manufacture an OS_READY transition by submitting parseable fields.
- **Affected contracts:** SPEC §§8.2, 8.3, 9.1–9.3, 10; MV-006.
- **Verification:** race tests cover evidence shape, image/build/backend/port matching, retry after connection refusal, fatal guest build mismatch, durable journal readback, strict control JSON, and v6 config validation. Full race suite, vet, Linux build, and Darwin/arm64 compile checks are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-supervisor-os-ready-2026-12-11-01.md`; Darwin was compile-only.
- **Open evidence:** tests use SSH shims and synthetic image/key fixtures; no actual SSH connection, guest, QEMU macOS boot, or Apple Silicon execution ran. `runconfig.Resolve` creates the readiness config when given credential paths, but `vm start` does not yet call the resolver. D-061 implements private manifest-reference resolution separately. No Apple license conclusion was made.

## D-061 · Resolve private SSH references and pin a stable host-key alias

- **Date:** 2026-12-11
- **Status:** a strict local secret-reference index resolves manifest credential and host-key references to private SSH files
- **Decision:** keep secret values outside image manifests and daemon configuration. A mode-0600 JSON index beneath a mode-0700 secret root maps each exact `secret://` credential reference to a username and relative private-key path, and each `hostkey://` enrollment reference to a relative OpenSSH `known_hosts` file. Reject duplicate/unknown JSON fields, unresolved refs, traversal, symlinks, and group/world-readable inputs. Derive OpenSSH `HostKeyAlias` from the full host-key reference's SHA-256 so pinned host identity is stable while the loopback forwarding port is selected per run. Require the known-host file to contain a decodable pinned key for that alias before QEMU starts.
- **Reason:** SPEC §9 requires bootstrap credentials and enrolled guest host identity to be resolved from private references. A dynamic host port must not change which enrolled guest key is trusted.
- **Affected contracts:** SPEC §§8.2, 9.1–9.3; MV-001, MV-006.
- **Verification:** tests cover exact reference resolution, missing refs, duplicate/unknown JSON, traversal, path escape, symlinks, insecure modes, disabled SSH bootstrap, wrong host-key alias, and valid pinned-key parsing. The full race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin test compilation for guestprobe, secretrefs, and supervisor passed. Darwin was compile-only. Evidence is recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-secret-reference-resolution-2026-12-11-01.md`.
- **Open evidence:** tests use synthetic private files and host keys. `vm start` does not yet invoke this resolver, no real secret provider or guest SSH connection was used, and no macOS guest boot occurred. The local index is the first implementation provider; it does not claim integration with a Cloud secret manager. No Apple license conclusion was made.

## D-062 · Wire synchronous `vm start` to OS_READY

- **Date:** 2026-12-11
- **Status:** the CLI resolves a runtime into a private supervisor run and synchronously waits for `OS_READY` or a terminal result; actual launch awaits a qualified image tuple
- **Decision:** add `vm start --config ... --json`; load the strict runtime document and private backend-profile file, verify the selected image tuple, resolve local credential and host-key references, reserve a per-run loopback SSH port, create the supervisor config, launch the detached supervisor, and read the durable journal until readiness or finalization. Keep the required runtime/profile/image/run/secret paths explicit through environment variables, with an optional supervisor executable override. Return `CAPABILITY_UNAVAILABLE` for `native-smoke` until `VALIDATION_READY` exists. Start the boot/readiness deadline with QEMU startup so process and QMP initialization consume the configured deadline.
- **Reason:** runtime resolution, guest readiness, the detached supervisor, secret-reference storage, and durable journals existed independently, but the SPEC synchronous start command did not compose them. Starting the boot deadline only after QMP also allowed QEMU startup time to escape the guest boot limit.
- **Affected contracts:** SPEC §§8.2–8.3, 9.1–9.3, 10–11.1, 14; MV-006.
- **Verification:** focused race tests passed for `internal/supervisor`, `internal/vmstart`, `internal/runconfig`, and `cmd/macemu`. Coverage includes strict private backend JSON, CLI response and exit codes, authenticated journal readiness, recovery of an early finalized `BLOCKED` journal when supervisor launch ends before control readiness, terminal result reporting, cancellation, wait timeout, safe run IDs, and QMP startup bounded by the boot/readiness deadline. Full repository `go test -race ./...`, `go vet ./...`, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 test compilation for the changed packages passed. Darwin checks are compile-only. Results are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-synchronous-vm-start-2026-12-11-01.md`.
- **Open evidence:** no qualified image tuple is present in the Cloud store, so no end-to-end `vm start`, actual macOS QEMU boot, SSH session, native readiness, or Apple Silicon run occurred. Backend profiles are supplied as explicit local files; secret lookup uses the local private index, not a production Cloud secret manager. Cloud host identity and Apple-specific authorization remain unverified, so no license-compliance conclusion is made.

## D-063 · Pin QEMU runtime shared libraries

- **Date:** 2026-12-11
- **Status:** a backend profile can pin a private runtime-library directory and the resolver passes its verified path through the restricted child environment
- **Decision:** add an optional paired `qemu_runtime_lib_dir` and SHA-256 field to the strict backend profile. Verify the directory digest, reject symlinks, non-regular files, group/world-writable entries, empty directories, and path-list separators. Set only the platform-specific library-path variable (`LD_LIBRARY_PATH` on Linux, `DYLD_LIBRARY_PATH` on macOS) in the supervisor's explicit QEMU environment.
- **Reason:** the pinned QEMU executable depends on shared libraries not installed on the bare Cloud host. QEMU did not launch in the original profile because `libfdt.so.1` and `libaio.so.1` were absent; the Go builder runtime also lacked Pixman, NUMA, GLib, SLIRP, and USB libraries. A runtime path lets the private profile supply those dependencies without changing the host.
- **Affected contracts:** SPEC §§6, 8, 11; MV-001, MV-006.
- **Verification:** `runconfig` tests cover hash mismatch, path-list injection, paired fields, runtime environment mapping, and writable-directory/file rejection. The pinned Go race suite, vet, Linux build, Darwin/arm64 cross-build, and changed-package Darwin test compilation passed. A pinned QEMU supervisor integration ran in a networkless container with all capabilities dropped, reached QMP `prelaunch` (`running=false`) under TCG with blank flash and firmware, and confirmed process exit after stop. QEMU and qemu-img `--version` passed against the private bundle; `ldd` in the Go builder showed no missing shared libraries with the pinned runtime-library directory. Exact commands, binary digests, and private evidence are in `sources.lock.json` and `../macemu-private/evidence/mv006-backend-runtime-profile-2026-12-11-01.md`.
- **Open evidence:** no guest instructions, macOS boot, SSH, `OS_READY`, native validation, Darwin runtime, or Apple Silicon execution occurred. The private image store has no qualified tuple. This no-guest probe does not satisfy M2 or M3. Host identity and Apple-specific authorization remain undetermined; no compliance or violation conclusion is made.

## D-064 · Create and verify private backend profiles

- **Date:** 2026-12-11
- **Status:** accepted; a JSON CLI can create a private profile from local artifacts and verify its schema and hashes
- **Decision:** add `macemu backend profile create` and `verify`. Create hashes and validates absolute QEMU, qemu-img, firmware, data-directory, and optional runtime-library paths, then writes a create-only mode-0600 profile into an existing private directory. Verify rechecks the profile and every artifact. Both commands emit one versioned JSON response. Keep `sources.lock.json` provenance checks and backend/image qualification separate from content pinning.
- **Reason:** `vm start` already consumes a strict private backend profile, but no supported command generated or independently verified one. The D-063 profile had been assembled manually, which made the actual bundle less repeatable to use.
- **Affected contracts:** SPEC §§6, 10, 11; MV-001, MV-006.
- **Verification:** runconfig and CLI race tests passed, including create-only conflicts, missing-profile mapping, invalid paths, and post-creation artifact tampering. Full repository `go test -race ./...`, `go vet ./...`, Linux build, Darwin/arm64 cross-build, and changed-package Darwin test-binary compilation passed. `macemu backend profile create` and `verify` ran against the private D-063 QEMU bundle and produced the same profile SHA-256; the file was mode `0600`. Darwin checks are compile-only. See [D-064](#d-064--create-and-verify-private-backend-profiles), [backend-profile.md](backend-profile.md), [sources.lock.json](../sources.lock.json), and private evidence `../macemu-private/evidence/mv006-backend-profile-cli-2026-12-11-01.md`.
- **Open evidence:** creation hashes supplied bytes but does not verify their source revisions against `sources.lock.json`, qualify the backend/image pair, launch QEMU, or establish a macOS guest. M0 supply, authorization and bootstrap remain open.

## D-065 · Implement the fixed native-smoke guest probe

- **Date:** 2026-12-12
- **Status:** implementation complete; actual guest runtime verification remains pending.
- **Decision:** run only the checked-in `native-smoke` v1 source through the supervisor's pinned OpenSSH identity and loopback port. Stream source bytes on SSH stdin, compile with the fixed ARM64/macOS target in the guest, execute the result there, and return a strict bounded record plus the compiled executable. Recompute digests and parse the Mach-O artifact on the host; do not trust guest-provided status alone. Keep profile selection and its readiness deadline in the private daemon config. The supervisor alone can journal VALIDATION_READY, and journal recovery rechecks the run-relative executable artifact.
- **Reason:** `vm start` already supports `os-probe`, while the SPEC's V1 start target requires proof that the fixed native program compiled and ran inside the selected guest.
- **Affected contracts:** SPEC §§8, 10–12; MV-005, MV-006.
- **Verification:** pinned Go 1.26.5 race tests exercise the guest probe, assertion evaluation, evidence journal/recovery, private executable collection and tamper detection, resolver/deadline wiring, selected-target wait, and CLI response. SSH and QMP shims verify control flow only. Full repository checks and exact hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-native-smoke-validation-ready-2026-12-12-01.md`.
- **Open evidence:** no qualified guest tuple was available, so no real guest SSH, macOS `swiftc`, native executable, QEMU macOS boot, or Apple Silicon runtime ran. The synthetic shim result is not M3 evidence. M0 image supply/bootstrap and the actual M3 runtime acceptance remain open.

## D-066 · Add the pinned macOS guest command runner protocol

- **Date:** 2026-12-12
- **Status:** Darwin/arm64 runner implementation and host protocol tests complete; deployment and supervisor integration remain open.
- **Decision:** use a small Go helper cross-built for Darwin/arm64. Send user commands as bounded structured JSON on stdin, execute only argv vectors, and frame stdout/stderr and the final guest status separately. The runner returns a ticket-bound ACK and waits for a supervisor COMMIT; this permits durable acknowledgment before user code starts. The helper creates a process group, applies a bounded timeout and combined output cap, validates the working directory and relative executable beneath the private job root, and refuses unresolved secret references.
- **Reason:** `GuestCommandRunner` and the host sequencer existed as interfaces and local tests, but SPEC §9.4 requires a real guest-side process manager that receives structured argv and reliably reports guest exits without shell concatenation.
- **Affected contracts:** SPEC §§9.4, 10.1–10.2, 11.2–11.3, 13.1, 14; MV-007.
- **Verification:** Linux race tests cover ACK/COMMIT and ABORT behavior, argv execution, stdout/stderr framing, nonzero exit preservation, timeout, traversal and symlink escape rejection, output limits, strict JSON, and handshake. The pinned full race suite, vet, Linux build, Darwin/arm64 build, and Darwin/arm64 protocol test compilation passed. A private 3.49 MB ARM64 Mach-O was header-checked and hashed. Exact identities and commands are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-guest-runner-protocol-2026-12-12-01.md`.
- **Open evidence:** the command-streaming SSH adapter and `RunDaemon`/CLI job workflow are not connected. Cloud lacks a qualified macOS tuple; no real guest command, macOS process-group behavior, or Apple Silicon runtime was observed. These host tests and cross-build are not M4 evidence.

## D-067 · Deploy the pinned runner through strict SFTP and verify its identity

- **Date:** 2026-12-12
- **Status:** SFTP upload and protocol handshake implemented; job command streaming remains open.
- **Decision:** require the local runner digest to match, parse it as a thin ARM64 Mach-O executable, and upload it through batch SFTP using the same single key, enrolled host-key alias, loopback port, and ambient-authentication restrictions as guest probing. Use a fresh 256-bit nonce directory, set mode 0700 on the directory and executable, and accept the deployment only when the fixed SSH handshake returns exact protocol-v1 JSON with that nonce. Attempt cleanup on incomplete deployment while the authenticated session remains available.
- **Reason:** the runner now exists, but SPEC §9.4 requires the guest-side executable to be copied through a confirmed transfer mechanism and its protocol/nonce verified before any job command is sent.
- **Affected contracts:** SPEC §§9.1–9.4, 10, 14; MV-007.
- **Verification:** race tests use local `sftp`/`ssh` shims to verify batch quoting, strict connection flags, hash and ARM64 checks, nonce/version matching, failure cleanup, host-key errors, and deadlines. The full race suite, vet, Linux build, Darwin/arm64 build, and Darwin/arm64 guestprobe test compilation are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-guest-runner-deployment-2026-12-12-01.md`.
- **Open evidence:** no actual SFTP or SSH guest session ran because the Cloud image store has no qualified tuple. Host command-frame streaming, durable job acknowledgment wiring, source/artifact transport, supervisor/CLI integration, and guest execution remain open; M4 is not accepted.

## D-068 · Stream guest commands over pinned SSH after durable acknowledgment

- **Date:** 2026-12-12
- **Status:** host protocol adapter and durable job-store acknowledgment adapter implemented; supervisor/CLI wiring remains open.
- **Decision:** start the deployed helper through the nonce-derived fixed remote path, send the bounded structured request on SSH stdin, require an exact ticket-bound ACK, persist that ACK through `job.Store.Acknowledge`, and only then send COMMIT. Stream stdout and stderr independently, validate the result's complete ticket and captured-byte count, preserve actual guest exit/signal observations, and send CANCEL on context interruption with bounded SSH-client termination. Reject unresolved secret references before opening SSH.
- **Reason:** D-066 and D-067 provided the guest helper and secure upload/handshake, but no host process could speak its ACK/COMMIT frame protocol. The SPEC requires durable acknowledgment before guest code starts and reliable separation of guest exit status from SSH failures.
- **Affected contracts:** SPEC §§9.4, 10.1–10.2, 13.1, 14; MV-007.
- **Verification:** pinned Go 1.26.5 `go test -race ./...`, `go vet ./...`, Linux and Darwin/arm64 builds, Darwin/arm64 test-binary compilation for `guestprobe` and `guestprotocol`, formatting, and diff checks passed. Linux subprocess shims test the actual adapter protocol path, durable store transition, ACK-before-COMMIT, ABORT behavior, strict ticket/result parsing, separate output streams, and CANCEL delivery. Exact commands and results are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-guest-command-transport-2026-12-12-01.md`.
- **Open evidence:** subprocess shims are not an actual guest or SSH session. The adapter is not connected to `RunDaemon`/CLI job orchestration. Source transfer/extraction, secret-value delivery, assertion execution, artifact inspection/collection, runner cleanup, actual macOS process semantics, and a qualified macOS tuple remain open. This implementation is not M4 evidence. Apple authorization and Cloud host identity are undetermined, so no licensing conclusion is drawn.

## D-069 · Transfer and safely extract the guest job source

- **Date:** 2026-12-12
- **Status:** host transfer helper and runner extraction mode implemented; supervisor/CLI integration and guest execution remain open.
- **Decision:** stage the source archive beneath the private host run directory, verify its type/size/digest, upload it through the enrolled loopback SFTP session, and ask the pinned runner to call the existing safe tar/gzip-tar extractor. Bind the request and response to the durable dispatch ticket and canonical spec digest. Remove the uploaded archive after extraction, and make a best-effort cleanup attempt after partial upload failure. Reserve `.macemu-job` as the extracted tree consumed by `--run`.
- **Reason:** D-068 can dispatch a durable ticket to the guest, but it has no source tree to execute. The host must transfer the spec-declared archive without loading it into memory or trusting an unverified guest path.
- **Affected contracts:** SPEC §§9.1–9.4, 10, 11.2, 13.1, 14; MV-007.
- **Verification:** focused Go race tests passed for `guestprotocol`, `guestprobe`, and `cmd/macemu-guest-runner`. They exercise canonical ticket/spec framing, local source digest validation, private SFTP path/modes and cleanup, partial-upload cleanup, pinned SSH extraction and ticket validation, and the runner's real safe archive extraction path. The extractor requires at least 1 GiB of retained free space; its test ran in a 2 GiB executable tmpfs because the default container filesystem had only about 600 MiB available to the test user. Full-repository checks and exact source hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-guest-source-transfer-2026-12-12-01.md`.
- **Open evidence:** host SFTP/SSH and guest extraction behavior are tested with subprocess shims or the Linux runner, not a macOS guest. No qualified image tuple is available. `RunDaemon`/CLI orchestration, job-tree cleanup, secret-value delivery, assertion execution, artifact transfer/inspection, actual SSH, and actual macOS execution remain open; this is not M4 evidence. Cloud host identity and applicable Apple authorization remain undetermined, so no licensing conclusion is drawn.

## D-070 · Add bounded job operations to the run control protocol

- **Date:** 2026-12-12
- **Status:** run-scoped control request/response and handler API implemented and installed by `RunDaemon` in D-071; D-072 connects the CLI.
- **Decision:** extend the private Unix control protocol with `job_run`, `job_status`, and `job_cancel` operations and typed job payload/result envelopes. Keep the one-megabyte job spec below a two-megabyte control-message cap, validate absolute source/runner paths and the runner SHA-256, and pass the supervisor lifetime context to handlers so a dropped client connection does not cancel accepted work.
- **Reason:** the durable job store and authenticated guest adapters need a run-owned management entry point that a later CLI can reconnect to for status or cancellation.
- **Affected contracts:** SPEC §§10, 10.1–10.2, 13.1, 14; MV-007.
- **Verification:** focused supervisor race tests passed for strict request decoding, job payload validation, run/status/cancel callback dispatch, and work continuing after the submitting client disconnects. `go vet ./internal/supervisor` and `git diff --check` passed. Exact source hashes and commands are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-control-job-api-2026-12-12-01.md`.
- **Open evidence:** D-072 exercises the CLI against a local Unix-socket fixture, but no guest, SSH session, macOS QEMU boot, or Apple Silicon execution occurred. This API slice is not M4 evidence; host identity and Apple authorization remain undetermined.

## D-071 · Wire run-owned job execution into the supervisor

- **Date:** 2026-12-12
- **Status:** daemon job service and control-socket integration implemented; the synchronous CLI is connected in D-072. Full cleanup/result acceptance and guest execution remain open.
- **Decision:** give each `RunDaemon` one lazy-opened durable job store and connect accepted dispatch tickets to the pinned runner deployment, safe source transfer/extraction, and acknowledged sequential command transport. Record `JOB_RUNNING` only after the store durably records dispatch intent, admit normal jobs only from `VALIDATION_READY`, and persist the nested job result before finalizing the run journal. Cancellation and daemon shutdown wait for the active worker before QEMU teardown. Reject unresolved secret references and artifact declarations before durable acceptance while their delivery/inspection paths are absent. Downgrade a job-level pass to run-level `INFRASTRUCTURE_ERROR` until base-integrity and complete overlay/socket cleanup evidence is available.
- **Reason:** D-066 through D-070 supplied the runner, authenticated host adapters, source extraction, durable store, and run-scoped control API as separate pieces. They could not execute a user job until `RunDaemon` owned and coordinated the complete lifetime.
- **Affected contracts:** SPEC §§8–14, 18; MV-006, MV-007.
- **Verification:** focused race tests cover service pass/cancel persistence, unsupported-feature rejection, and registration of all three job operations on an actual `RunDaemon` control socket. The test guest remains a QMP shim and the job test injects transport operations; neither constitutes guest execution. Full pinned race tests, vet, Linux/Darwin-arm64 builds, Darwin/arm64 test compilation, formatting, and exact hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-run-owned-job-service-2026-12-12-01.md`.
- **Open evidence:** D-072 adds private source staging and CLI submission/status/cancel, but its tests use a local Unix-socket fixture and do not connect to an authenticated SSH/SFTP session or macOS guest. Remote runner/job-tree/output cleanup, secret-value delivery, assertions, artifact inspection/collection, complete run cleanup/base-integrity evidence, and M4 qualification remain open. Cloud host identity and applicable Apple authorization are undetermined; no licensing conclusion is drawn.

## D-072 · Add synchronous job run, status, and cancellation CLI

- **Date:** 2026-12-12
- **Status:** CLI implementation and host-side verification complete; actual guest execution and full V1 acceptance remain open.
- **Decision:** add `macemu job run|status|cancel --run RUN_ID ... --json`. `job run` strictly decodes and canonicalizes the versioned spec, checks readiness and supported features before dispatch, hashes the pinned Darwin/arm64 runner, copies and verifies the caller's source archive into a private request-scoped run file, submits through the run control socket, and waits for the final durable run result. Before accepting completion it matches the final job ID, request ID, and canonical spec digest to the submission. Reconnects reuse the durable request identity. A handled interrupt explicitly requests cancellation and polls within the configured bounded shutdown window. Status and cancellation fall back to the journal's final nested job result when the supervisor socket is already gone. Secret references and artifact declarations fail closed with prerequisite code 3 until their delivery/inspection pipelines are implemented.
- **Reason:** D-071 made the supervisor own job lifetimes, but the proposed synchronous CLI could not start, inspect, or cancel those jobs, and callers had no safe path to stage an archive without placing it under the private run root themselves.
- **Affected contracts:** SPEC §§9.4, 10–14; MV-006, MV-007.
- **Verification:** CLI, staging, and supervisor tests passed; a focused interrupt race test passed 10 repeats and the CLI package race suite passed 3 repeats. Full pinned `go test -race ./...`, `go vet ./...`, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 test compilation for all changed Go packages passed. The end-to-end host-flow fixture staged the source, observed `job_run` and `job_status`, removed the staged copy as the supervisor worker does, and returned a durable `INFRASTRUCTURE_ERROR` fixture; it deliberately did not claim guest execution. The Ctrl-C fixture observed one explicit `job_cancel`, a final cancelled journal, and exit code 7. Separate status/cancel tests recovered the final failed run from the journal after the supervisor socket disappeared while returning CLI operation success. Commands, exact source hashes, and private logs are recorded in `sources.lock.json` and `../macemu-private/evidence/mv007-job-cli-2026-12-12-01.md`.
- **Open evidence:** the daemon still rejects secret and artifact work, and successful run-level `PASSED` remains gated on full disk, base-integrity, and process/socket cleanup evidence. No qualified image tuple or real guest was available, so no real SSH/SFTP, Darwin guest process, Apple Silicon runtime, or M4 evidence exists. Cloud host identity and Apple-specific authorization remain undetermined; no license-compliance conclusion is drawn.

## D-073 · Add ticket-bound guest artifact inspection

- **Date:** 2026-12-12
- **Status:** bounded guest-side inspection protocol, runner mode, and pinned-SSH host adapter implemented. Supervisor/CLI integration, artifact transfer, collection, and durable result wiring remain open.
- **Decision:** inspect only spec-declared paths beneath the private extracted job root. Walk each path without accepting symlinks, accept only regular files, return `missing` only for a confirmed absent path, and return `unknown` when inspection is unsafe, unreadable, or exceeds the aggregate artifact limit. Hash present bytes with SHA-256. Bind the ordered evidence list and canonical job spec to the durable run/job/request/nonce/spec-digest ticket. Cap the JSON response at 2 MiB and invoke the runner over the enrolled loopback SSH session with the existing pinned host key and identity.
- **Reason:** D-072 still rejects artifact-bearing jobs because no guest inspection path could distinguish a real missing output from a broken inspection or collection operation. A ticket-bound inspection result is required before transfer can be trusted or classified under SPEC §13.1.
- **Affected contracts:** SPEC §§9.4, 10–14; MV-007.
- **Verification:** focused job, protocol, runner, and host-adapter tests passed. The full pinned `go test -race -timeout=180s ./...`, `go vet ./...`, Linux build, Darwin/arm64 build, Darwin/arm64 test-binary compilation for `internal/job`, `internal/guestprotocol`, `internal/guestprobe`, `cmd/macemu-guest-runner`, and `internal/supervisor`, formatting, and diff checks passed. The full race suite first exposed existing “shared directory” tests whose requested mode `0755` was reduced to `0700` by the selected environment's `0077` umask; the fixtures now explicitly apply `chmod 0755`, and the repeated suite passed. Go `1.26.5` came from the official distribution archive verified with SHA-256 `5c2c3b16caefa1d968a94c1daca04a7ca301a496d9b086e17ad77bb81393f053`. Commands, exact source hashes, and private logs are recorded in `sources.lock.json` and `../macemu-private/evidence/mv007-artifact-inspection-2026-12-12-01.md`.
- **Open evidence:** D-074 connects inspection to bounded SSH streaming, hash-verified private collection, collection/outcome persistence, CLI submission, and the final job result. Local shim and Linux filesystem tests do not establish real SSH or macOS guest behavior. Artifact-manifest file generation/export, component storage-monitor wiring, remote job-tree cleanup, and full-run cleanup remain open. No qualified image, actual guest, Darwin runtime, or Apple Silicon execution occurred. Cloud host identity and applicable Apple authorization remain undetermined; no licensing conclusion is drawn.

## D-074 · Stream and persist ticket-bound guest artifacts

- **Date:** 2026-12-12
- **Status:** host-side inspection, transfer, collection, CLI admission, storage reservation, and durable job-result wiring implemented; real guest execution remains open.
- **Decision:** bind a single-artifact read request to the canonical durable dispatch ticket and ordered inspection evidence. The guest runner checks the path, regular-file identity, exact size, and SHA-256 before writing raw bytes to stdout, then copies exactly the inspected size. The host uses the existing pinned SSH identity and host key, streams stdout directly to the hash-verifying collector without a guest-sized staging file, and records per-file evidence in the durable job result. Admit artifact-bearing CLI jobs only when the configured reserved budget covers their total artifact bound.
- **Reason:** D-073 supplied trustworthy path inspection but still rejected artifact jobs. An SFTP download would stage guest-controlled bytes on the host before the collector could enforce the aggregate size. A ticket-bound raw stream keeps transfer bounded by inspected evidence and lets the collector verify bytes before publication.
- **Affected contracts:** SPEC §§5.3, 9–14; MV-007.
- **Verification:** see the D-074 entry in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-artifact-streaming-2026-12-12-01.md` and `.log`.
- **Open evidence:** local filesystem and subprocess-shim tests do not establish real SSH, Darwin filesystem behavior, or macOS guest execution. Job-tree cleanup, component-monitor wiring, base integrity, full run cleanup, and M4 qualification remain open. Cloud host identity and applicable Apple authorization remain undetermined; no license-compliance conclusion is drawn.

## D-075 · Persist artifact manifests and export safe run archives

- **Date:** 2026-12-12
- **Status:** manifest generation, allowlisted export, and CLI workflow implemented; full verification and guest execution remain distinct.
- **Decision:** store each job's command output, collection manifest, and verified artifacts beneath the SPEC path `jobs/<job-id>/`. Write the mode-0600 manifest through a synced temporary file and atomic create-only hard link. Add `macemu artifacts export --run RUN_ID --output ARCHIVE.tar --json`; export only finalized result/journal files, bounded logs, manifest, command logs, and collection-verified artifacts. Normalize internal journal filenames to the SPEC archive root layout. Exclude configuration, job specs, lock files, source archives, private auth files, and disk images. Bind manifest identity, declarations, and collection metadata to the finalized nested job result; verify each collected artifact digest during tar streaming and publish the archive only after all checks pass.
- **Reason:** D-074 durably collects and hashes guest outputs but did not create the SPEC's per-job manifest or a supported path for users to retrieve results after the run. The export must preserve verifiable results while excluding sensitive run inputs and must report the unchanged outcome when a failed run is exported successfully.
- **Affected contracts:** SPEC §§10, 13–14; MV-007 and M4 delivery.
- **Verification:** focused job, exporter, supervisor, and CLI tests passed, including manifest create-only behavior, exact path layout, failed-run export, private-file exclusion, symlink/path rejection, identity and digest matching, changed artifact rejection, and no-publish-on-error. Full pinned race tests, vet, Linux build, and Darwin/arm64 compile-only checks are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-artifact-manifest-export-2026-12-12-01.md` and `.log`.
- **Open evidence:** tests exercise synthetic run journals and local Linux filesystems; they do not establish guest execution or Darwin runtime behavior. D-076 connects artifact collection to the run-owned component monitor. Remote job-tree cleanup, secret delivery, assertion execution, complete run cleanup/base integrity, and M4 qualification remain open. Cloud host identity and applicable Apple authorization remain undetermined; no licensing conclusion is drawn.

## D-076 · Account collected artifacts against the run storage monitor

- **Date:** 2026-12-12
- **Status:** the run-owned storage monitor now observes artifact collection; broader run cleanup and guest evidence remain open.
- **Decision:** instantiate `storage.Monitor` during the supervisor's initial storage admission, retain the configured `job_artifacts` bound, and pass the same monitor into the run-owned job collector. Permit a monitor rooted at another directory on the same filesystem as the per-job destination, but verify real directories and filesystem device identity before creating output; reject symlinks and mount boundaries. Keep the emergency free-space watchdog active as a separate reserve check.
- **Reason:** D-041 already implemented measured artifact allocation and cleanup accounting, while D-074 only reserved the maximum artifact limit. Without supervisor wiring, the collector's storage phase never checked real allocated growth against the run budget.
- **Affected contracts:** SPEC §§5.3, 13–14; MV-006, MV-007.
- **Verification:** focused job/storage/supervisor tests cover nested job-path collection on the watched filesystem, rejection of a symlinked watched path before writes, phase completion, and propagation of the run-owned monitor to collection. Full pinned race tests, vet, Linux build, Darwin/arm64 cross-build, and changed-package Darwin/arm64 test compilation passed; Darwin is compile-only. Exact source hashes and private logs are in `sources.lock.json` and `../macemu-private/evidence/mv007-artifact-storage-integration-2026-12-12-01.md` and `.log`.
- **Open evidence:** allocated regular-file blocks are measured on Linux; directory metadata is not part of phase reports. Tests do not establish Darwin runtime or macOS guest behavior. Remote job-tree cleanup, secrets, assertions, complete cleanup/base integrity, and M4 remain open. Cloud host identity and applicable Apple authorization remain undetermined; no licensing conclusion is drawn.

## D-077 · Remove ticket-bound guest job trees after collection

- **Date:** 2026-12-12
- **Status:** per-job guest source/output cleanup is wired into the supervisor after artifact collection; helper removal follows only after a matching cleanup acknowledgment. Full-run cleanup and real guest evidence remain open.
- **Decision:** add a bounded strict cleanup protocol tied to the durable run/job/request/nonce/spec ticket and the nonce-derived private runner directory. The guest removes only `.macemu-job` beneath an `os.Root`, confirms that it is absent, and leaves the deployed helper in place if cleanup cannot be confirmed so the operation remains retryable. The host removes the helper and its now-empty directory over the session's configured SFTP program only after validating the exact cleanup response. Run cleanup under a separate bounded context after collection and persist `GUEST_JOB_TREE_CLEANUP_FAILED` when it fails. Align `AGENTS.md` with the user's instruction to keep local Apple Silicon tests available for Cloud-incompatible checks and to treat Apple licensing uncertainty separately from technical implementation.
- **Reason:** D-074/D-075 persist collected artifacts and D-076 accounts for their storage, but successful or failed guest jobs still left source/output trees and the uploaded helper behind. Removing the job tree only after collection preserves declared outputs and prevents guest state from accumulating across jobs.
- **Affected contracts:** SPEC §§10–14; MV-007; implementation guidance in `AGENTS.md`.
- **Verification:** focused guest-protocol, runner, guestprobe, and supervisor tests passed after adding cleanup request/result identity checks, symlink-safe and idempotent deletion, configured-SFTP cleanup, failure retention/retry behavior, supervisor ordering, and durable cleanup reason codes. Full race, vet, Linux build, Darwin/arm64 compile, formatting, and diff results are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-guest-job-tree-cleanup-2026-12-12-01.md` and `.log`.
- **Open evidence:** SSH/SFTP and daemon integration use subprocess shims; guest filesystem tests ran on Linux. Darwin/arm64 checks are compile-only. No actual macOS guest, authenticated SSH session, or M4 qualification was available. Secret delivery, user assertions, complete run cleanup/base integrity, three clean guest runs, M0 image supply, and the Cloud host's Apple authorization remain unresolved; no licensing conclusion is drawn.

## D-078 · Remove run-owned disks and verify the immutable base tuple

- **Date:** 2026-12-12
- **Status:** writable per-run root/AUX cleanup and immutable base integrity verification are implemented after confirmed QEMU exit. D-079 subsequently connects socket closure to final run-result commitment.
- **Decision:** after `StopResult.ProcessExited` is confirmed, remove the owned root overlay and writable AUX copy through the overlay handle, verify both paths are absent, reload and validate the private qualified manifest, require the root/AUX files to remain regular read-only non-symlinks, and rehash the base tuple against the pinned manifest and overlay root digest. Bound hashing with a 10-minute context. Record base integrity separately from process and port cleanup; if job execution is known but the run-owned control socket remains active, finalize as `RUN_ACCEPTANCE_EVIDENCE_INCOMPLETE` rather than `PASSED` or `FAILED`.
- **Reason:** D-077 removed guest job data but the supervisor still left writable run disks and did not recheck the immutable base after QEMU. A durable run result must include confirmed disk disposal and evidence that the pinned base tuple was not modified.
- **Affected contracts:** SPEC §§9–14; MV-001, MV-006, MV-007.
- **Verification:** synthetic qualified raw-image tests verify successful overlay/AUX removal and digest revalidation, detect a changed immutable root, and refuse cleanup before confirmed QEMU exit. Full race, vet, Linux build, Darwin/arm64 cross-build, changed-package Darwin test compilation, formatting, and diff-check results are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-run-disk-cleanup-2026-12-12-01.md` and `.log`.
- **Open evidence:** the qemu-img and disk tuple are synthetic; no actual guest boot or macOS shutdown was observed. At D-078 completion the live control server still remained after job completion; D-079 adds explicit finalization and post-close port evidence. M0 image supply, real guest execution, secret delivery, assertions, and three clean guest runs remain open. Cloud host identity and applicable Apple authorization remain undetermined; no licensing conclusion is drawn.

## D-079 · Defer run-result commitment until control-socket cleanup

- **Date:** 2026-12-12
- **Status:** job and explicit-stop paths now stage a terminal run outcome, keep the journal in `STOPPING` while the client reads the terminal job response, and commit the final result only after an explicit finalization request closes the control listener and the supervisor verifies process/port cleanup.
- **Decision:** add a strict `finalize` control operation. Reject it while QEMU is running and wait for any active job to persist a terminal state. The CLI sends it after receiving a terminal job status or a successful `vm stop`. The control server acknowledges before closing its listener; the daemon then drains handlers, confirms QEMU shutdown and run-owned socket removal, attaches D-078 base-integrity evidence, and finalizes the durable journal. Convert known pass/fail results to `RUN_ACCEPTANCE_EVIDENCE_INCOMPLETE` if required process, port, base, native-readiness, or run-input evidence is missing.
- **Reason:** D-078 exposed the lifecycle gap: the final job result was written while the same control socket remained active for status/cancel. That made port evidence unknown and left successful CLI job completion with a long-lived supervisor. Deferring commitment lets the client retrieve the job result first and gives the final journal an observed post-close cleanup state.
- **Affected contracts:** SPEC §§9–14; MV-006, MV-007.
- **Verification:** control-server tests reject premature finalization and confirm response, listener closure, and socket deletion. Job-service tests prove active jobs cannot be finalized before terminal state. Supervisor integration verifies idempotent stop and post-close port cleanup. CLI integration verifies `vm stop` waits for the completed journal and `job run` requests finalization after a terminal status response. Full race, vet, Linux build, Darwin/arm64 cross-build, changed-package Darwin test compilation, formatting, and diff-check results are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-run-finalization-2026-12-12-01.md` and `.log`.
- **Open evidence:** these tests exercise Linux process/socket behavior with fake QMP/CLI/guest-job inputs. They do not establish an actual macOS guest run, Darwin socket semantics, or M4. Required backend/image/runtime/profile evidence is still incomplete for a true `PASSED` outcome; this unit ensures such a result remains infrastructure-incomplete rather than leaving the journal unfinalized. M0 image supply, real guest execution, secrets, assertions, and three clean guest runs remain open. Cloud host identity and applicable Apple authorization remain undetermined; no licensing conclusion is drawn.


## D-080 · Resolve and deliver job secret values

- **Date:** 2026-12-12
- **Status:** host-side value resolution, private transport, guest environment injection, log redaction, and supervisor/CLI wiring implemented; macOS guest runtime evidence remains open.
- **Decision:** bind every declared `secret_refs` item to one or more `environment` entries whose value is that exact reference. Resolve only requested references from mode-0600 files named by `job_values` in the private secret index. Cap values at 16 KiB each and 64 KiB total; reject empty, invalid UTF-8, NUL-containing, extra, missing, symlinked, or oversized values. Keep values out of the canonical spec and durable job data. After a matching runner ACK is durably stored, send values in a separate bounded authenticated runner frame before COMMIT. Inject values into guest process environment only, wipe transient byte buffers, and redact matching output bytes across frame boundaries before log persistence. Preserve the production 1 GiB extraction reserve; isolate the runner request/result unit test from the container's filesystem-capacity check.
- **Reason:** D-071/D-072 rejected secret references, and D-068 had no private value channel. V1 needed a defined binding from references to command environment names and an end-to-end path that did not persist values in request metadata, job records, or logs.
- **Affected contracts:** SPEC §§10–14; MV-007.
- **Verification:** focused tests for job specs/execution, secret-file resolution, protocol framing, runner environment injection, SSH adapter delivery, and supervisor dispatch passed. Full `go test -race -timeout=180s ./...`, `go vet ./...`, Linux build, Darwin/arm64 cross-build, changed-package Darwin/arm64 test compilation, formatting, and diff checks passed with Go 1.26.5. Evidence and source hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-job-secret-delivery-2026-12-12-01.md` and `.log`.
- **Open evidence:** local Linux runner and subprocess shims do not establish a real authenticated macOS guest session, Darwin environment semantics, or M4 acceptance. No macOS guest was available. Image supply, actual guest execution, three clean guest runs, and M0 qualification remain open; Cloud host identity and applicable Apple authorization are undetermined, so no licensing conclusion is drawn.


## D-081 · Materialize the SPEC job result bundle during export

- **Date:** 2026-12-12
- **Status:** the public artifact exporter now emits the complete per-job bundle required by SPEC §13.4, and Linux implementation verification passed. Guest runtime evidence remains open.
- **Decision:** stream the finalized job's command chunks into top-level per-job `stdout.log` and `stderr.log` archive entries in command order, checking each chunk's private regular-file identity, recorded size, and SHA-256 before completing the archive. Generate `job.json`, `exit.json`, and `assertions.json` deterministically from the finalized result. Keep `job.json` limited to sanitized identity/profile/source/timeout/declared-artifact metadata; omit raw argv, environment values, and secret-reference names. In `exit.json`, point each command at its offset, length, and digest within the aggregate log. Keep source command chunks private for verification but do not duplicate them in the export archive; include collected artifacts and the collection manifest. If no collection ran, generate manifest entries for every declared artifact with `GUEST_ARTIFACT_STATE_UNKNOWN`; with no declared artifacts, emit an empty complete collection. For a finalized job that failed before its output directory was created, emit identity/result files plus empty logs rather than misreporting the run as unexportable.
- **Reason:** D-075 enabled safe result export, but the archive contained command-indexed logs and a collection manifest without the SPEC's standard per-job result paths. Materializing the aggregate logs during export avoids a second private disk copy while preserving per-command evidence and its digests.
- **Affected contracts:** SPEC §§13.2–13.4; MV-007.
- **Verification:** see the D-081 entry in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-job-result-bundle-2026-12-12-01.md` and `.log`.
- **Open evidence:** Linux archive/filesystem tests do not establish guest behavior or macOS execution. No actual macOS job ran; D-081 is delivery-layout implementation evidence, not M4 acceptance. M0 image supply, actual guest execution, three clean guest runs, and Cloud Apple host/use facts remain unresolved.


## D-082 · Add dry-run-first, reference-checked run garbage collection

- **Date:** 2026-12-12
- **Status:** `macemu gc` reports managed run cleanup state by default; deletion is limited to an explicitly named, complete finalized run.
- **Decision:** share the supervisor's root-wide active-run lock with GC. Validate the private root and daemon configs, read each managed journal, and protect unfinished runs. Treat a finalized run as referenced when another managed daemon config contains a path beneath it. Default to dry-run; require both `--delete` and exactly one `--run RUN_ID` to remove a run with root-confined `os.Root.RemoveAll`, inode recheck, absence verification, and root-directory sync. Never consider immutable image or backend stores as candidates.
- **Reason:** SPEC §14.3 requires references, active locks, and owned paths to be validated before GC. The CLI contract includes dry-run GC; no deletion path existed.
- **Affected contracts:** SPEC §§10, 14.3; MV-006, MV-007.
- **Verification:** see the D-082 entry in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-safe-run-gc-2026-12-12-01.md` and `.log`.
- **Open evidence:** Linux lock and filesystem tests do not establish Darwin `flock` behavior, actual guest lifecycle cleanup, image retention policy, or M4 acceptance. GC scans valid managed run configs under the selected run root and intentionally does not delete image/backend stores.


## D-083 · Export sanitized top-level run evidence

- **Date:** 2026-12-12
- **Status:** resolved runtime/backend records and measured host preflight evidence are persisted under each run; the archive exporter emits all four SPEC top-level records.
- **Decision:** `runconfig.Resolve` writes path-free, mode-0600 `build-manifest.json` and `runtime-resolved.json` records after artifact verification and daemon-config validation, before returning a usable resolution. The backend record contains profile and artifact digests and explicitly marks source provenance absent from the profile. The runtime record contains the validated runtime policy and backend/image/root/AUX digests. The supervisor writes `host-preflight.json` on both passed and blocked admissions, retaining requested resources, measured capacity, storage estimate, statuses, and reason codes while omitting private paths and raw errors. `artifacts export` validates and reserializes both persisted records, uses a bounded versioned schema for host preflight, projects only safe guest identity fields from the finalized result, and emits stable `unavailable` records where source evidence is missing.
- **Reason:** D-081 completed the per-job archive layout, but the minimum root-level evidence files in SPEC §13.4 were absent. Export must preserve resolved values and measured checks without exposing private config paths, credential metadata, or arbitrary private JSON.
- **Affected contracts:** SPEC §13.4; MV-006, MV-007.
- **Verification:** focused runevidence, vmstart, supervisor, and artifact-export tests passed. Additional race tests, vet, Linux and Darwin/arm64 builds, changed-package Darwin/arm64 test compilation, and archive safety checks are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-top-level-run-evidence-2026-12-12-01.md` and `.log`.
- **Open evidence:** a resolved build record confirms only the artifact/profile digests verified at runtime; source revision provenance is explicitly not included by the current backend profile. Unavailable records are layout markers, not gate acceptance. Linux filesystem tests do not establish Darwin runtime, actual macOS boot, or M4 acceptance. M0/M2/M3/M4 remain open.


## D-084 · Redact overlapping job-secret output

- **Date:** 2026-12-12
- **Status:** implemented for persisted stdout/stderr capture.
- **Decision:** identify every complete secret-value occurrence in each buffered window, mask the union of overlapping byte ranges, and carry masked suffix state across output writes. Emit one marker for each contiguous masked run, including when a match spans multiple writes.
- **Reason:** greedy first-match redaction can remove one value while exposing the suffix of a second secret that overlaps it.
- **Affected contracts:** SPEC §§11.2–11.3, 13.2; MV-007.
- **Verification:** see `mv007_overlapping_secret_redaction` in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-overlapping-secret-redaction-2026-12-12-01.md` and `.log`.
- **Open evidence:** the regression uses synthetic values and Linux log capture. It does not establish guest behavior, Darwin runtime, macOS execution, or M4 acceptance.


## D-085 · Enforce the per-run writable root-overlay bound

- **Date:** 2026-12-12
- **Status:** the VMapple run overlay is measured during supervision; component overrun or measurement failure stops and finalizes the run.
- **Decision:** before QEMU starts, raise the run-writable component limit to at least the verified overlay virtual size, while retaining a larger configured allowance for QCOW2 metadata and other expected growth. Atomically initialize the measured allocated AUX copy and initial root-overlay allocation so already-staged bytes are not also reserved as future growth. During the daemon's storage-monitor tick, report the overlay's physical allocated high-water usage. Route component-limit errors through the existing bounded QEMU-stop, disk-cleanup, and durable run-finalization path, using `RUN_WRITABLE_GROWTH_LIMIT_EXCEEDED` only for the root-overlay component; preserve typed component identity so an AUX-copy overrun is not mislabeled.
- **Reason:** the global free-space watchdog protects the retained reserve but did not enforce the planned per-component ceiling on a running root overlay. Disk files are staged before QEMU starts, so the monitor must reconcile their consumed allocation with the remaining bound in one capacity check. Subsequent physical growth must remain covered by a component allowance and trigger cleanup when it exceeds that allowance.
- **Affected contracts:** SPEC §§5.3, 9, 10, 14; MV-006 and MV-007.
- **Verification:** see `mv006_run_overlay_storage_accounting` in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-run-overlay-storage-accounting-2026-12-12-01.md` and `.log`.
- **Open evidence:** synthetic disk/process integration does not establish macOS boot or guest workload behavior. Measurements are sampled once per supervisor storage tick, so an allocation can overshoot between checks; configure allowance for the expected QCOW2 overhead. M0/M2/M3/M4 remain open, and Cloud host identity/applicable Apple authorization remain undetermined.


## D-086 · Pin the Apple CDN-published IPSW SHA-256 metadata

- **Date:** 2026-12-12
- **Status:** the target IPSW's CDN-published SHA-256 value is recorded and reproducibly observed; it has not been recomputed from the full object body.
- **Decision:** pin the exact URL, length, strong ETag, and `x-amz-meta-digest-sha256` response value as source metadata. Provide a small probe that validates the HEAD metadata and repeats it on three one-byte `If-Match` ranges. Report this as a CDN-published digest claim, never as a locally verified hash. Do not fetch or store the full IPSW for this check.
- **Reason:** the strong multipart ETag is an object validator, not a SHA-256. The CDN exposes a 64-hex SHA-256 metadata value, allowing the candidate input reference to be more precise while respecting the bounded-range workflow.
- **Affected contracts:** SPEC §§6, 9, 19–20; MV-001/M0.
- **Verification:** `scripts/probe-ipsw-object-metadata.sh` passed Bash syntax validation and a live HEAD plus three conditional one-byte ranges. Total response-body bytes read were 3. See `m0_apple_cdn_ipsw_digest_metadata` in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-ipsw-digest-metadata-2026-12-12-01.md` and `.log`.
- **Open evidence:** the full body was not downloaded, so the advertised SHA-256 was not independently verified. No restore output tuple or digest-to-output relationship exists; M0 remains incomplete on TSS, storage, bootstrap, and use conditions. Cloud host identity/applicable Apple authorization remain undetermined.


## D-087 · Account job source-archive staging against run storage

- **Date:** 2026-12-12
- **Status:** supervisor staging and allocation accounting implemented and verified on Linux; macOS guest execution remains unverified.
- **Decision:** have `macemu job run` pass the caller-owned archive path to the run-owned supervisor instead of copying it before the control request. The supervisor stages the archive asynchronously in the durable job worker, verifies its exact size and SHA-256, and reports physical allocated blocks to `ComponentJobSourceArchive` while copying. Require the monitor and private run directory to share a filesystem. Reuse only a private staged file whose bytes match the durable request digest, including when the original source has since disappeared. Remove the staged file after transfer/job work and complete the component reservation only after removal; on partial-copy errors, remove the output and reset progress.
- **Reason:** pre-control CLI staging consumed run storage without reporting the `job_source_archive` component. Moving the copy into the run-owned worker lets it use the already configured monitor and keeps large archive copies outside the control socket's bounded response window.
- **Affected contracts:** SPEC §§5.3, 10, 11, 13, 14; MV-007.
- **Verification:** see `mv007_job_source_archive_storage` in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-job-source-archive-storage-2026-12-12-01.md` and `.log`.
- **Open evidence:** tests use synthetic archives, local filesystems, and the existing supervisor/job fixtures. They do not establish guest SSH/SFTP, Darwin runtime behavior, a macOS boot, or M4 qualification. M0/M2/M3/M4 remain open, and Cloud host identity/applicable Apple authorization remain undetermined.


## D-088 · Sample source-archive allocation at 1 MiB intervals

- **Date:** 2026-12-12
- **Status:** implemented and race-tested on Linux; Darwin runtime and macOS guest execution remain unverified.
- **Decision:** measure physical staged-archive allocation after each 1 MiB written and after the final write, reducing the previous 4 MiB sampling interval. If a sample exceeds the configured component bound, stop copying, remove the partial private archive, and reset monitor progress.
- **Reason:** D-087 connected archive staging to the monitor, but a large 4 MiB interval allowed an avoidable amount of unaccounted data to be written before detecting a bound overrun. One MiB gives a tighter overshoot bound while keeping the filesystem probes bounded to 4096 samples for a 4 GiB archive.
- **Affected contracts:** SPEC §§5.3, 11, 14; MV-007.
- **Verification:** see `mv007_source_archive_sampling` in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-source-archive-sampling-2026-12-12-01.md` and `.log`.
- **Open evidence:** tests use a synthetic 16 MiB Linux file and local storage accounting; they do not measure Darwin block allocation, actual guest execution, or macOS restore behavior.


## D-089 · Separate Apple image-use status from technical work gates

- **Date:** 2026-12-12
- **Status:** SPEC and M0 guidance updated; Cloud host identity and applicable authorization remain unknown.
- **Decision:** record Apple image-use terms and the Cloud host/use facts as a separate external status. Do not make unresolved authorization a prerequisite for emulator implementation, QEMU or virtual-hardware work, IPSW analysis, restore-protocol implementation, or technical tests. If authoritative terms and verified host facts constrain actual macOS execution, scope that constraint to the execution step and continue independent work.
- **Reason:** the prior SPEC language made unresolved host authorization a hard stop for image restoration and execution. The user explicitly directed that licensing status and technical feasibility be handled separately, without inferring either compliance or violation from missing facts.
- **Affected contracts:** SPEC §§6, 19–20; MV-001/M0 and M2.
- **Verification:** source search confirms the SPEC no longer requires authorization before restore or execution; `git diff --check` and the JSON source-lock validation pass. This is a policy/documentation change and does not claim a restore, guest execution, or licensing determination.
- **Open evidence:** Cloud status does not expose host identity or applicable authorization. TSS currently returns an upstream HTTP 503 through the Cloud proxy and available workspace storage is below restore preflight. No restore output or macOS guest execution is evidenced.


## D-090 · Add a full local Apple Silicon Go validation script

- **Date:** 2026-12-12
- **Status:** script added and its platform guard/syntax checked in Cloud; Darwin execution remains unverified.
- **Decision:** provide `scripts/run-full-suite-macos.sh` for a local Darwin/arm64 host. It requires Go 1.26.5, CGO, and Xcode Command Line Tools, then runs `go test -race -timeout=300s ./...` and `go vet ./...`.
- **Reason:** several host-side Darwin behaviors cannot be executed in the Linux Cloud runtime. The local script makes those checks reproducible while preserving the SPEC evidence boundary: local Apple Silicon host tests do not count as Cloud macOS guest execution.
- **Affected contracts:** SPEC §22 and MV-005/MV-006 test preparation.
- **Verification:** `bash -n scripts/run-full-suite-macos.sh` passed; invoking on this Linux host returned the expected exit code 2 and Darwin/arm64 requirement. The full test suite was not run by this script in Cloud.
- **Open evidence:** run the script on a local Apple Silicon Mac with Go 1.26.5 and Xcode Command Line Tools; no actual guest result is implied.


## D-091 · Bound source-archive writes before each allocation sample

- **Date:** 2026-12-12
- **Status:** implemented and race-tested on Linux; Darwin runtime and macOS guest execution remain unverified.
- **Decision:** split every monitored source-archive `Write` call into chunks no larger than the remaining bytes before the next 1 MiB allocation sample. Report the physical allocation after each chunk reaches that boundary and stop immediately on a component-limit error.
- **Reason:** D-088's 1 MiB sampling was reached in the common `io.Copy` path but depended on its current 32 KiB buffer. A larger caller-provided write could otherwise copy many MiB before the next sample. Enforcing the chunk bound inside the writer makes the sampling guarantee independent of the upstream reader.
- **Affected contracts:** SPEC §§5.3, 11, 14; MV-007.
- **Verification:** a regression sends one 16 MiB `Write` call against a 1 MiB component limit and confirms the writer stops at no more than 2 MiB before returning the typed overrun. Focused and full race suites, vet, Linux build, Darwin/arm64 cross-build, and Darwin `internal/job` test compilation pass; the Darwin checks are compile-only.
- **Open evidence:** the allocation test uses a synthetic Linux file and does not establish Darwin block-allocation behavior, guest transfer, macOS execution, or restore behavior.

## D-092 · Check alternate writable mounts for restore capacity

- **Date:** 2026-12-12
- **Status:** current container mounts inspected; no writable target can satisfy restore preflight.
- **Decision:** retain the measured storage requirement of 21,965,008,714 bytes and record each writable target independently. The workspace overlay has 1,503,748,096 bytes free; `/dev/shm` has 8,955,854,848 bytes free on a separate tmpfs. The other writable system tmpfs mounts (`/dev`, `/run`, `/run/codex-runtime-secrets`, `/run/codex`, `/run/codex-ssh`, and `/run/lock`) have 623,636,480 bytes free combined. No single filesystem meets the minimum; all writable mounts together have 11,083,239,424 bytes free, still 10,881,769,290 bytes short. The `pmem0` sysfs device is not exposed as a usable `/dev` block device in this container.
- **Reason:** range-reading the IPSW avoids its 14.79 GB archive but the actual restore still needs space for the sparse root's allocated system data, copied images, and fixed overhead. A storage inventory checked all mounted writable filesystems and accessible devices before treating the deficit as a blocker.
- **Affected contracts:** SPEC §§5.3, 6, 19; MV-001/M0.
- **Verification:** `df -B1 -T`, `findmnt`, `lsblk`, and read-only `blkid -p`/`wipefs -n` checks were run. The overlay and `/dev/shm` total 10,459,602,944 free bytes, still 11,505,405,770 bytes below the minimum; all writable mounts together total 11,083,239,424 free bytes, still 10,881,769,290 bytes short. `/dev/pmem0` is absent, and no image restore was started.
- **Open evidence:** find or provision a suitable output filesystem, or develop and verify a lower-allocation restore path. `/dev/shm` is memory-backed and does not meet the measured requirement.


## D-093 · Reject restore preflight arithmetic overflow

- **Date:** 2026-12-12
- **Status:** checked arithmetic implemented in the pinned `reims-restore` source patch; formatting and the serial library suite pass.
- **Decision:** use checked multiplication for APFS allocated blocks, checked addition while summing copied IPSW members, and checked additions for the restore estimate's system, image, fixed-slack, and auxiliary-size terms. Return a descriptive error on overflow before TSS requests or disk creation.
- **Reason:** unchecked `u64` arithmetic could wrap the estimated requirement to a smaller value and let the restore pass its free-space preflight incorrectly.
- **Affected contracts:** SPEC §§5.3, 6; MV-001/M0.
- **Verification:** the patch applies after the pinned range/TSS/QCOW2 series; Rust formatting check passes; the exact overflow regression passes; the pinned Rust 1.99.1 release library suite passes serially (146 passed, 2 Apple-service tests ignored). A parallel run had six existing EACS tests fail to create temporary directories with `ENOSPC`; serial execution passed them.
- **Open evidence:** no Apple IPSW restore, real-data compression ratio, output allocation peak, EACS guest boot, or macOS execution was tested.


## D-094 · Record post-restart TSS upstream recheck

- **Date:** 2026-12-12
- **Status:** the pinned live client re-read the IPSW manifest by conditional ranges; all five TSS ticket classes again failed at the Cloud proxy with HTTP 503 before an Apple response.
- **Decision:** keep this as a scoped TSS network blocker. Do not repeat the same live test unless the network path or an upstream condition changes; continue independent restore, emulator, and runner implementation. This result says nothing about image-use authorization.
- **Reason:** rerunning after the Cloud environment restarted checked whether the earlier upstream failure was transient. The result was unchanged despite valid TLS to the explicitly trusted proxy.
- **Affected contracts:** SPEC §§6, 19; MV-001/M0.
- **Verification:** Rust 1.99.1 `tss::tests::live_tickets` used the pinned macOS 14.6.1 range URL and its locked length/ETag. The existing HTTP(S) proxy settings were preserved, the Cloud CA was added without removing Apple Root CA, and hostname verification remained enabled. Five ticket types each received four HTTP 503 attempts (20 attempts total); zero tickets were returned, and no restore output path was configured.
- **Open evidence:** direct Apple service reachability from a permitted Apple Silicon host, successful TSS tickets, restore output, and macOS guest execution remain unverified. The failed response is from the Cloud proxy, not an Apple application response.

## D-095 · Keep guest execution status separate from image-use status

- **Date:** 2026-12-12
- **Status:** recorded.
- **Decision:** remove ambiguous guest-permission booleans from the source lock and use explicit actual-guest status, technical readiness, and separate undetermined image-use status. A license-status determination is not a prerequisite for emulator implementation, IPSW analysis, restore-protocol work, or technical tests.
- **Reason:** the guest has not run because technical prerequisites remain unmet; a boolean named “allowed” can incorrectly imply a licensing determination. Apple use terms remain a separate external fact.
- **Affected contracts:** SPEC §§19–20; MV-001/M0 and M2.
- **Verification:** repository search found no code consumer of the old flags. The source lock now records technical reasons for no guest attempt and stores candidate image-use status separately; documentation reflects the same distinction.
- **Open evidence:** TSS reachability, storage capacity, a qualified bootstrap, actual macOS guest execution, and host/use terms remain unresolved separately.

## D-096 · Accept host interruption in the run result schema

- **Date:** 2026-12-12
- **Status:** implemented and covered by a focused regression.
- **Decision:** add `HOST_INTERRUPTED` to the final run outcome enum and preserve an uncertainty reason. If guest job completion is ambiguous, `RESULT_UNKNOWN` takes precedence while the host interruption remains recorded as its cause.
- **Reason:** SPEC §14.2 explicitly requires recording a Cloud/host interruption, but the run-result validator rejected the existing `HOST_INTERRUPTED` outcome constant because §13.1 omitted it from the enum.
- **Affected contracts:** SPEC §§13.1, 14.2; MV-006/MV-007, T19.
- **Verification:** the focused result regression builds, checks, and validates a `HOST_INTERRUPTED` run result without guest-success evidence; the full Go race suite, `go vet ./...`, Linux build, and Darwin/arm64 cross-build pass. The cross-build is compile-only.
- **Open evidence:** process adoption/termination and startup recovery remain unimplemented; this schema support alone does not satisfy T19 or claim interruption recovery.

## D-097 · Persist and verify Linux QEMU process identity

- **Date:** 2026-12-12
- **Status:** implemented and verified with a direct Linux process fixture and the pinned QEMU resume probe.
- **Decision:** for directly executed Linux QEMU binaries, atomically persist a private identity record with PID/process group, `/proc` start-time ticks, kernel boot ID, resolved executable path, argv digest, and run-owned QMP path. Inspection reports active, gone, or identity mismatch; it never signals a process. Script wrappers and non-Linux hosts do not produce this record.
- **Reason:** PID alone cannot safely identify an orphan after a daemon or Cloud interruption. Binding PID reuse checks to process start time, boot identity, executable, argv, and the private QMP path gives future recovery logic a fail-closed ownership check.
- **Affected contracts:** SPEC §14.2; MV-006, T19.
- **Verification:** Linux race tests validate private atomic persistence, exact active identity, changed-start-time rejection, QMP-path binding, transient `/proc/PID/cmdline` retry during exec/exit transitions, and gone status after process exit. The pinned QEMU 11.1.50/Ambrosia probe verified identity while active and gone after QMP exit. Full Go race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test compile passed.
- **Open evidence:** D-099 wires the inspector into Linux startup recovery, but process-group descendants are not signaled or discovered, and no full Cloud interruption or Darwin runtime recovery test has run. This is not T19 acceptance.

## D-098 · Remove image-use investigation as an implementation instruction

- **Date:** 2026-12-12
- **Status:** applied to the agent guide, specification, and milestone summary.
- **Decision:** keep image-use status distinct from technical feasibility, but remove instructions to investigate Cloud host authorization as a prerequisite or routine implementation step. Unknown facts establish neither compliance nor violation; a verified restriction applies only to the actual macOS execution step it affects.
- **Reason:** the user explicitly directed that Apple licensing status and emulator engineering be handled separately and that technical implementation continue without an authorization gate.
- **Affected contracts:** AGENTS.md; SPEC §6.1 and change history; MV-001 summary.
- **Verification:** reviewed the edited scope language and ran JSON/whitespace checks; no runtime behavior changed.
- **Open evidence:** technical work remains governed by the SPEC's implementation and runtime acceptance criteria. This wording change is not a legal determination or a macOS execution result.

## D-100 · Remove host-authorization tasks from the M0 technical checklist

- **Date:** 2026-12-12
- **Status:** applied to the M0 input record and milestone summary.
- **Decision:** M0 records image-use status as undetermined and outside technical acceptance. Remove checklist actions to verify Cloud host identity, Apple-use terms, or authorization; keep technical restore, storage, personalization, and bootstrap work as the M0 requirements.
- **Reason:** the user directed that technical implementation continue independently of Apple-use permission investigation and asked to remove those instructions.
- **Affected contracts:** MV-001/M0 supporting record; image-use status remains separate from technical readiness.
- **Verification:** reviewed the M0 checklist and searched for remaining actionable host-identity or terms checks; ran JSON and whitespace validation. No runtime behavior changed.
- **Open evidence:** M0 remains technically incomplete because of restore storage, TSS upstream, and bootstrap inputs. This documentation change makes no license or macOS execution finding.

## D-099 · Recover unfinished runs after supervisor restart

- **Date:** 2026-12-12
- **Status:** implemented and verified with recovery fixtures and pinned QEMU 11.1.50.
- **Decision:** before admitting any new VM, acquire the shared run-root lock and scan its durable run journals. For an unfinished run, require a matching Linux PID/process-group/start-time/boot-ID/executable/argv/QMP identity. A verified live orphan is stopped only through its private QMP socket and must exit within the configured bound. Check the dedicated process group for remaining live members; leave any such members untouched and block admission. Reopen and append to the existing journal; finalize as `HOST_INTERRUPTED`, or `RESULT_UNKNOWN` when an in-flight guest job cannot be established. Mark durable dispatching/running job records unknown so they cannot be redispatched. Require a new run ID for a later VM.
- **Reason:** supervisor restart must recover durable run state without treating an unrelated or PID-reused process as owned or converting an interrupted guest operation into success.
- **Affected contracts:** SPEC §§10.1, 13.1, 14.2; MV-006, T19.
- **Verification:** Linux race regressions cover QMP-only orphan stop, gone and mismatched identity, journal recovery wiring, preservation of prior logs, guest-job uncertainty precedence, and durable job-store transition to unknown. The pinned QEMU/Ambrosia blank-flash probe closed the previous controller QMP connection, recovered the live QEMU process over its run-owned socket, confirmed process exit, and finalized `HOST_INTERRUPTED`. Full repository race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test compile passed.
- **Open evidence:** recovery scans the dedicated process group and blocks finalization/admission if a live member remains, but does not signal leftovers. D-104 snapshots descendants while a verified Linux QEMU orphan is still live; descendants reparented before recovery begins remain undiscoverable. D-101 adds bounded stale-socket cleanup; D-102 recovers valid uncommitted results and still refuses malformed or mismatched ones. Recovery is unsupported on non-Linux hosts, and no full Cloud machine restart test ran. This is not T19 acceptance.

## D-101 · Remove inactive run-owned sockets after supervisor recovery

- **Date:** 2026-12-12
- **Status:** implemented and verified with Linux race tests and pinned QEMU.
- **Decision:** after QEMU identity and the dedicated process group are verified gone, probe QMP and control paths in the private run directory. Remove only current-user-owned Unix socket paths that return connection-refused or are absent. Leave accepting sockets, regular files, symlinks, ownership mismatches, and paths with indeterminate probe errors untouched; preserve an explicit cleanup-unverified result for any such path. Sync the private run directory after removal.
- **Reason:** stale run-owned sockets otherwise survive recovery and can block future socket creation. Active or untrusted paths must not be removed based on a missing QEMU identity alone.
- **Affected contracts:** SPEC §14.2; MV-006, T19.
- **Verification:** focused race regressions passed for stale socket removal, active socket preservation, and non-socket path preservation. Pinned QEMU orphan recovery and prelaunch resume probes passed. The full race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test compile passed.
- **Open evidence:** live group members still block admission without being signaled; detached descendants are not discovered; malformed, mismatched, or unsafe uncommitted results still block admission; non-Linux recovery is unsupported; and no full Cloud restart test has run. D-102 later preserves valid uncommitted results. This is not T19 acceptance.

## D-102 · Preserve and recover uncommitted result files

- **Date:** 2026-12-12
- **Status:** implemented and verified with recovery fixtures and full Linux race suite.
- **Decision:** when a valid `result.json` exists without a committed `FINISHED` record, validate its private regular-file properties, schema, and run identity; preserve the exact bytes under a SHA-256-addressed filename; then finalize recovery as `HOST_INTERRUPTED` or `RESULT_UNKNOWN`. Never use the uncommitted outcome to infer success. Leave malformed, mismatched, or unsafe files untouched and block admission.
- **Reason:** `FinishWithEvidence` durably writes `result.json` before appending the `FINISHED` record, so a supervisor crash can leave a useful but uncommitted result. Preserve that evidence without treating it as authoritative.
- **Affected contracts:** SPEC §§10.1, 13.1, 14.2; MV-006, T19.
- **Verification:** recovery tests cover valid uncommitted-result preservation through `RunDaemon` startup, reuse of an existing durable backup, backup-content collision, malformed content, and run-ID mismatch. Full race tests, pinned QEMU probes, vet, Linux/Darwin builds, and Darwin compile checks passed.
- **Open evidence:** full Cloud restart survival, detached-descendant handling, and non-Linux recovery remain open; this is not T19 acceptance.

## D-103 · Retry Linux process identity across exec transitions

- **Date:** 2026-12-12
- **Status:** implemented and verified with a deterministic race regression and pinned QEMU.
- **Decision:** when `/proc/PID/cmdline` is temporarily empty or incomplete while a directly launched QEMU enters or exits `exec`, retry reads for at most 250 ms. Treat a vanished PID as gone; if the command line remains malformed or disagrees with the persisted argv digest, fail closed without signaling it.
- **Reason:** `cmd.Start` can return before the child exec has populated `/proc/PID/cmdline`, and the kernel can clear command-line memory during process exit. A single immediate read made an otherwise valid QEMU identity intermittently fail.
- **Affected contracts:** SPEC §14.2; MV-006, T19.
- **Verification:** a deterministic test returns an incomplete command line once and a complete one on retry. An initial pinned QEMU probe exposed the exec-transition race; after the bounded retry was added, pinned QEMU orphan recovery and prelaunch resume probes passed, as did the full repository race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test compile.
- **Open evidence:** this Linux `/proc` behavior is compile-only on Darwin and does not establish Cloud machine restart survival or T19 acceptance.

## D-104 · Block recovery on surviving detached QEMU descendants

- **Date:** 2026-12-12
- **Status:** implemented and verified with detached-descendant fixtures, pinned QEMU, and the full Linux race suite.
- **Decision:** before sending QMP quit to a live, verified Linux QEMU orphan, scan `/proc` and snapshot its live descendants by PID and process start-time ticks. Refresh the set while QEMU is being stopped. After QEMU's dedicated process group exits, continue checking the captured identities, including descendants that changed session or process group. If one remains live, leave it untouched and block finalization and new-run admission. A reused PID does not count as the captured process.
- **Reason:** process-group checks alone miss a child that calls `setsid`; stopping the QEMU parent can reparent that still-running child and otherwise allow recovery to finalize while run-owned work remains.
- **Affected contracts:** SPEC §14.2; MV-006, T19.
- **Verification:** a Linux fixture starts a child in a separate session, captures its PID/start-time identity, exits the root process, and confirms recovery detects the surviving child without signaling it. After test cleanup, the same bounded wait passes. The recovery regressions and pinned QEMU orphan/resume probes pass; full repository race tests, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test compilation pass.
- **Open evidence:** descendants already reparented before recovery, or reparented in the interval between the last scan and QEMU exit, cannot be identified through the process tree. This does not discover workspace-wide helpers, satisfy T19, or establish Cloud restart survival.

## D-105 · Enforce the configured pre-job VM idle deadline

- **Date:** 2026-12-12
- **Status:** implemented and verified with deadline/config regressions and the full host-side suite.
- **Decision:** propagate the runtime idle timeout into daemon config v9. Start a host-monotonic deadline when the selected readiness gate becomes durable (`OS_READY` for the OS probe or `VALIDATION_READY` for native-smoke). At expiry, atomically move the run to `STOPPING` so a racing job cannot dispatch, stop QEMU, and finalize `TIMED_OUT` with `VM_IDLE_TIMEOUT` and the recorded `pre_job_idle` deadline/timeout.
- **Reason:** runtime configuration already requires a bounded idle value, but the run-owned supervisor did not consume it; a ready VM could remain alive indefinitely after `vm start` returned.
- **Affected contracts:** SPEC §§8.1, 8.3, 13.2; MV-006/MV-008.
- **Verification:** daemon-config validation/round-trip tests cover the required timeout field and bounds, including rejection of a missing value; run-config resolution checks transfer of the configured idle value; monotonic-deadline tests prove time elapsed since readiness is consumed even if the timer is started later; a journal regression confirms expiry durably moves a ready run to `STOPPING`; state tests ensure a running job is not expired as idle. The full Linux race suite, pinned QEMU orphan-recovery/resume probes, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test compilation pass.
- **Open evidence:** Cloud supervisor survival across CLI disconnect/restart and actual macOS readiness were not qualified. Recovery after a supervisor/Cloud interruption still finalizes the run as interrupted; it does not resume an old VM or reset its idle budget.

## D-106 · Admit new guest jobs only after validation readiness

- **Date:** 2026-12-12
- **Status:** implemented and verified with service regressions and the full host-side suite.
- **Decision:** before creating a durable job acceptance, require the run to be in `VALIDATION_READY`. Recheck readiness after acceptance and immediately before recording `JOB_RUNNING`/dispatch intent. Existing accepted, active, completed, or uncertain jobs retain their idempotent response behavior.
- **Reason:** a control request arriving before readiness could previously create a durable dispatch intent and then fail the lifecycle transition, classifying work that never reached the guest as uncertain.
- **Affected contracts:** SPEC §§8.1, 8.2, 10, 12; MV-006/MV-007.
- **Verification:** service tests confirm that a pre-readiness request leaves no job record or dispatch intent, and that an active retry still returns the existing job while readiness no longer admits new jobs. The full Linux race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test compilation pass.
- **Open evidence:** no guest executed; actual macOS readiness and Cloud supervisor lifetime remain unqualified.

## D-107 · Exercise idle expiry through the run-owned daemon

- **Date:** 2026-12-12
- **Status:** implemented and verified with a repeated Linux daemon integration regression.
- **Decision:** retain an internal readiness-probe seam so the daemon lifecycle can be exercised with synthetic readiness evidence. Use a synthetic immutable image tuple, qemu-img shim, and QMP process helper to test the real idle timer, journal finalization, and owned-process cleanup without claiming guest execution.
- **Reason:** pure deadline and journal-transition tests did not prove that the event loop actually armed the timer, finalized `VM_IDLE_TIMEOUT`, and stopped its owned process.
- **Affected contracts:** SPEC §§8.1, 8.3, 10, 14; MV-006.
- **Verification:** the end-to-end `RunDaemon` fixture reached synthetic `OS_READY`, expired its one-second idle budget, finalized `TIMED_OUT`/`VM_IDLE_TIMEOUT` with the `pre_job_idle` deadline, and confirmed QEMU helper exit. The regression passed three repeated race-instrumented runs and the full repository race suite. Vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test compilation passed.
- **Open evidence:** the readiness callback and QMP endpoint are synthetic; no macOS guest ran and actual SSH readiness remains untested. Cloud supervisor lifetime and native Darwin execution remain unqualified.

## D-108 · Record configured readiness and job deadlines

- **Date:** 2026-12-12
- **Status:** implemented and verified with deadline regressions and the full host-side suite.
- **Decision:** record `guest_os_ready` and `guest_job` in run phase-deadline evidence. Build the OS_READY context and its recorded UTC deadline from the same host `time.Time`; do the same for the global user-job context. The user-job deadline covers archive staging, runner deployment, transfer, commands, and collection. Existing native-readiness and pre-job-idle deadlines retain their current monotonic contexts and evidence.
- **Reason:** configured readiness and job deadlines already bounded execution, but their final run record omitted the phase deadline and duration, making timeout evidence incomplete.
- **Affected contracts:** SPEC §§8.3, 11.1–11.2, 13.2; MV-006/MV-007.
- **Verification:** regression tests compare the serialized OS_READY deadline with the actual context deadline, verify the synthetic daemon result includes its configured OS_READY timeout, and force a job to time out during runner deployment while checking the job result and recorded global deadline. Three race-instrumented repeats, the full repository race suite, vet, Linux builds, Darwin/arm64 cross-builds, Darwin supervisor test compilation, formatting, and diff checks pass.
- **Open evidence:** the job timeout test uses a synthetic deploy operation and ends before guest dispatch; no macOS guest, SSH readiness, Darwin runtime, or Cloud restart-resumption behavior was exercised.

## D-109 · Wait for job cancellation and run cleanup

- **Date:** 2026-12-12
- **Status:** implemented and verified with CLI control-socket regressions and the full host-side suite.
- **Decision:** `macemu job cancel` waits, within the configured shutdown bound, until the durable job state is `completed` or `result_unknown`, then waits for the final run journal. If finalization is rejected only because QEMU is still stopping, retry it until the same bounded cleanup wait expires. `job status` remains an immediate state query.
- **Reason:** the cancellation endpoint can acknowledge a cancellation request while guest cleanup and QEMU shutdown are still active; returning success with a `running` job did not meet the V1 synchronous command contract.
- **Affected contracts:** SPEC §§10, 13.2; MV-006/MV-007.
- **Verification:** a synthetic Unix control-socket regression verifies `job cancel` first requests cancellation, polls the job status, and returns only after a terminal result; the paired `job status` regression still returns the current running state. Existing Ctrl-C and final-run-result tests pass. Full Linux race tests, vet, Linux builds, Darwin/arm64 cross-builds and supervisor test compilation pass.
- **Open evidence:** the control-socket fixture is synthetic. No guest SSH, actual macOS execution, native Darwin runtime, or Cloud executor lifetime was tested.

## D-110 · Collect available artifacts after job cancellation

- **Date:** 2026-12-12
- **Status:** implemented and verified with a cancellation regression and the full host-side suite.
- **Decision:** run artifact collection in a context derived from the supervisor lifetime and bounded by the original global job deadline. Cancelling a user job stops command execution but does not immediately cancel collection of results already available in the guest. Supervisor shutdown and expiry of the global job deadline still cancel collection.
- **Reason:** the command and collection stages shared the user-cancellable context, so an explicit cancellation could make the collection stage fail immediately even when the guest session and output directory remained available. SPEC §14.1 requires a bounded attempt to collect available results during shutdown.
- **Affected contracts:** SPEC §§11.1, 13.1, 14.1; MV-006/MV-007.
- **Verification:** a race-instrumented service regression cancels a dispatched command, confirms the collector receives a live context, persists a completed collection, and retains `CANCELLED` as the job outcome. The regression passed five consecutive runs. Full Linux race tests, `go vet ./...`, Linux builds, Darwin/arm64 cross-builds, and Darwin supervisor test compilation pass.
- **Open evidence:** collection uses a synthetic service operation; no guest SSH, actual macOS artifact transfer, Darwin runtime, or Cloud executor lifetime was exercised.

## D-111 · Preserve guest execution evidence through cleanup failure handoff

- **Date:** 2026-12-12
- **Status:** the service-to-run-finalizer handoff and full synthetic `RunDaemon` journal integration are implemented and verified by D-112.
- **Decision:** assert that a guest job cleanup error reaches the run finalizer together with the durable job result, while the job and run outcomes become infrastructure errors and the successful guest exit evidence remains present.
- **Reason:** an infrastructure failure after command completion must not erase the observed guest outcome; the SPEC requires both a failed overall result and preserved command evidence.
- **Affected contracts:** SPEC §§13.1, 13.2, 14.1; MV-006/MV-007.
- **Verification:** the cleanup-failure regression passed five race-instrumented runs and confirms the durable job result and finalizer callback both retain guest outcome `passed`, exit code 0, `GUEST_JOB_TREE_CLEANUP_FAILED`, and the cleanup error. The full host-side race suite, vet, Linux/Darwin builds, and Darwin supervisor test compilation pass.
- **Open evidence:** D-112 covers the run journal using synthetic QMP/readiness/job adapters. No macOS guest, actual guest cleanup, or artifact transfer was exercised.

## D-112 · Finalize RunDaemon after guest-job cleanup

- **Date:** 2026-12-12
- **Status:** implemented and verified with a synthetic `RunDaemon`/QMP integration and the full host-side suite.
- **Decision:** signal the supervisor event loop when the job finalizer has stopped QEMU, completed run-disk cleanup, and stored the pending run result. Bound reads of cgroup and procfs host-evidence files so unusual pseudo-file read behavior cannot stall durable run-result encoding; obtain the CPU affinity observation from `/proc/self/status`.
- **Reason:** a job-driven transition to `STOPPING` could stop the VM yet leave `RunDaemon` waiting for another lifecycle event, preventing run-journal finalization. Unbounded reads of kernel pseudo-files could also hold result encoding indefinitely in this Cloud environment.
- **Affected contracts:** SPEC §§13.1, 13.2, 14.1; MV-006/MV-007.
- **Verification:** a run-owned integration fixture starts the real daemon with synthetic OS/native readiness and QMP, submits a job over the control socket, records guest success, injects guest-tree cleanup failure, then verifies a finalized `INFRASTRUCTURE_ERROR` run result with `GUEST_JOB_TREE_CLEANUP_FAILED`, guest outcome `passed`, exit code 0, and QEMU/process/socket/base cleanup evidence. The focused test passed in 0.16 seconds. A size-limit test covers bounded host-evidence reads. The full `go test -race -timeout=180s ./...` suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test compilation passed.
- **Open evidence:** the guest and all readiness/QMP/job adapters are synthetic; this does not establish guest SSH, actual macOS execution, native Darwin runtime, real artifact transfer, or M4 acceptance.

## D-113 · Exercise job cancellation through RunDaemon

- **Date:** 2026-12-12
- **Status:** implemented and verified with a repeated synthetic `RunDaemon`/control-socket cancellation integration and the full host-side suite.
- **Decision:** exercise cancellation through the production run control socket while a dispatched synthetic guest command is active. Require the durable job result and finalized run journal to retain cancellation as the primary outcome and to confirm run-owned cleanup.
- **Reason:** service-level cancellation and CLI wait tests did not verify that a live `RunDaemon` stopped the guest process, completed job cleanup, exited its event loop, and recorded the correct run-level cancellation phase.
- **Affected contracts:** SPEC §§10, 13.1, 13.2, 14.1; MV-006/MV-007; T13.
- **Verification:** a synthetic QMP/readiness/job fixture submits a job through the control socket, blocks its command adapter until `job_cancel`, then verifies a completed `CANCELLED` job, a `CANCELLED` run journal with `cancellation_phase=guest_job`, and confirmed QEMU process, socket, and base-image cleanup. The new cancellation and D-112 cleanup-failure tests passed five consecutive race-instrumented runs. The full race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test compilation passed.
- **Open evidence:** these are host-controller tests with synthetic guest operations. Actual macOS cancellation semantics, SSH loss, guest process cleanup, artifact collection over SSH, and M4 acceptance remain unverified.

## D-114 · Probe offline-validation networking from an ARM64 guest

- **Date:** 2026-12-12
- **Status:** SSH forwarding reproduced; the D-114 public TCP failure is not attributable to QEMU, while D-145 separately reproduces local-host isolation; macOS guest behavior remains open
- **Decision:** generate guest traffic through the exact `restrict=on,ipv6=off` user-network and loopback SSH-forward options used by `internal/supervisor/network.go`, using a temporary Alpine ARM64 guest on QEMU TCG.
- **Reason:** D-051 verified the generated arguments and QEMU startup, but had not sent guest traffic. A guest-level check records SSH-forward and external-connection outcomes; a separate unrestricted control is needed to attribute an external failure to QEMU.
- **Affected contracts:** SPEC §§7.4, 8, 15.2; MV-006; T20.
- **Verification:** on Cloud Linux/amd64 with QEMU 11.1.50, the guest reached `10.0.2.15/24` with default route `10.0.2.2`. OpenSSH key authentication through `127.0.0.1:24222` to guest port 22 completed and ran a remote command. The guest's TCP connection to `1.1.1.1:443` failed with exit 1 while `restrict=on`; IPv6 was disabled and its default route was blackholed. D-145 later repeated external probes with `restrict=off` and from the host; they also failed, so this observation does not isolate QEMU's restriction effect. Original QEMU, kernel, initramfs, APK, command, and output identities are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-offline-network-2026-12-12-01.md`.
- **Open evidence:** the guest used QEMU `virt` and Alpine Linux, not the VMapple machine or actual macOS. D-145 reproduces QEMU's local TCP/UDP host-isolation effect, but public external egress remains confounded by the Cloud/upstream path. T20/M2 behavior still needs the applicable macOS guest. Provisioning mode remains unimplemented.

## D-115 · Reject an SSH server host-key change

- **Date:** 2026-12-12
- **Status:** real OpenSSH key-change rejection reproduced against a temporary Linux guest; macOS boot and its key-enrollment lifecycle remain open
- **Decision:** verify an enrolled host key through the same strict OpenSSH option set used by `internal/guestprobe`, then rotate the server key and require verification to fail without modifying the known-hosts file.
- **Reason:** the existing classifier tests used an SSH shim. A real host-key change checks OpenSSH's behavior and confirms the pinned trust record is not silently replaced.
- **Affected contracts:** SPEC §§7.4, 8, 15.2; MV-006; T21.
- **Verification:** an initial key-authenticated connection enrolled the fixture key. After replacing the Dropbear Ed25519 host key at the same address and port, OpenSSH with `StrictHostKeyChecking=yes` exited 255 with `REMOTE HOST IDENTIFICATION HAS CHANGED` and `Host key verification failed`. The requested remote command did not run, and the known-hosts file hash remained unchanged. Focused guestprobe classifier/deployment tests passed under `go test -race`. Full commands, host-key fingerprints, and output are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-ssh-hostkey-change-2026-12-12-01.md`.
- **Open evidence:** the server was a temporary Dropbear process in an Alpine Linux guest, not macOS. This reproduces host-side OpenSSH trust behavior but does not qualify macOS bootstrap or M2/M4 execution.

## D-116 · Rotate each run clone to a per-run SSH identity

- **Date:** 2026-12-12
- **Status:** implemented in the production guest-job path; key rotation and revocation reproduced against a disposable Linux SSH guest. Actual macOS T23 evidence remains open.
- **Decision:** for each fresh run clone, use the baseline bootstrap identity only to install a newly generated Ed25519 public key, prove the new identity can reconnect, atomically remove bootstrap authorization from that writable clone, prove the per-run identity still works, and prove bootstrap authentication fails. Keep the host private key in a mode-0700 child directory of the private run directory, use only that identity for job deployment, transfer, execution and collection, and remove it during run finalization after QEMU exits.
- **Reason:** the prior job service reused the long-lived baseline bootstrap client key for user jobs, violating SPEC §9.3 and T23. The immutable baseline still needs its public bootstrap authorization so each new clone can rotate independently.
- **Affected contracts:** SPEC §§9.3, 13, 14; MV-006/MV-007; T23.
- **Verification:** the opt-in real-SSH integration passed against a disposable Alpine ARM64 guest on QEMU 11.1.50 TCG: it added the run key, reconnected after bootstrap revocation, rejected the bootstrap identity, left only the run public key in `authorized_keys`, preserved the enrolled host-key file, and removed the host private key during test cleanup. Follow-up hardening makes key detection ignore comments and inserts a separator when the baseline file lacks a final newline; regression tests cover both cases and passed under the race detector. The final `go test -race -timeout=180s ./...`, `go vet ./...`, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. The initramfs lacked `grep` and `awk` symlinks; BusyBox applet symlinks were added only inside the disposable test guest. Commands, hashes, and output are in `sources.lock.json` and `../macemu-private/evidence/mv006-per-run-auth-2026-12-12-01.md` and `.log`.
- **Open evidence:** Darwin/macOS `sshd` and shell behavior, the production qualified baseline, and the complete macOS clone lifecycle were not available. This Linux guest reproduction does not satisfy T23 or M2 acceptance. Apple image-use status remains undetermined and does not gate independent technical implementation.

## D-117 · Reject passed-run evidence after forced QEMU shutdown

- **Date:** 2026-12-12
- **Status:** implemented and race-tested in run-result validation; actual baseline promotion remains unimplemented.
- **Decision:** a run may be reported `PASSED` only when QEMU exited normally through the observed guest-powerdown path, with `guest=true` shutdown evidence, no forced escalation, and exit code 0. A successful native-smoke observation does not override a later QMP quit, TERM, KILL, timeout, or interrupted shutdown.
- **Reason:** the pass validator checked the observed guest-shutdown boolean but did not reject `StopResult.Forced` or require that the final QEMU exit used the guest-powerdown method. A shutdown event followed by forced escalation could therefore be mistaken for clean completion.
- **Affected contracts:** SPEC §§14.1, 16.1; MV-006; T24.
- **Verification:** the T24 regression supplies passing job and native-smoke evidence plus an otherwise complete cleanup record, then changes the stop result to forced `qmp-quit`; `validatePassedRunEvidence` rejects it with an unforced guest-initiated-exit requirement. The same fully evidenced fixture accepts the unforced `guest-powerdown` stop. The focused race test and final full repository race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. Evidence and source digests are recorded in `sources.lock.json` and `../macemu-private/evidence/mv006-forced-stop-pass-guard-2026-12-12-01.md` and `.log`.
- **Open evidence:** this guards run-level `PASSED` reporting only. There is no end-to-end baseline promotion/sealing command, and the backend disk-flush contract remains unverified; T24/M2 baseline qualification is not accepted.

## D-118 · Recover the original job after a lost control response

- **Date:** 2026-12-12
- **Status:** implemented and race-tested through the production RunDaemon control socket; guest execution remains synthetic.
- **Decision:** if the client closes the Unix control connection after sending `job_run`, the supervisor-owned job continues. An identical request returns the original job record; it does not create a second dispatch or execute the command again. The store remains the source of truth after the response is lost.
- **Reason:** the service-level store already prevented dispatch replay after reopen, but the production control path lacked a regression for the lost-response-and-retry sequence required by T25.
- **Affected contracts:** SPEC §§10.1, 13.1; MV-006/MV-007; T25.
- **Verification:** the test closes the client socket after writing the request, waits until the command has been acknowledged and started, retries the exact request, and observes the same running job ID. After release, the durable store is `completed` and the execution adapter was called exactly once. The regression passed five race-instrumented runs; the full repository race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. Detailed results and hashes are in `sources.lock.json` and `../macemu-private/evidence/mv006-lost-job-response-2026-12-12-01.md` and `.log`.
- **Open evidence:** the test uses synthetic QMP and guest operations. Its QEMU helper exits through forced QMP quit, so the run-level result is `INFRASTRUCTURE_ERROR` while the durable job record remains completed. No real macOS command, SSH loss, Cloud process restart, or T25 guest execution was exercised.

## D-119 · Reject native-smoke success-token mismatches after exit 0

- **Date:** 2026-12-12
- **Status:** implemented and race-tested in the host controller; actual macOS native readiness remains unverified.
- **Decision:** native readiness fails when the smoke executable exits normally with status 0 but prints anything other than the exact fixed success token. Preserve the failed `success_token_exact` assertion in the finalized run evidence.
- **Reason:** a successful process exit alone does not establish that the native smoke program produced the expected result; T26 requires readiness failure and the specific failed assertion to remain inspectable.
- **Affected contracts:** SPEC §§7.2, 15.2; MV-006/MV-007; T26.
- **Verification:** a guest-probe response fixture returns a valid ARM64 executable and exit code 0 with a deliberately wrong stdout token. `waitForNativeReadiness` returns a failed evaluation with an explicit `success_token_exact` reason. A production `RunDaemon` integration then confirms the run finishes `BLOCKED`, never enters `VALIDATION_READY`, and persists the same assertion and reason in its run result. Existing T27 controller tests cover multiple successful commands, early nonzero exit, signal termination, per-command records, and marking later commands `not_started`. Focused readiness/journal race tests passed five runs, the production daemon regression passed three runs, and the T27 job-package tests passed three runs. The complete race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed; commands and digests are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-native-smoke-exit-zero-mismatch-2026-12-12-01.md` and `.log`.
- **Open evidence:** the probe response, executable, QEMU readiness and guest are synthetic. No macOS native-smoke execution or M3/M4 acceptance is claimed.

## D-120 · Keep Cloud Go verification off the workspace overlay

- **Date:** 2026-12-12
- **Status:** implemented and exercised in the Linux Cloud environment.
- **Decision:** provide `scripts/run-full-suite-cloud.sh` to run the race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile with Go's temporary files, test temporary directories, and caches on a short-path writable tmpfs by default.
- **Reason:** a verification attempt using the default `/tmp` on the nearly full workspace overlay failed with `ENOSPC`; pointing test sockets under a nested tmpfs directory also exceeded Unix-domain socket path limits. Verification should keep generated files off the constrained overlay while preserving short socket paths.
- **Affected contracts:** MV-006 Cloud-host validation procedure; no SPEC acceptance claim.
- **Verification:** `bash -n scripts/run-full-suite-cloud.sh` and the script itself pass in Linux/amd64 with Go 1.26.5. The complete race suite passes, vet reports no diagnostics, both Linux and Darwin/arm64 builds pass, and the Darwin supervisor test binary compiles. Detailed output and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-cloud-tests-tmpfs-2026-12-12-01.md` and `.log`.
- **Boundary:** this reduces verification scratch usage on the workspace overlay; it does not increase restore-output capacity, supply Apple TSS responses, boot macOS, or qualify M2/M3/M4.


## D-121 · Exercise forced shutdown through RunDaemon after native readiness

- **Date:** 2026-12-12
- **Status:** implemented and race-tested through the production `RunDaemon` control path with synthetic readiness and QEMU fixtures.
- **Decision:** retain passing native-smoke evidence while a forced control-socket shutdown finalizes the run as `CANCELLED`; require cleanup evidence to show forced process exit without guest powerdown or guest shutdown.
- **Reason:** D-117 tested the pass validator in isolation. The run-owned lifecycle also needs to prove that passing readiness cannot turn a forced stop into a successful run.
- **Affected contracts:** SPEC §§14.1, 16.1; MV-006; T24.
- **Verification:** the production daemon integration reached synthetic `VALIDATION_READY`, injected passing native-smoke evidence, sent `stop`, and verified the finalized journal and `StopResult`. It passed three consecutive race-instrumented runs. The full host race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. Commands and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-forced-shutdown-rundaemon-2026-12-12-01.md` and `.log`.
- **Open evidence:** all readiness/QEMU behavior was synthetic. No macOS guest or real guest powerdown was tested; end-to-end baseline promotion/sealing and the backend disk-flush contract remain unimplemented/unverified, so T24/M2 acceptance remains open.


## D-122 · Exercise T27 command sequences through RunDaemon

- **Date:** 2026-12-12
- **Status:** implemented and race-tested through the production run control socket with a synthetic guest command runner.
- **Decision:** cover successful multi-command execution, early nonzero exit, and signal termination at the durable `RunDaemon` result boundary. Require per-command states and captured output digests to survive finalization, and require later commands to remain `not_started` after failure.
- **Reason:** T27's job-package tests verified sequencing, but did not exercise the production supervisor dispatch, result persistence, and run-journal handoff together.
- **Affected contracts:** SPEC §§13.1, 14.1; MV-007; T27.
- **Verification:** all three cases pass through the Unix control socket and persist expected job outcomes, aggregate exit/signal data, individual statuses, and retained stdout/stderr bytes and digests. The focused race test passed three repetitions. The full host race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. Details and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-rundaemon-t27-command-sequences-2026-12-12-01.md` and `.log`.
- **Boundary:** the QMP and guest runner are synthetic. The QEMU helper's shutdown escalates through forced QMP quit, so the run-level result is `INFRASTRUCTURE_ERROR` while the durable job result preserves the tested T27 outcomes. This does not establish macOS execution or M4 acceptance.

## D-123 · Propagate QEMU shutdown flush errors to the process exit status

- **Date:** 2026-12-12
- **Status:** implemented and verified against the pinned QEMU 11.1.50 source and Linux build.
- **Decision:** make the default QEMU main loop return a failure status when `vm_shutdown()` reports a nonzero drain/flush result, while preserving an earlier nonzero exit status and the existing `void qemu_cleanup(int)` compatibility entry.
- **Reason:** the pinned QEMU cleanup path called `vm_shutdown()`, which drains and flushes block devices, then ignored its result before exiting with the original main-loop status. A storage flush failure could therefore leave the QEMU process status successful.
- **Affected contracts:** SPEC §§14.1, 16.1; MV-006; T24 backend path. This does not change T24 acceptance requirements.
- **Verification:** the local patch applies without fuzz to the pinned QEMU source archive. The Linux QEMU target rebuilt with six incremental Ninja actions and no compiler warnings. A `blkdebug` flush-to-disk EIO probe verifies a completed synthetic block write, normal-flush exit 0, and injected-failure diagnostic plus exit 1. The same test detects the unmodified binary's incorrect exit 0. The existing QEMU vmapple/QCOW2 prelaunch integration passed with the patched binary. The full Cloud Go suite, vet, Linux/Darwin-arm64 builds, and Darwin supervisor test compile passed. Digests and output are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-qemu-clean-shutdown-flush-2026-12-12-01.md` and `.log`.
- **Boundary:** QEMU `quit` is forced termination and the tests use synthetic disks; no guest instructions or macOS ran. This verifies process-status propagation only. A guest-initiated clean shutdown contract and T24/M2/M4 acceptance remain open.

## D-124 · Reject nonzero QEMU shutdown exit in supervisor finalization

- **Date:** 2026-12-12
- **Status:** implemented and verified with a synthetic QEMU helper and production `RunDaemon` integration.
- **Decision:** any confirmed QEMU process exit status other than zero is a shutdown/finalization error, even if the QMP event stream also contains `SHUTDOWN guest=true`. Preserve both observations in `StopResult` and the final run result. A passing guest job remains recorded as guest evidence, but its run cannot be reported `PASSED` after a failed QEMU exit.
- **Reason:** D-123 makes QEMU return nonzero for a block-device drain/flush failure. The supervisor previously recorded that exit code, and its pass validator rejected it, but ordinary job finalization did not treat the nonzero status as a cleanup error. This could leave a failed QEMU shutdown under a successful guest-job outcome without a run-level infrastructure classification.
- **Affected contracts:** SPEC §§14.1, 16.1; MV-006; T24 backend shutdown path.
- **Verification:** the focused race regressions passed three times. A QEMU helper emits `SHUTDOWN guest=true` and exits 1; direct stop evidence retains the event and reports the nonzero exit, and a production `RunDaemon` job run finalizes as `INFRASTRUCTURE_ERROR` while retaining guest-job success. The run-result validator independently rejects exit code 1 with otherwise passing acceptance evidence. The full Cloud suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. Commands, source digests, and output are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-qemu-exit-failure-rundaemon-2026-12-12-01.md` and `.log`.
- **Boundary:** the job, readiness, and QEMU helper are synthetic; the QEMU helper is not the patched emulator binary. No guest shutdown or macOS execution occurred. End-to-end baseline promotion/sealing is not implemented, and T24/M2/M4 acceptance remains open.

## D-125 · Reproduce guest-initiated QEMU poweroff on a Linux guest

- **Date:** 2026-12-12
- **Status:** reproduced with the pinned patched QEMU binary and a pinned Alpine ARM64 test kernel/initramfs.
- **Decision:** add a re-runnable probe that boots a minimal Linux guest under TCG, requests poweroff from inside the guest, and requires both QMP `SHUTDOWN guest=true` evidence and QEMU exit status 0. Run the QEMU child with a small environment allowlist, private temporary HOME/TMPDIR, and no guest network.
- **Reason:** D-123 verified QEMU's flush-error exit status using forced QMP `quit`; that did not exercise a guest-initiated shutdown. D-124 verified that the supervisor rejects nonzero exits, but did not prove the normal guest poweroff path emits the expected event and exits normally.
- **Affected contracts:** SPEC §§14.1, 16.1; MV-006; backend shutdown evidence relevant to T24.
- **Verification:** `scripts/probe-qemu-guest-poweroff.py` verified the pinned Alpine kernel and initramfs digests, replaced `/init` in a temporary test copy, booted QEMU SHA-256 `fa811766072937e49166dfa484b35c1e684f9088426f60bd02835ac9860e89a8`, observed the guest marker and `SHUTDOWN guest=true` with reason `guest-shutdown`, and recorded QEMU exit code 0. The full Cloud Go race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation passed. The recorded result and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-qemu-guest-poweroff-2026-12-12-01.md` and `.log`.
- **Boundary:** this is an Alpine Linux guest with no persistent disk. It does not validate the macOS poweroff path, root/aux flush completion, baseline promotion/sealing, or T24/M2/M4 acceptance. Cloud host identity and applicable Apple authorization remain undetermined.

## D-126 · Combine guest poweroff with backend flush-fault injection

- **Date:** 2026-12-12
- **Status:** reproduced with patched QEMU and a stock-QEMU negative control.
- **Decision:** extend the Alpine poweroff probe with a QEMU `blkdebug` raw block device. Before resuming the guest, write a known block through QEMU's HMP `qemu-io`; then require the guest to power off and QMP to report `SHUTDOWN guest=true`. Require exit 0 with normal flush and the shutdown-flush diagnostic plus exit 1 when `flush_to_disk` returns EIO.
- **Reason:** D-123 fault-injected QEMU shutdown after host-issued QMP quit; D-125 observed a guest-initiated exit without a disk. Running both mechanisms together verifies that a real guest poweroff event coexists with the backend's ability to report flush failure, and that the probe detects the original stock-QEMU bug.
- **Affected contracts:** SPEC §§14.1, 16.1; MV-006; backend clean-shutdown evidence relevant to T24.
- **Verification:** the patched QEMU hash `fa811766072937e49166dfa484b35c1e684f9088426f60bd02835ac9860e89a8` passed normal and injected-error cases. Both observed `SHUTDOWN guest=true` and retained the 512-byte test pattern; normal exit was 0, injected-error exit was 1 with `VM shutdown failed with error`. Stock QEMU hash `0513684f23c3adb2926e3374b02e72e94b436b90ce4f05c67a98471e06ad8d08` exited 0 with empty stderr for the injected failure, and the probe rejected it. The full Cloud suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. Evidence and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-qemu-guest-poweroff-flush-2026-12-12-01.md` and `.log`.
- **Boundary:** the guest is Alpine Linux and the block device is synthetic. This does not validate a macOS guest, its real shutdown path, the production root/aux pair, baseline promotion/sealing, or T24/M2/M4 acceptance. Cloud host identity and applicable Apple authorization remain undetermined.

## D-127 · Bind QEMU flush-probe results to backend profiles

- **Date:** 2026-12-12
- **Status:** implemented and validated with the pinned patched QEMU bundle and the Cloud full suite.
- **Decision:** require `--flush-evidence` for backend profile creation. Parse a bounded strict report, require the normal guest-shutdown/exit-0/write-persisted case and injected flush-error/diagnostic/exit-1/write-persisted case, require the report QEMU SHA-256 to match the selected executable, and embed both report bytes and digest in the private profile. Revalidate the report when profiles are read, verified, written, and resolved by `vm start`.
- **Reason:** D-126 demonstrated the Linux guest path but the result was not connected to the backend profile consumed by managed runs. Binding the evidence prevents accidental profile/QEMU mismatch and lets run admission recheck the same probe result.
- **Affected contracts:** SPEC §§10, 11, 14.1, 16.1; MV-006; backend clean-shutdown evidence relevant to T24.
- **Verification:** schema/parser and CLI regressions cover malformed outcomes, QEMU mismatch, changed report bytes, and profile create/verify. The schema-v1 patched-QEMU probe passed; the stock QEMU mismatch was rejected, while a scratch patched-QEMU profile passed create and verify. Full race suite, vet, Linux build, Darwin/arm64 cross-build and test compilation all passed. Exact output and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-qemu-flush-profile-2026-12-12-01.md` and `.log`.
- **Boundary:** the report is unsigned and local; its hash binds embedded content but does not attest against a profile creator who fabricates evidence. The test is Alpine Linux plus a synthetic block device. It does not establish macOS root/aux flush safety, baseline sealing, T24/M2/M4 acceptance, or Apple authorization.

## D-128 · Retain explicitly budgeted run disks as promotion candidates

- **Date:** 2026-12-12
- **Status:** implemented and validated with Linux race tests and the Cloud verification script.
- **Decision:** add optional runtime `storage.retain_for_promotion`, defaulting to false and requiring native-smoke v1. When enabled, preflight reserves a complete root-virtual-size plus AUX copy in addition to the run disks. The supervisor independently compares that configured reserve to the prepared root virtual size plus AUX size before starting QEMU, so hand-authored daemon configs cannot understate the copy budget. Retain the private writable root/AUX pair only when the guest job and native-smoke evidence pass, OS_READY evidence validates, QEMU exits unforced through observed guest powerdown with status 0, the immutable base tuple remains verified, and both run files are private, regular, correctly sized, synced, and contained in the run directory. Record `run_disks_retained` in final cleanup evidence. Failed checks follow ordinary disk cleanup.
- **Reason:** SPEC §§14.3 and 16.1 allow an explicitly requested, budgeted run pair to be preserved for later promotion, while requiring independent proof before sealing. Keeping candidate retention separate from promotion makes the source disks available without treating a guest job result or clean process exit as sufficient qualification.
- **Affected contracts:** SPEC §§11.1, 14.3, 16.1; MV-006; T24.
- **Verification:** focused supervisor/runtimeconfig/runconfig race tests pass. Production `RunDaemon` fixtures verify retention after passing synthetic native-smoke/job evidence and clean guest powerdown, cleanup after QEMU exit status 1, and pre-QEMU blocking plus cleanup when the configured full-copy reserve is absent. A direct daemon-config unit test rejects an unknown or understated reserve. The positive direct fixture intentionally lacks runconfig provenance and remains `INFRASTRUCTURE_ERROR`; it verifies that retained disks are marked as non-promotable evidence. Resolver tests verify the extra full-copy storage reserve. The Cloud script passes the full Go race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test compilation. Source hashes and logs are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-run-disk-retention-2026-12-12-01.md` and `.log`.
- **Boundary:** the supervisor fixture uses synthetic image files, native-smoke evidence, and a QEMU protocol shim. No macOS root/aux pair was retained. No promotion/sealing command is implemented yet; a future promoter must require a final `PASSED` run, revalidate the backend flush-profile evidence and tuple, then create and verify a new immutable baseline. T24/M2/M4 acceptance remains open.

## D-129 · Freeze retained run disks as an unverified lineage snapshot

- **Date:** 2026-12-12
- **Status:** implemented and validated with race tests plus a pinned QEMU image-conversion integration using synthetic disks.
- **Decision:** add `macemu image snapshot` for a complete, integrity-checked `PASSED` run that explicitly retained its disks under native-smoke v1. Revalidate the source image and backend profile against build/runtime/run-result digests, require matching guest identity and clean guest-initiated QEMU exit, flatten the run QCOW2 overlay to a sparse raw root with the pinned `qemu-img`, strictly compare logical disk contents, copy AUX and machine ECID metadata, then publish a create-only immutable tuple with parent/run/backend/disk lineage. The tuple is always `unverified`, has no backend compatibility entries or bootstrap credential references, and is rejected by VM startup.
- **Reason:** retain immutable, auditable bytes from a passing candidate run without confusing a useful snapshot with the full baseline qualification sequence. The current flush report is explicitly limited to Linux plus a synthetic disk, and guest bootstrap rotation/removal of supplier authentication is not yet established.
- **Affected contracts:** SPEC §§6.3, 6.5, 14.3, 16.1; MV-006; image tuple lineage.
- **Verification:** focused package/manifest/CLI tests pass. The integration ran against the verified patched QEMU and qemu-img profile: a synthetic qualified source tuple was cloned into retained disks, finalized with passing synthetic job/native-smoke evidence and clean guest shutdown, flattened and compared, copied, and published as an unverified tuple. `CheckUsable` rejected the result. The full Cloud race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. Source hashes and command output are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-image-snapshot-2026-12-12-01.md` and `.log`.
- **Boundary:** no macOS guest or actual qualified root/AUX pair was used. This operation is an audit snapshot only, not section 16.1 baseline sealing, T24/M2/M4 acceptance, or an Apple-use assessment. Actual macOS boot remains separately blocked by missing qualified image inputs and Cloud guest evidence; image-use status remains undetermined.

## D-130 · Require baseline-seal provenance on qualified manifests

- **Date:** 2026-12-13
- **Status:** implemented; structural manifest and supervisor regressions pass.
- **Decision:** require `baseline-seal-v1` qualification provenance whenever an image manifest is `qualified`. Bind its parent manifest, final run/result, backend profile and flush report, guest validation, supplier-authentication audit, public bootstrap identity, root/AUX hashes and guest identity. Require the manifest's listed backend and positive authentication-rotation, root/AUX flush, guest-initiated shutdown and QEMU exit-0 outcomes. Reject the qualification object on unverified tuples and prevent a retained-run lineage snapshot from being sealed in place. Also classify forced QEMU termination or absent guest-shutdown evidence as a run infrastructure failure, preserving the separately recorded guest-job result.
- **Reason:** `status: qualified` previously represented complete metadata without naming the §16.1 evidence that was used to seal the baseline. An orderly shutdown and successful guest job are not substitutes for flush and authentication lifecycle evidence.
- **Affected contracts:** SPEC §§6.3, 14.1, 16.1; MV-006; T24.
- **Verification:** manifest tests cover required provenance, strict nested fields, digest/identity/backend bindings and required positive outcomes. Supervisor tests verify T27 multi-command outcomes remain in the job result while forced QMP shutdown changes the run outcome to infrastructure error. Focused manifest, runconfig, qcow2overlay, supervisor, vmapple and image-snapshot package tests pass. Source hashes and commands are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-qualified-manifest-provenance-2026-12-13-01.md` and `.log`.
- **Boundary:** the digests and positive fields are unsigned references, not attestations. This change does not open or validate the referenced evidence files and does not implement the §16.1 seal command. No actual macOS guest or root/AUX flush test ran; the existing D-127 profile still covers Linux and a synthetic disk. T24/M2/M4 and Apple image-use status remain open/undetermined.

## D-131 · Persist per-run SSH authentication rotation evidence

- **Date:** 2026-12-13
- **Status:** implemented; guestprobe race tests pass.
- **Decision:** bind per-run SSH rotation to the supervisor's run ID and persist a private, strict-schema record after the new public key has authenticated, the old bootstrap key has been rejected, and the pinned guest host key has remained unchanged. Record only public-key SHA-256 fingerprints. Update the record after the temporary per-run private key is removed; a cleanup-evidence write failure remains a cleanup error.
- **Reason:** D-130 introduced evidence references, but the existing D-116 rotation results lived only in process memory and could not be inspected by a later seal operation.
- **Affected contracts:** SPEC §§6.3, 9.3, 16.1; MV-006; T23.
- **Verification:** strict parsing, run binding, rotation outcome checks, private mode, create-only writes, cleanup update, and symlink rejection pass under the race detector. The opt-in disposable SSH integration checks the record when run with a configured guest.
- **Boundary:** the report documents per-run bootstrap-key revocation, not removal of supplier authentication from an imported image or installation of a new baseline bootstrap identity. No macOS guest ran. The future seal operation must validate the file against its run and image evidence.

## D-132 · Bind retained-run snapshots to auth-rotation evidence

- **Date:** 2026-12-13
- **Status:** implemented; pinned-QEMU snapshot integration passes.
- **Decision:** require a strict D-131 authentication-rotation record before snapshotting retained run disks. Verify the record's run ID, the removed bootstrap public-key digest against the parent qualified manifest (SHA-256 over the canonical OpenSSH key type and base64 blob, without comment/newline), the pinned host-key digest against OS_READY, and removal of the temporary private identity. Record the exact evidence-file SHA-256 in the snapshot's unverified lineage.
- **Reason:** a retained pair should preserve auditable credential lifecycle evidence even before it satisfies the full baseline sealing gate.
- **Affected contracts:** SPEC §§6.3, 9.3, 14.3, 16.1; MV-006; T23/T24.
- **Verification:** strict lineage parsing and invalid digest tests, auth-evidence identity/run/cleanup tests, and the pinned-QEMU retained-run snapshot integration all pass. Commands and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-snapshot-auth-provenance-2026-12-13-01.md` and `.log`.
- **Boundary:** the snapshot remains unverified and cannot start as a baseline. The record covers per-run bootstrap-key revocation and temporary host-key cleanup; supplier-auth removal, replacement baseline credential installation, macOS disk flush, and the §16.1 seal operation remain open.

## D-133 · Add strict baseline-seal evidence validation

- **Date:** 2026-12-13
- **Status:** implemented; focused race tests pass.
- **Decision:** parse private supplier-authentication, backend-flush, bootstrap-identity, and baseline-change reports with size limits, duplicate-key rejection, unknown-field rejection, and exact run/parent/backend/guest/root/AUX binding. Build a canonical guest-validation envelope that binds OS_READY, native-smoke, final-result and the digest of every source report.
- **Reason:** D-130 made qualified-manifest provenance structural, and D-132 retained authentication-rotation provenance. A seal operation also needs to inspect the bytes and contents referenced by these digests.
- **Affected contracts:** SPEC §§6.3, 9.3, 16.1; MV-006; T23/T24.
- **Verification:** focused race tests cover matching and mismatched parent/run/guest/disk identities, shutdown, evidence digests, required change lists, duplicate/trailing JSON, and SHA-256 over canonical OpenSSH Ed25519 key text.
- **Boundary:** records are private local evidence, not cryptographic attestations. Tests use synthetic records; there is no macOS guest or root/AUX flush qualification in this work item.

## D-134 · Implement evidence-verifying baseline sealing

- **Date:** 2026-12-13
- **Status:** API and CLI implemented; promotion remains fail-closed on the available backend profile.
- **Decision:** add `macemu image seal` to validate parent/candidate/run/backend lineage, private evidence records, the external rotated bootstrap secret, root/AUX/machine metadata, and clean guest shutdown before publishing a new qualified image ID. Preserve the verified reports in a private `qualification/` directory and recheck the inputs before publication.
- **Reason:** an unverified snapshot must not become a runnable baseline by filling in a structurally valid qualification object. Section 16.1 requires the seal operation to check the evidence bytes and their contents.
- **Affected contracts:** SPEC §§6.3, 9.3, 14.3, 16.1; MV-006; T23/T24.
- **Verification:** affected-package race tests, `go vet`, CLI parser/JSON regressions, evidence validators, and canonical OpenSSH key digest check pass.
- **Boundary:** the current D-127 backend flush profile covers only an Alpine Linux synthetic guest and explicitly excludes macOS root/AUX qualification, so `image seal` rejects it. End-to-end publication is untested without a macOS-capable flush profile and actual run records; no macOS guest ran. This is a technical limitation and makes no Apple software-license determination.

## D-135 · Bind run shutdown evidence to snapshot root/AUX hashes

- **Date:** 2026-12-13
- **Status:** implemented; focused tests and the Cloud validation suite pass.
- **Decision:** when snapshotting, parse the complete private QMP log and require one guest-initiated `SHUTDOWN` event, a clean unforced `guest-powerdown` stop, and QEMU exit 0. After QEMU exits, hash the flattened root/AUX pair and write a private per-run backend flush report into the unverified candidate. Bind the QMP log digest and exact shutdown timestamp, run/guest/backend identities, root/AUX hashes, and exit status into that report and record its digest in lineage. At seal time compare the candidate report with the original run log, selected QEMU, final result, and candidate tuple. Keep older lineage manifests readable, but require the new report digest before sealing.
- **Reason:** D-134 required a static profile report to claim macOS root/AUX coverage, even though the D-127 report exists to validate pinned QEMU flush-error behavior on a synthetic Linux disk. Per-run shutdown and disk evidence belongs to the actual candidate run; the static report's guest label must not block unrelated technical verification or be mistaken for evidence about that run.
- **Affected contracts:** SPEC §§6.3, 14.1, 14.3, 16.1; MV-006; T24.
- **Verification:** strict QMP parser tests cover exact event binding, duplicate shutdown events, host shutdown, partial records, and forced stop. Seal-validator tests reject mismatched QMP log digests and shutdown timestamps. The pinned-QEMU snapshot integration checks that the output report binds the synthetic run log and root/AUX hashes and that its digest is present in lineage. The Cloud suite runs the full race tests, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile. Details and source hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-baseline-seal-2026-12-13-03.md` and `../macemu-private/evidence/mv006-baseline-seal-2026-12-13-05.log`.
- **Boundary:** QMP, run journal, and root/AUX test data in Cloud validation are synthetic; the snapshot remains unverified. D-127 still checks Linux plus synthetic-disk QEMU flush behavior, not a real macOS root/AUX pair. No macOS guest ran, and this work makes no Apple software-license determination.

## D-136 · Exercise complete baseline-seal publication with synthetic evidence

- **Date:** 2026-12-13
- **Status:** implemented; pinned-QEMU integration and the Cloud suite pass.
- **Decision:** extend the pinned-QEMU image-snapshot integration to construct a parent supplier-authentication audit, guest bootstrap-identity audit, complete baseline change lists, per-run auth rotation, temporary Ed25519 secret material, and private secret index. Exercise both `Create` and `Seal`, verify that the new qualified image is usable and its tuple/evidence hashes validate, and confirm the original unverified candidate remains intact. Mutate the QMP shutdown timestamp and require seal to fail without leaving a destination before restoring the valid log and exercising success.
- **Reason:** prior tests covered the seal validators and individual publication steps but did not run the full evidence-backed path. The complete host-side path can be checked with deterministic evidence while keeping its results explicitly separate from real macOS acceptance.
- **Affected contracts:** SPEC §§6.3, 9.3, 14.3, 16.1; MV-006; T23/T24.
- **Verification:** the pinned `qemu-img` integration passed with generated temporary SSH key material and synthetic run/QMP/root/AUX records. It rejected the altered shutdown timestamp, wrote no failed destination, then published a separately identified qualified tuple from the valid fixture and verified manifest usability, tuple hashes, guest-validation digest, and unchanged candidate. The Cloud race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. Full commands and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-image-seal-integration-2026-12-13-01.md` and `../macemu-private/evidence/mv006-image-seal-integration-2026-12-13-01.log`.
- **Boundary:** every guest assertion, audit, QMP record, disk, and credential is synthetic. This tests sealing mechanics only; no actual macOS guest or macOS root/AUX flush was exercised, and the D-127 static profile remains Linux/synthetic-disk evidence. No Apple software-license conclusion is made.

## D-137 · Separate per-run and replacement baseline SSH identities

- **Date:** 2026-12-13
- **Status:** implemented; focused validator and pinned-QEMU seal integration pass.
- **Decision:** version the bootstrap-identity audit as schema 2. Bind the prior baseline public key, temporary per-run public key, and replacement baseline public key separately. Require the per-run digest to match `auth-rotation.json`, require its guest authorization to be removed from the sealed candidate, and require the replacement key to differ from both the prior and temporary keys. Continue deriving the replacement public identity from the private key resolved by its new secret reference.
- **Reason:** D-133/D-134 incorrectly required the replacement baseline bootstrap identity to equal the ephemeral per-run key. SPEC §§9.3 and 16.1 distinguish the key retained for future clones from the short-lived key used only by one job run; the sealed clone must not retain that per-run authorization.
- **Affected contracts:** SPEC §§9.3, 16.1; MV-006; T23/T24.
- **Verification:** unit tests reject equality between the new baseline key and the temporary per-run key and reject a candidate audit that does not confirm per-run-key removal. The synthetic pinned-QEMU integration now generates two distinct Ed25519 identities, removes the temporary private key, records the per-run public-key removal separately, and completes seal publication using the replacement baseline key. Full Cloud race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile pass. Commands and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-bootstrap-key-separation-2026-12-13-01.md` and `../macemu-private/evidence/mv006-bootstrap-key-separation-2026-12-13-01.log`.
- **Boundary:** Cloud tests synthesize guest authorization observations and do not inspect a real macOS `authorized_keys` file. They verify report semantics and host key correspondence, not that a production guest-side operation removed the temporary key. No macOS guest ran and no Apple software-license conclusion is made.

## D-138 · Implement the guest-side baseline-key handoff protocol

- **Date:** 2026-12-13
- **Status:** implemented as a reusable SSH operation; supervisor/run-config integration remains open.
- **Decision:** add `guestprobe.RotateRunCloneToBaselineCredentials`. It confirms the prior bootstrap key is rejected, authenticates with the per-run identity, stages the external replacement baseline key, proves that key works, and atomically replaces the guest's `authorized_keys` with that one key. It then reconnects with the replacement and confirms the per-run key is rejected. The operation checks all three public-key identities are distinct, keeps the replacement private key outside the run directory, uses unpredictable exclusive staging paths, and verifies the pinned host-key enrollment did not change. It fails closed if unexpected active authorized keys are present.
- **Reason:** D-137 updated the seal evidence contract but had no production guest operation capable of making the claimed key transition. SPEC §9.3 requires the writable candidate clone to retain a new baseline public key, remove its temporary per-run authorization, and keep both client private keys outside the image.
- **Affected contracts:** SPEC §§9.3, 16.1; MV-006; T23/T24.
- **Verification:** shell-level tests cover successful staged replacement, rejection of unexpected active keys, and preservation of a pre-existing temporary path on collision. The opt-in integration test exercises both key rotations over real OpenSSH. It passed against an isolated Debian OpenSSH 10 server with a temporary test home and forced command. The full Cloud race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. Commands, output, and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-baseline-key-handoff-2026-12-13-01.md`, `../macemu-private/evidence/mv006-baseline-key-handoff-2026-12-13-01-ssh.log`, and `../macemu-private/evidence/mv006-baseline-key-handoff-2026-12-13-01.log`.
- **Boundary:** the SSH server was a disposable Linux host with an isolated home and forced command, not QEMU or macOS. The operation is not yet called by the run supervisor and does not itself publish the qualification audit. No macOS guest ran, no macOS root/AUX flush was exercised, and no Apple software-license conclusion is made.

## D-139 · Connect baseline-key handoff to retained run finalization

- **Date:** 2026-12-13
- **Status:** implemented; focused supervisor and runtime tests pass.
- **Decision:** require a distinct `storage.promotion_bootstrap_credential_ref` for retained candidates and resolve its private identity from the same external secret index and pinned guest host key as the parent. After a passing job and before QEMU shutdown, run the D-138 guest transition from the parent bootstrap key through the per-run key to the replacement baseline key. Gate disk retention on validated handoff evidence, the passing job/native-smoke checks, and clean guest-initiated QEMU exit. After QEMU exits, remove the temporary host private key, validate `auth-rotation.json`, and write schema-2 `qualification/bootstrap-identity.json` create-only with mode 0600. Finalization fails if either private-key cleanup evidence or the matching key-handoff evidence is missing or inconsistent.
- **Reason:** D-138 implemented the guest-side transition but did not make ordinary retained runs invoke it or produce the audit consumed by `image seal`. Without this link, a retained candidate could not satisfy the bootstrap evidence contract and future promotion would depend on manually asserted records.
- **Affected contracts:** SPEC §§9.3, 11.1, 14.2, 16.1; MV-006; T23/T24.
- **Verification:** runtime-config and secret-reference tests cover replacement-ref requirements and resolution. Supervisor integration tests use a synthetic guest/QEMU endpoint to prove a passing handoff allows private disk retention and produces the audit; missing handoff evidence and nonzero QEMU shutdown prevent retention. Focused runtime, secretrefs, runconfig, vmstart, and supervisor package tests pass. Full Cloud race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. Commands and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-retained-run-key-handoff-2026-12-13-01.md` and `.log`.
- **Boundary:** supervisor integration uses synthetic guest keys, QEMU, and run evidence. D-138's real-SSH test covers the guest-side protocol on disposable Linux OpenSSH, not a macOS guest. No QEMU macOS boot, actual qualified root/AUX flush, or §16.1 baseline seal occurred. This work makes no Apple software-license determination.

## D-140 · Make the patched restore chain verifiable on Linux

- **Date:** 2026-12-13
- **Status:** reproducible Linux validation script passes the pinned restore library, QEMU QCOW2 integrations, and CLI compile checks.
- **Decision:** add `scripts/run-restore-validation-linux.sh`. It verifies the pinned `reims-vgpu` archive, checks the hashes of all five tracked restore patches, and applies them in a tested order: conditional range input, additive TSS CA, bounded QCOW2 NBD, QCOW2 restore output, then checked preflight arithmetic. It runs Rust formatting, the complete restore library tests, the three QEMU-backed QCOW2 integrations, and all-target checks for `reims-restore` and `reims-ctl`. QEMU tool hashes and version are pinned. The script uses a caller-selected scratch mount and does not download or restore an IPSW.
- **Reason:** the Linux Cloud image has no installed Rust toolchain in its base PATH, and the individual patch records did not provide one repeatable command for validating the complete current patch series after D-093 added preflight arithmetic.
- **Affected contracts:** SPEC §§5.3, 6–8, 14; MV-001, MV-003; T02/T04.
- **Verification:** on Linux x86_64 with Rust 1.101.0-nightly (2026-11-03) and pinned QEMU 11.1.50, the script passed `cargo fmt --check`, 146 restore library tests (2 live Apple-service tests ignored), the compressed NBD round trip, QCOW2 restore disk read/write, QCOW2 APFS/EACS state discovery, and all-target checks for both crates. The `reims-ctl` check emitted its existing warning that the source archive omits the optional Ambrosia graphics driver module; compilation completed successfully. QEMU tool pinning also exposed and corrected a malformed 62-character `qemu-img` hash in the prior D-123 source-lock record using the verified binary digest already recorded in the other QEMU evidence. The script, source archive, patch hashes, tool hashes, commands, and output are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-restore-linux-validation-2026-12-13-01.md` and `.log`.
- **Boundary:** QEMU tests use synthetic data. No Apple IPSW body or TSS ticket was obtained, no restore/EACS run was attempted, no output tuple was produced, and no guest or macOS boot was tested. M0, M2, and M3 remain open; Apple software-license status remains undetermined.

## D-141 · Exercise range-backed restore through the live space gate

- **Date:** 2026-12-13
- **Status:** pinned URL and restore inputs opened; restore correctly stopped before TSS at the measured filesystem capacity gate.
- **Decision:** run the D-140-patched `reims-restore restore` CLI against the pinned 14.6.1 URL with exact length and strong ETag, selecting QCOW2 output and a new `/dev/shm` directory. Preserve the normal preflight and inspect the resulting directory; do not weaken the space bound based on an unmeasured compression ratio.
- **Reason:** D-140 established the full patch chain and synthetic QCOW2 tests. A live bounded-range invocation checks the real restore CLI's input path and current filesystem preflight without saving the full IPSW or misrepresenting an incomplete restore.
- **Affected contracts:** SPEC §§5.3, 6, 14; MV-001; T02.
- **Verification:** the CLI identified macOS 14.6.1 (23G93), opened the System-image path, then reported that the target filesystem needed about 20.5 GiB free and had 4.4 GiB. `/dev/shm` measured 4,753,154,048 bytes free against the 21,965,008,714-byte conservative minimum, a 17,211,854,666-byte shortfall. The process exited at preflight before TSS and disk writes. Its output directory contained no files and was removed. Exact command, binary digest, result, and log are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-range-restore-space-preflight-2026-12-13-01.md` and `.log`.
- **Boundary:** this verifies range-backed input parsing and capacity rejection only. No IPSW file, ticket, restore output, qualified tuple, or macOS guest was produced. Storage remains a technical constraint; Apple software-license status is undetermined.

## D-142 · Report exact restore-space shortfall

- **Date:** 2026-12-13
- **Status:** the range-backed restore preflight now reports exact required, available, and missing bytes.
- **Decision:** extend the pinned restore patch's `check_space` error with decimal byte counts for the required space, free space, and shortfall, while keeping the rounded GiB values for readability. Add a regression assertion for the exact delta and keep overflow checks ahead of any disk write or TSS request.
- **Reason:** SPEC T02 asks the host to report required and missing capacity before restore or boot. D-141 showed only rounded required/free values, forcing the user to calculate the gap.
- **Affected contracts:** SPEC §§5.3, 6, 14; MV-001; T02.
- **Verification:** the repeatable Linux patch-chain script passed rustfmt, 146 library tests (2 live Apple-service tests ignored), all 3 pinned-QEMU synthetic QCOW2 integrations, and all-target checks for both restore crates. The live pinned-range invocation identified macOS 14.6.1 (23G93) and refused before TSS or writes, reporting 21,965,008,714 bytes required, 4,350,193,664 available, and an exact 17,614,815,050-byte shortfall. Its destination was empty and removed. The complete command, hashes, and result are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-exact-restore-space-shortfall-2026-12-13-01.md` and `.log`.
- **Boundary:** this improves the capacity diagnosis and T02 evidence only. It does not provide the missing 16.4 GiB, establish the QCOW2 compression ratio, proceed to TSS, produce an IPSW restore tuple, or boot macOS. Apple software-license status remains undetermined.

## D-143 · Report exact VM host-memory shortfall

- **Date:** 2026-12-13
- **Status:** the VM startup resource gate now reports the exact host-memory deficit.
- **Decision:** when guest memory plus the required 4 GiB host headroom exceeds measured available memory, include required, available, and missing byte counts in the preflight error. Preserve checked arithmetic and add a one-byte-short regression.
- **Reason:** SPEC T02 applies before both download and boot. The disk preflight now reports exact missing space, while the VM memory gate previously exposed only required and available bytes.
- **Affected contracts:** SPEC §§5.1, 5.2, 8; MV-006; T02.
- **Verification:** the complete Cloud Go race suite passed, including the new one-byte-short case: 6,442,450,944 bytes required for a 2 GiB guest plus 4 GiB host headroom, 6,442,450,943 available, and exactly 1 byte missing. A focused production supervisor test confirms the error and durable termination reason keep those exact values while host-preflight evidence records measured memory and the reason code. `go vet ./...`, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compile passed. The recorded run and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-host-memory-shortfall-2026-12-13-01.md` and `.log`.
- **Boundary:** this is host-side admission reporting verified with synthetic limits. No QEMU guest started and no Cloud resource capacity changed. macOS boot/native acceptance and Apple software-license status remain undetermined.

## D-144 · Preserve exact memory capacity in host-preflight evidence

- **Date:** 2026-12-13
- **Status:** implemented; host-preflight records now carry machine-readable capacity details.
- **Decision:** add optional `required_memory_bytes` and `missing_memory_bytes` values to `host-preflight.json`. New supervisor records include required capacity even when a host probe is unavailable, and include the exact measured shortfall (zero when sufficient) whenever available memory was measured. Validate the values against requested resources and measured capacity. Keep schema-v1 records without the new optional fields readable.
- **Reason:** D-143 made the diagnostic and journal exact, but public exported host-preflight evidence retained only available memory and a reason code. Consumers should be able to calculate/report the same result without parsing human-readable text.
- **Affected contracts:** SPEC §§5.1, 5.2, 8, 13.2; MV-006; T02.
- **Verification:** focused package tests cover the one-byte shortage, zero shortage, probe-unavailable record, optional-field consistency, compatibility with existing schema-v1 evidence, and archive export preservation. The full Cloud verification command and source hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-host-preflight-memory-capacity-2026-12-13-01.md` and `.log`.
- **Boundary:** values are calculated from measured or synthetic host limits; no QEMU guest is started and Cloud capacity is unchanged. This improves evidence shape but does not establish macOS boot/native acceptance. Apple image-use status remains undetermined.

## D-145 · Verify QEMU network restriction with local services

- **Date:** 2026-12-13
- **Status:** QEMU's local-host network restriction is reproduced for UDP and TCP; public egress remains blocked by the Cloud/upstream path, and macOS behavior remains open.
- **Decision:** add a repeatable pinned-input QEMU probe that boots the official Alpine ARM64 netboot kernel/initramfs with a temporary `/init`, brings up the guest IPv4 route, and compares `restrict=on` with `restrict=off`. Probe UDP and TCP against both a temporary host-local echo service and public endpoints, plus a direct host control. Attribute QEMU behavior only when the local service succeeds in the unrestricted guest and fails in the restricted guest.
- **Reason:** D-114 observed TCP failure under `restrict=on`, but public endpoints also fail from unrestricted QEMU and directly from this Cloud host. A local echo service provides an independent control that is not subject to public upstream egress.
- **Affected contracts:** SPEC §§7.4, 8, 15.2; MV-006; T20.
- **Verification:** `scripts/probe-qemu-offline-network-egress.py` verified the pinned Alpine kernel/initramfs and QEMU 11.1.50 inputs. Both guests brought up `10.0.2.15/24` via `10.0.2.2`. The restricted guest could not reach the temporary host TCP or UDP echo services; the unrestricted guest received both TCP and UDP responses. This reproduces QEMU's host-network isolation behavior. Public DNS/TCP failed in both modes, and the host-direct DNS/TCP probes failed too, so public egress remains externally confounded. QEMU exited 0 after each guest powered off. D-114 separately verified loopback SSH forwarding. Commands, generated initramfs hash, outputs, and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-offline-network-udp-2026-12-13-01.md` and `.log`.
- **Boundary:** this is Linux ARM64 on QEMU `virt`, not VMapple or macOS. It reproduces the QEMU local-host restriction but does not establish public internet egress behavior or macOS/VMapple T20/M2. The D-114 SSH-forward result is a separate synthetic guest run. Provisioning mode remains open. Apple image-use status remains undetermined.

## D-146 · Verify loopback forwarding alongside restricted egress

- **Date:** 2026-12-13
- **Status:** a host-to-guest loopback payload round-trip and local TCP/UDP egress restriction were reproduced in the same `restrict=on` guest run; macOS behavior remains open.
- **Decision:** extend the pinned Alpine probe so the host sends a marker through a loopback-only QEMU `hostfwd` rule and confirms receipt in guest serial, while the same guest tests host-local TCP and UDP with `restrict=on`. Repeat the identical comparison with `restrict=off` as a positive control.
- **Reason:** D-114 verified SSH host forwarding and D-145 verified local egress isolation in separate guest runs. A same-run check confirms that the host-forward rule remains usable while guest-originated host-local traffic is blocked by the production offline policy.
- **Affected contracts:** SPEC §§7.4, 8, 15.2; MV-006; T20.
- **Verification:** three independent invocations of the pinned QEMU 11.1.50 TCG probe received the host payload in both network modes. In each restricted guest, local TCP and UDP probes were blocked; both protocols reached their temporary host services in the unrestricted controls. Public DNS/TCP remained inconclusive because the unrestricted guests and direct host controls also failed. QEMU exited 0 in all six guest runs. Commands, generated-initramfs hashes, serial output, and source identities are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-offline-network-forward-control-2026-12-13-01.md` and `.log`.
- **Boundary:** this validates generic TCP host forwarding, not SSH authentication; D-114 remains the separate key-authenticated SSH result. Both experiments use Alpine ARM64 on QEMU `virt`, not macOS/VMapple, so T20/M2 remain open. Provisioning mode and public outbound access remain unresolved. Apple image-use status remains undetermined.

## D-147 · Audit caller-supplied QEMU NIC device rejection

- **Date:** 2026-12-13
- **Status:** the pinned QEMU aarch64 NIC model list is covered by the supervisor's network-device rejection tests.
- **Decision:** compare the pinned QEMU `-device help` network-device section with `isQEMUNetworkDevice`. Reject the missing `rocker` and `tulip` models, classify `i82801` by exact model rather than prefix so the `i82801b11-bridge` remains usable, and include every advertised NIC model and alias in the regression table.
- **Reason:** `offline-validation` owns network construction; accepting a caller-supplied NIC could add an unmanaged interface. The old prefix list missed two models and incorrectly matched a bridge whose name shared a NIC prefix.
- **Affected contracts:** SPEC §§4.1, 15.2; MV-006; T20.
- **Verification:** pinned QEMU 11.1.50 `-device help` exposed 29 network model names and two aliases; the regression table covers all 31 names/aliases and permits `i82801b11-bridge`. The focused supervisor race tests passed after adding the complete table. `scripts/run-full-suite-cloud.sh` passed the full Go race suite, vet, Linux build, and Darwin/arm64 cross-build/test-binary compile. The command outputs, QEMU list, and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-qemu-network-model-audit-2026-12-13-01.md` and `.log`.
- **Boundary:** this is an audit of the pinned QEMU build's advertised aarch64 models. Other QEMU revisions or targets may expose additional NIC models and require a fresh audit. It does not establish guest execution or macOS/VMapple T20. Apple image-use status remains undetermined.


## D-148 · Add a bounded provisioning HTTPS proxy core

- **Date:** 2026-12-13
- **Status:** reusable proxy core implemented and verified; supervisor/QEMU integration remains open.
- **Decision:** add `internal/provisionproxy` for exact-hostname HTTPS CONNECT to port 443. Reject invalid or duplicate allowlist entries, wildcard and IP destinations, non-CONNECT requests, mismatched/duplicate Host headers, and destinations outside the allowlist before dialing. Bound request headers and active sessions. Use the host's configured HTTP(S) proxy for outbound connections when applicable and keep host-proxy authentication on the host side.
- **Reason:** SPEC §15.2 requires a provisioning mode that uses predefined sources while preserving Cloud outbound policy. D-146 verified loopback forwarding under QEMU `restrict=on`; this core provides the host-side protocol endpoint that can later be wired to QEMU `guestfwd`.
- **Affected contracts:** SPEC §§7.4, 8, 15.2; MV-006; T20.
- **Verification:** proxy tests passed under the Go race detector, including allowed tunnel bytes, exact-host/port enforcement, malformed and oversized requests, and host proxy authentication. The full Cloud race/vet/Linux build/Darwin arm64 cross-build suite passed. A pinned QEMU 11.1.50 Alpine guest received a host TCP response through `guestfwd` under `restrict=on`, while direct TCP to the same service was blocked; QEMU exited 0. Commands, results, and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-provisioning-proxy-core-2026-12-13-01.md` and `.log`.
- **Boundary:** the proxy module does not own a listener, alter supervisor or QEMU launch configuration, or provide a guest package/bootstrap tool. No Apple endpoint or macOS guest was contacted. Provisioning mode remains incomplete; the probe is Alpine on QEMU `virt`, not VMapple/macOS T20. Apple image-use status remains undetermined.


## D-149 · Wire provisioning proxy into supervisor and QEMU

- **Date:** 2026-12-13
- **Status:** supervisor provisioning network is integrated and transport-tested; user-facing provisioning workflow remains open.
- **Decision:** add private daemon network mode `provisioning` and daemon config v12. Require an SSH loopback host port and a non-empty exact DNS source allowlist. The supervisor binds a dynamic IPv4 listener on `127.0.0.1`, serves the D-148 CONNECT proxy, and starts QEMU with `restrict=on`, IPv6 disabled, loopback-only SSH forwarding, and `guestfwd` from `10.0.2.100:39801` to the listener. Allow OS_READY on this path for managed VMapple guests; reject native-smoke readiness and user validation jobs until the run uses `offline-validation`.
- **Reason:** D-148 supplied the source-filtered proxy protocol core and D-148/D-149 guest probes confirmed the QEMU transport, but no supervisor-owned path connected them or guaranteed listener shutdown with the VM.
- **Affected contracts:** SPEC §§7.4, 8, 15.2; MV-006; T20.
- **Verification:** focused race tests cover config acceptance, allowlist rejection, exact QEMU arguments, loopback listener startup/shutdown, provisioning OS_READY matching, and native-validation rejection. The full Cloud race suite, vet, Linux build, Darwin/arm64 cross-build, and supervisor test-binary compile passed. A pinned QEMU 11.1.50 Alpine guest sent `CONNECT packages.example:443` through the production guestfwd mapping under `restrict=on`; the host loopback mock returned HTTP 200 and `PONG`, and QEMU exited 0. Evidence and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-provisioning-network-integration-2026-12-13-01.md` and `.log`.
- **Boundary:** user-facing `vm start` still selects offline-validation, and no public provisioning command, pinned package/toolchain manifest, guest-side installer, or baseline seal handoff exists yet. The guest probe was Alpine on QEMU `virt`, not VMapple/macOS T20. The host proxy/network environment remains responsible for Cloud outbound policy. Apple image-use status remains undetermined.

## D-150 · Add pinned provisioning artifact fetching

- **Date:** 2026-12-13
- **Status:** strict manifest parsing and bounded verified artifact fetching are implemented; guest provisioning workflow remains open.
- **Decision:** add an internal manifest contract that names exact HTTPS artifact URLs, byte sizes, SHA-256 digests, and an exact DNS source-host allowlist. Reject duplicate/unknown JSON fields, unsafe IDs, URL credentials/query/fragment, non-HTTPS or non-443 sources, unlisted hosts, oversized plans, and unpinned sizes/digests. Fetch through the host's configured HTTP(S) proxy, revalidate redirects against the exact allowlist, bound requests and downloaded bytes, enforce normal TLS validation, and store verified artifacts create-only with private permissions under the run directory.
- **Reason:** D-149 connected a guest provisioning network to an exact-host HTTPS proxy, but there was no host-side way to acquire deterministic, integrity-checked inputs for a later installer.
- **Affected contracts:** SPEC §§8, 12.2, 15.2; MV-005, MV-006.
- **Verification:** `go test -race -count=1 ./internal/provisioning`, `gofmt`, and `git diff --check` passed. The full Cloud Go race/vet/Linux build/Darwin arm64 cross-build and supervisor test-binary compile suite passed. Exact logs and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-pinned-provisioning-artifacts-2026-12-13-01.md` and `.log`.
- **Boundary:** no Apple artifact source or digest has been selected, no Apple service was contacted, and no guest installer, public provisioning command, or image-seal handoff was implemented here. This work does not establish Apple artifact authorization, license applicability, macOS boot, or VMapple readiness.


## D-151 · Transfer and verify provisioning artifacts in the guest

- **Date:** 2026-12-13
- **Status:** host-side SFTP staging and guest-side digest verification are implemented; installation and end-to-end provisioning remain open.
- **Decision:** add a guest transfer operation that accepts only D-150 artifacts beneath the private run's plan directory, repeats file mode/size/SHA-256 checks, uploads over the deployed run's pinned SSH host-key session, applies guest mode 0600, and checks the guest copy with fixed `/usr/bin/shasum -a 256`. Generate a unique transfer identity, return its constrained remote paths and digests, and allow cleanup only for paths that validate against that transfer identity. Remove partial files after upload or guest-digest failure.
- **Reason:** D-150 made deterministic host-side downloads available, but the guest had no safe path to receive these inputs or demonstrate that the transferred bytes matched the pinned digest.
- **Affected contracts:** SPEC §§9.4, 12.2, 13.2, 15.1–15.2, 16.1; MV-005, MV-006.
- **Verification:** focused race tests cover host digest preflight, SFTP upload with strict SSH settings, guest-side digest verification, remote mismatch cleanup, partial upload cleanup, remote path validation, and explicit cleanup. The full Cloud race/vet/Linux build/Darwin arm64 cross-build/supervisor test-binary compile suite passed. Exact logs and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-provisioning-artifact-guest-transfer-2026-12-13-01.md` and `.log`.
- **Boundary:** tests use local SSH/SFTP shims and do not demonstrate a live macOS guest, package installation, toolchain availability, public provisioning workflow, or image seal. No Apple source was contacted and no license determination is made.


## D-152 · Resolve provisioning runs with restricted network policy

- **Date:** 2026-12-13
- **Status:** internal run-config resolution supports the existing supervisor provisioning mode; public startup workflow remains open.
- **Decision:** add optional `NetworkMode` and exact `ProvisioningHosts` to `runconfig.Request`. The empty/default mode remains `offline-validation`. A provisioning request must provide the exact source-host allowlist, which is copied into the private daemon config with the loopback SSH forward. Do not configure native validation readiness or promotion retention for provisioning runs. Reject mixed/unsupported policies before producing a run config.
- **Reason:** D-149 implemented supervisor-owned restricted proxy transport, and D-150/D-151 added deterministic artifact acquisition and transfer, but runconfig always emitted `offline-validation` and could not construct the D-149 mode.
- **Affected contracts:** SPEC §§7.4, 8, 15.2; MV-006; T20.
- **Verification:** focused runconfig race tests prove valid allowlist propagation for a native-smoke runtime while limiting the run to guest OS_READY; tests also reject empty/wildcard hosts, provisioning hosts under offline mode, unsupported modes, and promotion retention. Full Cloud race/vet/Linux build/Darwin arm64 cross-build/supervisor test-binary compile passed. Hashes and logs are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-provisioning-run-resolution-2026-12-13-01.md` and `.log`.
- **Boundary:** `vm start` still does not request this mode. No guest execution, Apple artifact access, toolchain install, package provenance validation, or seal handoff was exercised. This is not macOS/VMapple T20 evidence and makes no Apple license determination.


## D-153 · Bound provisioning lifetime and download storage

- **Date:** 2026-12-13
- **Status:** the resolver can reserve bounded manifest downloads and provisioning mode has a separate finite idle cap.
- **Decision:** accept an optional exact provisioning input-byte count, reject totals over 16 GiB or any such budget in offline-validation, and include the count in `DownloadExtractionPeakBytes` before the supervisor starts QEMU. Allow a four-hour idle bound only when the daemon network mode is `provisioning`; keep all other modes at the V1 five-minute maximum.
- **Reason:** the artifact path added by D-150/D-151 could require large files and longer transfers than the normal five-minute pre-job idle window, while an unbounded wait would leave a guest alive indefinitely.
- **Affected contracts:** SPEC §§5.3, 8.3, 14, 15.2; MV-006; T02, T20.
- **Verification:** focused runconfig/supervisor race tests cover download-budget propagation, 16 GiB overflow, network-mode misuse, and the provisioning-only four-hour bound. The full Cloud race/vet/Linux build/Darwin arm64 cross-build/supervisor test-binary compile passed. Exact logs and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-provisioning-resource-bounds-2026-12-13-01.md` and `.log`.
- **Boundary:** no production `vm start` path passes a manifest or the byte total yet. No guest, artifact download, install, or image seal ran. Apple license applicability remains undetermined.


## D-154 · Connect provisioning artifact staging to `vm start`

- **Date:** 2026-12-13
- **Status:** user-facing provisioning startup and verified artifact staging are implemented; installation and image sealing remain open.
- **Decision:** accept an optional `--provisioning-manifest` only for `vm start`. Validate its absolute clean path and bounded strict manifest before creating a run. Resolve the supervisor's exact-host restricted provisioning network and declared download reserve, wait for OS_READY rather than native readiness, fetch the pinned artifacts, deploy the configured Darwin/arm64 guest runner, transfer each artifact through pinned SFTP, and require a guest-side SHA-256 match before persisting a private stage record. On staging failure, attempt bounded staging cleanup and stop the run; report stop failure separately.
- **Reason:** D-150 through D-153 supplied verified downloads, guest transfer, restricted network resolution, and bounded resources, but no production startup path connected those pieces.
- **Affected contracts:** SPEC §§5.3, 7.4, 8, 9.4, 12.2, 15.1–15.2; MV-005, MV-006; T20.
- **Verification:** focused race tests cover CLI flag validation, manifest bounds and symlink rejection, runner file hashing, private create-only stage evidence, plus guest transfer behavior. The full Cloud race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation passed. Commands, outputs, and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-provisioning-start-stage-2026-12-13-01.md` and `.log`.
- **Boundary:** no production manifest or Apple artifact was supplied, and tests did not launch a real guest. The implemented boundary is verified file staging; package installation, platform bootstrap, and image-seal handoff are separate follow-up work. Apple software-license applicability remains undetermined.


## D-155 · Install pinned signed packages in provisioning runs

- **Date:** 2026-12-13
- **Status:** manifest-bound package installation and private result recording are implemented; a production package set, real macOS install, bootstrap, and image sealing remain open.
- **Decision:** extend the strict provisioning manifest with package receipt ID, exact version, and Developer ID Installer Team ID. The guest runner accepts only bounded structured requests, confirms every staged package is a private regular file with the pinned size and SHA-256, requires `pkgutil --check-signature` to report Gatekeeper trust and the exact Team ID, invokes only the fixed `/usr/sbin/installer -pkg <path> -target /` action, then verifies `pkgutil --pkg-info` receipt ID and version. Recheck each package's file digest and signer immediately before its install because an earlier root package script can modify later staged files. Persist correlated per-package partial outcomes in a mode-0600 run record.
- **Reason:** D-154 delivered verified artifacts into the guest but left installation disconnected. A package-only operation permits pinned toolchain inputs without adding a general guest command facility and gives the host receipt evidence for each completed install.
- **Affected contracts:** SPEC §§9.4, 12.2, 16.1; MV-005, MV-006; T02, T20.
- **Verification:** race tests cover fixed installer arguments, all-signature preflight, file size/hash/symlink checks, signer/receipt mismatch, partial failures, mutation of a later artifact by an earlier root installer, host request/result correlation, and private durable install records. The full Cloud Go suite, vet, Linux build, Darwin/arm64 cross-build, and formatting/diff checks passed. Commands, outputs, and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-provisioning-signed-package-install-2026-12-13-01.md` and `.log`.
- **Boundary:** fake command runners validate controller behavior; they do not execute macOS `pkgutil` or `installer`. No production package artifact or manifest was supplied, no guest was installed, and toolchain bootstrap, native smoke, platform configuration, and seal handoff remain open. If SSH ends after an install request but before a correlated result, the guest outcome is unknown; success is not inferred. Cloud full-restore storage remains insufficient. Apple image-use status remains undetermined and does not gate the independent implementation.


## D-156 · Pin the public Swift 6.2.4 macOS toolchain source

- **Date:** 2026-12-13
- **Status:** a concrete, no-account Swift.org artifact profile and repeatable streaming digest verifier are checked in; installation and guest toolchain qualification remain open.
- **Decision:** provide a provisioning manifest for the official Swift 6.2.4 macOS toolchain package with pinned URL, exact body length and SHA-256, package receipt ID/version, and Developer ID Installer Team ID. Verify the 1.73 GB remote object over HTTPS with a strong ETag and stream its bytes into SHA-256 without saving the body. Document the package's install footprint, minimum macOS version, arm64 support, signer certificate, and the still-unverified SDK/Command Line Tools prerequisite.
- **Reason:** D-155 implemented a safe package-only installer but did not identify a concrete toolchain source. Swift.org publishes the macOS package directly without requiring an Apple Account, and its package metadata declares arm64 support and a minimum OS below the selected macOS 14.6.1 target.
- **Affected contracts:** SPEC §§5.3, 9.4, 12.2, 16.1; MV-001, MV-005; T11.
- **Verification:** the pinned object returned HTTP 200 with ETag `"762BFDD2230F6A9376DB8641CC7C84FE"`, 1,727,023,063 bytes, and Last-Modified `2026-02-26T18:49:35Z`; a full `If-Match` stream matched SHA-256 `9c94637fda8312901a08e572a651c3a18a672689ad867f96c9257b43775159e9` without writing the artifact. Ranged XAR metadata identified receipt `org.swift.624202602241a`, version `6.2.4.20260224101`, installer Team ID `V9AUD2URP3`, minimum macOS 10.11, host architectures `x86_64,arm64`, and declared installed size 6,377,511,936 bytes. The manifest test and full Cloud race/vet/build/cross-build checks passed; source and logs are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv005-swift-toolchain-source-2026-12-13-01.md` and `.log`.
- **Boundary:** package metadata and object identity were inspected, but no macOS `pkgutil`, Gatekeeper, installation, SDK discovery, `xcrun`, compiler, or native-smoke command ran. The Swift package alone does not establish that the guest has a compatible macOS SDK. Cloud storage remains below the 21,965,008,714-byte full-restore minimum, and no guest exists here. This is source-pin evidence, not M3. Apple image-use status remains undetermined and separate.


## D-157 · Select the pinned Swift toolchain in native-smoke probes

- **Date:** 2026-12-13
- **Status:** fixed native-smoke probes prefer and record the Swift.org toolchain when installed, while retaining the prior default-toolchain fallback.
- **Decision:** probe only for the exact `org.swift.624202602241a` toolchain identifier. If `xcrun --toolchain <id> --find swiftc` succeeds, route compiler-version lookup, SDK lookup, and compilation through that `xcrun --toolchain` selection. Otherwise use the default `xcrun` behavior. Include the selected identifier in the strict native-smoke response and `readiness.Observation`; reject any reported identifier other than this pinned value or `default`.
- **Reason:** D-156 established an accessible, pinned Swift.org toolchain input. Merely installing the package does not guarantee `xcrun` will select it. The readiness observation must identify which compiler toolchain and SDK path produced the result.
- **Affected contracts:** SPEC §§9.4, 12.2, 13.2; MV-005; T11.
- **Verification:** race tests cover both selection outcomes, toolchain-ID protocol rejection, shell syntax, command selection, and the supervisor's existing native-readiness evidence path. The full Cloud Go race suite, vet, Linux build, Darwin/arm64 cross-build, and supervisor Darwin/arm64 test-binary compilation passed; formatting and diff checks passed. Commands and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv005-native-smoke-toolchain-selection-2026-12-13-01.md` and `.log`.
- **Boundary:** the guest response is synthetic. No actual `xcrun`, toolchain package, macOS SDK, guest compile, or native execution ran. The fallback selection and output schema are controller-verified only; M3 remains open. Apple image-use status remains undetermined.

## D-158 · Audit the Swift toolchain payload for a macOS SDK

- **Date:** 2026-12-13
- **Status:** the complete pinned package payload was ranged and inspected; no SDK bundle is present.
- **Decision:** treat the Swift.org compiler package and macOS SDK as separate provisioning inputs. Keep native-smoke readiness dependent on the SDK discovery already implemented; do not infer an SDK from the compiler package receipt.
- **Reason:** D-156 pinned a compiler package, but the presence of a matching SDK remained unknown. A complete, no-save payload scan provides direct evidence about the artifact contents.
- **Affected contracts:** SPEC §§9.4, 12.2, 13.2, 16.1; MV-005; T11.
- **Verification:** `scripts/inspect-swift-toolchain-sdk.py` used `If-Match` and the pinned XAR payload range `337946-1727021163/1727023063`. It streamed all 1,726,683,218 payload bytes, parsed 6,465 gzip/odc CPIO entries and the trailer plus 180 zero padding bytes, confirmed bundle `org.swift.624202602241a` version `6.2.4.20260224101`, and found zero `.sdk` paths or `SDKs` directories. Its synthetic self-test and Python byte-compilation passed. The full Cloud suite result is in `sources.lock.json` and private evidence `../macemu-private/evidence/mv005-swift-toolchain-sdk-audit-2026-12-13-01.md` and `.log`.
- **Open evidence:** a separate SDK source, Apple catalog package identity/signature, minimum-host compatibility, install/extraction behavior, guest `xcrun`, native compilation, and M3 remain unverified. A public Apple Software Update catalog route is under direct verification. No macOS guest ran, and no Apple image-use determination is made.

## D-159 · Pin and verify Apple's macOS 15.5 SDK package

- **Date:** 2026-12-13
- **Status:** Apple Software Update product `082-41241` and its macOS 15.5 SDK package are pinned and cryptographically verified; guest installation and use remain open.
- **Decision:** keep the SDK as a separate provisioning artifact from the Swift.org compiler. Pin the exact Apple catalog product, distribution, package URL/ETag/size/SHA-256, receipt ID/version, SDK identity, deployment range, and signer fingerprints. Verify catalog membership, XAR TOC digest/signature, Apple certificate chain, package receipt metadata, and SDK contents before any guest installation.
- **Reason:** D-158 showed the Swift compiler package has no SDK. The Apple Software Update catalog provides a public, directly downloadable CLT SDK package suitable for the already selected macOS 14.6 guest target and arm64 architecture.
- **Affected contracts:** SPEC §§9.4, 12.2, 13.2, 16.1; MV-005, MV-006; T11.
- **Verification:** catalog product `082-41241` body: 7,080,229 bytes, SHA-256 `d681df36645926a88edc565d1b7da87cd4d69c90d1b5cde85d307d97c2743e90`; distribution body: 31,753 bytes, SHA-256 `cff525eb86adc0b97d5a8dfab7436d1efc4c5ccff6f7b720de0b2a8eb29295b4`; package: 58,513,026 bytes, SHA-256 `ba3453d62b3d2babf67f3a4a44e8073d6555c85f114856f4390a1f53bd76e24a`. The catalog's SHA-1 `c6b24ec30264caa426cb9e27c48ce22ebcc38aa6` matches the compressed XAR TOC and its RSA signature validates under the Apple Software Update certificate chain to the pinned Apple Root CA. Package receipt is `com.apple.pkg.CLTools_SDK_macOS_NMOS` version `16.4.0.0.1.1747106510`; streamed CPIO inspection found SDK `MacOSX15.5.sdk`, 46,240 SDK entries and 657,012,279 entry bytes. SDKSettings declares minimum 10.13, arm64 support, and accepts target 14.6. Self-test, live verifier, full Cloud suite, and artifact hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv005-apple-macos15.5-sdk-source-2026-12-13-01.md` and `.log`.
- **Boundary:** the artifact was verified in temporary scratch storage and not installed; metadata authenticity is distinct from macOS runtime testing. The guest installer currently accepts Team ID signer pins only, so D-160 must add the Apple Software Update signer mode while preserving Gatekeeper trust and exact receipt checks. No macOS guest, `xcrun`, native compile, or native smoke ran. Apple image-use authorization remains undetermined and separate.

## D-160 · Pin the Apple SDK signer in guest provisioning

- **Date:** 2026-12-13
- **Status:** provisioning and the guest installer accept the Apple Software Update leaf-certificate pin; a combined native-smoke input profile is checked in. Guest installation remains unverified.
- **Decision:** allow each fixed package-install action to pin exactly one signer identity: a Developer ID Installer Team ID or a lowercase SHA-256 fingerprint of the XAR leaf certificate. For certificate-pinned packages, the guest parses only the bounded XAR table of contents, compares the embedded leaf certificate digest, and separately requires the system `pkgutil --check-signature` result to say the package is trusted by Gatekeeper. Rehash the staged bytes and recheck the signer immediately before each installer invocation. Version this strict install subprotocol as version 2. Publish a combined manifest for the pinned Swift compiler and Apple SDK.
- **Reason:** D-159 established a public, signed Apple SDK package but its signer is Apple's Software Update certificate and has no Developer ID Team ID. Comparing the exact certificate fingerprint preserves the existing strict signer check while supporting the actual Apple package.
- **Affected contracts:** SPEC §§9.4, 12.2, 13.2, 15.1–15.2, 16.1; MV-005, MV-006; T11.
- **Verification:** the new Go parser was run against the exact 58,513,026-byte Apple package after its SHA-256 matched `ba3453d62b3d2babf67f3a4a44e8073d6555c85f114856f4390a1f53bd76e24a`; it extracted signer SHA-256 `e074d204ac2498e9dc904a7bc7ced8464119b79d05668028920583b1e896ebb4`, matching the D-159 profile. Synthetic XAR parser tests cover truncation and unsupported headers; guest install tests verify trusted-status gating and reject a mismatched cert pin before installation. Manifest tests parse `profiles/toolchains/native-smoke-macos14.6.json` and require both pinned artifacts/receipts/signers. Focused package, protocol, manifest, guest-probe and VM-start tests passed. The full Cloud Go race suite, vet, Linux build, Darwin/arm64 cross-build and supervisor Darwin/arm64 test-binary compilation passed; evidence and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv005-apple-sdk-signer-provisioning-2026-12-13-01.md` and `.log`.
- **Boundary:** the Go parser extracts a certificate from the XAR signature metadata; macOS `pkgutil` remains the authority for cryptographic signature and Gatekeeper trust checks. Tests use command shims and do not run macOS `pkgutil`, `installer`, guest `xcrun`, Swift compilation, native smoke, or an actual macOS boot. The combined manifest is not runtime qualification. Apple image-use authorization remains undetermined and separate.

## D-161 · Use the pinned Apple SDK for native-smoke compilation

- **Date:** 2026-12-13
- **Status:** guest and local native-smoke compile paths explicitly target the SDK package pinned in D-159; macOS execution remains unverified.
- **Decision:** make the fixed native-smoke profile compile with `swiftc -sdk /Library/Developer/CommandLineTools/SDKs/MacOSX15.5.sdk`. Read `SDKSettings.plist` at that path, require version `15.5`, and report the same path/version in the strict guest response. Apply the same SDK pin in the local Apple Silicon smoke script and in the readiness evaluator so a different Xcode SDK cannot silently satisfy this profile.
- **Reason:** D-160 created a combined Swift+SDK provisioning manifest, but the native-smoke compiler still asked `xcrun` for whichever SDK was selected by the developer directory. Explicit `-sdk` binds compiler use and readiness evidence to the exact downloaded package.
- **Affected contracts:** SPEC §§9.4, 12.2, 13.2, 16.1; MV-005; T11.
- **Verification:** readiness tests assert the fixed compiler argv, SDK version/path, and rejection of alternate SDKs. Guest-probe tests check the exact path, PlistBuddy version probe, and explicit Swift compiler `-sdk` argument; generated shell syntax is checked. Synthetic evidence fixtures in guestprobe, supervisor, VM-start, snapshot, and CLI tests now use the pinned SDK constants. The full Cloud suite passed; logs and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv005-native-smoke-pinned-sdk-2026-12-13-01.md` and `.log`.
- **Boundary:** Cloud Linux cannot execute `/usr/bin/xcrun`, `PlistBuddy`, or Apple Swift; local Apple Silicon script and macOS guest remain unrun. Tests establish command construction and fail-closed identity checks, not an actual SDK install, compile, smoke, or M3. Apple image-use authorization remains undetermined and separate.

## D-162 · Recheck live range access and restore capacity

- **Date:** 2026-12-13
- **Status:** range metadata and restore-input resolution work in the current Cloud executor; the existing storage preflight still blocks restore.
- **Decision:** retain the pinned IPSW URL, length, ETag, and CDN-published digest metadata after a fresh conditional range probe. Record current free capacity and the corresponding restore shortfall before attempting TSS or writing images.
- **Reason:** Cloud executor state and available temporary storage can change between runs. The old D-142 capacity measurement is historical, so the M0 record needs a fresh observation.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001; T02.
- **Verification:** the metadata script returned HTTP 200 for HEAD and HTTP 206 for each of three one-byte ranges. The range-backed CLI identified macOS 14.6.1 (23G93), opened the System-image path, then exited at preflight before TSS or writes. A contemporaneous filesystem snapshot recorded 8,272,969,728 free bytes; subtracting this from the pinned 21,965,008,714-byte minimum gives a 13,692,038,986-byte shortfall. Full command output and hashes are in sources.lock.json and private evidence ../macemu-private/evidence/mv001-current-range-capacity-recheck-2026-12-13-01.md and .log.
- **Boundary:** the live CLI binary printed rounded GiB values; the exact shortfall is calculated from the pinned D-142 minimum and filesystem snapshot. No full IPSW digest, Apple ticket, restore output, tuple, or guest boot was produced. Apple image-use authorization remains undetermined and separate.


## D-163 · Preserve structured native-smoke capability failures

- **Date:** 2026-12-13
- **Status:** missing compiler and SDK paths now produce a valid, failing native-smoke observation that the supervisor can classify as blocked.
- **Decision:** guard compiler-version and SDK-version probes in the guest script. When either capability is unavailable or the SDK identity differs from the pin, skip compilation, preserve the diagnostic in bounded compiler output, report a nonzero compile status and empty executable evidence, then emit the normal strict response envelope.
- **Reason:** set -e previously terminated the remote script before it emitted readiness evidence when xcrun or PlistBuddy failed. That obscured the specific missing capability behind a generic remote-command failure.
- **Affected contracts:** SPEC §§9.4, 12.1–12.2, 13.2, 18; MV-005; T11.
- **Verification:** focused guest-probe tests feed missing-compiler and missing-SDK observations through the actual response parser and evaluator; both retain their explicit failed capability assertion without an executable. The generated shell passes syntax validation. The full Cloud race suite, vet, Linux build, Darwin/arm64 cross-build and supervisor test-binary compilation passed; logs and source hashes are in sources.lock.json and private evidence ../macemu-private/evidence/mv005-native-smoke-capability-blocked-2026-12-13-01.md and .log.
- **Boundary:** tests use synthetic guest responses. No macOS command, SDK, compiler, guest installation, compile, native smoke, or M3 was run. Apple image-use authorization remains undetermined and separate.

## D-164 · Record the Linux recovery discovery boundary

- **Date:** 2026-12-13
- **Status:** reparented descendants remain undiscoverable. The environment-marker prototype was removed because this Cloud executor cannot read the environment of an already reparented same-user process, and its cgroup v2 mount is not delegated for writes.
- **Decision:** retain D-104's process-tree snapshot behavior and do not add a `/proc/*/environ` scan that either fails every recovery on inaccessible unrelated processes or silently misses the target child. Revisit run-owned cgroups only on an executor that grants a private writable cgroup subtree; do not infer cgroup support from the mounted filesystem alone.
- **Reason:** D-104 could only snapshot children still reachable from the live QEMU process tree. The proposed per-run environment marker was not readable after the fixture child was reparented: `/proc/PID/environ` returned `permission denied`, and the executor lacks `CAP_SYS_PTRACE`. `/sys/fs/cgroup` is cgroup v2 but not writable to the executor user.
- **Affected contracts:** SPEC §14.2; MV-006, T19.
- **Verification:** the reparented-child fixture reproduced the `/proc/PID/environ: permission denied` failure. The marker-scanning prototype and its tests were removed. A subsequent full race-suite run also exposed a separate existing `/proc/PID/stat` parser rejection for process-group ID zero; that host-scan defect is tracked independently. No recovery behavior change is claimed by this record.
- **Boundary:** T19 remains incomplete: reparented descendants cannot be enumerated with current Cloud privileges, cgroup containment is unavailable, and no Cloud machine restart or Darwin runtime recovery test ran. Apple image-use authorization remains undetermined and separate.

## D-165 · Accept Linux processes without a process group

- **Date:** 2026-12-13
- **Status:** the `/proc/PID/stat` parser accepts process-group ID zero while retaining PID, parent, and start-time validation.
- **Decision:** treat a nonnegative `pgrp` value as valid in the generic Linux process-stat parser. Recovery still compares only against positive, previously verified process-group IDs, so an unassigned group cannot match the QEMU group being drained.
- **Reason:** the full race suite observed `/proc` entries with process-group ID zero while scanning unrelated processes. Rejecting such an entry aborted the whole recovery scan before it could evaluate the owned group.
- **Affected contracts:** SPEC §14.2; MV-006, T19.
- **Verification:** parser regression tests accept group zero and reject negative values. The uncached Cloud race suite passed, including supervisor tests (79.165s); vet, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation also passed. A subsequent recorded suite run exited 0. The log and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-linux-proc-stat-pgrp-zero-2026-12-13-01.md` and `.log`.
- **Boundary:** this only avoids rejecting an unrelated `/proc` entry. It does not discover reparented descendants, establish Cloud restart survival, or complete T19. Apple image-use authorization remains undetermined and separate.

## D-167 · Persist observed Linux QEMU descendants

- **Date:** 2026-12-13
- **Status:** Linux QEMU runs now atomically retain observed descendant PID/start-time identities for same-boot recovery; the remaining sampling and restart gaps keep T19 open.
- **Decision:** when a directly launched Linux QEMU has a verified process identity, sample its live process tree every 250 ms and immediately before supervisor-owned shutdown. Accumulate descendant PID/start-time pairs in a mode-0600, atomically replaced record bound to the QEMU PID, QEMU start time, boot ID, and QMP path. On recovery, validate and merge this record with fresh `/proc` snapshots before stopping or finalizing the run. Reject malformed, unsafe, or mismatched records and leave the orphan untouched. Ignore recorded process identities after a host boot-ID change; after a boot-ID change, also skip the old process-group drain because no pre-restart process can remain in the new kernel.
- **Reason:** D-104 only sees descendants still attached to the QEMU process tree when recovery begins. Capturing identities during the run lets recovery continue checking a child that detached and was reparented after an earlier sample, without relying on inaccessible process environments or delegated cgroups.
- **Affected contracts:** SPEC §14.2; MV-006, T19.
- **Verification:** the Linux race regression starts a same-user child in a separate session, confirms the running recorder persisted its PID/start time, kills and reaps the QEMU-like root, then calls `recoverExistingRun`. Recovery leaves the journal unfinished while the reparented child is live and finalizes it as `HOST_INTERRUPTED` after the child exits; it never signals the child. A malformed record is rejected by both the loader and unfinished-run recovery, which leaves the verified orphan active. The full uncached Go race suite passed (including `internal/supervisor`, 80.872s), as did `go vet ./...`, Linux and Darwin/arm64 builds, Darwin/arm64 supervisor test-binary compilation, and pinned QEMU orphan-recovery and prelaunch-resume probes. Exact logs and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-persist-linux-descendants-2026-12-13-01.md` and `.log`.
- **Boundary:** 250 ms sampling is best-effort: a child can detach and be reparented before the first sample or between samples, and process creation can occur in the final gap after the last sample and QEMU exit. Processes not descended from QEMU are outside the record. No Cloud machine restart or Darwin runtime recovery test ran; T19 remains incomplete. Apple image-use authorization remains undetermined and separate.

## D-168 · Check a direct Apple TSS network route

- **Date:** 2026-12-13
- **Status:** the configured proxy can resolve the Apple TSS host through DoH, but direct TCP/443 to the current resolved IPv4 address was refused on all three attempts.
- **Decision:** record direct-route evidence separately from proxy-backed TSS failures. The D-168 probe resolved `gs.apple.com` through proxy-routed Cloudflare DoH, then tested TCP/443 directly against the returned address without making an HTTP or TSS request. Keep the prior proxy HTTP 503 evidence distinct; do not infer an Apple response or ticket from DNS or socket results.
- **Reason:** the proxy-backed TSS client previously completed TLS but received HTTP 503 before Apple responded. A direct route could distinguish the proxy's upstream failure from a usable no-proxy path, but the current Cloud observation refused the direct TCP connection.
- **Affected contracts:** SPEC §§5.3, 6, 18; MV-001; T02.
- **Verification:** DoH returned `gs.apple.com` A=`17.111.103.15` and no AAAA record. Direct `connect_ex` to port 443 returned `ECONNREFUSED` three times; an unproxied curl using an earlier proxy-resolved answer also failed immediately, while unproxied DNS had timed out after five seconds. No TSS request, Apple application response, ticket, or output file was produced. Exact output and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-direct-tss-route-check-2026-12-13-01.md` and `.log`.
- **Boundary:** the check covers one current IPv4 answer and three TCP attempts; it does not establish that every Apple address or network route is unreachable. It is an environment path observation, not a license finding. Apple image-use authorization remains undetermined and separate.

## D-169 · Terminate Linux QEMU when its supervisor exits

- **Date:** 2026-12-13
- **Status:** directly launched Linux QEMU now receives `SIGTERM` if its supervisor process exits; a pinned Go OS thread prevents the parent-death signal from firing merely because a runtime thread was retired.
- **Decision:** set Linux `SysProcAttr.Pdeathsig` to `SIGTERM` for QEMU and start it on a dedicated goroutine locked to its OS thread. Release that thread only after `cmd.Wait` reaps QEMU, or after startup-identity failure cleanup has waited for QEMU. Keep non-Linux process attributes unchanged.
- **Reason:** an unexpected supervisor exit should not leave its QEMU process running as an orphan. Go's Linux implementation sends `Pdeathsig` when the creating thread exits, which may precede process exit; pinning the thread to the child lifetime scopes the signal to supervisor death.
- **Affected contracts:** SPEC §14.2; MV-006, T19.
- **Verification:** a Linux process fixture starts a child with the production QEMU attributes, keeps the parent alive while the dedicated thread is pinned, then kills the parent and confirms the child exits from `SIGTERM`. A second probe starts pinned QEMU 11.1.50 (`-S`, blank pflash) under a separate supervisor process, kills the supervisor, and confirms QEMU exits; no macOS or guest instructions run. The focused parent-death and descendant-recovery race tests pass. The full race suite (including `internal/supervisor`, 80.146s), vet, Linux/Darwin/arm64 builds, Darwin supervisor test compilation, and pinned QEMU orphan-recovery and prelaunch-resume probes pass. Exact logs and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-qemu-parent-death-signal-2026-12-13-01.md` and `.log`.
- **Boundary:** this prevents the Linux QEMU root from surviving its supervisor; it does not terminate every detached descendant, establish clean guest shutdown, guarantee Cloud-wide process survival or restart behavior, or complete T19. Darwin remains compile-only. Apple image-use authorization remains undetermined and separate.

## D-170 · Recover the run after pinned QEMU parent death

- **Date:** 2026-12-13
- **Status:** the pinned QEMU parent-death probe now continues through run recovery and finalization.
- **Decision:** after killing the separate supervisor of pinned QEMU 11.1.50 and verifying QEMU exited, call the production `recoverExistingRun` path for the unfinished journal. Require `HOST_INTERRUPTED`, verified stale-socket cleanup, and no evidence that guest shutdown succeeded.
- **Reason:** proving the QEMU process exits is only one part of SPEC §14.2. The next supervisor must also recover durable state without inferring guest success and remove only verified stale run sockets.
- **Affected contracts:** SPEC §§14.2, 18; MV-006, T19.
- **Verification:** the optional Linux integration uses the pinned QEMU and Ambrosia SHA-256 values, blank pflash, and `-S`; after supervisor `SIGKILL`, QEMU exits, recovery finalizes the journal as `HOST_INTERRUPTED`, the guest-shutdown field is not true, and stale QMP/control paths are absent. The full Go race suite, pinned QEMU orphan-recovery/parent-death/prelaunch-resume probes, vet, Linux/Darwin/arm64 builds, Darwin supervisor test compilation, formatting, and source/evidence hash checks pass. No macOS guest instructions ran. Exact logs and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-pinned-qemu-crash-recovery-2026-12-13-01.md` and `.log`.
- **Boundary:** this Linux process probe verifies one current-boot forced supervisor exit and its durable recovery result. It does not establish Cloud-wide machine restart survival, cover descendants missed by sampling, qualify Darwin runtime recovery, or complete T19. Apple image-use authorization remains undetermined and separate.

## D-171 · Block recovery on a recorded descendant after supervisor death

- **Date:** 2026-12-13
- **Status:** the Linux T19 regression now covers parent-death signaling, durable descendant capture, fail-closed admission, and eventual interrupted-run finalization in one sequence.
- **Decision:** start a QEMU-process fixture through production `Start`, let it spawn a child in a separate session, and kill its supervisor. Require the next recovery to preserve the unfinished journal and leave the captured child alive until it exits; only then may recovery finalize `HOST_INTERRUPTED`.
- **Reason:** D-167 tested durable descendant records across recovery, and D-169/D-170 tested QEMU parent death and journal recovery separately. This regression exercises their interaction and confirms the reparented child is neither missed nor signaled by recovery.
- **Affected contracts:** SPEC §§14.2, 18; MV-006, T19.
- **Verification:** the race-instrumented regression passed 10 consecutive runs. The uncached full race suite passed (`internal/supervisor`, 80.817s). Pinned QEMU orphan-recovery, parent-death-recovery, and prelaunch-resume probes, vet, Linux/Darwin/arm64 builds, Darwin supervisor test compilation, formatting, and evidence hashes pass. The QEMU helper and detached child are synthetic; no guest instructions ran. Exact logs and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-parent-death-descendant-recovery-2026-12-13-01.md` and `.log`.
- **Boundary:** this verifies sampled Linux descendants on one current boot. Children that escape before a sample, Cloud machine restart survival, Darwin runtime recovery, and actual macOS behavior remain unverified; T19 is still open. Apple image-use authorization remains undetermined and separate.

## D-172 · Verify SSH forwarding with restricted QEMU egress

- **Date:** 2026-12-13
- **Status:** ephemeral public-key SSH forwarding and guest-side remote commands work while QEMU blocks outbound access to host-local TCP and UDP services in `restrict=on` mode.
- **Decision:** extend `scripts/probe-qemu-offline-network-egress.py` with `--ssh-forward-probe`. Run pinned Alpine ARM64 guests with loopback-only SSH forwarding in both restricted and unrestricted modes, authenticate using a generated Ed25519 key, pin the ephemeral guest host key, and execute TCP/UDP probes against temporary host-local services from the SSH command.
- **Reason:** D-114 verified SSH forwarding while D-145 verified restricted host-local egress separately. Running both checks through an authenticated SSH command in the same guest makes the offline-validation network contract easier to reproduce and inspect.
- **Affected contracts:** SPEC §§7.4, 8, 15.2; MV-006; T20.
- **Verification:** pinned Alpine 3.22 ARM64 kernel/initramfs and QEMU 11.1.50 booted two restricted and two unrestricted guests. Under `restrict=on`, both ephemeral-key SSH sessions executed their remote commands while TCP and UDP to the temporary host services were blocked. Under `restrict=off`, both protocols were reachable. All four QEMU guests exited 0. The Dropbear and dependency APK SHA-256 values, generated test initramfs hash, JSON output, and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-ssh-restricted-egress-2026-12-13-01.md` and `.log`. Public DNS/TCP controls failed from the unrestricted guest and host, so public egress remains inconclusive.
- **Boundary:** Linux ARM64 QEMU `virt` only; this is not macOS/VMapple T20 evidence. Actual macOS guest networking, provisioning mode, and public internet egress remain unverified. Apple image-use authorization remains undetermined and separate.

## D-166 · Recheck ranged restore in the current Cloud environment

- **Date:** 2026-12-13
- **Status:** current Apple CDN range access is verified; restore remains blocked by the selected output filesystem's capacity preflight.
- **Decision:** refresh the exact range and capacity evidence after the Cloud executor changed. Keep the pinned IPSW metadata, use conditional one-byte ranges, then let the range-backed restore CLI resolve the System-image path and enforce its existing pre-TSS capacity gate.
- **Reason:** Cloud executor state can change between runs. The prior D-162 byte count is historical and the current M0 report needs evidence from the selected environment.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001; T02.
- **Verification:** current environment status reported connected with unrestricted network policy enforced. Apple CDN HEAD returned HTTP 200; three `If-Match` one-byte ranges returned HTTP 206 and matched the pinned length, ETag, and CDN-published SHA-256 metadata. The metadata script read only three body bytes. The pinned range-backed `reims-restore` binary identified macOS 14.6.1 (23G93), opened the System-image path, then exited at preflight before TSS or output writes. `/dev/shm` had 8,126,185,472 bytes available against 21,965,008,714 required, a 13,838,823,242-byte deficit; the output directory was empty and removed. Logs and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-current-cloud-range-capacity-recheck-2026-12-13-01.md` and `.log`.
- **Boundary:** the live check did not recompute the full IPSW digest, request TSS tickets, write restore output, create an image tuple, or boot a VM. Apple image-use authorization remains undetermined and separate.

## D-173 · Monitor provisioning download allocation

- **Date:** 2026-12-13
- **Status:** provisioning artifact downloads now report allocation growth to the supervisor's bounded storage monitor.
- **Decision:** have the provisioning fetcher report file allocation every 16 MiB of streaming, using at least the number of bytes written as a conservative high-water when filesystem allocation is delayed. Report each artifact's final allocation and complete the phase through the run-scoped Unix control socket. Restrict the operation to the download/extraction storage component. Reserve 1 MiB per manifest artifact in addition to declared download bytes so ordinary allocation overhead fits the preflight bound.
- **Reason:** D-153 and D-154 reserved declared download bytes but did not include filesystem allocation slack or report live growth. Without progress, the monitor could not enforce the download component's in-run bound while provisioning artifacts were being written.
- **Affected contracts:** SPEC §§5.3, 15.2, 18; MV-006/MV-007; T20.
- **Verification:** focused `-race -count=1` tests for provisioning, supervisor, vmstart, and runconfig passed. `scripts/run-full-suite-cloud.sh` exited 0 with the full Cloud race suite, `go vet ./...`, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation. Logs and source hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-provisioning-download-progress-2026-12-13-01.md` and `.log`.
- **Boundary:** only provisioning artifact downloads are monitored by this change. Initial IPSW restore, image build, and baseline clone growth are still unmeasured. No Apple source or macOS guest was used; this does not establish license applicability or actual macOS boot behavior.

## D-174 · Report VMapple AUX-copy allocation while staging

- **Date:** 2026-12-13
- **Status:** the run-private writable AUX disk copy now reports allocation growth to the supervisor's storage monitor every 1 MiB.
- **Decision:** let `qcow2overlay.Prepare` accept an optional allocation callback and report the destination's physical allocation during AUX copying, never below bytes written. The supervisor connects it to `ComponentRunRootAuxCopy`, completes that phase only after disk preparation succeeds, and resets it after a failed preparation only when the partial AUX file is confirmed absent. Pass the qemu-img helper only the platform-specific runtime library path from the reviewed QEMU environment allowlist; do not inherit the caller's full environment.
- **Reason:** the storage monitor previously learned the 32 MiB AUX-copy allocation only after the copy and QCOW2 overlay creation finished. Reporting during the copy allows the existing phase limit and remaining-space check to stop an over-bound stage before the entire file is written. The pinned QEMU utilities also need their bundled libaio path, which the previous fixed helper environment discarded.
- **Affected contracts:** SPEC §§5.3, 9.2, 18; MV-006/MV-007; T20.
- **Verification:** focused race tests for qcow2overlay, supervisor, and storage cover monotonic 1 MiB progress, monitor rejection, partial-file cleanup, explicit library-path propagation, and phase accounting. The pinned QEMU `TestRunDaemonWithPreparedVMappleDisks` integration passed with its bundled runtime library directory and QEMU paused at `-S`. The first full Cloud race-suite run exited 1 in the unrelated `TestRecoverExistingRunStopsVerifiedOrphanAndPreservesInterruption` during QEMU process exit; it stopped before vet/build. The recovery race is investigated separately in D-175. Exact outputs and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-vmapple-aux-copy-progress-2026-12-13-01.md` and `.log`.
- **Boundary:** this measures the 32 MiB run-private AUX copy. D-176 monitors candidate-to-qualified root/AUX copies in `image seal`, and D-177 monitors the `image snapshot` root flatten and AUX output. Initial IPSW restore and guest toolchain installation still lack live phase progress. No macOS guest or Apple service was used; license applicability and actual boot behavior remain undetermined.

## D-175 · Recheck QEMU identity after transient cmdline failures

- **Date:** 2026-12-13
- **Status:** Linux recovery now rechecks `/proc/PID/stat` if a verified process's command line disappears or is malformed while the process is exiting.
- **Decision:** after a command-line read error, classify the QEMU identity as gone only when a second `/proc/PID/stat` read confirms the process is absent or in zombie/dead state; return identity mismatch when PID, process-group, or start-time identity has changed; preserve the read error if the same process is still active or its state cannot be rechecked.
- **Reason:** a full race-suite run caught QEMU exiting after the first active `/proc` snapshot but before `/proc/PID/cmdline` was read. Linux can return an empty command line for an exiting process; treating that transient state as malformed aborted run recovery instead of recording the already-confirmed process exit.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** the failing recovery test passed 10 repetitions before the fix (confirming the intermittent timing), then passed 20 race-instrumented repetitions after the fix. Deterministic cases cover absent, zombie/dead, reused PID or process group, still-active process, and failed recheck. The full Cloud race/vet/Linux build/Darwin-arm64 cross-build/supervisor test-binary checks and source hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-process-identity-exit-race-2026-12-13-01.md` and `.log`.
- **Boundary:** this verifies current-boot Linux identity reads and recovery only. Cloud restart survival, Darwin runtime recovery, and detached descendants missed before observation remain unverified. Apple image-use authorization is separate.

## D-176 · Monitor baseline image-seal copy allocation

- **Date:** 2026-12-13
- **Status:** `image seal` now monitors root and AUX allocation while publishing a new qualified baseline tuple.
- **Decision:** before staging either disk, reserve `base_image_data` for the candidate's logical root and AUX sizes plus two 512-byte allocation units, with a 1 GiB retained-free-space floor. Report measured root/AUX allocation after every 1 MiB write, never below bytes copied. Complete the phase after both synced copies finish so unused reservation is released; a storage or progress error aborts sealing and removes the staging directory.
- **Reason:** sealing previously checked free space only once before copying. Monitoring the output filesystem during each copy lets the operation stop if competing use consumes the reserved capacity.
- **Affected contracts:** SPEC §§5.3, 16.1; MV-003/MV-006; T20.
- **Verification:** focused race tests cover increasing root/AUX allocation, the retained margin, aborting an over-bound copy and deleting its partial file, and invalid/out-of-order work. The pinned-QEMU-image-tool `TestCreateFlattensRetainedRunIntoUnverifiedTuple` integration passed with synthetic image evidence. The full Cloud race/vet/Linux build/Darwin-arm64 cross-build/supervisor test-binary suite passed; exact outputs and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-baseline-seal-copy-progress-2026-12-13-01.md` and `.log`.
- **Boundary:** this covers the root/AUX file copies performed by `image seal`, not the qemu-img root flatten during `image snapshot`. Initial IPSW restore and guest toolchain installation still lack live phase progress; no macOS guest ran, and Apple image-use applicability remains separate and undetermined.


## D-177 · Monitor image-snapshot root flatten allocation

- **Date:** 2026-12-13
- **Status:** `image snapshot` now reports root `qemu-img` flatten allocation and the retained AUX copy through the base-image storage monitor.
- **Decision:** reserve root and AUX logical sizes plus two 512-byte allocation units and a 1 GiB retained-free-space floor before staging. Poll the flattened root's physical allocation every 100 ms while pinned `qemu-img` runs, report final allocation after exit, and report AUX allocation after each 1 MiB write while never going below bytes written. Stop and reap `qemu-img` if progress reporting or the remaining-space check fails. Complete the phase after both outputs are synced so unused reservation is released.
- **Reason:** the snapshot preflight previously ran only before `qemu-img` flattened the root and copied AUX. Live allocation checks now detect concurrent storage consumption during the largest snapshot phase.
- **Affected contracts:** SPEC §§5.3, 16.1; MV-003/MV-006; T20.
- **Verification:** race tests cover measured flatten/AUX progress, storage-limit rejection, and killing the helper process on progress failure. The pinned QEMU synthetic-evidence snapshot/seal integration passed, and `scripts/run-full-suite-cloud.sh` passed its full race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation. Exact outputs and hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-snapshot-flatten-progress-2026-12-13-01.md` and `.log`.
- **Boundary:** this covers `image snapshot` root flatten and AUX output allocation only. Initial IPSW restore and guest toolchain installation still lack live progress; no actual macOS guest ran. Apple image-use applicability remains separate and undetermined.

## D-178 · Monitor IPSW restore output allocation

- **Date:** 2026-12-13
- **Status:** the pinned range-backed restore now reports output allocation and free capacity during file writes, and stops if its 1 GiB retained-free-space floor is crossed.
- **Decision:** add the retained floor to the existing checked restore preflight; sample allocated blocks across the known restore output files and filesystem free bytes after bounded writes; emit storage events at 64 MiB allocation intervals and near the floor. Streamed container data, auxiliary storage, and EACS copies report at 1 MiB write intervals. Surface the events in both the restore CLI and `reims-ctl` progress/log output. Keep the existing conditional-range IPSW source and do not download or cache its full body.
- **Reason:** D-177 completed output monitoring for snapshot and seal operations, but the initial restore could still consume storage without live capacity feedback after its one-time preflight. Monitoring restores protects cleanup capacity when other processes consume space during the restore.
- **Affected contracts:** SPEC §§5.3, 6, 14; MV-001/MV-007; T02.
- **Verification:** the pinned Linux patch-chain script verified six patch digests, passed `cargo fmt --check`, all 148 restore library tests (two live Apple-service tests ignored), the three pinned-QEMU synthetic QCOW2 integrations, and all-target checks for `reims-restore` and `reims-ctl`. Both validation scripts pass `bash -n`. Exact output, patch and tool hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-restore-storage-progress-2026-12-13-01.md` and `.log`.
- **Boundary:** no IPSW body, Apple ticket, restore output, EACS run, or macOS guest was used. The existing Cloud capacity and TSS proxy constraints still prevent live restore qualification; Apple image-use applicability remains undetermined and separate. The local Apple Silicon diagnostic is prepared but was not run on this Linux host.

## D-179 · Record the implemented host-side job pipeline

- **Date:** 2026-12-13
- **Status:** the host-side MV-007 job lifecycle is implemented through the CLI and `RunDaemon`; real macOS/VMapple job execution remains unverified.
- **Decision:** update the current work plan to reflect existing request validation, durable dispatch/result storage, authenticated guest runner/source transfer, artifact inspection/collection, CLI job control, cancellation, cleanup, and run-result integration. Keep actual guest and Cloud executor-lifetime qualification open.
- **Reason:** the work plan still listed supervisor/CLI job wiring, source transfer, artifact transport, and job cleanup as missing even though the later implementation and integration tests were present. Keeping those entries stale obscured the real remaining blockers.
- **Affected contracts:** SPEC §§10–14, 15.2; MV-007; T01–T27.
- **Verification:** focused race tests passed for `internal/job` and `internal/guestprobe`; supervisor job-service and T27 paths; and `cmd/macemu` job run/status/cancel CLI paths. Exact command output and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv007-host-job-pipeline-audit-2026-12-13-01.md` and `.log`.
- **Boundary:** tests use host fixtures, Linux guests, or synthetic QEMU paths. No macOS/VMapple job, actual macOS SSH or artifact transfer, clean macOS shutdown, or Cloud executor restart was observed. This audit does not complete MV-007 or M4 and makes no Apple image-use determination.

## D-180 · Recheck the retained-floor preflight through ranges

- **Date:** 2026-12-13
- **Status:** the current range-backed restore preflight enforces D-178's 1 GiB retained-free-space floor and rejects the current `/dev/shm` capacity before TSS or output writes.
- **Decision:** repeat the pinned macOS 14.6.1 restore-input probe using the patched CLI, pinned IPSW length and ETag, QCOW2 output mode, and current output filesystem. Record byte-exact required capacity, free capacity, and shortfall.
- **Reason:** D-178 raised the preflight requirement by 1 GiB and introduced active output-space monitoring. The D-166 measurement predates that floor and does not describe the current Cloud filesystem state.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001; T02.
- **Verification:** the CLI read bounded conditional IPSW ranges, identified macOS 14.6.1 (23G93), and exited at preflight with 23,038,750,538 bytes required, 4,704,813,056 available, and 18,333,937,482 short. The output directory was empty and removed. No TSS request or output write occurred. The exact command, binary hash, log, and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-current-retained-floor-range-preflight-2026-12-13-01.md` and `.log`.
- **Boundary:** this is a current capacity rejection, not a restore. No full IPSW body, ticket, output tuple, or guest was produced. TSS upstream behavior remains constrained by earlier proxy HTTP 503 observations; Apple image-use authorization remains undetermined and separate.

## D-181 · Audit the baseline-seal implementation status

- **Date:** 2026-12-13
- **Status:** the host-side baseline sealing path is implemented and passes synthetic Cloud integration; real macOS qualification remains unverified.
- **Decision:** describe `internal/imagesnapshot.Seal` and `macemu image seal` as implemented. Keep actual macOS guest execution and a macOS-qualified root/AUX flush result as acceptance evidence still required.
- **Reason:** the MV-006 summary still listed baseline promotion/sealing as missing, although the CLI, evidence-bound seal operation, storage-monitored copies, and integration tests are present.
- **Affected contracts:** SPEC §§9.3, 14.1, 16.1; MV-006; T24.
- **Verification:** the official Go 1.26.5 toolchain archive was SHA-256 verified (`5c2c3b16caefa1d968a94c1daca04a7ca301a496d9b086e17ad77bb81393f053`). `scripts/run-full-suite-cloud.sh` exited 0: the full race suite (including image snapshot/seal and CLI tests), `go vet ./...`, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation passed. Exact environment and results are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-baseline-seal-path-audit-2026-12-13-01.md` and `.log`.
- **Boundary:** fixtures use a synthetic Linux guest and test images. They do not qualify macOS guest shutdown or the QEMU root/AUX flush path for a real macOS tuple. No actual tuple was sealed; Apple image-use authorization remains undetermined and separate.

## D-182 · Remeasure writable storage capacity

- **Date:** 2026-12-13
- **Status:** no current writable filesystem has enough free space for the D-178 restore preflight; overlay and `/dev/shm` together remain more than 13 GB short.
- **Decision:** record exact free bytes across writable mounts and compare the two useful filesystems with the 23,038,750,538-byte restore minimum. Preserve reproducible private build artifacts because removing the entire 2,660,573,184-byte build tree would not close the capacity gap.
- **Reason:** D-180 exercised the restore CLI using `/dev/shm`, while the last workspace-overlay value was historical. A fresh filesystem inventory tests whether another existing mount or safe cleanup can avoid a disk resize.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001; T02.
- **Verification:** `df -P --block-size=1` found 5,007,446,016 bytes available on the workspace overlay and 4,764,663,808 on `/dev/shm`. Neither mount satisfies the 23,038,750,538-byte minimum; together they are 13,266,640,714 bytes short. `/run` has 536,797,184 bytes available and `/dev` 67,108,864; all remaining writable mounts are smaller. The private build tree uses 2,660,573,184 bytes; no files were removed. Exact output and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-writable-storage-capacity-recheck-2026-12-13-01.md` and `.log`.
- **Boundary:** no restore was attempted in this check. This is a Cloud filesystem-capacity result, independent of the separate TSS HTTP 503 observations and undetermined Apple image-use status.

## D-183 · Revalidate the pinned Linux restore chain

- **Date:** 2026-12-13
- **Status:** the current six-patch ranged restore chain, storage preflight/monitoring, and synthetic QCOW2/EACS integrations pass on the selected Cloud executor.
- **Decision:** rerun the checked-in Linux validation script after the environment was reselected. Use the pinned source archive, all six patch digests, Rust nightly, and QEMU 11.1.50 tool hashes; keep all scratch output in `/dev/shm`.
- **Reason:** D-178's restore/storage work must remain reproducible in a fresh Cloud execution environment even when no restore-sized output filesystem is available.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001/MV-007; T02.
- **Verification:** the script exited 0. It verified and applied all six patches, passed Rust formatting and the restore library tests (148 passed, 0 failed, 2 ignored live Apple-service tests), ran three pinned-QEMU synthetic QCOW2/EACS integrations, and passed all-target checks for both crates. QEMU tool/source/patch hashes and the complete log are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-restore-chain-linux-revalidation-2026-12-13-01.md` and `../macemu-private/evidence/mv007-restore-validation-current-cloud-2026-12-13-01.log`. Non-fatal warnings concern restore-only dead code and the optional Ambrosia module omitted from the source archive.
- **Boundary:** no full IPSW archive or body, TSS request/ticket, Apple restore output, or guest was produced. This does not resolve current storage or TSS access. Apple image-use authorization remains undetermined and separate.

## D-184 · Capture QEMU descendants adopted between samples

- **Date:** 2026-12-13
- **Status:** the dedicated Linux supervisor now captures live detached QEMU descendants that are reparented to it between the recorder's periodic process-tree samples.
- **Decision:** call `PR_SET_CHILD_SUBREAPER` in `macemu-supervisor` after argument validation. Extend the durable descendant recorder to merge the QEMU process-tree scan with live direct children of the supervisor outside its process group, identified by PID and start time. Perform one final capture when QEMU exits. Scan `/proc` process stats because the selected Cloud kernel does not expose `/proc/<pid>/task/<tid>/children`.
- **Reason:** the 250 ms process-tree scan could miss a detached child if its parent exited between samples. Linux then reparents the live child to the nearest subreaper, where the supervisor can record it before recovery checks the run.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** a subprocess-isolated integration starts the recorder, waits for its initial sample, then creates and exits a QEMU helper between ticks. The test confirms the detached child is adopted by the supervisor, durably recorded, blocks recovery while live, and allows `HOST_INTERRUPTED` finalization after exit. Both this test and the existing reparented-descendant regression passed 10 race-instrumented repetitions. `scripts/run-full-suite-cloud.sh` passed the full Go race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation.
- **Boundary:** if the supervisor process itself exits before recording an adopted child, the child may be reparented outside it and remain undiscoverable. This does not establish child survival across a Cloud executor restart, Darwin process recovery, macOS guest behavior, or Apple image-use authorization.

## D-185 · Keep normal shutdown unfinished while QEMU descendants remain

- **Date:** 2026-12-13
- **Status:** normal Linux daemon shutdown now verifies the QEMU process group and its durable descendant set before finalizing the run journal.
- **Decision:** after `QEMU` exits and guest authentication cleanup completes, rescan adopted children and wait up to the configured QMP-quit timeout for the process group and all recorded PID/start-time identities to exit. Leave surviving processes untouched. If any remain or inspection fails, return with the journal unfinished so the next admission attempt enters the existing fail-closed recovery path.
- **Reason:** D-184 made detached children that survive QEMU visible to the supervisor, but normal completion did not consume the durable record before writing `FINISHED`. This could have marked a run complete while a run-owned child remained alive.
- **Affected contracts:** SPEC §§14.1–14.2; MV-006; T19/T24.
- **Verification:** the subreaper integration confirms normal-shutdown verification rejects a live adopted descendant and succeeds after its exit. The existing reparented-descendant and new sampling-gap regressions passed 10 race-instrumented repetitions. Targeted RunDaemon shutdown, storage, idle, forced-stop, and retry tests passed. `scripts/run-full-suite-cloud.sh` passed the full Go race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation.
- **Boundary:** shell test executables do not have a stable persisted QEMU identity and retain the existing process-group-only check. The descendant wait covers recorded current-boot Linux processes; it does not establish survival after the supervisor exits before persisting a child, Cloud executor restart behavior, Darwin recovery, macOS guest behavior, or Apple image-use authorization.

## D-186 · Persist Darwin QEMU process identity

- **Date:** 2026-12-13
- **Status:** Darwin now records a run-bound QEMU identity and can distinguish an active process from a confirmed exit or identity mismatch; full Darwin restart recovery remains open.
- **Decision:** launch QEMU in a dedicated process group and persist a private, create-only identity record containing PID, process group, kernel start time from `kern.proc.pid`, boot identity from `kern.boottime`, executable, argument digest, and the run-owned QMP path. During inspection, require the same boot, PID, process group, kernel start time, command, and run-bound QMP path. Treat a changed boot, absent process, or zombie as gone; report identity mismatches distinctly and fail closed on inspection errors. Do not persist shell-script executables because they may replace themselves after launch.
- **Reason:** Darwin's non-Linux process-identity stub prevented safe recovery from identifying a QEMU that survived supervisor interruption. A kernel start timestamp avoids the one-second resolution of `ps lstart` when detecting PID reuse.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** a Darwin-native lifecycle test starts a process-group helper, persists and inspects its active identity, terminates and reaps it, then confirms it is gone. On Cloud Linux, the complete Go race/vet/build suite passed, including Darwin/arm64 cross-build and supervisor test-binary compilation. The native lifecycle test is included in `scripts/run-supervisor-probes-macos.sh` but was not run on this Linux host.
- **Boundary:** D-186 establishes Darwin process identity; D-187 later connects it to interrupted-run QMP/group recovery. Detached-descendant recovery and native Apple Silicon execution remain open, and no macOS guest boot occurred. Apple image-use authorization remains undetermined and separate.

## D-187 · Recover Darwin runs with verified QEMU process groups

- **Date:** 2026-12-13
- **Status:** Darwin now stops a live, identity-verified orphan through its run-owned QMP socket, verifies that the dedicated process group has exited, and finalizes the interrupted journal using the same durable job/result rules as Linux.
- **Decision:** share recovery journal finalization, uncommitted-result preservation, job-unknown handling, and stale-socket cleanup across platforms. On Darwin, recheck the kernel-bound QEMU identity before QMP connection and after `quit`; leave a changed or inaccessible process untouched and keep the run unfinished. After QEMU exit, scan the Darwin process table for live members of its recorded process group and block admission until the group is empty. Pass the live owner's process-group ID into normal-shutdown verification so script-based test shims without durable identities still receive a group check.
- **Reason:** D-186 supplied a Darwin process identity but startup recovery still rejected every non-Linux unfinished run. This connects that identity to bounded QMP stop and preserves the same interruption/result semantics across platforms.
- **Affected contracts:** SPEC §§14.1–14.2; MV-006; T19/T24.
- **Verification:** Darwin-only tests now exercise a synthetic QMP orphan through recovery, require `HOST_INTERRUPTED` with unconfirmed guest shutdown, ensure a surviving process-group member is left untouched and blocks cleanup, and cover process-list parsing. These tests cross-compiled but were not run on this Linux executor. The full Linux race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation passed, including regressions for shared uncommitted-result recovery.
- **Boundary:** D-188 later adds Darwin detached-descendant records and checks. Native macOS process-table/QMP behavior remains unverified, and no guest was booted. Apple image-use authorization remains undetermined and separate.

## D-188 · Record Darwin QEMU descendants across process groups

- **Date:** 2026-12-13
- **Status:** Darwin now periodically records QEMU descendants by PID and kernel start time, including children in another process group, and blocks run finalization while a recorded child remains live.
- **Decision:** scan the Darwin process table every 250 ms while QEMU is active, derive its descendant tree from parent PIDs, and bind each captured PID/start-time pair to the QEMU identity, boot, and QMP path in a private atomic record. Create an empty record with the QEMU identity before startup proceeds so a missing snapshot cannot be mistaken for evidence that there were no descendants. Refresh and persist the tree before QMP quit and during the stop window; after QEMU exits, require both the original process group and every recorded instance to be gone. Never signal a detached descendant.
- **Reason:** D-187 verified only QEMU's original process group. A child that changed groups could outlive QEMU without appearing in that check. Durable PID/start-time records let later recovery identify an already reparented child without risking action on a reused PID.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** Darwin-only regressions create a helper child in a separate process group, verify the tree scan and record, then simulate QMP stop. Recovery must leave the child alive and the journal unfinished; after the child exits, a second recovery finalizes `HOST_INTERRUPTED`. Tests compile into the Darwin/arm64 supervisor binary. The full Cloud race/vet/build/Darwin-cross-build suite passed on Linux.
- **Boundary:** the process-table sampler can miss a child that is created and reparented between samples before the supervisor records it. The selected Cloud executor cannot execute Darwin `ps`, `kern.proc.pid`, or QMP behavior; native Apple Silicon verification remains required. No macOS guest was booted; Apple image-use authorization remains undetermined and separate.

## D-189 · Fail closed on Darwin descendant capture errors

- **Date:** 2026-12-14
- **Status:** Darwin descendant capture failures are persisted in the run-bound record; normal shutdown and recovery keep the run unfinished if any capture failure occurred.
- **Decision:** take the initial descendant snapshot synchronously before QEMU startup continues. Retain the first process-table, identity-recheck, or durable-record error in the private descendant record; later successful snapshots cannot clear it. If a record write fails, remove the stale record when possible so recovery cannot mistake it for a complete snapshot. Continue attempting QMP stop for a verified orphan after the error is durably retained, but block journal finalization. Synchronize QEMU cleanup with recorder completion so the final sample cannot race the process-group/descendant check.
- **Reason:** D-188's best-effort sampler could silently discard process-table or persistence errors and then treat an incomplete descendant set as complete. A durable failure marker lets recovery distinguish a successful empty snapshot from failed observation.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** a Darwin-only regression verifies the capture-error marker survives a later successful empty snapshot and prevents cleanup health from passing. The full Cloud race/vet/build/Darwin-cross-build suite and an additional FreeBSD/arm64 cross-build passed. Darwin tests were compiled but not run on this Linux executor.
- **Boundary:** the 250 ms sampling gap before durable capture remains; a recorded error deliberately blocks that run and can require investigation. Native macOS process/QMP behavior and guest boot remain unverified. Apple image-use authorization remains undetermined and separate.

## D-190 · Keep startup runs unfinished when QEMU cleanup is unverified

- **Date:** 2026-12-13
- **Status:** QEMU startup errors now verify the owned process group and recorded descendants before the daemon finalizes the run; uncertain cleanup leaves the journal unfinished.
- **Decision:** after a QMP connection, control-log, or early-process-exit failure, terminate the owned QEMU process and wait for the descendant recorder's final snapshot. Verify that the process group and recorded descendant instances have exited. Return `ErrQEMUStartupCleanupUnverified` when the check fails. If QEMU identity persistence itself fails, also return that sentinel because descendants cannot be attributed. `RunDaemon` must not finalize the journal on this error, so startup recovery blocks admission until cleanup is proven.
- **Reason:** startup failure handling previously stopped the QEMU leader/group and immediately finalized an infrastructure, timeout, or cancellation result. A child in another process group could remain alive after the journal was marked complete.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** race-instrumented regressions launch a helper that creates a live child in a separate process group and intentionally leaves the configured QMP socket unavailable. `supervisor.Start` reports unverified cleanup, and `RunDaemon` leaves the journal in `PREPARING/in_progress`. `scripts/run-full-suite-cloud.sh` passed the full race suite, `go vet ./...`, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation. Exact output and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-startup-cleanup-unverified-2026-12-13-01.md` and `.log`.
- **Boundary:** the live-descendant integration ran on Linux; the Darwin tests were compile-only on this executor. The 250 ms sampling gap before a Darwin child is durably recorded remains. No macOS guest boot or Apple service request occurred; Apple image-use authorization remains undetermined and separate.

## D-191 · Track new Darwin descendants after QEMU exits

- **Date:** 2026-12-13
- **Status:** Darwin cleanup and recovery now rescan the live descendants already recorded for a run and persist any new child processes they create after the QEMU root exits.
- **Decision:** once the QEMU process is gone, use each recorded descendant PID/start-time pair as a verified process-tree root. During the bounded process-group/descendant wait, rescan those trees every 100 ms and durably merge newly observed descendants. The recorder takes the same descendant-root snapshot before its final capture completes. Keep the existing fail-closed record-error behavior and do not signal these processes.
- **Reason:** D-188/D-189 captured descendants while QEMU was active and performed one final sample at exit, but cleanup checked only the saved identities. A surviving detached process could create another process after that sample and outlive a run that had been finalized.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** a Darwin integration fixture now makes the detached child create a separate-process-group grandchild after its QEMU parent exits; recovery must record the grandchild and keep the journal unfinished while either process remains. `scripts/run-full-suite-cloud.sh` exited 0: Linux race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation passed. The Darwin integration compiled but was not executed on this Linux host. Exact output and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-darwin-post-exit-descendant-capture-2026-12-13-01.md` and `.log`.
- **Boundary:** the 100 ms post-exit scan still has a race if a recorded process forks and exits between samples. The 250 ms sampling gap before a descendant is first durably captured while QEMU is active also remains. Native Darwin process-table behavior and the new integration need Apple Silicon execution. No macOS guest boot or Apple service request occurred; Apple image-use authorization remains undetermined and separate.

## D-192 · Sample Darwin QEMU descendants every 100 ms

- **Date:** 2026-12-13
- **Status:** the Darwin descendant recorder now samples the process tree every 100 ms both while QEMU is active and during post-exit cleanup.
- **Decision:** use one 100 ms capture interval for the active recorder and the bounded post-exit rescan. Persist the same monotonic PID/start-time identities and retain the existing fail-closed behavior on scan or record errors.
- **Reason:** the prior 250 ms active interval left a wider period in which a detached child could be reparented before its first durable capture. The post-exit pass already used 100 ms; matching the active pass narrows this observation window without changing cleanup ownership or signalling policy.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** `scripts/run-full-suite-cloud.sh` exited 0 with Go 1.26.5. Its Linux race suite, `go vet ./...`, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation all passed. A second `go test -race -count=1 ./...` run bypassed test caching and passed every package; the supervisor package completed in 90.974 seconds.
- **Boundary:** sampling still cannot guarantee capture of a short-lived process that forks and exits entirely between samples. Darwin runtime behavior remains unverified until the local Apple Silicon probe runs. No macOS guest boot or Apple service request occurred; Apple image-use authorization remains undetermined and separate.


## D-193 · Use a content-independent QCOW2 restore preflight

- **Date:** 2026-12-13
- **Status:** QCOW2 restore now uses a fixed lower-bound preflight while retaining the live 1 GiB free-space floor monitor.
- **Decision:** keep the existing APFS allocation plus copied-image estimate for RAW output. For QCOW2, use only `space_needed(0, 0)` because compression is data-dependent and cannot be estimated from the uncompressed inputs. Add the same retained-space floor to both formats; keep the existing allocation/free-space monitor and output cleanup if a bounded write crosses that floor. Emit a restore note explaining the QCOW2 lower bound.
- **Reason:** the previous estimate required about 23.0 GB for QCOW2 even though it writes compressed output. That prevented an attempt on a filesystem where the compressed result might fit. A fixed lower bound allows the restore to start without claiming the unknown compression ratio fits; runtime monitoring remains the guard against consuming the retained space.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001/MV-007; T02.
- **Verification:** the Rust regression confirms RAW keeps its previous estimate, QCOW2 reserves the 2,214,592,512-byte fixed overhead plus 1,073,741,824-byte retained floor, and only QCOW2 is admitted at that constrained capacity. The pinned Linux validation script exited 0: seven patch digests were checked/applied, `cargo fmt --check` passed, all 148 restore library tests passed (two live Apple-service tests ignored), three synthetic pinned-QEMU QCOW2/EACS integrations passed, and both crates passed all-target checks. `bash -n` passed for the Linux and macOS validation scripts. A live QCOW2 range-backed probe had 3,468,087,296 bytes free against the 3,288,334,336-byte lower bound, identified macOS 14.6.1 (23G93), and reached TSS. Without an explicit extra CA, the D-193 live CLI failed after four attempts with TLS `UnknownIssuer`. D-194 then used the installed environment proxy CA through `MACEMU_TSS_EXTRA_CA_FILE`; TLS verified to the proxy, but four TSS attempts returned HTTP 503 before an Apple response. Neither probe produced a ticket or restore output. Exact commands, outputs, and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-qcow2-adaptive-space-preflight-2026-12-13-01.md` and `.log`.
- **Boundary:** no full IPSW body, ticket, restore output, compressed-size measurement, tuple, or macOS guest was produced. The lower bound does not predict whether the compressed output will fit; live monitoring may stop and discard it if free space falls below the retained floor. D-194's explicitly trusted proxy run also received HTTP 503 before an Apple application response; D-193's default-trust run ended earlier with `UnknownIssuer`. TSS reachability and Cloud storage remain separate from implementation. Apple image-use authorization remains undetermined and is not treated as a technical conclusion.


## D-194 · Recheck Cloud TSS through the explicit proxy CA

- **Date:** 2026-12-13
- **Status:** the current Cloud proxy TLS path is verifiable when its installed CA is explicitly added to the restore client's TSS roots; the proxy still cannot connect upstream to Apple's TSS.
- **Decision:** keep the restore client's default Apple-root-only trust. For the diagnostic only, set `MACEMU_TSS_EXTRA_CA_FILE=/usr/local/share/ca-certificates/environment-proxy-ca.crt`; this adds the installed proxy CA while preserving certificate and hostname checks. Do not treat a proxy response as an Apple application response.
- **Reason:** D-193's default trust returned TLS `UnknownIssuer`, which did not distinguish certificate configuration from upstream reachability. A pinned, explicit CA check separates those layers and tests whether the proxy can deliver a TSS request.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001; T02.
- **Verification:** `curl --cacert` with the installed CA returned HTTP 503 and TLS verify result 0. The range-backed QCOW2 CLI passed the lower-bound preflight, identified macOS 14.6.1 (23G93), and made four TSS attempts with the same HTTP 503 `upstream connect error or disconnect/reset before headers. reset reason: remote connection failure`. A no-proxy direct check timed out during DNS resolution after five seconds (HTTP 000). No full IPSW body, ticket, output file, or QEMU process was produced. Full output and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/m0-tss-proxy-ca-recheck-2026-12-13-01.md` and `.log`.
- **Boundary:** this is a Cloud proxy and DNS observation, not an Apple TSS application response. It does not qualify a signed restore ticket, a restore output, or macOS boot. Apple image-use authorization remains undetermined and separate.


## D-195 · Prepare a local Apple Silicon live restore runner

- **Date:** 2026-12-13
- **Status:** a local Darwin/arm64 script now rebuilds the pinned ranged restore CLI and can run the QCOW2 restore with an explicitly selected empty output directory.
- **Decision:** build from the exact `reims-vgpu` source archive and verify/apply all seven patch digests, then invoke `reims-restore restore` with the pinned macOS 14.6.1 URL, length, and strong ETag so the IPSW is read through conditional ranges. Default to QCOW2; allow RAW explicitly. Require an absolute, non-symlink, empty output path, check the format-specific lower-bound free space after the temporary build tree is removed, and keep the restore's live allocation monitor. Require QEMU 11.1.50 `qemu-img` and `qemu-nbd` for QCOW2; print their platform-specific hashes.
- **Reason:** the Cloud proxy verifies only when explicitly trusted and still returns HTTP 503 before Apple responds. Preparing the live restore command for a direct Apple-trusted Apple Silicon network allows that environment to exercise the production restore path without storing the full IPSW.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001; T02.
- **Verification:** `bash -n scripts/run-live-restore-macos.sh` passed. Invoking it on Cloud Linux exited 2 at the Darwin/arm64 guard, before toolchain installation, source download, or output creation. The seven-patch Linux validation chain and release CLI were separately verified in D-193. The script, its digest, guard output, and qualification notes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-apple-silicon-live-restore-runner-2026-12-13-01.md` and `.log`.
- **Boundary:** this Cloud host cannot execute the Darwin/arm64 script. The new runner does not perform EACS, Setup Assistant, VM boot, or output-tuple qualification. It checks local QEMU version and records binary hashes, but host-specific QEMU binary provenance must still be matched to the pinned source build. Apple image-use authorization remains undetermined and separate from these technical checks.


## D-196 · Build pinned QEMU tools for local restore

- **Date:** 2026-12-13
- **Status:** the local restore path now has a source-pinned QEMU tool builder and verifies its manifest before QCOW2 restore.
- **Decision:** build only `qemu-img` and `qemu-nbd` from the exact QEMU archive pinned in `sources.lock.json`; enable zstd, smoke-check a zstd QCOW2 create/check and an NBD write/flush/read round trip over a Unix socket, and record the archive and binary hashes in a manifest. Require the live restore runner to verify the manifest's source repository, commit, URL, archive hash/length, Darwin/arm64 host, QEMU version, and current binary hashes against the lock before use.
- **Reason:** D-195 checked only the reported QEMU version and printed local binary hashes, so the restore runner could not verify that its tools came from the pinned source.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001; T02.
- **Verification:** `bash -n` passed for the builder and live restore runner. Both scripts exited 2 on Cloud Linux at the Darwin/arm64 guard before download or output creation. The builder's NBD smoke fixture passed a zstd QCOW2 write/flush/read round trip against the already-built pinned Linux QEMU 11.1.50 tools, and `qemu-img check` reported no errors. A Cloud-side configure experiment with the builder's QEMU target, tools, and zstd options reached Meson dependency checks and stopped because `glib-2.0` development files are absent; no new QEMU binary was built. The builder now checks for Homebrew `glib`, `zstd`, and `pkg-config`, plus Ninja, Python 3, Xcode Command Line Tools, and native arm64 executable slices. Exact hashes, outputs, and boundaries are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-pinned-macos-qemu-tools-2026-12-13-01.md` and `.log`.
- **Boundary:** the builder and live restore runner have not run on Darwin/arm64; a local toolchain build, NBD socket smoke, TSS response, restore output, EACS completion, tuple, and guest boot remain outstanding. Apple image-use authorization remains undetermined and separate from technical implementation.


## D-197 · Discover and verify backend profiles

- **Date:** 2026-12-13
- **Status:** `macemu backend profile list` now discovers candidate backend profiles without presenting invalid files as usable.
- **Decision:** scan only direct `.json` children of an absolute private non-symlink directory, sort results by filename, and run the existing full profile and referenced-artifact verification for each regular private file. Return a filename, backend ID, profile digest, and `verified` status for valid entries; retain unsafe or invalid candidates with a stable reason code. Do not emit absolute profile paths or raw verification details. Return an explicit empty array when no profiles are present.
- **Reason:** the backend create and verify commands required users to already know profile filenames and validate them one at a time, leaving the documented backend-profile discovery gap.
- **Affected contracts:** SPEC §§7, 8, 11, 16; MV-006.
- **Verification:** focused `go test ./cmd/macemu -run BackendProfile -count=1` passed. Coverage includes sorted output, valid profile and artifact verification, malformed and symlink entries, private-directory and directory-symlink rejection, empty lists, argument validation, and omission of absolute paths. The complete `scripts/run-full-suite-cloud.sh` exited 0 with Go 1.26.5: repository race tests, `go vet`, Linux build, Darwin/arm64 cross-build, and Darwin supervisor-test compilation all passed. Evidence and source hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-backend-profile-discovery-2026-12-13-01.md` and `.log`.
- **Boundary:** listing verifies current files and referenced artifact digests only; it does not attest source provenance, qualify a guest backend, boot macOS, or decide Apple image-use status.


## D-198 · Prepare the native Apple Silicon VMapple backend path

- **Date:** 2026-12-13
- **Status:** a repeatable Darwin/arm64 builder is prepared for the pinned QEMU/Ambrosia sources and native QEMU probes.
- **Decision:** fetch and verify the locked QEMU and Ambrosia archives, apply the pinned QEMU clean-shutdown patch, require the locked Rust compiler commit and target, and build TCG-only `aarch64-softmmu` plus the matching firmware. Record native tool and artifact hashes in a private build manifest. Run the pinned Alpine guest poweroff/flush test, then run the VMapple QCOW2 overlay test on Darwin/arm64 using the just-built binary hashes before creating and verifying the backend profile.
- **Reason:** the Linux backend build was reproduced, but the repository had no native Apple Silicon backend build path. That left local QEMU/disk compatibility unavailable even though the Cloud executor cannot run macOS binaries.
- **Affected contracts:** SPEC §§7, 8, 18, 19, 21, 22; MV-001, MV-002, MV-004; T01, T17.
- **Verification:** the new script passes `bash -n` and its Linux invocation exits 2 at the Darwin/arm64 guard before creating output or downloading sources. `go test -race -count=1 ./internal/vmapple` passes, and the package test binary cross-compiles for Darwin/arm64. Native source builds, Alpine guest poweroff, local QEMU VMapple prelaunch, and profile creation remain unexecuted in this Linux Cloud environment. Exact script/test hashes and logs are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-native-vmapple-backend-builder-2026-12-13-01.md` and `.log`.
- **Boundary:** these checks prepare a local Apple Silicon backend and synthetic `-S` prelaunch path; they do not obtain an Apple restore ticket, create or qualify a macOS tuple, boot macOS, verify guest SSH, or assess image-use authorization. Apple image-use status remains undetermined and separate.


## D-199 · Connect restore-output import to the image CLI

- **Date:** 2026-12-13
- **Status:** `macemu image import-restore` now creates a private, create-only tuple from the pinned restore adapter's output directory.
- **Decision:** expose the existing raw/QCOW2 detection, bounded root copy, original and normalized aux handling, machine-identifier parsing, file hashing, and unverified manifest publication through a versioned JSON CLI. Require an explicit maximum image-allocation bound and retained-free-space margin, check both before import, and monitor allocated bytes until the image is durable. Make source URI, review reference, guest build, and consume-mode options explicit; keep the review reference as metadata only and leave `source.digest` null absent a verified digest-to-output link. Return only the image ID, private output paths, status, guest metadata, root format, and storage estimate so ECID is not copied to stdout.
- **Reason:** restore output could be produced and the importer library was complete, but there was no command that connected it to the private image store and `vm start` workflow. A CLI with a mandatory storage bound provides an actionable local path without claiming source or guest qualification.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001, MV-003; T02.
- **Verification:** focused `go test -race -count=1 ./cmd/macemu` passed, including a synthetic end-to-end restore-output import, unverified manifest checks, retained-space and allocation-bound handling, create-only metadata flow, and consume-mode behavior. Full Cloud validation, `go vet`, Linux build, and Darwin/arm64 cross-build are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv003-restore-image-import-cli-2026-12-13-01.md` and `.log`.
- **Boundary:** the end-to-end fixture is synthetic and does not use an Apple IPSW, real reims-restore output, signed ticket, or macOS guest. No source digest-to-output relationship or qualified tuple is asserted. TSS proxy HTTP 503 and Cloud restore-space limits remain separate M0 technical blockers. Apple image-use status remains undetermined and does not gate this implementation.


## D-200 · Avoid double-reserving consumed restore files

- **Date:** 2026-12-13
- **Status:** same-filesystem consume imports no longer charge moved root and original aux blocks as newly allocated image data.
- **Decision:** when a successful rename transfers a restore root or original aux into the new tuple, exclude that file's pre-existing blocks from the import allocation monitor. Continue counting copied root/aux files, normalized aux output, metadata, and manifest. If import cleanup runs, clear the exclusions before measuring the remaining tuple so a failed rollback cannot release space for a file that remains in the image store.
- **Reason:** the D-199 CLI reserved its maximum allocation bound against free bytes, but its monitor also charged same-filesystem moved root/AUX data as if the import had allocated it again. That made the space check unnecessarily reject the disk-saving consume path after a restore already occupied the filesystem.
- **Affected contracts:** SPEC §§5.3, 6; MV-001, MV-003; T02.
- **Verification:** focused race tests passed for `internal/imagemanifest` and `cmd/macemu`. The consume importer now passes with a 40 MiB cap for a 32 MiB normalized aux output and manifest, while the CLI end-to-end consume test uses the same cap; copy-mode overflow and cleanup tests remain passing. Full Cloud race, vet, Linux build, Darwin/arm64 cross-build, and test-binary compilation will be recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv003-consume-allocation-accounting-2026-12-13-01.md` and `.log`.
- **Boundary:** the tests use synthetic restore files and the temporary filesystem; they do not measure an actual Apple restore or Mac filesystem allocation. The explicit bound and retained margin still need values appropriate for the actual output and destination filesystem. Apple image-use status remains undetermined and separate.


## D-201 · Automate local restore and image import

- **Date:** 2026-12-13
- **Status:** one Apple Silicon script now chains the pinned range-backed restore into the private image importer.
- **Decision:** require explicit restore-output, image-store, and image-ID paths; require the QEMU-tools path for QCOW2; validate private directories, path separation, same-filesystem placement, storage byte bounds, and Go version before the restore starts. Create missing owner-only output directories, build pinned QEMU tools when the QCOW2 tools path is new, invoke the existing restore runner, and only after success invoke `macemu image import-restore --consume` with the pinned IPSW URL metadata. Keep the allocation cap and retained margin configurable and retain failed output for investigation.
- **Reason:** the restore runner and image importer were separately executable on Apple Silicon but required manual handoff. A single runner makes the tested range restore, private file move, normalization, and manifest publication a repeatable local workflow.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001, MV-003; T02.
- **Verification:** `bash -n` passed; all embedded Python blocks compile; Cloud Linux invocation exits 2 at the Darwin/arm64 guard before changing directories, building tools, or network access. Full Cloud Go race/vet/build validation and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-local-restore-import-workflow-2026-12-13-01.md` and `.log`.
- **Boundary:** this Linux Cloud run did not execute the Darwin script, build QEMU tools, download IPSW ranges, request TSS, restore an image, or boot a guest. The script prepares automation only. The resulting image remains unverified until qualification succeeds; Apple image-use status remains undetermined and separate.


## D-202 · Separate Cloud DNS and direct TSS egress checks

- **Date:** 2026-12-13
- **Status:** bypassing Cloud DNS does not establish direct TCP connectivity to Apple TSS from this executor.
- **Decision:** distinguish direct DNS resolution, direct TCP/TLS, and the proxy-mediated TSS application route. HTTPS DNS returned `17.137.162.1` for `gs.apple.com`; a proxy-bypassed HEAD with `curl --resolve` failed immediately with exit 7 and HTTP status 000. D-194's explicitly trusted proxy route still returned HTTP 503 before Apple. Do not repeat these paths without a changed network route or provider condition.
- **Reason:** D-194's direct attempt stopped during DNS resolution. Resolving the Apple endpoint through HTTPS DNS and pinning the address tested whether DNS alone caused that result; direct TCP remained unavailable.
- **Affected contracts:** SPEC §§5.3, 6, 14; MV-001; T02.
- **Verification:** one HTTPS DNS query returned HTTP 200 and A record `17.137.162.1`. The direct TLS HEAD probe used a 10-second connect and 15-second total timeout, returned curl exit 7, and sent no TSS request body. Exact output and hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-tss-direct-egress-dns-bypass-2026-12-13-01.md` and `.log`.
- **Boundary:** no direct TLS session, Apple HTTP response, TSS application response, ticket, IPSW body, restore output, tuple, or guest was produced. This does not establish the cause or duration of direct egress failure. Apple image-use authorization remains undetermined and separate.


## D-203 · Preserve import capacity through live restore

- **Date:** 2026-12-13
- **Status:** the Apple Silicon restore-to-import runner now reserves the import allocation bound during restore while retaining the requested post-import free-space margin.
- **Decision:** extend the restore's existing 1 GiB retained-space floor by `MACEMU_RESTORE_EXTRA_RETAINED_FREE_BYTES`. The combined workflow sets this to the import allocation cap plus any requested retained margin above 1 GiB. Include the same extra reserve in standalone restore preflight and the live storage monitor, and reject malformed or overflowing values.
- **Reason:** the import CLI requires `max_image_data_bytes + retained_free_bytes` after restore. Restore previously preserved only its 1 GiB floor, so a successful restore could leave insufficient room for the following import even when the import cap and margin were valid.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001, MV-003; T02.
- **Verification:** `scripts/run-restore-validation-linux.sh` passed pinned patch checks, Rust formatting, 149 restore library tests (two live Apple-service tests ignored), all three pinned-QEMU synthetic integrations, and all-target checks for `reims-restore` and `reims-ctl`. Script checks passed Bash syntax, all embedded Python compilation, the default and custom reserve formulas, and malformed/overflow rejection. `scripts/run-full-suite-cloud.sh` exited 0 with Go 1.26.5, including race tests, vet, Linux build, and Darwin/arm64 cross-build/test compilation. Exact logs and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-restore-import-space-handoff-2026-12-13-01.md` and `.log`.
- **Boundary:** a correct reserve does not provide writable capacity or Apple TSS access. No IPSW body, ticket, restore output, imported tuple, or guest boot is produced by Cloud validation. Apple image-use status remains undetermined and separate.


## D-204 · Recheck current restore filesystem capacity

- **Date:** 2026-12-13
- **Status:** no single writable filesystem currently meets the restore runner's conservative QCOW2 lower-bound preflight after D-203's import reserve.
- **Decision:** use free bytes available on the selected output filesystem for restore admission; do not add capacity figures from separate mounts because restore output and its importer store share one filesystem. Record the current mount shortfall and keep the restore attempt gated until a suitable filesystem is available.
- **Reason:** D-182's capacity snapshot predates the latest environment state and D-203's additional import handoff reserve. A fresh measurement determines whether the updated local workflow can pass its first storage gate.
- **Affected contracts:** SPEC §§5.3, 6, 14, 18; MV-001/MV-003; T02.
- **Verification:** `df -Pk` reported 3,015,675,904 bytes available on the overlay and 2,512,723,968 bytes on `/dev/shm`. With the default 64 MiB import reserve, the local QCOW2 lower-bound check is 3,355,443,200 bytes and the RAW check is 23,105,859,402 bytes. Neither mount meets even the QCOW2 lower bound. The Cloud environment status exposes networking, repository, and environment-variable configuration; its change tool has no disk-size setting. Details and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-current-restore-capacity-2026-12-13-01.md` and `.log`.
- **Boundary:** this is a capacity snapshot, not an IPSW restore or storage resize. It does not diagnose Apple TSS reachability; the two constraints remain separate. Apple image-use status remains undetermined.


## D-205 · Test the adjusted restore storage floor

- **Date:** 2026-12-13
- **Status:** the restore storage monitor now has a synthetic regression proving that an adjusted retained-space floor is emitted and enforced.
- **Decision:** factor the progress monitor's floor-dependent reporting into a testable helper and verify both its `Event::Storage` value and its below-floor error at the exact one-byte boundary.
- **Reason:** D-203 tested the checked reserve arithmetic and the default monitoring floor, but did not exercise a larger runtime floor through event reporting and abort logic.
- **Affected contracts:** SPEC §§5.3, 14, 18; MV-001; T02.
- **Verification:** the pinned Linux restore chain exited 0. Rust formatting passed; 150 restore library tests passed, 2 live Apple-service tests were ignored; all three pinned-QEMU synthetic integrations and both crates' all-target checks passed. Restore/probe script syntax and current patch-digest pins passed. Exact output and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-adjusted-restore-storage-floor-2026-12-13-01.md` and `.log`.
- **Boundary:** synthetic Linux monitoring only. No Apple TSS response or ticket, IPSW body, restore output, tuple, native Apple Silicon run, or guest boot was produced. Apple image-use status remains undetermined and separate.

## D-206 · Revalidate the complete Linux Go suite

- **Date:** 2026-12-13
- **Status:** the current MacEmu checkout passes the full Cloud Go verification script and a fresh uncached race-test run.
- **Decision:** use the repository-pinned Go 1.26.5 binary from `/dev/shm/macemu-go1.26.5/bin` for validation. The system `/usr/bin/go` is an unrelated Go board-game application in this Cloud image and must not be used as the Go language toolchain.
- **Reason:** the current Cloud environment does not place the pinned Go compiler on `PATH`; a direct script invocation failed at `go version` before running any test. Re-selecting the already verified toolchain allows the full host-side checks to run without changing the environment or installing a new toolchain.
- **Affected contracts:** SPEC §§14, 18; MV-006/MV-008; T19.
- **Verification:** `scripts/run-full-suite-cloud.sh` exited 0 with Go 1.26.5, passing the full race suite, `go vet ./...`, Linux build, Darwin/arm64 cross-build, and Darwin/arm64 supervisor test-binary compilation. A separate `go test -race -count=1 -timeout=180s ./...` bypassed test-result caching and passed every package; `internal/supervisor` completed in 89.956 seconds. Exact output, toolchain archive digest, and source hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-full-suite-recheck-2026-12-13-01.md`, `.log`, and `../macemu-private/evidence/mv006-full-race-fresh-2026-12-13-01.log`.
- **Boundary:** Linux host validation only. Darwin tests were cross-compiled but not executed; no Apple service request, restore, macOS guest, or guest boot occurred. Apple image-use status remains undetermined and separate.

## D-207 · Select the pinned Go toolchain in Cloud validation

- **Date:** 2026-12-13
- **Status:** the Cloud validation script now automatically selects the cached Go 1.26.5 compiler when the system `go` command has another version or meaning.
- **Decision:** honor `MACEMU_GO_BIN` when supplied. Otherwise use `go` from `PATH` if its version is exactly 1.26.5; if not, check `${MACEMU_CLOUD_TMP:-/dev/shm}/macemu-go1.26.5/bin/go`. Put the selected compiler's directory first on `PATH` so every script build command uses that toolchain.
- **Reason:** `/usr/bin/go` resolves to an unrelated board-game executable on the current Cloud image, while the pinned compiler is already cached in the validation scratch directory. A direct run failed before tests; manually editing `PATH` worked but was not repeatable from the script itself.
- **Affected contracts:** SPEC §§14, 18; MV-006/MV-008; T19.
- **Verification:** `bash -n scripts/run-full-suite-cloud.sh` passed. Running `scripts/run-full-suite-cloud.sh` with the environment's default `PATH` automatically selected Go 1.26.5 and exited 0 after the race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation. The package tests used Go's cache; D-206 records the fresh uncached race run. Exact output and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-go-toolchain-selection-2026-12-13-01.md` and `.log`.
- **Boundary:** validation tooling only. No native Darwin test, Apple service request, restore, or guest boot occurred. Apple image-use status remains undetermined and separate.

## D-208 · Resolve Go toolchain symlinks before updating PATH

- **Date:** 2026-12-13
- **Status:** the Cloud suite script now resolves an explicitly selected Go executable to its actual file before prepending its directory to `PATH`.
- **Decision:** permit an executable Go symlink after its reported version passes the 1.26.5 check, resolve it with `readlink -f`, then use the resolved binary and directory for all remaining commands.
- **Reason:** testing `MACEMU_GO_BIN` through a symlink exposed that the script prepended the symlink's directory. In the current environment that directory contains the unrelated board-game command named `go`, so the test step failed despite the selected binary being correct.
- **Affected contracts:** SPEC §§14, 18; MV-006/MV-008; T19.
- **Verification:** `bash -n scripts/run-full-suite-cloud.sh` passed. With `MACEMU_GO_BIN=/dev/shm/macemu-go1.26.5-link` pointing to the pinned Go binary, `scripts/run-full-suite-cloud.sh` resolved the target and exited 0 after the race suite, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation. The package tests used Go's cache; D-206 records the fresh uncached race run. The initial symlink invocation and corrected run are retained in private logs `../macemu-private/evidence/mv006-go-toolchain-symlink-2026-12-13-01.log` and `-02.log`.
- **Boundary:** validation tooling only. No native Darwin test, Apple service request, restore, or guest boot occurred. Apple image-use status remains undetermined and separate.

## D-209 · Classify run-evidence availability

- **Date:** 2026-12-13
- **Status:** `macemu vm status/resume/stop --run RUN_ID --json` now returns stable error codes for unavailable run roots and missing run records, and can answer status/stop from a verified finalized journal when the daemon config is missing.
- **Decision:** preserve the requested run ID in prerequisite responses and report distinct `error_code` values for unconfigured/invalid/unavailable roots, invalid or missing run directories, and a missing daemon config. When the configured root is absent, state that the observation does not establish whether the Cloud workspace was lost. If the daemon config is missing but the journal is finalized and valid, allow `status` and idempotent `stop` to return that result; do not claim the process is running or reconstruct a control connection. For an unfinished journal, return its recorded state with `RUN_CONFIG_MISSING` and leave process status unknown.
- **Reason:** after executor restart, a caller needs to distinguish an accessible workspace with preserved run evidence from a missing path or individual run record. Treating all lookup failures as a generic file error makes the visible state ambiguous; an absent path alone cannot prove that the provider destroyed the workspace. A finalized durable journal can still answer a read-only status query without daemon configuration.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** focused CLI tests cover an unset root, insecure root, absent configured root, absent run directory beneath an accessible root, missing daemon config with both unfinished and finalized journals, and unsafe run IDs. `go test -race -count=1 ./cmd/macemu` and `scripts/run-full-suite-cloud.sh` passed with Go 1.26.5; the full script includes race tests, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation. The full script used cached package test results; D-206 records a fresh uncached full race run. Evidence and source hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-run-evidence-availability-2026-12-13-01.md` and `.log`.
- **Boundary:** this reports only filesystem observations available to the current process. It does not identify a Cloud workspace across reconnects, prove missing paths mean data loss, or establish process survival across executor restart. No macOS guest or Apple service was used; Apple image-use status remains undetermined and separate.

## D-210 · Preserve artifact access from finalized journals

- **Date:** 2026-12-13
- **Status:** artifact export can produce its allowlisted archive from a finalized journal even when the run's daemon config is missing; artifact and GC lookup report stable root/run errors.
- **Decision:** share private run-root validation across run, artifact, and GC commands. When `daemon.json` is missing, artifact export reads the run-scoped journal and exports only when the run is finalized with a verified result. It returns `RUN_CONFIG_MISSING` with recorded state for unfinished or unavailable journals and never claims the QEMU process is alive. GC reports root availability consistently and uses `RUN_NOT_MANAGED` for a selected ID that has no managed entry.
- **Reason:** a missing control config should not hide a complete result and its logs when the private run directory and committed journal remain. Separately, workspace-root errors should be distinguishable from a missing managed run without changing the dry-run-first deletion rules.
- **Affected contracts:** SPEC §§13.4, 14.2–14.3; MV-006, MV-007; T19.
- **Verification:** race-instrumented CLI tests cover artifact export from a finalized journal after removing `daemon.json`, stable unconfigured/absent-root codes for artifact export and GC, and the existing explicit GC deletion path. `go test -race -count=1 ./cmd/macemu` and `scripts/run-full-suite-cloud.sh` passed with Go 1.26.5; the full script includes race tests, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation. Evidence and source hashes are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-artifact-recovery-without-config-2026-12-13-01.md` and `.log`.
- **Boundary:** the tests use synthetic private run directories and journals. They do not establish Cloud workspace persistence, QEMU survival across executor restart, native Darwin behavior, or actual macOS execution. Apple image-use status remains undetermined and separate.

## D-211 · Collect finalized journal-only runs

- **Date:** 2026-12-14
- **Status:** GC now recognizes private run directories without `daemon.json`; complete finalized journals can be inspected in dry-run and explicitly deleted when unreferenced.
- **Decision:** for each private run directory, validate `daemon.json` and collect its encoded paths when present. If it is absent, still read and validate the run-scoped journal. Classify only `FINISHED` journals with complete, hash-matched results as eligible. Keep missing, malformed, and unfinished journals ineligible. Hold the shared run-root lock and compare eligible targets against every other available managed daemon config before permitting explicit single-run deletion.
- **Reason:** the SPEC makes a committed finalized journal, lock state, and managed-config references the GC acceptance criteria. Requiring a daemon config excluded completed evidence that remains valid and exportable after config loss.
- **Affected contracts:** SPEC §§14.2–14.3, 18; MV-006/MV-007; T19.
- **Verification:** race tests cover dry-run visibility and explicit deletion of a finalized journal-only run, refusal to delete an unfinished journal-only run, and preservation of a journal-only run referenced by another managed config. The CLI regression exercises dry-run and selected deletion after removing the config. `go test -race -count=1 ./internal/supervisor ./cmd/macemu` passed; `scripts/run-full-suite-cloud.sh` also passed the race suite (supervisor uncached, 88.052s), vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation. Evidence and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-journal-only-garbage-collection-2026-12-14-01.md` and `.log`.
- **Boundary:** tests use synthetic private run directories and journals. They do not establish Cloud workspace persistence, executor restart survival, native Darwin behavior, or macOS execution. Apple image-use status remains undetermined and separate.

## D-212 · Recover unfinished runs without daemon configuration

- **Date:** 2026-12-14
- **Status:** startup recovery can finalize an unfinished run whose `daemon.json` is absent when its private QEMU identity record remains valid.
- **Decision:** derive only the QMP path from the bounded, private, strict-decoded `qemu-process.json`, require that path to remain inside its run directory, then reuse platform process-identity inspection and normal interruption recovery. Do not reconstruct the unrecorded control-socket path; leave it untouched and report cleanup as unverified. Missing, malformed, or mismatched QEMU identity keeps the journal unfinished and blocks admission. A present but unreadable daemon config still fails closed.
- **Reason:** `daemon.json` loss should not prevent verified cleanup of a QEMU process whose PID, process group, start time, executable, argument digest, boot identity, and QMP path are independently recorded. Recovery needs only the process binding and conservative default timeouts; inferring other daemon paths could remove unrelated resources.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** focused race tests prove an active identity-bound QEMU orphan is stopped through its recorded QMP path and finalized as `HOST_INTERRUPTED` without claiming guest shutdown, an unknown control socket is reported without cleanup, and a missing identity leaves the journal unchanged. The final Cloud suite passed with Go 1.26.5: repository race tests, vet, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation; the uncached supervisor package completed in 89.400 seconds. Exact logs and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-configless-run-recovery-2026-12-14-01.md` and `.log`.
- **Boundary:** the tests use a synthetic private run directory and a test process identity. Darwin behavior was cross-compiled but not executed natively. This does not prove Cloud executor/workspace survival, start macOS, process Apple services, or determine Apple image-use authorization.

## D-213 · Fail closed on untrusted recovery records

- **Date:** 2026-12-14
- **Status:** regression coverage now pins the fallback boundary for absent daemon configs and the Linux process-identity file trust checks.
- **Decision:** use configless QEMU recovery only when `daemon.json` is actually absent and a bounded, private, owner-matched identity record has strict JSON with a run-owned QMP path. A malformed or present-but-unreadable config must remain an error. Unknown, trailing, oversized, permissively readable, or symlinked identity records must not supply recovery paths.
- **Reason:** D-212 added recovery from independently persisted process identity. Negative tests ensure that damaged configuration or attacker-controlled file shapes cannot silently become valid recovery authority, while an unrecorded live control socket remains untouched.
- **Affected contracts:** SPEC §14.2; MV-006; T19.
- **Verification:** focused race tests pass for active orphan recovery with a live unknown control socket preserved, invalid daemon config leaving QEMU active and the journal unfinished, and rejection of unknown/trailing JSON, oversized or permissive files, symlinks, and out-of-run QMP paths. The complete Cloud suite is recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-untrusted-recovery-records-2026-12-14-01.md` and `.log`.
- **Boundary:** Linux synthetic fixtures only; no guest or Apple service ran, and Apple image-use status remains undetermined and separate.

## D-214 · Check cgroup delegation for Cloud orphan containment

- **Date:** 2026-12-14
- **Status:** cgroup v2 is mounted in the Cloud executor, but its root is not delegated to the current UID; per-run cgroup containment cannot be used in this instance.
- **Decision:** preserve the process-group and verified PID/start-time recovery paths. Treat cgroup containment as unavailable for this executor unless a future environment grants a writable delegated subtree. Do not generalize this permission result to other Linux hosts; Darwin uses a separate process API.
- **Reason:** D-175 leaves a gap if the supervisor exits before it durably records a newly adopted detached child. A per-run cgroup could provide kernel-maintained membership, but only if MacEmu can create a cgroup and attach QEMU to it.
- **Affected contracts:** SPEC §§14.2, 18; MV-006; T19.
- **Verification:** the executor runs as UID 1000; `/sys/fs/cgroup` is cgroup v2 with `cpuset`, `cpu`, `io`, `memory`, `hugetlb`, and `pids` controllers, but is root-owned mode 0755. The uniquely named child-cgroup creation attempt returned `Permission denied`; write checks for the mount root and `cgroup.procs` both failed. No cgroup file was changed and no process was moved or signaled. Exact output and evidence hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-cgroup-delegation-check-2026-12-14-01.md` and `.log`.
- **Boundary:** this rules out cgroup delegation only in the current Cloud instance. It does not establish executor-wide restart behavior, close the descendant sampling gap, prove other Linux hosts lack cgroup permissions, or determine Apple image-use authorization.

## D-215 · Contain Linux QEMU descendants in a PID namespace

- **Date:** 2026-12-14
- **Status:** new Linux run configurations select PID namespace containment, and supervisor start requires that the host support it; integration tests pass
- **Decision:** during run resolution, select `linux_pid_namespace` for new Linux QEMU configs. Before starting any QEMU process, the supervisor probes trusted util-linux `unshare` with an unprivileged user namespace, child PID namespace, and private proc mount, then launches through `unshare --user --map-root-user --pid --fork --kill-child=KILL --mount-proc`. Keep the QEMU identity record bound to the host-visible `unshare` process and its exact arguments. Set `SIGKILL` as that wrapper's parent-death signal so wrapper exit kills namespace init; Linux then terminates any remaining namespace descendants, including processes that called `setsid`. Fail the supervisor preflight if the namespace cannot be created instead of silently starting a less-contained Linux run. Darwin and legacy configs retain their existing process handling.
- **Reason:** D-214 established that this Cloud instance does not delegate cgroup v2. Linux user and PID namespaces are available here and provide kernel teardown for all processes in a run when namespace init exits, closing the sampled-descendant gap for newly resolved Linux runs without cgroup writes.
- **Affected contracts:** SPEC §§14.2, 18; MV-006; T19.
- **Verification:** pinned Go 1.26.5 full Cloud validation passed: race tests across all packages, `go vet`, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation. Focused tests prove the selected wrapper flags and death signal, kill a detached-session synthetic descendant when its supervisor dies, and exercise supervisor QMP startup and clean stop through the namespace. A runconfig regression confirms Linux resolution selects the mode; supervisor startup verifies the capability before creating QEMU logs or processes. Exact host/toolchain details, source hashes, commands, and output are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-pid-namespace-containment-2026-12-14-01.md` and `.log`.
- **Boundary:** Linux synthetic processes only; no macOS guest or Apple service ran. This addresses descendant containment for newly resolved Linux runs when user namespaces are permitted. It does not prove executor restart/workspace survival, native Darwin behavior, or complete T19 acceptance. Apple image-use authorization remains undetermined and separate.

## D-216 · Verify Linux namespace supervisor-death recovery

- **Date:** 2026-12-14
- **Status:** an integration test now carries PID-namespace supervisor death through durable interrupted-run recovery
- **Decision:** extend the namespace parent-death test to create a private `BOOTING` journal and inactive control socket before starting the supervisor fixture. After killing the supervisor, verify the unshare wrapper and its detached namespace descendant are gone, then run production `recoverExistingRun` and verify the journal finalizes as `HOST_INTERRUPTED` with explicit process-exit, guest-shutdown, process-cleanup, and stale-socket evidence.
- **Reason:** D-215 proved kernel cleanup of a detached descendant, while existing recovery tests covered journal finalization using other process fixtures. Joining those paths verifies that the newly selected containment mode composes with normal restart recovery and does not claim a clean guest shutdown.
- **Affected contracts:** SPEC §§14.2, 18; MV-006; T19.
- **Verification:** the focused race test `TestLinuxPIDNamespaceParentDeathRecoversInterruptedJournal` passed on this Cloud host. The full Cloud script also passed: all repository race tests, `go vet`, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation; the uncached supervisor race suite completed in 91.852 seconds. Evidence and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-pid-namespace-recovery-2026-12-14-02.md` and `.log`.
- **Boundary:** synthetic Linux process and journal fixtures only; no macOS guest or Apple service ran. This verifies same-host supervisor-death recovery when the PID namespace is available. It does not prove Cloud executor/workspace survival, native Darwin behavior, full T19 acceptance, or Apple image-use authorization.

## D-217 · Verify PID namespace recovery during supervisor startup

- **Date:** 2026-12-14
- **Status:** the namespace parent-death integration now exercises the same run-root scan and lock used by supervisor startup
- **Decision:** persist a fully validated daemon config with `linux_pid_namespace`, then recover the unfinished namespace run through `recoverRunRoot` while holding the active run-root lock. Verify that startup scanning newly finalizes the journal after supervisor death and reports the run as `HOST_INTERRUPTED` with guest shutdown unconfirmed and stale sockets removed.
- **Reason:** D-216 exercised the production per-run recovery function, but daemon startup first scans every managed run under the shared-root lock. Testing through that scan connects namespace cleanup to the actual admission-recovery path.
- **Affected contracts:** SPEC §§14.2, 18; MV-006; T19.
- **Verification:** the focused race test `TestLinuxPIDNamespaceParentDeathRecoversInterruptedJournal` passed using a persisted namespace-mode config and `recoverRunRoot`. The full Cloud suite passed with Go 1.26.5; all repository race tests, `go vet`, Linux build, Darwin/arm64 cross-build, and Darwin supervisor test-binary compilation passed; the supervisor package completed in 90.381 seconds. Evidence and hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv006-pid-namespace-startup-recovery-2026-12-14-03.md` and `.log`.
- **Boundary:** synthetic Linux process, config, and journal fixtures only; no macOS guest or Apple service ran. This verifies same-host startup scanning after supervisor death, not Cloud executor/workspace survival, native Darwin behavior, full T19 acceptance, or Apple image-use authorization.

## D-218 · Revalidate the pinned IPSW range source in the current Cloud environment

- **Date:** 2026-12-14
- **Status:** current Cloud networking serves the pinned IPSW metadata and the range-backed restore inspector identifies the expected build without saving the archive
- **Decision:** rerun the pinned HEAD and three conditional one-byte range checks, then run the patched `reims-restore inspect` with the exact content length and strong ETag. Keep the full IPSW out of local storage and do not treat the CDN's digest header as an independently recomputed hash.
- **Reason:** previously observed CDN range access needed revalidation in the current executor before interpreting the older TSS and storage results. The independent `inspect` run also confirms that the conditional range client can parse the restore manifest rather than merely issuing isolated one-byte requests.
- **Affected contracts:** SPEC §§4, 5, 18; MV-001; T02.
- **Verification:** the metadata script returned HTTP 200 for HEAD and HTTP 206 with the exact pinned Content-Range for offsets 0, 1 MiB, and the last byte; only three response-body bytes were read. The range-backed `inspect` command exited 0 and identified macOS 14.6.1 (23G93), its restore identities, and image members. Its pinned reader uses `Range` and `If-Match`, validates response ETag/length/Content-Range, and reads bounded blocks. Bash syntax passed. Commands and output are recorded in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-current-ipsw-range-inspection-2026-12-14-01.md` and `.log`.
- **Boundary:** this confirms current CDN metadata and range-backed manifest inspection only. The published SHA-256 was not recomputed; no TSS ticket, restore output, image tuple, or guest was produced. Current writable space is below the QCOW2 lower bound, and the prior explicit-CA TSS route returned upstream HTTP 503. Apple image-use status remains undetermined and separate.

## D-219 · Reject IPSW servers that ignore pinned ranges

- **Date:** 2026-12-14
- **Status:** the pinned range reader now has a regression test for servers that return HTTP 200 to a Range request.
- **Decision:** when a pinned IPSW source answers a range request with HTTP 200, fail the open operation and do not retry as an ordinary full-file download. Keep the content length and strong ETag preconditions on the request.
- **Reason:** the existing 206-path tests did not pin the failure behavior for a server or intermediary that ignores `Range`. Accepting or retrying such a response could cause a supposedly range-backed workflow to download and store the complete IPSW.
- **Affected contracts:** SPEC §§4, 5, 18; MV-001; T02.
- **Verification:** applied the updated range patch to the source archive pinned at commit `a096219de829868f33d649270a6c69d62907efa1`. `cargo +nightly-2026-11-03 fmt --check` and the focused `pinned_source_rejects_a_server_that_ignores_range` test passed. The local synthetic server asserts `Range: bytes=0-0` and `If-Match`, returns HTTP 200 with a small body, and records exactly one request; the client rejects the response. All three affected shell scripts pass `bash -n`; `git diff --check` passed. Logs and source hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-range-ignore-regression-2026-12-14-01.md` and `.log`.
- **Boundary:** this is a localhost synthetic HTTP regression, not a live Apple CDN failure test. It verifies that this client does not retry the rejected response as a full download; it does not validate an IPSW digest, contact TSS, create restore output, or boot macOS. Apple image-use status remains undetermined and separate.

## D-220 · Recenter P0 and native validation on Cloud execution

- **Date:** 2026-12-14
- **Status:** project acceptance and next work are explicitly Cloud-only; storage, image supply, and guest bootstrap remain open technical work.
- **Decision:** treat SPEC R-001 and R-005 as product requirements: image preparation, restore, first boot, account setup, SSH activation, toolchain installation, build, and execution must be achievable inside the Linux Cloud environment. No user-operated Mac, Apple Silicon device, external Mac server, or Mac CI may be a required step or acceptance gate. Prioritize M0→M2→M3. Apple Silicon-only scripts remain optional comparison material. M2 requires evidence collected from an actually running macOS guest in Cloud; cross-compilation, synthetic tests, and QEMU `prelaunch` are not substitutes.
- **Reason:** external-Mac wording in the work plan conflicted with the SPEC and displaced the actual target from Cloud-native macOS execution. The observed blockers call for implementation changes: acquire a usable image tuple despite the current TSS route; fit/stream restore output under the executor's per-filesystem limits; and provision an account plus SSH in a headless guest.
- **Affected contracts:** SPEC R-001, R-002, R-005; M0, M2, M3; MV-001, MV-004, MV-005.
- **Verification:** current executor observations were overlay free space 2,379,100,160 bytes and `/dev/shm` free space 2,114,203,648 bytes, both below the 3,288,334,336-byte QCOW2 lower bound. QEMU external-data-file direct I/O passed, but combining that layout with the restore `compress` NBD filter failed with `Operation not supported`. FUSE mount and tmpfs mount through an unprivileged user namespace failed with `Operation not permitted`. The Apple TSS route through the explicitly trusted proxy returned HTTP 503 before Apple; direct TSS TCP did not reach HTTP. A public pre-personalized Ventura OCI source was inspected as an alternate: its disk layers total 22,583,748,803 compressed bytes and its documented `apple-vm` machine is absent from the current QEMU build (which exposes `vmapple`). This is a candidate requiring a compatible backend and actual Cloud boot, not a qualified image path.
- **Boundary:** no image was restored, no new image body was downloaded, and no macOS guest was booted during this documentation/constraint review. The observations reject only the tested approaches in this Cloud instance; they do not prove that an application-level striped NBD writer, bounded remote read-through, a changed TSS route, or a different compatible pre-personalized source cannot work. Apple image-use authorization remains undetermined and separate.


## D-221 · Validate compressed QCOW2 on striped NBD backing

- **Date:** 2026-12-14
- **Status:** a userspace striped NBD storage component works with the pinned compressed-QCOW2 QEMU graph across the Cloud overlay and `/dev/shm`; restore and VM integration remain open.
- **Decision:** use private sparse shard files on distinct writable filesystems as one fixed-size block export served by an unprivileged Unix-socket NBD server. Place QCOW2 on that NBD-backed file device, with QEMU's existing `compress` filter above QCOW2. This is the candidate for integrating restore output and later guest access without FUSE or `/dev/nbd`.
- **Reason:** per-filesystem free space is below the restore lower bound, QEMU's external-data-file plus compress-filter combination returned `Operation not supported`, and the executor denies FUSE mounts. A different QEMU graph is needed to use combined Cloud capacity while retaining the tested compression path.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; MV-001, MV-003, MV-004; T02 and T07.
- **Verification:** added `internal/stripenbd` with private sparse shard create/reopen, round-robin striping, bounded fixed-newstyle NBD requests, `INFO`/`GO` negotiation, trim, flush, and a QEMU integration test. With roots on distinct `/tmp` and `/dev/shm` filesystems, QEMU 11.1.50 wrote, flushed, and read 512 KiB of random guest data through `driver=compress,file.driver=qcow2,file.file.driver=nbd`; both shard digests changed. Reassembling the 16 MiB prototype backing and running `qemu-img check -f qcow2` reported no errors. The focused package race suite and `go vet` passed; exact commands and source/evidence hashes are in `sources.lock.json` and private evidence `../macemu-private/evidence/mv001-striped-nbd-prototype-2026-12-14-01.md` and `.log`.
- **Boundary:** this validates only QEMU's compressed storage graph and its Cloud cross-filesystem backing with synthetic data. No Apple restore, tuple import, persistence across process restart, storage admission policy, QEMU VM disk lifecycle, or macOS guest boot is implemented by this unit. The next work must persist a versioned shard descriptor and use it consistently in restore, image import/qualification, and guest startup. Apple image-use status remains undetermined and separate.


## D-222 · Plan uneven cross-filesystem storage capacity

- **Date:** 2026-12-14
- **Status:** the Cloud storage prototype can plan a logical disk larger than either writable mount while targeting a 1 GiB aggregate free-space floor; restore integration and measured full-image allocation remain open.
- **Decision:** allow independent shard sizes. Stripe equal-width rounds across all shards, then map each shard's remainder into a sequential logical tail. Plan capacities across private roots on distinct filesystems, allocate fairly up to each mount's measured free space, and check the per-shard minimum-free target before writes. Reject duplicate paths, shared filesystem roots, non-private directories, and insufficient capacity.
- **Reason:** equal shards capped the logical disk at the smaller of `/tmp` and `/dev/shm`, leaving usable Cloud capacity unused. An uneven tail permits using all planned capacity without padding every shard to the largest one. A live planner can currently target the QCOW2 lower bound while keeping its requested retained-space floor.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; MV-001, MV-003, MV-004; T02 and T07.
- **Verification:** the Cloud measurement found 2,345,316,352 bytes free on the workspace overlay and 2,095,349,760 on `/dev/shm`. The plan assigned 1,683,462,144 bytes to each shard and retained 661,854,208 and 411,887,616 bytes, totaling 1,073,741,824 reserved. Total logical capacity was 3,366,924,288 bytes, 78,589,952 above the 3,288,334,336-byte QCOW2 lower bound. Pinned QEMU 11.1.50 wrote/read the uneven tail over NBD; the compressed QCOW2 graph, base NBD export, per-run QCOW2 overlay, and reassembled container check passed. `go test -race -count=1 -v ./internal/stripenbd`, `go vet ./internal/stripenbd`, and a Darwin/arm64 compile-only check passed.
- **Boundary:** this plan does not allocate physical reserve blocks and is subject to unrelated concurrent filesystem activity. The restore CLI is not wired to the NBD writer; actual restore allocation, image tuple, TSS ticket, import, guest lifecycle, and macOS boot remain unresolved. A 78,589,952-byte lower-bound margin does not establish that the full restore fits. No external Mac is a dependency, and no Apple image-use conclusion follows.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-cross-filesystem-capacity-planner-2026-12-14-01.md` and `.log`; hashes and tool identities are in `sources.lock.json`.


## D-223 · Persist and reopen striped disk layouts

- **Date:** 2026-12-14
- **Status:** the stripe component can reopen an uneven store from a private, versioned host-local descriptor; restore and image lifecycle integration remain open.
- **Decision:** persist the logical size, stripe width, and ordered absolute shard paths/sizes in a create-only version-1 JSON descriptor. Read only bounded private regular descriptors, reject symlink paths, duplicate keys, unknown fields, duplicate shards, and inconsistent sizes, then reopen the exact mapping.
- **Reason:** cross-filesystem capacity is useful across supervisor or restore process restarts only if the mapping survives and can be validated before reuse. A descriptor lets restore, import, and VM lifecycle work share one storage identity without storing image bytes in a manifest or loading the full disk into memory.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; MV-001, MV-003, MV-004; T02 and T07.
- **Verification:** uneven-store unit coverage saved and reopened a descriptor, checked readback of the complete logical disk, rejected duplicate JSON keys, symlinks, invalid versions, and duplicate shard paths, and verified create-only semantics. The pinned QEMU test wrote the descriptor, closed the store, reopened it from the descriptor, then passed uneven-tail I/O, compressed-QCOW2 I/O, NBD-base reads, QCOW2 overlay reads, and `qemu-img check`. Race tests, vet, Darwin/arm64 compile-only validation, and diff checks are recorded in private evidence.
- **Boundary:** the descriptor contains host-local absolute paths and is not a portable or signed image manifest. The restore writer and importer do not create/consume it, the supervisor still requires a regular root file, and there is no actual macOS boot evidence. Apple image-use status remains undetermined and separate.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-striped-layout-descriptor-2026-12-14-01.md` and `.log`; hashes are in `sources.lock.json`.


## D-224 · Create QCOW2 restore output directly on striped NBD

- **Date:** 2026-12-14
- **Status:** pinned QEMU can initialize and validate a QCOW2 output directly on the cross-filesystem striped NBD target; the restore CLI remains file-path based.
- **Decision:** use the striped NBD URI as the `qemu-img create` destination for QCOW2 restore output, with the Go userspace server backed by the persistent descriptor. Keep the existing compressed-QCOW2 filter graph for subsequent restore and guest writes.
- **Reason:** copying a locally created QCOW2 output into striped shards would require an additional staging file and duplicate writes, defeating the capacity goal. Direct initialization proves the target can receive QEMU's actual QCOW2 container writes without that staging file.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; MV-001, MV-003, MV-004; T02 and T07.
- **Verification:** with the descriptor-reopened uneven store, QEMU 11.1.50 ran `qemu-img create -f qcow2 -o cluster_size=4096,compression_type=zstd nbd+unix://... 4 MiB`, then `qemu-img info` reported a 4 MiB virtual size and `qemu-img check` reported no errors. The same store subsequently passed a direct NBD tail write/read, the compressed QCOW2 write/read/flush graph, read-only base export, QCOW2 run-overlay reads, and reconstructed-container check. The focused package race suite, vet, Darwin/arm64 compile-only check, and diff checks passed.
- **Boundary:** this does not run `reims-restore` against the endpoint. The restore `Files` abstraction and EACS copy/finalize flow still assume local files, the image importer expects `disk.img`, and the VM supervisor does not serve descriptor-backed root disks. No Apple ticket, image tuple, macOS boot, or native execution was produced.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-striped-nbd-direct-qcow2-output-2026-12-14-01.md` and `.log`; hashes and tool identities are in `sources.lock.json`.


## D-225 · Preserve filesystem reserves across store restarts

- **Date:** 2026-12-14
- **Status:** descriptor version 2 preserves the per-filesystem minimum-free thresholds enforced by the striped store after reopen.
- **Decision:** persist `MinFreeBytes` in every shard entry and restore it when opening a descriptor. Advance the descriptor version so earlier layouts without reserve metadata cannot silently be treated as reserve-protected stores.
- **Reason:** D-224's storage path closes and reopens stores between initialization and use. Version 1 stored paths and sizes but omitted the planner's reserve values, so a resumed writer could fill the filesystems past the retained-space threshold. That would undo the central storage safety bound.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; MV-001, MV-003, MV-004; T02 and T07.
- **Verification:** the unit test creates uneven shards with impossible per-filesystem reserves, writes a version-2 descriptor, closes/reopens the store, and confirms the first write is rejected with `ErrCapacityReserve`. The pinned QEMU direct-creation, descriptor-reopen, compressed QCOW2, tail I/O, and overlay integration passes; the full package race test, vet, Darwin/arm64 compile-only check, and diff checks pass.
- **Boundary:** this preserves the free-space threshold across store process lifetimes, but does not physically allocate reserve blocks and cannot prevent unrelated host processes from consuming free space between checks. No restore CLI, image import, macOS boot, or native execution is involved.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-striped-layout-retained-reserve-2026-12-14-01.md` and `.log`; hashes are in `sources.lock.json`.


## D-226 · Write restore output and EACS state through striped NBD

- **Date:** 2026-12-14
- **Status:** the pinned Rust restore pipeline can target a raw NBD socket for its compressed QCOW2 disk and preserve its first-boot recovery point with an internal QCOW2 snapshot. The Go store lifecycle, image importer, and QEMU VM startup graph remain unconnected.
- **Decision:** add `--disk-nbd-socket` to the patched restore and `finish-eacs` commands. Initialize QCOW2 directly on that endpoint, route disk access through QEMU's QCOW2/compress graph, emit a small virtual-size marker in the restore directory, and use a named internal QCOW2 snapshot instead of a full local `disk.pre-eacs` clone. Keep local auxiliary/EACS outputs under their own preflight; rely on the reopened striped store's persisted per-filesystem free-space floors for NBD writes.
- **Reason:** the ordinary restore path assumes a local QCOW2 file and can duplicate the entire disk for EACS recovery, exceeding each Cloud filesystem's capacity. D-224 showed that QEMU can initialize QCOW2 directly on striped NBD, and D-225 makes the reserve policy survive reopen. An internal QCOW2 snapshot avoids another full local disk copy while retaining the restore point needed after a failed first boot.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; M0, M2, M3; MV-001, MV-003, MV-004; T02 and T07.
- **Verification:** the new pinned restore patch applies after the existing seven patches. On QEMU 11.1.50, the integration initializes an 8 MiB QCOW2 image through a raw NBD export, writes data, creates the EACS snapshot, overwrites the data, reverts the snapshot, verifies the original bytes, deletes the snapshot, and passes `qemu-img check`. The separate D-224 integration exercises the same QCOW2/compress graph over the actual uneven striped store. The Linux restore validation script passed 152 library tests (2 live Apple-service tests ignored), all four focused QEMU integrations, formatting, and all-target checks for `reims-restore` and `reims-ctl`.
- **Boundary:** no Apple IPSW restore, TSS ticket, qualified image tuple, `finish-eacs` against a macOS boot, VM launch from the marker, guest boot, SSH session, or native program was produced. The marker is not itself a QCOW2 file; the Go descriptor/server lifecycle, importer and manifest, and vmapple/QEMU NBD base/overlay graph must be connected before this output can boot. Full restore allocation and first-boot storage growth remain unmeasured. Apple image-use status is undetermined and separate.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-restore-striped-nbd-2026-12-14-01.md` and `.log`; hashes and tool identities are in `sources.lock.json`.


## D-227 · Import and start a descriptor-backed QCOW2 root

- **Date:** 2026-12-14
- **Status:** Go import, QCOW2 overlay preparation, vmapple disk arguments, and supervisor-held NBD lifecycle are connected for descriptor-backed roots; pinned QEMU reaches synthetic QMP `prelaunch`.
- **Decision:** add manifest schema version 2 with an optional root storage-descriptor path. Recognize the Rust restore marker, validate its virtual size against the QCOW2 header read over the striped store, and hash the logical QCOW2 container with bounded `ReadAt` without flattening it into the image store. Copy and revalidate the private descriptor in the unverified tuple. At run preparation, reopen that descriptor, serve it through a private short-path Unix NBD socket, validate the QCOW2 metadata with pinned `qemu-img`, and create a run-local overlay backed by the NBD URI. Connect the URI to vmapple's read-only root pflash device and keep the service alive until confirmed QEMU exit.
- **Reason:** D-226 makes the restore writer emit a small marker plus a descriptor-backed QCOW2 stream, not a local QCOW2 file. The prior importer expected a regular QCOW2 file and the prior VM graph could not reopen that store, so D-226 output could not reach the built backend.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; M0, M2, M3; MV-001, MV-003, MV-004; T02 and T07.
- **Verification:** Go manifest/importer, CLI, overlay, vmapple disk, and complete supervisor package tests passed. The pinned QEMU vmapple integration passed with both local and striped synthetic QCOW2 roots; QMP reported `prelaunch`, managed stop confirmed process exit, and the NBD socket directory was removed. This only tests host-side graph construction and lifecycle; QEMU was started with `-S` and no guest instruction ran.
- **Boundary and next work:** no IPSW restore, TSS ticket, actual restore tuple, guest execution, macOS identity, account, SSH, or native program exists. The actual restore orchestrator must keep the striped store and NBD server alive around `reims-restore`. A circular first-boot dependency exists: import yields `unverified`, normal `vm start` requires a `qualified` manifest and SSH secret references, but the first guest account/key enrollment requires booting before those credentials exist. Add a Cloud-only initial-boot admission and headless provisioning route, and solve the local full-virtual-size overlay capacity assumption. D-227 observation: workspace overlay free space 59,842,560 bytes; `/dev/shm` free space 1,899,171,840 bytes; both below the 3,288,334,336-byte QCOW2 lower bound. The persisted shard floors are checked on writes, not physically allocated, and unrelated writers can race them. Apple TSS/image supply and image-use status remain separate; no license finding is made.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-striped-root-import-vmapple-2026-12-14-01.md` and `.log`; hashes and tool identities are in `sources.lock.json`.


## D-228 · Separate logical disk size from physical Cloud capacity

- **Date:** 2026-12-14
- **Status:** `PlanSparseCapacity` can represent a large guest disk with sparse files even when total host free space is much smaller than the logical disk.
- **Decision:** add a sparse capacity planner that allocates equal logical shards across distinct private filesystems, checks each current filesystem's available bytes, persists a fair share of the requested retained floor, and leaves at least one stripe of initial write headroom on each filesystem. Do not constrain shard logical sizes to currently free bytes or preallocate the extents. Keep `Store.WriteAt` enforcement of each descriptor's `MinFreeBytes` unchanged.
- **Reason:** the guest requires a 32 GiB logical root, while the current Cloud writable filesystems each have less free space than the guest disk. Sparse allocation makes logical capacity independent from allocated capacity; the previous planner only created shards up to free bytes minus reserve.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; M0, M2, M3; MV-001, MV-003, MV-004; T02 and T07.
- **Verification:** the Cloud unit test planned and created a 64 GiB logical disk as two 32 GiB shards while `/tmp` plus `/dev/shm` had 1,951,338,496 bytes free. Both files were length 34,359,738,368 bytes and had zero allocated bytes before the first write; the test then wrote 64 KiB successfully. Reserve allocation totaled the requested 1 MiB. Existing tests also confirmed an impossible reserve rejects writes.
- **Boundary and next work:** this does not create physical capacity. An actual QCOW2 restore still has to fit the allocated writes, auxiliary/EACS outputs, and retained floor; it can fail with `ErrCapacityReserve` or filesystem `ENOSPC`. The 3,288,334,336-byte QCOW2 lower bound remains above the current combined free space. The planner is not yet connected to a restore orchestrator, and the run-local QCOW2 overlay still uses a full-virtual-size growth preflight.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-sparse-logical-capacity-2026-12-14-01.md` and `.log`; source hashes are in `sources.lock.json`.


## D-229 · Orchestrate Cloud restore through striped NBD

- **Date:** 2026-12-14
- **Status:** Cloud restore orchestration is implemented and host-side lifecycle tests pass; actual Apple restore remains blocked by TSS and physical write capacity.
- **Decision:** add `macemu image restore` as the Cloud owner of sparse shard planning, descriptor creation, private NBD lifetime, pinned Rust restore execution, sync/close, and import into an `unverified` tuple. Require an HTTPS source pinned by exact object length and strong ETag. Preserve restore logs and failed output for diagnosis. The Linux validation script can optionally build and atomically publish the pinned restore binary.
- **Reason:** the NBD endpoint and backing store must remain alive until the Rust writer completes, and successful restore output must be imported only after writes are synced and the descriptor can be reopened. Manually sequencing these steps risks a torn handoff and has no auditable command contract.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; M0, M2, M3; MV-001, MV-003, MV-004; T02 and T07.
- **Verification:** `go test ./internal/restoreorchestrator ./cmd/macemu` passed with Go 1.26.5. The fake runner connected to the live Unix socket during restore; the importer reopened the descriptor only after endpoint cleanup. CLI argument validation, private logs, and cancellation/child cleanup passed. `bash -n scripts/run-restore-validation-linux.sh` and `git diff --check` passed. No pinned Rust release executable was built in this work unit.
- **Boundary and next work:** the tests inject a process and importer and use synthetic output; they do not contact Apple or produce a bootable tuple. The current trusted TSS proxy returned HTTP 503 before an Apple response. At evidence capture, workspace overlay and `/dev/shm` had 58,421,248 and 1,869,942,784 bytes free; their combined 1,928,364,032 bytes were 1,359,970,304 bytes below the 3,288,334,336-byte QCOW2 lower bound. Next build the pinned executable when capacity allows, recover reproducible Cloud build-cache space, obtain a usable TSS route, and implement first boot from an unverified image without SSH prerequisites.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-cloud-restore-orchestration-2026-12-14-01.md` and `.log`; source hashes are in `sources.lock.json`.

## D-230 · Support a single durable sparse restore shard

- **Date:** 2026-12-14
- **Status:** one-root Cloud QCOW2 storage and a low-space restore-binary build path are implemented; actual restore is still blocked before Apple data is written.
- **Decision:** permit one shard root in the sparse store, descriptor, restore orchestrator, and CLI. A single shard may live on the durable workspace filesystem; multiple shard roots still must identify distinct filesystems. Add a build-only option to the pinned Linux restore validation script. It skips test and all-target build work and supports the installed pinned nightly directly when Rustup is unavailable.
- **Reason:** requiring two roots forced a durable tuple across filesystems even when only one durable root was available. Sparse logical sizing already separates guest virtual size from current physical allocation; one root keeps the output durable without preallocating the logical disk. Range reads avoid storing the whole IPSW, and QCOW2/NBD avoids a local staging image. Build-only mode allows the pinned restore executable to be prepared without regenerating the test-heavy Cargo target.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; M0, M2, M3; MV-001, MV-003, MV-004; T02 and T07.
- **Verification:** focused Go tests passed for cmd/macemu, internal/restoreorchestrator, and internal/stripenbd against pinned QEMU tools. The QEMU-backed striped-store package tests passed. The updated shell script passed bash -n and git diff --check passed. The pinned Linux release executable is present at the private tool path with SHA-256 15fbb57307cd15cb76536ca48a33241930db4ed59af03761a1ff3510c146ecc6; the build-only mode was exercised with the pinned nightly and direct-toolchain fallback in the preceding build experiment. Current measured free space is 3,916,107,776 bytes on the workspace overlay and 3,425,308,672 bytes on /dev/shm.
- **Boundary and next work:** sparse sizing does not provide physical bytes. No Apple TSS ticket, IPSW restore output, tuple boot, guest account, SSH, or native program was produced. Full QCOW2 allocation is not measured; the shard can reach its persisted reserve or ENOSPC. The latest prior TSS route returned proxy HTTP 503 before Apple replied. Next solve image personalization through a changed route or compatible supply path; add qualification boot admission for unverified tuples; test CPU-only Setup Assistant input/bootstrap in Cloud.
- **Evidence:** private evidence ../macemu-private/evidence/mv001-single-shard-restore-2026-12-14-01.md and .log; source hashes are in sources.lock.json.

## D-231 · Initialize the REIMS CPU Vulkan backend in Cloud QEMU

- **Date:** 2026-12-14
- **Status:** the Linux TCG QEMU binary realizes the REIMS graphics device and loads Mesa lavapipe without `/dev/kvm`, `/dev/dri`, or `/dev/udmabuf`; a usable guest display has not been shown.
- **Decision:** keep the current Cloud runtime path as QEMU TCG plus the REIMS graphics device and Mesa's CPU Vulkan ICD. Verify the driver in the live QEMU process map and record QMP state separately from guest execution.
- **Reason:** the first-boot plan needs a display and input path that does not require host GPU hardware. Earlier device-realize output alone did not show which Vulkan driver was loaded.
- **Affected contracts:** SPEC R-001 and R-005; M0, M2, MV-001, and MV-002.
- **Verification:** QEMU 11.1.50 with `graphics=on`, `-accel tcg`, and `reims-graphics-pci` returned QMP `prelaunch` while `-S` held guest instructions. `/proc/<pid>/maps` contained both `libvulkan.so.1` and the pinned `libvulkan_lvp.so`; REIMS diagnostics reported its 32 MiB private allocation. A second run with blank pflash and the pinned Ambrosia firmware accepted QMP `screendump` and emitted a 1920×1080 PPM, but every pixel was black. This is CPU Vulkan host-device initialization evidence only; there was no macOS image or macOS guest execution, and no rendered guest screen or key-input path was verified.
- **Boundary and next work:** do not count QMP `prelaunch`, a loaded Vulkan ICD, or a blank firmware screenshot as M2. Add the explicit unverified-image qualification path, then exercise screen output and input with an actual restore tuple; continue investigating Setup Assistant and account/SSH bootstrap inside Cloud.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-qemu-lavapipe-runtime-2026-12-14-01.md` and `.log`; hashes are in `sources.lock.json`.

## D-232 · Admit an unverified tuple for Cloud first-boot qualification

- **Date:** 2026-12-14
- **Status:** `macemu vm start --qualification` can create a bounded, private first-boot attempt without an existing SSH identity.
- **Decision:** add an explicit qualification mode for unverified macOS/arm64 tuples with an ECID. Disable guest networking, omit SSH secrets and readiness probes, set a 1 GiB root-overlay write budget, capture serial output, and return after the supervisor has established QMP process control. Keep ordinary start restricted to qualified tuples and authenticated OS readiness.
- **Reason:** restore import intentionally produces an unverified tuple, while ordinary startup needs credentials from a running guest. That condition prevented even the first Cloud boot attempt. The qualification path breaks the admission cycle while limiting writes and exposing no guest network.
- **Affected contracts:** SPEC R-001 and R-005; M0, M2, MV-001, MV-003, MV-004, and T02/T07.
- **Verification:** uncached Go tests passed for `internal/runconfig`, `internal/vmstart`, `internal/supervisor`, `internal/qcow2overlay`, and `cmd/macemu` using the pinned Go 1.26.5 and QEMU storage tools. Coverage includes CLI parsing, an unverified synthetic tuple, disabled networking/no SSH configuration, the write-budget bound, overlay admission, and supervisor disk accounting. No real restore tuple was available; no macOS guest ran.
- **Boundary and next work:** the command returning after QMP process launch is not macOS boot evidence. The serial log may be empty or contain firmware diagnostics. The current mode does not provide guest network access for activation, QMP key input, a usable display, Setup Assistant automation, account creation, Remote Login, or SSH host-key enrollment. Determine activation requirements, add a controlled first-boot I/O path, and only promote the image after actual Cloud guest evidence.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-first-boot-qualification-entry-2026-12-14-01.md` and `.log`; source and test identities are in `sources.lock.json`.

## D-233 · Reclaim durable Cloud space for the real restore

- **Date:** 2026-12-14
- **Status:** the durable workspace filesystem now clears the QCOW2 restore lower bound; actual restore allocation remains unmeasured.
- **Decision:** remove only the generated `libreims_vgpu.a` and `libreims_vgpu.so` from the private REIMS distribution after confirming the existing QEMU binary has no dynamic dependency on either. Keep the QEMU executable, exact source tree, headers, package metadata, and runtime artifacts needed to launch the current VM candidate.
- **Reason:** the Cloud restore preflight was short by about 160 MiB on the durable workspace filesystem, while `/dev/shm` cannot hold durable tuple shards. The QEMU binary already contains the REIMS implementation statically, and the generated link outputs can be rebuilt from the retained source if a future QEMU rebuild is needed.
- **Affected contracts:** SPEC R-001, R-002, R-004, R-005; M0, M2, MV-001, and T02.
- **Verification:** removal freed 968,998,912 bytes as reported by `df`; durable free space increased to 4,097,847,296 bytes. The current 3,288,334,336-byte QCOW2 lower bound is now below that by 809,512,960 bytes. `/dev/shm` remains separate and session-local. The unchanged QEMU binary then launched the REIMS device, loaded lavapipe, answered QMP, and exited 0. The generated static/shared artifacts' pre-removal hashes are recorded in `sources.lock.json` and private evidence.
- **Boundary and next work:** this makes the storage preflight threshold pass; it does not guarantee full restore completion or prove the actual compressed allocation fits. TSS personalization remains blocked on the Cloud proxy route (HTTP 503 before an Apple response); no ticket or restore output exists. Attempt the live restore when the TSS route changes, continue alternate image-source research, and preserve the durable shard reserve.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-reclaim-durable-restore-space-2026-12-14-01.md` and `.log`; artifact hashes and capacity figures are in `sources.lock.json`.

## D-234 · Reach Apple TSS and start a Cloud restore

- **Date:** 2026-12-14
- **Status:** Apple TSS ticket and LocalPolicy signing succeeded from the Cloud process over the opt-in official HTTP endpoint; live restore attempt `m0-http-tss-attempt-01` failed with `EIO` during Macintosh HD writes.
- **Decision:** retain HTTPS as the default TSS endpoint and add an opt-in `MACEMU_TSS_URL` override accepting only `https://gs.apple.com/TSS/controller?action=2` or the exact official `http://gs.apple.com/TSS/controller?action=2`. Reject all other values. Reject use of `MACEMU_TSS_EXTRA_CA_FILE` with HTTP.
- **Reason:** the Cloud proxy's trusted HTTPS route returned HTTP 503 before Apple responded, and direct TCP/443 to the tested Apple address was refused. A proxy-routed HTTP GET to the official TSS endpoint reached the Apple application, and the actual REIMS restore client received valid signed ticket responses through that endpoint. The error was route-specific; treating it as a Mac prerequisite would stop independent Cloud work incorrectly.
- **Affected contracts:** SPEC R-001, R-002, R-005; M0, M2, MV-001, MV-003, and T02/T07.
- **Implementation:** `patches/reims-restore-tss-http-endpoint.patch` (SHA-256 `ec2f9c59d312822de8f00c5762d3104cf6fda0a2d270e4c19cdaa6897f90cab8`), applied by `scripts/run-restore-validation-linux.sh`.
- **Verification:** the focused pinned Rust test for the endpoint allowlist passed; `cargo fmt --check` passed; the patched release executable built as `/workspace/zxcv859500/macemu-private/tools/reims-restore-http-tss-v2` (SHA-256 `e17805de36d3c12405bfd78b044107f192b94ca9ec0ff32c04305c5274a7834d`). `macemu-cloud` SHA-256 is `fe4b7d43b3b997b0c332ce0068ef1cb1469c088a2f13d288c9a04c0a06c598d1`. Live run `m0-http-tss-attempt-01` used the pinned macOS 14.6.1 (23G93) IPSW metadata (length 14,790,601,661; ETag `"4a28235d44e83fb53c986b9f8d2383af-1764"`) and a 32 GiB logical QCOW2 over workspace plus `/dev/shm` striped NBD. Apple signing completed; the restore later failed with `EIO` during Macintosh HD writes after allocating 5,327,405,056 shard bytes. No full output/import or guest boot was produced.
- **Boundary and next work:** the range client avoids saving the full IPSW. D-234's exact NBD storage cause was not preserved; free-space measurements strongly indicate that `/dev/shm` hit its 512 MiB shard reserve first. D-236 implements a weighted retry path with underlying NBD errors returned to the restore caller. Rebuild the Cloud CLI, remeasure free capacity, and retry; then use the actual failure cause and allocation trace to select another storage design if needed. Import, boot, guest account/SSH, and native execution remain unresolved. No external Mac or Mac CI is part of this path. Apple image-use authorization remains undetermined and separate from this technical result.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-tss-http-endpoint-2026-12-14-01.md` and `.log`; the live restore logs are under `../macemu-private/restore/m0-http-tss-attempt-01/`; source and binary identities are in `sources.lock.json`.

## D-235 — Enable Cloud qualification graphics and QMP input

- **Date:** 2026-12-14
- **Decision:** use the pinned REIMS PCI graphics device with Mesa lavapipe only in unverified first-boot qualification runs. Keep the VM headless, with screen capture and key events sent over the run-owned QMP socket.
- **Affected contracts:** SPEC R-001, R-002, R-005; M0, M2; MV-001, MV-003; T02, T07.
- **Implementation:** `internal/runconfig/resolve.go` selects `vmapple,graphics=on`, verifies a strict lavapipe ICD manifest and regular driver file inside the hash-verified runtime directory, and attaches `reims-graphics-pci`. `internal/supervisor/environment.go` allowlists only `VK_ICD_FILENAMES` and `REIMS_VGPU_WINDOW` for this pinned configuration. The ordinary profile remains unchanged.
- **Verification:** focused Go tests passed for qualification QEMU arguments/environment and supervisor environment allowlisting. With pinned QEMU 11.1.50/TCG, QMP reported a running VM, accepted a key-down and key-up for `a`, returned the PCI graph, and exited 0 after `quit`. Headless screendump produced a 1920×1080 PPM; all pixels were black because the test disks were blank. This reproduces QEMU-side graphics/input plumbing only.
- **Boundary and next work:** no macOS image was attached and no macOS instruction, screen, Setup Assistant, or key response was observed. Test the path against the restored guest after the live restore storage failure is fixed. Account, Remote Login, host-key enrollment, actual macOS boot, and native execution remain Cloud-only requirements. Apple image-use status is undetermined and separate.
- **Evidence:** private `../macemu-private/evidence/mv001-qemu-qualification-graphics-2026-12-14-01.md` and `.log`; profile and component identities are recorded in `sources.lock.json`.

## D-236 · Weight Cloud restore stripes and preserve NBD storage errors

- **Date:** 2026-12-14
- **Status:** implementation and focused verification passed; attempt 03 later exercised the weighted mapping and exposed the aggregate storage ceiling recorded in D-238.
- **Decision:** for multi-filesystem restores, persist a deterministic weighted stripe ratio proportional to usable free bytes after per-filesystem and shared image-store floors. Keep legacy descriptor v2 on its original equal mapping and use descriptor v3 for weighted layouts. Preserve underlying NBD write, flush, and trim errors when the server closes so the restore result distinguishes reserve rejection, `ENOSPC`, and other write failures.
- **Reason:** D-234's two equal-weight shards each reached about 2.66 GB allocation even though workspace retained 1,186,557,952 free bytes and `/dev/shm` reached its 536,870,912-byte floor. The existing response carried only generic NBD `EIO`, so the application failure cause was not available. On import, the shared image-store floor also competes for free space on the workspace filesystem and must be reflected in that shard's guard.
- **Affected contracts:** SPEC R-001, R-002, R-005; M0, M2; MV-001, MV-003, MV-004; T02 and T07.
- **Implementation:** `internal/stripenbd/capacity.go` apportions weighted stripe units based on per-filesystem writable capacity and layers shared image-store reserves over the corresponding filesystem floor. `internal/stripenbd/store.go` maps weighted stripe cycles. `internal/stripenbd/descriptor.go` writes/opens descriptor v3 while retaining v2 compatibility. `internal/stripenbd/server.go` carries the first backing-storage failure through `Close`; `internal/restoreorchestrator/restore.go` supplies the image-store reserve to planning.
- **Verification:** weighted round-trip and descriptor reopen, v2 layout stability, shared image-store floor, and NBD error-propagation checks passed. `go test ./internal/stripenbd ./internal/restoreorchestrator ./cmd/macemu`, race tests for the storage/orchestrator packages, `go vet` for all three affected packages, and `git diff --check` passed with Go 1.26.5 from the cached SDK. The Docker test container initially could not start because overlay space was exhausted. After confirming there was no active restore and retaining the D-234 logs/descriptor/measurements, only the two partial D-234 shard files were removed; free space recovered.
- **Boundary and next work:** at D-236 completion, the live retry was still pending. Attempt 03 later confirmed that weighted mapping improves distribution but does not create physical capacity; it returned a retained-reserve error after 6.895 GB, recorded in D-238. First boot, account/SSH, and native execution remain Cloud tasks. Apple image-use status is undetermined and separate.
- **Evidence:** private `../macemu-private/evidence/mv001-weighted-restore-storage-2026-12-14-01.md` and `.log`; source and test hashes are in `sources.lock.json`.

## D-237 · Put the first-boot writable root overlay across Cloud filesystems

- **Date:** 2026-12-14
- **Status:** multi-filesystem run-overlay creation and cleanup are implemented; targeted Go and pinned-QEMU tests pass. Actual macOS boot and snapshot retention from a striped overlay remain open.
- **Decision:** when the immutable image root is descriptor-backed on striped NBD, create the run-private writable QCOW2 root on a second striped NBD store using the distinct filesystems that back the immutable root and the private run directory. Preserve the configured root-growth bound and aggregate retained-free floor; deduplicate filesystems by device identity for preflight and live monitoring. Add a QEMU file graph for the writable NBD overlay. Keep NBD and shard files alive until QEMU exit is confirmed, then remove the socket, descriptor, shards, and private directories. Reject candidate retention until snapshot tooling can reopen and verify the overlay descriptor.
- **Reason:** qualification boot currently starts from an unverified image with no SSH credentials and caps growth at 1 GiB, but the old local QCOW2 overlay placed all writes on the run-directory filesystem. That filesystem may be too small after restore even when aggregate Cloud capacity across distinct filesystems can support first boot. R-001 and R-005 require Cloud to remain the execution target; a user-operated Mac is not a remedy for this storage prerequisite.
- **Affected contracts:** SPEC R-001, R-002, R-005; M0, M2, M3; MV-001, MV-003, MV-004; T02 and T07.
- **Implementation:** `qcow2overlay.StorageDirectories` and `stripenbd.UniqueFilesystemPaths` identify the private filesystem set. `Prepare` creates the bounded writable QCOW2 image over a descriptor-backed striped NBD store. `storage.NewMonitorOnFilesystems` sums unique filesystem capacity during preflight and runtime checks. `vmapple.DiskArgs` emits the NBD-backed root graph, and supervisor cleanup verifies all owned paths after QEMU exit.
- **Verification:** Go 1.26.5 package tests passed for `internal/vmapple`, `internal/storage`, `internal/qcow2overlay`, `internal/supervisor`, and `internal/stripenbd`, with pinned QEMU 11.1.50 storage tools and runtime libraries. The QEMU integration created the QCOW2 overlay over the striped NBD socket, wrote/read a known block pattern, checked aggregate allocation, and removed its shard/socket paths. The vmapple QEMU integration connected the same root graph and reached QMP `prelaunch`. These are host storage and process-start tests; no guest instruction ran.
- **Boundary and next work:** this removes the local overlay's single-filesystem assumption but creates no physical capacity. Retained snapshot/promotion of a striped overlay is explicitly rejected until snapshot code reopens its descriptor. At the D-237 capture, live attempt 03 was still in system-volume sealing/main-container work. Its final result is recorded in D-238: the workspace reserve stopped the weighted restore before an importable tuple existed. No macOS boot, account, SSH, or native program has been observed. Continue by adding Cloud capacity for attempt 04, then import and qualify the guest inside Cloud. Apple image-use status remains undetermined and separate.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-multifs-overlay-2026-12-14-01.md` and `.log`; source and test hashes are in `sources.lock.json`.

## D-238 · Treat attempt 03's reserve rejection as a real capacity ceiling

- **Date:** 2026-12-14
- **Status:** attempt 03 failed after Apple ticket and LocalPolicy signing and 6,895,493,120 allocated shard bytes. No image tuple was produced.
- **Decision:** preserve the configured filesystem floors and use the surfaced NBD error to plan more actual storage before attempt 04. Reclaim only reproducible private build/test artifacts after verifying that required pinned runtime binaries, source archives, and failure evidence remain. Evaluate the distinct `/run` 512 MiB tmpfs as a third shard root and calculate its usable bytes and reserve before starting restore. Do not retry with the same roots/capacity and do not lower floors just to bypass the measured failure.
- **Reason:** attempt 03 stopped at offset `6,895,481,856`, length `4,608`, with `striped NBD: write would consume the retained filesystem reserve`. Workspace had 1,073,750,016 bytes free against a 1,073,741,824-byte floor; `/dev/shm` had 910,614,528 bytes free against a 536,870,912-byte floor. Only 373,751,808 bytes remained above both floors. The observed 49:207 stripe weights matched the 19:81 allocated-byte ratio, so the weighted mapping was not the failure. Apple TSS is not the blocker for this attempt.
- **Affected contracts:** SPEC R-001, R-002, R-005; M0, M2, MV-001, MV-003, T02, and T07.
- **Alternatives considered:** reducing the 1 GiB workspace/image-store floor or the 512 MiB `/dev/shm` floor would make this one restore proceed by consuming the reserve intended for the image store and runtime. Rebalancing the same two filesystems cannot create bytes and the observed weights already track allocated writes. The selected path preserves the floors, recovers reproducible build storage, and adds the available third filesystem.
- **Verification:** the exact NBD error came from the live orchestrator JSON response. `df` and `st_blocks` were sampled after process exit; attempt 03's v3 descriptor and complete stderr remain in the private restore directory. The standalone `/run` tmpfs is 512 MiB, distinct from the workspace overlay and `/dev/shm`, with about 1% used at inspection. Its eventual usable shard capacity must still be measured in the new plan. No restore completion, import, guest instruction, macOS boot, account, SSH, or native execution is claimed.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-weighted-restore-attempt03-final-2026-12-14-01.md` and `.log`; the preserved descriptor and stderr are under `../macemu-private/restore/m0-http-tss-attempt-03/`.

## D-239 · Preflight attempt 04 capacity across Cloud filesystems

- **Date:** 2026-12-14
- **Status:** three-root production capacity preflight completed; live attempt 04 is the next action.
- **Decision:** keep the existing workspace image-store floor and 1 GiB aggregate retained-space floor; use distinct workspace, `/dev/shm`, and `/run` filesystems. Put the run shard in an existing agent-owned private subtree because `/run` itself is root-owned mode 0755. Do not import or qualify the preflight output.
- **Reason:** attempt 03's weighted map matched observed writes but exhausted its two-root writable capacity at 6,895,493,120 bytes. Reusing the same roots or changing weights alone cannot create capacity. The incomplete attempt 03 shard files and generated QEMU build tree were reclaimable while the exact failed descriptor/log, pinned runtime binaries/firmware, restore executable, and source archives remained available. A generated Cargo cache of about 220 MB remains owned by `dockerd`; the Cloud agent cannot unlink its protected contents, but that does not prevent the measured plan.
- **Affected contracts:** SPEC R-001, R-002, R-005; M0, M2; MV-001, MV-003; T02 and T07.
- **Alternatives considered:** repeating attempt 03's two-root layout remains below the required measured capacity; lowering persisted floors would consume the image-store/runtime reserve; creating `/run/macemu-shards` directly is denied by filesystem ownership. The selected layout preserves floors and adds `/run` through the available private agent-owned directory.
- **Verification:** invoked the production `macemu image restore` planner with 32 GiB logical disk, 1 GiB retained floor, 1 GiB image-store floor, and `/bin/false` as the restore executable. The planner created descriptor v3 with 64:186:6 weights and per-root free floors of 1,073,741,824, 357,914,112, and 357,913,600 bytes. At preflight, physical writable capacities were 2,088,710,144 bytes on workspace, 6,128,306,688 on `/dev/shm`, and 178,867,200 on `/run`, totaling 8,395,884,032 bytes. This is 1,126,639,104 more than attempt 03's two-root writable plan. `/bin/false` deliberately stopped before IPSW/TSS handling; sparse preflight shard files had zero allocated blocks and were removed. No restore, import, guest instruction, boot, account, SSH, or native execution is claimed.
- **Evidence:** private evidence `../macemu-private/evidence/mv001-attempt04-capacity-preflight-2026-12-14-01.md` and `.log`; descriptor `../macemu-private/restore/m0-capacity-preflight-attempt04/disk.stripes.json` (SHA-256 `7f22643e625a32cb2a32ba5c2a943821cb91c66dac7ebfa55d5f5b842770960d`).
- **Next:** start live attempt 04 with new empty output and shard paths. If the restore completes, import and boot the tuple in Cloud; if it reaches the reserve again, retain its exact allocation/error and change storage or image supply, not licensing assumptions. Apple image-use status remains undetermined and separate.

## D-240 · Apportion every restore stripe from usable capacity

- **Date:** 2026-12-14
- **Status:** the biased small-root weight calculation is corrected and the Cloud restore CLI rebuilt; attempt 05 remains the live validation.
- **Decision:** distribute the full 256-weight descriptor-v3 budget in proportion to each root's writable capacity after its persisted reserve. Keep every root represented with at least one weight when its proportional share rounds to zero. Do not lower filesystem floors.
- **Reason:** attempt 04 used weights 64:186:6 for writable capacities 2,088,710,144 bytes (workspace), 6,128,306,688 (`/dev/shm`), and 178,867,200 (`/run`). The one-weight-per-root base inflated the smallest root's share to 6/256 even though it held only 2.13% of usable capacity. At 7,633,592,320 allocated bytes, `/run` had only 3,072 bytes above its floor; the other roots still had 758,675,968 bytes above theirs. The reserve rejection was therefore caused by integer apportionment, not a lack of aggregate free bytes or Apple TSS.
- **Affected contracts:** SPEC R-001, R-002, R-005; M0, M2; MV-001, MV-003; T02 and T07.
- **Implementation:** `internal/stripenbd/capacity.go` now apportions all available weight units directly, iteratively assigning one weight to roots whose proportional share would otherwise be zero. For attempt 04's measured capacities, largest-remainder apportionment yields 64:187:5. The most constrained root can then support a modeled 8,354,840,576 logical bytes before its reserve, 721,260,544 bytes beyond attempt 04's failing offset; the total unused aggregate capacity is 41,043,456 bytes due to the 256-weight ratio limit.
- **Verification:** `go test ./internal/stripenbd ./internal/restoreorchestrator ./cmd/macemu` passed with Go 1.26.5. Tests assert the exact 64:187:5 result, the improved capacity bound, and positive weights for tiny roots. The production CLI rebuilt as private binary `macemu-cloud-d240` with SHA-256 `cbee8dae129f9212300b12485efcb29694075581868624801b8c39724b7a3592`.
- **Boundary and next work:** attempt 04 still did not produce an importable tuple, macOS guest instruction, boot, account, SSH, or native execution. Preserve its descriptor/log/evidence, remove only its incomplete shard data, and run attempt 05 with fresh paths and the corrected weights. If the corrected plan still reaches a reserve, redesign the logical-to-physical extent map or source a smaller official restore; do not treat another partial restore as success. Apple image-use status remains undetermined and separate.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt04-shard-capacity-mismatch-2026-12-14-01.md` and `.log`; original stderr and descriptor remain under `../macemu-private/restore/m0-http-tss-attempt-04/`.

## D-241 · Maximize capacity with discrete stripe apportionment

- **Date:** 2026-12-14
- **Status:** maximin allocator implemented; attempt 06 passed the previous boundary but later failed at a filesystem reserve.
- **Decision:** keep every filesystem represented, then assign each remaining descriptor-v3 stripe weight to the root with the greatest `usable_capacity / next_weight` ratio. Compare ratios with 128-bit products to avoid overflow. Keep persisted per-filesystem floors unchanged.
- **Reason:** attempt 05's fresh Cloud descriptor used `63:187:6` after workspace free capacity shifted from the D-240 snapshot. The smallest `/run` shard again received 6/256 weights. This is the same per-root bottleneck seen in attempt 04, and repeating the long restore would predictably reach the same reserve even though aggregate free bytes remained elsewhere. Attempt 05 was stopped during disk setup after the restore output monitor reported only 4 KiB allocated; it is not a reserve-exhaustion result.
- **Affected contracts:** SPEC R-001, R-002, R-005; M0 and M2; MV-001, MV-003; T02 and T07.
- **Implementation:** replace largest-remainder rounding with an integer maximin allocation. For attempt 05's captured usable capacities `[2,063,945,728, 6,128,306,688, 178,867,200]`, it yields `63:188:5`, which models 8,344,928,256 writable bytes before any root reaches its reserve. The configured floors remain intact. Live capacity changes are handled each time a new descriptor is planned.
- **Verification:** `go test ./internal/stripenbd ./internal/restoreorchestrator ./cmd/macemu` and `go vet ./internal/stripenbd ./internal/restoreorchestrator ./cmd/macemu` passed with Go 1.26.5. Regressions assert the live-capacity ratio and exercise 128-bit comparisons near `MaxUint64`. The private Linux CLI `macemu-cloud-d241` was rebuilt with SHA-256 `e4951bdfbba803bdc9d1560ca2fc123518b61f9037f32834e2b10eba33353305`.
- **Boundary and next work:** attempt 05 was intentionally cancelled before main-container restore writes; no complete image tuple or macOS guest was produced. Attempt 06 later passed the previous boundary but failed at NBD offset 8,301,477,888 after 8,079,323,136 shard bytes; D-242 records the per-root diagnosis and storage recovery. Attempt 07 is next. Apple image-use status remains undetermined and separate. No external Mac, Apple Silicon system, or macOS CI runner is a prerequisite.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt05-weight-rounding-2026-12-14-01.md` and `.log`; descriptor and restore logs remain under `../macemu-private/restore/m0-http-tss-attempt-05/`.


## D-242 · Diagnose Cloud restore reserve failures and reclaim disposable storage

- **Date:** 2026-12-14
- **Status:** reserve diagnostics implemented and focused package test passed; attempt 07 storage recovery pending.
- **Decision:** keep the Cloud-only M0→M2→M3 target and persisted filesystem floors. Record the exact filesystem path, available bytes, reserve, and requested write size whenever a striped write is refused. Reclaim failed restore shards and verified disposable dependency caches before planning another Cloud restore.
- **Evidence:** attempt 06 used descriptor weights `62:189:5` and allocated 8,079,323,136 shard bytes. It passed the attempt-04 7,633,592,320-byte boundary, then failed at logical NBD offset `8,301,477,888`, length 4,096, with the retained-filesystem-reserve error. This offset maps to shard 1 (`/dev/shm`). After shutdown, `/dev/shm` had 522,940,416 bytes available, or 165,026,304 above its configured floor; the prior error did not expose the in-process free-space value, so the discrepancy remains unresolved. The tuple was not imported and no guest ran.
- **Implementation:** `stripenbd.Store.WriteAt` now wraps `ErrCapacityReserve` with the root path, observed free bytes, retained floor, and attempted write length. `/dev/shm/macemu-d178-cargo/git` (about 668 MB) and `registry` (about 271 MB) were disposable dependency caches; `bin` and the compiled restore helper were preserved. After hash-checking the descriptor and complete stderr, the attempt 06 shard outputs and both dependency caches were removed. The fresh filesystem snapshot has 9,292,109,312 bytes above configured floors.
- **Verification:** `/dev/shm/macemu-go1.26.5/bin/go test ./internal/stripenbd` passed. The Cloud Linux CLI was rebuilt as private binary `macemu-cloud-d242` with SHA-256 `604fc5a021ffa21fceaf096b8dcea9ddb4d2bc2f91393ca706812fe3c48ad29b`.
- **Next:** use the reclaimed capacity and run attempt 07 with new output/shard paths and capture a fresh live descriptor. If it fails, use the new per-root diagnostic to adjust stripe distribution or change storage architecture. No external Mac, Apple Silicon host, Mac server, or macOS CI runner is a prerequisite. Apple software-use status remains a separate, undetermined question.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt06-reserve-d242.md` and `.log`; descriptor and original stderr remain under `../macemu-private/restore/m0-http-tss-attempt-06/`.

## D-243 · Separate restore route and capacity failures and continue Cloud restore

- **Date:** 2026-12-14
- **Status:** attempts 07–09 diagnosed; attempt 10 is active in Codex Cloud Linux.
- **Decision:** keep the M0→M2→M3 Cloud-only path. Classify failures by the stage and observed cause before changing the design. Use the explicitly selected official HTTP TSS route and pass the pinned QEMU executables and their runtime libraries to the restore command. Keep the HTTPS certificate issue, invocation configuration, and physical storage capacity as separate findings.
- **Attempt 07:** default HTTPS TSS rejected the proxy certificate with `UnknownIssuer` before any Apple response; only the marker was allocated. This does not invalidate the separately observed official HTTP route and is not a storage result.
- **Attempt 08:** official HTTP TSS returned ticket and LocalPolicy signatures. Restore then failed to create `disk.img.part` because `MACEMU_QEMU_IMG` and `LD_LIBRARY_PATH` were unset. The pinned `qemu-img` needs `libaio.so.1` from the backend's bundled `runtime-libs` directory. No main-container write occurred.
- **Attempt 09:** with explicit HTTP TSS and pinned QEMU paths/runtime libraries, restore reached Preboot writes. It failed at offset `9,228,857,344`, length 4,096, when the workspace shard had exactly its 1,073,741,824-byte retained floor. Physical shard allocations were 2,019,905,536 bytes on workspace, 7,064,780,800 on `/dev/shm`, and 144,179,200 on `/run`, totaling 9,228,865,536 bytes. This is a measured Cloud capacity limit for that run; it does not show that an external Mac is required.
- **Attempt 10 live checkpoint:** after verifying and preserving attempt 09 evidence, its partial shards were removed and the 1,675,132,928-byte Go build cache was removed to recover workspace capacity. The fresh version-3 descriptor assigns weights `86:166:4` across workspace, `/dev/shm`, and `/run`, with configured floors of 1,073,741,824 / 357,914,112 / 357,913,600 bytes. At launch, filesystem free bytes were 4,768,735,232 / 7,450,017,792 / 536,780,800; usable capacity above the floors totaled 10,965,964,288 bytes. Apple signing succeeded and the auxiliary disk was created. At the latest checkpoint, 17 minutes 51 seconds after launch, the restore remained at “Sealing the system volume and writing the main container”; the helper had accrued 2 minutes 17 seconds CPU time. Only 147,456 physical bytes were allocated on workspace and none on the other shards. This is an active pre-write stage, not a completed restore or boot result.
- **Attempt 10 follow-up:** at 27 minutes 16 seconds, the helper had accrued 3 minutes 15 seconds CPU time and remained in the same stage; physical shard allocation was unchanged. A four-second `strace -c` sample counted 1,602 `recvfrom` calls and 58 syscall errors, with 0.035 seconds total syscall time. Source inspection shows this stage calls `canon::sealed_set` over the system image and builds its SHA-256 APFS sealed tree before writing container blocks. This makes CPU-heavy APFS sealing a plausible explanation for the long pre-write phase, but no progress counter or successful output proves forward progress yet. Keep the attempt active while CPU time accrues and diagnose further if it stops.
- **Documentation:** corrected the live M0 status, the next dependency, and the Cloud restore command's pinned `qemu-img`, `qemu-nbd`, `LD_LIBRARY_PATH`, and explicit removal of `MACEMU_TSS_EXTRA_CA_FILE`. The command continues to use bounded IPSW range reads and does not save the full archive.
- **Boundary and next:** keep attempt 10 running while CPU time advances; preserve its complete logs, descriptor, and shard measurements on success or failure. If the store reaches its reserve, use the in-process D-242 diagnostic and evaluate a materially different storage/supply design before retrying. A restored tuple must be imported and then booted in Cloud to satisfy the next gate. No tuple, macOS instruction execution, account, SSH, or native guest program has been observed yet. Apple's software-use status remains undetermined and separate from technical progress.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt07-tss-tls-2026-12-14-01.md`, `mv001-attempt08-qemu-img-env-2026-12-14-01.md`, `mv001-attempt09-workspace-reserve-2026-12-14-01.md`, their logs/descriptors, and the live attempt-10 descriptor/log under `../macemu-private/restore/m0-http-tss-attempt-10/`. Hashes and the live checkpoint are recorded in `sources.lock.json`.

## D-244 · Remove the small `/run` root and continue Cloud restore

- **Date:** 2026-12-14
- **Status:** attempt 10 diagnosed and preserved; attempt 11 active in Codex Cloud Linux.
- **Decision:** continue the SPEC R-001/R-005 Cloud-only path. Keep technical feasibility, provider limits, and Apple software-use terms separate. When a striped write reaches a root's retained floor, use its measured path/capacity diagnostic to change the storage plan; do not infer that an external Mac is required. Attempt 11 excludes the small `/run` tmpfs and stripes only across workspace and `/dev/shm`.
- **Attempt 10 result:** restore passed official HTTP TSS ticket and LocalPolicy signing, pinned QEMU tool/runtime setup, QCOW2 disk creation, and reached Preboot file writes. It exited with status 4 when NBD offset `11,458,657,280`, length `4,096`, mapped to `/run/codex-browser-auth/macemu-m0-http-shard-10`, which had `357,916,672` bytes available against a `357,913,600`-byte floor. Shards had allocated 3,849,461,760 bytes on workspace, 7,430,340,608 on `/dev/shm`, and 178,864,128 on `/run` (11,458,666,496 total). Thus `/run` had 3,072 bytes above its floor at exit. No tuple was imported and no guest ran.
- **Capacity recovery:** while attempt 10 was active, 993,878,016 bytes of generated Rust documentation and 807,952,384 bytes of verified duplicate Go toolchain/cache files were removed, keeping one Go toolchain. The already-open descriptor still assigned four of 256 stripe units to `/run`, so reclaiming space could not remove that root's hard capacity limit. After verifying no process held the failed shard files, only those three failed shards were removed; attempt 10's descriptor and restore logs remain preserved. The Go toolchain and restore helper remain available.
- **Attempt 11:** new owner-only shard roots use workspace and `/dev/shm`; `/run` is omitted. The production planner generated descriptor weights `97:159`, with retained floors 1,073,741,824 and 536,870,912 bytes. Descriptor SHA-256 is `4122c455db69b27a82aaebf145f9880d970620d7977414bb7858291584150fdb`. The restore passed IPSW range reading, ticket/LocalPolicy signing, and disk creation and reached “Sealing the system volume and writing the main container.” At 753 seconds it had 747,980 KB RSS and allocated 147,456 bytes on workspace and none on `/dev/shm`; a 3-second `strace` sample recorded 1,531 successful `recvfrom` calls totaling 29,433,565 bytes on the proxy connection. At a later 1,215-second checkpoint the same stage remained active with 856,368 KB RSS and unchanged shard allocation; a second 3-second sample recorded 1,921 successful `recvfrom` calls totaling 35,742,201 bytes. At 1,857 seconds, shard allocation rose to 578,093,056 bytes (222,502,912 workspace; 355,590,144 /dev/shm), with 5,537,763,328 and 7,902,380,032 bytes available on the respective filesystems. This indicates bulk NBD writes have started; completion remains pending. The IPSW archive is not saved.
- **Boundary and next:** attempts 10 and 11 have produced no imported tuple or macOS execution. After attempt 11 exits, preserve the final descriptor/logs and physical allocation, import only if restore and hash checks pass. The qualification profile names a missing REIMS-enabled QEMU binary. The candidate inventory in this initial decision was corrected by D-246: the hash-matched QEMU binary includes `virtio-net-pci` and generic display devices but lacks `reims-graphics-pci`. A new QEMU build is not needed for managed SSH networking. Qualification still forces REIMS graphics and disables networking; M2 should first use an unverified headless profile with the existing NIC and controlled Cloud bootstrap networking, then add REIMS only if actual guest evidence requires it. Then resolve actual guest display/input, activation/networking, Setup Assistant/account creation, SSH host-key enrollment, and the native guest toolchain inside Cloud. These are downstream engineering dependencies, not external-Mac requirements. Keep the goal active through actual guest boot and native build/run evidence.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt10-run-reserve-failure-2026-12-14-01.md` (SHA-256 `3a9b13201e2d1abdf2500628d08b53150a04266be54f28ec6ac3eea6b79ebd0f`) and `.log` (SHA-256 `4be650a078606ffe75ea853485bae132bee34c676a3b0ed07665509980aaaab8`); attempt 10 descriptor and logs under `../macemu-private/restore/m0-http-tss-attempt-10/`; live attempt 11 descriptor under `../macemu-private/restore/m0-http-tss-attempt-11/`. The private three-second syscall samples are `../macemu-private/evidence/mv001-attempt11-range-read-sample-2026-12-14-01.log` (SHA-256 `44fe1e37a0376d40baccb64004a49aa754d7e4173c1cd3310d55670cd9c93f1a`) and `../macemu-private/evidence/mv001-attempt11-range-read-sample-02-2026-12-14-01.log` (SHA-256 `79dccff39829e510cfcd21272341d73ee6762387d7a76e4f097c505ff05bed66`). The downstream qualification backend gap is documented in `../macemu-private/evidence/mv001-qualification-backend-gap-2026-12-14-01.md` (SHA-256 `8a365c46b78a201baed3dcec08f9cca05f01f170b056b4b4fc930c61321fe812`). The main-container write checkpoint is in `../macemu-private/evidence/mv001-attempt11-main-container-write-started-2026-12-14-01.log` (SHA-256 `4c8ffe3e4a65e20b98f786b203d1314ae4643b75035f8d529a0854dbb27adacd`). The active stderr log is mutable and will be hashed when the run ends.

## D-245 · Restart Cloud restore over existing striped shards

- **Date:** 2026-12-14
- **Status:** the restore orchestrator supports a locked whole-run restart from a retained striped descriptor; attempt 11's EIO is preserved and its QCOW2 header reopens successfully. No resumed restore or guest execution has yet completed.
- **Decision:** add `--resume-descriptor FILE` to `macemu image restore`. Reopen the existing sparse shards, acquire an exclusive `flock`, expose them through a fresh NBD endpoint, and repeat the same length/ETag-pinned IPSW restore into a new output directory. Require the descriptor's virtual size to match the requested disk size and its summed persisted floors to meet the restore's requested retained floor. Do not allow `--resume-descriptor` and new `--shard-root` options together.
- **Boundary:** this is a whole-restore restart; the Rust pipeline reinitializes QCOW2 metadata and starts range reads from the beginning. It is not a data-block checkpoint. The source IPSW remains range-read and is not saved in full. Import remains after restore completion and NBD sync/close; the resulting tuple remains `unverified`.
- **Reason:** attempt 11 stopped with `Input/output error (os error 5)` after 7,914,364,928 shard bytes, while workspace and `/dev/shm` still had 2,759,102,464 and 3,344,109,568 free bytes above their floors. The exact NBD-side cause was not present in the retained Rust log. Reusing the existing storage avoids discarding nearly 8 GB of writes while the failure layer is investigated.
- **Implementation:** `internal/restoreorchestrator` now reopens the descriptor instead of creating shards, persists the descriptor into a new restore output, maps its layout/floors into the CLI result, and rejects overlapping roots or insufficient retained space. The Unix lock file prevents concurrent restore writers from reopening one descriptor. The CLI parser exposes the option and rejects combining it with fresh roots.
- **Verification:** `go test -count=1 ./cmd/macemu ./internal/restoreorchestrator`, `go vet ./cmd/macemu ./internal/restoreorchestrator`, and a Darwin/arm64 compile-only build passed with Go 1.26.5. Tests cover descriptor reuse, live NBD connectivity, lock exclusion, and descriptor reopen for import. With attempt 11's real shard files, `qemu-img info` over a new NBD endpoint reported 32 GiB virtual size, 4 KiB cluster, zstd, `corrupt=false`, and `dirty-flag=false`. This header check is not filesystem or boot validation.
- **Next:** run the new CLI against attempt 11's descriptor with a detached process and durable capture of the outer JSON response. If it fails, use its Go-side NBD cause and exact free-space measurements to choose the next architecture. Then continue import, Cloud QEMU build, actual macOS boot, account/SSH bootstrap, and native toolchain/run. Do not substitute an external Mac; Apple's software-use status remains undetermined and separate.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt11-resume-d245-2026-12-14-01.md` and `.log`.

## D-246 · Use the existing QEMU NIC and prioritize headless M2 boot

- **Date:** 2026-12-14
- **Status:** QEMU candidate inventory is verified by its pinned SHA. Attempt 12 remains live in Cloud; no image tuple or guest execution exists yet.
- **Finding:** the existing QEMU 11.1.50 candidate (`0513684f23c3adb2926e3374b02e72e94b436b90ce4f05c67a98471e06ad8d08`) exposes the `vmapple` machine, `virtio-net-pci`, `e1000`, standard `VGA`, `ramfb`, and `virtio-gpu-pci`. It lacks `reims-graphics-pci`. This corrects D-245's initial device assessment: a new QEMU build is not needed to supply the managed SSH NIC.
- **Decision:** M2 is a headless guest boot gate. After M0 produces an importable tuple, change unverified qualification so it can boot with `graphics=off` and the existing managed NIC under the controlled Cloud bootstrap network. The current qualification path forces REIMS graphics and disables networking, so it cannot yet use the available headless candidate. Treat REIMS as GUI research; rebuild it only if actual macOS boot or Setup Assistant evidence requires it.
- **Evidence boundary:** QEMU version, machine and device help, repository runconfig/network paths, and current Cloud network policy were inspected. No macOS instruction ran, and no claim of guest bootability or Apple software-use status is made. A real macOS guest must still prove serial OS/build/ARM64 identity, authenticated SSH, and guest file I/O for M2.
- **Next:** finish attempt 12 and inspect its preserved CLI/NBD result. If the tuple imports, implement the headless unverified profile and attempt Cloud boot. Continue into in-Cloud account/SSH setup and M3 native SDK/compiler validation.
- **Evidence:** private `../macemu-private/evidence/mv001-qemu-candidate-device-recheck-d246-2026-12-14-01.md` and `.log`; hashes are recorded in `sources.lock.json`.

## D-247 · Enable unverified headless Cloud boot and restricted bootstrap networking

- **Date:** 2026-12-14
- **Status:** startup configuration implemented; focused tests and vet pass. Attempt 12 remains active; no imported image tuple or macOS guest evidence exists.
- **Decision:** unverified qualification defaults to `graphics=off` and no guest networking. It may opt into REIMS on a backend that contains the device, or an exact-host restricted provisioning proxy that exposes an SSH host port without assuming guest credentials or readiness. Keep QEMU-owned NIC and disk arguments managed by the supervisor. Use this path for M2 after the image tuple imports; bootstrap and toolchain setup remain Cloud work.
- **Implementation:** `macemu vm start --qualification` accepts `--qualification-display headless|reims` and repeated `--bootstrap-host HOST`. The qualification resolver allows only disabled networking or the existing provisioning proxy, reserves a host SSH port, and retains the bounded writable-growth budget. The supervisor permits this restricted network mode for an unverified candidate without creating a readiness claim. Existing package flows still require their validated readiness/credential path. Standard VGA is not exposed because the pinned QEMU data directory lacks `vgabios-stdvga.bin`.
- **Verification:** focused `go test` for qualification resolution, qualification daemon networking validation, CLI parsing, and vmstart compilation passed; `go vet` passed for the same packages. With pinned QEMU 11.1.50, attempt 12's AUX image, temporary root pflash, the managed `virtio-net-pci` and restricted slirp/guestfwd arguments, and a local proxy listener, host QEMU stayed alive until the probe timeout. A first attempt without the listener failed with `Connection refused`, matching the supervisor's requirement to start the proxy before QEMU. The successful probe used `-S` and never resumed the guest. This tests only candidate disk/device initialization; it did not execute guest instructions or boot macOS.
- **Next:** preserve attempt 12's final CLI/NBD response. On successful completion, validate/import its image tuple, start the unverified Cloud guest with restricted networking, and solve first account/SSH inside the guest. Continue to M3 SDK/compiler and native execution evidence. External Mac use is not a prerequisite.
- **Evidence:** private `../macemu-private/evidence/mv001-headless-aux-init-d247-2026-12-14-01.log`; the probe is not an actual macOS boot record.

## D-248 · Allow missing QEMU flush evidence only for bounded qualification

- **Date:** 2026-12-14
- **Status:** qualification-only loader and resolver implemented; focused tests and vet pass. Attempt 12 remains active; no macOS guest has run.
- **Finding:** the available QEMU candidate (`0513684f23c3adb2926e3374b02e72e94b436b90ce4f05c67a98471e06ad8d08`) passed the normal Linux guest poweroff/flush case, but the injected flush-error case returned exit code 0 instead of 1. Its legacy backend profile has no flush contract; current `backend profile verify` rejects it. The previously qualified REIMS/flush profile (`0ea89d22dcdd71ab84358e216a248dd9f1a4542e809083ce3265f7fa3ae46c40`) references a QEMU binary that is no longer present. This is a backend-integrity issue, separate from IPSW restore and guest boot feasibility.
- **Decision:** allow a profile with both flush-contract fields absent only when `vm start --qualification` explicitly requests an unverified candidate. A supplied flush contract must still validate. Normal VM start, qualified profiles, and promotion retain strict flush evidence. Qualification still requires an unverified tuple, no guest readiness credentials, disabled or exact-host restricted networking, bounded writes, and no promotion retention; the base image stays immutable and the candidate overlay is disposable.
- **Implementation:** `ReadBackendFileForQualification` and `verifyBackendForRun` provide the scoped exception. `vmstart.Start` selects that reader only for qualification. The ordinary profile reader and backend CLI continue to reject missing flush evidence.
- **Verification:** targeted Go tests cover qualification-only loading with an empty contract, rejection of a present but invalid contract, normal-run rejection, headless resolution, restricted networking, CLI parsing, supervisor validation, and vmstart compilation; `go vet` passes. These tests do not count as macOS boot evidence.
- **Next:** let attempt 12 finish; validate/import only on successful restore. Then run the actual macOS guest inside Cloud under bounded qualification and gather M2 evidence. Rebuild the locked QEMU source and flush fix in Cloud before normal persistent or promotable runs. Do not treat the candidate's Linux poweroff probe or QEMU prelaunch as a macOS result.
- **Evidence:** private `../macemu-private/evidence/mv001-qemu-flush-contract-d247-2026-12-14-01.log`; the probe failed the injected-flush case and is not macOS evidence.

## D-249 · Re-budget existing restore roots on an explicit restart

- **Date:** 2026-12-14
- **Status:** replan code and focused verification complete; attempt 13 isolated an output-directory preflight limit; attempt 14 is in restore writes.
- **Finding:** attempt 12 reused the `97:159` two-root descriptor and reached Preboot. The NBD server rejected a 4,608-byte write at logical offset `12,351,425,536` because the workspace filesystem had exactly 1,073,741,824 bytes free against the same persisted floor. `/dev/shm` still had 1,116,065,792 bytes free. The outer CLI preserved `ErrCapacityReserve`; the Rust utility surfaced the NBD error as generic EIO. This is a per-filesystem reserve choice, not a kernel write fault, `ENOSPC` on all roots, or evidence that restore is impossible in Cloud.
- **Decision:** keep the existing shard files and exact stripe mapping, but allow a caller to explicitly recalculate their per-filesystem floors from current capacity when restarting the whole restore. The new `--resume-replan-reserves` flag is required for this behavior; ordinary descriptor resume keeps its persisted floors. Include the image-store reserve in the replan. Attempt 13 will retain 1.25 GiB aggregate capacity and set the image-store floor to 256 MiB, based on the observed 32 MiB AUX output plus metadata and the existing 1 GiB bounded qualification growth cap.
- **Alternatives considered:** repeating attempt 12 with unchanged floors would stop at the same workspace threshold. Reweighting the existing shards would corrupt the QCOW2's logical mapping without a full migration and second copy, which does not fit. `/run` is only 512 MiB and previously hit its own floor. No other large writable mount was present. Reclaiming 598 MiB of `/dev/shm` caches did not change the workspace floor. A 211 MiB workspace Cargo cache is owned by `dockerd`; removal attempts returned permission denied, so it remains intact.
- **Implementation:** `stripenbd.ReplanSparseDescriptor` validates the descriptor and mounted roots, measures free bytes, applies the requested aggregate floor and extra image-store reserve, and returns per-root `MinFreeBytes` without changing paths, logical sizes, or stripe weights. The restore orchestrator opens those same shards with the new floors and writes them to the new output descriptor.
- **Verification:** focused tests passed for reserve re-planning, restore-orchestrator resume wiring, and CLI parsing; `go vet` passed for `internal/stripenbd`, `internal/restoreorchestrator`, and `cmd/macemu`. The updated CLI built at `/dev/shm/macemu-cloud-attempt13`, SHA-256 `85baead6850c5a06a23d3e0ca88083c22d7a4ce8c697dc93f432be880ae83a89`. This verifies the host-side storage path only; no image tuple or macOS guest exists yet.
- **Next:** complete attempt 14 and import only after restore and hash validation. Continue to actual Cloud boot, account/SSH setup, and native macOS build/run. No external Mac is a prerequisite.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt12-reserve-failure-2026-12-14-01.log`.

## D-250 · Reclaim only incomplete, unimported restore sectors before restart

- **Date:** 2026-12-14
- **Status:** applied before attempt 14; restore outcome pending.
- **Finding:** attempt 13 passed reserve replanning but stopped at local output preflight before any restore writes. Its `disk.stripes.json` preserved the same 32 GiB virtual disk, 64 KiB stripes, existing shard paths, and `97:159` weights. Attempts 11–12 had left allocated sectors in those shards, but neither restore produced or imported an image tuple. Retrying against those failed sectors continued to leave the workspace too full for the restore's local auxiliary/output preflight.
- **Decision:** retain the original restore logs, output descriptors, shard filenames, logical lengths, and stripe mapping; acquire the source descriptor's exclusive restore lock; punch holes across the full shard lengths to discard only this incomplete, never-imported QCOW2 state; restart the whole pinned range-backed restore. Do not perform this cleanup on a shard backing an imported tuple.
- **Result:** file paths and logical sizes remained unchanged; `du` fell from 4,682,149,888 to 4,096 bytes on the workspace shard and from 7,669,284,864 to 0 on `/dev/shm`. Filesystem availability rose to 5,755,404,288 and 8,773,160,960 bytes. Attempt 14 passed output preflight, obtained Apple ticket and LocalPolicy signatures, and began writing the main container. This is restore progress only, not a complete image or guest boot.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt13-preflight-and-shard-reset-2026-12-14-01.log` (SHA-256 `110f98a4eb47ede7f3f20300665e4e0787da42f85371620c4895bb33c8ff11d2`).

## D-251 · Drive the restore output floor from the Cloud capacity plan

- **Date:** 2026-12-15
- **Status:** implementation and pinned Linux validation passed; attempt 15 interrupted across executor reconnect with no final CLI result.
- **Finding:** attempt 14 passed the local preflight and Apple ticket/LocalPolicy signing, then failed during Preboot. The Rust monitor observed 1,072,803,840 bytes free against its fixed 1,073,741,824-byte output floor, a 937,984-byte shortfall. The two striped NBD roots separately retained their configured 671,088,640-byte floors. The failure was the duplicate local output policy, not an NBD reserve refusal or global `ENOSPC`.
- **Decision:** make the restore-output filesystem floor explicit in the Go restore request and pass it to the pinned Rust helper as `MACEMU_RESTORE_RETAINED_FREE_BYTES`. Require a positive value in the CLI and orchestrator. Keep the Rust helper's standalone default at 1 GiB and retain additive `MACEMU_RESTORE_EXTRA_RETAINED_FREE_BYTES` support. Attempt 15 uses a 256 MiB output floor, the existing 640 MiB per-root NBD floors, and the 256 MiB image-store floor.
- **Alternatives:** move the output directory to `/dev/shm`, which would shift the local allocation to a separate but capacity-limited filesystem and complicate import cleanup; or lower only the Rust constant, which would hide the capacity decision from the Cloud orchestrator. An explicit request keeps the threshold tied to the planned output filesystem while leaving NBD reserves independent.
- **Verification:** pinned Rust validation passed 153 library tests (2 Apple-service tests ignored), three QEMU-backed synthetic integrations, formatting, and all-target checks for `reims-restore` and `reims-ctl`. Go focused tests passed for `cmd/macemu` and `internal/restoreorchestrator`, including a real child-process environment check; `go vet` passed. The pinned Rust release helper and Cloud CLI rebuilt successfully. These checks do not establish Apple restore completion, tuple import, or guest boot.
- **Next:** preserve attempt 15's output and descriptor, then restart the full restore as attempt 16 with fresh sparse shards and an attached foreground session. Collect the final CLI result and per-root measurements; import only after restore completion and input/output hash validation. Continue to actual TCG Cloud boot, first-account/SSH setup, and native SDK/compiler build/run. No external Mac or macOS CI is a prerequisite. Apple image-use status remains undetermined and separate.
- **Evidence:** private `../macemu-private/evidence/mv001-output-monitor-floor-d251-2026-12-15-01.md`; attempt-14 failure in `../macemu-private/evidence/mv001-attempt14-output-monitor-floor-2026-12-14-01.log`.

## D-252 · Treat attempt 15 as incomplete and restart the full restore

- **Date:** 2026-12-15
- **Status:** superseded by D-253 after attempt 16 failed.
- **Finding:** After the Cloud executor reconnected at 01:03 UTC, neither the attempt-15 Go CLI nor Rust helper was running. Its outer JSONL result and stdout were empty; the 544-byte stderr stopped during System-volume sealing without an error or completion. The workspace shard retained only 143,360 allocated bytes; the companion `/dev/shm` shard was absent. No tuple or import record exists. The last 00:32 trace had observed TSS signatures and 36,793,655 TLS-socket receive bytes but no bulk shard output. The interruption's exact cause and intervening tmpfs writes are unknown, so this does not establish a restore failure cause or image validity.
- **Decision:** preserve attempt 15 logs/output/descriptor and do not import or resume its partial output. After confirming no writer, restart the whole restore from a new output path and collect CLI outcome and per-root capacity. Attempt 16 implemented this retry but exposed a process-survival failure; D-253 records the result and revised supervisor model. Continue M0→M2→M3 entirely in Cloud.
- **Observed Cloud state:** 2026-12-15 01:03 UTC, workspace free 5,565,911,040 bytes and `/dev/shm` free 9,441,304,576 bytes. These are post-reconnect capacities, not attempt-15 peak values. The workspace shard file is logically 13,019,119,616 bytes. Attempt 16 recreated the `/dev/shm` companion but did not complete a restore.
- **Evidence:** `../macemu-private/evidence/mv001-attempt15-interrupted-2026-12-15-01.md`; attempt 15 stderr SHA-256 `fe193480a2e83c07d74591b38da62b6b95b41aafee2e746d3f249768f7f8d1ca`; empty runner JSONL SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.


## D-253 · Keep the full restore CLI and striped NBD owner alive across executor reconnect

- **Date:** 2026-12-15
- **Status:** attempt 16 failed; attempt 17 is running under a detached whole-CLI supervisor.
- **Finding:** attempt 16 received Apple ticket and LocalPolicy signatures. The Rust helper remained in “Sealing the system volume and writing the main container” after the foreground exec session disappeared. The Go CLI (PID 1085) was observed with SIGKILL status, and it owned the striped `Store` and NBD listener. The Rust helper (PID 1094) later exited 1 with `Input/output error (os error 5)`; no connected client to the striped socket remained. Reopening the descriptor and rebinding the socket did not restore the helper's existing `qemu-nbd` backend connection. The Go-side NBD error was lost, so the exact low-level cause is unknown. TSS and LocalPolicy signing succeeded; there is no tuple import or guest.
- **Decision:** preserve attempt 16 output, descriptor, stderr, and private process evidence. Do not resume its partial image. After confirming no writer and no import, clear only the never-imported sparse shard extents, then restart the whole restore as attempt 17 from a new output directory. Launch the complete Go CLI under the project’s detached `setsid` supervisor (`scripts/run-cloud-restore-supervisor.sh`) with redirected output and an atomic JSON status containing the CLI exit code. Attempt 17 was launched using an identical private copy before the project helper was committed. The Go CLI must remain alive with its NBD listener for the helper's full lifetime. A detached process can still be terminated by Cloud instance shutdown; missing final status means interrupted, never successful.
- **Alternatives considered:** reattach a fresh NBD listener after the CLI died; this restored only the listening socket and did not reattach `qemu-nbd`. Retrying attached in the foreground repeats the observed coupling between terminal disconnect and loss of the NBD owner. Moving the striped NBD into a separate daemon would require a larger protocol/lifecycle change; the detached process supervisor is the smallest Cloud-local change to test first.
- **Technical boundary:** this observed failure is not storage exhaustion, Apple TSS rejection, or proof of general Cloud infeasibility. Post-reconnect free space was 5,554,290,688 bytes on workspace and 9,441,304,576 bytes on `/dev/shm`, but these are not peak measurements. Apple software-use terms remain undetermined and separate.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt16-nbd-parent-loss-2026-12-15-01.md` (SHA-256 `43afe8c7afc9102514cc2a2ef4897fdf9fa0fb1e2cff38f56a5272734e56a83b`); attempt-16 Rust stderr SHA-256 `ae6deedc25ef752608fa62ee9bfbf3c7b7cb68d496a385199ce13254ff648002`.

## D-254 · Diagnose attempt 17's system-volume seal stage by transport activity

- **Date:** 2026-12-15
- **Status:** attempt 17 remains active; restore completion and import are unverified.
- **Finding:** at 03:17 UTC, the detached supervisor (PID 2596), Go CLI/NBD owner (PID 2602), Rust restore helper (PID 2611), and qemu-nbd process (PID 2680) were all alive. The helper had not yet allocated new shard blocks, but a bounded 12-second syscall trace observed 21,027,148 bytes across 1,179 `recvfrom` calls on its encrypted TLS proxy socket. `/proc/2611/io` did not move because those were socket receives; its unchanged file-I/O counters alone did not show a stall. This is TLS transport volume, not a direct count of IPSW payload bytes.
- **Source explanation:** the pinned `canon::sealed_set` reads file data runs to compute the per-file `file_info` hashes. `containers::write_container` constructs the sealed system volume before the restore pipeline loops over `formed.blocks` and sends them to NBD. Therefore no shard growth during this sealing step is expected. This source-order explanation does not prove how much source data has been processed or when the step will finish.
- **Decision:** keep the live restore running and use its durable supervisor status, log transitions, and per-root allocation as the progress signals. Do not start a competing large REIMS/QEMU build until restore storage is safe. On zero exit, validate and import the tuple and immediately attempt a bounded headless TCG macOS boot in Cloud. If the connection remains alive but transport stops for a sustained interval or the helper reports an error, diagnose that concrete condition before changing the restore architecture.
- **Observed resources:** workspace free `5,540,253,696` bytes; `/dev/shm` free `9,441,304,576` bytes; workspace shard file allocated `143,360` bytes; workspace shard directory reported `147,456` bytes in `du`; `/dev/shm` shard allocated `0`. These are point-in-time readings, not a restore peak. The full IPSW remains range-read, and no tuple or guest exists.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt17-seal-stage-live-2026-12-15-02.md`; pinned source files `crates/reims-restore/apfs/src/canon.rs` and `crates/reims-restore/src/containers.rs` in the locked `reims-vgpu` source.

## D-255 · Make Cloud first-boot writable capacity explicit

- **Date:** 2026-12-15
- **Status:** CLI change and focused Go verification passed; attempt 17 restore and M2 boot remain pending.
- **Finding:** unverified qualification had a fixed 1 GiB writable-growth cap. That value cannot be raised for a real first boot or toolchain-sized guest change set, even when the immutable root image and Cloud filesystem set can support more. The active Cloud container has a 16 GiB cgroup memory limit, and the measured available filesystems are 5,538,095,104 bytes on the workspace overlay and 9,441,304,576 bytes on `/dev/shm`; these measurements precede attempt 17's main-container allocation.
- **Decision:** expose a positive `--qualification-write-budget-bytes` option only for qualification starts. Preserve the 1 GiB default for existing callers, continue to cap the selected value at the image's root virtual size, and keep both storage preflight and runtime growth monitoring enabled. For the attempt 17 boot handoff, use a 4 GiB guest-memory request and a 7 GiB writable-growth ceiling across the existing multi-filesystem run overlay. If the post-restore capacity preflight rejects that ceiling, use its measured shortfall to select a smaller bounded experiment; do not bypass filesystem reserves.
- **Reason:** this makes the existing Cloud qualification path adaptable to the actual first-boot workload while preserving an explicit upper bound and the storage controls required by R-001/R-005. The selected limit is a test ceiling, not a claim that a first boot or M3 toolchain fits.
- **Verification:** Go 1.26.5 was downloaded from the official release URL and its SHA-256 matched the official `go.dev` release metadata. `gofmt` and focused tests for `cmd/macemu`, `internal/vmstart`, and `internal/runconfig` passed. No macOS guest has booted from attempt 17 yet.
- **Affected contracts:** SPEC R-001 and R-005; MV-001, M2, and M3.
- **Evidence:** private `../macemu-private/evidence/mv001-qualification-write-budget-2026-12-15-01.md`; attempt 17 remains the active image-supply dependency.

## D-256 · Keep first-account input and M3 downloads inside the Cloud boot

- **Date:** 2026-12-15
- **Status:** REIMS/QMP and restricted-network handoff prepared; no actual macOS guest has started.
- **Finding:** the `graphics=off` qualification configuration can capture serial output but cannot display or drive Setup Assistant, so it does not provide a route to create the first account and enable Remote Login. D-235 already implements CPU-only REIMS rendering and QMP screen/input; prior evidence covered blank synthetic disks only.
- **Decision:** launch the restored candidate using `--qualification-display reims`, with QEMU's host display still set to `none`. Use the pinned lavapipe runtime and QMP for screenshots/key input, with no host GPU or external desktop. Extend the exact-host bootstrap allowlist to `download.swift.org` and `swcdn.apple.com` so official pinned compiler/SDK artifacts can be fetched from inside the same Cloud guest after SSH is enabled.
- **Reason:** this keeps Setup Assistant, account creation, SSH activation, and the eventual M3 download route inside the Cloud guest while preserving the no-GPU constraint and exact-host egress policy.
- **Verification:** the private QMP console utility passes Python syntax compilation; the M2 watcher passes Bash syntax validation. The pinned QEMU/REIMS path previously passed QMP key and screenshot component checks under D-235, but this candidate image has not booted yet.
- **Affected contracts:** SPEC R-001 and R-005; M2 and M3.
- **Boundary and next work:** QMP launch/screenshot plumbing is not guest execution. After attempt 17 restores and imports, inspect actual guest serial and REIMS output, use the screen/key path to complete Setup Assistant, enroll a Cloud-generated SSH key, verify guest identity/file I/O, then install the pinned toolchain and run a native macOS binary. Apple image-use status remains undetermined and separate.
- **Evidence:** private `../macemu-private/evidence/mv001-qualification-write-budget-2026-12-15-01.md` and the M2 watcher/QMP tool hashes in `sources.lock.json`.

## D-257 · Stream M3 installer packages into a guest RAM disk

- **Date:** 2026-12-15
- **Status:** 6 GiB guest-memory request and Cloud-side streaming design prepared; the RAM-disk route has not run in a macOS guest.
- **Finding:** the pinned Swift 6.2.4 package is 1,727,023,063 bytes and declares 6,377,511,936 bytes installed; the separate Apple SDK package is 58,513,026 bytes with a declared install footprint of 663,132 KB. Downloading into a host run directory and then staging another copy into the guest creates avoidable disk peaks under the measured Cloud limits.
- **Decision:** request 6144 MiB guest RAM, preserve the 7 GiB bounded root-growth ceiling, and stream each verified installer over the authenticated Cloud SSH connection into a temporary guest RAM disk. Check exact size and SHA-256 plus the package's Apple/Developer ID signature before installation, then detach the RAM disk after both packages are installed. Keep temporary package bytes out of the host workspace and guest APFS root volume.
- **Reason:** guest RAM is provisioned within the observed 16 GiB cgroup and can hold the 1.73 GB package while the system root overlay retains its space for first boot and installed toolchain files. This trades a bounded amount of guest memory for lower disk peaks without moving execution outside Cloud.
- **Verification:** runtime config SHA-256 `caf082a8830ae0f5856bf14b09249965c2acd34c6907ce538293b97f7ffdbe05`; the selected 6144 MiB request is within the existing host resource policy. No guest RAM disk, package install, or native build has been observed.
- **Affected contracts:** SPEC R-001 and R-005; M2 and M3.
- **Boundary and next work:** M0 restore/import and post-restore storage preflight remain dependencies. The RAM disk, package streaming, SDK/compiler installation, and native build/run must be validated in the actual Cloud guest; a design or host-side check is not M3 evidence.
- **Evidence:** private `../macemu-private/evidence/mv001-qualification-write-budget-2026-12-15-01.md`; runtime identity and pending M0 state in `sources.lock.json`.

## D-258 · Fall back to headless TCG when REIMS is absent

- **Date:** 2026-12-15
- **Status:** device-gated watcher prepared; attempt 17 ended with a reserve rejection and the watcher confirmed that no guest launched.
- **Finding:** the pinned Cloud candidate QEMU advertises `vmapple-virtio-blk-pci`, `virtio-net-pci`, `e1000`, and `usb-vmapple-tablet`, but not `reims-graphics-pci`. The existing M2 watcher required that missing device and would fail before starting QEMU.
- **Decision:** probe the selected QEMU's device inventory after the restore succeeds. Request REIMS only when `reims-graphics-pci` is present; otherwise use the existing `graphics=off` headless qualification default to attempt actual TCG boot and capture serial evidence. Keep the same bootstrap allowlist, write ceiling, and restore-success gate. Build the pinned REIMS-enabled QEMU in Cloud after restore capacity is safe if Setup Assistant screen/input is needed.
- **Reason:** this prevents a known host-side device-selection failure from blocking the first real guest boot attempt while keeping first-account configuration and SSH as explicit remaining M2 work.
- **Verification:** the pinned QEMU `-device help` output confirmed the available/missing devices; `bash -n` passed on the updated watcher. This is host capability and syntax evidence only. No guest launch or macOS boot is claimed.
- **Affected contracts:** SPEC R-001 and R-005; MV-001; M2 and M3.
- **Boundary and next work:** a complete validated tuple must be imported before the watcher can launch. The headless path may reach Setup Assistant without offering screen input. Preserve serial evidence, then build/requalify the pinned REIMS path in Cloud to create the account, enable Remote Login, enroll the generated host key, verify SSH/file I/O, and continue to native M3.

## D-259 · Rebalance restore writes across root-specific capacity floors

- **Date:** 2026-12-15
- **Status:** attempt 17 and attempt 18 both failed with measured workspace reserve rejections; attempt 18's three-filesystem plan remains useful, and attempt 19 is the current fresh retry.
- **Finding:** the detached attempt-17 supervisor recorded exit code 4 at 05:13:58 UTC. The Rust helper reported `EIO` while writing Preboot, and the Go CLI preserved the cause: NBD offset `12,469,484,032`, length `4,608`, on the workspace shard with `671,092,736` bytes available, a `671,088,640`-byte minimum-free reserve, and a requested write of `4,608` bytes. The write would have crossed the configured reserve by 512 bytes. Official HTTP TSS ticket and LocalPolicy signing had succeeded. No complete output tuple was imported, and the M2 watcher recorded `restore supervisor finished with exit code 4; no qualification boot started`.
- **Decision:** preserve attempt-17 status, CLI and helper logs, descriptor, watcher error, and full-shard SHA-256 values. After confirming the supervisor and all writers had exited and the image store was empty, punch holes across only the incomplete shard files; `fallocate -d` alone reclaimed only zero extents. Keep their logical lengths and failure metadata as evidence. Add explicit per-shard minimum-free floors to the production restore planner and CLI so small runtime tmpfs capacity can be used without lowering workspace or `/dev/shm` reserves. The attempt-18 plan retains 640 MiB on workspace, 640 MiB on `/dev/shm`, and 64 MiB on `/run`; maximin striping selected weights `93:155:8` for the 32 GiB logical disk.
- **Alternatives considered:** retry the `97:159` two-root map and risk another workspace floor rejection; or add `/run` under the old equal-floor calculation, which would reserve nearly all its 512 MiB and yield too little usable capacity. The chosen map preserves explicit large-root floors and gives `/run` an isolated 64 MiB retained floor. A plan-only restore with `/bin/false` generated the descriptor, created no allocated shard data, and made no Apple request; its expected helper exit was 1 and CLI exit was 4.
- **Verification:** focused Go tests passed for `internal/stripenbd`, `internal/restoreorchestrator`, and `cmd/macemu`. The Cloud CLI built as `macemu-cloud-attempt18` (SHA-256 `1612e80a19603bac50ec7c8ff8e0c2876b1c494f1c4b0ae38ff194612debef1a`). The plan-only JSON reports shard sizes `12,482,248,704`, `20,803,747,840`, and `1,073,741,824` bytes, with per-root floors `671,088,640`, `671,088,640`, and `67,108,864` bytes. Attempt 18 later exited 4 when a 512-byte NBD write at offset 35,840 found 619,991,040 workspace bytes available against a 671,088,640-byte floor, leaving a 51,097,600-byte shortfall. No complete tuple or macOS execution is established.
- **Affected contracts:** SPEC R-001/R-005; MV-001 and M0.
- **Next:** see D-260 for attempt 19. Import only if restore finishes successfully and all tuple files and hashes validate. Continue directly to a real Cloud TCG boot, Setup Assistant/account/SSH, and M3 native build/run.
- **Evidence:** private `../macemu-private/evidence/mv001-attempt17-reserve-failure-2026-12-15-01.md`; plan descriptor and output under `../macemu-private/restore/m0-http-tss-attempt-18-plan/`.
- **Evidence:** private `../macemu-private/evidence/mv001-qemu-display-capability-fallback-2026-12-15-01.md`; watcher SHA-256 `7cc7c9b50f8aef54002e5cba3a1ddd7c5202cecac81fc8c80813f97eaef93534`.

## D-260 · Retry the range-backed restore without overlapping container writes

- **Date:** 2026-12-15
- **Status:** attempt 18 failed at a workspace reserve check; attempt 19 is actively writing and is 4.88 GB past attempt 18's failure allocation.
- **Finding:** attempt 18 exited 4 at 06:17:46 UTC after TSS/LocalPolicy signing and main-container writes. Its 512-byte NBD write at offset 35,840 found 619,991,040 bytes available against the 671,088,640-byte workspace floor, a 51,097,600-byte shortfall. Post-exit free space was about 3.12 GB higher than the NBD-time measurement. A Docker VFS container was created and destroyed in the same second as the supervisor's second-resolution finish timestamp. That timing is a possible contributor to transient pressure, but does not prove Docker caused the reserve rejection. The exact structured error, pre-cleanup shard hashes, and cleanup record are in the private evidence.
- **Decision:** keep the 14.79 GB IPSW range-backed and unsaved, and run attempt 19 from fresh roots with no Docker containers during restore. The 32 GiB logical disk uses 64 KiB stripes weighted 92:156:8 across workspace, /dev/shm, and /run, retaining 640 MiB, 640 MiB, and 64 MiB respectively. Attempt 19 uses the official HTTP Apple TSS endpoint already proven to return ticket and LocalPolicy signatures; an unresolved HTTPS proxy certificate path is not a reason to stop the working route.
- **Reason:** isolate the measured reserve shortfall from transient overlay consumers while retaining per-root safety floors and preserving the Cloud-only M0→M2→M3 objective. This is an experiment, not a conclusion that storage or restore is impossible.
- **Verification:** attempt 19 started at 06:28:51 UTC with supervisor PID 11400, CLI PID 11407, helper PID 11416, qemu-nbd PID 11461, and M2 watcher PID 11425. It parsed macOS 14.6.1 (23G93) and received ticket/LocalPolicy signatures. Source inspection confirmed the combined seal/write progress event precedes full System-volume hashing and actual disk writes. At 07:31:00 UTC, actual shard files held 3,557,326,848 workspace bytes, 6,031,933,440 /dev/shm bytes, and 309,329,920 /run bytes (9,898,590,208 total). This is 4,884,611,072 bytes above attempt 18's aggregate allocation at failure, without a repeated reserve rejection. About 2.00 GB, 2.86 GB, and 227 MB respectively remained free, above the configured floors. No tuple, import, guest launch, macOS boot, SSH, or native build/run is claimed.
- **Affected contracts:** SPEC R-001 and R-005; MV-001, M0, M2, and M3.
- **Boundary and next work:** this is a live restore checkpoint, not a successful image or guest. Preserve the exact final status, per-root allocations, output hashes, and error if it fails. If it succeeds, validate/import the tuple and start the success-gated headless TCG watcher immediately; continue Setup Assistant/account/SSH and native M3 work inside Cloud. No external Mac or macOS CI is a prerequisite.
- **Evidence:** private ../macemu-private/evidence/mv001-attempt18-reserve-failure-2026-12-15-01.md, ../macemu-private/evidence/mv001-attempt19-clean-retry-start-2026-12-15-01.md, and attempt-19 plan descriptor under ../macemu-private/restore/m0-http-tss-attempt-19-plan-output-2/.

## D-261 · Replan Cloud restore storage after attempt 19 reaches the `/dev/shm` floor

- **Date:** 2026-12-15
- **Status:** attempt 19 failed during Preboot writes; attempt 20 is the next M0 action.
- **Finding:** attempt 19 ran under the detached supervisor from 06:28:51 to 07:43:04 UTC. IPSW parsing and Apple TSS ticket/LocalPolicy signing succeeded. The Rust helper reported EIO, while the outer CLI identified the cause as an NBD retained-floor rejection: a 4,608-byte write at offset `13,496,205,824` would cross the `/dev/shm` shard's 671,088,640-byte reserve when available bytes equaled the reserve. At shutdown, shard allocations were 4,853,604,352 bytes on workspace, 8,221,085,696 bytes on `/dev/shm`, and 421,527,552 bytes on `/run`, totaling 13,496,217,600 bytes. The image store remained empty, and the M2 watcher recorded no qualification launch. No tuple, guest boot, account/SSH, or native execution is claimed.
- **Decision:** preserve the structured outer error, restore log, descriptor, supervisor status, and watcher error with their SHA-256 values in the private attempt-19 evidence record. After confirming no writers and an empty image store, reclaim only the incomplete shard payload. Recover reproducible workspace cache space and recalculate the three-root stripe weights from the new measured capacities before running attempt 20. Continue using conditional IPSW range reads and the TSS endpoint that already returned signatures. Preserve the per-root reserve floors unless the new capacity measurement supports a safe replan.
- **Alternatives considered:** replaying the same 92:156:8 descriptor would repeat the `/dev/shm` saturation; lowering its floor without recovering capacity would merely consume the safety reserve. Remounting `/dev/shm` at 12 GiB was attempted, but UID 1000 has no effective mount capabilities and the command returned `must be superuser to use mount` (exit 32), leaving the mount unchanged. The exposed Cloud environment-change API provides network, environment-variable/secret, and repository settings, but no disk-size setting. These findings describe this instance's current capacity and do not prove that Cloud-only macOS boot or another storage architecture is technically impossible.
- **Reason:** attempt 19 turned the generic Rust EIO into a precise per-filesystem reserve measurement. The next work must address the measured Cloud storage limit directly and continue M0→M2→M3 inside Cloud; this failure does not justify an external-Mac prerequisite or a licensing conclusion.
- **Affected contracts:** SPEC R-001 and R-005; MV-001; M0, M2, and M3.
- **Boundary and next work:** do not import attempt-19 shards or claim a successful image. Reclaim their incomplete contents after evidence is retained; recover regenerable local space; plan attempt 20 from post-cleanup measurements. On M0 success, validate/import, start the success-gated real TCG boot, and continue Setup Assistant, account/SSH, and native M3 in Cloud.
- **Evidence:** `../macemu-private/evidence/mv001-attempt19-shm-reserve-failure-2026-12-15-01.md` (SHA-256 `e37cb09dc2b1033dbb0c559e82e242012f33953308c4663ab2a3c68fe2928036`); start record `../macemu-private/evidence/mv001-attempt19-clean-retry-start-2026-12-15-01.md`; descriptor `../macemu-private/restore/m0-http-tss-attempt-19/disk.stripes.json`.

## D-262 · Recover Cloud-local storage and retry with capacity-derived stripes

- **Date:** 2026-12-15
- **Status:** attempt 20 is active after a fresh three-filesystem plan; TSS/LocalPolicy signing passed.
- **Finding:** after preserving attempt-19 evidence and confirming its writer was gone, M2 had not launched, and the image store was empty, the incomplete attempt-19 shard contents were safely hole-punched. An unreferenced, untagged Rust OCI image (`rust@sha256:4715c3ad743951a3cea90e8b432f2a17e0ef5f3f3c3abf75108879e783b396f0`) had no active containers; removing it increased workspace-overlay free bytes from 705,064,960 to 4,019,830,784, a measured 3,314,765,824-byte recovery. Eighteen generated `/tmp/macemu-*.test` Go executables and the regenerable Go build cache were also removed. Post-cleanup free bytes measured 9,257,852,928 on workspace, 8,892,174,336 on `/dev/shm`, and 536,788,992 on `/run`.
- **Decision:** retain the existing 640 MiB / 640 MiB / 64 MiB floors and let the planner recalculate attempt 20's 64 KiB stripe distribution from post-cleanup capacities. The new descriptor selected weights `127:122:7` and shard lengths `17,045,651,456`, `16,374,562,816`, and `939,524,096` bytes. Continue using the pinned IPSW's conditional range reads, the previously successful Apple HTTP TSS endpoint, detached supervision for the whole CLI process tree, and the M2 watcher that launches only after restore success.
- **Reason:** attempt 19 showed that the three-root layout itself reached `/dev/shm`'s configured floor. Removing a recoverable unused image layer and the incomplete, unimported shard bytes increased actual Cloud-local space without weakening floors or involving an external Mac. The measured new capacity exceeds attempt 19's allocated bytes by about 3.78 GB, though fit remains to be proven by the live restore.
- **Verification:** attempt 20 started at 08:05:32 UTC under supervisor PID 13323 with M2 watcher PID 13352. It parsed macOS 14.6.1 (23G93), received Apple ticket and LocalPolicy signatures, and entered System-volume sealing. At 08:07:01 UTC the workspace shard had allocated 143,360 bytes, while `/dev/shm` and `/run` had no shard data writes. The watcher remains success-gated. No completed tuple, import, guest launch, macOS boot, authenticated SSH, or native build/run is established.
- **Affected contracts:** SPEC R-001 and R-005; MV-001; M0, M2, and M3.
- **Boundary and next work:** this is a live restore checkpoint, not success. Continue monitoring its actual per-root allocations and exact NBD causes. If it completes, validate/import the tuple and let the watcher begin the headless TCG boot immediately; continue Setup Assistant, first-account/SSH, and native M3 within Cloud. If it fails, preserve the cause and replan against the measured post-cleanup storage. No external Mac is a prerequisite, and Apple image-use status remains undetermined.
- **Evidence:** `../macemu-private/evidence/mv001-attempt20-storage-recovery-and-start-2026-12-15-01.md` (SHA-256 `af06ee07b26e9546f3a05a4e8f3f91a87e0e26196b45cd41443b34dbde7b6562`); attempt-20 descriptor and supervisor state under `../macemu-private/restore/m0-http-tss-attempt-20/` and `../macemu-private/restore/m0-http-tss-attempt-20-supervisor/`.

## D-263 · Run the Cloud restore supervisor in a separate session

- **Date:** 2026-12-15
- **Status:** attempt 20 lost supervision before main-container writes; attempt 21 is active under verified `setsid` sessions.
- **Finding:** attempt 20's launch used `nohup` but not `setsid`. Its supervisor (PID 13323) and Go CLI (PID 13329) became zombies in the launching exec process group/session 13319, leaving a stale `running` JSON. The Rust helper (PID 13338) and `qemu-nbd` (PID 13365) survived in a separate process group while System-volume sealing was in progress; the M2 watcher (PID 13352) also exited. CLI stdout/stderr remained empty, and no main-container writes or image import occurred. The helper was stopped after preserving the process and file evidence. Exact termination signal for the parent group was not recorded.
- **Decision:** invoke the complete whole-CLI restore supervisor through `setsid` so the supervisor and all children inherit a session independent of the short-lived command shell. Launch the M2 watcher in its own `setsid` session as well. Before relying on either process, confirm its PGID/SID and confirm it remains alive in a separate command after launch. Do not infer a live supervisor from a stale status file or assume rebinding the raw NBD socket recovers the old helper's connection.
- **Reason:** attempt 19 had already shown that restore data capacity was available after reclaiming an unused OCI image. Attempt 20 exposed a different, execution-lifecycle failure. Capturing the detached tree and status across tool-command boundaries is required for a defensible result and prevents spending another full range-backed restore without an owner for its NBD server.
- **Verification:** attempt 21 started at 08:18:28 UTC with supervisor PID 13585 (PGID/SID 13585) and M2 watcher PID 13615 (PGID/SID 13615). A later independent shell observed both alive, the supervisor status still `running`, and the new descriptor at weights `127:122:7`. Apple ticket/LocalPolicy signing passed and the helper entered System-volume sealing. No completed tuple, import, guest launch, macOS boot, authenticated SSH, or native build/run is claimed.
- **Affected contracts:** SPEC R-001 and R-005; MV-001; M0, M2, and M3.
- **Boundary and next work:** attempt 20's partial output is incomplete and unimported. Continue attempt 21 under the verified sessions and collect its actual restore result. If it succeeds, validate/import and launch the actual headless Cloud TCG guest immediately; continue first-account/SSH and native M3 inside Cloud. No external Mac is a prerequisite.
- **Evidence:** `../macemu-private/evidence/mv001-attempt20-supervision-interruption-2026-12-15-01.md` (SHA-256 `79ebd24f437c0fa67de65bf10c770d01fef6336c4e70a1a991b071d487392997`), `../macemu-private/evidence/mv001-attempt20-stopped-after-supervisor-loss-2026-12-15-01.md` (SHA-256 `b1346d90b8f682bd656a951e2f29b9afcb871a523ff26a399e1531614b9fa44b`), and `../macemu-private/evidence/mv001-attempt21-detached-restart-2026-12-15-01.md` (SHA-256 `3578ba26b8e22edf9060897b1c490bcf43b69cc37e7ae9e6b5debd91cfc34000`).


## D-264 · Continue attempt 21 after the first substantial shard writes

- **Date:** 2026-12-15
- **Status:** attempt 21 remains active; first substantial shard writes are observed.
- **Finding:** after valid Apple ticket and LocalPolicy signing and System-volume sealing, the first substantial shard writes appeared between 08:43:38 and 08:44:08 UTC. By 08:47:09 UTC, workspace, `/dev/shm`, and `/run` had allocated 466,096,128 / 446,353,408 / 25,231,360 bytes, respectively (937,680,896 total), with 8,790,241,280 / 8,445,820,928 / 511,557,632 bytes still free against retained floors of 671,088,640 / 671,088,640 / 67,108,864. Allocations grew 831,033,344 bytes from the first-write sample at 08:44:08 through 08:47:09.
- **Decision:** keep attempt 21 running under its separate-session supervisor and preserve the success-gated watcher. The measured stripe allocation is consistent with its 127:122:7 capacity-derived map. Continue tracking each filesystem against its floor; validate/import only after a definitive successful restore and complete tuple.
- **Reason:** attempt 19 exhausted `/dev/shm` while other filesystem headroom was nearly gone. Attempt 21 now demonstrates that all three planned roots are receiving writes while retaining their configured reserves. This is actual restore progress, not proof that the full disk will fit or that M0 has completed.
- **Verification:** an 18-second helper socket trace observed 65,844,882 encrypted transport bytes across 45,615 receives. This confirms transport activity only and is not an IPSW payload counter. At 08:47:09 UTC helper RSS was 820,812 KiB and cgroup memory was 3,245,834,240 bytes under its 17,179,869,184-byte limit. The supervisor remained `running`; no tuple, import, VM launch, guest instruction, account, SSH session, or native build/run existed at this checkpoint.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0/M2/M3.
- **Boundary and next work:** monitor the live restore and retained floors until success or a preserved failure. On success, validate/import the tuple and immediately continue with Cloud TCG boot, Setup Assistant/account/SSH, and native M3. If it fails, retain the exact per-root write and underlying NBD result before adjusting the storage design. No external Mac is a prerequisite; Apple software-use status remains separate and undetermined.
- **Evidence:** `../macemu-private/evidence/mv001-attempt21-first-shard-write-2026-12-15-01.md` (SHA-256 `93270f366af54a86719308db1c46715f75d6ccbf52bf70581cdd60aa416d89b8`).


## D-265 · Bound the qualification overlay to post-restore Cloud capacity

- **Date:** 2026-12-15
- **Status:** dynamic budget selection is implemented in the attempt-21 watcher; M0 is still running and M2 has not launched.
- **Finding:** the headless watcher previously requested a fixed 7,516,192,768-byte overlay-growth cap. The qualification path creates a striped writable QCOW2 overlay across the unique restored-shard and run-root filesystems. Its capacity planner needs the growth cap plus the 1 GiB retained margin; the supervisor separately accounts for the 32 MiB AUX copy. M0's total restored allocation was still changing, so the fixed cap could reject QEMU startup even if a smaller real boot fit.
- **Decision:** after a successful restore, calculate the watcher cap from current available bytes across the descriptor's unique filesystems and the run-root filesystem. Subtract the 1 GiB retained margin, 32 MiB AUX copy, and 128 MiB extra margin; cap at the former 7 GiB policy ceiling and round down to a 512-byte boundary. Persist the inputs and selected cap to `write-budget.json` before invoking `vm start --qualification`. Keep the NBD per-shard reserve enforcement and qualification write budget active.
- **Reason:** M2 must use actual remaining Cloud capacity while reserving enough space for safe operation; an arbitrary upper bound must not prevent a smaller first boot from being attempted.
- **Verification:** updated private watcher `../macemu-private/tools/run-attempt21-m2-headless.sh` passes `bash -n` and has SHA-256 `69ce1931f8a549f2fb161552ba178a3aadf6a983f32e17881833b69142f3f13a`. The previous waiter was stopped before any `start.json`/`launch.started` existed. Replacement PID 16404 was observed alive in its own session while restore supervisor PID 13585 remained `running`. At the 08:58:40 UTC monitor row, attempt 21 had allocated 2,322,141,184 / 2,230,714,368 / 127,942,656 bytes across workspace / `/dev/shm` / `/run`; all three remained above their retained floors. No tuple, import, QEMU launch, guest instruction, account, SSH session, or native build/run exists.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0/M2/M3.
- **Boundary and next work:** finish M0 and inspect the persisted dynamic budget as part of the actual launch. A selected budget is not evidence of guest boot; capture serial/OS/build/ARM64, then continue Setup Assistant/account/SSH and native M3 entirely in Cloud. If the measured post-restore budget is too small, preserve the precise capacity result and recover or redesign Cloud-local storage rather than requiring an external Mac.
- **Evidence:** `../macemu-private/evidence/mv001-attempt21-dynamic-m2-budget-2026-12-15-01.md` (SHA-256 `ffe84fa699abee9f8a467b4db4554165a76e8c680fcfbf0bec68dd1b48580dd4`).

## D-266 · Bind the Cloud first boot to the imported ECID

- **Date:** 2026-12-15
- **Status:** the imported attempt-21 tuple is ready for another Cloud launch; no QEMU process or guest instruction ran in the first attempt.
- **Finding:** run `run-20261215T103145Z-474852859086e010` passed the 3 GiB host-capacity admission, image verification, and supervisor startup, then failed during VMapple disk preparation. `internal/runconfig.Resolve` had emitted the synthetic argument `vmapple,uuid=1,graphics=off`, while the imported macOS 14.6.1 tuple carries ECID `8140061464105067638`. The supervisor correctly rejected this mismatch before launching QEMU. Separately, the earlier 20-second launcher default had cancelled verification of the 32 GiB logical root; D-264's startup-timeout fix allowed this run to reach the actual identity error.
- **Decision:** omit the UUID property from resolved machine arguments. Keep `internal/vmapple.BindMachineECID` in the supervisor as the single authority that binds the selected tuple's verified ECID immediately before QEMU launch. Reject any explicit mismatching UUID. Preserve the imported image and do not edit its identity or lower the check to make the experiment pass.
- **Reason:** `uuid=1` was valid only for synthetic fixtures and prevented actual restore output from reaching QEMU. The imported ECID is already verified as part of the root/AUX/ECID tuple, and the existing supervisor binding path provides the correct source of launch identity.
- **Verification:** `go test ./internal/runconfig ./internal/supervisor ./internal/vmapple` passed with Go 1.26.5; the Cloud CLI rebuilt successfully. This first attempt did not launch QEMU and provides no macOS boot evidence. The next step is another bounded Cloud launch using the same attempt-21 tuple and capture of QEMU process/serial evidence.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0; MV-004 M2.
- **Boundary and next work:** a corrected UUID argument fixes only a pre-launch configuration defect. It does not establish successful QEMU launch, EACS reset, macOS identity, account/SSH, or native execution. Continue the first-boot/EACS path inside Cloud and keep those acceptance gates open.


## D-267 · Preserve Cloud first-boot EACS state separately from promotion

- **Date:** 2026-12-15
- **Status:** stopped attempt retained; real guest kernel path entered, but macOS readiness and the EACS finish step are unresolved.
- **Finding:** after D-266, run `run-20261215T103705Z-91748b234c925c9e` launched the restored macOS 14.6.1 (23G93) candidate under Cloud TCG with ECID `8140061464105067638`, 4 vCPUs, and 3 GiB RAM. Ambrosia reported 203 kernel-collection entries and serial recorded 34 `entering the kernel` sequences, then restarted repeatedly. No panic/watchdog text, OS_READY, guest OS/build identity, or SSH appeared. The host stopped the loop; this was not a clean guest shutdown, and the reset cause is unproven. The 1,254,625,280-byte logical striped root overlay and 32 MiB AUX were retained.
- **Decision:** represent retained EACS root/AUX as `cleanup.eacs_overlay_retained`, separate from `cleanup.run_disks_retained`, which is reserved for strict native-smoke promotion. Controlled stop sets the EACS flag only when `RetainAfterQEMUExit` sync succeeds. Recovery reopens/validates the retained striped descriptor and AUX before finalization.
- **Reason:** EACS first-boot state must survive a host-controlled stop for analysis, without falsely satisfying promotion or discarding the root/AUX pair. Recovery must verify persisted state rather than trusting a daemon memory flag.
- **Verification:** `go test ./internal/qcow2overlay ./internal/supervisor` passed. The recovered journal records outcome `HOST_INTERRUPTED`, `guest_shutdown=false`, `run_disks_retained=false`, and `eacs_overlay_retained=true`. Serial SHA-256 `fdb604c6cde86f8cbd339571674c79005fb38da0760a0b90cd2a61429903f267`; result SHA-256 `985856e37348e317887b22fa4f028e7c013db9adf20b06aec6bd6ce4a275ea76`. This is kernel-path evidence only; M2 remains open.
- **Affected contracts:** SPEC R-001/R-005; MV-001; MV-004.
- **Boundary and next work:** reconnect the immutable imported base and retained run overlay as raw striped NBD services; restore the overlay backing URI to the active base service, then use pinned `reims-restore finish-eacs` against that overlay and the exact retained AUX without copying the logical 32 GiB root. Inspect the helper's state before deciding another first boot versus Setup Assistant. The helper has not run yet. No external Mac or macOS CI is a prerequisite; Apple software-use status remains separate and undetermined.
- **Evidence:** `../macemu-private/evidence/mv001-attempt21-eacs-kernel-reset-loop-2026-12-15-01.md`.


## D-268 · Resume the retained EACS root in a new Cloud supervisor run

- **Date:** 2026-12-15
- **Status:** resume path implemented and component-verified; another actual Cloud guest boot is pending.
- **Finding:** reconnecting the attempt-2 root overlay to the imported base through temporary striped NBD exports allowed pinned `qemu-img info` and `check` to read the 32 GiB chain with no corruption. The imported base has `macemu-pre-eacs`; the writable run overlay has no internal snapshot. The pinned `finish-eacs` helper returned exit 1 at its EAN-key guard: macOS had not made its Data-volume keys, so one more first boot is required. It returned before rewriting disk/AUX; the retained AUX digest still matches the normalized image tuple.
- **Decision:** add `qcow2overlay.ReopenRetained` and `macemu vm start --qualification --retain-for-eacs --resume-eacs-run RUN_ID`. The CLI verifies the source run's finalized EACS-retention evidence and same image/backend identity. The supervisor reopens both descriptors, validates/syncs them, rebinds the QCOW2 overlay to the active verified base NBD URI, checks the QCOW2 chain, and attaches the same root overlay and AUX to a new run. Retention remains active for the next stop.
- **Reason:** a fresh `Prepare` would discard first-boot state and a full logical-disk copy exceeds Cloud storage. A path to restart the same retained disk state is needed to continue the image's first-boot/EACS sequence in Cloud.
- **Verification:** unforced `go test -count=1 ./internal/qcow2overlay ./internal/supervisor ./internal/vmstart ./cmd/macemu` passed after the test transition correction. The pinned QEMU `TestPrepareBuildsWritableOverlayOnStripedNBD` integration passed with `qemu-img` and `qemu-io`, including write, retention, descriptor reopen, new backing URI, QCOW2 check, read-after-reopen, and retention. No macOS boot, Data-volume creation, OS_READY, SSH, or native execution is claimed by these checks.
- **Affected contracts:** SPEC R-001/R-005; MV-001; MV-004.
- **Boundary and next work:** build the updated CLI/supervisor and run another bounded Cloud guest using the existing attempt-2 root/AUX state. Capture serial and result, then call `finish-eacs` again. If keys still are absent, change the boot hypothesis using the new evidence; do not replace the goal with an external-Mac workflow.
- **Evidence:** `../macemu-private/evidence/mv001-attempt21-eacs-retained-resume-2026-12-15-01.md`.


## D-269 · Expand retained EACS storage and attach the personalized kernel bundle

- **Date:** 2026-12-15
- **Status:** storage migration and restore-config attachment are implemented and QEMU-integration tested; the first expansion launch was blocked before QEMU by a supervisor storage-accounting order defect, corrected in D-270.
- **Finding:** the Cloud kernel/launchd run used an NBD root export capped at 256 MiB. The guest then reported `disk3s2: I/O error` and QMP recorded root writes failing with `nospace=false`; the specific rejected offset was not preserved. The same imported root identity is available in a metadata-only tuple revision that includes the restore-produced personalized kernel-patch bundle and serial boot arguments.
- **Decision:** preserve and hash the optional `restore_config` bundle during image import, load it into QEMU through the supervisor's `loader` device, and copy a retained QCOW2 container into a larger sparse striped NBD export before the next EACS boot. Copy only the old container's raw bytes and the 32 MiB writable AUX; never copy or flatten the 32 GiB immutable root. Select shard filesystems with measured writable headroom and retain the configured free-space floor. Report NBD requests that exceed an export's byte range with their exact range and export size.
- **Reason:** a stopped EACS boot cannot be resumed in place after QEMU shuts down its NBD endpoints. Reusing the old descriptor also preserves its obsolete capacity limit, while discarding it loses first-boot state. A larger new run-owned container gives the same disk state more Cloud-local writable capacity without requiring a larger Cloud volume or an external Mac.
- **Verification:** all changed Go packages passed once with the pinned QEMU runtime libraries supplied. The pinned QEMU overlay integration copied a retained 16 MiB QCOW2 container into a 32 MiB striped export, passed `qemu-img info/check`, and wrote/read 20 MiB through QEMU, exceeding the old container capacity. This does not prove macOS readiness or explain the prior I/O error beyond the observed export limit.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0; MV-004 M2.
- **Boundary and next work:** the first expansion launch successfully migrated an 800 MiB root but storage monitoring blocked before QEMU because it counted the copied root bytes against the full writable-growth reservation. D-270 fixes this accounting order. Retry from the original retained state, then capture serial/QMP and storage evidence. No guest identity, account, SSH, or native build/run is claimed. The supported headless candidate cannot interact with Setup Assistant; build and use the REIMS-enabled QEMU inside Cloud after the guest reaches that stage.
- **Evidence:** pinned-QEMU `TestPrepareBuildsWritableOverlayOnStripedNBD`, full changed-package test output in the current task execution, and the existing private serial capture `../macemu-private/evidence/mv001-kernel-serial-debug-2026-12-15-01/`.


## D-270 · Reserve Cloud shard capacity and account for staged root growth

- **Date:** 2026-12-15
- **Status:** per-filesystem reserve splitting and staged-root accounting are implemented. The expanded Cloud launch passed startup and exposed the separate compressed-cluster rewrite failure addressed by D-271.
- **Finding:** first, run `run-20261215T135103Z-c70558d1fd4f8fe9` failed during migration because equal reserve distribution left the small run-root filesystem with no usable stripe. A bounded reserve split allowed migration to complete in run `run-20261215T135708Z-29637c61063409c7`, which copied the retained QCOW2 container into an 800 MiB striped export with 960 MiB and 64 MiB per-filesystem floors. The copy allocated about 256 MiB in addition to the 32 MiB AUX. Startup then failed before QEMU with `need 1,912,602,624 bytes, have 1,731,829,760 bytes`, because storage monitoring completed AUX accounting while still reserving the full root-growth limit, before registering the already allocated root bytes.
- **Decision:** split the retained floor so the run-root filesystem keeps a bounded reserve while the larger image roots hold the remainder. At supervisor startup, initialize the writable-root phase with its measured physical high-water before completing AUX accounting; staged container data then reduces the remaining growth reservation, and completing the AUX phase releases only its unused slack. The configured root-growth ceiling covers both the retained container contents and later guest writes.
- **Reason:** an EACS resume expands the host container before the supervisor starts QEMU. Treating that unavoidable copy as external to the root-growth component double-counts its bytes against the free-space reserve and prevents a valid Cloud plan from launching.
- **Verification:** the striped-overlay regression verifies the 64 MiB run-root reserve split. A supervisor regression stages a 64 MiB root plus a 32 MiB AUX under an almost exact measured budget and passes while preserving the configured retained floor. `go test ./internal/qcow2overlay ./internal/supervisor -count=1` and `go vet ./internal/supervisor ./internal/qcow2overlay` passed with pinned QEMU runtime libraries; both Cloud binaries rebuilt. These checks validate the storage path only.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0; MV-004 M2.
- **Boundary and next work:** the next expanded Cloud run passed storage admission and started a real guest, but root writes failed in the compressed QCOW2 path; D-271 documents and addresses that separate issue. The earlier storage-only runs never started QEMU. Continue to require actual Cloud serial/OS identity, authenticated SSH, guest file I/O, and native build/run before closing M2/M3.
- **Evidence:** `TestVMappleStorageAccountingIncludesExpandedRootBeforeReleasingAUXBudget`; private status capture `../macemu-private/evidence/mv001-attempt21-eacs-expand-storage-accounting-2026-12-15-01.md`.


## D-271 · Use ordinary QCOW2 writes for the Cloud guest root

- **Date:** 2026-12-15
- **Status:** the VMapple root graph now uses the regular QCOW2 driver, and pinned-QEMU repeated-partial-write integration passes; the next actual Cloud guest boot is required to validate the change.
- **Finding:** expanded Cloud run `run-20261215T141021Z-a9493ea606dfb139` passed host storage admission and started QEMU with an 800 MiB writable-root export. Guest serial identified Darwin 23.6 `RELEASE_ARM64_VMAPPLE`, launchd, and WindowServer, then reported repeated `disk3s2: I/O error`; QMP logged 23 root write errors with `nospace=false`. The EACS root/AUX were retained. No OS_READY, authenticated SSH, guest file I/O, or native program evidence was produced. The run did not expose an NBD out-of-range or retained-reserve error.
- **Decision:** remove QEMU's `driver=compress` filter from the writable guest root path. Use the ordinary QCOW2 driver over the NBD-backed overlay so QCOW2 can accept repeated partial writes to clusters that already contain compressed data. Keep the restored immutable base read-only and continue opening its QCOW2 content through the normal QCOW2 reader. Add a pinned-QEMU integration that writes two partial sectors within the same 4 KiB cluster through the NBD-backed writable overlay, reads both back, and checks the image.
- **Reason:** the existing `compress` filter returns EIO when asked to replace only part of an already compressed QCOW2 cluster. macOS makes repeated partial writes to filesystem metadata during first boot. A QEMU 11.1.50 Cloud reproduction showed the first 512-byte write succeeded and the second 512-byte write to the same 4 KiB cluster failed; the ordinary QCOW2 driver accepted the second write and verified cleanly.
- **Verification:** pinned-QEMU `internal/vmapple` graph/integration tests passed, including repeated partial writes and clean `qemu-img check`. The focused supervisor VMapple disk integration passed when run alone. `go vet` passed for `internal/vmapple`, `internal/qcow2overlay`, and `internal/supervisor`, and the Cloud CLI/supervisor rebuilt. A full supervisor suite run intermittently hit an EOF while waiting for the test control-socket stop response; the disk test itself passed on isolated rerun. Synthetic QEMU evidence does not establish that the actual guest now boots without EIO.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M2; MV-004.
- **Boundary and next work:** boot the latest retained EACS root in Cloud using this ordinary QCOW2 graph. Verify successful Data-volume creation and serial OS/build/ARM64 identity, then proceed to `finish-eacs`, Setup Assistant/account, authenticated SSH and guest file I/O, and M3 native build/run. Do not treat the synthetic repeated-write check or prior WindowServer launch as M2 completion.
- **Evidence:** `../macemu-private/evidence/mv001-attempt21-expanded-root-io-fail-2026-12-15-01/` and `../macemu-private/evidence/mv001-qcow2-runtime-compress-write-diagnostic-2026-12-15-01/`.


## D-272 · Reserve per-filesystem allocation slack for the qualification root

- **Date:** 2026-12-15
- **Status:** implementation, focused tests, vet, and Cloud CLI/supervisor rebuild passed; the next actual Cloud boot is pending.
- **Finding:** the 4 GiB guest attempt was stopped by Cloud host-memory admission, short by 116,981,864 bytes. A 3 GiB retry passed memory and storage preflight, staged the retained root/AUX, then stopped before QEMU when measured root allocation was 838,864,896 bytes against an 838,860,800-byte qualification bound. The 262,144,000-byte workspace shard was reported as 262,148,096 allocated bytes, while the 576,716,800-byte `/dev/shm` shard matched its logical size. The overrun was one host filesystem allocation unit, not guest growth or insufficient free disk.
- **Decision:** derive the host accounting allowance from `statfs` for each unique writable-root backing filesystem and add one allocation unit per filesystem to qualification storage preflight and monitoring. Keep the configured `RootGrowthLimitBytes` and NBD export capacity unchanged so guest writes cannot use the host accounting allowance as additional disk.
- **Reason:** `st_blocks` can report allocation at filesystem block granularity beyond an individual sparse shard's logical byte count. The supervisor needs to reserve and monitor that real host overhead while retaining the caller's exact virtual export limit.
- **Verification:** `go test ./internal/storage -count=1`, `go test ./internal/qcow2overlay -count=1`, and `go test ./internal/supervisor -run 'TestVMapple(Qualification|Storage)' -count=1` passed; `go vet ./internal/storage ./internal/qcow2overlay ./internal/supervisor ./internal/vmapple` passed. The Cloud CLI and supervisor rebuilt as `/dev/shm/macemu-cloud-attempt22-current` (SHA-256 `52f80f69cfb1df145e15e8514ba697df322a9d2bae8b117d613ce0ceb4d1a39f`) and `/dev/shm/macemu-supervisor-attempt22-current` (SHA-256 `3c2980ccb798fefbc91af9c4b32307da15acbc2febc1c3912ca461987c977f1d`). The prior run never launched QEMU; none of these checks count as guest boot evidence.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M2.
- **Boundary and next work:** retry from retained EACS source `run-20261215T141021Z-a9493ea606dfb139` with 3 GiB, the D-271 ordinary QCOW2 guest-write graph, and the same 800 MiB export. Confirm QEMU launch, successful root writes, and Data-volume/EACS behavior from guest serial/QMP. Continue to Setup Assistant/account/SSH and M3 native build/run entirely in Cloud; none is complete yet.


## D-273 · Remove EACS overlays when QEMU never launched

- **Date:** 2026-12-15
- **Status:** implementation, focused regression, vet, and Cloud CLI/supervisor rebuild passed; Cloud retry is pending.
- **Finding:** attempt `run-20261215T144234Z-42ab8b6aeab025d1` failed before QEMU at storage accounting, but its EACS flag made the daemon defer retain the newly expanded root/AUX anyway. The finalized result recorded `eacs_overlay_retained=false`; the external 800 MiB shard files remained allocated and were not a valid resumable source. The original retained EACS source `run-20261215T141021Z-a9493ea606dfb139` remains intact.
- **Decision:** remove prepared run disks when QEMU never launched, retain EACS state only after a QEMU process ran and its exit was confirmed, and leave disks in place when QEMU startup cleanup is unverified so recovery can establish process exit first.
- **Reason:** a prelaunch copy contains no guest changes to preserve, and retaining it consumes Cloud capacity without valid retention evidence. Conversely, deleting disks when QEMU may still be alive risks corrupting active storage.
- **Verification:** `go test ./internal/supervisor -run 'TestCleanupRunOverlayRetainsOnlyAfterQEMUHasRunAndExited|TestVMapple(Qualification|Storage)' -count=1` passed; `go vet ./internal/storage ./internal/qcow2overlay ./internal/supervisor ./internal/vmapple` passed. The Cloud CLI and supervisor rebuilt as `/dev/shm/macemu-cloud-attempt23-current` (SHA-256 `fb19fd495a12be62692691b4ebb404d50a269bd057537dfeee21db6531448bde`) and `/dev/shm/macemu-supervisor-attempt23-current` (SHA-256 `69caed68269088a0ca91ccf7b2ec894eaeb7f50df1f8a47d16643cb10bc78868`). At D-273 validation time, the prior run's shards remained and no guest was launched; D-274 records the later exact-shard cleanup and Cloud retry.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M2; run-disk cleanup and EACS recovery.
- **Boundary and next work:** the exact attempt-5 orphan shards were removed after confirming no QEMU process remained, no EACS retention was recorded, and the original source was separate. A later Cloud guest boot is recorded in D-274. No SSH, guest file-I/O, native build/run, or M2/M3 acceptance is claimed.


## D-274 · Create the EACS recovery snapshot on the qualification overlay

- **Date:** 2026-12-15
- **Status:** implementation, focused Go checks, vet, Cloud CLI/supervisor builds, and pinned-QEMU striped snapshot lifecycle integration passed; a fresh actual guest boot using this change remains pending.
- **Finding:** Cloud run `run-20261215T150835Z-90997dc88c5c37c8` executed the real Darwin 23.6.0 kernel (`xnu-10063.141.2~1/RELEASE_ARM64_VMAPPLE`), launchd, WindowServer, and loginwindow under TCG. The D-271 ordinary QCOW2 graph produced no root-disk I/O errors or QMP `BLOCK_IO_ERROR`; WindowServer repeatedly exited with SIGABRT, and the candidate binary lacks `reims-graphics-pci`, so Setup Assistant was not usable. The run's imported immutable base had internal snapshot `macemu-pre-eacs`, but its new writable QCOW2 overlay did not. The pinned `finish-eacs` invocation returned `No such file` during rollback; because `MACEMU_QEMU_IMG` was not passed, the helper must be retried with that utility configured before attributing its exact ENOENT. A separate snapshot write was rejected by the striped store because workspace free bytes (506,105,856) were below its 536,870,912-byte reserve.
- **Decision:** every unverified qualification run creates internal QCOW2 snapshot `macemu-pre-eacs` on its writable run overlay before QEMU launch. Add a 1 MiB metadata reserve to the striped overlay capacity and to qualification preflight/runtime allocation accounting. The 32 GiB virtual guest disk remains unchanged. Resume/expand continues to preserve and verify the internal snapshot on the same QCOW2 container.
- **Reason:** QCOW2 internal snapshots belong to an image layer and do not propagate from an immutable backing image into a newly created writable overlay. The restore pipeline needs a pre-EACS recovery point on the exact root layer it boots so `finish-eacs` can retry a first boot that requests recovery mode without copying the 32 GiB guest disk.
- **Verification:** pinned QEMU 11.1.50 measured 135,168 bytes of local QCOW2 growth when creating the snapshot on a sparse 32 GiB overlay; `qemu-img snapshot -l` found the tag and `qemu-img check` reported no errors. The real striped-NBD integration verifies the tag at qualification overlay creation, after retained-run reopen, and after capacity expansion. `go test ./internal/qcow2overlay -count=1`, the focused `TestPrepareBuildsWritableOverlayOnStripedNBD`, `go test ./internal/supervisor -run 'TestVMapple(Qualification|Storage)' -count=1`, and `go vet ./internal/qcow2overlay ./internal/supervisor ./internal/vmapple` passed. Cloud CLI and supervisor builds are recorded with SHA-256 `721d8c6a9652bc5dc0c0bd09cd6557f092ddae104ecfa92dd8dcda7c3ea9b116` and `f21f760e16ce3cad12cbf9c9c30d5ee139284a3ecf8836f8b2a34baf6bf12d60`.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0/M2; D-226, D-227, D-269–D-273.
- **Boundary and next work:** the D-274 code has not yet been exercised by an actual guest run; its integration evidence is host-side QCOW2 lifecycle only. The prior boot does not establish guest-reported build 23G93, OS_READY, authenticated SSH, guest file I/O, Setup Assistant/account completion, native compilation, or native execution. Start a fresh Cloud run from the preserved imported tuple, verify the pre-EACS snapshot, and pass the pinned `qemu-img` executable using `MACEMU_QEMU_IMG` to `finish-eacs`. Build the locked REIMS-enabled QEMU inside Cloud to test the Setup Assistant path. There is no external-Mac or macOS-CI prerequisite; Apple software-use applicability remains undetermined and separate.
- **Evidence:** private run record `../macemu-private/evidence/mv001-eacs-overlay-snapshot-2026-12-15-01.md` (SHA-256 `4ccd6b307138361a9f27ce16ea55bed4687df0f885c52794d51763fd84d8c50d`) and run logs under `../macemu-private/runs/run-20261215T150835Z-90997dc88c5c37c8/`.


## D-275 · Exclude root shard filesystems at their retained-free floor

- **Date:** 2026-12-15
- **Status:** implementation, focused unit and pinned-QEMU striped snapshot lifecycle checks, and Cloud CLI/supervisor builds passed; fresh guest validation of this placement fix is pending.
- **Finding:** Cloud run `run-20261215T155419Z-d7cba27c80d093df` booted the D-274 qualification overlay into EACS RecoveryOS. Serial recorded successful Data-volume creation, APFS keybag writes, and the start of Template Migration. QMP recorded 74 root `BLOCK_IO_ERROR` events. The supervisor preserved the precise NBD cause: a 65,536-byte allocation at guest offset `33,202,176` mapped to `/run/codex-browser-auth/macemu-m0-http-shard-21`, where available bytes equaled its 111,001,600-byte retained floor. The run's 3,276,800-byte logical `/run` overlay shard had only one 64 KiB allocation unit of physical headroom. Aggregate storage preflight passed, but it did not guarantee usable write capacity on every shard. The controlled QMP stop exited QEMU but did not record guest shutdown; overlay retention failed and finalization recorded `CANCELLED` with the NBD error. This run does not count as M2. The imported source tuple remains intact.
- **Decision:** apply the existing `writableOverlayDescriptor` 64 MiB headroom filter before creating the initial qualification overlay. Use only selected immutable-root shard filesystems for overlay placement; do not add a separate run filesystem without a persisted per-shard floor. Subtract measured free space on untouched excluded filesystems from the overlay-local reserve calculation, while the supervisor continues enforcing the full 1 GiB aggregate retained-space floor.
- **Reason:** striped NBD maps guest writes across every selected shard. A filesystem with a logically valid shard but one physical stripe beyond its retained floor can fail ordinary guest writes even while aggregate free space exceeds preflight's total. Excluding it makes the overlay's writable capacity consistent with its per-filesystem reserve policy.
- **Verification:** `go test ./internal/qcow2overlay -run 'TestWritableOverlay|TestPrepareBuildsWritableOverlayOnStripedNBD' -count=1` passed with pinned QEMU 11.1.50, including low-headroom filtering, crediting the untouched filesystem, snapshot creation, striped writes, retention, reopen, and expansion. `go vet ./internal/qcow2overlay` passed. Cloud CLI and supervisor builds have SHA-256 `f7ecdf3fd18a478006540dd4d9d838561088fbb36a822f03168bc0cbfa978f5f` and `203fe1ce477c6f20dd3225deab20fd4798ba51da2b34f4493741cd555a9be145`.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0/M2; striped root storage and EACS recovery.
- **Boundary and next work:** start a fresh Cloud qualification run from the imported tuple with the D-275 CLI/supervisor, verify its overlay descriptor excludes the low-headroom `/run` shard, and observe Data-volume/template migration without NBD reserve errors. Stop after a stable first-boot exit, then invoke the pinned EACS finisher with `MACEMU_QEMU_IMG` explicitly set. The guest-reported build identity, Setup Assistant/account, authenticated SSH, guest file I/O, and native M3 build/run are still open. No external Mac or macOS CI prerequisite is introduced; Apple software-use applicability remains undetermined and separate.
- **Evidence:** private run record `../macemu-private/evidence/mv001-eacs-shard-reserve-2026-12-15-01.md` (SHA-256 `76b627f4b3c11beb2d0987e2aa32a8e3f9b82afa9f2ec8d5dec01a72920fb4ac`) and original logs under `../macemu-private/runs/run-20261215T155419Z-d7cba27c80d093df/`.


## D-276 · Preserve transferred EACS state across pre-launch failures

- **Date:** 2026-12-15
- **Status:** implemented; full affected-package tests, vet, and Cloud CLI/supervisor builds pass. A new live Cloud guest attempt with the fix is pending.
- **Finding:** Cloud run `run-20261215T172612Z-5965f37e7b9c3371` entered real Darwin ARM64 and reported `Data Volume is unlocked` followed by `Early boot complete. Continuing system boot.` Later candidate and REIMS runs repeatedly showed QMP `GUEST_CRASHLOADED` followed by guest `RESET` after kernel entry. This establishes a reset loop but not its precise guest panic cause. Separate run `run-20261215T194009Z-9959c1a91b38cd3b` stopped before QEMU because its 269,496,320-byte growth budget was smaller than the already allocated 553,705,472-byte retained overlay. Run `run-20261215T194124Z-57bdb190df57c17e` also stopped before QEMU: its resume path selected run `run-20261215T192157Z-7c10bd20bf3e563c`, whose AUX and root descriptor had been consumed by a later transfer and then removed during ordinary pre-launch cleanup. The source-side metadata still allowed a stale ancestor fallback, so preparation failed only after selection.
- **Decision:** mark overlays when `ExpandRetained` transfers the only root descriptor/AUX pair into a new run. If that run fails before QEMU launches, sync and retain the transferred pair and record `eacs_overlay_retained=true`; fresh never-launched overlays continue to be removed. Before resume fallback, verify the candidate's own retained AUX and root descriptor/shards, and fail with a specific unavailable-source error instead of following an invalid ancestor. Add a narrow `vm screendump` control operation that uses the supervisor-owned QMP session and writes a private per-run PNG, avoiding an unsupported competing QMP connection.
- **Reason:** QEMU startup and storage admission happen after disk preparation. A reversible pre-launch failure must not delete disk state already transferred from the only known EACS checkpoint. At the same time, arbitrary previous-run metadata is not proof that its pair still exists. A screenshot request must go through the supervisor because it owns the QMP connection for the VM.
- **Verification:** `go test ./internal/qcow2overlay ./internal/supervisor ./internal/vmstart ./cmd/macemu -count=1` passed with the pinned Go 1.26.5 toolchain; tests cover transfer provenance, pre-launch retention, stale ancestor rejection, and the screen-dump control/CLI path. `go vet ./internal/qcow2overlay ./internal/supervisor ./internal/vmstart ./cmd/macemu` passed. Cloud CLI and supervisor builds passed; SHA-256 values are `d6e5177abafa864e3b824262c5f0b97c96d00a4019b7789bac384cb7d266db71` and `b4ab04d94af716b07f5b3f09312674db30d6e02834e85e899d86bc4dabb23400`.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0/M2; EACS resume ownership, stale-run validation, QMP diagnostics.
- **Boundary and next work:** the new logic has not yet been exercised by a real QEMU start failure; the next Cloud run must resume a valid retained pair under a budget exceeding its allocated root, record serial/QMP/screendump evidence, and diagnose the guest reset loop. Do not infer OS_READY, authenticated SSH/file I/O, or native M3 execution from this code, a screenshot, or kernel-entry messages. No physical/remote Mac or macOS CI is a prerequisite. Apple software-use applicability remains unresolved and independent.
- **Evidence:** `../macemu-private/evidence/mv001-eacs-resume-cleanup-2026-12-15-01.md` (SHA-256 `2b7107fde57c38f1cbed53ed2c79053dd9a991219c4c56f4962689c2358ff5c0`); guest logs remain under `../macemu-private/runs/run-20261215T172612Z-5965f37e7b9c3371/` and the later run IDs documented above.


## D-277 · Treat zombie-only Linux QEMU groups as exited

- **Date:** 2026-12-15
- **Status:** implemented; focused supervisor regression, vet, and Cloud CLI/supervisor builds passed.
- **Finding:** Linux `kill(-pgid, 0)` reports a process group containing only unreaped zombies as present. Cleanup evidence needs to distinguish live QEMU processes from zombie entries or a stopped EACS run can be left unfinalized even though no process can use its disks.
- **Decision:** on Linux, scan `/proc` and consider the owned process group clean when it has no live members or live recorded descendants; retain the prior signal-probe behavior on other platforms. Add a focused regression that waits for a helper process to become a zombie before asserting its group is exited.
- **Verification:** `go test ./internal/supervisor -count=1` passed; `go vet ./internal/supervisor`, Linux CLI build, and supervisor build passed. Built CLI SHA-256: `747fc51deeeb78eb72d3a0ecdc78951787d5e14335fedb454611ed5fcc223726`; supervisor SHA-256: `b8f3c03c9f07b7db92bb28e2e223a965d9a8c71891ed62b461442b47160bdd96`. Cloud run `run-20261215T212859Z-281b0b36d712f9d4` later finalized with process and port cleanup verified and the EACS overlay retained.
- **Affected contracts:** SPEC R-001/R-005; Linux supervisor cleanup and EACS state preservation.
- **Boundary and next work:** this closes a host-side cleanup classification defect only. At the time of D-277, the latest guest entered Darwin and an earlier run had an Undefined Instruction record; no OS_READY, account, authenticated SSH/file I/O, native build/run, or M2 acceptance was claimed. D-278 records the later run and its more specific `tzinit` critical-exit diagnosis. No external Mac prerequisite is introduced.


## D-278 · Trace the current reset to tzinit's nonzero exit

- **Date:** 2026-12-16
- **Status:** Cloud guest root cause narrowed to one process exit; executable/arguments and the reason for exit code 2 remain unresolved. M0, M2, and M3 remain open.
- **Finding:** run `run-20261216T001024Z-d4d5cf043ee3869a` passed 3 GiB host preflight, launched the real ARM64 Darwin kernel under the Cloud-local REIMS-enabled QEMU, and loaded the 10,580-byte `restore_config` cpio with six patches. At static XNU `proc_prepareexit` critical-panic call `0xfffffe0008165fd4` plus observed slide `0x18b18000` (`0xfffffe0020c7dfd4` runtime), a hardware breakpoint captured process prefix `tzinit[15] exited`, wait status `0x200` (normal status 2), signal 0, and `p_exit_reason == OS_REASON_NULL`. XNU `proc_handle_critical_exit` invokes panic when `POSIX_SPAWN_PANIC_ON_NON_ZERO_EXIT` is set, matching the subsequent QMP guest-reset loop. The `vfs_switch_root` breakpoint was not reached. GDB could read the kernel process record but returned `E14` for the user stack, so the executable path, argv, and actual cause of `tzinit`'s status 2 are not yet known.
- **Decision:** treat this specific process exit as the active guest blocker. In the next Cloud attempt, recover the exiting task's user mapping and translate its argv/stack through the task map/page tables, or use an equivalent focused guest-side trace. Correlate the process executable and arguments with the condition returning status 2 before changing root-path, BootPolicy, CPU, or disk hypotheses. Keep the attempt bounded and preserve the EACS root/AUX checkpoint.
- **Reason:** kernel entry and a QMP reset do not identify the failure. The breakpoint proves the exact normal exit and XNU panic policy, while the failed user-VA read defines the remaining evidence gap. A process-level cause is more actionable than the older Undefined Instruction observation from a separate run.
- **Verification:** host preflight passed; serial confirmed Cloud QEMU/Ambrosia configuration and kernel entry; GDB captured process registers/record and the XNU critical-exit argument; run status confirmed QEMU exited, process/port cleanup succeeded, and `eacs_overlay_retained=true`. The controlled stop was forced (`guest_shutdown=false`), so it is not a clean guest boot. No guest OS/build identity, account, authenticated SSH/file I/O, or native build/run was observed.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0/M2; EACS retention and Cloud guest bootstrap.
- **Boundary and next work:** this is a real-kernel diagnostic, not M2 completion. Recover `tzinit` executable/argv and status-2 cause; then complete EACS first boot, Setup Assistant/account, SSH and guest file I/O, followed by SDK/compiler installation and native build/run. Do not require a physical or remote Mac. Apple's software-use applicability remains separate and undetermined.
- **Evidence:** `../macemu-private/evidence/mv001-localpolicy-config-load-2026-12-15-01/attempt-tzinit-exit/` contains compressed serial/QMP/QEMU logs, GDB capture, final run status, manifests, and SHA-256 inventory.

## D-279 · Honor VMApple virtio block barrier requests

- **Date:** 2026-12-16
- **Status:** patch built and exercised in a Cloud guest boot; it did not resolve the `tzinit` panic, and its causal relationship to the missing timezone target is unproven.
- **Finding:** the selected QEMU 11.1.50 REIMS source implemented VIRTIO_BLK_T_APPLE_BARRIER by logging that the request was a no-op, immediately returning VIRTIO_BLK_S_OK, and freeing the request. The guest's APFS/EACS metadata depends on write ordering and durability across resets. The latest Cloud run run-20261216T013916Z-378b20d698e69a19 reached real ARM64 XNU, then /usr/libexec/tzinit exited 2 because create_symlink could not find /var/db/timezone/zoneinfo; a direct GDB/page-table trace captured the executable path and failing source/target pair. This is consistent with incomplete persisted Data-volume state, but does not prove the barrier no-op caused the missing path.
- **Decision:** implement the Apple barrier using QEMU's existing asynchronous block flush path, including submission of buffered writes before flush. Keep this patch in the pinned QEMU local patch set. This preserves the guest's requested durability semantics instead of falsely acknowledging completion.
- **Alternatives considered:** the host NBD layer and APFS reader cannot repair a guest-visible missing symlink; the Data volume is encrypted and opaque to the host. Repeating EACS finalization without changing QEMU would not test whether ordering requests are honored. A prior Cloud run did unlock Data and continued after tzinit's system-partition fallback, so an external Mac is not a prerequisite.
- **Verification:** the modified QEMU source compiled and linked in the Cloud Meson tree with the existing staged libraries. The resulting binary reports QEMU 11.1.50, lists vmapple, resolves dynamic libraries, and no longer contains the old no-op message. The tracked patch applies in a dry-run against the saved unmodified source files. sources.lock.json and the supplementary Apple Silicon builder record the new patch digest. Cloud guest run `run-20261216T031947Z-9f44a8c0710edc2e` used this binary, entered ARM64 XNU, then reproduced `tzinit` exit status 2 and a guest reset. The patched QEMU run is genuine kernel execution evidence, but not a successful boot or proof the barrier defect caused this failure.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0/M2; MV-002 QEMU Linux TCG candidate.
- **Next:** investigate the `tzinit` timezone-parent failure while resuming the retained EACS root/AUX pair. If first boot continues, proceed immediately to Setup Assistant, account/SSH, guest file I/O, and native SDK/compiler work inside Cloud. Keep M0/M2/M3 open until their actual evidence exists. Apple software-use applicability remains separate and undetermined.


## D-280 · Finalize EACS in Cloud and resume the exact guest state

- **Date:** 2026-12-16
- **Status:** M0 EACS finalization completed in Cloud; the next boot to Setup Assistant is pending. M0 bootstrap, M2, and M3 remain open.
- **Finding:** patched-QEMU Cloud run `run-20261216T031947Z-9f44a8c0710edc2e` entered ARM64 XNU, then `/usr/libexec/tzinit` exited normally with status 2 (`wait status 0x200`). XNU's critical-child policy panicked and QMP recorded guest resets. The prior user-page-table trace ties this to `create_symlink` returning ENOENT for `/usr/share/zoneinfo.default` → `/var/db/timezone/zoneinfo`; a missing destination parent or Data-volume setup/order issue is plausible but not yet proven. The root overlay and AUX state from the run were retained. With the pinned helper and Cloud-built QEMU image/network utilities configured, `finish-eacs` exited 0 against that exact retained state and printed: `.../eacs-finish is ready for its next boot, to Setup Assistant`.
- **Decision:** resume the retained run's root/AUX state with the current Cloud CLI and supervisor, preserving its first-boot changes; do not return to the immutable pre-EACS base or require an external Mac. Use a bounded 3 GiB/416 MiB qualification request and capture serial, QMP, and REIMS output. If the screen remains black, diagnose REIMS pipeline/input independently while preserving serial-driven progress.
- **Reason:** EACS's helper needs the live first-boot root state and AUX/NVRAM state after Data creation. Re-running the restore or discarding the overlay would lose that checkpoint. The helper's successful exit is evidence of finalization only; Setup Assistant, account creation, authenticated SSH, guest file I/O, and native execution still need direct Cloud evidence.
- **Verification:** `finish-eacs` exit status 0; stdout explicitly says it is ready for the next boot to Setup Assistant. The source root overlay was retained with the pre-finish QCOW2 backup, and the updated `aux.img` plus `aux.img.trimmed` were copied back to the retained run directory. The VM run record shows no guest shutdown and `eacs_overlay_retained=true`; run stop used QMP quit and process/port cleanup was verified. No OS/build identity, SSH, file I/O, or M3 evidence is claimed.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0/M2; Cloud EACS resume and Setup Assistant bootstrap.
- **Evidence:** `../macemu-private/evidence/mv001-virtio-barrier-flush-2026-12-16-01/resume-031214-at-3000mib-448mib-reims/`, including `eacs-finish/finish-eacs.stdout.log`, exit code, QCOW2 metadata and backup, the `observed-run-031947/` run journal, serial/QMP/GDB logs, and stop result.


## D-281 · Extend resumed root capacity without copying retained disks

- **Date:** 2026-12-16
- **Status:** implementation and focused Cloud tests passed; a live Cloud guest exercised the corrected export. The NBD range failure did not recur, while the resumed disk reset on APFS checkpoint corruption. Recovery from a clean EACS checkpoint remains open.
- **Finding:** run `run-20261216T052744Z-b34a6aec57daadb6` executed Darwin 23.6.0 ARM64_VMAPPLE, launchd, and EACS Data-volume setup. Its root QCOW2 NBD export measured 269,484,032 bytes. QEMU issued a write at offset 269,266,944 for 376,832 bytes, ending at 269,643,776; NBD rejected it as out-of-range `Invalid argument` with `nospace=false`. APFS I/O/checksum errors followed. The durable journal outcome is `CANCELLED`, and this root/AUX pair is not treated as a clean checkpoint.
- **Decision:** when resuming retained EACS disks, extend the final NBD shard's append-only tail and atomically increase the descriptor's logical size. Keep the existing root bytes and AUX in place instead of allocating copies. Permit a shard file to be longer than its durable descriptor so an interrupted tail extension is recoverable; descriptor size remains authoritative. Budget only newly allocated bytes above the retained root baseline and do not charge a transferred AUX as a copy.
- **Reason:** this is an exact export-boundary failure that can be corrected without re-downloading the IPSW or restoring the entire image. Copying the retained root/AUX would exceed tight Cloud headroom and is unnecessary for append-only expansion. A failure after extending the shard but before descriptor replacement must leave the original logical disk readable and repairable.
- **Verification:** Go 1.26.5 focused descriptor and supervisor budget tests passed. The pinned-QEMU qcow2/NBD integration test grew a 16 MiB root to 32 MiB, then wrote/read through QEMU successfully. Cloud CLI and supervisor builds succeeded. Live Cloud run `run-20261216T062926Z-3d7abc411c492002` extended its retained NBD export from 269,484,032 to 402,653,184 bytes, passed storage admission with 134,217,728 bytes retained, and launched Darwin 23.6.0 ARM64_VMAPPLE. No out-of-range NBD request or QMP block I/O error occurred. Serial reported APFS `disk0s2` checkpoint checksum errors, `failed to find valid checkpoint`, and guest reset; the captured REIMS screen was black. This is live implementation evidence but not M2 acceptance.
- **Affected contracts:** SPEC R-001/R-005; MV-001 M0/M2; striped NBD descriptor recovery, retained EACS expansion, and resume storage admission.
- **Next:** restore the independent pre-finalization root/AUX checkpoint captured from run `run-20261216T031947Z-9f44a8c0710edc2e`, reconnect its QCOW2 backing to the verified immutable tuple inside Cloud, run the pinned EACS finisher against that same pair, then boot at the larger export. Diagnose APFS corruption separately from the now-fixed NBD capacity boundary. Keep M0/M2/M3 open until actual guest identity, authenticated SSH/file I/O, and a native macOS build/run are recorded. No physical/remote Mac or macOS CI prerequisite is introduced.


## D-282 · Diagnose normal-boot logd exits inside Cloud

- **Date:** 2026-12-16
- **Status:** active Cloud investigation; M0, M2, and M3 remain open.
- **Finding:** Cloud run `run-20261216T083325Z-7c6e514226b774a6` booted normally without `-s`, unlocked/mounted the Data volume, and reached `Early boot complete. Continuing system boot.` Launchd then repeatedly restarted `logd`; the REIMS screendump was black. Resuming the retained EACS state as `run-20261216T084224Z-4599541e3785b5f9` allowed inspection from the guest's single-user shell. It confirmed macOS 14.6.1 / build 23G93 / Darwin 23.6.0 / `RELEASE_ARM64_VMAPPLE` / ARM64 / `Apple M1 (Virtual)`. The writable Data volume is `/dev/disk3s6`, 27 GiB with 133 MiB used. `/private/var/db/diagnostics` and `uuidtext` exist; account, launchd database, keychain, and DiagnosticReports paths are absent.
- **Diagnostic boundary:** in single-user mode, launchd has not loaded `com.apple.logd`, so `launchctl debug system/com.apple.logd` returns service-not-found (113). Directly executing `/usr/libexec/logd` from the shell is terminated by AMFI's launch constraint. These results do not explain the launchd-owned normal-boot crashes. Earlier manual firmlink/localtime repairs and launchd helper experiments did not make `logd` stay running; repeating them without new evidence is not the next action.
- **Decision:** continue all M0/M2/M3 work in Cloud. Use the existing QEMU GDB wrapper and a focused guest process-exit capture to inspect the real launchd-owned `logd` task, then resolve first-run initialization and continue into account/Remote Login bootstrap. After that, capture guest OS identity, authenticated SSH and file I/O, then install the guest SDK/compiler and capture a native build/run. Do not convert this service failure into an external-Mac prerequisite.
- **Cloud boundary:** current run passed preflight with 2,880 MiB guest RAM, 7,453,374,768 cgroup bytes available, and a 154,656,768-byte planned storage peak against 609,751,040 available before the retained margin. `/workspace` remains low on free space, but storage was not the cause of this boot's `logd` exits. Apple software-use applicability remains undetermined and separate from technical implementation.
- **Evidence:** `../macemu-private/evidence/mv001-normalboot-logd-loop-2026-12-16-01/` and `../macemu-private/evidence/mv001-logd-firstboot-diagnostics-2026-12-16-01/` contain serial/QMP/screenshots/preflight snapshots. No completed Setup Assistant, account, authenticated SSH/file I/O, OS_READY, SDK/compiler install, or native build/run is claimed.


## D-283 · Separate transient BaseSystem pivot from a RecoveryOS boot

- **Date:** 2026-12-16
- **Status:** two Cloud runs recorded the boot/pivot behavior; RecoveryOS selection, normal-boot `logd` cause, and M0/M2/M3 remain open.
- **Finding:** in `run-20261216T095302Z-fd46cf063d2447e9`, offline AUX NVRAM edits set `recovery-boot-mode=ssv-seal-broken` and the installed System volume UUID as `recovery-broken-seal-uuid`. Without single-user boot arguments, XNU mounted the signed `arm64eBaseSystem.dmg` and switched root to `/System/Volumes/BaseSystem`; the guest launchd reported `BaseSystem environment starting`. Seconds later launchd ran `Auto pivot root unlock`, switched root back to `/System/Volumes/macOS`, mounted the encrypted Data volume, and continued ordinary System startup. Therefore the BaseSystem mount is a transient boot stage, not evidence that the guest remained in RecoveryOS. The earlier interpretation of this signal as a persistent RecoveryOS boot is superseded. `csrutil disable` was not executed; single-user System mode had already reported that it must run from RecoveryOS.
- **Finding:** `run-20261216T095912Z-3b71aa2083d42ac3` repeated the boot with `--qualification-display reims`; the executed QEMU binary contains and launched `reims-graphics-pci`. The screen remained black through the normal-System pivot and `Early boot complete`; the serial capture contains no `WindowServer` or `loginwindow` launch, and launchd again restarted `logd`. Thus enabling the virtual GPU alone did not produce an interactive guest. This leaves a guest service/startup issue as well as a Recovery-selection issue, rather than a keyboard-only gap.
- **Decision:** do not mark RecoveryOS or GUI readiness from a BaseSystem mount, a QEMU graphics flag, or a successful screendump request. Require persistent guest identity from the Recovery environment (or an equivalent guest-side `csrutil` result) before claiming RecoveryOS access. Continue M0→M2→M3 in Cloud; test a materially different Recovery selector/root-pivot or headless first-account bootstrap, while capturing the real `logd` exit reason. No Apple Silicon host, external Mac, remote Mac server, or macOS CI is a prerequisite. Apple software-use applicability remains separate and undetermined.
- **Cloud capacity:** the graphics-enabled run passed host preflight with 2,880 MiB guest RAM and a 256 MiB guest-write limit; planned storage peak was 154,382,336 bytes against 504,958,976 bytes available, preserving 134,217,728 bytes. The resource envelope allowed QEMU and the guest to run; it did not cause the black display or `logd` restart loop.
- **Evidence:** serial, QMP, runtime, preflight, QEMU stderr, and screen capture are in `../macemu-private/evidence/mv001-recovery-gui-and-system-pivot-2026-12-16-01/`; the preceding graphics-off pivot run is in `../macemu-private/evidence/mv001-ssv-recovery-pivot-2026-12-16-01/`. Both runs were stopped with QEMU exit verified and `eacs_overlay_retained=true`. No persistent RecoveryOS session, Setup Assistant completion, account, SSH/file I/O, OS_READY, toolchain install, native build, or native execution is claimed.


## D-284 · Establish a Cloud-local Data-volume bootstrap path

- **Date:** 2026-12-16
- **Status:** encrypted Data unlock and direct writes are demonstrated in Cloud; automatic first-account bootstrap, SSH, and M0/M2/M3 remain open.
- **Finding:** in single-user Cloud run `run-20261216T101400Z-0671ab8c8c9379d4`, `/sbin/mount -P 2` unlocked the encrypted Data volume `/dev/disk3s6`; a create/read/delete probe under `/System/Volumes/Data/private/var/db` succeeded. In `run-20261216T102818Z-4d1e89c7a7c1bb0f`, a Data-backed LaunchDaemon passed `plutil -lint`; manually running `launchctl bootstrap system` executed its script as uid 0 and wrote a marker plus `id` output. This verifies guest Data writes and manual root job execution without a Mac host.
- **Finding:** cold normal boot `run-20261216T103522Z-af07a290d253fab2` used `boot-args=serial=3 -v`, mounted Data from launchd, and reached `Early boot complete`. It logged `setup_rosv_data:823: failed to stitch firmlinks ... (c002)` and the `logd` restart loop. A subsequent single-user inspection in `run-20261216T103806Z-fdce55a1b5e44faf` found no marker from the cold boot, so the Data-backed RunAtLoad job did not auto-run. The firmlink error and missing autoload are correlated startup failures; this evidence does not yet prove one caused the other.
- **Finding:** `dscl . -read /Users/root` returned `eServerError` in single-user mode because OpenDirectory services were unavailable. Manually bootstrapped `com.apple.opendirectoryd` started, then terminated with `SIGTRAP` amid repeated lookups for the missing `com.apple.SystemConfiguration.configd` service. This is a single-user service-dependency limitation and does not prove that OpenDirectory fails in a normal boot.
- **Finding:** in `run-20261216T104901Z-8923b025150b4616`, manually bootstrapping the actual `/System/Library/LaunchDaemons/com.apple.configd.plist` produced launchd `Bootstrap succeeded` and `service state: running`. Bootstrapping OpenDirectory afterward still resulted in `SIGTRAP` within about one second. Starting configd alone is insufficient to make the user-directory API work in single-user mode; remaining dependencies or another OpenDirectory failure need a guest-side cause capture.
- **Decision:** keep first-run account and Remote Login initialization on the Cloud critical path. Diagnose the Data firmlink `c002` failure and why the cold normal system does not load the Data-backed daemon; then resolve the remaining OpenDirectory startup dependencies and automate account creation and SSH. Use single-user for Data inspection and focused service startup; do not count `exit` from that mode as an independent normal-mode service-load test. RecoveryOS selection and GUI investigation remain secondary while a headless Cloud bootstrap can be made to work. Do not treat this work as M0 completion, M2 acceptance, authenticated SSH, or native M3 execution.
- **Cloud boundary:** the image, encrypted Data volume, QEMU, and guest all ran inside the Codex Cloud Linux executor. The probe did not require external network access or an Apple Silicon host. Apple software-use applicability remains undetermined and separate from these technical findings.
- **Evidence:** `../macemu-private/evidence/mv001-data-cloud-bootstrap-2026-12-16-01/` contains the six serial captures, status journals, and run notes. Runs were stopped with verified QEMU cleanup and `eacs_overlay_retained=true`. No account, authenticated SSH/file I/O, Setup Assistant completion, OS_READY, SDK/compiler install, native build, or native execution is claimed.


## D-285 · Test authenticated-root NVRAM and Recovery selection inside Cloud

- **Date:** 2026-12-16
- **Status:** Cloud guest accepted the targeted NVRAM value, but writable-system access and persistent RecoveryOS boot remain unresolved. M0, M2, and M3 remain open.
- **Finding:** retained AUX checkpoint `run-20261216T105754Z-e57f798c1f003ecb` had valid CHRP banks at generations 26 and 135, with no `csr-active-config`. A reversible offline edit copied the newer bank to the stale bank, set only `CSR_ALLOW_UNAUTHENTICATED_ROOT` (`1<<11`, `0x800`), advanced its generation and recalculated Adler-32; the original highest-generation bank remained as fallback. Cloud run `run-20261216T111726Z-4be21ba00ea95d0b` resumed that state and booted the real Darwin 23.6.0 `ARM64_VMAPPLE` kernel to a single-user shell. Guest `nvram -p` listed `csr-active-config %7f%08%00%00`; direct `nvram csr-active-config` returned `data was not found`, an inconsistent CLI result that should be investigated. `csrutil status` still reported SIP enabled, and `/sbin/mount -uw /` still failed with APFS `Permission denied`. `/sbin/mount -P 2` unlocked Data, but `setup_rosv_data` again logged `failed to stitch firmlinks ... (c002)`; `/System/Volumes/Data/Users` was empty.
- **Recovery finding:** `csrutil authenticated-root disable` refused with “This tool needs to be executed from Recovery OS.” `/bin/launchctl reboot recovery` triggered a real reset, but firmware returned to the installed macOS single-user boot (`serial=3 -v -s`) rather than remaining in RecoveryOS. This does not establish that RecoveryOS cannot boot; the selection/root-pivot path remains to be resolved.
- **Cloud capacity:** two preflight retries exposed operation-specific limits. A 2,880 MiB guest was short on memory by 4,358,464 bytes; 2,816 MiB passed with 7,310,650,152 bytes available. The default 1 GiB write budget required 959,037,440 bytes against 466,132,992 available. Reducing the total write cap to 512 MiB passed with a 422,166,528-byte planned peak against 466,100,224 available, including the 134,217,728-byte retained floor. The QEMU run then booted; the write cap had about 44 MiB of preflight margin.
- **Decision:** keep only the targeted CSR bit change in the retained Cloud AUX checkpoint; do not broaden this probe to disabling all SIP. Next, obtain a persistent RecoveryOS environment or another Cloud-native first-run path, identify the firmlink setup failure, and make normal boot load the account/SSH bootstrap job. The disk-full/memory-preflight results are capacity inputs, not reasons to delegate execution to another host.
- **Boundary:** actual macOS kernel/shell execution and guest NVRAM readout were observed. No authenticated-root disablement, writable system mount, normal OS_READY, account, authenticated SSH, SSH file I/O, or native build/run is established. Apple software-use applicability remains undetermined and separate from this technical work.
- **Evidence:** `../macemu-private/evidence/mv001-sip-authroot-cloud-probe-2026-12-16-01/` contains serial, host preflight, daemon config, and final status. The stopped run reports `process_cleanup_verified=true` and `eacs_overlay_retained=true`. The active checkpoint AUX SHA-256 is `e6a65264fa286fb70e8767b7932150a0d80d4b8ca18b6a89ee074ae09a3ee237`; the pre-edit backup SHA-256 is `4dbaf0a4323efcd4e3feee7bb102be8a0f3beb647bba958695d8222be6e82aa0`.


## D-286 · Correct the Cloud firmware `lp-sip1` boolean width

- **Date:** 2026-12-16
- **Status:** the corrected candidate boots the real Darwin ARM64 guest; SIP/authenticated-root state and writable-system access remain unresolved.
- **Finding:** XNU's `lp-sip1` reader treats the device-tree property as a 32-bit boolean and rejects a one-byte payload. The earlier firmware encoded `1` as one byte. The tracked [Ambrosia patch](../patches/ambrosia-cloud-recovery-write-access.patch) now writes little-endian `uint32(1)`; [the Cloud build script](../scripts/build-cloud-recovery-write-access-firmware.sh) pins/builds the candidate. Firmware SHA-256: `39834aaa349a50e1073cda7338c66f8215627b7d4bd4a506b2d9ea64728b9cc1`.
- **Verification:** Cloud run `run-20261216T123946Z-de24ca03f25ebe3e` reached a real Darwin 23.6.0 `RELEASE_ARM64_VMAPPLE` single-user shell. The follow-up normal boot `run-20261216T124835Z-a44b8de5b5902195` created the APFS Data volume and completed EACS migration, then reset and panicked because BootPolicy could not find policy nonces in NVRAM. This separates the previous malformed firmware-property issue from the later EACS reboot failure.
- **Boundary:** `csrutil status` still reported SIP enabled, and `/` was not writable. The candidate does not establish authenticated-root disablement or a qualified security-policy configuration. No Setup Assistant, account, authenticated SSH, guest file I/O, or native execution is claimed. M0/M2/M3 remain open. See private evidence `../macemu-private/evidence/mv001-lp-sip1-u32-boot-2026-12-16-01/` and `../macemu-private/evidence/mv001-eacs-reset-bootpolicy-nonce-2026-12-16-01/`.

## D-287 · Restore EACS BootPolicy nonces and resume the retained Cloud guest

- **Date:** 2026-12-16
- **Status:** the observed BootPolicy panic was repaired on the exact retained Cloud root/AUX pair; normal boot continues through Data unlock and corecrypto FIPS POST. Setup Assistant/OS_READY, SSH, and native execution remain open.
- **Finding:** after EACS created and mounted encrypted Data (`disk3s6`, Data role `0x40`), it logged that NVRAM was wiped. Its automatic reboot panicked repeatedly with `BootPolicy: no policy nonces in NVRAM`; the retained overlay and AUX were intact. The root QCOW2 references an ephemeral raw base-NBD URI, so standalone `qemu-img` cannot open it after shutdown. Existing base and overlay stripe descriptors provide the complete data without materializing either the IPSW or the 32 GiB guest disk.
- **Decision:** keep the post-EACS guest root, restore the BootPolicy policy-nonce entries from the exact restore snapshots, and resume that root. Do not replace it with the immutable base. Preserve a `macemu-pre-eacs-nonce-repair` QCOW2 snapshot before mutation. Recreate the base and overlay raw-NBD services from their descriptors, invoke the pinned `reims-restore finish-eacs --disk-nbd-socket` against a private staging directory, then move its trimmed AUX result back to the retained run.
- **Verification:** `isc.pre-eacs` and `aux.pre-eacs` matched the attempt-21 restore outputs (SHA-256 `f0e082c5216f5dd0659cc7f6dc866f75b4aea0f21615bd9c3c0116b17c5a5215` and `94aaf5f1ddd3166d9e64b4b3a0ddaa98d73a74efdc5524161ea2f2100278a21d`). Pinned `reims-restore finish-eacs` exited 0 and reported the disk ready for its next boot to Setup Assistant. The restored `aux.img.trimmed` SHA-256 is `63cabda96f42587acd59290ec4d685a30cc889f78b5473fc74446af8d4010854`. MacEmu resumed the same underlying pair as run `run-20261216T131952Z-87f2f2b65d831441`, with the REIMS display device enabled, 2,816 MiB guest RAM, and a 512 MiB root-write cap. Serial reports Darwin 23.6.0 `RELEASE_ARM64_VMAPPLE`, Data unlocked and mounted, no EACS/Template Migration cookie, and all corecrypto FIPS POST checks passed. At the latest observation QEMU was still running; WindowServer, Setup Assistant, and OS_READY were not confirmed.
- **Next work:** capture whether this normal boot reaches Setup Assistant. Productize the Cloud-side EACS finish operation so callers can reattach the descriptor-backed base and overlay, restore policy nonces automatically, and resume without manual socket reconstruction. Then complete first account/Remote Login, authenticated SSH and guest file I/O, and in-guest SDK/compiler/native build/run. Do not infer a required external Mac from the missing automatic handoff.
- **Boundary:** this is real Cloud guest progress, not M2 acceptance. No guest account, authenticated SSH/file I/O, in-guest SDK/compiler, native macOS build, or native execution is evidenced yet. Apple software-use applicability remains undetermined and separate. Evidence and compressed before/after AUX backups: `../macemu-private/evidence/mv001-eacs-bootpolicy-nonce-repair-2026-12-16-01/`.

## D-288 · Recover the Cloud guest after writable-overlay capacity exhaustion

- **Date:** 2026-12-16
- **Status:** the 512 MiB cap failure is understood. The 768 MiB retry was stopped after a WindowServer crash loop; its writes were later discarded by D-289 snapshot rollback. The current 1 GiB Cloud retry is active.
- **Finding:** run `run-20261216T131952Z-87f2f2b65d831441` booted Darwin 23.6.0 `RELEASE_ARM64_VMAPPLE`, unlocked Data, and passed corecrypto FIPS, then exceeded its explicit 512 MiB root NBD export. QMP reported out-of-range root writes with `Invalid argument` and `nospace=false`; APFS I/O/checkpoint errors and WindowServer failures followed. This was the configured export boundary, not proof that the Cloud volume was physically full. The root shard was exactly 536,870,912 bytes. MacEmu's stop left the journal unfinished; supervisor recovery finalized it as `HOST_INTERRUPTED` while retaining the root/AUX pair.
- **Decision:** preserve and extend the retained striped QCOW2 overlay in place; do not copy the 32 GiB logical root or repeat the Apple restore. On resume, if the pinned QCOW2 check reports only leaked clusters, repair leaks with `qemu-img check -r leaks`, then require a clean second check before boot. Increase the run's root export to cover measured writes while preserving the explicit Cloud free-space floor.
- **Verification:** an initial resume attempt `run-20261216T134109Z-86802622c0a20b75` did not start QEMU because the retained QCOW2 had 30 leaked clusters at its 512 MiB end; the checker reported zero corruptions. Pinned `qemu-img check -r leaks` repaired all 30 and its subsequent check reported no errors. Run `run-20261216T134537Z-80f18b2b5e4d71f7` extended the same root descriptor to 768 MiB and passed early boot with no NBD error, but repeatedly crashed WindowServer; QEMU was stopped with guest shutdown false before the export filled. D-289 reverts those writes. The 512 MiB cap failure and QEMU shutdown evidence remain recorded as the root capacity finding.
- **Boundary and next work:** 512 MiB was insufficient for this guest's writes; 768 MiB prevented NBD overflow but did not yield UI readiness. The Cloud retry with a 1 GiB export is recorded in D-289. Continue diagnosing guest UI/normal boot, then configure the first account, Remote Login, authenticated SSH/file I/O, and the in-guest SDK/compiler/native build and run. No M2/M3 success or external-Mac prerequisite is inferred. Apple software-use applicability remains separate and undetermined.
- **Evidence:** private run logs `../macemu-private/evidence/mv001-eacs-bootpolicy-nonce-repair-2026-12-16-01/run-131952/` and `../macemu-private/evidence/mv001-qcow2-leak-repair-2026-12-16-01/`; 768 MiB run `run-20261216T134537Z-80f18b2b5e4d71f7/`.

## D-289 · Restore a clean EACS checkpoint and resume the Cloud guest

- **Date:** 2026-12-16
- **Status:** the 1 GiB Cloud run `run-20261216T142031Z-767e2c23a735e6de` was stopped after repeated WindowServer crashes while QEMU still reported no NBD range error. It did not reach Setup Assistant/OS_READY.
- **Finding:** the 768 MiB run was using a disk already exposed to the prior 512 MiB out-of-range writes. The internal `macemu-pre-eacs-nonce-repair` checkpoint existed before the first `finish-eacs` mutation. Reverting it removed the later APFS write history and reduced QCOW2 physical allocation from 770,162,688 to 219,590,656 bytes. Replacing AUX with its matching pre-finish backup restored hash `3fd023170a4931a3bb254dce1e9174ad2d942c46bddb7d40b3126d9e67760a8e`; `isc.pre-eacs` and `aux.pre-eacs` still matched the attempt-21 restore outputs.
- **Decision:** preserve the original range-backed base and 32 GiB sparse QCOW2 overlay. Revert only to the known EACS checkpoint, restore its matching AUX, rerun pinned Cloud `finish-eacs --disk-nbd-socket`, and grow the per-run writable export. Do not redownload or flatten the IPSW/disk. Treat the first-account/network/display path as Cloud implementation work; this runtime currently passes `-nic none`.
- **Verification:** pinned `finish-eacs` exited 0 and reported the disk ready for Setup Assistant; its final trimmed AUX SHA-256 `63cabda96f42587acd59290ec4d685a30cc889f78b5473fc74446af8d4010854` matches the prior successful finalization. Pinned `qemu-img check -f qcow2` reported no errors. A first 1 GiB attempt `run-20261216T141820Z-726184c381ea167f` correctly blocked before QEMU: 989,249,536 bytes planned vs 942,350,336 available, short by 46,899,200. After removing the duplicate prior EACS staging files (their contents were checked against private compressed backups), run `run-20261216T142031Z-767e2c23a735e6de` passed storage preflight with 1,009,446,912 available and a 1,073,741,824-byte root export. Serial reached early boot complete with no NBD range/block-I/O errors, but WindowServer crashed repeatedly (`Too many corpses being created`; PIDs 293, 336, and 351 among others); QMP captures were black. Serial also reports `setup_rosv_data: failed to stitch firmlinks ... (c002)` for root `/dev/disk3s1`, followed by APFS `disk3 mount no firmlinks`, though encrypted Data `/dev/disk3s6` unlocked and mounted. QEMU's REIMS diagnostics report zero graphics pipelines created, a secondary unconfirmed clue. MacEmu stopped the run before its export filled at 753,999,872 allocated bytes. QEMU exited 0 but guest shutdown was false; the overlay was retained, and pinned `qemu-img check` reported no errors.
- **Boundary and next work:** the checkpoint rollback repaired the storage state enough to retry, and the 1 GiB export reached early boot without NBD errors. The next diagnosis targets Data/System firmlink setup and first-run service initialization; WindowServer's missing OpenDirectory membership lookup is correlated, not yet proven causal. Investigate that path before another graphics-only change, then resume a Cloud normal boot and implement first-account/network bootstrap. OS_READY, authenticated SSH/file I/O, and native build/run are not claimed. An external Mac is not a completion dependency.
- **Evidence:** `../macemu-private/evidence/mv001-eacs-retry-clean-snapshot-2026-12-16-01/`, failed preflight `run-20261216T141820Z-726184c381ea167f/`, and archived run `/dev/shm/macemu-runs/run-20261216T142031Z-767e2c23a735e6de/` with private copy `../macemu-private/evidence/mv001-clean-eacs-1g-retry-2026-12-16-01/`.

## D-290 · Narrow the Cloud APFS stitch and first-run timezone failures

- **Date:** 2026-12-16
- **Status:** the Cloud guest reaches normal launchd and `Early boot complete` after single-user exit, but APFS stitch, timezone initialization, WindowServer, first account, SSH, and M3 remain unresolved.
- **Finding:** in Cloud runs `run-20261216T145703Z-fc2bb05914bdf3f2` and `run-20261216T151059Z-ae82230f3dea5363`, the kernel found Data `/dev/disk3s6` role `0x40` in the same APFS group as System `/dev/disk3s1` role `0x1`. The volume UUIDs were recorded, Data `fsck_apfs -n -l -g` and System `fsck_apfs -n -l -S -g` each reported the volume appeared OK, and the stock firmlink map was present. Direct `/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util -t` returned status 252 and `c002`.
- **Finding:** normal launchd transition in `run-20261216T152356Z-4b2631c11a965b33` again logged `setup_rosv_data: failed to stitch firmlinks ... (c002)` after Data was already mounted. All stock Data firmlink targets existed except `AppleInternal`; creating the empty target did not change the error. The boot then mounted the other APFS volumes, passed FIPS POST, and reached `Early boot complete`, so `c002` is not by itself a fatal boot gate. Serial next reported `tzinit: Unable to locate data; resetting to system partition`, and repeatedly relaunched WindowServer (including PIDs 125, 231, 262, 291, 313, 323, 345, and 354) with AMFI core-dump denials.
- **Finding:** in `run-20261216T153547Z-20deaa7445533ddd`, Data `/private/etc/synthetic.conf` and `synthetic.d` were absent; Data `private/var/db/timezone/zoneinfo` points to `/usr/share/zoneinfo.default`, while `localtime` is absent. The timezone directory is read-only and a single-user symlink creation attempt returned `Operation not permitted`. Kernel logs also report unknown APFS ioctl `_IOW('X', 2, 48)` (`0x80305802`) from PID 87 on System, Data, and Preboot devices. This gives two concrete Cloud investigation targets, but neither is proven to cause the earlier `tzinit` exit-2 panic recorded in D-279.
- **Decision:** do not treat role/group absence, stock target absence, or volume corruption as the current cause. Next identify PID 87 and the rejected APFS ioctl, and resolve the protected timezone/Data setup through a Cloud Recovery/root-pivot or supported headless first-boot path. Then make normal boot load a first-account bootstrap. Keep QEMU display support as a Setup Assistant input dependency; it does not replace headless provisioning. Continue all M0/M2/M3 work in Cloud.
- **Cloud capacity:** a default resumed 1 GiB growth cap needed 454,705,152 bytes against 447,291,392 available (short by 7,413,760). An 896 MiB cap passed preflight at 320,487,424 planned vs 447,258,624 available and enabled the normal-launchd probe. An 850 MiB single-user probe planned 268,546,048 vs 443,105,280 available. This is a measured per-run reservation adjustment, not Cloud disk expansion. Guest execution remained TCG on 4 vCPUs and 2,688 MiB; no external executor was used.
- **Boundary:** Darwin, the APFS volume roles, and normal launchd progress were observed inside Codex Cloud. These runs did not produce OS_READY, a stable GUI/session, a guest account, authenticated SSH/file I/O, or a native macOS build/run. Apple software-use applicability remains undetermined and separate from technical feasibility.
- **Evidence:** private captures `../macemu-private/evidence/mv001-apfs-system-check-singleuser-2026-12-16-01/`, `../macemu-private/evidence/mv001-apfs-dir-target-normalboot-2026-12-16-01/`, and `../macemu-private/evidence/mv001-tzinit-data-probe-2026-12-16-01/`.

## D-291 · Set the Apple Silicon CSR filesystem bit through LocalPolicy

- **Date:** 2026-12-17
- **Status:** the Cloud guest now permits Data-volume writes in a protected path. Normal boot still cannot stitch the APFS Data volume into the System shadow root, so M2 is not accepted.
- **Finding:** the NVRAM-only `csr-active-config=0x2` edit was visible in `nvram -p`, but `csrutil` remained enabled and writes under Data's root-owned `0555` timezone directory were denied. The Cloud guest kernel identifies as XNU `10063.141.2~1/RELEASE_ARM64_VMAPPLE`; matching public XNU source tag `xnu-10063.141.1` shows ARM64 `csr_bootstrap` reads `/chosen/asmb/lp-sip0` as an eight-byte unsigned value and uses its low 32 bits as the CSR mask. It separately derives `CSR_ALLOW_UNAUTHENTICATED_ROOT` from the four-byte `lp-sip1` boolean. `CSR_ALLOW_UNRESTRICTED_FS` is bit `0x2`.
- **Implementation:** updated the Cloud Ambrosia firmware patch to set `lp-sip0` to little-endian u64 `2`, preserving the existing `lp-sip1=1` candidate behavior. Updated its build manifest to name the security profile accurately and the builder to accept an explicit object-copy tool and measured scratch minimum. The candidate was compiled inside Cloud using official Rust 1.101.0-nightly target libraries and Debian AArch64 binutils; it is marked unqualified because the pinned Rust 1.99.1 toolchain was not available. Firmware SHA-256: `326de1d4718e28967ceeb330dadf4a1bd4dc6a6b757f5cac9c59084993cb1b26`. The locked production source/toolchain record was not changed.
- **Verification:** in Cloud run `run-20261216T164525Z-9ae55590121c6245`, guest `ioreg` reported `lp-sip0=<0200000000000000>` and `lp-sip1=<01000000>`. A disposable file was created and removed in `/System/Volumes/Data/private/var/db/timezone` while the directory remained `0555`; this proves the filesystem CSR bit took effect despite the coarse `csrutil status: enabled` output. After leaving single-user mode, APFS found Data role `0x40` and mounted it at `/System/Volumes/Data`, but `fs_add_symlink_to_shadow_root` failed with `EEXIST` for inode `0x1000000000000001`; `setup_rosv_data` logged `c002`, `get_tmp_path` rejected `/System/Volumes/Data`, and `tzinit` reset to the System partition. Launchd reached `Early boot complete`; WindowServer did not establish a usable session.
- **Decision and next work:** keep the `lp-sip0=2` candidate as a narrow Cloud provisioning experiment and do not treat an NVRAM `csr-active-config` edit or the string `SIP enabled` as proof of the effective mask. Investigate which firmlink/shadow-root pathname owns inode `0x1000000000000001`, why the mounted Data volume is not accepted by `tzinit`, and whether the collision is caused by a stale System placeholder, incorrect firmlink table/state, or APFS mount sequence. Continue first-account, network/SSH, and in-guest toolchain work entirely in Cloud after normal Data integration is usable.
- **Boundary and evidence:** this is real Cloud guest file I/O but not authenticated SSH, OS_READY, M2 acceptance, or M3. Evidence and the unqualified candidate build manifest are in `../macemu-private/evidence/mv001-csr-fs-write-probe-2026-12-17-01/` and `../macemu-private/backend/ambrosia-vmapple-tcg-cloud-lp-sip0/`. External Mac/macOS CI remains unnecessary; Apple image-use applicability remains undetermined and separate.

## D-292 · Accept Cloud P0 readiness and investigate bounded Swift toolchain staging

- **Date:** 2026-12-17
- **Status:** M2 P0 accepted on the Cloud QEMU TCG guest. The required fixed Swift native-smoke v1 remains open.
- **M2 evidence:** run run-20261216T184041Z-905439f5873551f9 reported macOS 14.6.1/23G93, Darwin 23.6.0 RELEASE_ARM64_VMAPPLE, arm64 and VirtualMac2,1 / Apple M1 (Virtual). Strict host-key-verified root SSH succeeded. The guest created, read, hashed and deleted a file on its APFS Data volume. Serial, QMP, runtime, preflight and SSH proof are preserved in ../macemu-private/evidence/mv001-cloud-native-build-2026-12-17-01/.
- **Native build experiment:** the guest APFS RAM disk was 512 MiB. Zig 0.13.0 was fetched from its official ARM64 macOS release (44,892,040 bytes; SHA-256 46fae219656545dfaf4dce12fb4e8685cec5b51d721beee9389ab4194d43394c). An Apple-signed 14.4 SDK package from macOS 14-compatible catalog product 052-59890 was signature-checked in the guest. A selected SDK subset containing SDKSettings.plist, usr/include, and usr/lib .tbd stubs was installed on the RAM disk. The guest used that sysroot to build an arm64 Mach-O C program and executed it successfully. This is actual macOS native execution, but not the fixed Swift 6.2.4 native-smoke v1, so it does not close M3.
- **Storage finding:** the full pinned Swift package is 1,727,023,063 bytes and declares 6,377,511,936 bytes installed; this is larger than the current 850 MiB writable root overlay and measured host free storage. A 512 MiB guest RAM disk supports compiler/SDK experiments but is not persistent. The next Cloud design is selective streaming/extraction or a guest-recognized data device, not a full install into the bounded root overlay.
- **Device finding:** QEMU attached a standard virtio-blk-pci raw sidecar, but guest diskutil did not enumerate it. The guest recognizes the Apple-specific root/AUX VirtIO devices; do not treat the generic sidecar as working storage. Investigate a guest-supported transport such as USB mass storage or add a valid VMApple data role, then verify through guest diskutil and file I/O before adopting it.
- **Network finding:** the Cloud host can fetch official Apple/Zig artifacts through its egress proxy and stream them to the guest over authenticated SSH. Guest direct softwareupdate/Apple service access still fails due QEMU user-network routing/proxy configuration. Fix that path within Cloud; no external Mac is required.
- **Next work:** implement a repeatable no-Mac headless bootstrap, make host proxy transfer durable, resolve Data shadow-root/TZ first-run issues, and stage the pinned Swift 6.2.4 toolchain plus the required SDK subset within measured storage, then run the fixed native-smoke v1 and collect assertions/artifacts. Apple image-use applicability remains undetermined and separate.

## D-293 · Bootstrap a Cloud guest account and run an Apple Clang native smoke

- **Date:** 2026-12-17
- **Status:** key-only account creation, strict SSH, and a guest-native Apple Clang C build/run reproduced in Cloud. Fixed Swift native-smoke v1 remains open.
- **Decision:** provide a headless first-account path using `dscl`, install a single validated SSH public key without replacing existing authorized keys, and enable Remote Login in the guest. `sysadminctl` remains a GUI-dependent path in this environment: sampling placed its stalled process in AppKit appearance initialization. OpenDirectory-assigned GUIDs and an unused numeric UID avoid manually synthesizing local record identities. Keep passwords and SecureToken out of this key-only bootstrap contract until an actual requirement and a headless-safe mechanism are demonstrated.
- **Verification:** on Cloud run `run-20261217T044327Z-fe10f294a398c058`, the bootstrap created UID 505, idempotently recognized an existing UID 501 account, and key-authenticated nonroot SSH verified identity and guest file create/read/hash/delete. The same run streamed an Apple-signed macOS 14.4 SDK and CLT 15.3/Swift 5.10 subset to guest APFS RAM, then Apple Clang 15.0 built ARM64 Mach-O `scripts/native-smoke-clang-v1.c` for `arm64-apple-macosx14.0`. The guest executed it as a nonroot account and verified exclusive create, write, fsync, read-back, unlink, the exact success token, empty stderr, and no leftover file. Source SHA-256 `0640f3a44a246976e1d6c665e0f994c0017e925514f60c626ff7f00069d802db`; binary SHA-256 `38dd5a8ca17cde3fe6e01c85a701c69f78ed90d48bd711c2265423f65e678dc6`.
- **Boundary and next work:** this is real Cloud macOS native execution, but it does not satisfy the fixed Swift 6.2.4/SDK 15.5 M3 profile. First-boot invocation, the Remote Login off-to-on branch, Setup Assistant, GUI, password, and SecureToken are not established. Continue the Swift path and wire the tested account bootstrap into Cloud first boot. No external Mac or macOS CI is a technical prerequisite; Apple software-use applicability remains undetermined and separate.
- **Evidence:** `../macemu-private/evidence/mv001-cloud-native-build-2026-12-17-01/` and `../macemu-private/evidence/mv001-swift510-native-build-resume-2026-12-17-01/`.

## D-294 · Stream matched Apple CLT/SDK and measure guest Swift cost under TCG

- **Date:** 2026-12-17
- **Status:** Cloud M2 identity/SSH/file I/O and a guest-native Apple Clang build/run are reproduced in the same run. The fixed Swift native-smoke v1 remains open.
- **Finding:** the Swift SDK interfaces identify Apple Swift 6.1.2, so the prior Swift 6.2.4/SDK 15.5 pairing is mismatched. The pinned Apple CLT 16.4 Swift 6.1.2 profile and the matching signed macOS SDK 15.5 profile were streamed by HTTP range and selectively extracted into a 2 GiB guest APFS RAM volume. CLT package SHA-256 is `43c15c1f952c7a4c1a8f67c6b46350b83e217c610d7d3c14aa09e88bb251a4b6`; SDK package SHA-256 is `ba3453d62b3d2babf67f3a4a44e8073d6555c85f114856f4390a1f53bd76e24a`. Both signer pins are Apple Software Update certificate `e074d204ac2498e9dc904a7bc7ced8464119b79d05668028920583b1e896ebb4`. Selected tree digests and guest validation-marker hashes are in private evidence.
- **Decision:** preserve the locked Swift source and every fixed readiness assertion. The guest `native_smoke` probe now prefers the Swift.org toolchain when present, then invokes the profile-pinned Apple CLT `swiftc` directly, then retains the existing default `xcrun` fallback. The direct branch reports `apple-cltools-swift-6.1.2-macos15.5`; readiness checks require a matching Swift 6.1.2 version. This is needed because the selected CLT subset has no `usr/bin/xcrun`. It does not change the M3 gate or accept the C smoke as a replacement.
- **Verification:** run `run-20261217T062537Z-06d717c908691be2` booted macOS 14.6.1/23G93, Darwin 23.6.0 `RELEASE_ARM64_VMAPPLE`, arm64/VirtualMac2,1. Strict SSH as UID 501 and Data-volume file create/read/hash/delete passed. Apple Clang 17.0.0 built `scripts/native-smoke-clang-v1.c` for `arm64-apple-macosx14.0`; its ARM64 Mach-O SHA-256 is `2baa0c6cf576081a80e2496e089bfe9a827c8e2ef2778441387d713a2c611a66`. Guest execution as UID 501 exited 0 with exact `MACEMU_NATIVE_SMOKE_V1_OK`, empty stderr, and exclusive create/write/fsync/read/unlink/no-leftover assertions passed. The matched Swift 6.1.2 fixed-source compile remained CPU-bound for 527.49 seconds without an executable; a small no-import Swift probe also ran over 4m25s without an artifact. Both attempts were interrupted after observation. This measures a TCG performance limit; it does not establish technical impossibility. Host Go package tests could not run because `/usr/bin/go` is not the Go toolchain (`go test` reports `Go: Unknown option: test`) and `gofmt` is absent; `git diff --check` and direct Cloud guest checks are recorded separately.
- **Boundary and next work:** the C build/run is actual M3 native execution evidence, but fixed Swift readiness remains open. The direct compiler-selection branch was also exercised in the guest and reported the pinned CLT 16.4 Swift 6.1.2 profile and SDK 15.5. Next, test QEMU TCG translation/cache tuning or another materially faster in-guest Swift path, then run the unchanged fixed assertions. No external Mac, Apple Silicon host, or macOS CI is required. Apple software-use applicability remains undetermined and separate.
- **Evidence:** `../macemu-private/evidence/mv001-cloud-m3-clt164-sdk155-2026-12-17-01/`.

## D-295 · Qualify parallel TCG and preserve the storage-stop finding

- **Date:** 2026-12-17
- **Status:** parallel TCG is enabled only for non-promotable qualification runs. A real VMapple/macOS boot with it and the fixed Swift native-smoke remain open.
- **Finding:** the active four-vCPU macOS run used QEMU 11.1.50 with `-accel tcg` and was observed with one host QEMU TID. A separate `virt` probe resumed through QMP with `-accel tcg,thread=multi -smp 4` and created four CPU TCG threads (plus RCU and I/O threads). The `machine none` and prelaunch-paused probes had no active CPU threads; verify thread creation after resume. This confirms the QEMU option's runtime effect but not VMapple device compatibility or Swift speedup.
- **Implementation:** runconfig selects `tcg,thread=multi` for qualification and keeps `tcg` for ordinary runs. This keeps an unverified accelerator setting outside promotable runs until the Cloud guest validates it.
- **Verification:** the targeted resolver tests passed for both paths: qualification selects multi-threaded TCG; ordinary managed execution selects `tcg`. The internal/runconfig test binary compiled with official Go 1.27.5 (archive SHA-256 `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`), and `gofmt -d` reported no diff. The complete runconfig suite and CLI build did not complete because available Cloud scratch space was insufficient; no full-suite or CLI-build pass is claimed.
- **Storage incident:** temporary Go toolchain/cache files in `/dev/shm` contributed to the live run falling below its supervisor reserve. The supervisor reported 229,183,488 bytes required and 201,084,928 available, requested `system_powerdown`, then forced QMP quit 30 seconds later. The journal records `guest_shutdown=false`, `run_disks_retained=false`, and `eacs_overlay_retained=true`. The temporary files were removed after preserving the run journals and serial/QMP logs. Earlier M2 identity/SSH/file-I/O and C native-build evidence remains in D-294's evidence directory; this forced stop is not a clean guest shutdown and provides no Swift result.
- **Next work:** start a fresh qualification run only after its storage preflight is satisfied, boot the actual macOS guest under multi-threaded TCG, confirm identity/SSH/file I/O, then rerun the unchanged Swift profile. Compare compiler time and host TCG thread count against the recorded single-thread run. Keep all work in Cloud; this finding introduces no external-Mac requirement and makes no Apple license conclusion.
- **Evidence:** `../macemu-private/evidence/mv001-tcg-multi-host-thread-probe-2026-12-17-01/`.


## D-296 · Keep native readiness budgets and prewarm Swift modules in Cloud

- **Date:** 2026-12-17
- **Status:** accepted for implementation; managed provisioning and readiness integration remain open.
- **Decision:** preserve the SPEC's 300-second native-smoke attempt and 600-second `OS_READY` to `VALIDATION_READY` phase. Do not widen these limits to hide a cold compiler cache. Generate and distribute Swift module caches inside Cloud provisioning using the exact compiler, SDK, and paths used by readiness.
- **Evidence:** the corrected fixed Swift source compiled and ran inside the actual Cloud ARM64 macOS guest as UID 501. Apple CLT 16.4 / Swift 6.1.2 and SDK 15.5 produced an ARM64 Mach-O and the required file-I/O success token. A warm-cache compile using explicit `-module-cache-path` took 21.96 seconds and produced ARM64 Mach-O SHA-256 `7306d986cfac000deee0fbe12ac9ad02cc061facfc859d7f246e5dfa2961a851`. Two initial cold invocations set `SWIFT_MODULE_CACHE_PATH` but omitted that compiler option; the standard path run was interrupted after 1,151.53 seconds, with `sample` showing implicit module interface generation and SIL optimization. Reusing the populated cache through a symlink while changing to the standard `/Library/.../SDKs` path still produced a CPU-bound compile, interrupted after 153.82 seconds. Exact cache-key inputs are not fully isolated; Cloud provisioning must prepare the cache with the exact production paths. An initial manual execution used a relative executable path and returned 127; the same ARM64 Mach-O then ran by absolute path with exit 0, the required output, and empty stderr.
- **Implementation:** the fixed Swift smoke avoids the failing SDK Clang import by declaring its required POSIX entry points directly. It uses `mkstemp` and one descriptor for exclusive create/write/fsync/seek/read/unlink, avoiding a C-varargs ABI mismatch. Guest readiness selects the pinned CLT `swiftc` path when the selectively streamed profile lacks `xcrun`; temporary-file cleanup checks the randomized name.
- **Implementation:** `internal/guestprobe` now supplies an explicit, per-toolchain/per-SDK `-module-cache-path` under the guest user's `Library/Caches/MacEmu/native-smoke-v1/` directory, preserving completed modules across readiness attempts and guest starts when the home volume is retained.
- **Open work:** generate or transfer the cache in Cloud provisioning with the exact production SDK path, retain it in a promotable guest image or an authenticated Cloud artifact, and connect that step to the managed supervisor so `VALIDATION_READY` passes within the unchanged budget. Also wire first-boot account/SSH setup and keep APFS first-run service repair moving independently. This decision does not make a physical Mac, remote Mac, Apple Silicon host, or macOS CI runner a prerequisite.
- **Evidence:** `../macemu-private/evidence/mv001-cloud-m3-clt164-sdk155-2026-12-17-01/`.

## D-297 · Defer managed native readiness until Cloud provisioning completes

- **Date:** 2026-12-17
- **Status:** orchestration implemented; current package-delivery path blocked by measured Cloud storage and not qualified.
- **Decision:** provisioning-mode macOS runs first reach durable `OS_READY`, then install the pinned toolchain, run the fixed native smoke to prewarm Swift's module cache, and only then release the supervisor's bounded native-readiness probe. Keep the SPEC's 300-second probe and 600-second readiness-phase limits; provisioning cache prewarm has its own 30-minute ceiling. Before a managed retry, replace full-package buffering/installation with authenticated range-stream extraction into guest RAM using the existing Apple subset streamers and exact `/Volumes/MacEmuBuild` paths used in M3 evidence.
- **Reason:** the CLT and SDK installer artifacts total 774,205,577 bytes, while the selected executor currently has 22 MiB free on the workspace overlay, 249 MiB free on `/dev/shm`, and 52 MiB free on `/run`. `/dev/shm` contains the 8.5 GiB M0 restore shard and must not be deleted. The CLT's declared installed footprint is 3,268,892 KiB. The existing HTTP-range streamers already validated these packages and extracted only 819,223,266 bytes of CLT files plus 101,074,891 bytes of SDK files onto a 2 GiB guest APFS RAM volume without retaining installers.
- **Implementation:** `RunDaemon` holds native readiness after `OS_READY` for provisioning runs. A run-scoped control operation releases it only after package setup and a passing fixed native-smoke cache prewarm; `vm start` then waits for durable native readiness. The 30-minute prewarm does not change ordinary readiness budgets. This sequencing is source-level implementation only until exercised with the Cloud range-stream route.
- **Verification boundary:** `gofmt` and `git diff --check` pass. Go tests are unavailable in this executor because `/usr/bin/go` is not Go (`Go: Unknown option: test`) and no cached Go 1.26.5 binary is present. No managed run was attempted because full package buffering cannot fit the measured free space. Direct Cloud M2/M3 execution is recorded under D-292 and D-296; this decision does not add external execution or testing as a prerequisite and makes no Apple license conclusion.
- **Follow-up:** D-298 implements the range-stream route, pinned guest markers, RAM-volume helper, and matching readiness paths. First-boot root invocation, writable-overlay capacity, and live managed qualification remain open.

## D-298 · Stream the pinned Apple toolchain into guest RAM

- **Date:** 2026-12-17
- **Status:** host/guest stream path and RAM-volume bootstrap are implemented; automatic first-boot invocation and real managed-run qualification remain open.
- **Decision:** use `native-smoke-cloud-range-v1` for managed Cloud native readiness. Host-side CLT/SDK streamers must validate Apple package digests/signers and stream selected gzip tar output directly into strict SSH guest extraction; do not retain full installer or subset files in Cloud host storage. Extract to the 2 GiB guest APFS RAM volume `/Volumes/MacEmuBuild` and use those same compiler/SDK paths for cache prewarm and the supervisor's readiness probe.
- **Implementation:** `internal/guestprobe.StreamAppleToolchain` verifies exact script/profile hashes, checks the guest RAM mount, sends each range parser's stdout to SSH stdin, and requires both package and selected-tree digests in the final guest marker before accepting success. The manifest has no artifact payload and consumes no host download reservation. Readiness paths now match those used for the successful 21.96-second Cloud Swift compile. `bootstrap-macos-toolchain-ramdisk.sh` allocates `ram://4194304`, formats and mounts APFS, and gives the volume to the guest account; the existing account bootstrap calls it before enabling Remote Login.
- **Verification boundary:** both Apple streamer self-tests, JSON parsing, shell syntax, `gofmt` parsing, and `git diff --check` pass. Go tests cannot run because `/usr/bin/go` is not Go and the cached Go compiler is absent. No live managed stream was run: the root bootstrap is not yet invoked during first boot, and current host free space (22 MiB overlay, 249 MiB `/dev/shm`, 52 MiB `/run`) also cannot admit a new writable QEMU overlay. Actual M2/M3 guest evidence remains D-292/D-296; no `VALIDATION_READY` is claimed.
- **Next action:** wire Cloud first-boot root-key account bootstrap, solve writable-root capacity without deleting the retained M0 shards, then qualify range streaming and durable native readiness inside Cloud.

## D-299 · Invoke the root-key account bootstrap from Cloud provisioning

- **Date:** 2026-12-17
- **Status:** root-key account/RAM-volume setup is wired after durable `OS_READY`; pristine-restore root access and integrated managed qualification remain open.
- **Decision:** for the stream-only native provisioning profile, `vm start` invokes the account bootstrap when `GuestReadiness` uses the enrolled root identity. It derives only the public key from the host private key, sends that key plus the exact pinned bootstrap scripts over strict SSH, and requires the guest to report the account, Remote Login, and APFS RAM-volume state before toolchain streaming begins. A non-root guest identity can use the range-stream path only if `/Volumes/MacEmuBuild` is already mounted and writable.
- **Implementation:** `guestprobe.BootstrapMacOSAccount` verifies both local script digests, derives the public key with noninteractive `ssh-keygen`, and streams a bounded gzip tar through authenticated SSH stdin. The guest creates/verifies the `macemu` admin account idempotently, adds the key without replacing other keys, prepares the 2 GiB APFS RAM volume, and enables Remote Login if needed. The provisioning result records only account UID/creation state and RAM-volume identity. Resource validation now rejects symlinked parent directories.
- **Verification boundary:** `gofmt`, bootstrap shell syntax, JSON parsing, both existing Apple streamer self-tests, and `git diff --check` pass. Focused Go tests were added but cannot run because `/usr/bin/go` is an unrelated wrapper (`Go: Unknown option: test`) and no Go compiler is cached. No live managed run was attempted; prior actual M2/M3 guest evidence remains D-292/D-296. The host currently has 20,324,352 bytes free on `/`, 260,075,520 bytes on `/dev/shm`, and 53,751,808 bytes on `/run`; the writable-overlay preflight still blocks a new QEMU run.
- **Remaining technical blockers:** this code starts only after the initial root SSH/`OS_READY` boundary. A pristine restored image still needs a Cloud-local root-key enrollment and pinned guest host key. The normal boot's APFS shadow-root firmlink collision (`EEXIST`, inode `1152921504606781441`) and `setup_rosv_data` `c002`/`tzinit` fallback remain under investigation. No first-account, SSH, package-stream, cache-prewarm, or `VALIDATION_READY` result is claimed from this implementation.
- **Boundary:** all intended execution stays inside Codex Cloud. This work does not require a physical/remote Mac, Apple Silicon device, or macOS CI runner and makes no conclusion about Apple software-use applicability.
- **Next action:** establish the first root-key/host-key bootstrap on a pristine Cloud restore, repair or safely work around the APFS shadow-root collision, and obtain writable overlay capacity without removing retained M0 shards; then run the real managed profile and collect guest evidence.
