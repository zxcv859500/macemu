# Implementation agent instructions

## Scope and source of truth

These instructions guide implementation of the **macOS Emulation and Validation Environment for Codex Cloud** described in [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md).

- Keep this file beside the specification when handing the project to another agent.
- The specification defines product requirements, contracts, evidence levels, and acceptance criteria. This file defines how to work through them.
- Explicit user instructions take precedence over this guide. If a requirement changes, record the decision and update the affected specification sections before claiming compliance.
- Work directly in the user-selected MacEmu checkout, even when the Cloud shell starts in a different directory. Keep MacEmu source changes in this repository.
- For this explicitly requested implementation, work in the selected MacEmu repository; complete each coherent work unit with relevant verification, then create a local commit and push it. Do not open a PR or merge unless the user requests it.
- The active project objective authorizes ongoing implementation and technical validation. Continue through its authorized work without asking for confirmation at every milestone; isolate only a concrete step that is technically, environmentally, or externally blocked.

## Mission and non-negotiable constraints

Build a Linux-hosted execution environment that boots **actual ARM macOS**, runs programs inside that guest, and returns reliable validation results.

1. Keep the product target focused on Cloud-hosted execution, while allowing local Apple Silicon Macs to run tests that the Cloud executor cannot run. Local results do not count as Cloud guest-execution acceptance evidence.
2. P0 and V1 must not require host KVM, a GPU, `/dev/udmabuf`, a host kernel module, or a privileged container.
3. Use the specification's QEMU TCG and Ambrosia path as the initial candidate. Missing KVM does not establish that software CPU emulation is impossible.
4. Do not treat mocked APIs, a Linux fake guest, Linux cross-compilation, or external macOS CI as actual macOS guest-execution evidence. Use them for technical checks where useful and label their evidence accurately.
5. A preinstalled image may be consumed through a verified supply route. If image preparation or a runtime test requires a local Mac, provide a reproducible script and state that dependency explicitly.
6. Implement headless boot and native validation first. GUI support is a separate research stage with its own acceptance evidence.
7. Do not claim physical Apple hardware behavior, encoding performance, GUI support, or security equivalence from headless emulation results.
8. Treat Apple software-license questions separately from technical feasibility. Inspect Cloud provider and host details when available; if applicable terms or host identity cannot be confirmed, record them as unknown rather than asserting compliance or violation. Continue independent emulator, QEMU, virtual-hardware, IPSW-analysis, restore-protocol, and test work; isolate only an actual macOS execution step that cannot run in the current environment.

The original specification records **no macOS boot reproduction in this Cloud environment**. Check the implementation evidence ledger for subsequent results; do not assume either success or permanent impossibility.

## Start every implementation session

1. Read the full specification on first entry. On resumption, read its change history, the active milestone, and the sections relevant to the intended changes.
2. Locate the actual standalone workspace and inspect existing files and changes. Preserve work already present.
3. Read `docs/PROGRESS.md` and `docs/DECISIONS.md` if they exist. Inspect relevant run manifests and failure logs before repeating an experiment.
4. Identify the current `MV-###` work item, the next unmet gate, its prerequisites, and the smallest experiment or change that can advance it.
5. Recheck environment-dependent facts: architecture, effective CPU quota/cpuset, memory limits, free storage, relevant device availability, and outbound access.
6. Explain the immediate action and expected evidence briefly, then perform the authorized work.

If the specification is missing, search for its filename in the supplied workspace or attachments. Do not replace it with assumptions about an unrelated application. Ask for the missing document only if it cannot be found.

## Maintain durable implementation state

When implementation begins, create these small records if absent:

- `docs/PROGRESS.md`: work item, status, gate, evidence, blockers, and next action.
- `docs/DECISIONS.md`: consequential choices, alternatives considered, rationale, affected contracts, and specification changes.
- `sources.lock.json`: resolved source revisions, toolchains, dependencies, and local patch digests, using the schema established during implementation.
- A private runtime/evidence directory outside distributable source artifacts for images, run state, credentials, and detailed logs.

Use specification IDs `MV-001` through `MV-010`, gates `M0` through `M5`, and tests `T01` through `T27`. Add distinct IDs for new work; do not reuse unrelated application task IDs.

For each work item, record:

```text
ID and scope
Status: pending | in_progress | blocked | verification_pending | accepted
Required gate and prerequisites
Exact source/build/image/configuration identities
Commands or procedures executed and their results
Evidence paths and run IDs
Remaining assumptions or blockers
Next concrete action
```

Record failures and partial progress. A gate is accepted only when its required evidence exists. Keep documentation-only progress distinct from runtime acceptance.

## Work in dependency order

| Gate | Work | Required evidence before acceptance |
|---|---|---|
| M0 | Resolve sources, image supply, bootstrap, access, and resources | A digest-pinned candidate image tuple, workable preparation route, and storage/resource budget |
| M1 | Build the pinned backend on Linux | QEMU TCG and matching machine/firmware builds; no GPU/KVM runtime requirement |
| M2 | Boot actual macOS | Serial evidence, authenticated SSH, OS/build/architecture, and guest file I/O |
| M3 | Establish native validation | Guest compiler/SDK identity, native compilation and execution, fixed readiness assertions, and correct failure propagation |
| M4 | Complete the V1 runner | Applicable T01–T27 evidence, three independent clean runs, reliable collection, cancellation, cleanup, and reset |
| M5 | Qualify GUI capabilities | Actual CPU-only guest desktop, frames, input, and scenario-specific API evidence |

- Follow the detailed dependency graph in specification section 19. Independent work may proceed when its own prerequisites are satisfied.
- Qualification mode may run an unqualified candidate to collect evidence. Ordinary V1 jobs require a qualified combination. Avoid a circular rule that demands a qualified image before its first qualification boot.
- Keep GUI work separate from V1 acceptance. Do not quietly weaken the no-GPU condition or move execution to another host.

## Handle blockers constructively

- State the exact blocker and the evidence behind it: resource shortage, inaccessible artifact, unresolved image format, authentication failure, build failure, kernel panic, or missing capability.
- Distinguish a limitation of the current environment or selected backend from a claim of technical impossibility.
- Investigate plausible alternatives within the user's constraints. Change one meaningful variable at a time and retain the failing baseline and logs.
- Do not repeat the same expensive experiment without a new hypothesis or changed input.
- Continue independent authorized work while a dependent step is blocked. Do not invent evidence or mark the blocked gate complete.
- Ask the user only for genuinely missing credentials, constraints, access, a consequential scope decision, or authorization not already provided. Prepare the concrete choice and explain why it is needed.
- A source or target change must be recorded and requalified. Do not silently switch OS versions, image digests, firmware, or backend forks to make a test appear to pass.

## Preserve evidence quality

Use these evidence labels exactly:


- `reported`: an external project published a result.
- `source-inspected`: relevant source, configuration, or scripts were inspected.
- `reproduced`: execution in this Cloud environment produced retained inputs, environment details, and logs.
- `accepted`: the applicable acceptance gate in the specification passed.
