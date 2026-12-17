# Implementation agent instructions

## Scope and source of truth

These instructions guide implementation of the **macOS Emulation and Validation Environment for Codex Cloud** described in [macos-cloud-emulator-spec.en.md](macos-cloud-emulator-spec.en.md).

- Keep this file beside the specification when handing the project to another agent.
- The specification defines product requirements, contracts, evidence levels, and acceptance criteria. This file defines how to work through them.
- Explicit user instructions take precedence over this guide. If a requirement changes, record the decision and update the affected specification sections before claiming compliance.
- This is a standalone project. The current shell directory or a repository attached to the chat does not automatically become its implementation target.
- Do not modify an unrelated application repository. Use the user-selected standalone workspace; if none exists when implementation is requested, create a clearly named isolated directory outside unrelated repositories and report its location.
- For this project, commit and push each completed implementation work unit. Preserve unrelated workspace files and never stage them accidentally. A user request to commit per work unit is standing authorization; do not defer all commits until an entire milestone is complete.
- Do not change `AGENTS.md` or other agent-instruction files unless the user explicitly requests that specific edit. Never silently rewrite, remove, or reinterpret existing instructions; limit requested edits to their stated scope.
- Documentation work does not suspend an already active implementation goal. Continue the authorized technical work, and do not treat a documentation update as a reason to defer the next implementation step.

## Mission and non-negotiable constraints

Build a Linux-hosted execution environment that boots **actual ARM macOS**, runs programs inside that guest, and returns reliable validation results.

1. The user must not need to operate a separate physical Mac, Mac server, or macOS CI runner.
2. P0 and V1 must not require host KVM, a GPU, `/dev/udmabuf`, a host kernel module, or a privileged container.
3. Use the specification's QEMU TCG and Ambrosia path as the initial candidate. Missing KVM does not establish that software CPU emulation is impossible.
4. Do not substitute mocked APIs, a Linux fake guest, cross-compilation on Linux, or external macOS CI for actual macOS guest execution evidence.
5. A preinstalled image may be consumed through a verified supply route. Do not hide a preparation step that requires the user to acquire or operate a Mac.
6. Implement headless boot and native validation first. GUI support is a separate research stage with its own acceptance evidence.
7. Do not claim physical Apple hardware behavior, encoding performance, GUI support, or security equivalence from headless emulation results.

The original specification records **no macOS boot reproduction in this Cloud environment**. Check the implementation evidence ledger for subsequent results; do not assume either success or permanent impossibility.

## Cloud-only product direction (SPEC R-001 and R-005)

- The final product must boot actual macOS and build/run programs wholly inside Codex Cloud's Linux environment. Do not make a physical Mac, Apple Silicon host, external Mac server, or macOS CI runner a prerequisite for image preparation, restore, first boot, account setup, SSH, SDK/compiler installation, or acceptance.
- Investigate Cloud storage, Apple TSS/image supply, VM bootstrap, activation networking, and headless input as engineering problems. Separate technical, Cloud-environment, and licensing facts; do not infer a licensing result from an unverified environment assumption.
- Keep the critical path on M0 → M2 → M3: finish a Cloud-supplied image tuple, boot actual macOS in Cloud, create the first account and SSH path there, then install the guest toolchain and run native code. Do not substitute an external-Mac tool as the product goal.
- Treat existing Apple Silicon scripts and builds as optional comparison/research artifacts only. They cannot satisfy a gate or be a completion condition.
- Count only observed macOS guest execution in this Cloud environment as M2/M3 evidence. Linux cross-builds, synthetic fixtures, QEMU initialization, and QMP `prelaunch` are useful component evidence but are not guest boot or native execution.
- When a blocker appears, state its measured cause and dependencies, test a materially different design or route, and continue independent work. Do not repeat regression suites, environmental snapshots, refactors, or documentation updates without a change that advances the boot path or validates new critical-path code.
- In `TODO.md`, never mark an external Mac, external server, or macOS CI as “needed” without a demonstrated technical dependency that cannot be met inside Cloud. State the failing operation, evidence, attempted Cloud-local alternatives, and the minimum missing capability instead. Keep environment capability and Apple software-use terms as separate records; neither an unresolved provider fact nor an unverified licensing assumption stops unrelated implementation.

## Start every implementation session

1. Read the full specification on first entry. On resumption, read its change history, the active milestone, and the sections relevant to the intended changes.
2. Locate the actual standalone workspace and inspect existing files and changes. Preserve work already present.
3. Read `docs/PROGRESS.md` and `docs/DECISIONS.md` if they exist. Inspect relevant run manifests and failure logs before repeating an experiment.
4. Identify the current `MV-###` work item, the next unmet gate, its prerequisites, and the smallest experiment or change that can advance it.
5. Check only environment facts needed for the planned Cloud operation. Re-measure a resource or capability when it could change the next experiment; do not repeat broad environment snapshots without a new hypothesis.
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

- Follow the detailed dependency graph in specification section 19, with actual Cloud boot and native execution as the near-term priority. Independent work may proceed when its own prerequisites are satisfied.
- Before M2, prioritize a narrow, reproducible boot experiment over a large product scaffold. Build only the host checks, image handling, and process controls needed to conduct that experiment safely and diagnose it.
- Do not spend the entire effort implementing interfaces around an untested backend while calling boot feasibility complete.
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
