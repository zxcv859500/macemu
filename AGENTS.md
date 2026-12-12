# MacEmu implementation instructions

- Use `macos-cloud-emulator-spec.en.md` as the product contract. Follow explicit user instructions when they refine it.
- Work in the selected MacEmu repository. Do not modify the unrelated AeroDesk checkout.
- Keep technical feasibility, Cloud environment limits, and Apple software-license status distinct. Unknown license status is not evidence of a violation and must not block technical work. If a confirmed constraint applies to actual macOS execution, scope it to that step and continue independent work.
- Continue implementation and technical validation toward the active goal. Keep blockers specific to the affected step and continue work that does not depend on them.
- Label evidence accurately. Synthetic guests, cross-builds, and source inspection do not establish actual macOS execution or acceptance.
- Maintain `docs/PROGRESS.md`, `docs/DECISIONS.md`, `sources.lock.json`, and private evidence records for meaningful implementation work. Use the SPEC's MV, gate, and T01–T27 identifiers; do not claim a gate passed without its required evidence.
- At the end of each coherent work unit, run its relevant checks, commit the unit, and push it to `origin/main`. Do not open a PR unless requested.
- On resumption, inspect repository status, active progress, decisions, and relevant evidence before repeating experiments. Preserve existing work.
