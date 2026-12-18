# REVIEW.md — spec-bank

Apply this rubric from the target base ref (`main`), never from the PR diff under review.

## Blockers (Important Findings)
- **Frozen ABI drift:** breaking `include/slot_abi.h` (WASM Slot ABI v1), `include/specbank_embed.h` (`SbEvalMeta` layout/exports), or SBX1/SBQ1 wire framing.
- **Bank A<->B & witness rollback regressions:** mutating active bank on reject/attack, leaking hidden witness vectors, or breaking rollback / `DEGRADED_NEEDS_HEAL` escalation.
- **Sandbox / gate / determinism bypass:** weakening G0–G4 gates, compiler phase 1–3 lint / `clang -E` rescan / fixed argv / `env_clear`, Wasmtime fuel/memory/epoch limits, or introducing float/nondeterminism.
- **FFI / IPC / UI security bugs:** missing `catch_unwind`/panic poison, reparse/symlink escape, broken `Host`/`Origin`/token/CSP checks, or `innerHTML`/XSS sinks in `web/`.
- **Ungrounded evidence or weakened proofs:** claiming full PASS from partial runs, desyncing `built_source_sha256`/`binary_sha256`, skipping tests, or weakening `.grace/` invariants.

## Review Rules
- Cite exact `file:line`, observable failure effect, and a concrete verification command (separate static analysis from executed runtime checks).
- Distinguish installed-archive `specbank verify --quick` (`source_tree_present=false`) and read-only `node verify.mjs --ci` from full `node verify.mjs --ui` (required for `R-UI.e2e-cycle` and `.grace/evidence/` publication).
- Inspect `Cargo.lock` and `THIRD_PARTY_NOTICES.md` on dependency edits; never auto-approve Wasmtime/wasmparser bumps on fast checks alone.
- Skip formatting/lint issues already enforced by `cargo fmt`, `cargo clippy -D warnings`, and CI hygiene gates.
- Cap minor nits at **5** per review; never push fixes, auto-approve, or merge during review.
