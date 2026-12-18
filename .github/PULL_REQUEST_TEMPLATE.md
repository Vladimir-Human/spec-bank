## Summary

<!-- Explain what this change does and why. Link related issues (e.g., Closes #12). -->

## Scope and Compatibility

- [ ] Backwards-compatible change within `0.2.x`
- [ ] Modifies CLI flags, JSON output, or exit codes
- [ ] Modifies `include/slot_abi.h` or `include/specbank_embed.h` (requires prior issue discussion)
- [ ] Touches security boundaries (G0–G4 gates, filesystem containment, FFI, IPC, or loopback UI)
- [ ] Updates Cargo dependencies (`Cargo.lock` and `THIRD_PARTY_NOTICES.md` updated)

## Verification Evidence

- **Contract changed:** <!-- Behavior, ABI, gate policy, `.grace/` invariant, or docs/CI scope -->
- **Paired normal + refusal check:** <!-- Expected pass + expected fail/rollback behavior without mutating active state -->
- **Commands, outcome & head/digest:** <!-- OS, Rust/Clang versions, `cargo fmt/clippy`, `node verify.mjs --ci` (read-only) or `node verify.mjs --ui` (full evidence + `builtSourceSha256`); note that installed-archive `specbank verify --quick` is not full EBT -->
- **Not checked:** <!-- Explicitly list any unrun OS, Playwright `--ui`, or scenario -->
- **Rollback (high-risk changes):** <!-- How to safely revert if this regresses -->

Review rubric: [REVIEW.md](REVIEW.md). Report security vulnerabilities privately per [SECURITY.md](SECURITY.md).
