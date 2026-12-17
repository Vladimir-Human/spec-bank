## Summary

<!-- Explain what this change does and why. Link related issues (e.g., Closes #12). -->

## Scope and Compatibility

- [ ] Backwards-compatible change within `0.2.x`
- [ ] Modifies CLI flags, JSON output, or exit codes
- [ ] Modifies `include/slot_abi.h` or `include/specbank_embed.h` (requires prior issue discussion)
- [ ] Touches security boundaries (sandbox gates, filesystem containment, FFI, IPC, or loopback UI)
- [ ] Updates Cargo dependencies (`Cargo.lock` and `THIRD_PARTY_NOTICES.md` updated)

## Verification

<!-- List the exact commands you ran, your OS, and Rust/Clang versions. -->

- OS / Toolchain:
- Commands run:

## Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes
- [ ] `cargo build --workspace --release --locked` and `cargo test --workspace --release --locked` pass
- [ ] SDK and C-ABI layout checks run when affected (`tests/ffi_c_layout.c`, `tests/sdk_python.py`, `tests/sdk_node.mjs`)
- [ ] Regression tests added or updated (no weakened assertions or skipped checks)
- [ ] Zero real or literal synthetic credentials, personal paths, or unrequested dependencies introduced
- [ ] Documentation updated where behavior, CLI flags, or threat model changed
