# AGENTS.md — spec-bank

## Verification Commands
- Format & lint: `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings`
- Fast inner-loop verify (partial; never emits full PASS): `node verify.mjs --quick`
- Local verify without UI E2E (partial; requires `--ui` for full PASS): `node verify.mjs`
- Read-only CI gate (prebuilt release binary + 135/135 GRACE trace reporting `mapped` vs live-`verified` separately + V8 parity + 3-impl golden + optional FFI provenance binding, zero `.grace/evidence/` writes): `node verify.mjs --ci [--expected-ffi-sha256 <64-hex>] [--ffi-provenance <path>] [--expected-target <triple>]`
- Full EBT verification & evidence publication (`164/164` tests + `135/135` invariants + Playwright UI E2E): `node verify.mjs --ui`

## Hard Invariants & Toolchain
- **LLVM Clang `>= 20` + `wasm-ld`:** required for freestanding C99-to-WASM builds (`SPECBANK_CLANG`); Apple Clang is rejected.
- **Frozen 0.2.x ABIs:** `include/slot_abi.h` (WASM Slot ABI v1) and `include/specbank_embed.h` (64-byte align-8 `SbEvalMeta` C Embed ABI v1) are frozen — verify with `tests/ffi_c_layout.c` and never drift silently.
- **Zero-dependency SDKs:** `sdk/python` (Python `>= 3.10` stdlib + ctypes) and `sdk/node` (Node `>= 22` built-ins + SBX1 IPC) must stay free of third-party runtime packages.
- **Fail-closed dual-bank security:** G0–G4 gates, fuel/memory/determinism limits, Witness Firewall (hidden vectors never staged), and Bank A<->B rollback must never mutate active state on reject.
- **Evidence integrity:** `build.rs` embeds `BUILT_SOURCE_SHA256` across normative code + `.grace/` XML; rebuild release after normative edits and never hand-edit `.grace/evidence/*`.
- **Hygiene & deps:** construct synthetic secret scanner fixtures dynamically in memory; keep `Cargo.lock` and `THIRD_PARTY_NOTICES.md` synced on any dependency change.

## References
- Normative invariants: `.grace/context/requirements.xml` · Module graph: `.grace/graph/index.xml`
- PR rubric: `REVIEW.md` · Contributor workflow: `CONTRIBUTING.md` · Threat model: `SECURITY.md`
