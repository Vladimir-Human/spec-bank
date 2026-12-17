# Roadmap

SpecBank `v0.2.0` freezes WASM ABI v1 (`include/slot_abi.h`), C Embed ABI v1 (`include/specbank_embed.h`), and the dual-bank A/B verification pipeline for Windows x64 and Linux x64. The items below are explicitly out of `v0.2.0` and planned for `v0.3.0` and later releases.

## `v0.3.0` — Verification hardening & zero-install onboarding

- **Post-`slot_reset()` linear-memory cleanliness diffing in G2:** snapshot guest linear memory in the non-excluded regions (excluding the guest stack, `slot_in_buf`, and `slot_out_buf`), run `slot_eval` followed by `slot_reset()`, and fail G2 if any compared byte changed on that tested call. This catches BSS counter mutations executed during G2 inputs on the first call, while keeping the finite-test-input caveat for unexecuted branches.
- **Custom-pilot metadata caching in `SlotRuntime`:** cache parsed custom-pilot `spec.json` metadata per snapshot epoch so single-item `sb.eval()` on custom pilots no longer pays ~1 ms of per-call lookup overhead.
- **Standalone `specbank audit <file.wasm|file.wat>` CLI:** expose the existing Gate 0 two-phase static audit (`wasmparser`) and G0b geometry probe as a state-free, compiler-free subcommand so users can inspect WebAssembly modules without LLVM installed.
- **Compiler-free opt-in one-slot replay kit (`specbank-vX.Y.Z-price-replay.zip`):** ship a small independent release asset containing one admitted `.wasm` module built through the normal release pipeline, one pinned public input, its verified raw native output, and a tiny offline Node runner under the same SHA-256 and provenance attestation checks (no changes to default CLI or SDK behavior).
- **Static browser WASM playground:** reuse the exact bytes of the replay kit in a self-contained static page (Web Worker isolated, with separate recorded admission and rollback traces) so visitors can evaluate a real zero-import slot in the browser without installing Rust or LLVM.
- **Additional "Break Bank B" evidence puzzles (`challenges/`):** expand `challenges/01-which-bank.md` with reproducible local-only verification harnesses (never executing untrusted PR code in GitHub Actions).
- **Signed or HMAC-authenticated `ledger.jsonl`:** add optional Ed25519 signature or HMAC authentication and external checkpoint hooks so ledger integrity extends beyond single-host corruption detection.

## Later (`v0.3.x` / `v0.4.0`) — Distribution & platforms

- **macOS CI and signed prebuilt archives:** add `aarch64-apple-darwin` CI runners and signed/notarized binary bundles alongside Windows x64 and Linux x64.
- **Language registry packages:** publish the `specbank` Rust crate to `crates.io`, pure-`ctypes` platform wheels (`py3-none-<platform>`) to PyPI, and prebuilt wrapper packages to npm once ABI v1 has field mileage.
- **OS-level role separation:** optional multi-principal deployment guidance separating `OWNER`, `WITNESS`, and serving OS accounts.
- **Polyglot guest evaluation:** evaluate opt-in Zig or Rust `no_std` slot toolchains under a separate compiler profile while keeping freestanding C99 ABI v1 unchanged.
