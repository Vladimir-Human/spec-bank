# Changelog

All notable changes to SpecBank are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-18

Security and verification hardening patch release for `v0.2.x` adding compile-time binary-freshness provenance, canonical executable-only root discovery, strict `heal-v2` framing parity with `dot-harness v0.2.0`, ledger-verified incident recovery, and isolated scratch-state verification.

### Added
- **Compile-time build provenance (`build.rs`, `src/main.rs`, `src/schema.rs`, `verify.mjs`):**
  - Added pure-`std` `build.rs` embedding normalized-LF `BUILT_SOURCE_SHA256`, file count, profile, target, and `rustc` version into compiled binaries with zero new dependencies (`Cargo.lock` crates unchanged).
  - `specbank verify` records `source_tree_present`, `built_source_sha256`, `disk_source_sha256`, and `binary_sha256`, strictly enforcing `BUILT_SOURCE_SHA256 == disk_source_sha256` whenever any source-tree marker exists while allowing installed binary-only release archives to pass `verify --quick` cleanly with explicit `"source_tree_present": false` (never faking a match or writing `.grace/evidence/evidence.json`).
- **Typed G4 recovery & lock-pinned heal head:**
  - Added typed `G4RecoveryRequired` recovery path separating G4 post-swap failure recovery from generic verification errors.
  - `specbank heal` returns the lock-pinned committed `KeyHead` directly matching the committed receipt (`base_gen + 1` and active WASM SHA-256).
- **Expanded verification & GRACE coverage:** 154 automated tests across Rust workspace, Python/Node SDKs, integrations, and installed-archive checks covering 135 verified GRACE invariants.

### Changed
- **Canonical root discovery & CLI hardening (`src/main.rs`):** Removed CWD autodiscovery completely so unrelated local `Cargo.toml` + `pilots/` directories can never hijack root resolution; root discovery now resolves exclusively via canonical `env::current_exe()` ancestors or a validated, non-duplicate explicit `--root` (duplicate `--root` fails closed with exit `2` `ERR_USAGE`).
- **Strict canonical `heal-v2` reply parser (`src/doctor.rs`, `templates/prompt-doctor.md`):** Aligned `parse_dot_reply` 1:1 with `dot-harness v0.2.0` — enforcing LF-only framing (rejecting BOM, `\r`, and NUL), exact `json` Block 1 (`binding` and `root_cause` only), mutually-exclusive Block 2 tag dispatch (`c` for `SPECBANK_CANDIDATE_BEGIN/END` candidates only; empty/`text`/`txt`/`UNSAT`/`SPEC_CONFLICT` with non-empty rationale for negative replies only), and a single `END_OF_REPORT` sentinel.
- **Ledger-committed incident recovery (`src/doctor.rs`, `src/inbox.rs`):** Stage ledger entries now commit `manifest_sha=` plus full incident pack digests so missing `active_incident.json` recovers strictly from the verified ledger (including read-only recovery in `doctor-status`) without minting a fresh incident ID.
- **Pre-lock `--retry-from` validation (`src/doctor.rs`):** Bounds, canonical containment under `state/<p>/receipts/`, and `receipt.v1` parsing run before acquiring the pilot `.lock`, followed by digest and binding re-verification under lock.
- **Vector ID hygiene (`src/pilot.rs`):** Gate 1 vector loading rejects empty or duplicate vector IDs across `golden.jsonl` and `promoted.jsonl`.
- **Isolated `specbank verify` scratch state (`src/main.rs`):** `specbank verify` refuses non-empty `--state` directories and live `<root>/state` paths with exit `2` `ERR_USAGE` before creating or mutating any files.

### Fixed
- **Docker builder stage (`Dockerfile`):** Added `build.rs` to the builder `COPY` manifest and updated the OCI image version label to `0.2.1`.

## [0.2.0] - 2026-12-17

First public pre-1.0 release with cross-platform Windows x64 and Linux x64 binaries, a native C ABI, Python (`ctypes` FFI or stdio IPC) and Node.js (`SBX1` stdio IPC child process) SDKs, declarative custom pilots, hardened security primitives, and reproducible benchmarks.

### Added
- **Native Embedding Runtime & Zero-Dependency SDKs:**
  - Read-only `SlotRuntime` (`src/runtime.rs`) with a shared lazy Wasmtime 51 engine, epoch ticker heartbeat watchdog, fail-closed `verified`-only default admission (`SB_FLAG_ALLOW_DEGRADED` opt-in forcing `F`-mode on unverified banks), monotonic `Arc<LiveSnapshot>` live reload, and stack-scoped `WarmInstance` batch execution (`SBQ1`/`SBR1`, up to 4,096 items / 16 MiB input / 32 MiB output).
  - Workspace cdylib crate `crates/specbank-ffi` (`specbank_ffi.dll` / `libspecbank_ffi.so` / `libspecbank_ffi.dylib`) and C99 header `include/specbank_embed.h` exporting 8 caller-owned-buffer C-ABI functions (`sb_embed_abi_version`, `sb_open`, `sb_eval`, `sb_eval_batch`, `sb_reload`, `sb_status_json`, `sb_last_error`, `sb_close`) with zero cross-DLL frees, `catch_unwind` + panic poison guard, and compile-time `SbEvalMeta` layout checks (`tests/ffi_c_layout.c`).
  - Persistent read-only stdio IPC server (`specbank serve --stdio [--binary|--ndjson]`) implementing 24-byte framed `SBX1` binary RPC and canonical-ID `--ndjson` diagnostic framing.
  - Installable zero-dependency Python 3.10+ SDK (`sdk/python/pyproject.toml`, `ctypes` FFI default or `SBX1` stdio IPC) and Node.js 22+ ESM SDK (`sdk/node/package.json`, `SBX1` binary stdio IPC child process with `BigInt` 64-bit integer preservation).
- **CLI Ergonomics & Standalone Archive Support:**
  - Added `--version` / `-V` and read-only `specbank eval <pilot> (--utf8 <text> | --hex <hex>) [--warm] [--allow-degraded] [--no-canary]`.
  - Updated root discovery to support extracted release archive layouts (`bin/` + sibling `pilots/` + `fixtures/`) and `--state`-only read-only commands without requiring a source checkout.
- **Declarative Custom Pilots (`--pilots-dir`):**
  - Added `specbank new <slug> --dir <pilots-dir> [--input-kind utf8|bytes] [--in-repo]` scaffold generator, strict `spec.json` validation (unknown-field and duplicate-key rejection, checked fuel bounds), sandboxed `wasm_ref` default oracle, opt-in `--allow-external-oracle` Python/Node oracle runner with `PATH`-only interpreter resolution and process-group timeout cleanup, and `OracleError` isolation.
  - Added sample custom pilot `custom-pilots/ru-unit-shrinkflation/` plus opt-in parity and benchmark adapters under `integrations/`.
- **Optional Blind-Repair Inbox (`ingest-dot`, `doctor-status`):**
  - Added `specbank ingest-dot` (single-pass and debounced `--watch`) and read-only `specbank doctor-status` with open-handle single-link checks, reparse-point refusal, 1 MiB cap, content-addressed `op_id` idempotency, two-phase `--with-witness` resume, read-only `--archive-mode keep` default, and same-filesystem two-step no-clobber archival under `--archive-mode move`.
- **Mission Control UI v2 (optional local control panel):**
  - Added read-only A-vs-B Myers/LCS diff (`GET /api/diff`), fleet overview (`GET /api/fleet`), Dot Inbox metadata (`GET /api/dot-inbox`), scrubbed JSON/Markdown audit report export (`GET /api/report`), side-by-side bank evaluation (`POST /api/eval {compare: true}`), and `specbank ui --dot-inbox <dir>`.
- **Cross-Platform Tooling, Packaging & Benchmarks:**
  - Added reproducible benchmark suite (`scripts/bench_readme.py`) and sanitized single-host baseline (`benchmarks/results/v0.2.0-baseline.json`) with binary/corpus SHA-256 digests and balanced schedules.
  - Added interactive Bank A/B design quiz (`challenges/01-which-bank.md`), `ROADMAP.md`, multi-stage `Dockerfile` (Ubuntu 24.04 + LLVM `clang-20`/`lld-20` + Rust + Python 3 + Node 24), `.devcontainer/devcontainer.json`, fail-closed SHA-256 installers (`scripts/install.sh`, `scripts/install.ps1`), `THIRD_PARTY_NOTICES.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and SHA-pinned GitHub Actions CI and Release workflows (Windows x64 + Linux x64, `SHA256SUMS.txt`, build provenance attestations).

### Changed
- **Cross-platform LLVM & OS portability:** Relaxed C99 slot compiler requirement from a single pinned version to upstream **LLVM `clang >= 20`** with a matching sibling `wasm-ld` (rejecting Apple Clang), set Rust MSRV to `1.97.0` (`edition = "2024"`, `wasmtime 51.0.1`), enabled both workspace crates in `default-members`, and ported all Rust integration tests to run on both Windows and Linux.
- **Security hardening:** Replaced `RandomState`-based token and seed helpers with OS CSPRNG (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix, fail-closed); added `std::hint::black_box` to the fixed-length, non-short-circuiting CSRF token comparator; hardened Mission Control per-method browser checks (`Host` allowlist on all routes, required `Origin` + `Content-Type: application/json` + `X-SpecBank-Token` plus optional `Sec-Fetch-Site`/`Referer` validation on POST, optional `Origin`/`Sec-Fetch-Site`/`Referer` checks on GET, token + `same-origin` checks on sensitive GETs, and `X-Frame-Options: DENY`); generalized `$HOME`/`$USERPROFILE` and multiline PEM redaction across Windows/Linux/macOS; and fixed `LiveKeyCache` monotonic epoch publication.

## [0.1.0] - 2026-12-16

Initial internal implementation of the core dual-bank WebAssembly runtime.

### Added
- Core WASM ABI v1 (`include/slot_abi.h`, `src/abi.rs`, `src/exec.rs`) with fixed 1 MiB linear memory, 9 exact exports, 0 imports, deterministic fuel metering, 2-second epoch interruption, default-on `0xA5` `OUT` canary, and post-call `IN`-buffer equality verification.
- Freestanding C99 phase 1–3 pre-compile lint, `clang -E` rescan, `env_clear()` isolation, `deps.d` exactness check, and 2x isolated local build SHA-256 verification (`src/compiler.rs`).
- Two-phase Gate 0 static WebAssembly audit (`src/audit.rs`, `wasmparser 0.263.0`) and G0b geometry probe.
- Dual-bank A/B state store (`src/bank.rs`), `StateLock`-serialized actor-tagged writes, unkeyed SHA-256 hash-chained `ledger.jsonl` (`src/ledger.rs`), and hardened filesystem helpers (`src/fsx.rs`).
- Five-gate verification funnel (G0–G4), fresh/warm repeatability checks, differential reference oracle, metamorphic laws, delta-debugging input shrinker, negative fixtures (`fixtures/evil/`), scrubbed incident staging (`src/doctor.rs`), and holdout Witness probe (`src/witness.rs`).
- Three built-in freestanding C99 pilots: `ru-price-normalizer`, `ru-text-hygiene`, and `swm-frame-codec`, each with golden vectors, mutants, and demonstration holdouts.
- Optional loopback-only Mission Control UI (`src/ui.rs`, `web/*`) with strict zero-inline CSP, CSRF token, and zero `innerHTML` sinks.
- Built-in ABBA/BAAB micro-benchmark harness (`src/bench.rs`).
