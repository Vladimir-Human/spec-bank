# Threat Model and Non-Goals

SpecBank assumes the author of a candidate C99 parser may be mistaken or hostile. It assumes the local host running compilation, verification, storage, and serving is trusted. If an untrusted actor already has write access to the host account, toolchain, or state directory, the guarantees below do not hold.

## 1. Security objectives

- **Selection integrity:** a candidate rejected at **G0–G3** must never alter the active bank or generation (`gen`). A post-swap **G4** failure occurs *after* selection and triggers a separate recovery transition (`gen+1`). Every evaluation reports the exact generation and bank (`A`/`B`) that produced it.
- **Bounded guest execution:** untrusted guest code receives fixed 1 MiB linear memory, zero imports, deterministic fuel limits, and a 2-second epoch deadline, with no filesystem, network, clock, or environment access.
- **Independent holdout evidence:** candidate authors must not see private witness holdouts, expected answers, random seeds, or host filesystem paths when fixing a defect.
- **Data hygiene:** inputs, receipts, compiler diagnostics, and exported audit reports must not echo host usernames, local paths, PEM keys, or API tokens.

## 2. Logical roles and `StateLock` write boundaries

SpecBank models four ledger-tagged actors plus read-only serving clients on a single host, serializing every state mutation per pilot through an exclusive `StateLock` and tagging each `ledger.jsonl` entry with its actor:

| Logical actor | Trusted for | Must not have |
|---|---|---|
| `DOCTOR` (candidate author) | Submitting a single freestanding C99 file or reply for verification | Private witness fixtures, host credentials, direct writes to state |
| `OWNER` (local operator) | Selecting trusted LLVM/Rust toolchains, managing backups, manual rollback, approving external oracles | Unreviewed scripts executing with operator privileges |
| `HOST` (local verifier) | Running G0–G4 gates, sole promotion of verified `.wasm` banks, auto-rollback on G4 smoke canary failure | Exposure of private holdouts in public receipts |
| `WITNESS` (holdout checker) | Evaluating the active bank against holdout cases; on failure, acquiring `StateLock` to append one minimal vector to `promoted.jsonl` (updating `spec_sha`), verify any standby bank against G0 + G1 + G3a, and either roll back to that standby (`gen+1`, `actor=WITNESS`, marked `Degraded` until re-verified against the updated `spec_sha`) or set `DEGRADED_NEEDS_HEAL` (`ERR_BOTH_BANKS_FAILED`, exit `3`) | Ability to compile, upload, or promote candidate `.wasm` code |
| Serving client (`specbank_ffi` / `serve` / CLI `eval`) | Supplying untrusted runtime inputs and checking `res.ok` before decoding | Write access to the state directory |

**Critical scope boundary:** these are **logical roles on one trusted OS account**, not mutually distrustful operating-system principals. Directory layout and read-only runtime APIs do not create separate OS identities. Protect the state directory, private witness directory, and external backups with OS file permissions; if you require separation between mutually distrustful operators, enforce that boundary outside SpecBank.

## 3. Control matrix

| Control | What it protects against | What remains possible |
|---|---|---|
| C99 phase 1–3 lint + `clang -E` rescan + 2x isolated compile + `deps.d` check | Preprocessor smuggling (`#include`, `#embed`, token paste), local build divergence between the pair, env-var injection (`env_clear()`) | A compromised compiler binary can emit the same malicious `.wasm` twice. |
| G0 static `wasmparser` audit + Wasmtime sandbox | Host imports, `memory.grow`, floats, indirect calls, recursion, start sections, out-of-bounds memory escapes | C99 undefined behavior corrupting adjacent data **inside** the 1 MiB guest memory; compiler or Wasmtime bugs. |
| Deterministic fuel + 2 s epoch timeout + 128 KiB / 256 KiB item caps | Infinite loops and per-call memory/CPU exhaustion | High request volume from untrusted callers can still saturate host CPU/memory; rate-limit at the host boundary. |
| G1–G3 gates + `OracleError` isolation | Regressions on known cases, accidental cross-call state leaks, reference mismatches, and false agreement when an oracle crashes | Unexercised edge cases, adversarial BSS counters in `W`-mode, bugs shared by both candidate and reference, or a flawed reference. |
| Atomic dual-bank swap + rollback | Leaving the active bank untouched on G0–G3 rejection; switching back without recompiling | Calls served during the post-swap G4 window, pinned handles that have not reloaded, and downstream effects cannot be retracted. |
| Unkeyed SHA-256 chain in `ledger.jsonl` | Detecting broken links, torn trailing appends, or divergence from `head.json` (`exit 3`) | Coordinated suffix truncation or full-directory replacement by a privileged host writer. |
| Read-only snapshot cache (`auto-reload` / `status_json`) vs forced reload (`src/runtime.rs`) | Pinning one immutable, previously verified snapshot across a batch and detecting `head.json` SHA-256 or `ledger.jsonl` length changes without disk writes | An out-of-band contract edit or same-length ledger modification with unchanged `(head_sha, ledger_len)` returns the earlier verified snapshot rather than performing a fresh disk check; request a forced reload (`reload(force=true)`) for full disk/contract revalidation. |
| CLI build identity (`BUILT_SOURCE_SHA256`, `binary_sha256`) vs native FFI library identity (`ffiBinarySha256`) vs caller-owned FFI memory (`crates/specbank-ffi`) | Detecting stale CLI binaries against normative source, binding exact `specbank_ffi` library bytes to a producing build when checked via `verify.mjs` provenance binding, rejecting null/misaligned/overlapping output ranges, and blocking Rust panics across C-ABI | CLI identity alone does not certify `specbank_ffi` bytes without explicit FFI digest/provenance binding; runtime FFI checks cannot prove caller-owned pointer liveness, allocation bounds, or cross-thread synchronization. |

## 4. Guest isolation stops at linear memory

Wasmtime traps any load or store outside the guest's 1 MiB linear memory; after a non-trapping return, the host compares `IN` bytes against the original input slice and (when `canary=True`, the default) scans the unused `0xA5` suffix `out[ret..out_cap]` on non-negative returns (`0 <= ret <= out_cap`, `out_tail`) and all of `out[0..out_cap]` on negative error returns (`ret < 0`, `out_err_dirty`). Even so, C99 undefined behavior inside linear memory can silently overwrite neighboring guest variables or produce an ordinary-looking wrong answer before Wasmtime sees anything wrong. Review integer arithmetic and buffer bounds in C99 candidates, and keep `canary=True` unless you have verified the slot and explicitly measured the tradeoff.

### G2 repeatability and the linear-memory BSS counter limit

Gate 0 restricts WebAssembly **globals** to one mutable `i32` (`sp_init = 32768`), not static BSS arrays located above `sp_init` in linear memory (which C slots use for `slot_in_buf`, `slot_out_buf`, and scratch buffers). During Gate 2, `W`-mode replay runs forward, reverse, and shuffled sequences each on a fresh `WasmSlotW` instance over a finite corpus (`C2 = golden ∪ promoted ∪ boundary ∪ 512 fuzz`, roughly 550–650 calls per replay).

Because that replay length is finite, an **adversarial** candidate can keep a static BSS counter (`static u32 calls = 0; if (++calls > 1000u) out[0] ^= 1u;`) that stays quiet across G2 and alters output only after call #1,000 inside a larger warm batch (`W`-mode, capped at `4,096` items per stack-scoped instance).

- **`F`-mode (the single-call default) is immune to cross-call BSS state**, because every call runs in a fresh Wasmtime `Store` and linear memory.
- Treat Gate 2 as an **empirical regression detector for accidental cross-call state leaks**, not a formal proof against an adversarial time-bomb in `W`-mode.
- Keep `F`-mode for untrusted candidates when latency budgets allow. Post-`slot_reset()` linear-memory cleanliness diffing in G2 is tracked for `v0.3.0` ([Roadmap](../ROADMAP.md)).

## 5. Host software and external oracles

The LLVM toolchain, `specbank` binary, `specbank_ffi` shared library, and Python/Node SDKs run as ordinary host software, not inside WebAssembly.

For declarative custom pilots (`--pilots-dir`), `oracle.kind = "wasm_ref"` is the sandboxed default and runs the reference parser inside Wasmtime. Setting `oracle.kind` to `"python"` or `"node"` is **refused unless `--allow-external-oracle` is explicitly passed**. Even when enabled:

- SpecBank resolves the interpreter strictly from `PATH` outside untrusted working directories (blocking current-directory binary hijack while permitting OS-managed symlinks such as `/usr/bin/python3`), clears environment variables, checks the pinned script SHA-256, and kills the process group after the 30-second timeout.
- The external oracle still executes with the host OS user's permissions. A timeout bounds wait time; it does **not** sandbox filesystem or network access. Treat `--allow-external-oracle` as explicit approval to run code you have reviewed.

## 6. Private witnesses and OS CSPRNG

The `hidden/` directories shipped inside `pilots/` and `custom-pilots/` are **public demonstration fixtures**. Anyone who clones this repository can read them. They verify the workflow and catch regressions, but they cannot prove that an external contributor generalized beyond published tests.

For real deployments:

- Store private witness pools outside public Git, outside release archives, and outside shared logs or AI prompts.
- Rotate holdouts after any accidental exposure.
- Witness selection randomness uses the host OS cryptographic random source (`BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` on Windows, `/dev/urandom` on Unix, failing closed on entropy error — never falling back to a non-cryptographic PRNG). Cryptographic sampling prevents predictable selection, but it cannot make public examples secret.

## 7. Unkeyed SHA-256 ledger

Each line of `ledger.jsonl` commits to the SHA-256 hash of the preceding raw line, and `head.json` binds the tip hash, generation, and active bank SHA-256/CRC32. On load, any broken chain, torn tail, or bank digest mismatch fails closed with exit code `3` (`ERR_LEDGER_INTEGRITY` or `ERR_BANK_HASH_MISMATCH`).

Because no secret signing key, HMAC key, or external timestamping service authenticates the chain, `ledger.jsonl` detects broken links, torn trailing lines, and divergence from `head.json`'s `ledger_seq`/`ledger_tip`. It does **not** detect coordinated suffix truncation of `ledger.jsonl` and `head.json` without an independent trusted tip, nor full-directory replacement by a privileged host writer. If provenance or freshness against host compromise matters, keep out-of-band checkpoints and backups outside the writable state directory.

## 8. Post-swap G4 exposure window and pinned handles

G4 smoke canaries (active-bank verification) execute **after** `head.json` points to the newly promoted bank so the promoted read path and automatic `gen+1` rollback are exercised end-to-end. Between the atomic swap and a G4 failure (and automatic rollback), concurrent callers that reload the snapshot may observe the newly promoted bank, and in-flight requests finish on that snapshot.

Rollback is **not** a barrier for already-pinned serving handles: only **new or refreshed snapshots** (`auto_reload=True` or explicit `reload()`) observe the rolled-back generation, and rollback cannot retract an emitted price, cancel a payment, or repair a database row. On a Witness rollback, appending the promoted counterexample changes `spec_sha`, so the restored standby enters `Status::Degraded` (`verified=false`) until re-verified against the updated contract. Before resuming normal traffic after a G4 or Witness rollback, reload or retire pinned handles, drain in-flight calls, verify `gen` and the active bank's `wasm_sha256`, and reconcile downstream records logged during the affected generation.

**Cached snapshot freshness boundary:** `auto-reload` (`SB_FLAG_AUTO_RELOAD`) and `status` (`status_json`) check only `(head_sha, ledger_len)` on the fast path (`src/runtime.rs:828-842`, `src/runtime.rs:854-879`). They detect `head.json` changes and `ledger.jsonl` length changes, but may serve an earlier verified in-memory snapshot when those two values are unchanged (for example after an out-of-band contract edit or same-length ledger modification). Request a forced reload (`reload(force=true)`) for a full disk, ledger, bank-hash, and contract check before admitting a repaired or changed deployment.

## 9. Optional loopback Mission Control UI v2

The hand-rolled localhost HTTP server (`specbank ui`) is **completely optional** and is never started by `eval`, `serve`, or `specbank_ffi`. When launched, it binds strictly to `127.0.0.1` (no `0.0.0.0` or `--bind` flag exists) and exposes both read-only inspection and state-changing operator routes (`init`, `fault`, `attack`, `stage`, `heal`, `witness`, `rollback`). Use a disposable state directory when experimenting.

Because a browser visiting an unrelated website can still attempt DNS rebinding or cross-site requests against localhost, the request dispatcher (`src/ui.rs`) enforces distinct per-method browser controls:

| Route class | Controls enforced |
|---|---|
| **All requests (GET & POST)** | Strict `Host` allowlist (`127.0.0.1:<port>` or `localhost:<port>`); zero CORS headers; strict zero-inline CSP (`default-src 'none'; script-src 'self'; ...; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, embedded static assets (`include_str!`, zero filesystem path joins) |
| **POST (state-changing & eval)** | Requires exact matching `Origin`, `Content-Type: application/json`, duplicate-JSON-key rejection, and `X-SpecBank-Token`; rejects non-`same-origin` `Sec-Fetch-Site` or non-matching `Referer` when present; single-flight mutation locking |
| **Ordinary GET (`/`, `/api/state`, `/api/ledger`, `/api/fleet`)** | Rejects request bodies; rejects non-matching `Origin` or `Referer` when present; rejects `Sec-Fetch-Site` outside `same-origin` / `none` when present |
| **Sensitive GET (`/api/diff`, `/api/dot-inbox`, `/api/report`)** | Requires `X-SpecBank-Token`, matching `Origin` if present, and exact `Sec-Fetch-Site: same-origin` if present |

The per-launch 32-byte `X-SpecBank-Token` is drawn from the host OS CSPRNG. The verifier checks byte length first and then accumulates differences across equal-length bytes without an early mismatch return (using `std::hint::black_box` to avoid external crypto dependencies for a localhost per-launch CSRF token — a fixed-length, non-short-circuiting comparison, not a formally verified constant-time proof).

Do not expose Mission Control through a reverse proxy, port forward, or tunnel, and review exported screenshots before sharing them. These controls do not protect against a compromised local browser, malicious browser extension, or another process running under the same local OS user.

## 10. Optional Dot Inbox file-handling boundary

When `specbank ingest-dot` or `specbank ui --dot-inbox <dir>` reads candidate Markdown replies from a flat inbox directory, it enforces:

- Flat `.md` filenames only (no traversal, no nested paths, reparse-point/symlink refusal on both directory and file).
- Open-handle regular-file and single-link verification (`GetFileInformationByHandle` `nNumberOfLinks == 1` on Windows; `fstat` single-link check on Unix) to block hard-link escapes.
- Bounded `<= 1 MiB` read with embedded-NUL rejection, strict UTF-8 validation, and 400 ms torn-write debounce in `--watch` mode.
- Content-addressed `op_id` deduplication in `ingested_replies.jsonl`, read-only `--archive-mode keep` default, and same-filesystem two-step no-clobber archival when `--archive-mode move` is explicitly selected (`hard_link` + `unlink` on POSIX — creating the destination link fails if occupied; if interrupted before `unlink`, two links exist until the operator pauses ingestion, reconciles `op_id`/receipt, and removes the duplicate source link).

## 11. Incident response

1. Stop promoting new candidates and record the pilot, `gen`, the active bank's `wasm_sha256`, and first failing check.
2. Preserve a copy of the state directory locally; never paste raw private inputs, stack traces with user paths, or holdout vectors into public issues.
3. Roll back only to a bank that still passes validation (`specbank rollback <pilot>`). If neither bank is trustworthy (`ERR_BOTH_BANKS_FAILED`, exit `3`), halt traffic and restore from an independent backup.
4. Reload or retire pinned serving handles, drain in-flight calls, re-verify against both the known failing input and private holdouts, and reconcile affected downstream records before restoring traffic. Report security vulnerabilities privately via [SECURITY.md](../SECURITY.md).

## 12. Explicit non-goals (outside `v0.2.1`)

The following are deliberately outside `v0.2.1` (candidates for `v0.3.0+`):

- Cryptographically signed (Ed25519) or HMAC-authenticated `ledger.jsonl` and external transparency checkpoints.
- OS-level principal separation between `OWNER`, `WITNESS`, and serving processes.
- Remote or multi-tenant deployment of Mission Control UI.
- Guaranteed semantic correctness beyond the supplied golden, fuzz, law, reference, and witness suites, or exactly-once downstream side effects.
- Streaming or inputs larger than 128 KiB (WASM ABI v1 stays fixed 1 MiB).
- Non-C99 guest slot compilers (Rust `no_std`, Zig).
- Signed/notarized macOS release binaries, `crates.io` publication, PyPI platform wheels, and npm binary wrapper packages.
