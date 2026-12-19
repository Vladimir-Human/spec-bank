# spec-bank

**English** · [Русский](README.ru.md) · [Architecture](docs/architecture.md) · [Threat Model](docs/threat-model.md) · [Benchmarks](docs/benchmarks.md) · [Notes on X](https://x.com/Vladimir_Human)

Accepting an LLM-generated, contributor-submitted, or hot-patched parser into a running service is risky even when it compiles cleanly: it can misread a decimal separator, leak state across calls, or try to grow memory. SpecBank applies the embedded dual-bank A/B firmware pattern to user-space parsers. It compiles freestanding C99 to fixed-memory WebAssembly under Wasmtime, runs static, golden, repeatability, and differential gates (G0–G3) before swapping the active bank atomically, and runs a post-swap smoke canary (G4) with automatic rollback. Rollback returns to the prior bank without recompiling it.

[![CI](https://github.com/Vladimir-Human/spec-bank/actions/workflows/ci.yml/badge.svg)](https://github.com/Vladimir-Human/spec-bank/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/Vladimir-Human/spec-bank)](https://github.com/Vladimir-Human/spec-bank/releases) [![Runtime](https://img.shields.io/badge/runtime-Rust%201.97%2B%20%C2%B7%20LLVM%2020%2B-1f6feb.svg)](Cargo.toml) [![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-replay-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-replay-light.svg">
  <img src="docs/assets/hero-replay-light.svg" width="680" alt="Terminal replay of specbank heal ru-price-normalizer --src candidate.c passing G0 through G3, atomically swapping Bank A to Bank B at gen=2 with G4 smoke canary and chained SHA-256 ledger, while keeping Bank A on standby for rollback.">
</picture>
</p>

No install, 60 seconds: Bank A is live, Bank B passes G0–G3 and is promoted, then fails the G4 post-swap canary — what generation does rollback commit, and what does a pinned reader still see? [Answer before reading the code](challenges/01-which-bank.md).

## First minute: initialize a bank and reject a bad module

### Install

Pick one of three starting paths:

- **Prebuilt release archive (Windows x64 / Linux x64):** download from the [v0.2.1 release](https://github.com/Vladimir-Human/spec-bank/releases/tag/v0.2.1) and verify `SHA256SUMS.txt` before unpacking, or run the fail-closed SHA-256 installer script from this repo:
  - Linux x64: `./scripts/install.sh --version v0.2.1` (installs to `~/.local/specbank`, no root required)
  - Windows x64: `.\scripts\install.ps1 -Version v0.2.1` (installs to `%LOCALAPPDATA%\specbank`, no admin required)
- **Build from source:** requires **Rust `>= 1.97.0`** (`edition = "2024"`, `wasmtime 51.0.1` MSRV). Run `cargo build --release --workspace --locked`. Both `specbank` and the `specbank_ffi` shared library land in `target/release/`.
- **Docker (includes LLVM `clang-20` + `lld-20`, Python 3, Node 24):** run `docker build -t specbank:0.2.1 .` and `docker run --rm specbank:0.2.1 --version`. A ready [Dev Container](.devcontainer/devcontainer.json) is also included.

**Compiler prerequisite for C99 compilation:** evaluating an already-initialized bank requires no C compiler. Operations that compile C99 slots (`init`, `build`, `heal`, C attack fixtures) require upstream **LLVM `clang >= 20`** with a matching sibling `wasm-ld` (`lld`), not Apple Clang. Set `SPECBANK_CLANG` to the absolute path of `clang` if auto-discovery misses it.

### Run a live check and verify a G0 rejection

From the root of an unpacked archive (containing `bin/`, `lib/`, `pilots/`, and `fixtures/`) or a built source checkout (substitute `target/release` for `bin` and `lib`), initialize `ru-price-normalizer` into a fresh `./demo-state` directory and verify that `mem_grow` is rejected with exit code **`1`** without changing Bank A:

**Linux / Bash**

```bash
export PATH="$PWD/bin:$PATH"
export SPECBANK_BIN="$PWD/bin/specbank"
export SPECBANK_FFI_DLL="$PWD/lib/libspecbank_ffi.so"

(
  set -euo pipefail
  specbank --version
  specbank --state ./demo-state init ru-price-normalizer --from good --json
  before=$(specbank --state ./demo-state status ru-price-normalizer)
  printf '%s\n' "$before" | grep -Eq 'gen=1 active=A status=Healthy active_sha=[0-9a-f]{12}\b'
  specbank --state ./demo-state eval ru-price-normalizer --utf8 "299.90 ₽"

  rc=0
  msg=$(specbank --state ./demo-state attack ru-price-normalizer mem_grow 2>&1) || rc=$?
  printf '%s (exit=%d)\n' "$msg" "$rc"
  test "$rc" -eq 1
  printf '%s\n' "$msg" | grep -q 'ERR_WASM_OPCODE_FORBIDDEN'
  printf '%s\n' "$msg" | grep -q 'bank_active_unchanged=true'

  after=$(specbank --state ./demo-state status ru-price-normalizer)
  printf '%s\n' "$after"
  test -n "$after"
  test "$before" = "$after"
  echo "Bank A, generation, and active digest unchanged."
)
```

**Windows / PowerShell**

```powershell
$env:PATH = "$PWD\bin;$PWD\lib;$env:PATH"
$env:SPECBANK_BIN = "$PWD\bin\specbank.exe"
$env:SPECBANK_FFI_DLL = "$PWD\lib\specbank_ffi.dll"

specbank --version
if ($LASTEXITCODE -ne 0) { throw "specbank --version failed" }
specbank --state ./demo-state init ru-price-normalizer --from good --json
if ($LASTEXITCODE -ne 0) { throw "init failed" }

$before = (specbank --state ./demo-state status ru-price-normalizer) -join "`n"
if ($LASTEXITCODE -ne 0 -or
    $before -notmatch 'gen=1 active=A status=Healthy active_sha=[0-9a-f]{12}\b') {
  throw "Unexpected initial status: $before"
}
specbank --state ./demo-state eval ru-price-normalizer --utf8 "299.90 ₽"
if ($LASTEXITCODE -ne 0) { throw "eval failed" }

$msg = (specbank --state ./demo-state attack ru-price-normalizer mem_grow 2>&1) -join "`n"
$rc = $LASTEXITCODE
Write-Output "$msg (exit=$rc)"
if ($rc -ne 1 -or
    $msg -notmatch 'ERR_WASM_OPCODE_FORBIDDEN' -or
    $msg -notmatch 'bank_active_unchanged=true') {
  throw "Unexpected attack result (exit=$rc)"
}

$after = (specbank --state ./demo-state status ru-price-normalizer) -join "`n"
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($after)) {
  throw "Post-attack status failed"
}
Write-Output $after
if ($before -ne $after) { throw "Active bank state changed unexpectedly" }
Write-Output "Bank A, generation, and active digest unchanged."
```

What you should see:

- `specbank --version` prints `specbank 0.2.1`.
- `eval` prints `ru-price-normalizer [gen=1 bank=A mode=F ...] ok (48 B)` with `"price_kop":29990` (use `--hex 3239392e393020e282bd` on legacy terminals without UTF-8 input).
- `attack ... mem_grow` exits **`1`** with `ERR_WASM_OPCODE_FORBIDDEN` and `bank_active_unchanged=true` (an exit code of `4` means LLVM is missing, not a valid rejection).
- `before` and `after` `status` lines match identically (`gen=1 active=A status=Healthy active_sha=...`). In `status --json`, `head.active`, `head.gen`, and `head.banks.A.wasm_sha256` remain unchanged while `head.ledger_seq` advances (`2 -> 3`) to log the rejected attack in `ledger.jsonl`.

### Call the same state from Python, Node.js, or C

All three host interfaces read `./demo-state` read-only and need no C compiler at runtime.

**Python 3.10+ (`ctypes` FFI, zero third-party dependencies).** In an activated virtual environment, install the local SDK with `pip install -e ./sdk/python` (or set `PYTHONPATH=./sdk/python`). Save as `price.py` and run `python price.py`:

```python
from specbank import SpecBank

with SpecBank(root=".", state="./demo-state", transport="ffi") as sb:
    res = sb.eval("ru-price-normalizer", "299.90 ₽")
    if not res.ok:
        raise RuntimeError(f"eval failed: {res.meta.outcome_name} (ret={res.ret})")
    print("single:", res.decode()["price_kop"], "gen:", res.meta.gen, "bank:", res.meta.bank_name)

    batch = sb.eval_batch("ru-price-normalizer", ["299.90 ₽", "1 499 ₽"], warm=True)
    prices = [item.decode()["price_kop"] if item.ok else None for item in batch.items]
    print("batch:", batch.snapshot.bank_name, batch.snapshot.gen, prices)
```

Pass `transport="ipc"` to run the exact same API over an isolated `specbank serve --stdio --binary` child process instead of in-process FFI.

**Node.js 22+ (`SBX1` binary stdio IPC child process, zero dependencies).** Save as `price.mjs` at the archive or repo root and run `node price.mjs`:

```js
import { SpecBank, decodeOutput } from "./sdk/node/specbank.mjs";

const sb = await SpecBank.open({ root: ".", state: "./demo-state" });
try {
  const res = await sb.eval("ru-price-normalizer", "299.90 ₽");
  if (!res.ok) throw new Error(`eval failed: ${res.meta.outcome_name} (ret=${res.ret})`);
  console.log("single:", res.decode().price_kop.toString(), "gen:", res.meta.gen.toString());

  const batch = await sb.evalBatch("ru-price-normalizer", ["299.90 ₽", "1 499 ₽"], { warm: true });
  const prices = batch.items.map((it) =>
    it.ok ? decodeOutput("ru-price-normalizer", it.data).price_kop.toString() : null
  );
  console.log("batch:", batch.snapshot.bank_name, batch.snapshot.gen.toString(), prices);
} finally {
  await sb.close();
}
```

**C11 native host (`include/specbank_embed.h`).** See the [C host quickstart](docs/architecture.md#c-host-quickstart) for a complete `sb_open` / `sb_eval` / `sb_close` example using caller-owned buffers and zero cross-DLL frees. Guest C99 slots include a separate header, `include/slot_abi.h`.

## How dual-bank verification works

<p>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
  <img src="docs/assets/architecture-light.svg" width="860" alt="Architecture diagram showing logical same-host roles and StateLock-serialized actor-tagged store writes: Candidate Producer compiles C99 to WebAssembly with 1 MiB fixed linear memory, Verifier runs G0 through G4 as sole promoter of new banks into the A/B store, Read-Only Serving Runtime serves the active bank via FFI, stdio, or local UI reads while mutating UI actions serialize through StateLock, and Witness Probe appends one minimal vector and rolls back via StateLock without injecting candidate WASM.">
</picture>
</p>

Store mutations are serialized per pilot by `StateLock` and tagged in `ledger.jsonl` with the logical actor (`OWNER`, `DOCTOR`, `WITNESS`, or `HOST`). On normal verified updates, only the G0–G4 verification funnel promotes a compiled `.wasm` module into the standby bank and flips `head.json`. Serving clients (`specbank_ffi`, `specbank serve`, and read-only CLI/UI queries) open the store read-only against a monotonic snapshot. When a Witness probe finds a counterexample against the active bank, it acquires `StateLock` to append one minimal promoted vector to `promoted.jsonl` (updating `spec_sha`), checks whether a standby bank passes G0 + G1 + G3a, and either rolls back to that standby (`gen+1`, `actor=WITNESS`, marked `Degraded` until re-verified against the updated `spec_sha`) or marks the pilot `DEGRADED_NEEDS_HEAL` (`ERR_BOTH_BANKS_FAILED`, exit `3`) so operators halt traffic and repair or restore. Witness never compiles or injects candidate `.wasm`.

Every verified replacement passes four pre-swap gates (G0–G3) and one post-swap smoke canary gate (G4):

- **G0 (Compile & static audit):** C99 source lint, `clang -E` rescan, two isolated local builds compared by SHA-256 with exact `deps.d` verification, and a two-phase WebAssembly audit enforcing 0 imports, 9 exact exports, 1 MiB fixed linear memory, and integer-only instructions (no floats, `memory.grow`, indirect calls, tables, recursion, or start section).
- **G1 (Golden & promoted vectors):** Every public golden vector and promoted regression case must match in fresh-instance (`F`) mode.
- **G2 (Repeatability, fuzz & ABI probes):** Reused-instance (`W`) replays in forward, reverse, and seeded-shuffled orders must match `F` byte-for-byte after `slot_reset()` (catches accidental cross-call state leaks over ~600 calls, not an adversarial BSS counter time-bomb in `W`-mode; `F`-mode is immune — see [Threat Model](docs/threat-model.md#g2-repeatability-and-the-linear-memory-bss-counter-limit)); seeded fuzz inputs must stay within contract; invalid lengths (`-1`, `131073`, `i32::MIN`) must return `-100` without trapping.
- **G3 (Differential oracle & laws):** Byte-for-byte agreement with the reference implementation plus reference-free metamorphic laws. Why compile C99 to WASM if a reference oracle exists? For built-in pilots, the Rust reference is a self-contained demo testbed (if you already maintain a fast trusted native Rust parser in-process, keep it and skip SpecBank). For real custom pilots (`--pilots-dir`), you implement the candidate parser separately in freestanding C99, compile that C99 candidate to a portable 1 MiB WebAssembly slot, and compare its behavior against a `wasm_ref` module or an opt-in host-side reference oracle (such as a Python prototype) alongside golden cases and metamorphic laws (which are test checks, not compilation inputs); spec changes are explicit `OWNER` actions (`spec_sha256`), while untrusted `DOCTOR` patches fix C99 bugs against that contract.
- **G4 (Post-swap smoke canary / active-bank verification):** Runs `canary_k` synthetic checks **after** switching `head.json` to exercise the real promoted read path and automatic `gen+1` rollback end-to-end (explicitly not live traffic-split shadow routing). A failure records `canary_fail` and auto-rolls back (`gen+1`, `actor=HOST`). New or reloaded snapshots (`auto_reload=True` / explicit `reload()`) observe the rollback; it cannot retract answers already returned or update handles that remain pinned without reloading.

During execution, Wasmtime enforces linear-memory bounds, a deterministic fuel budget, and a 2-second epoch deadline. After return, the host compares `IN` bytes against the original input slice (post-call equality check, not continuous write-protection during execution). When the output canary is enabled (default ON), the host fills all 256 KiB of `slot_out_buf` with `0xA5` before the call, scans the unused suffix `out[ret..out_cap]` on a non-negative return (`0 <= ret <= out_cap`), and scans all of `slot_out_buf` on a negative error return (`ret < 0`, returning `AbiViolation("out_err_dirty")` if a failing guest dirtied `OUT`); callers on verified banks can opt out per call (`canary=False` / `{ canary: false }` / `SB_FLAG_NO_CANARY` / `--no-canary`) when trading output-buffer write detection for batch throughput.

### Built-in and custom pilots

- `ru-price-normalizer` — parses Russian retail price strings, old prices, pack counts, unit prices, and discount basis points into a 48-byte little-endian struct.
- `ru-text-hygiene` — strips invisible characters, normalizes spaces and punctuation, and detects Cyrillic/Latin homoglyphs (copying letters verbatim and reporting counts) into a `32 + N` byte payload.
- `swm-frame-codec` — validates and decodes bounded binary frames with IEEE CRC32 checks into `24 + 24*K` bytes.
- `custom-pilots/ru-unit-shrinkflation` — declarative custom pilot loaded via `--pilots-dir` that extracts weight, volume, and piece spans from product titles. Scaffold your own pilot with `specbank new <slug> --dir <pilots-dir>`.

Single guest inputs cap at **128 KiB in / 256 KiB out** inside **1 MiB** of linear memory. Host batches (`SBQ1`/`SBR1`) stream up to 4,096 items one item at a time inside **16 MiB** request / **32 MiB** response limits (`16,777,216 - 6 - len(pilot)` bytes over `SBX1` IPC).

## When NOT to use SpecBank

| If you need... | Start with... |
|---|---|
| A trusted native Rust parser you already maintain in-process | Keep the native Rust code (or PyO3 / C extension) directly |
| Zero-compiler scripting with built-in memory safety | Lua, Starlark, or QuickJS (SpecBank trades scripting ergonomics for ~1–2 µs/item deterministic integer bytecode with zero GC/alloc/callbacks) |
| Custom WASM imports, host callbacks, or growable memory | Wasmtime directly (or Wasmtime + Git/CI if only trusted developers ship updates via PRs) |
| General-purpose plugins with HTTP, KV, or filesystem services | Extism or the WebAssembly Component Model (WIT) |
| Declarative authorization or admission policies | Open Policy Agent (OPA) |
| Kernel-enforced OS process isolation per call | OS subprocess / seccomp / container (use `transport="ipc"` for a child Wasmtime process; per-call `fork`/`exec` cannot match ~1–2 µs/item warm batches) |
| Streaming parsers or inputs larger than 128 KiB | A streaming parser or dedicated service |

**Why freestanding C99 instead of Rust `no_std` in `v0.2.0`?** A single `.c` file plus `include/slot_abi.h` compiles twice deterministically in milliseconds with zero crate graph, zero `Cargo.lock` supply-chain surface, and compact blind-repair prompts (`no_std` Rust and Zig evaluation are tracked in [ROADMAP.md](ROADMAP.md)). The tradeoff is real: C undefined behavior remains possible inside the guest's 1 MiB linear memory, where an out-of-bounds access traps while overwriting an adjacent guest variable can still produce a plausible wrong answer.

## Threat model and non-goals

SpecBank treats the candidate C99 author as untrusted and assumes a single trusted local host runs compilation, verification, storage, and serving. `OWNER`, `DOCTOR`, `WITNESS`, and `HOST` are **logical roles on one host account**, not OS-level security principals.

- `ledger.jsonl` links entries with an unkeyed SHA-256 hash chain; it detects broken links, torn trailing lines, and divergence from `head.json`, not coordinated suffix truncation or a host writer replacing the entire state directory.
- Bundled `hidden/` directories in this repository are **public demonstration fixtures**; keep private holdouts outside public Git and outside prompts.
- External reference oracles (`--allow-external-oracle`) run with the host interpreter's permissions; inspect oracle scripts before enabling them.
- The optional local Mission Control HTTP server (`specbank ui`, never started by `eval`, `serve`, or `specbank_ffi`) binds `127.0.0.1` only and enforces strict `Host` validation on every route, matching `Origin` + `Content-Type: application/json` + `X-SpecBank-Token` (generated via OS CSPRNG `BCryptGenRandom` on Windows / `/dev/urandom` on Unix and verified via fixed-length, non-short-circuiting comparison with `std::hint::black_box`) on POST, optional Fetch Metadata/`Referer` checks, strict CSP, and `X-Frame-Options: DENY`.

Read the full [Threat Model](docs/threat-model.md) before accepting untrusted candidate code.

## Benchmarks

All figures below are **reported single-host measurements** from one Windows 11 machine (`os_build 10.0.26300`, `Intel(R) Core(TM) i5-14600K`, 20 logical CPUs, `rustc 1.100.0`, `clang 22.1.8`, `Python 3.13.9`, `Node v24.22.3`) via [`scripts/bench_readme.py`](scripts/bench_readme.py), bound to binary and corpus SHA-256 digests in [`benchmarks/results/v0.2.0-baseline.json`](benchmarks/results/v0.2.0-baseline.json) (not multi-host reproduced release results).

### Negative result first: keep the Python regex for `humanizer-ru`

On 200 synthetic narrow-eligible Russian prose chunks matching [humanizer-ru v4.5.0](https://github.com/Vladimir-Human/humanizer-ru/tree/v4.5.0)'s five-character invisible-text subset (`20` samples/arm in a 4-way balanced Latin square), compiled Python `re.subn` took **0.155 ms** at the median (`0.277 ms` p95). SpecBank's warm batch took **1.244 ms** with `canary=OFF` (**8.05x slower** than `re.subn`, though **4.53x faster** than a Python character loop at `5.631 ms`) and **12.191 ms** with `canary=ON` (**2.17x slower** than even the character loop, **78.86x slower** than `re.subn`). Seven **documented** Unicode edge cases also require Python fallback (`0` triggered inside these 200 narrow chunks). Keep the Python regex path (`default_off_recommended`), and choose SpecBank for verified replacement rather than beating CPython's compiled regex engine.

| Path (200 synthetic narrow chunks, 20 samples/arm) | Median ms | p95 ms |
|---|---:|---:|
| Compiled Python `re.subn` | 0.155 | 0.277 |
| SpecBank warm batch (`canary=OFF`) | 1.244 | 2.177 |
| Python character-by-character loop | 5.631 | 8.807 |
| SpecBank warm batch (`canary=ON`) | 12.191 | 13.129 |

### Core runtime latency (`ru-price-normalizer`)

Across `5` fresh Python processes, end-to-end cold startup (inside Python: `ctypes` load + `sb_open` + first `Slot::load` Cranelift JIT + first `F`-mode eval) took **18.055 ms** median (min `17.354 ms`, max `18.816 ms`; first eval with JIT alone: `15.113 ms` median, min `14.226 ms`, max `15.727 ms`). Five samples capture startup cost rather than a population tail.

The table below reports explicitly warmed ABBA runs in **microseconds per item (median / nearest-rank p95)**. For `batch = 1` (`60` samples/side), values are individual call latency. For `batch = 1,000` (`16` samples/side), values are **amortized per-item time** (`batch call median or p95 ÷ 1,000`, not an individual-request p95): for example, Node IPC `W`-mode `canary=OFF` is `1.08 / 1.51 µs/item amortized` across 1,000 items (`1,510.5 µs` batch p95), whereas its single-item p95 is `133.3 µs`.

| Client | Batch | F (`canary=ON`) | W (`canary=ON`) | F (`canary=OFF`) | W (`canary=OFF`) |
|---|---:|---:|---:|---:|---:|
| Python FFI | 1 | 136.7 / 147.7 | 137.8 / 152.3 | 28.0 / 30.7 | 29.6 / 34.0 |
| Python FFI | 1,000 (amortized) | 139.2 / 153.8 | 56.4 / 57.9 | 26.3 / 28.3 | 2.11 / 2.78 |
| Python IPC | 1 | 169.8 / 273.9 | 170.8 / 224.9 | 49.5 / 82.2 | 51.2 / 79.9 |
| Python IPC | 1,000 (amortized) | 135.3 / 137.4 | 56.5 / 63.8 | 26.8 / 28.3 | 2.20 / 2.38 |
| Node IPC | 1 | 215.0 / 268.0 | 214.4 / 262.6 | 62.9 / 131.3 | 71.4 / 133.3 |
| Node IPC | 1,000 (amortized) | 158.6 / 178.0 | 60.1 / 67.7 | 27.6 / 30.5 | 1.08 / 1.51 |

### Catalog workload (`ru-unit-shrinkflation`, 1,000 titles)

Across two separate paired warm baselines (`20` samples/side, `1,000/1,000` value + key-order parity, `0` error fallbacks, and **`50 / 1,000` multi-span titles policy-routed to Python** for exact float64 `math.isclose` tie-breaking): with `canary=OFF`, the hybrid SpecBank warm batch (including Python NFKC pre-normalization, those `50 / 1,000` Python-routed titles, and decoding) took **9.720 ms** median (`14.798 ms` p95, `9.720 µs/title`) vs **16.874 ms** median (`24.543 ms` p95) for pure-Python regex (**1.74x faster**). With `canary=ON`, filling 256 KiB of `slot_out_buf` and scanning the unused suffix on every title pushed SpecBank to **65.727 ms** median (`75.599 ms` p95) vs its paired Python baseline of **16.531 ms** (`22.585 ms` p95) — **3.98x as long** (`0.25x`). The speedup applies **only** to warm `eval_batch(..., warm=True, canary=False)`: a single-item `sb.eval("ru-unit-shrinkflation", title)` call took **1,113.25 µs** median (`1,541.1 µs` p95, `canary=OFF`) or **1,194.40 µs** median (`1,672.4 µs` p95, `canary=ON`) across `40` samples (contrasted with `16.874 µs/title` amortized batched Python; caching custom-pilot metadata lookups is tracked for `v0.3.0`). These runs exclude process startup and Cranelift JIT, and do not compare against native Rust (PyO3) or C extensions.

See [Benchmarks & Methodology](docs/benchmarks.md) and the raw sanitized baseline in [`benchmarks/results/v0.2.0-baseline.json`](benchmarks/results/v0.2.0-baseline.json).

## Mission Control UI v2 (optional local control panel)

The localhost HTTP server is optional and is **never started** by `specbank eval`, `specbank serve`, or `specbank_ffi`. Launch it explicitly on a disposable state directory (`specbank --state ./demo-state ui`, loopback `127.0.0.1:7317` by default) to inspect fleet status, diff Bank A against Bank B, compare outputs and fuel side-by-side, export scrubbed JSON/Markdown audit reports, or run state-changing control actions (`init`, `fault`, `attack`, `stage`, `heal`, `witness`, `rollback`) serialized through `StateLock`.

![Mission Control fleet deck showing active and standby banks](docs/assets/ui-deck.png)

![Mission Control bank comparison showing A-vs-B output and fuel deltas](docs/assets/ui-diff.png)

## Supported platforms

| Platform | Prebuilt archive | CI coverage |
|---|---|---|
| Windows x64 | `specbank-v0.2.1-x86_64-pc-windows-msvc.zip` | Required |
| Linux x64 | `specbank-v0.2.1-x86_64-unknown-linux-gnu.tar.gz` | Required |
| macOS | Source build (Rust `>= 1.97.0` + Homebrew LLVM `>= 20`) | Untested in CI |

## How this was built

AI assistants helped draft parts of the implementation, tests, and documentation. Locally, each verified candidate replacement runs through two isolated `clang` builds compared by SHA-256, static WebAssembly audit, and gates G1–G4. Separately, this repository's CI runs negative attack fixtures, C/Python/Node SDK suites, and Windows/Linux release archive smoke tests on SpecBank itself — check the [CI workflow](https://github.com/Vladimir-Human/spec-bank/actions/workflows/ci.yml) and [benchmarks](docs/benchmarks.md) for verifiable behavior rather than taking prose on faith.

## Documentation and project links

- [Architecture, ABI v1, CLI & Embedding Guide](docs/architecture.md)
- [Threat Model & Non-Goals](docs/threat-model.md)
- [Benchmarks & Reproducible Methodology](docs/benchmarks.md)
- [Design Quiz: Which Parser Answers Next?](challenges/01-which-bank.md) · [Roadmap](ROADMAP.md)
- [Optional Blind-Repair Workflow (`stage` / `ingest-dot` / `dot-harness`)](docs/integrations/dot-self-healing.md)
- [Changelog](CHANGELOG.md) · [Release Notes v0.2.1](docs/releases/RELEASE_NOTES_v0.2.1.md) · [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md) · [MIT License](LICENSE)
