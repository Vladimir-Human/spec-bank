# Benchmarks & Reproducible Methodology

Every performance figure cited for SpecBank `v0.2.0` comes from one reproducible script, [`scripts/bench_readme.py`](../scripts/bench_readme.py), saved as sanitized JSON in [`benchmarks/results/v0.2.0-baseline.json`](../benchmarks/results/v0.2.0-baseline.json). This document reports both where SpecBank is fast (warmed batched evaluation with the output canary off) and where you should not use it for speed (short regex cleanup in Python, single-item custom-pilot calls, or calls with the 256 KiB output canary enabled).

## 1. Test environment and methodology

All numbers below are **reported single-host measurements**, not reproduced multi-host release benchmarks.

- **Recorded baseline:** `2026-12-17T08:37:01Z` (`specbank.readme_benchmarks.v1`, release `0.2.0`, `single_host_reported: true`)
- **Host:** Windows 11 (`os_build 10.0.26300`), AMD64, `Intel(R) Core(TM) i5-14600K` (20 logical CPUs)
- **Toolchains:** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `clang 22.1.8`, `Python 3.13.9`, `Node v24.22.3`
- **Build profile:** `cargo build --workspace --release --locked` (`lto = "thin"`, `codegen-units = 4`, `strip = "symbols"`)
- **Bound measurement digests:** recorded inside `measurement_identity` in [`benchmarks/results/v0.2.0-baseline.json`](../benchmarks/results/v0.2.0-baseline.json) (`specbank.exe`, `specbank_ffi.dll`, `bench_readme.py`, all 3 compiled `.wasm` slots, and all 3 benchmark corpora).

### Measurement design

1. **Cold startup is measured separately from warmed execution.** A fresh Python process starts timers *inside* the Python interpreter (excluding OS process spawn and Python startup), loads `specbank_ffi` via `ctypes`, calls `sb_open`, runs the first `eval` (triggering `Slot::load` and Wasmtime Cranelift compilation), and exits (`5` independent processes, reported as **min / median / max** — no `p95` tail is inferred from `N = 5`).
2. **All steady-state runs warm Cranelift first.** Before starting any timer, every client runs warm-up evaluations so `F`-mode and `W`-mode are compared on equal footing without conflating first-call JIT cost with `F`-mode.
3. **Balanced schedules reduce order drift.** Paired runs use the 8-step ABBA/BAAB pattern `A, B, B, A, B, A, A, B` (`60` samples/side for `batch = 1`, `16` samples/side for `batch = 1,000`, `20` samples/side for `ru-unit-shrinkflation`), which balances mean position to reduce linear drift (it cannot eliminate nonlinear time trends). The 4-way `humanizer-ru` comparison uses a **4-way balanced Latin square** (`5` rounds x `4` permutations = `20` samples/arm).
4. **Quantile & rounding rules:** percentiles use nearest-rank indexing (`sorted[min(n - 1, ceil(p * n) - 1)]`, recorded as `nearest_rank_ceil_p_times_n_minus_1` in the JSON). JSON stores milliseconds to 3 decimal places and per-item microseconds to 4 decimal places; tables below display rounded values matching the JSON.
5. **Correctness assertions run before timing.** All warmed clients assert `ok=True` and expected `used_warm` (`False` for `F`, `True` for `W`); both integration workloads assert 100% output parity against the pure-Python reference before any benchmark sample is recorded.

## 2. Cold startup & Cranelift JIT (`ru-price-normalizer`)

Fresh Python process measuring `ctypes` load + `sb_open`, first `Slot::load` Cranelift JIT + first `F`-mode evaluation, and combined in-process cold total across `5` fresh processes (excludes OS process spawn and interpreter startup; component mins/maxes are not additive across runs):

| Stage (`5` fresh processes) | Min ms | Median ms | Max ms |
|---|---:|---:|---:|
| `ctypes` load + `sb_open` | 2.942 | 3.128 | 3.246 |
| First `eval` (includes `Slot::load` + Cranelift JIT) | 14.226 | 15.113 | 15.727 |
| Total in-process cold startup to first answer | 17.354 | 18.055 | 18.816 |

Reuse a single `SpecBank` handle across calls in long-lived services so Cranelift compiles each active bank once (and only recompiles after a live `reload` picks up a new generation).

## 3. Core warmed ABBA latency (`ru-price-normalizer`)

All numbers below come from a pre-warmed client. `F` creates a fresh guest instance for each item; `W` reuses one stack-scoped `WarmInstance` across the batch after calling `slot_reset()`.

### Single-item call latency (`batch = 1`, 60 samples/side)

Values are individual call latency in microseconds (`median / nearest-rank p95`):

| Client | F (`canary=ON`) µs | W (`canary=ON`) µs | F (`canary=OFF`) µs | W (`canary=OFF`) µs |
|---|---:|---:|---:|---:|
| Python FFI | 136.65 / 147.7 | 137.8 / 152.3 | 28.0 / 30.7 | 29.55 / 34.0 |
| Python IPC | 169.75 / 273.9 | 170.75 / 224.9 | 49.5 / 82.2 | 51.2 / 79.9 |
| Node IPC | 214.95 / 268.0 | 214.4 / 262.6 | 62.9 / 131.3 | 71.35 / 133.3 |

For a single item, `W` mode provides no advantage over `F` mode because a stack-scoped `WarmInstance` still allocates one instance for that single call (and carries batch `SBQ1`/`SBR1` framing overhead).

### Batched calls — amortized per-item time (`batch = 1,000`, 16 samples/side)

Values below are **amortized per-item time** (`median_batch_us / 1,000` and `p95_batch_us_per_item_amortized = p95_batch_us / 1,000`), **not** an individual-request latency percentile. For example, Node IPC `W`-mode `canary=OFF` takes `1,510.5 µs` at the batch p95 (`1.51 µs/item amortized`), whereas a single 1-item Node IPC `W`-mode `canary=OFF` call has a p95 of `133.3 µs`.

| Client | F (`canary=ON`) µs/item amort. | W (`canary=ON`) µs/item amort. | F (`canary=OFF`) µs/item amort. | W (`canary=OFF`) µs/item amort. |
|---|---:|---:|---:|---:|
| Python FFI | 139.23 / 153.83 | 56.38 / 57.91 | 26.32 / 28.34 | 2.11 / 2.78 |
| Python IPC | 135.27 / 137.41 | 56.46 / 63.76 | 26.77 / 28.31 | 2.20 / 2.38 |
| Node IPC | 158.62 / 178.04 | 60.10 / 67.67 | 27.63 / 30.55 | 1.08 / 1.51 |

Total wall-clock time for a 1,000-item batch in `W` mode (`canary=OFF`): **2.111 ms** median (`2.780 ms` p95) in Python FFI, **2.204 ms** median (`2.376 ms` p95) in Python IPC, and **1.077 ms** median (`1.511 ms` p95) in Node IPC.

### Explaining the two counterintuitive numbers

- **Why `canary=ON` dominates per-item cost:** WASM ABI v1 fixes `slot_out_cap = 256 KiB` uniformly even for a 48-byte struct. With `canary=ON` (the default), every call fills all **256 KiB** of `slot_out_buf` with `0xA5` before execution and scans the unused suffix `out[ret..out_cap]` on non-negative return (or all 256 KiB `out[0..out_cap]` on negative error return) — roughly 256 MB of fill and scan per 1,000-item batch. Across the three transports, the observed end-to-end median difference (`ON` minus `OFF`) ranges from **54.25 to 59.02 µs/item in `W` mode** (Python IPC `54.25`, Python FFI `54.27`, Node IPC `59.02`) and **108.50 to 131.00 µs/item in `F` mode** (Python IPC `108.50`, Python FFI `112.91`, Node IPC `131.00`). Turning the canary off (`canary=False` / `{ canary: false }` / `SB_FLAG_NO_CANARY`) **gives up per-call detection of guest writes past `ret` into the unused `slot_out_buf` suffix and writes to `slot_out_buf` on negative error returns**, while keeping fuel metering, the 2-second epoch deadline, Wasmtime linear-memory bounds, and host post-call `IN` equality intact.
- **Why Node IPC (`1.08 µs/item`) beats in-process Python FFI (`2.11 µs/item`) at `batch = 1,000` (`W`, `canary=OFF`):** V8 encodes and decodes 1,000-item `SBQ1`/`SBR1` binary frames faster than the pure-Python `struct` loops in `sdk/python/specbank/_wire.py`, which outweighs the cost of one stdio pipe round-trip for the batch.

## 4. Catalog workload: `ru-unit-shrinkflation` (1,000 titles)

Compares the declarative custom pilot [`custom-pilots/ru-unit-shrinkflation`](../custom-pilots/ru-unit-shrinkflation/spec.json) called through Python FFI (`UnitPriceAdapter`, warm client, 20 ABBA samples/side) against the pure-Python regex quantity extractor across 1,000 Russian retail product titles.

- **Exact output parity (on this sample):** `1,000 / 1,000` (values and dict key order)
- **Error fallbacks (on this sample):** `0` per 1,000 titles
- **Policy Python routing (on this sample):** `50` per 1,000 titles (`5%` — multi-span titles re-evaluated in Python by `UnitPriceAdapter` for exact float64 `math.isclose` tie-breaking)
- **Two separate paired baselines:** compare each SpecBank setting only against its own paired Python regex run below.

| Mode | Python regex median / p95 (ms) | SpecBank warm batch median / p95 (ms) | SpecBank µs/title | Paired median ratio |
|---|---:|---:|---:|---:|
| `canary=OFF` | 16.874 / 24.543 | 9.720 / 14.798 | 9.720 | **1.74x faster** (`16.874 / 9.720`) |
| `canary=ON` | 16.531 / 22.585 | 65.727 / 75.599 | 65.727 | **3.98x as long** (`0.25x`) |

**Scope caveats:**

- **Batch-only speedup (singleton vs amortized Python):** calling single-item `sb.eval("ru-unit-shrinkflation", title)` across `40` samples took **1,113.25 µs** median (`1,541.1 µs` p95, `canary=OFF`) and **1,194.40 µs** median (`1,672.4 µs` p95, `canary=ON`) — contrasted against `16.874 µs/title` amortized batched Python (no separate single-title Python loop is recorded in the baseline JSON). In `v0.2.0`, custom-pilot single calls do not yet cache parsed `spec.json` metadata across calls; caching custom-pilot metadata is planned for `v0.3.0` ([ROADMAP.md](../ROADMAP.md)). The `1.74x` speedup applies **only** to warm `eval_batch(..., warm=True, canary=False)`.
- Includes Python-side NFKC pre-normalization, the 50/1,000 multi-span policy-routed Python evaluations, and output decoding inside the timed loop; excludes cold startup and Cranelift JIT.
- Measures zero network or database I/O (in an end-to-end scraper taking seconds per request, saving ~7 ms per 1,000 titles is negligible on its own).
- Does **not** compare against a native Rust (PyO3) or C extension running directly in-process without the Wasmtime and `ctypes` boundary.

## 5. Negative result: `humanizer-ru v4.5.0` text cleanup

Evaluates `ru-text-hygiene` against the narrow five-character invisible-text cleanup path in [humanizer-ru v4.5.0](https://github.com/Vladimir-Human/humanizer-ru/tree/v4.5.0) across **200 synthetic narrow-eligible Russian prose chunks** (`20` samples/arm in a 4-way balanced Latin square).

- **Verdict:** `default_off_recommended` — **keep the compiled Python regex.**
- **Documented semantic gaps requiring Python fallback:** `7` documented Unicode cases in `integrations/humanizer_ru/hygiene_audit.py` (`U+2800` braille blank replacement, emoji ZWJ preservation, curly quotes/NNBSP/ellipsis preservation, `U+200E` bidi mark, Greek omicron homoglyph repair, em-dash, and guillemets). `0` fallbacks occur inside these 200 synthetic narrow chunks.

| Implementation (200 synthetic narrow chunks, 20 samples/arm) | Median ms | p95 ms | vs `re.subn` | vs Python char loop |
|---|---:|---:|---:|---:|
| Compiled Python `re.subn` | 0.155 | 0.277 | 1.00x (fastest) | 36.3x faster |
| SpecBank warm batch (`canary=OFF`) | 1.244 | 2.177 | **8.05x slower** | **4.53x faster** |
| Python character-by-character loop | 5.631 | 8.807 | 36.3x slower | 1.00x |
| SpecBank warm batch (`canary=ON`) | 12.191 | 13.129 | **78.86x slower** | **2.17x slower** |

Always quote `canary=OFF` and `canary=ON` together here: with `canary=OFF`, SpecBank beat the character loop by **4.53x** yet still ran **8.05x slower** than Python's C-backed `re.subn`; with `canary=ON` (the default), SpecBank ran **2.17x slower** than even the character loop (`12.191 / 5.631`) and **78.86x slower** than `re.subn`. Use SpecBank when you need sandboxed, verified, rollbackable replacements for untrusted parser changes — not to outrun CPython's compiled regex engine on simple character deletion.

## 6. Reproducing these numbers locally

Prerequisites for the full benchmark driver: **Rust `>= 1.97.0`**, upstream **LLVM `clang >= 20`** + sibling `wasm-ld`, **Python `3.10+`**, and **Node.js `22+`**.

```bash
cargo build --workspace --release --locked
python3 scripts/bench_readme.py --out ./my-baseline.json   # `python` on Windows
```

The script initializes a temporary state directory, asserts output parity and `used_warm` invariants across all workloads, checks that no host user paths appear in the output JSON, and writes the sanitized baseline.

To run the standalone Rust CLI microbenchmark for a built-in pilot from a source checkout, initialize a state directory first and invoke the built binary directly:

```bash
./target/release/specbank --state ./demo-state init ru-price-normalizer --from good --json
./target/release/specbank --state ./demo-state bench ru-price-normalizer --quick
```

(On Windows PowerShell, substitute `.\target\release\specbank.exe`.)
