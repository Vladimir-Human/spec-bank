# Which parser answers next?

Predict which bank handles the next request — and which failure modes SpecBank does and does **not** block. This is a **worked design quiz**, not live runtime telemetry.

Start with **Bank A** serving **generation 1** (`gen=1`) for `ru-price-normalizer`. Each question starts from the state it names.

1. Candidate B compiles cleanly with LLVM Clang, passes G0–G3, swaps into **Bank B at `gen=2`**, and then **fails** the post-swap G4 smoke canary. SpecBank automatically rolls back to Bank A (`gen=3`). A long-lived Python worker opened `SpecBank(root=".", state="./demo-state")` during the brief `gen=2` window and calls `sb.eval("ru-price-normalizer", text)` with default flags (`auto_reload=False`). **Which bank and generation answer that pinned worker's next call, and what does a freshly loaded snapshot see?**
2. Bank B passed G0–G3, swapped into `gen=2`, and passed G4. Later, an operator runs `specbank rollback ru-price-normalizer`. **What generation is active for a freshly loaded snapshot — `1` or `3`?**
3. An adversarial candidate hides a static counter in linear-memory BSS (`static u32 calls = 0; if (++calls > 1000u) out[0] ^= 1u;`). Does Gate 2 catch it? **Which serving mode (`F` vs `W`) is immune, and which is vulnerable on call #1,001 of a 2,000-item batch?**

<details>
<summary>Reveal the decisions</summary>

1. **The pinned worker still evaluates Bank B (`gen=2`); a freshly loaded (or reloaded) snapshot evaluates Bank A (`gen=3`).** Rollback is not an automatic barrier for already-pinned serving handles — callers must pass `auto_reload=True`, call `sb.reload(pilot)`, or retire old handles, and rollback cannot retract answers already returned during the post-swap G4 window.
2. **Bank A, generation 3.** Rollback is a new monotonic selection (`gen+1`), never a rewind to generation 1. In real incident logs, always record both `gen` and the active bank's full `wasm_sha256` digest rather than bank letters alone.
3. **Gate 2 does not catch it (`W` replays run ~550–650 calls per fresh instance). `F`-mode (the single-call default) is immune to cross-call BSS state** because every call allocates a fresh Wasmtime `Store` and linear memory. **`W`-mode (`eval_batch(..., warm=True)`) is vulnerable after call #1,000** within a single stack-scoped batch (capped at 4,096 items). Deterministic post-`slot_reset()` memory-cleanliness diffing is tracked for `v0.3.0` ([ROADMAP.md](../ROADMAP.md)).

</details>

## Second question: the batch matched 1,000 titles — is it faster?

A warm Python FFI batch ran the `ru-unit-shrinkflation` custom pilot against 1,000 Russian retail product titles and matched the pure-Python regex extractor on **1,000 / 1,000** titles (values and dict key order, `0` error fallbacks, `50 / 1,000` multi-span titles policy-routed to Python for exact float64 `math.isclose` tie-breaking).

Before opening the result below, decide whether SpecBank beats pure-Python regex with the default 256 KiB `0xA5` output-buffer canary **on**, **off**, or **both**.

<details>
<summary>Reveal the single-host measurements</summary>

Reported single-host measurements (Windows 11 `10.0.26300`, `Intel(R) Core(TM) i5-14600K`, 20 logical CPUs, 20 ABBA samples per side per setting; two separate paired baselines, not one pooled experiment; SpecBank times include Python pre-normalization, those `50 / 1,000` Python-routed titles, and decoding):

| Warm batch of 1,000 titles | Python regex median (ms) | SpecBank median (ms) | Result for that pair |
|---|---:|---:|---|
| `canary=OFF` | 16.874 | 9.720 | `16.874 / 9.720` = **1.74x faster** for SpecBank |
| `canary=ON` (default) | 16.531 | 65.727 | `65.727 / 16.531` = **3.98x as long** (`0.25x`) for SpecBank |

Nothing in this table recommends disabling safety checks blindly. Turning the `0xA5` canary off skips filling all 256 KiB of `slot_out_buf` before the call, scanning the unused suffix `out[ret..out_cap]` on non-negative returns, and scanning all of `slot_out_buf` on negative error returns (giving up per-call detection of guest writes past `ret` or into `OUT` on error), while keeping fuel metering, the 2-second epoch deadline, Wasmtime linear-memory bounds, and host post-call `IN` equality intact. Notice also that the speedup applies only to warm `eval_batch(..., warm=True, canary=False)`: a single-item `sb.eval("ru-unit-shrinkflation", title)` call took **1,113.25 µs** median (`canary=OFF`) or **1,194.40 µs** median (`canary=ON`) across 40 samples — contrasted against `16.874 µs/title` amortized batched Python.

On a separate workload — 200 synthetic narrow-eligible Russian prose chunks matching [humanizer-ru v4.5.0](https://github.com/Vladimir-Human/humanizer-ru/tree/v4.5.0)'s five-character invisible-text subset (20 samples/arm, 4-way balanced Latin square) — Python's compiled `re.subn` took **0.155 ms** at the median. SpecBank's warm batch took **1.244 ms** with `canary=OFF` (**8.05x slower** than `re.subn`) and **12.191 ms** with `canary=ON` (**2.17x slower** than even the **5.631 ms** pure-Python character loop). Keep the Python regex path there (`default_off_recommended`).

Full tables and methodology live in [docs/benchmarks.md](../docs/benchmarks.md) and [`benchmarks/results/v0.2.0-baseline.json`](../benchmarks/results/v0.2.0-baseline.json).

</details>
