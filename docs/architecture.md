# SpecBank Architecture & Technical Reference

A deterministic parser can break in two independent ways. It can reach for resources outside its contract (importing host functions, growing linear memory, looping without bound), or it can obey every resource limit while misparsing a decimal separator or leaking state from the previous call. SpecBank separates those failure modes into a restricted freestanding C99-to-WebAssembly ABI, a five-gate verification funnel (G0–G4), and an atomic dual-bank state store with rollback.

## 1. Dual-bank state model and logical roles

Each **pilot** defines one parsing task (such as `ru-price-normalizer`), its input/output wire layout, fuel formula, golden test vectors, and reference oracle. A **slot** is a compiled WebAssembly binary implementing that pilot. Each pilot's state directory holds two slots — **Bank A** and **Bank B** — behind an atomic pointer in `head.json`, an append-only SHA-256 hash-chained `ledger.jsonl`, and any promoted counterexamples in `promoted.jsonl`.

A **generation (`gen`)** counts active-bank selections (`init`, `swap`, `rollback`, `fault_inject`), not unique binaries. Rolling back from Bank B (`gen=2`) to Bank A produces `gen=3` pointing back to Bank A's original `.wasm` digest. Always record both `gen` and the active bank's `wasm_sha256` (`head.banks.<active>.wasm_sha256` in `status --json` / `active_wasm_sha256` in runtime snapshots) when investigating an incident.

### Logical same-host roles and `StateLock` writes

All state-mutating operations acquire a per-pilot exclusive lock (`StateLock`) and tag every ledger record with one of four logical actors:

| Role / Actor | Responsibility | Store write authority |
|---|---|---|
| Operator (`OWNER`) | Chooses the trusted toolchain, initializes banks, triggers manual rollbacks, repairs torn ledger tails | Acquires `StateLock` for `init`, `build`, `fault`, and `rollback` (`actor=OWNER`), plus `ledger --repair-torn-tail` (operator-triggered under `StateLock`, tagged `actor=HOST`). Note: `init --from faulty` and `fault` are exceptional unverified test fixtures (G1–G4 skipped, `verified=false`), never verified admissions. |
| Candidate Producer (`DOCTOR`) | Supplies an untrusted freestanding C99 source file (locally or via a staged incident pack) | Never writes directly; the local Verifier runs G0–G4 and commits `swap` (`actor=DOCTOR`) only if all pre-swap gates pass |
| Verifier (`HOST`) | Executes G0–G4 gates and post-swap smoke canaries | Sole path for normal verified replacement into standby and `head.json`; on G4 smoke canary failure, commits `canary_fail` and auto-rollback (`actor=HOST`) |
| Witness Probe (`WITNESS`) | Tests the active bank against holdout inputs | Reads the active bank; on a counterexample, acquires `StateLock` to append one minimal vector to `promoted.jsonl` (updating `spec_sha` and invalidating prior full-gate verification flags), record `witness_hit`, and verify any standby bank against G0 + G1(`golden ∪ promoted`) + G3a. If standby passes, commits `rollback` (`gen+1`, `actor=WITNESS`, `status=Degraded` until re-verified against the updated `spec_sha`); if no standby exists or standby fails, marks `DEGRADED_NEEDS_HEAL` and fails closed (`ERR_BOTH_BANKS_FAILED`, exit `3`). Never compiles or injects candidate `.wasm`. |
| Serving Runtime (read-only) | Executes `eval` / `eval_batch` via `specbank_ffi`, `specbank serve`, CLI `eval`, or read-only UI queries | Zero store writes; pins immutable snapshots monotonically (`Arc<LiveSnapshot>` in `SlotRuntime` embedding; `Arc<LiveBankCore>` in Mission Control UI cache) |

These roles are logical boundaries on a single trusted host OS account, not isolated OS users. See the [Threat Model](threat-model.md) for host-level trust boundaries.

## 2. Core WASM ABI v1 (`include/slot_abi.h`)

Guest parsers are single-file freestanding C99 modules compiled for `wasm32`. A valid candidate includes only `#include "slot_abi.h"`, defines `static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap)` and `static void slot_reset_impl(void)`, and closes with `SLOT_DEFINE()`.

### Frozen module contract

- **Imports:** zero (`0`). No WASI, no host callbacks, no clock, no randomness, no dynamic allocator.
- **Exports:** exactly **9** — linear memory `memory` plus 8 functions:
  - `slot_abi_version() -> i32` (must return `1`)
  - `slot_cap_flags() -> i32` (`SLOT_CAP_PURE | SLOT_CAP_STATELESS = 3`)
  - `slot_in_ptr() -> i32`, `slot_in_cap() -> i32` (`131,072` bytes / 128 KiB)
  - `slot_out_ptr() -> i32`, `slot_out_cap() -> i32` (`262,144` bytes / 256 KiB)
  - `slot_reset() -> ()`
  - `slot_eval(i32 n) -> i32` (returns `>= 0` output length `<= cap`, or `< 0` pilot error code; `-100` = `SLOT_E_IN_LEN`, `-101` = `SLOT_E_OUT_CAP`, `-102` = `SLOT_E_INTERNAL`)
- **Memory & stack:** fixed **16 pages (1 MiB)** linear memory (`min == max == 16`), 32 KiB stack (`STACK_SIZE`), static data laid out above the stack pointer.
- **Allowed WebAssembly subset:** `i32` and `i64` integer instructions plus Wasm features `MUTABLE_GLOBAL | SIGN_EXTENSION | BULK_MEMORY_OPT` (validator feature mask `0x800000005` in `wasmparser 0.263.0`).
- **Disallowed features (rejected at G0):** `f32`/`f64` types or opcodes, `memory.grow`, tables and `call_indirect`, `start` sections, exported mutable globals, direct or mutual call-graph recursion, oversized modules (`> 128 KiB` `.wasm`, `> 64 KiB` function body, `> 2,000` functions, `> 50,000` locals, `> 64 KiB` data).

### Per-call runtime protocol

Every call runs `slot_reset()` with its own fuel allowance, copies input bytes into `slot_in_buf`, optionally fills all 256 KiB of `slot_out_buf` with `0xA5` canary bytes (enabled by default), sets the deterministic fuel budget (`fuel_base + fuel_per_byte * input.len()`) plus a shared 2-second wall-clock epoch deadline, and invokes `slot_eval(n)` inside Wasmtime (which enforces linear-memory bounds, fuel, and epoch interruption during execution).

Post-call host checks depend on the guest exit path (`src/exec.rs`):

1. **Trap:** if `slot_reset()` or `slot_eval()` traps (fuel exhaustion, OOB memory, division by zero, integer overflow, unreachable, stack overflow, epoch interrupt), the host returns `Outcome::Trap(...)` immediately before running post-call buffer comparisons.
2. **Input equality (every non-trapping return):** the host compares `IN` bytes in linear memory against the original input slice and returns `Outcome::AbiViolation("in_mutated")` on any difference (post-call equality check, not continuous write-protection during execution).
3. **Negative return (`ret < 0`):** when `SB_FLAG_NO_CANARY` is not set, the host scans all 256 KiB of `slot_out_buf` (`out[0..out_cap]`) for untouched `0xA5` bytes and returns `Outcome::AbiViolation("out_err_dirty")` if the failing guest wrote to `OUT`; otherwise returns `Outcome::SlotErr(ret)`.
4. **Non-negative return (`ret >= 0`):** first validates `0 <= ret <= out_cap` (`Outcome::AbiViolation("ret>out_cap")` if exceeded). Only after that bounds check, and only when `SB_FLAG_NO_CANARY` is not set, does the host scan the unused output suffix `out[ret..out_cap]` for untouched `0xA5` bytes (`Outcome::AbiViolation("out_tail")` on mismatch).

## 3. Reproducible C99 compilation pipeline

Untrusted C99 source never goes straight to a shell or host filesystem:

1. **In-memory source lint (phases 1–3):** rejects sources `> 64 KiB`, non-UTF-8 or embedded NULs, trigraphs, digraphs, line-splicing tricks, token-pasting (`##`), `#embed`, `#pragma`, inline assembly, `__FILE__`, and any `#include` other than `#include "slot_abi.h"`.
2. **Preprocess rescan (`clang -E`):** expands the source in an isolated temporary directory holding only `slot.c` and trusted `slot_abi.h`, then re-lints the expanded output.
3. **Two isolated builds:** compiles the exact same in-memory bytes twice in fresh random temporary directories (`0700` on Unix) using a fixed `argv` vector, `env_clear()`, and a 30-second process-group timeout (requiring upstream **LLVM `clang >= 20`** with a sibling `wasm-ld`; Apple Clang is rejected).
4. **Exact dependency & pair-match checks:** verifies the generated Make depfile (`deps.d`) lists only `{slot.c, slot_abi.h}` and asserts both `.wasm` outputs have identical SHA-256 digests (`ERR_NON_REPRODUCIBLE` otherwise). Compiler diagnostics are capped at 64 KiB / 40 lines and scrubbed of host paths and PEM blocks before returning.

When compilation succeeds, the two isolated local builds produced matching SHA-256 digests. That check detects disagreement in that pair only — it does not prove universal determinism across future runs or different LLVM versions.

## 4. Verification funnel (G0–G4)

| Gate | Checks executed | Failure effect |
|---|---|---|
| **G0** | C99 lint + `clang -E` rescan + 2x isolated compile + two-phase `wasmparser` static audit + G0b geometry/ABI probe | Rejects before state mutation; active bank and generation unchanged |
| **G1** | All public `golden.jsonl` vectors plus `promoted.jsonl` counterexamples in fresh-instance (`F`) mode | Rejects; records shortest failing vector in receipt |
| **G2** | **G2a/G2b:** `W`-mode replay in forward, reverse, and seeded-shuffled orders must equal `F` byte-for-byte after `slot_reset()`. **G2c:** full seeded fuzz corpus contract check (no traps, fuel violations, or ABI violations). **G2d:** raw length probes (`-1`, `131073`, `i32::MIN` -> `-100`). **G2e:** fuel statistics. | Rejects; runs delta-debugging input shrinker (`ddmin`) for compact receipt evidence |
| **G3** | **G3a:** byte-for-byte differential check against the reference oracle over golden + boundary + fuzz corpus. **G3b:** reference-free metamorphic laws. | Rejects with minimized counterexample |
| **G4** | **Post-swap smoke canary (active-bank verification):** runs `canary_k` synthetic checks **after** switching `head.json` to exercise the promoted read path and automatic `gen+1` rollback end-to-end (not live traffic-split shadow routing) | Records `canary_fail` and auto-rolls back to the previous bank (`gen+1`, `actor=HOST`) |

**Why compile untrusted C99 to WASM when Gate 3 already has a reference oracle?** Built-in pilots ship in-process Rust references so SpecBank works as a self-contained demo and testbed — if you already maintain a fast, trusted native Rust parser in-process, keep it and skip SpecBank. In real custom-pilot deployments (`--pilots-dir`), you implement the candidate parser separately in freestanding C99, compile that C99 candidate to a portable 1 MiB WebAssembly slot, and compare its behavior against a `wasm_ref` module or an explicitly trusted host-side reference oracle (such as a Python prototype) alongside golden cases and metamorphic laws (which are test checks, not compilation inputs); contract updates are explicit `OWNER` changes (`spec_sha256`), while untrusted `DOCTOR` patches fix C99 defects against that contract.

### Illustrative bank lifecycle (with post-swap branches)

| Event | Active bank | Generation | What new or reloaded snapshots observe |
|---|---:|---:|---|
| `init ru-price-normalizer --from good` | A | 1 | Original verified parser |
| `attack ru-price-normalizer mem_grow` (G0 reject) | A | 1 | Unchanged (exit `1`) |
| `heal` with buggy candidate (G1 reject) | A | 1 | Unchanged |
| `heal` candidate passes G0–G3 -> atomic swap | B | 2 | New candidate active while G4 smoke canary runs; A retained on standby |
| **Branch 2a:** G4 smoke canary fails -> auto-rollback | A | 3 | Original verified parser under new generation (`actor=HOST`) |
| **Branch 2b:** G4 passes -> later `rollback` or Witness hit (with passing standby) | A | 3 | Original parser under new generation (`actor=OWNER` keeps `Healthy`; `actor=WITNESS` sets `Degraded` because `promoted.jsonl` updated `spec_sha`) |

Serving handles pin an immutable snapshot (`Arc<LiveSnapshot>` in `SlotRuntime`; `Arc<LiveBankCore>` in Mission Control UI) at reload time. Publication updates **future reloads** (`auto_reload=True` or explicit `reload()`) without interrupting in-flight calls, and a per-key monotonic epoch prevents a slow load from republishing a superseded snapshot. After any rollback, reload or retire pinned handles, drain in-flight calls, verify `gen` and the active bank's `wasm_sha256`, and reconcile records processed during the affected generation.

### Fresh (`F`) vs Warm (`W`) admission policy

A single C-ABI or SDK evaluation call (`sb_eval` / `sb.eval`) always runs in `F` mode (fresh Wasmtime `Store` and instance); on the CLI, `specbank eval --warm` wraps one input in a single-item `SBQ1` batch to exercise the `W`-mode admission policy. Inside `eval_batch`, passing `warm=True` / `{ warm: true }` / `SB_FLAG_WARM` enables a stack-scoped reusable `WarmInstance` (automatically discarded and recreated if a call traps or poisons it), governed by bank verification status:

| Active bank state | Request flags | Execution behavior |
|---|---|---|
| `verified == true` | No `SB_FLAG_WARM` | `F`-mode (fresh instance per item) |
| `verified == true` | `SB_FLAG_WARM` (with or without `SB_FLAG_ALLOW_DEGRADED`) | `W`-mode allowed (stack-scoped reuse across batch) |
| `verified == false` | No `SB_FLAG_ALLOW_DEGRADED` | **Refused** fail-closed (`SB_RC_NOT_READY`) |
| `verified == false` | `SB_FLAG_ALLOW_DEGRADED` (even with `SB_FLAG_WARM`) | Forced **`F`-mode only** (`used_warm = false`) |

Keep `allow_degraded` / `allowDegraded` off on normal production paths. Turning off the output buffer canary (`SB_FLAG_NO_CANARY`) skips only the 256 KiB `0xA5` fill and unused-suffix scan around each call; it never weakens G0–G4 admission or host post-call `IN` equality checks.

## 5. Wire formats and size boundaries

| Boundary | Input cap | Output cap | Notes |
|---|---:|---:|---|
| Single guest call (`slot_abi.h`) | 128 KiB | 256 KiB | Fixed 1 MiB WASM linear memory |
| `sb_eval` C-ABI single call | 1 MiB host precheck (128 KiB guest) | Caller buffer (up to 256 KiB) | Returns `SB_RC_SPACE` with exact needed size if too small |
| `SBQ1` / `SBR1` batch (FFI) | 16 MiB, `1..=4,096` items | 32 MiB | Streamed item-by-item through one pinned snapshot |
| `SBX1` binary stdio IPC body | 16 MiB (`16,777,216 - 6 - len(pilot)` for `SBQ1`) | 32 MiB | 24-byte LE header; strict monotonic `id` from `1` |
| `--ndjson` diagnostic stdio | 32 MiB line cap | 32 MiB line cap | Hex-encoded payloads (2 chars/byte); canonical decimal `id` |

Splitting an oversized batch must happen on item boundaries, never by slicing a single input string in half.

## 6. Embedding

Always pair matching versions of the `specbank` CLI binary, `specbank_ffi` library (`specbank_ffi.dll` on Windows, `libspecbank_ffi.so` on Linux, `libspecbank_ffi.dylib` on macOS), headers, and SDKs. All read-only embedding entry points refuse to mutate the state store.

| Host runtime | Transport | Key file | Discovery order |
|---|---|---|---|
| Python 3.10+ | In-process `ctypes` (`transport="ffi"`, default) or `SBX1` stdio (`transport="ipc"`) | [`sdk/python/specbank/client.py`](../sdk/python/specbank/client.py) | Explicit `dll_path`/`bin_path` -> `SPECBANK_FFI_DLL`/`SPECBANK_BIN` -> archive sibling `lib/` or `bin/` -> `PATH` (`bin`) -> checkout `target/release/` |
| Node.js 22+ | `SBX1` binary stdio IPC child process (`specbank serve --stdio --binary`) | [`sdk/node/specbank.mjs`](../sdk/node/specbank.mjs) | Explicit `{ bin }` -> `SPECBANK_BIN` -> archive sibling `bin/` -> `PATH` -> checkout `target/release/` |
| C / C++ / Rust / Go | Native C99 ABI v1 (8 exports, caller-owned buffers) | [`include/specbank_embed.h`](../include/specbank_embed.h) | Link against `specbank_ffi` |

From a built source checkout, run the full SDK integration suites directly:

```bash
python3 tests/sdk_python.py   # `python tests/sdk_python.py` on Windows
node tests/sdk_node.mjs
```

### Python FFI & IPC usage

Always inspect `res.ok` (or `item.ok`) before calling `.decode()`, and preserve positional alignment on batches so a failed item never shifts later indices. For long-lived services, keep one `SpecBank` instance open so Cranelift compiles each slot once, and pass `auto_reload=True` or call `sb.reload(pilot)` periodically to pick up newly promoted or rolled-back banks monotonically.

```python
from specbank import SpecBank, decode_output

with SpecBank(root=".", state="./demo-state", transport="ffi") as sb:
    res = sb.eval("ru-price-normalizer", "299.90 ₽", auto_reload=True)
    if not res.ok:
        raise ValueError(f"failed: {res.meta.outcome_name} (ret={res.ret})")
    parsed = res.decode()  # Equivalent to decode_output("ru-price-normalizer", res.out)
    print(parsed["price_kop"], res.meta.gen)

    batch = sb.eval_batch("ru-price-normalizer", ["299.90 ₽", "1 499 ₽"], warm=True)
    prices = [
        decode_output("ru-price-normalizer", item.out)["price_kop"] if item.ok else None
        for item in batch.items
    ]
    print(prices)
```

### Node.js 22+ IPC usage

Node 22+ is required for `JSON.parse` `context.source` revivers so 64-bit `gen` and `ledger_seq` fields never lose precision above `2^53 - 1`. Decoded 64-bit numeric fields (such as `price_kop`, `meta.gen`, and `snapshot.gen`) are JavaScript `BigInt` values; convert them explicitly before `JSON.stringify`, and always close the child process in `finally`.

```js
import { SpecBank, decodeOutput } from "./sdk/node/specbank.mjs";

const sb = await SpecBank.open({ root: ".", state: "./demo-state" });
try {
  const res = await sb.eval("ru-price-normalizer", "299.90 ₽", { autoReload: true });
  if (!res.ok) throw new Error(`failed: ${res.meta.outcome_name} (ret=${res.ret})`);
  console.log(
    JSON.stringify({ gen: res.meta.gen, parsed: res.decode() }, (_, v) =>
      typeof v === "bigint" ? v.toString() : v
    )
  );

  const batch = await sb.evalBatch("ru-price-normalizer", ["299.90 ₽", "1 499 ₽"], { warm: true });
  console.log(
    batch.items.map((it) => (it.ok ? decodeOutput("ru-price-normalizer", it.data).price_kop.toString() : null))
  );
} finally {
  await sb.close();
}
```

### C host quickstart

`include/specbank_embed.h` exports 8 caller-owned-buffer C functions (`sb_embed_abi_version`, `sb_open`, `sb_eval`, `sb_eval_batch`, `sb_reload`, `sb_status_json`, `sb_last_error`, `sb_close`) with zero cross-DLL heap allocation and a verified 64-byte `SbEvalMeta` struct (`tests/ffi_c_layout.c`).

Save as `price.c` at the unpacked archive root (or source checkout root) after initializing `./demo-state`:

```c
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "specbank_embed.h"

_Static_assert(sizeof(SbEvalMeta) == 64, "SbEvalMeta size mismatch");
_Static_assert(_Alignof(SbEvalMeta) == 8, "SbEvalMeta alignment mismatch");

static int64_t read_le_i64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)p[i]) << (8 * i);
    return (int64_t)v;
}

static void print_last_error(const char *op) {
    uint8_t err[512];
    uint32_t err_len = 0, err_code = 0;
    sb_last_error(err, sizeof(err), &err_len, &err_code);
    fprintf(stderr, "%s failed (code=%u): %.*s\n", op, err_code, (int)err_len, (const char *)err);
}

int main(int argc, char **argv) {
    const char *root = argc > 1 ? argv[1] : ".";
    const char *state = argc > 2 ? argv[2] : "./demo-state";
    const char *pilot = "ru-price-normalizer";
    /* UTF-8 bytes for "299.90 ₽" */
    const uint8_t input[] = { '2','9','9','.','9','0',' ',0xE2,0x82,0xBD };
    uint8_t out[256];
    uint32_t written = 0;
    SbEvalMeta meta = {0};

    sb_handle_t h = sb_open((const uint8_t *)root, strlen(root),
                            (const uint8_t *)state, strlen(state), NULL, 0);
    if (h == 0) {
        print_last_error("sb_open");
        return 1;
    }

    int32_t rc = sb_eval(h, (const uint8_t *)pilot, strlen(pilot),
                         input, sizeof(input), out, sizeof(out), 0, &written, &meta);
    if (rc != SB_RC_OK) {
        print_last_error("sb_eval");
        sb_close(h);
        return 1;
    }
    sb_close(h);

    if (meta.outcome_kind != SB_OUTCOME_OK || written != 48) {
        fprintf(stderr, "slot did not return price48: outcome=%u slot_ret=%d written=%u\n",
                meta.outcome_kind, meta.slot_ret, written);
        return 1;
    }

    /* price48 little-endian layout: price_kop is int64 at byte offset 8 */
    printf("price_kop=%" PRId64 " gen=%" PRIu64 " bank=%c\n",
           read_le_i64(out + 8), meta.gen, meta.bank_pos == SB_BANK_A ? 'A' : 'B');
    return 0;
}
```

Compile and run from an unpacked archive root (replace `lib` with `target/release` in a source checkout):

**Linux**

```bash
cc -std=c11 -Wall -Wextra -Iinclude price.c -Llib -lspecbank_ffi -Wl,-rpath,'$ORIGIN/lib' -o price
./price
```

**Windows (PowerShell, LLVM Clang + MSVC import lib)**

```powershell
clang -std=c11 -Wall -Wextra -Iinclude price.c lib/specbank_ffi.dll.lib -o price.exe
$env:PATH = "$PWD\lib;$env:PATH"
.\price.exe
```

Expected output: `price_kop=29990 gen=1 bank=A`.

## 7. Declarative custom pilots

Create a custom pilot outside the core Rust binary without recompiling `specbank`:

```bash
specbank new my-parser --dir ./my-pilots --input-kind utf8
```

Every custom `spec.json` is validated with strict unknown-field and duplicate-key rejection, bounded fuel parameters (`fuel_base <= 10,000,000`, `fuel_per_byte <= 10,000`, total fuel `<= 1,500,000,000`), and a closed oracle configuration:

- **`wasm_ref` (sandboxed default):** executes a reference WebAssembly module inside Wasmtime with no host privileges.
- **`python` / `node` (explicit opt-in):** refused unless `--allow-external-oracle` is passed on the CLI; resolves the interpreter strictly from `PATH` outside untrusted working directories, clears environment variables, pins script SHA-256, and enforces a 30-second timeout with process-group cleanup.

An oracle infrastructure crash, timeout, or bad exit returns an isolated `OracleError` — it never matches a candidate trap, never consumes heal attempts, and never consumes witness vectors.

## 8. CLI commands and exit codes

Global flags (`--root <dir>`, `--state <dir>`, `--pilots-dir <dir>`, `--allow-external-oracle`, `--json`, `--seed <hex16>`) are accepted before or after any subcommand.

| Command | Purpose |
|---|---|
| `specbank --version` / `--help` | Print version (`specbank 0.2.0`) or usage |
| `specbank init <pilot> [--from good\|faulty]` | Initialize Bank A for a pilot |
| `specbank status [<pilot>]` | Read-only status of one or all pilots |
| `specbank eval <pilot> (--utf8 <text> \| --hex <hex>) [--warm] [--allow-degraded] [--no-canary]` | Read-only single evaluation from the shell |
| `specbank build <pilot> --src <file>` | Run C99 compile + G0–G3 without mutating banks |
| `specbank fault <pilot>` | Inject a known-faulty bank for resilience testing |
| `specbank attack <pilot> <kind>` | Run a negative fixture from `fixtures/evil/` (e.g. `mem_grow`, `import`, `float_op`, `loop`, `oob`, `div0`, `state_leak`) |
| `specbank witness <pilot> [--rounds N]` | Run Witness holdout probe against the active bank |
| `specbank rollback <pilot>` | Switch atomically back to the verified standby bank (`gen+1`) |
| `specbank ledger <pilot> [--since N] [--repair-torn-tail]` | Verify hash-chained `ledger.jsonl` or truncate an unterminated tail line |
| `specbank stage <pilot> [--retry-from <receipt.json>]` | Build an allowlisted, secret- and witness-scrubbed 8-file incident pack |
| `specbank heal <pilot> (--from-dot <reply.md> \| --src <slot.c>) [--incident <incident.json>]` | Verify and promote a replacement candidate |
| `specbank ingest-dot --dir <inbox> [...]` | Ingest flat `.md` candidate replies with single-link, debounce, and idempotent `op_id` checks |
| `specbank doctor-status [<pilot>] [--inbox <dir>]` | Read-only summary of active incidents and inbox metadata |
| `specbank serve --stdio [--binary\|--ndjson]` | Persistent read-only stdio IPC server for SDKs |
| `specbank new <slug> --dir <pilots-dir> [--input-kind utf8\|bytes] [--in-repo]` | Scaffold a declarative custom pilot |
| `specbank ui [--port 7317\|0] [--dot-inbox <dir>]` | Start optional loopback-only Mission Control UI v2 |
| `specbank bench <pilot> [--quick\|--full] [--mb N]` | Run built-in output-SHA-checked ABBA micro-benchmarks |
| `specbank verify [--quick]` | Run self-verification across built-in pilots and negative fixtures |

### CLI exit codes

| Code | Meaning |
|---:|---|
| `0` | Command succeeded |
| `1` | Gate, attack, eval, or operational rejection (expected for `attack` fixtures) |
| `2` | CLI usage error or unknown pilot |
| `3` | Fail-closed integrity or security error (ledger chain break, hash mismatch, symlink/reparse point, secret/witness leak, both banks failed) |
| `4` | Required LLVM toolchain (`clang >= 20` + `wasm-ld`) missing or incompatible |
| `5` | Stale incident binding, attempts exhausted, lock contention, or busy state |

## 9. Operational recovery and optional blind repair

- **Pre-swap rejection (G0–G3):** inspect the written receipt and minimized counterexample. Fix the candidate rather than weakening the gate.
- **Post-swap failure (G4 or Witness hit):** log the pilot, `gen`, the active bank's `wasm_sha256`, and failing check. Confirm whether rollback succeeded to a new generation or failed with `ERR_BOTH_BANKS_FAILED` (`DEGRADED_NEEDS_HEAL`). Reload or retire pinned serving handles, drain in-flight calls, and reconcile downstream records produced during the affected generation.
- **Corrupted store (`exit 3`):** stop serving from that state directory immediately. Keep a copy for diagnosis and restore from an external backup instead of manually rewriting `head.json` or `ledger.jsonl`.

For the optional external/AI blind-repair loop (`stage`, `heal --from-dot`, `ingest-dot`, and `dot-harness`), see [Optional Blind-Repair Workflow](integrations/dot-self-healing.md).
