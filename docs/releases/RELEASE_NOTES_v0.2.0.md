# SpecBank v0.2.0

SpecBank is a fail-closed dual-bank Wasmtime runtime for small, deterministic freestanding C99 parsers. This first public release pairs a restricted WebAssembly guest ABI with a five-gate verification funnel (G0–G4), atomic bank promotion and rollback, a native C ABI, Python (`ctypes` FFI or stdio IPC) and Node.js (`SBX1` stdio IPC child process) SDKs, and an optional local control panel UI.

## 1. Download & verify your archive first

| Target | Archive | Native binaries included |
|---|---|---|
| Windows x64 (MSVC) | `specbank-v0.2.0-x86_64-pc-windows-msvc.zip` | `bin/specbank.exe`, `lib/specbank_ffi.dll`, `lib/specbank_ffi.dll.lib` |
| Linux x64 (GNU) | `specbank-v0.2.0-x86_64-unknown-linux-gnu.tar.gz` | `bin/specbank`, `lib/libspecbank_ffi.so` |

Both archives include `include/specbank_embed.h`, `include/slot_abi.h`, `sdk/`, `pilots/`, `fixtures/`, `README.md`, `LICENSE`, and `THIRD_PARTY_NOTICES.md`. Keep the relative directory layout intact. macOS is source-only (`Rust >= 1.97.0` + Homebrew LLVM `>= 20`) and outside the CI matrix.

Download your chosen archive and `SHA256SUMS.txt` from this release and **verify the exact filename and SHA-256 digest before unpacking**:

**Linux**

```bash
(
  set -euo pipefail
  ARCHIVE="specbank-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
  matches=$(awk -v f="$ARCHIVE" '$2 == f && NF == 2' SHA256SUMS.txt)
  test "$(printf '%s\n' "$matches" | awk 'NF { n++ } END { print n + 0 }')" -eq 1
  printf '%s\n' "$matches" | sha256sum -c -
)
```

**Windows (PowerShell)**

```powershell
$archive = "specbank-v0.2.0-x86_64-pc-windows-msvc.zip"
$expected = @(Get-Content -LiteralPath .\SHA256SUMS.txt | Where-Object { $_ -match "^[0-9a-fA-F]{64}  $([regex]::Escape($archive))$" })
if ($expected.Count -ne 1) { throw "Expected exactly 1 checksum line for $archive" }
$want = ($expected[0] -split '\s+')[0].ToLowerInvariant()
$got = (Get-FileHash -Algorithm SHA256 -LiteralPath ".\$archive").Hash.ToLowerInvariant()
if ($got -ne $want) { throw "SHA-256 mismatch: got $got, expected $want" }
Write-Output "SHA-256 verified: $got"
```

Separately, to verify build provenance against GitHub Actions for `Vladimir-Human/spec-bank`, run `gh attestation verify <archive> --repo Vladimir-Human/spec-bank`. You can also install via the fail-closed scripts in the source repository (`./scripts/install.sh --version v0.2.0` on Linux x64; `.\scripts\install.ps1 -Version v0.2.0` on Windows x64).

## 2. First minute: initialize a bank and reject `mem_grow`

Unpack the verified archive and work from its root directory (containing `bin/`, `lib/`, `pilots/`, and `fixtures/`). Evaluating an initialized bank needs no C compiler; compiling C99 slots (`init`, `build`, `heal`) requires upstream **LLVM `clang >= 20`** with a sibling `wasm-ld` (set `SPECBANK_CLANG` if auto-discovery misses it).

**Linux / Bash** (see [README.md](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.0/README.md#run-a-live-check-and-verify-a-g0-rejection) for the Windows PowerShell block):

```bash
export PATH="$PWD/bin:$PATH"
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

Look for `specbank 0.2.0`, `"price_kop":29990` at `gen=1 bank=A`, exit code **`1`** with `ERR_WASM_OPCODE_FORBIDDEN` on `mem_grow` (exit `4` means LLVM is missing), and identical `before`/`after` `status` lines (`head.active`, `head.gen`, and `head.banks.A.wasm_sha256` stay unchanged in `status --json` while `head.ledger_seq` advances to log the rejected attack).

## 3. What is included

- **Dual-bank A/B runtime & G0–G4 funnel:** `StateLock`-serialized, actor-tagged writes (`OWNER`, `DOCTOR`, `WITNESS`, `HOST`), atomic `head.json` swap, rollback without recompiling, and an append-only SHA-256 hash-chained `ledger.jsonl`.
- **Three built-in pilots + declarative custom pilots:** `ru-price-normalizer`, `ru-text-hygiene` (strips invisibles and detects/counts Cyrillic/Latin homoglyphs), and `swm-frame-codec`, plus `specbank new` and `--pilots-dir` for declarative custom pilots (including `custom-pilots/ru-unit-shrinkflation` in the source tree).
- **WASM ABI v1 & C Embed ABI v1:** 9-export, 0-import, fixed 1 MiB guest ABI (`include/slot_abi.h`), 8-export caller-owned-buffer native library (`include/specbank_embed.h`), zero-dependency Python 3.10+ SDK (`ctypes` FFI or `SBX1` IPC), and zero-dependency Node.js 22+ SDK (`SBX1` binary stdio IPC child process with `BigInt` 64-bit metadata).
- **Mission Control UI v2 (optional local control panel):** never started unless invoked with `specbank ui`; binds `127.0.0.1` only with strict `Host` allowlist on all routes, exact `Origin` + `Content-Type: application/json` + OS CSPRNG `X-SpecBank-Token` (verified via fixed-length, non-short-circuiting comparison) on POST, optional Fetch Metadata/`Referer` checks, strict CSP, `X-Frame-Options: DENY`, A-vs-B diff, side-by-side eval comparison, state-changing operator controls (`init`, `fault`, `attack`, `stage`, `heal`, `witness`, `rollback`), and scrubbed audit report export.

## 4. Key limits & honest benchmark takeaway

- Guest memory is fixed at 1 MiB (128 KiB single-item input, 256 KiB single-item output). Host batches (`SBQ1`/`SBR1`) stream up to 4,096 items one item at a time inside 16 MiB / 32 MiB caps.
- G4 smoke canaries run **after** promotion, and rollback updates **new or reloaded snapshots** (`auto_reload=True` / explicit `reload()`) — it cannot retract already-returned answers or switch pinned handles that never reload. `ledger.jsonl` is an unkeyed SHA-256 hash chain (not cryptographically signed), and bundled `hidden/` directories are public demo fixtures.
- On 200 synthetic narrow-eligible Russian prose chunks matching `humanizer-ru v4.5.0`'s five-character invisible-text subset (reported single-host run, 4-way balanced Latin square), Python's compiled `re.subn` (`0.155 ms` median) ran **8.05x faster** than SpecBank warm batch with `canary=OFF` (`1.244 ms`), while `canary=ON` (`12.191 ms`) ran **2.17x slower** than even a pure-Python character loop (`5.631 ms`). Choose SpecBank for verified, fail-closed parser replacement, not as a blanket speedup over CPython's regex engine.

[README & Quickstarts](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.0/README.md) · [Design Quiz](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.0/challenges/01-which-bank.md) · [Architecture & SDKs](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.0/docs/architecture.md) · [Threat Model](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.0/docs/threat-model.md) · [Benchmarks](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.0/docs/benchmarks.md) · [Roadmap](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.0/ROADMAP.md) · [Raw Baseline JSON](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.0/benchmarks/results/v0.2.0-baseline.json) · [Full Changelog](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.0/CHANGELOG.md)
