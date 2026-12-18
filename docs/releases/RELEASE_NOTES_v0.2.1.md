# SpecBank v0.2.1

SpecBank `v0.2.1` is a security and verification hardening release for the `v0.2.x` line. It preserves WASM ABI v1 (`include/slot_abi.h`), C Embed ABI v1 (`include/specbank_embed.h`), and the dual-bank A/B verification pipeline while tightening build provenance, root discovery, blind-repair reply framing, incident recovery, and verification isolation.

## 1. Highlights in v0.2.1

- **Compile-time build provenance (`BUILT_SOURCE_SHA256`):** Pure-`std` `build.rs` embeds the normalized-LF source digest into `specbank`. In source checkouts, `specbank verify` strictly enforces `built_source_sha256 == disk_source_sha256` and executable `binary_sha256` before and after checks; in installed binary-only release archives, `specbank verify --quick` passes cleanly with explicit `"source_tree_present": false` without faking a match or writing `.grace/`.
- **CWD-hijack-free root discovery:** Removed `current_dir()` autodiscovery completely; `specbank` resolves its root exclusively from canonical `current_exe()` ancestors or a validated non-duplicate `--root` flag (duplicate `--root` fails closed with exit `2`).
- **Strict canonical `heal-v2` parser (1:1 parity with `dot-harness v0.2.0`):** Enforces LF-only framing (rejecting BOM/CR/NUL), exact `json` Block 1 (`binding` + `root_cause` only), mutually-exclusive Block 2 tag dispatch (`c` for candidate markers only vs. empty/`text`/`txt`/`UNSAT`/`SPEC_CONFLICT` with non-empty rationale), and a single `END_OF_REPORT` sentinel.
- **Ledger-verified incident recovery & lock-pinned `heal` head:** Commits `manifest_sha=` and full pack digests to the stage ledger so missing `active_incident.json` recovers deterministically without minting a new ID; `heal` returns the lock-pinned committed `KeyHead` matching the receipt; `--retry-from` validates receipt bounds and paths before locking and re-verifies under lock; typed `G4RecoveryRequired` isolates G4 post-swap recovery.
- **Vector ID & scratch-state hygiene:** Gate 1 rejects empty or duplicate vector IDs on ingest, and `specbank verify` refuses non-empty `--state` directories or live `<root>/state` paths before touching disk.

## 2. Download & verify your archive first

| Target | Archive | Native binaries included |
|---|---|---|
| Windows x64 (MSVC) | `specbank-v0.2.1-x86_64-pc-windows-msvc.zip` | `bin/specbank.exe`, `lib/specbank_ffi.dll`, `lib/specbank_ffi.dll.lib` |
| Linux x64 (GNU) | `specbank-v0.2.1-x86_64-unknown-linux-gnu.tar.gz` | `bin/specbank`, `lib/libspecbank_ffi.so` |

Both archives include `include/specbank_embed.h`, `include/slot_abi.h`, `sdk/`, `pilots/`, `fixtures/`, `README.md`, `LICENSE`, and `THIRD_PARTY_NOTICES.md`. Keep the relative directory layout intact. macOS is source-only (`Rust >= 1.97.0` + Homebrew LLVM `>= 20`) and outside the CI matrix.

Download your chosen archive and `SHA256SUMS.txt` from this release and **verify the exact filename and SHA-256 digest before unpacking**:

**Linux**

```bash
(
  set -euo pipefail
  ARCHIVE="specbank-v0.2.1-x86_64-unknown-linux-gnu.tar.gz"
  matches=$(awk -v f="$ARCHIVE" '$2 == f && NF == 2' SHA256SUMS.txt)
  test "$(printf '%s\n' "$matches" | awk 'NF { n++ } END { print n + 0 }')" -eq 1
  printf '%s\n' "$matches" | sha256sum -c -
)
```

**Windows (PowerShell)**

```powershell
$archive = "specbank-v0.2.1-x86_64-pc-windows-msvc.zip"
$expected = @(Get-Content -LiteralPath .\SHA256SUMS.txt | Where-Object { $_ -match "^[0-9a-fA-F]{64}  $([regex]::Escape($archive))$" })
if ($expected.Count -ne 1) { throw "Expected exactly 1 checksum line for $archive" }
$want = ($expected[0] -split '\s+')[0].ToLowerInvariant()
$got = (Get-FileHash -Algorithm SHA256 -LiteralPath ".\$archive").Hash.ToLowerInvariant()
if ($got -ne $want) { throw "SHA-256 mismatch: got $got, expected $want" }
Write-Output "SHA-256 verified: $got"
```

Verify GitHub Actions build provenance with `gh attestation verify <archive> --repo Vladimir-Human/spec-bank`, or install via the fail-closed scripts in the source repository (`./scripts/install.sh --version v0.2.1` on Linux x64; `.\scripts\install.ps1 -Version v0.2.1` on Windows x64).

## 3. Quick smoke check

Unpack the verified archive and run from its root directory (evaluating an initialized bank requires no C compiler; compiling C99 slots requires upstream **LLVM `clang >= 20`** with a sibling `wasm-ld`):

```bash
export PATH="$PWD/bin:$PATH"
(
  set -euo pipefail
  specbank --version
  specbank --state ./demo-state init ru-price-normalizer --from good --json
  specbank --state ./demo-state eval ru-price-normalizer --utf8 "299.90 ₽"
  specbank --state ./verify-scratch verify --quick --json
)
```

Look for `specbank 0.2.1`, `"price_kop":29990`, and `"verdict":"PASS"` with `"source_tree_present":false` from the unpacked release bundle.

[README & Quickstarts](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.1/README.md) · [Architecture & SDKs](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.1/docs/architecture.md) · [Threat Model](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.1/docs/threat-model.md) · [Benchmarks](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.1/docs/benchmarks.md) · [Roadmap](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.1/ROADMAP.md) · [Full Changelog](https://github.com/Vladimir-Human/spec-bank/blob/v0.2.1/CHANGELOG.md)
