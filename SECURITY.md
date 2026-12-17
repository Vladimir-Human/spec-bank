# Security Policy

## Supported Versions

Security fixes are provided for the current release line only.

| Version | Supported |
| ------- | --------- |
| `0.2.x` | Yes       |
| `< 0.2.0` | No      |

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting:

- **Private Security Advisory:** https://github.com/Vladimir-Human/spec-bank/security/advisories/new

Include as much of the following as you can so the issue can be reproduced and fixed quickly:

- Affected `specbank` version (`specbank --version`) or commit SHA.
- Operating system, CPU architecture, Rust version (`rustc --version`), and LLVM/Clang version (`clang --version`) when build-related.
- Minimal **synthetic** reproduction steps (for example, a synthetic C99 or WAT input, a synthetic HTTP request description against `specbank ui`, an IPC frame against `specbank serve`, or an FFI call sequence). Replace any `X-SpecBank-Token` values, local host paths, and private inputs with placeholders before submitting.
- Clear statement of which security boundary is bypassed and the practical impact.

### Response Process

- **Initial acknowledgement:** Target within 3 business days in the private advisory thread.
- **Triage and remediation:** Confirmed issues are tracked privately until a patch and regression test are ready.
- **Disclosure:** Coordinated disclosure via a GitHub Security Advisory once a fixed release is published. Reporters are credited in the advisory and release notes unless they prefer to remain anonymous.

## Security Scope

The following boundaries are **in scope** for security reports:

1. **WebAssembly Sandbox and Verification Gates (G0–G4)**
   - Escaping the freestanding, zero-import, fixed-1 MiB C99/WASM execution sandbox.
   - Bypassing Gate 0 bytecode validation (imports, extra exports, mutable exported globals, floating-point instructions, `memory.grow`, custom sections) or C99 compiler sandbox restrictions (forbidden preprocessor directives, include paths, host filesystem access, or runaway compiler subprocesses).
   - Bypassing Wasmtime fuel limits or memory bounds during slot execution.

2. **Filesystem Containment and Host Redaction**
   - Bypassing symlink, junction, or reparse-point checks, or escaping `--state`, pilot, or inbox roots via path traversal or hardlinks.
   - Exploiting atomic swap, staging, or inbox move races (TOCTOU) to corrupt bank state or overwrite unintended files.
   - Leaking host paths, credentials, or witness data across redacted boundaries (`specbank stage`, `GET /api/report`, or `sb_last_error`).

3. **C-ABI FFI Soundness (`specbank-ffi`)**
   - Undefined behavior across the `include/specbank_embed.h` exports (null/unaligned pointers, overlapping input/output buffers, or writes past caller-supplied buffer capacity).
   - Rust panics unwinding across the C-ABI boundary or bypassing the global panic-poisoning guard.
   - Handle forgery, use-after-close, or thread-safety bugs in the handle registry or read-only live bank reload cache.

4. **Loopback Mission Control UI (`specbank ui`) and Stdio IPC (`specbank serve`)**
   - Bypassing `127.0.0.1` loopback-only binding, strict zero-inline CSP, or the route-specific HTTP request-validation policy below (backed by an OS CSPRNG per-launch `X-SpecBank-Token` checked via fixed-length, non-short-circuiting comparison using `std::hint::black_box`):
     - **All routes:** Strict `Host` validation matching exact loopback host and bound port (no duplicate headers); only `GET` and `POST` accepted.
     - **Ordinary `GET` (`/`, `/app.js`, `/style.css`, `/api/state`, `/api/ledger`, `/api/fleet`):** Empty body required; if present, `Origin` and `Referer` must match the exact loopback origin and `Sec-Fetch-Site` must be `same-origin` or `none`; zero side effects.
     - **Sensitive `GET` (`/api/diff`, `/api/dot-inbox`, `/api/report`):** All ordinary `GET` checks plus required `X-SpecBank-Token` header (never accepted via URL query) and `Sec-Fetch-Site` restricted to `same-origin` when present.
     - **`POST` (`/api/eval` and mutating `/api/*` routes):** No URL query parameters; UTF-8 JSON object body (`<= 1 MiB`, duplicate keys rejected); required exact loopback `Origin`; required `Content-Type: application/json`; required `X-SpecBank-Token` header; if present, `Sec-Fetch-Site: same-origin` and exact loopback `Referer`.
   - Triggering state mutations from read-only GET routes or read-only runtime handles (`specbank serve` / `specbank-ffi`).
   - Bypassing framed body size ceilings (1 MiB HTTP, 16 MiB IPC request, 32 MiB IPC response) to cause unbounded memory allocation.

## Out of Scope and Threat Model Limitations

`spec-bank` enforces specific local containment properties and intentionally does **not** claim to defend against every host-level threat. See [docs/threat-model.md](docs/threat-model.md) for the full model. The following are explicitly **out of scope**:

- **Same-host local OS user compromise:** `OWNER`, `WITNESS`, and `DOCTOR` are logical roles on a single trusted local host, not separate OS principals. A process already executing as the same OS user (or administrator/root) with direct filesystem write access to `--state` can modify state outside `specbank`.
- **Coordinated truncation or replacement of unkeyed `ledger.jsonl` and `head.json`:** The SHA-256 hash chain in `ledger.jsonl` is unkeyed; it detects broken hash links, torn trailing lines, and divergence from `head.json`'s `ledger_seq`/`ledger_tip`, not coordinated `ledger.jsonl` + `head.json` suffix truncation or full-store replacement by a writer to `--state`. Cryptographic ledger signing and OS-principal separation are planned for a future release.
- **Bundled `hidden/` witness pools:** The `hidden/` witness files included in this repository are public demonstration fixtures so anyone can verify the gates locally. Production deployments must supply private witness sets outside the repository.
- **External custom-pilot oracles:** Custom pilot oracle commands execute as host subprocesses under the invoking user's permissions. Treat custom oracle scripts as trusted local code.
- **Post-swap Gate 4 smoke canary window:** Gate 4 runs immediately after the atomic Bank A/B swap to verify the promoted `head.json` read path and exercise automatic `gen+1` rollback on failure, protecting subsequent callers rather than preventing a transient state from existing during the canary check itself.
- **Upstream runtime or compiler CVEs:** Vulnerabilities solely inside upstream Wasmtime, Cranelift, or LLVM should be reported upstream; please still open a private advisory here if `spec-bank` needs an urgent dependency update or configuration mitigation.
