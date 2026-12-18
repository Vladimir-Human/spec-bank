# Contributing to spec-bank

Thank you for your interest in contributing to `spec-bank`. Small, focused pull requests with clear tests are easiest to review and merge.

## Prerequisites

- **Rust:** `>= 1.97.0` (`edition = "2024"`, matching `rust-version = "1.97.0"` in `Cargo.toml` and `wasmtime 51.0.1`). No `wasm32-*` Rust target or `wasi-sdk` is required; slots compile freestanding C99 via Clang.
- **LLVM Clang `>= 20` and `lld` (`wasm-ld`):**
  - **Linux (Ubuntu/Debian):** Install `clang-20` and `lld-20` from `apt.llvm.org` and optionally set `SPECBANK_CLANG=/usr/lib/llvm-20/bin/clang`.
  - **Windows:** Install LLVM 20+ (`winget install LLVM.LLVM`) and ensure `clang.exe` and `wasm-ld.exe` are in `C:\Program Files\LLVM\bin` or pointed to by `SPECBANK_CLANG`.
  - **macOS:** Install Homebrew LLVM (`brew install llvm`). Apple Clang is rejected because it does not ship the `wasm32` + `wasm-ld` target toolchain.
- **Optional (SDK and integration tests):**
  - Python `>= 3.10` (standard library only; no third-party packages).
  - Node.js `>= 22.0.0` (built-in modules only; no npm packages).

## Local Development Workflow

Run these checks locally before opening a pull request (after a release build, use `node verify.mjs --ci` for read-only GRACE/V8/3-impl CI parity or `node verify.mjs --ui` for full EBT evidence publication; see [REVIEW.md](REVIEW.md) for the PR review failure rubric):

### 1. Format and Lint

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
```

### 2. Build and Run Rust Tests

Build both the `specbank` CLI and the `specbank-ffi` shared library together, then run the full workspace test suite:

```sh
cargo build --workspace --release --locked
cargo test --workspace --release --locked
```

For fast inner-loop checks while iterating:

```sh
cargo build --workspace --locked
cargo test --workspace --locked
```

### 3. Verify the C-ABI Header Layout

Verify that `include/specbank_embed.h` matches the Rust `#[repr(C)]` `SbEvalMeta` layout:

**Linux / macOS:**

```sh
mkdir -p target && cc -std=c11 -Wall -Wextra -Werror -Iinclude tests/ffi_c_layout.c -o target/ffi_c_layout && ./target/ffi_c_layout
```

**Windows (PowerShell):**

```powershell
New-Item -ItemType Directory -Force -Path target | Out-Null
clang -std=c11 -Wall -Wextra -Werror -Iinclude tests/ffi_c_layout.c -o target/ffi_c_layout.exe
if ($LASTEXITCODE -ne 0) { throw "ffi_c_layout compilation failed (exit $LASTEXITCODE)" }
.\target\ffi_c_layout.exe
if ($LASTEXITCODE -ne 0) { throw "ffi_c_layout probe failed (exit $LASTEXITCODE)" }
```

### 4. Run Python and Node.js SDK Tests

Ensure the release workspace (`cargo build --workspace --release --locked`) is up to date first:

**Linux / macOS:**

```sh
python3 tests/sdk_python.py && \
  python3 tests/integrations_test.py && \
  node tests/sdk_node.mjs
```

**Windows (PowerShell):**

```powershell
python tests/sdk_python.py
if ($LASTEXITCODE -ne 0) { throw "sdk_python.py failed (exit $LASTEXITCODE)" }
python tests/integrations_test.py
if ($LASTEXITCODE -ne 0) { throw "integrations_test.py failed (exit $LASTEXITCODE)" }
node tests/sdk_node.mjs
if ($LASTEXITCODE -ne 0) { throw "sdk_node.mjs failed (exit $LASTEXITCODE)" }
```

To verify editable Python SDK installation:

```sh
pip install -e ./sdk/python
```

## Engineering Guidelines

- **ABI stability:** `include/slot_abi.h` (WASM Slot ABI v1) and `include/specbank_embed.h` (C Embed ABI v1) are frozen for the `0.2.x` line. Open an issue to discuss any proposed ABI or wire-format change before writing code.
- **Zero-dependency SDKs:** `sdk/python` and `sdk/node` must stay free of third-party runtime dependencies.
- **Rust dependency discipline:** Do not add new Cargo dependencies without first discussing binary size, MSRV, security surface, and license compatibility (`MIT`, `Apache-2.0`, `BSD`, or `ISC`). Any dependency change must keep `Cargo.lock` and `THIRD_PARTY_NOTICES.md` accurate.
- **Fail-closed tests:** Every bug fix or security hardening change must include a regression test that fails without the fix and passes with it. Never skip tests, add arbitrary sleeps, or weaken assertions to make a branch pass.
- **Cross-platform compatibility:** CI verifies both Linux (`ubuntu-24.04`) and Windows (`windows-latest`). Avoid OS-specific path assumptions, unguarded platform-only tests, or Windows-only raw error codes on Unix.
- **Secret-free test fixtures:** Never place real credentials or literal synthetic secret patterns (such as cloud access keys, PEM private key headers, or API token prefixes) directly in source or test files. Assemble synthetic scanner inputs dynamically at runtime so secret scanners stay clean.

## Pull Request Process and Commit Hygiene

1. **Discuss larger changes first:** Open a feature request issue before implementing new CLI subcommands, gate policy changes, or UI API routes.
2. **Keep pull requests focused:** One logical change per PR. Split unrelated cleanups or refactors into separate PRs.
3. **Commit messages:** Use clear, imperative commit subjects in English (Conventional Commits style is preferred, e.g., `fix(compiler): kill clang process group on timeout`, `docs(ffi): clarify SbEvalMeta alignment`). Squash work-in-progress noise before requesting review.
4. **PR description:** Complete the pull request template, link related issues, and list the verification commands you ran.
5. **Security issues:** Never submit security fixes as public pull requests before private disclosure; follow [SECURITY.md](SECURITY.md).

## License

By contributing to `spec-bank`, you agree that your contributions will be licensed under the [MIT License](LICENSE).
