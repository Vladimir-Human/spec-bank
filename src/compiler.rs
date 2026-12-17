// START_MODULE_CONTRACT
// Module: M-COMPILER — compiles UNTRUSTED C99 slot sources to wasm32 (SPEC.md §1.1, §3.1 R-SEC-CC).
// Contract:
//   - lint() runs on the exact in-memory bytes; the same bytes are written to <tmp>/slot.c (no TOCTOU).
//     Lexing model: translation phases 1-3 (comments -> one space, literals opaque), a directive is
//     a `#` that is the first token of a logical line. Rejects per §3.1 with ERR_SOURCE_* / ERR_FORBIDDEN_*.
//   - compile() = lint -> clang -E rescan -> 2 isolated builds (fresh random dirs holding ONLY
//     slot.c + slot_abi.h) -> deps.d == {slot.c, slot_abi.h} -> SHA-256 equal (ERR_NON_REPRODUCIBLE).
//   - clang runs via an argv vector (no shell, no response files, no user flags) with env_clear() + only
//     SystemRoot/TEMP/TMP (R-SEC-CC.env-clear: CCC_OVERRIDE_OPTIONS etc. have no effect), 30 s timeout with
//     process-tree kill (R-SEC-CC.timeout), stdout/stderr capped at 64 KiB, stderr redacted (<TMP>/<HOME>,
//     <= 40 lines) before it leaves this module (R-SEC-CC.stderr-redacted).
// END_MODULE_CONTRACT
// START_MODULE_MAP
// Toolchain, Build, LintOpts                     frozen §8 types
// locate()                                       SPECBANK_CLANG -> C:\Program Files\LLVM\bin\clang.exe -> PATH
// lint() / lint_with()                           §3.1 lexer-based lint
// clang_args() / pp_args()                       frozen argv (§1.1) / -E rescan argv
// preprocess() / rescan_preprocessed()           defense-in-depth layer
// compile()                                      DF-BUILD pre-gate
// run_sandboxed() / ProcOut                      env-cleared, capped, timed process runner
// parse_deps() / redact()                        deps.d check / stderr scrubbing
// END_MODULE_MAP

use crate::abi;
use crate::error::{ErrCode, SbError, SbResult};
use crate::fsx;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_SOURCE_BYTES: usize = 65536;
pub const COMPILE_TIMEOUT: Duration = Duration::from_secs(30);
pub const OUTPUT_CAP: usize = 64 * 1024;
pub const MAX_STDERR_LINES: usize = 40;
pub const MIN_CLANG_MAJOR: u32 = 20;
#[cfg(windows)]
pub const DEFAULT_CLANG: &str = r"C:\Program Files\LLVM\bin\clang.exe";
#[cfg(not(windows))]
pub const DEFAULT_CLANG: &str = "/usr/lib/llvm-20/bin/clang";
pub const INCLUDE_LINE: &str = "#include \"slot_abi.h\"";

#[derive(Debug, Clone, serde::Serialize)]
pub struct Toolchain {
    pub clang: PathBuf,
    pub version: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Build {
    pub wasm: Vec<u8>,
    pub wasm_sha256: String,
    pub src_sha256: String,
    pub compile_ms: u64,
    pub stderr_redacted: String,
}

/// Test-only knob: allow `##` so tests can prove the -E rescan rejects paste tricks on its own.
#[derive(Debug, Clone, Copy, Default)]
pub struct LintOpts {
    pub allow_paste: bool,
}

fn e(code: ErrCode, detail: impl Into<String>) -> SbError {
    SbError::new(code, detail)
}

// START_BLOCK_PROCESS
/// Captured result of a sandboxed child process.
#[derive(Debug, Clone)]
pub struct ProcOut {
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[cfg(windows)]
fn system_root() -> OsString {
    std::env::var_os("SystemRoot").unwrap_or_else(|| OsString::from(r"C:\Windows"))
}

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

fn drain_capped<R: Read + Send + 'static>(
    mut r: R,
) -> (
    std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
    std::thread::JoinHandle<()>,
) {
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        let res = loop {
            match r.read(&mut buf) {
                Ok(0) => break Ok(out),
                Err(ref err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => break Err(err),
                Ok(n) => {
                    let room = OUTPUT_CAP.saturating_sub(out.len());
                    out.extend_from_slice(&buf[..n.min(room)]);
                }
            }
        };
        let _ = tx.send(res);
    });
    (rx, handle)
}

fn wait_bounded(child: &mut std::process::Child, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() >= deadline => return false,
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => return true,
        }
    }
}

fn kill_tree(child: &mut std::process::Child, job_terminated: bool) {
    #[cfg(windows)]
    if !job_terminated {
        let mut k = Command::new(
            Path::new(&system_root())
                .join("System32")
                .join("taskkill.exe"),
        );
        k.args(["/T", "/F", "/PID", &child.id().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Ok(mut tk) = k.spawn()
            && !wait_bounded(&mut tk, Duration::from_millis(500))
        {
            let _ = tk.kill();
            let _ = wait_bounded(&mut tk, Duration::from_millis(200));
        }
    }
    #[cfg(unix)]
    {
        let _ = job_terminated;
        if let Ok(pgid) = i32::try_from(child.id())
            && pgid > 0
        {
            // SIGKILL = 9 across POSIX (Linux & macOS); negative pid kills entire process group.
            unsafe {
                let _ = kill(-pgid, 9);
            }
        }
    }
    let _ = child.kill();
    let _ = wait_bounded(child, Duration::from_millis(500));
}

/// Run `program args` in `cwd` with env_clear() + minimal OS temp vars (`TMPDIR`/`TEMP`/`TMP`),
/// output capped, process-group / tree killed on timeout, and pipe reader threads joined cleanly.
pub fn run_sandboxed(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    tmp: &Path,
    timeout: Duration,
) -> SbResult<ProcOut> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .env_clear()
        .env("TEMP", tmp)
        .env("TMP", tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.env("SystemRoot", system_root());
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.env("TMPDIR", tmp);
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().map_err(|x| {
        e(
            ErrCode::ErrToolchainMissing,
            format!("cannot start {}: {x}", program.display()),
        )
    })?;
    #[cfg(windows)]
    let win_job = crate::fsx::WinJobGuard::create_and_assign(&child);
    let (out_rx, out_handle) = drain_capped(child.stdout.take().expect("piped stdout"));
    let (err_rx, err_handle) = drain_capped(child.stderr.take().expect("piped stderr"));
    let abort_child = |child: &mut std::process::Child,
                       out_rx: &std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
                       err_rx: &std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>,
                       out_handle: std::thread::JoinHandle<()>,
                       err_handle: std::thread::JoinHandle<()>| {
        #[cfg(windows)]
        let job_terminated = if let Some(ref job) = win_job {
            job.terminate();
            true
        } else {
            false
        };
        #[cfg(not(windows))]
        let job_terminated = false;
        kill_tree(child, job_terminated);
        if out_rx.recv_timeout(Duration::from_millis(200)).is_ok() {
            let _ = out_handle.join();
        }
        if err_rx.recv_timeout(Duration::from_millis(200)).is_ok() {
            let _ = err_handle.join();
        }
    };
    let deadline = Instant::now() + timeout;
    let timeout_err = || {
        e(
            ErrCode::ErrCompileTimeout,
            format!("killed after {} ms", timeout.as_millis()),
        )
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() >= deadline => {
                abort_child(&mut child, &out_rx, &err_rx, out_handle, err_handle);
                return Err(timeout_err());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(x) => {
                abort_child(&mut child, &out_rx, &err_rx, out_handle, err_handle);
                return Err(e(ErrCode::ErrIo, format!("wait: {x}")));
            }
        }
    };
    let stdout = match out_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(v)) => v,
        Ok(Err(io_err)) => {
            abort_child(&mut child, &out_rx, &err_rx, out_handle, err_handle);
            return Err(e(ErrCode::ErrIo, format!("stdout read: {io_err}")));
        }
        Err(_) => {
            abort_child(&mut child, &out_rx, &err_rx, out_handle, err_handle);
            return Err(timeout_err());
        }
    };
    let stderr = match err_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(v)) => v,
        Ok(Err(io_err)) => {
            abort_child(&mut child, &out_rx, &err_rx, out_handle, err_handle);
            return Err(e(ErrCode::ErrIo, format!("stderr read: {io_err}")));
        }
        Err(_) => {
            abort_child(&mut child, &out_rx, &err_rx, out_handle, err_handle);
            return Err(timeout_err());
        }
    };
    let _ = out_handle.join();
    let _ = err_handle.join();
    Ok(ProcOut {
        status: status.code(),
        stdout,
        stderr,
    })
}
// END_BLOCK_PROCESS

// START_BLOCK_LOCATE
fn os_install_hint() -> &'static str {
    #[cfg(windows)]
    {
        "install LLVM >= 20 via `winget install LLVM.LLVM` or set SPECBANK_CLANG"
    }
    #[cfg(target_os = "macos")]
    {
        "install LLVM >= 20 via `brew install llvm` and set SPECBANK_CLANG=/opt/homebrew/opt/llvm/bin/clang"
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        "install clang-20 + lld-20 from apt.llvm.org and set SPECBANK_CLANG=/usr/lib/llvm-20/bin/clang"
    }
}

/// Parses LLVM clang version text, rejecting Apple Clang and versions `< MIN_CLANG_MAJOR` (20).
pub fn parse_clang_version(banner: &str) -> Result<String, String> {
    if banner.to_ascii_lowercase().contains("apple clang") {
        return Err(
            "Apple clang is unsupported (requires upstream LLVM clang >= 20 + wasm-ld)".into(),
        );
    }
    let version = banner
        .lines()
        .find_map(|l| l.split("clang version ").nth(1))
        .and_then(|r| r.split_whitespace().next())
        .map(str::to_string)
        .ok_or_else(|| "unexpected --version output (missing 'clang version')".to_string())?;
    let major: u32 = version
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .ok_or_else(|| format!("unparseable clang version '{version}'"))?;
    if major < MIN_CLANG_MAJOR {
        return Err(format!(
            "clang {version} is too old (-mbulk-memory-opt requires LLVM clang >= {MIN_CLANG_MAJOR})"
        ));
    }
    Ok(version)
}

fn is_executable_file(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        p.is_file()
    }
}

fn normalize_abs_path(p: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = p.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\")
            && stripped.len() >= 2
            && stripped.as_bytes()[0].is_ascii_alphabetic()
            && stripped.as_bytes()[1] == b':'
        {
            return PathBuf::from(stripped);
        }
        p
    }
    #[cfg(not(windows))]
    {
        p
    }
}

pub(crate) fn abs_temp_dir() -> SbResult<PathBuf> {
    let raw = std::env::temp_dir();
    let abs = if raw.is_absolute() {
        raw
    } else {
        std::env::current_dir()?.join(raw)
    };
    Ok(normalize_abs_path(
        std::fs::canonicalize(&abs).unwrap_or(abs),
    ))
}

fn find_sibling_wasm_ld(clang_path: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    let names: &[&str] = &["wasm-ld.exe", "wasm-ld"];
    #[cfg(not(windows))]
    let names: &[&str] = &["wasm-ld"];

    let mut dirs = Vec::new();
    if let Some(p) = clang_path.parent() {
        dirs.push(p.to_path_buf());
    }
    if let Ok(canon) = std::fs::canonicalize(clang_path)
        && let Some(p) = canon.parent()
    {
        let pb = p.to_path_buf();
        if !dirs.contains(&pb) {
            dirs.push(pb);
        }
    }
    for dir in dirs {
        for n in names {
            let cand = dir.join(n);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

fn resolve_explicit_clang(raw: &std::ffi::OsStr) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        return p;
    }
    let has_sep = raw.to_string_lossy().contains(['/', '\\']);
    if has_sep {
        if let Ok(cwd) = std::env::current_dir() {
            return cwd.join(&p);
        }
        return p;
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let cand = dir.join(&p);
            if cand.is_file() {
                return cand;
            }
            #[cfg(windows)]
            {
                let cand_exe = dir.join(format!("{}.exe", raw.to_string_lossy()));
                if cand_exe.is_file() {
                    return cand_exe;
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let rel = cwd.join(&p);
        if rel.is_file() {
            return rel;
        }
    }
    p
}

pub fn locate() -> SbResult<Toolchain> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let explicit = std::env::var_os("SPECBANK_CLANG").filter(|v| !v.is_empty());
    if let Some(raw) = &explicit {
        candidates.push(resolve_explicit_clang(raw));
    } else {
        #[cfg(windows)]
        {
            candidates.push(PathBuf::from(DEFAULT_CLANG));
            if let Some(path) = std::env::var_os("PATH") {
                for dir in std::env::split_paths(&path) {
                    for name in ["clang.exe", "clang-22.exe", "clang-21.exe", "clang-20.exe"] {
                        candidates.push(dir.join(name));
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            if let Some(path) = std::env::var_os("PATH") {
                for dir in std::env::split_paths(&path) {
                    for name in ["clang-22", "clang-21", "clang-20", "clang"] {
                        candidates.push(dir.join(name));
                    }
                }
            }
            for fixed in [
                "/usr/lib/llvm-22/bin/clang",
                "/usr/lib/llvm-21/bin/clang",
                "/usr/lib/llvm-20/bin/clang",
                "/opt/homebrew/opt/llvm/bin/clang",
                "/usr/local/opt/llvm/bin/clang",
            ] {
                candidates.push(PathBuf::from(fixed));
            }
        }
    }

    let tmp = abs_temp_dir().unwrap_or_else(|_| std::env::temp_dir());
    let mut notes: Vec<String> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();

    for cand in candidates {
        if !is_executable_file(&cand) {
            continue;
        }
        // Resolve relative or symlinked entries once before cwd changes so env_clear() finds sibling wasm-ld.
        let resolved =
            normalize_abs_path(std::fs::canonicalize(&cand).unwrap_or_else(|_| cand.clone()));
        if seen.contains(&resolved) {
            continue;
        }
        seen.push(resolved.clone());

        let out = match run_sandboxed(
            &resolved,
            &[OsString::from("--version")],
            &tmp,
            &tmp,
            Duration::from_secs(10),
        ) {
            Ok(o) => o,
            Err(err) => {
                notes.push(format!("{}: {}", resolved.display(), err.detail));
                continue;
            }
        };
        if out.status != Some(0) {
            notes.push(format!(
                "{} --version exited {:?}",
                resolved.display(),
                out.status
            ));
            continue;
        }
        let text = if !out.stdout.is_empty() {
            String::from_utf8_lossy(&out.stdout).into_owned()
        } else {
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let version = match parse_clang_version(&text) {
            Ok(v) => v,
            Err(reason) => {
                notes.push(format!("{}: {reason}", resolved.display()));
                continue;
            }
        };
        if find_sibling_wasm_ld(&resolved).is_none() && find_sibling_wasm_ld(&cand).is_none() {
            notes.push(format!(
                "{} (clang {version}): sibling wasm-ld not found (install lld matching LLVM {version})",
                resolved.display()
            ));
            continue;
        }
        return Ok(Toolchain {
            clang: resolved,
            version,
        });
    }

    let detail = if notes.is_empty() {
        format!(
            "LLVM clang >= {MIN_CLANG_MAJOR} + lld (wasm-ld) not found; {}",
            os_install_hint()
        )
    } else {
        format!(
            "no usable LLVM clang >= {MIN_CLANG_MAJOR} + lld (wasm-ld) found ({}); {}",
            notes.join("; "),
            os_install_hint()
        )
    };
    Err(e(ErrCode::ErrToolchainMissing, detail))
}
// END_BLOCK_LOCATE

// START_BLOCK_LINT
const FORBIDDEN_IDENTS: &[&str] = &[
    "asm",
    "__asm",
    "__asm__",
    "_Pragma",
    "__has_include",
    "__has_include_next",
    "__has_embed",
    "import_module",
    "import_name",
    "__attribute__",
    "__declspec",
    "_Thread_local",
    "__thread",
    "__builtin_wasm_memory_grow",
    "__FILE__",
    "__FILE_NAME__",
    "__BASE_FILE__",
    "__DATE__",
    "__TIME__",
    "__TIMESTAMP__",
    "__COUNTER__",
    "__INCLUDE_LEVEL__",
    // hardening beyond the §3.1 list (clang keyword aliases / wasm builtins; reported in [done])
    "__attribute",
    "__pragma",
];
const FORBIDDEN_PREFIXES: &[&str] = &["__builtin_"];
const RESCAN_PREFIXES_GLOBAL: &[&str] = &["__builtin_wasm_"];
const RESCAN_PREFIXES_SLOT: &[&str] = &["__builtin_"];
const ALLOWED_DIRECTIVES: &[&str] = &[
    "define", "undef", "if", "ifdef", "ifndef", "elif", "else", "endif",
];

/// Macro names the trusted header defines (slot.c may not #undef them).
fn header_macros() -> &'static [String] {
    static M: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    M.get_or_init(|| {
        abi::SLOT_ABI_H
            .lines()
            .filter_map(|l| l.trim_start().strip_prefix("#define "))
            .map(|r| {
                r.chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect()
            })
            .collect()
    })
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$' || (!c.is_ascii() && c.is_alphanumeric())
}

fn leading_ident(s: &str) -> &str {
    let len = s
        .chars()
        .take_while(|&c| is_ident_char(c))
        .map(char::len_utf8)
        .sum();
    &s[..len]
}

fn is_hspace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | 0x0B | 0x0C)
}

/// Phase 1-3 view: comments -> one space, string/char literal bodies dropped (quotes kept), newlines kept
/// except inside block comments (C collapses those). `map[i]` = raw offset of cleaned byte i.
fn clean(src: &[u8]) -> SbResult<(Vec<u8>, Vec<usize>)> {
    let mut out = Vec::with_capacity(src.len());
    let mut map = Vec::with_capacity(src.len());
    let mut i = 0;
    while i < src.len() {
        let b = src[i];
        if b == b'/' && src.get(i + 1) == Some(&b'*') {
            let end = src[i + 2..]
                .windows(2)
                .position(|w| w == b"*/")
                .ok_or_else(|| e(ErrCode::ErrForbiddenToken, "unterminated /* comment"))?;
            out.push(b' ');
            map.push(i);
            i += 2 + end + 2;
        } else if b == b'/' && src.get(i + 1) == Some(&b'/') {
            out.push(b' ');
            map.push(i);
            while i < src.len() && src[i] != b'\n' {
                i += 1;
            }
        } else if b == b'"' || b == b'\'' {
            out.push(b);
            map.push(i);
            let mut j = i + 1;
            loop {
                match src.get(j) {
                    None | Some(b'\n') => {
                        return Err(e(
                            ErrCode::ErrForbiddenToken,
                            format!("unterminated literal at byte {i}"),
                        ));
                    }
                    Some(b'\\') => j += 2,
                    Some(&c) if c == b => break,
                    Some(_) => j += 1,
                }
            }
            out.push(b);
            map.push(j);
            i = j + 1;
        } else {
            out.push(b);
            map.push(i);
            i += 1;
        }
    }
    Ok((out, map))
}

/// Raw line (without trailing '\r') containing raw offset `off`, plus its start offset.
fn raw_line(src: &[u8], off: usize) -> (&[u8], usize) {
    let start = src[..off]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |p| p + 1);
    let end = src[off..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(src.len(), |p| off + p);
    let mut line = &src[start..end];
    if line.last() == Some(&b'\r') {
        line = &line[..line.len() - 1];
    }
    (line, start)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

pub fn lint(src: &[u8]) -> SbResult<()> {
    lint_with(src, LintOpts::default())
}

pub fn lint_with(src: &[u8], opts: LintOpts) -> SbResult<()> {
    if src.len() > MAX_SOURCE_BYTES {
        return Err(e(
            ErrCode::ErrSourceTooLarge,
            format!("{} B > {MAX_SOURCE_BYTES}", src.len()),
        ));
    }
    let text = std::str::from_utf8(src)
        .map_err(|x| e(ErrCode::ErrSourceEncoding, format!("not UTF-8: {x}")))?;
    if let Some(c) = text.chars().find(|&c| {
        c == '\0'
            || ('\u{202A}'..='\u{202E}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
    }) {
        return Err(e(
            ErrCode::ErrSourceEncoding,
            format!("forbidden character U+{:04X}", c as u32),
        ));
    }
    // raw-anywhere bans: bare CR (clang treats it as a newline; our lexer would not), trigraphs, digraph '#',
    // line splices, token paste
    if src
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && src.get(i + 1) != Some(&b'\n'))
    {
        return Err(e(
            ErrCode::ErrSourceEncoding,
            "bare CR (not part of CRLF) is forbidden",
        ));
    }
    if contains(src, b"??") {
        return Err(e(
            ErrCode::ErrForbiddenToken,
            "'??' (trigraph) is forbidden",
        ));
    }
    if contains(src, b"%:") {
        return Err(e(
            ErrCode::ErrForbiddenToken,
            "'%:' (digraph #) is forbidden",
        ));
    }
    for (i, _) in src.iter().enumerate().filter(|(_, b)| **b == b'\\') {
        let rest = &src[i + 1..];
        let ws = rest
            .iter()
            .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | 0x0B | 0x0C))
            .count();
        if ws == rest.len() || rest[ws] == b'\n' {
            return Err(e(
                ErrCode::ErrForbiddenToken,
                "backslash-newline line splice is forbidden",
            ));
        }
    }
    if !opts.allow_paste && contains(src, b"##") {
        return Err(e(
            ErrCode::ErrForbiddenToken,
            "'##' token paste is forbidden",
        ));
    }

    let (cl, map) = clean(src)?;

    // identifiers outside literals/comments (UTF-8 char-boundary aware, S1-06); stray backslashes outside literals
    let cl_str = std::str::from_utf8(&cl)
        .map_err(|x| e(ErrCode::ErrSourceEncoding, format!("cleaned UTF-8: {x}")))?;
    let mut slot_define = Vec::new();
    let mut it = cl_str.char_indices().peekable();
    while let Some((s, ch)) = it.next() {
        if ch == '\\' {
            return Err(e(
                ErrCode::ErrForbiddenToken,
                "backslash outside a literal (UCN) is forbidden",
            ));
        }
        if is_ident_char(ch) {
            let mut end = s + ch.len_utf8();
            while let Some(&(j, c2)) = it.peek() {
                if is_ident_char(c2) {
                    end = j + c2.len_utf8();
                    it.next();
                } else {
                    break;
                }
            }
            let id = &cl_str[s..end];
            if FORBIDDEN_IDENTS.contains(&id)
                || FORBIDDEN_PREFIXES.iter().any(|p| id.starts_with(p))
            {
                return Err(e(
                    ErrCode::ErrForbiddenToken,
                    format!("forbidden token `{id}`"),
                ));
            }
            if id == "SLOT_DEFINE" {
                slot_define.push((s, map[s]));
            }
        }
    }

    // directives: logical lines of the cleaned stream. The first non-blank logical line MUST be the include
    // (nothing from slot.c may be defined before the trusted header is processed).
    let mut includes = 0usize;
    let mut first_content = true;
    let mut pos = 0usize;
    for line in cl.split(|&b| b == b'\n') {
        let start = pos;
        pos += line.len() + 1;
        let lead = line.iter().take_while(|&&b| is_hspace(b)).count();
        let body = &line[lead..];
        if body.is_empty() {
            continue;
        }
        let is_first = std::mem::replace(&mut first_content, false);
        if body.first() != Some(&b'#') {
            if is_first {
                return Err(e(
                    ErrCode::ErrForbiddenInclude,
                    format!("{INCLUDE_LINE} must come first"),
                ));
            }
            if line.contains(&b'#') {
                return Err(e(ErrCode::ErrForbiddenToken, "'#' outside a directive"));
            }
            continue;
        }
        let after = &body[1..];
        let ws = after.iter().take_while(|&&b| is_hspace(b)).count();
        let after_ws = std::str::from_utf8(&after[ws..]).unwrap_or("");
        let name = leading_ident(after_ws);
        if is_first && name != "include" {
            return Err(e(
                ErrCode::ErrForbiddenInclude,
                format!("{INCLUDE_LINE} must come first"),
            ));
        }
        match name {
            "include" => {
                includes += 1;
                let hash_raw = map[start + lead];
                let (rl, rl_start) = raw_line(src, hash_raw);
                if rl != INCLUDE_LINE.as_bytes() || rl_start != hash_raw {
                    return Err(e(
                        ErrCode::ErrForbiddenInclude,
                        format!("only the exact line {INCLUDE_LINE} is allowed"),
                    ));
                }
            }
            n if ALLOWED_DIRECTIVES.contains(&n) => {
                if n != "define" && after.contains(&b'#') {
                    return Err(e(ErrCode::ErrForbiddenToken, "'#' inside a directive"));
                }
                if n == "undef" {
                    let rest = &after[ws + name.len()..];
                    let s = rest.iter().take_while(|&&b| is_hspace(b)).count();
                    let target = leading_ident(std::str::from_utf8(&rest[s..]).unwrap_or(""));
                    if header_macros().iter().any(|m| m == target) {
                        return Err(e(
                            ErrCode::ErrForbiddenDirective,
                            format!("#undef of ABI macro {target}"),
                        ));
                    }
                }
            }
            "" => {
                return Err(e(
                    ErrCode::ErrForbiddenDirective,
                    "null or malformed directive",
                ));
            }
            other => {
                return Err(e(
                    ErrCode::ErrForbiddenDirective,
                    format!("directive #{other} is forbidden"),
                ));
            }
        }
    }
    if includes != 1 {
        return Err(e(
            ErrCode::ErrForbiddenInclude,
            format!("need exactly one {INCLUDE_LINE}, found {includes}"),
        ));
    }
    if slot_define.len() != 1 {
        return Err(e(
            ErrCode::ErrForbiddenDirective,
            format!(
                "need exactly one SLOT_DEFINE() line, found {}",
                slot_define.len()
            ),
        ));
    }
    let (cl_off, raw_off) = slot_define[0];
    let (rl, _) = raw_line(src, raw_off);
    if std::str::from_utf8(rl).map(str::trim) != Ok("SLOT_DEFINE()") {
        return Err(e(
            ErrCode::ErrForbiddenDirective,
            "SLOT_DEFINE() must stand alone on its line",
        ));
    }
    // SPEC §2.2 / S1-07: slot.c must end with SLOT_DEFINE() (only whitespace/comments allowed afterwards).
    let after_slot_define = match cl[cl_off..].iter().position(|&b| b == b'\n') {
        Some(rel) => &cl[cl_off + rel + 1..],
        None => &[],
    };
    if after_slot_define
        .iter()
        .any(|&b| !is_hspace(b) && b != b'\n')
    {
        return Err(e(
            ErrCode::ErrForbiddenDirective,
            "SLOT_DEFINE() must be the final non-comment line",
        ));
    }
    // Reject C23/GNU double-bracket attributes (`[[...]]`) outside strings/comments.
    if cl.windows(2).any(|w| w == b"[[") {
        return Err(e(
            ErrCode::ErrForbiddenToken,
            "double-bracket attribute `[[` is forbidden",
        ));
    }
    Ok(())
}
// END_BLOCK_LINT

// START_BLOCK_ARGV
fn p(path: PathBuf) -> OsString {
    path.into_os_string()
}

/// The frozen §1.1 argv (without argv[0]).
pub fn clang_args(tmp: &Path) -> Vec<OsString> {
    let mut a: Vec<OsString> = [
        "--no-default-config",
        "--target=wasm32",
        "-std=c99",
        "-ffreestanding",
        "-nostdinc",
        "-nostdlib",
        "-fno-builtin",
        "-funsigned-char",
        "-O2",
        "-mcpu=mvp",
        "-mbulk-memory",
        "-mbulk-memory-opt",
        "-msign-ext",
        "-mmutable-globals",
        "-fvisibility=hidden",
        "-Wall",
        "-Wextra",
        "-Wvla",
        "-Werror",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let mut inc = OsString::from("-I");
    inc.push(tmp.as_os_str());
    a.push(inc);
    a.push("-MD".into());
    a.push("-MF".into());
    a.push(p(tmp.join("deps.d")));
    for s in [
        "-Wl,--no-entry",
        "-Wl,--stack-first",
        "-Wl,-z,stack-size=32768",
        "-Wl,--initial-memory=1048576",
        "-Wl,--max-memory=1048576",
        "-Wl,--strip-all",
        "-Wl,--gc-sections",
        "-Wl,--fatal-warnings",
    ] {
        a.push(s.into());
    }
    for (name, _, _) in abi::EXPORT_FUNCS {
        a.push(format!("-Wl,--export={name}").into());
    }
    a.push("-o".into());
    a.push(p(tmp.join("slot.wasm")));
    a.push(p(tmp.join("slot.c")));
    a
}

/// -E rescan argv: the frozen argv minus link flags, -nostdlib, -MD/-MF and output, plus `-E -o <tmp>/slot.i`.
pub fn pp_args(tmp: &Path) -> Vec<OsString> {
    let full = clang_args(tmp);
    let mut out = Vec::new();
    let mut it = full.into_iter().peekable();
    while let Some(a) = it.next() {
        let s = a.to_string_lossy();
        if s.starts_with("-Wl,") || s == "-nostdlib" || s == "-MD" {
            continue;
        }
        if s == "-MF" || s == "-o" {
            it.next();
            continue;
        }
        if s.ends_with("slot.c") {
            continue;
        }
        out.push(a);
    }
    out.push("-E".into());
    out.push("-o".into());
    out.push(p(tmp.join("slot.i")));
    out.push(p(tmp.join("slot.c")));
    out
}
// END_BLOCK_ARGV

// START_BLOCK_TMPDIR
/// Fresh CSPRNG temp dir `<temp>/sbcc-<rand32>` (mode 0700 on Unix) holding ONLY slot.c + slot_abi.h.
struct TmpDir(PathBuf);
impl TmpDir {
    fn new(src: &[u8]) -> SbResult<TmpDir> {
        let mut rnd = [0u8; 16];
        fsx::os_random_bytes(&mut rnd)?;
        let name = format!("sbcc-{}", abi::hex(&rnd));
        let base = abs_temp_dir()?;
        let dir = base.join(name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        #[cfg(not(unix))]
        {
            std::fs::create_dir(&dir)?;
        }
        let t = TmpDir(dir);
        std::fs::write(t.0.join("slot.c"), src)?;
        std::fs::write(t.0.join("slot_abi.h"), abi::SLOT_ABI_H.as_bytes())?;
        Ok(t)
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
// END_BLOCK_TMPDIR

// START_BLOCK_RESCAN
/// Run `clang -E` on the (already linted) source in a fresh sandbox; returns the preprocessed text.
pub fn preprocess(tc: &Toolchain, src: &[u8]) -> SbResult<String> {
    let t = TmpDir::new(src)?;
    let out = run_sandboxed(&tc.clang, &pp_args(&t.0), &t.0, &t.0, COMPILE_TIMEOUT)?;
    if out.status != Some(0) {
        return Err(e(
            ErrCode::ErrCompileFailed,
            redact(&String::from_utf8_lossy(&out.stderr)),
        ));
    }
    let pp = std::fs::read(t.0.join("slot.i"))?;
    String::from_utf8(pp).map_err(|_| {
        e(
            ErrCode::ErrCompileFailed,
            "preprocessed output is not UTF-8",
        )
    })
}

const RESCAN_IDENTS: &[&str] = &[
    "asm",
    "__asm",
    "__asm__",
    "_Pragma",
    "__attribute__",
    "__attribute",
    "__declspec",
    "__pragma",
];
/// Identifiers the trusted header never produces: rejected ANYWHERE in the preprocessed output.
const RESCAN_IDENTS_GLOBAL: &[&str] = &[
    "asm",
    "__asm",
    "__asm__",
    "_Pragma",
    "__declspec",
    "__pragma",
];

/// Linemarker `# <n> "<file>" ...` -> file basename.
fn linemarker_file(line: &str) -> Option<String> {
    let rest = line.trim_start().strip_prefix('#')?.trim_start();
    let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let rest = rest[digits..].trim_start().strip_prefix('"')?;
    let end = rest.rfind('"')?;
    let file = rest[..end].replace("\\\\", "\\");
    Some(file.rsplit(['\\', '/']).next().unwrap_or("").to_string())
}

/// Defense-in-depth rescan: reject any non-linemarker directive line (e.g. `#pragma` from `_Pragma`) and any
/// asm/_Pragma/__declspec identifier anywhere; in regions that come from slot.c also `__attribute__`.
pub fn rescan_preprocessed(pp: &str) -> SbResult<()> {
    let mut in_slot = false;
    let mut saw_slot = false;
    for line in pp.lines() {
        let t = line.trim_start();
        if t.starts_with('#') {
            if let Some(f) = linemarker_file(t) {
                in_slot = f == "slot.c";
                saw_slot |= in_slot;
                continue;
            }
            return Err(e(
                ErrCode::ErrForbiddenToken,
                format!(
                    "preprocessed directive line: {}",
                    t.chars().take(60).collect::<String>()
                ),
            ));
        }
        let banned = if in_slot {
            RESCAN_IDENTS
        } else {
            RESCAN_IDENTS_GLOBAL
        };
        let (cl, _) = clean(line.as_bytes())
            .map_err(|_| e(ErrCode::ErrForbiddenToken, "unparseable preprocessed line"))?;
        if in_slot && cl.windows(2).any(|w| w == b"[[") {
            return Err(e(
                ErrCode::ErrForbiddenToken,
                "preprocessed output contains double-bracket attribute `[[`",
            ));
        }
        let cl_str = std::str::from_utf8(&cl)
            .map_err(|_| e(ErrCode::ErrForbiddenToken, "non-UTF-8 preprocessed line"))?;
        let banned_prefixes = if in_slot {
            RESCAN_PREFIXES_SLOT
        } else {
            RESCAN_PREFIXES_GLOBAL
        };
        let mut it = cl_str.char_indices().peekable();
        while let Some((s, ch)) = it.next() {
            if is_ident_char(ch) {
                let mut end = s + ch.len_utf8();
                while let Some(&(j, c2)) = it.peek() {
                    if is_ident_char(c2) {
                        end = j + c2.len_utf8();
                        it.next();
                    } else {
                        break;
                    }
                }
                let id = &cl_str[s..end];
                if banned.contains(&id) || banned_prefixes.iter().any(|p| id.starts_with(p)) {
                    return Err(e(
                        ErrCode::ErrForbiddenToken,
                        format!("preprocessed output contains `{id}`"),
                    ));
                }
            }
        }
    }
    if !saw_slot {
        return Err(e(
            ErrCode::ErrCompileFailed,
            "rescan: no slot.c region in preprocessed output",
        ));
    }
    Ok(())
}
// END_BLOCK_RESCAN

// START_BLOCK_DEPS
/// Parse a make-style deps file into its prerequisite paths (target dropped).
/// Unescapes Make `$$` -> `$`, `\ `, `\t`, `\#` and splits only on ASCII whitespace so U+00A0 in paths is preserved.
pub fn parse_deps(text: &str) -> Vec<String> {
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut toks = Vec::new();
    let mut cur = String::new();
    let mut chars = joined.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && matches!(chars.peek(), Some(' ') | Some('\t') | Some('#')) {
            cur.push(chars.next().unwrap_or(' '));
        } else if c == '$' && chars.peek() == Some(&'$') {
            chars.next();
            cur.push('$');
        } else if matches!(c, ' ' | '\t' | '\r' | '\n') {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    match toks.iter().position(|t| t.ends_with(':')) {
        Some(i) => toks.split_off(i + 1),
        None => Vec::new(),
    }
}

fn norm_dep_path(s: &str) -> String {
    #[cfg(windows)]
    {
        s.replace('/', "\\").to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s.to_string()
    }
}

fn has_parent_traversal(p: &str) -> bool {
    Path::new(p)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
        || p.split(['/', '\\']).any(|seg| seg == "..")
}

fn check_deps(tmp: &Path) -> SbResult<()> {
    let text = std::fs::read_to_string(tmp.join("deps.d"))
        .map_err(|x| e(ErrCode::ErrDepsMismatch, format!("deps.d unreadable: {x}")))?;
    check_deps_text(&text, tmp)
}

/// deps.d prerequisites MUST be exactly {<tmp>/slot.c, <tmp>/slot_abi.h} (R-SEC-CC.deps-exact).
pub fn check_deps_text(text: &str, tmp: &Path) -> SbResult<()> {
    let raw_deps = parse_deps(text);
    if raw_deps.len() != 2 || raw_deps.iter().any(|p| has_parent_traversal(p)) {
        let shown: Vec<String> = raw_deps.iter().map(|g| redact(g)).collect();
        return Err(e(
            ErrCode::ErrDepsMismatch,
            format!("deps {shown:?} != {{slot.c, slot_abi.h}}"),
        ));
    }
    let mut got: Vec<String> = raw_deps.iter().map(|d| norm_dep_path(d)).collect();
    got.sort();
    let mut want = vec![
        norm_dep_path(&tmp.join("slot.c").to_string_lossy()),
        norm_dep_path(&tmp.join("slot_abi.h").to_string_lossy()),
    ];
    want.sort();
    if got != want {
        let shown: Vec<String> = raw_deps.iter().map(|g| redact(g)).collect();
        return Err(e(
            ErrCode::ErrDepsMismatch,
            format!("deps {shown:?} != {{slot.c, slot_abi.h}}"),
        ));
    }
    Ok(())
}
// END_BLOCK_DEPS

// START_BLOCK_COMPILE
fn build_once(tc: &Toolchain, src: &[u8]) -> SbResult<(Vec<u8>, String)> {
    let t = TmpDir::new(src)?;
    let mut args = clang_args(&t.0);
    if let Some(wasm_ld) = find_sibling_wasm_ld(&tc.clang) {
        let mut fuse_ld = OsString::from("-fuse-ld=");
        fuse_ld.push(wasm_ld.as_os_str());
        args.push(fuse_ld);
    }
    let out = run_sandboxed(&tc.clang, &args, &t.0, &t.0, COMPILE_TIMEOUT)?;
    let stderr = redact(&String::from_utf8_lossy(&out.stderr));
    if out.status != Some(0) {
        return Err(e(ErrCode::ErrCompileFailed, stderr));
    }
    check_deps(&t.0)?;
    let wasm = std::fs::read(t.0.join("slot.wasm"))
        .map_err(|x| e(ErrCode::ErrCompileFailed, format!("slot.wasm missing: {x}")))?;
    Ok((wasm, stderr))
}

/// lint + -E rescan + 2 isolated builds + repro + deps (DF-BUILD pre-gate).
pub fn compile(tc: &Toolchain, src: &[u8]) -> SbResult<Build> {
    let t0 = Instant::now();
    lint(src)?;
    rescan_preprocessed(&preprocess(tc, src)?)?;
    let (w1, stderr) = build_once(tc, src)?;
    let (w2, _) = build_once(tc, src)?;
    let (s1, s2) = (abi::sha256_hex(&w1), abi::sha256_hex(&w2));
    if s1 != s2 {
        return Err(e(
            ErrCode::ErrNonReproducible,
            format!("build 1 {s1} != build 2 {s2}"),
        ));
    }
    Ok(Build {
        wasm: w1,
        wasm_sha256: s1,
        src_sha256: abi::sha256_hex(src),
        compile_ms: t0.elapsed().as_millis() as u64,
        stderr_redacted: stderr,
    })
}
// END_BLOCK_COMPILE

// START_BLOCK_REDACT
fn replace_ci(hay: &str, needle: &str, with: &str) -> String {
    if needle.is_empty() {
        return hay.to_string();
    }
    let (lh, ln) = (hay.to_ascii_lowercase(), needle.to_ascii_lowercase());
    let mut out = String::with_capacity(hay.len());
    let mut i = 0;
    while let Some(p) = lh[i..].find(&ln) {
        out.push_str(&hay[i..i + p]);
        out.push_str(with);
        i += p + ln.len();
    }
    out.push_str(&hay[i..]);
    out
}

/// Variants of a Windows path as it may appear in tool output: as-is, forward slashes, doubled backslashes.
fn path_forms(p: &str) -> Vec<String> {
    let p = p.trim_end_matches(['\\', '/']);
    vec![p.replace('\\', "\\\\"), p.to_string(), p.replace('\\', "/")]
}

/// Strip `<TMP>` + separators + `sbcc-...` component so per-build dir names never leak.
fn collapse_tmp(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find("<TMP>") {
        out.push_str(&rest[..p + 5]);
        let mut r = &rest[p + 5..];
        let seps = r.chars().take_while(|c| *c == '\\' || *c == '/').count();
        if r[seps..].starts_with("sbcc-") {
            r = &r[seps..];
            let n = r
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                .count();
            r = &r[n..];
        }
        rest = r;
    }
    out.push_str(rest);
    out
}

/// Replace any `X:\Users\<name>` (any slash style / doubling) with `<HOME>`.
fn scrub_users(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let lower = s.to_ascii_lowercase();
    let mut i = 0;
    while i < b.len() {
        let mut matched = None;
        if i + 2 < b.len() && b[i].is_ascii_alphabetic() && b[i + 1] == b':' {
            for sep in ["\\\\", "\\", "/"] {
                let pat = format!("{sep}users{sep}");
                if lower[i + 2..].starts_with(&pat) {
                    let quote = if i > 0 && matches!(b[i - 1], b'"' | b'\'' | b'`') {
                        Some(b[i - 1])
                    } else {
                        None
                    };
                    let mut j = i + 2 + pat.len();
                    while j < b.len() {
                        let c = b[j];
                        if let Some(q) = quote {
                            if c == q || matches!(c, b'\\' | b'/' | b'\n' | b'\r') {
                                break;
                            }
                        } else if matches!(
                            c,
                            b'\\' | b'/' | b'"' | b'\'' | b' ' | b'\n' | b'\r' | b':'
                        ) {
                            break;
                        }
                        j += 1;
                    }
                    matched = Some(j);
                    break;
                }
            }
        }
        match matched {
            Some(j) => {
                out.push_str("<HOME>");
                i = j;
            }
            None => {
                let ch = s[i..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

fn byte_run(b: &[u8], from: usize, ok: impl Fn(u8) -> bool) -> usize {
    b[from.min(b.len())..]
        .iter()
        .take_while(|c| ok(**c))
        .count()
}

/// Scrub secret patterns and user home paths from redacted compiler stderr.
fn scrub_secrets(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let tok = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    while i < b.len() {
        let rest = &b[i..];
        if rest.starts_with(b"-----BEGIN ") {
            let s0 = i + 11;
            let r = byte_run(b, s0, |c| c.is_ascii_uppercase() || c == b' ');
            if b[s0..s0 + r].ends_with(b"PRIVATE KEY") && b[s0 + r..].starts_with(b"-----") {
                out.push_str("<REDACTED>");
                // Mask entire multiline PEM block through matching `-----END ... PRIVATE KEY-----` or EOF.
                let mut cur = s0 + r + 5;
                let mut end_pos = b.len();
                while cur + 9 <= b.len() {
                    if b[cur..].starts_with(b"-----END ") {
                        let e0 = cur + 9;
                        let er = byte_run(b, e0, |c| c.is_ascii_uppercase() || c == b' ');
                        if b[e0..e0 + er].ends_with(b"PRIVATE KEY")
                            && b[e0 + er..].starts_with(b"-----")
                        {
                            end_pos = e0 + er + 5;
                            break;
                        }
                    }
                    cur += 1;
                }
                i = end_pos;
                continue;
            }
        }
        if rest.starts_with(b"github_pat_") {
            let r = byte_run(b, i + 11, tok);
            out.push_str("<REDACTED>");
            i += 11 + r;
            continue;
        }
        if rest.starts_with(b"ghp_") {
            let r = byte_run(b, i + 4, tok);
            out.push_str("<REDACTED>");
            i += 4 + r;
            continue;
        }
        if rest.starts_with(b"sk-") {
            let r = byte_run(b, i + 3, tok);
            if r >= 16 {
                out.push_str("<REDACTED>");
                i += 3 + r;
                continue;
            }
        }
        if rest.starts_with(b"AKIA") {
            let r = byte_run(b, i + 4, |c| c.is_ascii_digit() || c.is_ascii_uppercase());
            if r >= 16 {
                out.push_str("<REDACTED>");
                i += 4 + r;
                continue;
            }
        }
        if rest.starts_with(b"AIza") {
            let r = byte_run(b, i + 4, tok);
            if r >= 20 {
                out.push_str("<REDACTED>");
                i += 4 + r;
                continue;
            }
        }
        if rest.starts_with(b"Bearer") {
            let ws = byte_run(b, i + 6, |c| c.is_ascii_whitespace());
            let non_ws = byte_run(b, i + 6 + ws, |c| !c.is_ascii_whitespace());
            if ws >= 1 && non_ws >= 16 {
                out.push_str("<REDACTED>");
                i += 6 + ws + non_ws;
                continue;
            }
        }
        if rest.starts_with(b"eyJ") {
            let a = byte_run(b, i + 3, tok);
            if a >= 1 && b.get(i + 3 + a) == Some(&b'.') {
                let c = byte_run(b, i + 4 + a, tok);
                if c >= 1 && b.get(i + 4 + a + c) == Some(&b'.') {
                    let sig = byte_run(b, i + 5 + a + c, tok);
                    out.push_str("<REDACTED>");
                    i += 5 + a + c + sig;
                    continue;
                }
            }
        }
        if rest.starts_with(b"/Users/") || rest.starts_with(b"/home/") {
            let plen = if rest.starts_with(b"/Users/") { 7 } else { 6 };
            let quote = if i > 0 && matches!(b[i - 1], b'"' | b'\'' | b'`') {
                Some(b[i - 1])
            } else {
                None
            };
            let mut j = i + plen;
            while j < b.len() {
                let c = b[j];
                if let Some(q) = quote {
                    if c == q || matches!(c, b'\\' | b'/' | b'\n' | b'\r') {
                        break;
                    }
                } else if matches!(
                    c,
                    b'\\'
                        | b'/'
                        | b'"'
                        | b'\''
                        | b' '
                        | b'\t'
                        | b'\n'
                        | b'\r'
                        | b':'
                        | b','
                        | b';'
                        | b')'
                        | b'>'
                ) {
                    break;
                }
                j += 1;
            }
            out.push_str("<HOME>");
            i = j;
            continue;
        }
        let mut lit_hit = None;
        for lit in [&b"auth.json"[..], b".codex", b".env", b"witness_hidden"] {
            if rest.starts_with(lit) {
                lit_hit = Some(lit.len());
                break;
            }
        }
        if let Some(len) = lit_hit {
            out.push_str("<REDACTED>");
            i += len;
            continue;
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Compiler stderr redaction: temp paths (raw and canonicalized) -> <TMP>, home paths -> <HOME>, secret patterns scrubbed, at most 40 lines.
pub fn redact(s: &str) -> String {
    let mut r = s.to_string();
    let mut tmp_roots: Vec<String> = Vec::new();
    let raw_tmp = std::env::temp_dir();
    if let Ok(canon) = std::fs::canonicalize(&raw_tmp) {
        tmp_roots.push(canon.to_string_lossy().into_owned());
        tmp_roots.push(normalize_abs_path(canon).to_string_lossy().into_owned());
    }
    if let Ok(abs_tmp) = abs_temp_dir() {
        tmp_roots.push(abs_tmp.to_string_lossy().into_owned());
    }
    tmp_roots.push(raw_tmp.to_string_lossy().into_owned());
    let mut tmp_forms: Vec<String> = tmp_roots
        .iter()
        .flat_map(|root| path_forms(root))
        .filter(|f| !f.is_empty() && f != "/" && f != "\\")
        .collect();
    tmp_forms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    tmp_forms.dedup();
    for f in &tmp_forms {
        r = replace_ci(&r, f, "<TMP>");
    }
    r = collapse_tmp(&r);
    let mut home_roots: Vec<String> = Vec::new();
    for var in ["USERPROFILE", "HOME"] {
        if let Some(home) = std::env::var_os(var) {
            let hp = PathBuf::from(&home);
            if let Ok(canon) = std::fs::canonicalize(&hp) {
                home_roots.push(canon.to_string_lossy().into_owned());
                home_roots.push(normalize_abs_path(canon).to_string_lossy().into_owned());
            }
            home_roots.push(hp.to_string_lossy().into_owned());
        }
    }
    let mut home_forms: Vec<String> = home_roots
        .iter()
        .flat_map(|root| path_forms(root))
        .filter(|f| !f.is_empty() && f != "/" && f != "\\")
        .collect();
    home_forms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    home_forms.dedup();
    for f in &home_forms {
        r = replace_ci(&r, f, "<HOME>");
    }
    r = scrub_users(&r);
    r = scrub_secrets(&r);
    let lines: Vec<&str> = r.lines().collect();
    if lines.len() > MAX_STDERR_LINES {
        let keep = MAX_STDERR_LINES - 1;
        let mut out = lines[..keep].join("\n");
        out.push_str(&format!("\n... ({} more lines)", lines.len() - keep));
        out
    } else {
        lines.join("\n")
    }
}
// END_BLOCK_REDACT
