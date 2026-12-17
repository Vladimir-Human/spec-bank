// START_MODULE_CONTRACT
// Module: M-FSX
// Purpose: Windows-safe filesystem primitives for SpecBank state: NTFS reparse-point rejection,
//   strict host-only filename validation, crash-safe atomic write with Windows AV/indexer retry,
//   and persistent 0-byte `.lock` sidecar combining std File::try_lock with an in-process mutex.
// Scope: All state filesystem writes, directory checks, and per-pilot exclusive locking.
// Depends: M-ERROR, M-PILOT
// Links: R-SEC-FS.no-reparse, R-SEC-FS.host-names, R-SEC-FS.atomic-write, R-SEC-FS.try-lock
// Keywords: reparse, junction, symlink, FILE_ATTRIBUTE_REPARSE_POINT, atomic_write, try_lock, ADS
// END_MODULE_CONTRACT
// START_MODULE_MAP
// check_no_reparse                  rejects any existing path component with Windows reparse attribute 0x400 (or symlink)
// ensure_dir_no_reparse             verifies no reparse points, creates dir tree, re-verifies final dir
// validate_user_path                rejects empty, NUL, UNC, and Win32 device/verbatim path prefixes
// check_handle_regular_single_link  Win32 GetFileInformationByHandle open-handle non-reparse, regular, nNumberOfLinks==1, size<=cap
// read_file_bounded                 reparse-checked, open-handle verified bounded file reader
// valid_name                        strict host-generated filename validator (no ADS, trailing dot/space, device names)
// is_valid_sha256_hex               validates 64-char lowercase hex SHA-256 string
// atomic_write                      create_new tmp in same dir + write_all + sync_all + drop + rename (retry OS 5/32)
// StateLock / lock_pilot            exclusive per-pilot lock (v1 frozen PilotId API)
// KeyLock / lock_key / lock_key_existing / PilotLockRef exclusive per-key lock sharing lock registry & .lock sidecar
// try_random_u64 / try_random_hex64 / random_u64 / random_hex64 / os_random_bytes OS CSPRNG randomness (BCryptGenRandom / /dev/urandom)
// utc_now_rfc3339                   zero-dep ISO-8601 UTC timestamp formatter
// END_MODULE_MAP

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::{Mutex, OnceLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::custom::PilotKey;
use crate::error::{ErrCode, SbError, SbResult};
use crate::pilot::PilotId;

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;

#[cfg(windows)]
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
#[cfg(windows)]
const FILE_ATTRIBUTE_DEVICE: u32 = 0x0040;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const FILE_TYPE_DISK: u32 = 0x0001;

#[cfg(windows)]
#[repr(C)]
struct Win32FileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[cfg(windows)]
#[repr(C)]
struct ByHandleFileInformation {
    dw_file_attributes: u32,
    ft_creation_time: Win32FileTime,
    ft_last_access_time: Win32FileTime,
    ft_last_write_time: Win32FileTime,
    dw_volume_serial_number: u32,
    n_file_size_high: u32,
    n_file_size_low: u32,
    n_number_of_links: u32,
    n_file_index_high: u32,
    n_file_index_low: u32,
}

#[cfg(windows)]
const _: () = assert!(std::mem::size_of::<ByHandleFileInformation>() == 52);

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandle(
        h_file: *mut std::ffi::c_void,
        lp_file_information: *mut ByHandleFileInformation,
    ) -> i32;
    fn GetFileType(h_file: *mut std::ffi::c_void) -> u32;
}

#[cfg(windows)]
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[cfg(windows)]
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut std::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

static IN_PROCESS_LOCKS: OnceLock<Mutex<HashMap<PathBuf, ThreadId>>> = OnceLock::new();

fn lock_registry() -> &'static Mutex<HashMap<PathBuf, ThreadId>> {
    IN_PROCESS_LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns true iff the current thread currently holds an in-process `StateLock`
/// for `canonical_lock_path` (used by `Bank::load` to run recovery cleanly under a
/// caller-held lock without returning a false `ErrLocked`).
pub fn is_locked_by_current_thread(canonical_lock_path: &Path) -> bool {
    lock_registry()
        .lock()
        .ok()
        .is_some_and(|reg| reg.get(canonical_lock_path) == Some(&thread::current().id()))
}

// START_BLOCK_RANDOM_AND_TIME
/// Fills `buf` with cryptographically secure random bytes from the host OS CSPRNG
/// (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix). Fails closed on error.
pub fn os_random_bytes(buf: &mut [u8]) -> SbResult<()> {
    if buf.is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            let status = unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status != 0 {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!(
                        "BCryptGenRandom failed with NTSTATUS 0x{:08x}",
                        status as u32
                    ),
                ));
            }
        }
        Ok(())
    }
    #[cfg(unix)]
    {
        let mut f = File::open("/dev/urandom").map_err(|e| {
            SbError::new(ErrCode::ErrIo, format!("failed opening /dev/urandom: {e}"))
        })?;
        f.read_exact(buf).map_err(|e| {
            SbError::new(ErrCode::ErrIo, format!("failed reading /dev/urandom: {e}"))
        })?;
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        Err(SbError::new(
            ErrCode::ErrIo,
            "OS CSPRNG unsupported on this platform",
        ))
    }
}

/// Fallible cryptographically random u64 drawn from `os_random_bytes`.
pub fn try_random_u64() -> SbResult<u64> {
    let mut raw = [0u8; 8];
    os_random_bytes(&mut raw)?;
    Ok(u64::from_le_bytes(raw))
}

/// Fallible 32 cryptographically random bytes encoded as 64 lowercase hex characters (`os_random_bytes`).
pub fn try_random_hex64() -> SbResult<String> {
    let mut raw = [0u8; 32];
    os_random_bytes(&mut raw)?;
    Ok(crate::abi::hex(&raw))
}

/// Cryptographically random u64 drawn from `os_random_bytes` (fails closed if OS CSPRNG fails).
pub fn random_u64() -> u64 {
    try_random_u64().expect("OS CSPRNG unavailable for random_u64")
}

/// 32 cryptographically random bytes encoded as 64 lowercase hex characters (`os_random_bytes`).
pub fn random_hex64() -> String {
    try_random_hex64().expect("OS CSPRNG unavailable for random_hex64")
}

/// Zero-dependency RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_utc(secs)
}

/// Format unix epoch seconds as `YYYY-MM-DDTHH:MM:SSZ` (civil-from-days algorithm).
pub fn format_unix_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, m, d, hour, min, sec
    )
}
// END_BLOCK_RANDOM_AND_TIME

// START_BLOCK_NAME_VALIDATION
/// Strict host-generated filename validator (SPEC.md §3.4, R-SEC-FS.host-names).
/// Rejects empty, >128 bytes, path separators, ADS (`:`), trailing `.` or `' '`, leading `.`,
/// `..`, non-ASCII / control / whitespace characters, and Windows reserved device names
/// (CON, PRN, AUX, NUL, COM1-9, LPT1-9, CONIN$, CONOUT$) case-insensitively on the stem.
pub fn valid_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    if s.starts_with('.') || s.ends_with('.') || s.ends_with(' ') || s.contains("..") {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return false;
    }
    // Windows reserved device names apply to the base stem before the first dot.
    let stem = s.split('.').next().unwrap_or("");
    if stem.is_empty() {
        return false;
    }
    let upper = stem.to_ascii_uppercase();
    !matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
// END_BLOCK_NAME_VALIDATION

// START_BLOCK_REPARSE_CHECK
/// Lexically collapses `.` and `..` components matching Win32 path normalization,
/// producing a clean absolute path with zero `ParentDir` components.
pub fn lexical_normalize(path: &Path) -> SbResult<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut out = PathBuf::new();
    let mut normal_depth: usize = 0;
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if normal_depth > 0 {
                    out.pop();
                    normal_depth -= 1;
                }
            }
            Component::Normal(seg) => {
                out.push(seg);
                normal_depth += 1;
            }
        }
    }
    Ok(out)
}

// START_CONTRACT: check_no_reparse
// Purpose: Inspect EVERY existing component along BOTH the raw path (never breaking past
//   subsequent `..` components) AND its lexically-normalized form (matching Win32 collapse of
//   `nonexistent\..\junction`), rejecting any component with Windows
//   FILE_ATTRIBUTE_REPARSE_POINT (0x400) or symlink file type.
// Inputs: path - target directory or file path (may not yet exist at leaf).
// Outputs: Ok(()) if no existing prefix is a reparse point; Err(ErrReparsePoint) otherwise.
// Side effects: Read-only symlink_metadata syscalls.
// END_CONTRACT
pub fn check_no_reparse(path: &Path) -> SbResult<()> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    // Pass 1: Walk raw components WITHOUT breaking early before any ParentDir (`..`),
    // catching both `<dir>\junction\..\real` and `<dir>\nonexistent\..\junction`.
    let mut cur = PathBuf::new();
    let mut has_normal_raw = false;
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => {
                cur.push(p.as_os_str());
            }
            Component::RootDir => {
                cur.push(comp.as_os_str());
                let _ = check_single_component(&cur, true)?;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
            }
            Component::Normal(seg) => {
                has_normal_raw = true;
                cur.push(seg);
                // Do NOT break on NotFound here because a later `..` could pop this nonexistent
                // segment and re-enter an existing junction (Red-Team Break #1).
                let _ = check_single_component(&cur, false)?;
            }
        }
    }
    if !has_normal_raw {
        let _ = check_single_component(&abs, true)?;
    }

    // Pass 2: Walk the lexically-normalized path (zero `..` components) so every prefix Win32
    // would actually traverse is strictly checked.
    let norm = lexical_normalize(&abs)?;
    let mut ncur = PathBuf::new();
    for comp in norm.components() {
        match comp {
            Component::Prefix(p) => ncur.push(p.as_os_str()),
            Component::RootDir => {
                ncur.push(comp.as_os_str());
                let _ = check_single_component(&ncur, true)?;
            }
            Component::CurDir | Component::ParentDir => {}
            Component::Normal(seg) => {
                ncur.push(seg);
                if !check_single_component(&ncur, false)? {
                    // Safe to stop here because `norm` contains zero ParentDir segments.
                    break;
                }
            }
        }
    }

    Ok(())
}

/// Returns true iff `(path, link_target)` is one of macOS's three depth-1 OS firm links:
/// `/var -> private/var`, `/tmp -> private/tmp`, or `/etc -> private/etc` (never below depth 1).
pub fn is_macos_allowed_root_symlink(path: &Path, link_target: &Path) -> bool {
    let mut comps = path.components();
    if !matches!(comps.next(), Some(Component::RootDir)) {
        return false;
    }
    let Some(Component::Normal(seg)) = comps.next() else {
        return false;
    };
    if comps.next().is_some() {
        return false;
    }
    let Some(seg_str) = seg.to_str() else {
        return false;
    };
    let Some(target_str) = link_target.to_str() else {
        return false;
    };
    match seg_str {
        "var" => target_str == "private/var" || target_str == "/private/var",
        "tmp" => target_str == "private/tmp" || target_str == "/private/tmp",
        "etc" => target_str == "private/etc" || target_str == "/private/etc",
        _ => false,
    }
}

/// Returns Ok(true) if component exists and is NOT a reparse point,
/// Ok(false) if NotFound, Err(ErrReparsePoint) if reparse/symlink.
fn check_single_component(p: &Path, is_root: bool) -> SbResult<bool> {
    match fs::symlink_metadata(p) {
        Ok(meta) => {
            #[cfg(windows)]
            {
                let attrs = meta.file_attributes();
                if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(SbError::new(
                        ErrCode::ErrReparsePoint,
                        format!("reparse point (0x{:x}) rejected at {}", attrs, p.display()),
                    ));
                }
            }
            if meta.file_type().is_symlink() {
                #[cfg(target_os = "macos")]
                if let Ok(target) = fs::read_link(p)
                    && is_macos_allowed_root_symlink(p, &target)
                {
                    return Ok(true);
                }
                return Err(SbError::new(
                    ErrCode::ErrReparsePoint,
                    format!("symlink rejected at {}", p.display()),
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) if is_root => Ok(true),
        Err(e) => Err(SbError::new(
            ErrCode::ErrIo,
            format!("symlink_metadata failed at {}: {}", p.display(), e),
        )),
    }
}

/// Ensures `dir` exists while guaranteeing zero reparse points before and after creation.
pub fn ensure_dir_no_reparse(dir: &Path) -> SbResult<()> {
    check_no_reparse(dir)?;
    fs::create_dir_all(dir)?;
    check_no_reparse(dir)?;
    Ok(())
}

/// Canonicalizes `dir` only AFTER verifying that no component is a reparse point.
pub fn canonicalize_no_reparse(dir: &Path) -> SbResult<PathBuf> {
    check_no_reparse(dir)?;
    let canon = fs::canonicalize(dir)?;
    check_no_reparse(&canon)?;
    Ok(canon)
}

/// Validates a raw user-supplied local path: rejects empty paths, embedded NUL bytes,
/// UNC shares (`\\server\...`, `//server/...`), and Win32 device/verbatim prefixes
/// (`\\?\`, `\\.\`, `//?/`, `//./`) (SPEC-V2.md §2.1, §2.2).
pub fn validate_user_path(path: &Path) -> SbResult<()> {
    validate_path_inner(path, false)
}

/// Like `validate_user_path`, but permits already-canonicalized Rust `Prefix::VerbatimDisk`
/// (`\\?\C:\...`) paths produced by `fs::canonicalize` while still rejecting empty, NUL, UNC,
/// `\\.\`, and non-disk verbatim prefixes.
pub fn validate_path_allow_verbatim_disk(path: &Path) -> SbResult<()> {
    validate_path_inner(path, true)
}

fn validate_path_inner(path: &Path, allow_verbatim_disk: bool) -> SbResult<()> {
    let raw = path.as_os_str();
    if raw.is_empty() {
        return Err(SbError::new(ErrCode::ErrUsage, "path must not be empty"));
    }
    if raw.as_encoded_bytes().contains(&0) {
        return Err(SbError::new(
            ErrCode::ErrUsage,
            "path must not contain embedded NUL bytes",
        ));
    }
    if let Some(s) = raw.to_str()
        && (s.starts_with(r"\\") || s.starts_with("//"))
    {
        let is_verbatim_disk = allow_verbatim_disk
            && s.len() >= 6
            && s.starts_with(r"\\?\")
            && s.as_bytes()[4].is_ascii_alphabetic()
            && s.as_bytes()[5] == b':';
        if !is_verbatim_disk {
            return Err(SbError::new(
                ErrCode::ErrUsage,
                "UNC and Win32 device/verbatim paths are rejected",
            ));
        }
    }
    for comp in path.components() {
        if let Component::Prefix(p) = comp {
            match p.kind() {
                Prefix::Disk(_) => {}
                Prefix::VerbatimDisk(_) if allow_verbatim_disk => {}
                Prefix::UNC(_, _)
                | Prefix::VerbatimUNC(_, _)
                | Prefix::DeviceNS(_)
                | Prefix::Verbatim(_)
                | Prefix::VerbatimDisk(_) => {
                    return Err(SbError::new(
                        ErrCode::ErrUsage,
                        "UNC and Win32 device/verbatim path prefixes are rejected",
                    ));
                }
            }
        }
    }
    Ok(())
}

// START_CONTRACT: check_handle_regular_single_link
// Purpose: Verify an ALREADY-OPEN `File` handle via Win32 `GetFileInformationByHandle`
//   (52 B `BY_HANDLE_FILE_INFORMATION`) checking `!= 0`, disk file type,
//   `(dwFileAttributes & (0x0400 | 0x0010)) == 0`, `nNumberOfLinks == 1` (blocking hard-link
//   escape), and 64-bit size `<= max_bytes` (SPEC-V2.md §3.2, Tightening #4).
// Inputs: file (open File handle), max_bytes (size ceiling).
// Outputs: Ok(verified_size_bytes) or fail-closed SbError.
// Side effects: Read-only Win32 handle query.
// END_CONTRACT
pub fn check_handle_regular_single_link(file: &File, max_bytes: u64) -> SbResult<u64> {
    check_handle_inner(file, max_bytes, true)
}

/// Like `check_handle_regular_single_link` without the `nNumberOfLinks == 1` requirement
/// (used for bounded read-only reads of repo/state files).
pub fn check_handle_regular(file: &File, max_bytes: u64) -> SbResult<u64> {
    check_handle_inner(file, max_bytes, false)
}

fn check_handle_inner(file: &File, max_bytes: u64, require_single_link: bool) -> SbResult<u64> {
    #[cfg(windows)]
    {
        let handle = file.as_raw_handle();
        let ftype = unsafe { GetFileType(handle) };
        if ftype != FILE_TYPE_DISK {
            return Err(SbError::new(
                ErrCode::ErrReparsePoint,
                format!("open handle is not a disk file (type=0x{:x})", ftype),
            ));
        }
        let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
        let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
        if ok == 0 {
            return Err(SbError::new(
                ErrCode::ErrIo,
                "GetFileInformationByHandle failed on open file handle",
            ));
        }
        let info = unsafe { info.assume_init() };
        if (info.dw_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(SbError::new(
                ErrCode::ErrReparsePoint,
                format!(
                    "open handle has FILE_ATTRIBUTE_REPARSE_POINT (0x{:x})",
                    info.dw_file_attributes
                ),
            ));
        }
        if (info.dw_file_attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE)) != 0 {
            return Err(SbError::new(
                ErrCode::ErrIo,
                format!(
                    "open handle is not a regular file (attrs=0x{:x})",
                    info.dw_file_attributes
                ),
            ));
        }
        if require_single_link && info.n_number_of_links != 1 {
            return Err(SbError::new(
                ErrCode::ErrReparsePoint,
                format!(
                    "hard-linked or unlinked file rejected (nNumberOfLinks={})",
                    info.n_number_of_links
                ),
            ));
        }
        let size = ((info.n_file_size_high as u64) << 32) | (info.n_file_size_low as u64);
        if size > max_bytes {
            return Err(SbError::new(
                ErrCode::ErrSourceTooLarge,
                format!("open file size {} exceeds limit {}", size, max_bytes),
            ));
        }
        Ok(size)
    }
    #[cfg(not(windows))]
    {
        let meta = file.metadata()?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(SbError::new(
                ErrCode::ErrReparsePoint,
                "open handle is not a regular file",
            ));
        }
        #[cfg(unix)]
        if require_single_link {
            use std::os::unix::fs::MetadataExt as UnixMetaExt;
            if meta.nlink() != 1 {
                return Err(SbError::new(
                    ErrCode::ErrReparsePoint,
                    format!(
                        "hard-linked or unlinked file rejected (nlink={})",
                        meta.nlink()
                    ),
                ));
            }
        }
        let size = meta.len();
        if size > max_bytes {
            return Err(SbError::new(
                ErrCode::ErrSourceTooLarge,
                format!("open file size {} exceeds limit {}", size, max_bytes),
            ));
        }
        Ok(size)
    }
}

#[cfg(unix)]
fn unix_nofollow_flag() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv64",
            target_arch = "s390x"
        )
    ))]
    {
        0o400_000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn unix_nofollow_nonblock_flags() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv64",
            target_arch = "s390x"
        )
    ))]
    {
        0o400_000 | 0o4_000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000 | 0o4_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0100 | 0x0004
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn is_eloop(err: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(40)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        err.raw_os_error() == Some(62)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        let _ = err;
        false
    }
}

/// Opens an existing file read-only on Unix with `O_NOFOLLOW | O_NONBLOCK` so a symlink swap
/// fails with `ELOOP` and a FIFO cannot block `open()`.
#[cfg(unix)]
pub(crate) fn open_readonly_nofollow_nonblock(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = OpenOptions::new();
    opts.read(true);
    let flags = unix_nofollow_nonblock_flags();
    if flags != 0 {
        opts.custom_flags(flags);
    }
    opts.open(path)
}

fn open_readonly_safe(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        open_readonly_nofollow_nonblock(path)
    }
    #[cfg(not(unix))]
    {
        File::open(path)
    }
}

/// Opens a file for append (`create(true).append(true)`), creating new Unix files with `0o600`
/// and refusing symlink swaps via `O_NOFOLLOW` (`ELOOP` -> `ErrReparsePoint`).
pub(crate) fn open_append_safe(path: &Path) -> SbResult<File> {
    check_no_reparse(path)?;
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        let nf = unix_nofollow_flag();
        if nf != 0 {
            opts.custom_flags(nf);
        }
    }
    opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if is_eloop(&e) {
            return SbError::new(
                ErrCode::ErrReparsePoint,
                format!("symlink rejected on append at {}", path.display()),
            );
        }
        SbError::from(e)
    })
}

/// Reads a regular file safely with reparse protection, open-handle attribute & size check,
/// and bounded `.take(max_bytes + 1)` EOF enforcement.
pub fn read_file_bounded(path: &Path, max_bytes: u64) -> SbResult<Vec<u8>> {
    check_no_reparse(path)?;
    let file = open_readonly_safe(path).map_err(|e| {
        #[cfg(unix)]
        if is_eloop(&e) {
            return SbError::new(
                ErrCode::ErrReparsePoint,
                format!("symlink rejected on open at {}", path.display()),
            );
        }
        SbError::from(e)
    })?;
    let size = check_handle_regular(&file, max_bytes)?;
    let cap_alloc = (size as usize).min(max_bytes as usize).min(4 * 1024 * 1024);
    let mut buf = Vec::with_capacity(cap_alloc);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            format!("file {} grew past limit {}", path.display(), max_bytes),
        ));
    }
    Ok(buf)
}

/// Like `read_file_bounded`, returning `Ok(None)` if the file does not exist.
pub fn read_file_bounded_opt(path: &Path, max_bytes: u64) -> SbResult<Option<Vec<u8>>> {
    check_no_reparse(path)?;
    let file = match open_readonly_safe(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            #[cfg(unix)]
            if is_eloop(&e) {
                return Err(SbError::new(
                    ErrCode::ErrReparsePoint,
                    format!("symlink rejected on open at {}", path.display()),
                ));
            }
            return Err(SbError::from(e));
        }
    };
    let size = check_handle_regular(&file, max_bytes)?;
    let cap_alloc = (size as usize).min(max_bytes as usize).min(4 * 1024 * 1024);
    let mut buf = Vec::with_capacity(cap_alloc);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            format!("file {} grew past limit {}", path.display(), max_bytes),
        ));
    }
    Ok(Some(buf))
}
// END_BLOCK_REPARSE_CHECK

// START_BLOCK_ATOMIC_WRITE
// START_CONTRACT: atomic_write
// Purpose: Crash-safe atomic file replacement per SPEC.md §3.4 (R-SEC-FS.atomic-write).
// Inputs: path (target file path; parent must exist or will be checked), bytes.
// Outputs: Ok(()) after temp file create_new + write_all + sync_all + drop + rename.
// Side effects: Creates `<target>.<pid>.<rand>.tmp` in same directory, syncs, renames over target
//   (retrying up to 5x with 10..=160 ms exponential backoff ONLY on Windows OS error 5 or 32).
//   On failure, removes temp file and leaves previous target intact.
// END_CONTRACT
#[cfg(unix)]
fn existing_target_unix_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Some(meta.permissions().mode() & 0o777),
        _ => None,
    }
}

#[cfg(unix)]
fn sync_dir_unix(dir: &Path) -> std::io::Result<()> {
    let target = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let d = File::open(target)?;
    d.sync_all()
}

fn open_new_tmp_file(tmp_path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(tmp_path)
}

fn paths_equivalent(a: &Path, b: &Path) -> bool {
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        a == b
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        if a == b {
            return true;
        }
        let sa_raw = a.to_string_lossy();
        let sb_raw = b.to_string_lossy();
        let sa: &str = sa_raw.as_ref();
        let sb: &str = sb_raw.as_ref();
        #[cfg(windows)]
        let sa = sa.strip_prefix(r"\\?\").unwrap_or(sa);
        #[cfg(windows)]
        let sb = sb.strip_prefix(r"\\?\").unwrap_or(sb);
        sa.eq_ignore_ascii_case(sb) || sa.to_lowercase() == sb.to_lowercase()
    }
}

/// Internal helper: writes, syncs, drops, and renames a temp file already created via `create_new(true)`.
/// Removes `tmp_path` ONLY on pre-rename error (never called unless this call created `tmp_path`).
fn write_sync_and_rename_created(
    path: &Path,
    tmp_path: &Path,
    mut file: File,
    bytes: &[u8],
) -> SbResult<()> {
    #[cfg(unix)]
    let preserve_mode = existing_target_unix_mode(path);

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        #[cfg(unix)]
        if let Some(mode) = preserve_mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(tmp_path);
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!("atomic_write temp failed for {}: {}", path.display(), e),
        ));
    }

    // Rename with up to 5 retries (10, 20, 40, 80, 160 ms) ONLY on OS error 5 or 32.
    let mut last_err: Option<std::io::Error> = None;
    for attempt in 0..=5u32 {
        match fs::rename(tmp_path, path) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    let dst_parent = path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    sync_dir_unix(dst_parent).map_err(|e| {
                        SbError::new(
                            ErrCode::ErrIo,
                            format!(
                                "atomic_write post-rename dir sync failed for {}: {}",
                                dst_parent.display(),
                                e
                            ),
                        )
                    })?;
                    let src_parent = tmp_path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    let same_parent =
                        match (lexical_normalize(dst_parent), lexical_normalize(src_parent)) {
                            (Ok(a), Ok(b)) => a == b,
                            _ => src_parent == dst_parent,
                        };
                    if !same_parent {
                        sync_dir_unix(src_parent).map_err(|e| {
                            SbError::new(
                                ErrCode::ErrIo,
                                format!(
                                    "atomic_write post-rename source dir sync failed for {}: {}",
                                    src_parent.display(),
                                    e
                                ),
                            )
                        })?;
                    }
                }
                return Ok(());
            }
            Err(e) => {
                #[cfg(windows)]
                let retryable = matches!(e.raw_os_error(), Some(5) | Some(32));
                #[cfg(not(windows))]
                let retryable = false;
                if retryable && attempt < 5 {
                    let backoff_ms = 10u64 << attempt; // 10, 20, 40, 80, 160
                    thread::sleep(Duration::from_millis(backoff_ms));
                    last_err = Some(e);
                    continue;
                }
                last_err = Some(e);
                break;
            }
        }
    }

    let _ = fs::remove_file(tmp_path);
    Err(SbError::new(
        ErrCode::ErrIo,
        format!(
            "atomic_write rename failed for {}: {}",
            path.display(),
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ),
    ))
}

/// Writes `bytes` via an explicit `tmp_path` (`create_new` + `write_all` + `sync_all` + `drop`
/// + retry-on-5/32 rename). Enforces `valid_name`, distinctness from `path`, and `check_no_reparse`
///   on BOTH `path` and `tmp_path`, and never deletes `tmp_path` if `create_new(true)` itself fails.
pub fn atomic_write_via_tmp(path: &Path, tmp_path: &Path, bytes: &[u8]) -> SbResult<()> {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SbError::new(ErrCode::ErrBadName, "missing or non-UTF-8 file name"))?;
    if !valid_name(fname) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid host file name: {}", fname),
        ));
    }
    let tmp_fname = tmp_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SbError::new(ErrCode::ErrBadName, "missing or non-UTF-8 tmp file name"))?;
    if !valid_name(tmp_fname) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid host tmp file name: {}", tmp_fname),
        ));
    }
    let norm_path = lexical_normalize(path)?;
    let norm_tmp = lexical_normalize(tmp_path)?;
    if paths_equivalent(&norm_path, &norm_tmp) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!(
                "atomic_write_via_tmp tmp_path must differ from target path: {}",
                path.display()
            ),
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| SbError::new(ErrCode::ErrIo, "atomic_write path has no parent dir"))?;
    if !parent.as_os_str().is_empty() {
        ensure_dir_no_reparse(parent)?;
    }
    check_no_reparse(path)?;
    check_no_reparse(tmp_path)?;

    let dst_parent_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let tmp_parent_dir = tmp_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if tmp_parent_dir.exists() {
        let canon_dst_parent = canonicalize_no_reparse(dst_parent_dir)?;
        let canon_tmp_parent = canonicalize_no_reparse(tmp_parent_dir)?;
        if paths_equivalent(
            &canon_dst_parent.join(fname),
            &canon_tmp_parent.join(tmp_fname),
        ) {
            return Err(SbError::new(
                ErrCode::ErrBadName,
                format!(
                    "atomic_write_via_tmp tmp_path resolves to target path: {}",
                    path.display()
                ),
            ));
        }
    }

    let file = open_new_tmp_file(tmp_path).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!(
                "atomic_write create_new failed for {}: {}",
                path.display(),
                e
            ),
        )
    })?;
    write_sync_and_rename_created(path, tmp_path, file, bytes)
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> SbResult<()> {
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SbError::new(ErrCode::ErrBadName, "missing or non-UTF-8 file name"))?;
    if !valid_name(fname) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid host file name: {}", fname),
        ));
    }

    let parent = path
        .parent()
        .ok_or_else(|| SbError::new(ErrCode::ErrIo, "atomic_write path has no parent dir"))?;
    if !parent.as_os_str().is_empty() {
        ensure_dir_no_reparse(parent)?;
    }
    check_no_reparse(path)?;

    let pid = std::process::id();
    for attempt in 0..8u32 {
        let rnd = try_random_u64()?;
        let tmp_name = format!("{}.{}.{:016x}.tmp", fname, pid, rnd);
        let tmp_path = parent.join(tmp_name);
        match open_new_tmp_file(&tmp_path) {
            Ok(file) => return write_sync_and_rename_created(path, &tmp_path, file, bytes),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 7 => {
                // Collision on random temp name: retry with fresh name without removing existing file.
                continue;
            }
            Err(e) => {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!(
                        "atomic_write create_new failed for {}: {}",
                        path.display(),
                        e
                    ),
                ));
            }
        }
    }

    Err(SbError::new(
        ErrCode::ErrIo,
        format!(
            "atomic_write failed to allocate unique temp file for {}",
            path.display()
        ),
    ))
}
// END_BLOCK_ATOMIC_WRITE

// START_BLOCK_PILOT_LOCK
/// Validates that a `PilotKey` round-trips cleanly through `PilotKey::from_wire_name`
/// (rejecting uppercase/malformed custom slugs or `Custom` variants shadowing built-ins).
pub(crate) fn validate_pilot_key(key: &PilotKey) -> SbResult<()> {
    match PilotKey::from_wire_name(key.name()) {
        Ok(parsed) if &parsed == key => Ok(()),
        _ => Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid or shadowing pilot key: {:?}", key),
        )),
    }
}

/// Shared trait for both frozen v1 `StateLock` (`PilotId`) and v2 `KeyLock` (`PilotKey`).
pub trait PilotLockRef {
    fn pilot_name(&self) -> &str;
    fn pilot_dir(&self) -> &Path;
    fn lock_path(&self) -> &Path;
    fn ledger_mutex(&self) -> &Mutex<()>;
}

/// Exclusive per-pilot lock backed by an in-process registry AND a persistent 0-byte
/// `state/<pilot>/.lock` OS lock (`File::try_lock`). Never deletes `.lock` on drop.
/// `!Send + !Sync` to match thread-affine `IN_PROCESS_LOCKS` ownership and prevent
/// concurrent ledger append races through a shared `&StateLock`.
pub struct StateLock {
    file: Option<File>,
    canonical_lock_path: PathBuf,
    canonical_pilot_dir: PathBuf,
    pilot: PilotId,
    ledger_mu: Mutex<()>,
    _not_send_sync: PhantomData<*const ()>,
}

impl StateLock {
    pub fn pilot(&self) -> PilotId {
        self.pilot
    }

    pub fn pilot_dir(&self) -> &Path {
        &self.canonical_pilot_dir
    }

    pub fn lock_path(&self) -> &Path {
        &self.canonical_lock_path
    }

    pub(crate) fn ledger_mutex(&self) -> &Mutex<()> {
        &self.ledger_mu
    }
}

impl PilotLockRef for StateLock {
    fn pilot_name(&self) -> &str {
        self.pilot.name()
    }

    fn pilot_dir(&self) -> &Path {
        &self.canonical_pilot_dir
    }

    fn lock_path(&self) -> &Path {
        &self.canonical_lock_path
    }

    fn ledger_mutex(&self) -> &Mutex<()> {
        &self.ledger_mu
    }
}

impl Drop for StateLock {
    fn drop(&mut self) {
        release_lock_raw(self.file.take(), &self.canonical_lock_path);
    }
}

/// Exclusive per-key lock for any `PilotKey` (built-in or custom), sharing the exact same
/// in-process lock registry and persistent 0-byte `state/<key>/.lock` OS lock as `StateLock`.
/// `!Send + !Sync` to match thread-affine `IN_PROCESS_LOCKS` ownership.
pub struct KeyLock {
    file: Option<File>,
    canonical_lock_path: PathBuf,
    canonical_pilot_dir: PathBuf,
    key: PilotKey,
    ledger_mu: Mutex<()>,
    _not_send_sync: PhantomData<*const ()>,
}

impl KeyLock {
    pub fn key(&self) -> &PilotKey {
        &self.key
    }

    pub fn pilot_dir(&self) -> &Path {
        &self.canonical_pilot_dir
    }

    pub fn lock_path(&self) -> &Path {
        &self.canonical_lock_path
    }
}

impl PilotLockRef for KeyLock {
    fn pilot_name(&self) -> &str {
        self.key.name()
    }

    fn pilot_dir(&self) -> &Path {
        &self.canonical_pilot_dir
    }

    fn lock_path(&self) -> &Path {
        &self.canonical_lock_path
    }

    fn ledger_mutex(&self) -> &Mutex<()> {
        &self.ledger_mu
    }
}

impl Drop for KeyLock {
    fn drop(&mut self) {
        release_lock_raw(self.file.take(), &self.canonical_lock_path);
    }
}

fn release_lock_raw(file: Option<File>, canonical_lock_path: &Path) {
    // Release OS lock and close handle BEFORE removing from in-process set so no waiter
    // can race into File::try_lock while this handle is still open.
    if let Some(f) = file {
        let _ = f.unlock();
        drop(f);
    }
    if let Ok(mut reg) = lock_registry().lock() {
        reg.remove(canonical_lock_path);
    }
}

fn acquire_lock_raw(
    state_dir: &Path,
    pname: &str,
    create_dir: bool,
) -> SbResult<(File, PathBuf, PathBuf)> {
    if !valid_name(pname) {
        return Err(SbError::new(
            ErrCode::ErrBadName,
            format!("invalid pilot name: {}", pname),
        ));
    }

    let pilot_dir = state_dir.join(pname);
    if create_dir {
        ensure_dir_no_reparse(&pilot_dir)?;
    } else {
        check_no_reparse(state_dir)?;
        check_no_reparse(&pilot_dir)?;
        if !pilot_dir.exists() || !pilot_dir.is_dir() {
            return Err(SbError::new(
                ErrCode::ErrStateMissing,
                format!("pilot {} is not initialized (missing state dir)", pname),
            ));
        }
    }
    let canonical_pilot_dir = canonicalize_no_reparse(&pilot_dir)?;
    let lock_path = canonical_pilot_dir.join(".lock");
    check_no_reparse(&lock_path)?;

    // 1. In-process mutual exclusion first (deterministic ErrLocked across threads).
    {
        let mut reg = lock_registry()
            .lock()
            .map_err(|_| SbError::new(ErrCode::ErrIo, "in-process lock registry poisoned"))?;
        if reg.contains_key(&lock_path) {
            return Err(SbError::new(
                ErrCode::ErrLocked,
                format!(
                    "pilot lock already held in-process: {}",
                    lock_path.display()
                ),
            ));
        }
        reg.insert(lock_path.clone(), thread::current().id());
    }

    // Helper closure so any error before returning cleans up the registry entry.
    let acquire = (|| -> SbResult<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        check_no_reparse(&lock_path)?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(fs::TryLockError::WouldBlock) => Err(SbError::new(
                ErrCode::ErrLocked,
                format!(
                    "pilot lock held by another process: {}",
                    lock_path.display()
                ),
            )),
            Err(fs::TryLockError::Error(e)) => Err(SbError::new(
                ErrCode::ErrIo,
                format!("try_lock failed on {}: {}", lock_path.display(), e),
            )),
        }
    })();

    match acquire {
        Ok(file) => Ok((file, lock_path, canonical_pilot_dir)),
        Err(e) => {
            if let Ok(mut reg) = lock_registry().lock() {
                reg.remove(&lock_path);
            }
            Err(e)
        }
    }
}

/// Acquires the exclusive non-blocking lock for `state_dir/<pilot>/.lock` (SPEC.md §0 D10, §8).
/// Returns `ErrLocked` (exit 5) if already held in-process or by another process.
pub fn lock_pilot(state_dir: &Path, pilot: PilotId) -> SbResult<StateLock> {
    let (file, canonical_lock_path, canonical_pilot_dir) =
        acquire_lock_raw(state_dir, pilot.name(), true)?;
    Ok(StateLock {
        file: Some(file),
        canonical_lock_path,
        canonical_pilot_dir,
        pilot,
        ledger_mu: Mutex::new(()),
        _not_send_sync: PhantomData,
    })
}

/// Acquires the exclusive non-blocking lock for `state_dir/<key>/.lock` (SPEC-V2.md §3.1).
/// Shares mutual exclusion with `lock_pilot` on built-in pilots.
pub fn lock_key(state_dir: &Path, key: &PilotKey) -> SbResult<KeyLock> {
    validate_pilot_key(key)?;
    let (file, canonical_lock_path, canonical_pilot_dir) =
        acquire_lock_raw(state_dir, key.name(), true)?;
    Ok(KeyLock {
        file: Some(file),
        canonical_lock_path,
        canonical_pilot_dir,
        key: key.clone(),
        ledger_mu: Mutex::new(()),
        _not_send_sync: PhantomData,
    })
}

/// Acquires the exclusive non-blocking lock for an ALREADY-EXISTING `state_dir/<key>`
/// directory. Checks no-reparse on `state_dir` and `state_dir/<key>`, returns
/// `ErrStateMissing` without creating any directory or `.lock` file if uninitialized.
pub fn lock_key_existing(state_dir: &Path, key: &PilotKey) -> SbResult<KeyLock> {
    validate_pilot_key(key)?;
    let (file, canonical_lock_path, canonical_pilot_dir) =
        acquire_lock_raw(state_dir, key.name(), false)?;
    Ok(KeyLock {
        file: Some(file),
        canonical_lock_path,
        canonical_pilot_dir,
        key: key.clone(),
        ledger_mu: Mutex::new(()),
        _not_send_sync: PhantomData,
    })
}
// END_BLOCK_PILOT_LOCK

// START_BLOCK_WIN_JOB_GUARD
#[cfg(windows)]
const JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS: u32 = 9;
#[cfg(windows)]
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

#[cfg(windows)]
#[repr(C)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[cfg(windows)]
#[repr(C)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[cfg(windows)]
#[repr(C)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[cfg(all(windows, target_pointer_width = "64"))]
const _: () = assert!(std::mem::size_of::<JobObjectExtendedLimitInformation>() == 144);

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(
        lp_job_attributes: *mut std::ffi::c_void,
        lp_name: *const u16,
    ) -> *mut std::ffi::c_void;
    fn SetInformationJobObject(
        h_job: *mut std::ffi::c_void,
        job_object_information_class: u32,
        lp_job_object_information: *const std::ffi::c_void,
        cb_job_object_information_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(
        h_job: *mut std::ffi::c_void,
        h_process: *mut std::ffi::c_void,
    ) -> i32;
    fn TerminateJobObject(h_job: *mut std::ffi::c_void, u_exit_code: u32) -> i32;
    fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
}

/// RAII Windows Job Object guard configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so
/// terminating or dropping the guard kills the child AND any orphaned grandchild holding
/// inherited stdout/stderr pipes open.
#[cfg(windows)]
pub(crate) struct WinJobGuard {
    handle: *mut std::ffi::c_void,
}

#[cfg(windows)]
impl WinJobGuard {
    pub(crate) fn try_create_and_assign(child: &std::process::Child) -> std::io::Result<Self> {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if job.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let mut info: JobObjectExtendedLimitInformation = std::mem::zeroed();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok_set = SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
                (&info as *const JobObjectExtendedLimitInformation).cast(),
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if ok_set == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(job);
                return Err(err);
            }
            let ok_assign = AssignProcessToJobObject(job, child.as_raw_handle());
            if ok_assign == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(job);
                return Err(err);
            }
            Ok(WinJobGuard { handle: job })
        }
    }

    pub(crate) fn create_and_assign(child: &std::process::Child) -> Option<Self> {
        Self::try_create_and_assign(child).ok()
    }

    pub(crate) fn terminate(&self) {
        if !self.handle.is_null() {
            unsafe {
                TerminateJobObject(self.handle, 1);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for WinJobGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                TerminateJobObject(self.handle, 1);
                CloseHandle(self.handle);
            }
            self.handle = std::ptr::null_mut();
        }
    }
}
// END_BLOCK_WIN_JOB_GUARD
