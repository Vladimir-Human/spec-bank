// START_MODULE_CONTRACT
// Module: M-FFI (crates/specbank-ffi/src/lib.rs)
// Purpose: Frozen C-ABI embedding `cdylib` (`specbank_ffi.dll`) exporting the 8 caller-owned-buffer
//   functions of `include/specbank_embed.h` (SPEC-V2.md §2.2, Binding Security Tightening #1).
// Scope:
//   - Compile-time guard `#[cfg(panic = "abort")] compile_error!`.
//   - `catch_unwind` + `mem::forget(payload)` + atomic `PANIC_POISONED` around every export.
//   - Windows DLL pinning on first `sb_open` via `GetModuleHandleExW(FROM_ADDRESS | PIN)`.
//   - Monotonic non-zero handle registry capped at `MAX_OPEN_HANDLES = 64` (zero `Box::from_raw`).
//   - Zero-length slice short-circuit (`len == 0` -> `&[]` BEFORE `from_raw_parts`), required
//     out-pointer alignment/non-null checks, writable range non-overlap checks (`SB_RC_BAD_ARG`),
//     input-before-output evaluation (zero aliasing UB), and sanitized `sb_last_error <= 512 B`.
// Depends: specbank::runtime, specbank::exec, specbank::error.
// Links: M-FFI, M-RUNTIME, R-SDK.cabi-soundness, R-SDK.read-only-runtime,
//   R-SDK.one-snapshot-batch, R-SDK.live-reload-monotonic.
// Keywords: cdylib, C-ABI, SbEvalMeta, catch_unwind, panic poison, GetModuleHandleExW,
//   caller-owned buffer, non-overlap, sb_last_error
// END_MODULE_CONTRACT
// START_MODULE_MAP
// SbEvalMeta                   #[repr(C)] 64-byte align-8 metadata struct (compile-time asserted)
// sb_embed_abi_version         returns 1
// sb_open / sb_close           monotonic handle registry (cap 64) + Windows DLL pinning
// sb_eval / sb_eval_batch      caller-owned-buffer F/W evaluation over SlotRuntime
// sb_reload / sb_status_json   live monotonic hot-reload and read-only JSON status
// sb_last_error                sanitized <= 512 B thread-local last error + ErrCode index
// END_MODULE_MAP

#![allow(clippy::too_many_arguments)]

#[cfg(panic = "abort")]
compile_error!("specbank-ffi requires panic = unwind");

use std::cell::RefCell;
use std::collections::HashMap;
use std::mem::{align_of, offset_of, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use specbank::error::{ErrCode, SbError};
use specbank::exec::{CallStats, Outcome};
use specbank::runtime::{
    LiveSnapshot, MAX_BATCH_IN, MAX_LAST_ERROR_BYTES, MAX_PATH_BYTES, MAX_PILOT_BYTES,
    MAX_SINGLE_IN, SB_EMBED_ABI_VERSION, SB_RC_BAD_ARG, SB_RC_BAD_FORMAT, SB_RC_HOST_ERR,
    SB_RC_INVALID_HANDLE, SB_RC_LIMIT, SB_RC_NULL_PTR, SB_RC_OK, SB_RC_PANIC, SB_RC_SPACE,
    SlotRuntime, bank_pos_u8, encode_outcome_fields, err_code_index, map_sb_error_rc,
    sanitize_error_msg, status_u8,
};

pub type SbHandle = u64;

pub const MAX_OPEN_HANDLES: usize = 64;

// START_BLOCK_META_LAYOUT
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SbEvalMeta {
    pub outcome_kind: u32,
    pub slot_ret: i32,
    pub out_len: u32,
    pub trap_kind: u32,
    pub fuel_used: u64,
    pub fuel_budget: u64,
    pub elapsed_ns: u64,
    pub r#gen: u64,
    pub ledger_seq: u64,
    pub bank_pos: u8,
    pub verified: u8,
    pub used_warm: u8,
    pub status: u8,
    pub err_code: u32,
}

const _: () = {
    assert!(size_of::<SbEvalMeta>() == 64);
    assert!(align_of::<SbEvalMeta>() == 8);
    assert!(offset_of!(SbEvalMeta, outcome_kind) == 0);
    assert!(offset_of!(SbEvalMeta, slot_ret) == 4);
    assert!(offset_of!(SbEvalMeta, out_len) == 8);
    assert!(offset_of!(SbEvalMeta, trap_kind) == 12);
    assert!(offset_of!(SbEvalMeta, fuel_used) == 16);
    assert!(offset_of!(SbEvalMeta, fuel_budget) == 24);
    assert!(offset_of!(SbEvalMeta, elapsed_ns) == 32);
    assert!(offset_of!(SbEvalMeta, r#gen) == 40);
    assert!(offset_of!(SbEvalMeta, ledger_seq) == 48);
    assert!(offset_of!(SbEvalMeta, bank_pos) == 56);
    assert!(offset_of!(SbEvalMeta, verified) == 57);
    assert!(offset_of!(SbEvalMeta, used_warm) == 58);
    assert!(offset_of!(SbEvalMeta, status) == 59);
    assert!(offset_of!(SbEvalMeta, err_code) == 60);
};

fn build_meta(
    snap: &LiveSnapshot,
    outcome: &Outcome,
    stats: &CallStats,
    used_warm: bool,
) -> SbEvalMeta {
    let (outcome_kind, slot_ret, out_len, trap_kind, err_code) = encode_outcome_fields(outcome);
    SbEvalMeta {
        outcome_kind,
        slot_ret,
        out_len,
        trap_kind,
        fuel_used: stats.fuel_used,
        fuel_budget: stats.fuel_budget,
        elapsed_ns: stats.elapsed_ns,
        r#gen: snap.r#gen,
        ledger_seq: snap.ledger_seq,
        bank_pos: bank_pos_u8(snap.active_pos),
        verified: if snap.verified { 1 } else { 0 },
        used_warm: if used_warm { 1 } else { 0 },
        status: status_u8(snap.status),
        err_code,
    }
}
// END_BLOCK_META_LAYOUT

// START_BLOCK_REGISTRY_AND_PINNING
static PANIC_POISONED: AtomicBool = AtomicBool::new(false);

struct HandleRegistry {
    next_id: u64,
    handles: HashMap<u64, Arc<SlotRuntime>>,
}

static REGISTRY: OnceLock<Mutex<HandleRegistry>> = OnceLock::new();

fn registry() -> &'static Mutex<HandleRegistry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(HandleRegistry {
            next_id: 1,
            handles: HashMap::new(),
        })
    })
}

thread_local! {
    static LAST_ERROR: RefCell<(String, u32)> = const { RefCell::new((String::new(), 0)) };
}

fn clear_last_error() {
    let _ = LAST_ERROR.try_with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            guard.0.clear();
            guard.1 = 0;
        }
    });
}

fn set_last_error(msg: &str, err_code: u32) {
    let sanitized = sanitize_error_msg(msg);
    let _ = LAST_ERROR.try_with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            guard.0 = sanitized;
            guard.1 = err_code;
        }
    });
}

fn set_last_sb_error(err: &SbError) -> i32 {
    let rc = map_sb_error_rc(err);
    set_last_error(&err.detail, err_code_index(err.code));
    rc
}

#[cfg(windows)]
fn pin_current_dll() -> Result<(), &'static str> {
    static PINNED: OnceLock<Result<(), &'static str>> = OnceLock::new();
    *PINNED.get_or_init(|| {
        const GET_MODULE_HANDLE_EX_FLAG_PIN: u32 = 0x0000_0001;
        const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;
        unsafe extern "system" {
            fn GetModuleHandleExW(
                dw_flags: u32,
                lp_module_name: *const core::ffi::c_void,
                ph_module: *mut *mut core::ffi::c_void,
            ) -> i32;
        }
        let mut hmod: *mut core::ffi::c_void = std::ptr::null_mut();
        let addr = sb_embed_abi_version as *const () as *const core::ffi::c_void;
        let ok = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                addr,
                &mut hmod,
            )
        };
        if ok == 0 || hmod.is_null() {
            Err("GetModuleHandleExW(FROM_ADDRESS | PIN) failed")
        } else {
            Ok(())
        }
    })
}

#[cfg(not(windows))]
fn pin_current_dll() -> Result<(), &'static str> {
    Ok(())
}

fn lookup_handle(h: SbHandle) -> Result<Arc<SlotRuntime>, i32> {
    if h == 0 {
        set_last_error("invalid handle 0", 0);
        return Err(SB_RC_INVALID_HANDLE);
    }
    let guard = match registry().lock() {
        Ok(g) => g,
        Err(_) => {
            PANIC_POISONED.store(true, Ordering::Release);
            set_last_error("handle registry lock poisoned", 0);
            return Err(SB_RC_PANIC);
        }
    };
    match guard.handles.get(&h) {
        Some(rt) => Ok(Arc::clone(rt)),
        None => {
            set_last_error("unknown or closed handle", 0);
            Err(SB_RC_INVALID_HANDLE)
        }
    }
}
// END_BLOCK_REGISTRY_AND_PINNING

// START_BLOCK_POINTER_VALIDATION
/// Safely converts raw `(ptr, len)` into `&[u8]`.
/// Short-circuits `len == 0` -> `&[]` BEFORE ever calling `from_raw_parts`.
///
/// # Safety
/// - When `len > 0`, `ptr` must be non-null and point to a valid, initialized, readable allocation
///   of at least `len` bytes that remains live and unmodified by any other thread (and by the
///   calling thread until input consumption completes) for the lifetime `'a`.
/// - Null, limit, and address-overflow checks here do not establish caller pointer liveness,
///   allocation bounds, or cross-thread synchronization.
unsafe fn read_input_slice<'a>(
    ptr: *const u8,
    len: usize,
    max_len: usize,
    label: &str,
) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        set_last_error(&format!("{label}: null pointer with non-zero len"), 0);
        return Err(SB_RC_NULL_PTR);
    }
    if len > max_len {
        set_last_error(&format!("{label}: length {len} exceeds limit {max_len}"), 0);
        return Err(SB_RC_LIMIT);
    }
    if len > isize::MAX as usize || (ptr as usize).checked_add(len).is_none() {
        set_last_error(&format!("{label}: pointer address overflow"), 0);
        return Err(SB_RC_BAD_ARG);
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

fn read_utf8_arg<'a>(
    bytes: &'a [u8],
    required: bool,
    reject_nul: bool,
    label: &str,
) -> Result<Option<&'a str>, i32> {
    if bytes.is_empty() {
        if required {
            set_last_error(&format!("{label}: required argument is empty"), 0);
            return Err(SB_RC_BAD_ARG);
        }
        return Ok(None);
    }
    if reject_nul && bytes.contains(&0) {
        set_last_error(&format!("{label}: embedded NUL byte rejected"), 0);
        return Err(SB_RC_BAD_ARG);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => Ok(Some(s)),
        Err(_) => {
            set_last_error(&format!("{label}: invalid UTF-8"), 0);
            Err(SB_RC_BAD_FORMAT)
        }
    }
}

fn check_out_scalar<T>(ptr: *mut T, label: &str) -> Result<(usize, usize), i32> {
    if ptr.is_null() {
        set_last_error(&format!("{label}: null out pointer"), 0);
        return Err(SB_RC_NULL_PTR);
    }
    let addr = ptr as usize;
    if !addr.is_multiple_of(align_of::<T>()) {
        set_last_error(&format!("{label}: misaligned out pointer"), 0);
        return Err(SB_RC_NULL_PTR);
    }
    let end = match addr.checked_add(size_of::<T>()) {
        Some(e) => e,
        None => {
            set_last_error(&format!("{label}: out pointer address overflow"), 0);
            return Err(SB_RC_BAD_ARG);
        }
    };
    Ok((addr, end))
}

/// Validates caller output byte buffer `(ptr, cap)`.
/// Allows `ptr == NULL` iff `cap == 0` (size-probe -> `SB_RC_SPACE`).
fn check_out_buf(ptr: *mut u8, cap: u32, label: &str) -> Result<Option<(usize, usize)>, i32> {
    let cap_u = cap as usize;
    if cap_u == 0 {
        return Ok(None);
    }
    if ptr.is_null() {
        set_last_error(&format!("{label}: null output buffer with non-zero cap"), 0);
        return Err(SB_RC_NULL_PTR);
    }
    let addr = ptr as usize;
    let end = match addr.checked_add(cap_u) {
        Some(e) if cap_u <= isize::MAX as usize => e,
        _ => {
            set_last_error(&format!("{label}: output buffer address overflow"), 0);
            return Err(SB_RC_BAD_ARG);
        }
    };
    Ok(Some((addr, end)))
}

fn ranges_overlap(a: (usize, usize), b: (usize, usize)) -> bool {
    a.0 < a.1 && b.0 < b.1 && a.0 < b.1 && b.0 < a.1
}

fn ensure_disjoint_ranges(ranges: &[Option<(usize, usize)>]) -> Result<(), i32> {
    for i in 0..ranges.len() {
        let Some(a) = ranges[i] else { continue };
        for item in ranges.iter().skip(i + 1) {
            let Some(b) = *item else { continue };
            if ranges_overlap(a, b) {
                set_last_error("overlapping output pointers rejected", 0);
                return Err(SB_RC_BAD_ARG);
            }
        }
    }
    Ok(())
}

fn guard_rc<F: FnOnce() -> i32>(f: F) -> i32 {
    if PANIC_POISONED.load(Ordering::Acquire) {
        set_last_error("specbank-ffi poisoned after panic", 0);
        return SB_RC_PANIC;
    }
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(rc) => rc,
        Err(payload) => {
            PANIC_POISONED.store(true, Ordering::Release);
            std::mem::forget(payload);
            set_last_error("specbank-ffi poisoned after panic", 0);
            SB_RC_PANIC
        }
    }
}
// END_BLOCK_POINTER_VALIDATION

// START_BLOCK_FFI_EXPORTS
#[unsafe(no_mangle)]
pub extern "C" fn sb_embed_abi_version() -> u32 {
    SB_EMBED_ABI_VERSION
}

/// Opens a read-only `SlotRuntime` handle for caller-owned UTF-8 path slices.
///
/// # Safety
/// - Each input `(ptr, len)` with `len > 0` (`root`, `state`, `pilots_dir`) must point to a valid,
///   initialized, readable memory range of at least `len` bytes that remains live and unmodified
///   by any other thread for the duration of this call.
/// - Zero-length optional slices (`state_len == 0` or `pilots_dir_len == 0`) may pass a null pointer.
/// - Runtime null, length-limit, and address-overflow checks cannot prove caller pointer liveness,
///   allocation bounds, or cross-thread synchronization.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_open(
    root: *const u8,
    root_len: usize,
    state: *const u8,
    state_len: usize,
    pilots_dir: *const u8,
    pilots_dir_len: usize,
) -> SbHandle {
    if PANIC_POISONED.load(Ordering::Acquire) {
        set_last_error("specbank-ffi poisoned after panic", 0);
        return 0;
    }
    match catch_unwind(AssertUnwindSafe(|| -> SbHandle {
        clear_last_error();
        let root_bytes = match unsafe { read_input_slice(root, root_len, MAX_PATH_BYTES, "root") } {
            Ok(b) => b,
            Err(_) => return 0,
        };
        let state_bytes =
            match unsafe { read_input_slice(state, state_len, MAX_PATH_BYTES, "state") } {
                Ok(b) => b,
                Err(_) => return 0,
            };
        let pilots_bytes = match unsafe {
            read_input_slice(pilots_dir, pilots_dir_len, MAX_PATH_BYTES, "pilots_dir")
        } {
            Ok(b) => b,
            Err(_) => return 0,
        };

        let root_str = match read_utf8_arg(root_bytes, true, true, "root") {
            Ok(Some(s)) => s,
            _ => return 0,
        };
        let state_str = match read_utf8_arg(state_bytes, false, true, "state") {
            Ok(opt) => opt,
            Err(_) => return 0,
        };
        let pilots_str = match read_utf8_arg(pilots_bytes, false, true, "pilots_dir") {
            Ok(opt) => opt,
            Err(_) => return 0,
        };

        if let Err(msg) = pin_current_dll() {
            set_last_error(msg, err_code_index(ErrCode::ErrIo));
            return 0;
        }

        // Pre-check handle capacity before constructing runtime.
        {
            let guard = match registry().lock() {
                Ok(g) => g,
                Err(_) => {
                    PANIC_POISONED.store(true, Ordering::Release);
                    set_last_error("handle registry lock poisoned", 0);
                    return 0;
                }
            };
            if guard.handles.len() >= MAX_OPEN_HANDLES {
                set_last_error("open handle limit (64) reached", 0);
                return 0;
            }
        }

        let rt = match SlotRuntime::open_readonly(
            Path::new(root_str),
            state_str.map(Path::new),
            pilots_str.map(Path::new),
        ) {
            Ok(rt) => Arc::new(rt),
            Err(e) => {
                let _ = set_last_sb_error(&e);
                return 0;
            }
        };

        let mut guard = match registry().lock() {
            Ok(g) => g,
            Err(_) => {
                PANIC_POISONED.store(true, Ordering::Release);
                set_last_error("handle registry lock poisoned", 0);
                return 0;
            }
        };
        if guard.handles.len() >= MAX_OPEN_HANDLES {
            set_last_error("open handle limit (64) reached", 0);
            return 0;
        }
        let id = guard.next_id;
        let Some(next) = id.checked_add(1) else {
            set_last_error("handle ID space exhausted", 0);
            return 0;
        };
        guard.next_id = next;
        guard.handles.insert(id, rt);
        id
    })) {
        Ok(h) => h,
        Err(payload) => {
            PANIC_POISONED.store(true, Ordering::Release);
            std::mem::forget(payload);
            set_last_error("specbank-ffi poisoned after panic", 0);
            0
        }
    }
}

/// Evaluates a single input in F-mode into caller-owned output buffers.
///
/// # Safety
/// - `(pilot, pilot_len)` and `(in_ptr, in_len)` (when `len > 0`) must point to valid, initialized,
///   readable allocations of at least their stated byte lengths that remain live and unmodified by
///   any other thread for the duration of this call. Zero-length input slices may pass null.
/// - All input bytes (`pilot`, `in_ptr`) are fully read/consumed into Rust memory before writing
///   any output pointer or buffer, so caller-owned in-place buffer reuse (such as `in_ptr == out_buf`
///   on the calling thread) is safe once input consumption finishes; concurrent external mutation of
///   input bytes remains UB.
/// - `written_out` and `meta_out` must be valid, properly aligned, writable pointers; `(out_buf,
///   out_cap)` (when `out_cap > 0`) must point to a valid writable allocation of at least `out_cap`
///   bytes (zero-capacity size probes may pass null `out_buf` with `out_cap == 0`).
/// - All writable output ranges must be mutually disjoint and must not be concurrently read or
///   written by another thread during this call. Runtime null, alignment, overflow, and overlap
///   checks cannot prove caller pointer liveness, allocation bounds, or cross-thread synchronization.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_eval(
    h: SbHandle,
    pilot: *const u8,
    pilot_len: usize,
    in_ptr: *const u8,
    in_len: usize,
    out_buf: *mut u8,
    out_cap: u32,
    flags: u32,
    written_out: *mut u32,
    meta_out: *mut SbEvalMeta,
) -> i32 {
    guard_rc(|| {
        clear_last_error();
        let written_rng = match check_out_scalar(written_out, "written_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let meta_rng = match check_out_scalar(meta_out, "meta_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let out_rng = match check_out_buf(out_buf, out_cap, "out_buf") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        if let Err(rc) = ensure_disjoint_ranges(&[out_rng, Some(written_rng), Some(meta_rng)]) {
            return rc;
        }

        let pilot_bytes =
            match unsafe { read_input_slice(pilot, pilot_len, MAX_PILOT_BYTES, "pilot") } {
                Ok(b) => b,
                Err(rc) => return rc,
            };
        let pilot_str = match read_utf8_arg(pilot_bytes, true, true, "pilot") {
            Ok(Some(s)) => s,
            Ok(None) => return SB_RC_BAD_ARG,
            Err(rc) => return rc,
        };
        let in_bytes = match unsafe { read_input_slice(in_ptr, in_len, MAX_SINGLE_IN, "in_ptr") } {
            Ok(b) => b,
            Err(rc) => return rc,
        };

        let rt = match lookup_handle(h) {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let key = match rt.parse_pilot(pilot_str) {
            Ok(k) => k,
            Err(e) => return set_last_sb_error(&e),
        };

        // Evaluate completely into Rust memory BEFORE touching `out_buf` (eliminates in/out overlap UB).
        let (snap, outcome, stats, used_warm) = match rt.eval_one(&key, in_bytes, flags) {
            Ok(res) => res,
            Err(e) => return set_last_sb_error(&e),
        };

        let meta = build_meta(&snap, &outcome, &stats, used_warm);
        let payload: &[u8] = match &outcome {
            Outcome::Ok(bytes) => bytes.as_slice(),
            _ => &[],
        };

        if payload.len() > out_cap as usize {
            unsafe {
                *written_out = payload.len() as u32;
                *meta_out = meta;
            }
            set_last_error("out_buf too small", 0);
            return SB_RC_SPACE;
        }

        if !payload.is_empty() {
            // W10-S6-01: Copy via raw pointer so caller-provided (possibly uninitialized) C buffers
            // are never turned into `&mut [u8]`.
            unsafe {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), out_buf, payload.len());
            }
        }
        unsafe {
            *written_out = payload.len() as u32;
            *meta_out = meta;
        }
        SB_RC_OK
    })
}

/// Evaluates an `SBQ1` batch pinned to a single snapshot, writing an `SBR1` frame into `batch_out`.
///
/// # Safety
/// - `(pilot, pilot_len)` and `(batch_in, batch_in_len)` (when `len > 0`) must point to valid,
///   initialized, readable allocations of at least their stated lengths that remain live and
///   unmodified by any other thread for the duration of this call. Zero-length input slices may pass null.
/// - All input bytes (`pilot`, `batch_in`) are fully read/consumed into Rust memory before writing
///   `batch_out` or `written_out`, so caller-owned in-place buffer reuse (`batch_in == batch_out` on
///   the calling thread) is safe once input consumption finishes; concurrent external mutation of
///   input bytes remains UB.
/// - `written_out` must be a valid, properly aligned, writable pointer, and `(batch_out,
///   batch_out_cap)` (when `batch_out_cap > 0`) must point to a valid writable allocation of at
///   least `batch_out_cap` bytes (zero-capacity size probes may pass null `batch_out` with `batch_out_cap == 0`).
/// - All writable output ranges must be mutually disjoint and must not be concurrently read or
///   written by another thread during this call. Runtime null, alignment, overflow, and overlap
///   checks cannot prove caller pointer liveness, allocation bounds, or cross-thread synchronization.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_eval_batch(
    h: SbHandle,
    pilot: *const u8,
    pilot_len: usize,
    batch_in: *const u8,
    batch_in_len: usize,
    flags: u32,
    batch_out: *mut u8,
    batch_out_cap: u32,
    written_out: *mut u32,
) -> i32 {
    guard_rc(|| {
        clear_last_error();
        let written_rng = match check_out_scalar(written_out, "written_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let out_rng = match check_out_buf(batch_out, batch_out_cap, "batch_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        if let Err(rc) = ensure_disjoint_ranges(&[out_rng, Some(written_rng)]) {
            return rc;
        }

        let pilot_bytes =
            match unsafe { read_input_slice(pilot, pilot_len, MAX_PILOT_BYTES, "pilot") } {
                Ok(b) => b,
                Err(rc) => return rc,
            };
        let pilot_str = match read_utf8_arg(pilot_bytes, true, true, "pilot") {
            Ok(Some(s)) => s,
            Ok(None) => return SB_RC_BAD_ARG,
            Err(rc) => return rc,
        };
        let req_bytes =
            match unsafe { read_input_slice(batch_in, batch_in_len, MAX_BATCH_IN, "batch_in") } {
                Ok(b) => b,
                Err(rc) => return rc,
            };

        let rt = match lookup_handle(h) {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let key = match rt.parse_pilot(pilot_str) {
            Ok(k) => k,
            Err(e) => return set_last_sb_error(&e),
        };

        // Evaluate batch into Rust memory BEFORE touching `batch_out`.
        let sbr1 = match rt.eval_batch(&key, req_bytes, flags) {
            Ok(v) => v,
            Err(e) => return set_last_sb_error(&e),
        };

        if sbr1.len() > batch_out_cap as usize {
            unsafe {
                *written_out = sbr1.len() as u32;
            }
            set_last_error("batch_out too small", 0);
            return SB_RC_SPACE;
        }

        if !sbr1.is_empty() {
            unsafe {
                std::ptr::copy_nonoverlapping(sbr1.as_ptr(), batch_out, sbr1.len());
            }
        }
        unsafe {
            *written_out = sbr1.len() as u32;
        }
        SB_RC_OK
    })
}

/// Reloads a pilot's read-only snapshot (fast-path when `force == 0`, full disk/contract check
/// when `force == 1`) and writes snapshot metadata into caller-owned out pointers.
///
/// # Safety
/// - `(pilot, pilot_len)` (when `pilot_len > 0`) must point to a valid, initialized, readable
///   allocation of at least `pilot_len` bytes that remains live and unmodified by any other thread
///   for the duration of this call (`pilot` is fully parsed before any out-scalar is written).
/// - `new_gen_out`, `new_seq_out`, `bank_pos_out`, and `verified_out` must be valid, properly
///   aligned, mutually non-overlapping writable pointers not concurrently read or written by other
///   threads during this call. Runtime checks cannot prove caller pointer liveness, allocation
///   bounds, or cross-thread synchronization.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_reload(
    h: SbHandle,
    pilot: *const u8,
    pilot_len: usize,
    force: u32,
    new_gen_out: *mut u64,
    new_seq_out: *mut u64,
    bank_pos_out: *mut u8,
    verified_out: *mut u8,
) -> i32 {
    guard_rc(|| {
        clear_last_error();
        if force > 1 {
            set_last_error("force must be 0 or 1", 0);
            return SB_RC_BAD_ARG;
        }
        let gen_rng = match check_out_scalar(new_gen_out, "new_gen_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let seq_rng = match check_out_scalar(new_seq_out, "new_seq_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let bank_rng = match check_out_scalar(bank_pos_out, "bank_pos_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let ver_rng = match check_out_scalar(verified_out, "verified_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        if let Err(rc) =
            ensure_disjoint_ranges(&[Some(gen_rng), Some(seq_rng), Some(bank_rng), Some(ver_rng)])
        {
            return rc;
        }

        let pilot_bytes =
            match unsafe { read_input_slice(pilot, pilot_len, MAX_PILOT_BYTES, "pilot") } {
                Ok(b) => b,
                Err(rc) => return rc,
            };
        let pilot_str = match read_utf8_arg(pilot_bytes, true, true, "pilot") {
            Ok(Some(s)) => s,
            Ok(None) => return SB_RC_BAD_ARG,
            Err(rc) => return rc,
        };

        let rt = match lookup_handle(h) {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let key = match rt.parse_pilot(pilot_str) {
            Ok(k) => k,
            Err(e) => return set_last_sb_error(&e),
        };

        match rt.reload(&key, force != 0) {
            Ok(rel) => {
                let snap = rel.snapshot();
                unsafe {
                    *new_gen_out = snap.r#gen;
                    *new_seq_out = snap.ledger_seq;
                    *bank_pos_out = bank_pos_u8(snap.active_pos);
                    *verified_out = if snap.verified { 1 } else { 0 };
                }
                if rel.updated() { 1 } else { SB_RC_OK }
            }
            Err(e) => set_last_sb_error(&e),
        }
    })
}

/// Writes a read-only JSON status snapshot for `pilot` into caller-owned `out_buf`.
///
/// # Safety
/// - `(pilot, pilot_len)` (when `pilot_len > 0`) must point to a valid, initialized, readable
///   allocation of at least `pilot_len` bytes that remains live and unmodified by any other thread
///   for the duration of this call (`pilot` is fully parsed before writing `out_buf` or `written_out`,
///   preserving caller-owned in-place buffer reuse after input consumption).
/// - `written_out` must be a valid, properly aligned, writable pointer, and `(out_buf, out_cap)`
///   (when `out_cap > 0`) must point to a valid writable allocation of at least `out_cap` bytes
///   (zero-capacity size probes may pass null `out_buf` with `out_cap == 0`).
/// - All writable output ranges must be mutually disjoint and not concurrently read or written by
///   other threads during this call. Runtime checks cannot prove caller pointer liveness, allocation
///   bounds, or cross-thread synchronization.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_status_json(
    h: SbHandle,
    pilot: *const u8,
    pilot_len: usize,
    out_buf: *mut u8,
    out_cap: u32,
    written_out: *mut u32,
) -> i32 {
    guard_rc(|| {
        clear_last_error();
        let written_rng = match check_out_scalar(written_out, "written_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let out_rng = match check_out_buf(out_buf, out_cap, "out_buf") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        if let Err(rc) = ensure_disjoint_ranges(&[out_rng, Some(written_rng)]) {
            return rc;
        }

        let pilot_bytes =
            match unsafe { read_input_slice(pilot, pilot_len, MAX_PILOT_BYTES, "pilot") } {
                Ok(b) => b,
                Err(rc) => return rc,
            };
        let pilot_str = match read_utf8_arg(pilot_bytes, true, true, "pilot") {
            Ok(Some(s)) => s,
            Ok(None) => return SB_RC_BAD_ARG,
            Err(rc) => return rc,
        };

        let rt = match lookup_handle(h) {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let key = match rt.parse_pilot(pilot_str) {
            Ok(k) => k,
            Err(e) => return set_last_sb_error(&e),
        };

        let bytes = match rt.status_json(&key) {
            Ok(b) => b,
            Err(e) => return set_last_sb_error(&e),
        };

        if bytes.len() > out_cap as usize {
            unsafe {
                *written_out = bytes.len() as u32;
            }
            set_last_error("out_buf too small for status JSON", 0);
            return SB_RC_SPACE;
        }
        if !bytes.is_empty() {
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, bytes.len());
            }
        }
        unsafe {
            *written_out = bytes.len() as u32;
        }
        SB_RC_OK
    })
}

/// Reads the current thread's sanitized last error message (<= 512 B) and `ErrCode` index.
///
/// # Safety
/// - `written_out` and `err_code_out` must be valid, properly aligned, writable pointers, and
///   `(buf, cap)` (when `cap > 0`) must point to a valid writable allocation of at least `cap` bytes
///   (zero-capacity size probes may pass null `buf` with `cap == 0`).
/// - All writable output ranges must be mutually disjoint and must not be concurrently read or
///   written by other threads for the duration of this call. Runtime checks cannot prove caller
///   pointer liveness, allocation bounds, or cross-thread synchronization.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_last_error(
    buf: *mut u8,
    cap: u32,
    written_out: *mut u32,
    err_code_out: *mut u32,
) -> i32 {
    // Note: sb_last_error MUST remain callable even when PANIC_POISONED is true so callers can read
    // the sanitized panic diagnostic without unwrapping or panicking.
    match catch_unwind(AssertUnwindSafe(|| -> i32 {
        let written_rng = match check_out_scalar(written_out, "written_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let code_rng = match check_out_scalar(err_code_out, "err_code_out") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        let buf_rng = match check_out_buf(buf, cap, "buf") {
            Ok(r) => r,
            Err(rc) => return rc,
        };
        if let Err(rc) = ensure_disjoint_ranges(&[buf_rng, Some(written_rng), Some(code_rng)]) {
            return rc;
        }

        let (msg, code) = match LAST_ERROR.try_with(|cell| {
            cell.try_borrow()
                .map(|g| (g.0.clone(), g.1))
                .unwrap_or_else(|_| (String::new(), 0))
        }) {
            Ok(v) => v,
            Err(_) => return SB_RC_HOST_ERR,
        };

        let bytes = msg.as_bytes();
        let len = bytes.len().min(MAX_LAST_ERROR_BYTES);
        unsafe {
            *err_code_out = code;
        }
        if len > cap as usize {
            unsafe {
                *written_out = len as u32;
            }
            return SB_RC_SPACE;
        }
        if len > 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, len);
            }
        }
        unsafe {
            *written_out = len as u32;
        }
        SB_RC_OK
    })) {
        Ok(rc) => rc,
        Err(payload) => {
            PANIC_POISONED.store(true, Ordering::Release);
            std::mem::forget(payload);
            SB_RC_PANIC
        }
    }
}

/// Closes an open `SbHandle` and drops its registry reference.
///
/// # Safety
/// - `h` should be a handle returned by `sb_open` (0 or unknown/already-closed handles are safely
///   rejected with `SB_RC_INVALID_HANDLE`). Callers must synchronize concurrent use of `h` if they
///   require in-flight operations not to observe handle closure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sb_close(h: SbHandle) -> i32 {
    guard_rc(|| {
        clear_last_error();
        if h == 0 {
            set_last_error("invalid handle 0", 0);
            return SB_RC_INVALID_HANDLE;
        }
        let mut guard = match registry().lock() {
            Ok(g) => g,
            Err(_) => {
                PANIC_POISONED.store(true, Ordering::Release);
                set_last_error("handle registry lock poisoned", 0);
                return SB_RC_PANIC;
            }
        };
        match guard.handles.remove(&h) {
            Some(_) => SB_RC_OK,
            None => {
                set_last_error("unknown or already-closed handle", 0);
                SB_RC_INVALID_HANDLE
            }
        }
    })
}
// END_BLOCK_FFI_EXPORTS

#[cfg(test)]
mod overlap_tests {
    use super::{SB_RC_BAD_ARG, check_out_buf, ensure_disjoint_ranges, ranges_overlap};
    use std::collections::BTreeSet;

    fn set_intersects(a: (usize, usize), b: (usize, usize)) -> bool {
        let sa: BTreeSet<usize> = (a.0..a.1).collect();
        let sb: BTreeSet<usize> = (b.0..b.1).collect();
        !sa.is_disjoint(&sb)
    }

    #[test]
    fn ffi_overlap_matches_finite_set_oracle() {
        // Exhaustive check over all half-open intervals [lo, hi) within 0..=12 (including
        // degenerate zero-sized intervals [k, k), adjacent intervals [a, b) & [b, c),
        // containment, partial overlap, and identical intervals).
        const MAX_COORD: usize = 12;
        let mut intervals = Vec::new();
        for lo in 0..=MAX_COORD {
            for hi in lo..=MAX_COORD {
                intervals.push((lo, hi));
            }
        }
        assert_eq!(intervals.len(), 91);

        let mut pairs_checked = 0usize;
        let mut adjacent_checked = 0usize;
        let mut empty_checked = 0usize;
        for &a in &intervals {
            for &b in &intervals {
                let oracle = set_intersects(a, b);
                let got = ranges_overlap(a, b);
                assert_eq!(
                    got, oracle,
                    "ranges_overlap({a:?}, {b:?})={got} != finite-set oracle {oracle}"
                );
                pairs_checked += 1;
                if a.0 < a.1 && b.0 < b.1 && (a.1 == b.0 || b.1 == a.0) {
                    assert!(!got, "adjacent intervals {a:?} and {b:?} must not overlap");
                    adjacent_checked += 1;
                }
                if a.0 == a.1 || b.0 == b.1 {
                    assert!(!got, "empty interval in ({a:?}, {b:?}) must not overlap");
                    empty_checked += 1;
                }
            }
        }
        assert_eq!(pairs_checked, 91 * 91);
        assert!(adjacent_checked > 0);
        assert!(empty_checked > 0);

        // Zero-sized output probe returns None (absent range) for both null and non-null pointers.
        assert_eq!(check_out_buf(std::ptr::null_mut(), 0, "probe"), Ok(None));
        let mut dummy_byte = 0u8;
        assert_eq!(
            check_out_buf(&mut dummy_byte as *mut u8, 0, "probe"),
            Ok(None)
        );

        // Pairwise disjointness check over tuples including absent (None) zero-sized ranges.
        let sample: [Option<(usize, usize)>; 7] = [
            None,
            Some((0, 2)),
            Some((2, 4)),
            Some((1, 3)),
            Some((4, 8)),
            Some((5, 6)),
            Some((8, 8)),
        ];
        for &r0 in &sample {
            for &r1 in &sample {
                for &r2 in &sample {
                    let tuple = [r0, r1, r2];
                    let mut oracle_overlap = false;
                    for i in 0..tuple.len() {
                        let Some(a) = tuple[i] else { continue };
                        for &b_opt in tuple.iter().skip(i + 1) {
                            let Some(b) = b_opt else { continue };
                            if set_intersects(a, b) {
                                oracle_overlap = true;
                            }
                        }
                    }
                    let got = ensure_disjoint_ranges(&tuple);
                    if oracle_overlap {
                        assert_eq!(
                            got,
                            Err(SB_RC_BAD_ARG),
                            "expected SB_RC_BAD_ARG for overlapping tuple {tuple:?}"
                        );
                    } else {
                        assert_eq!(got, Ok(()), "expected Ok(()) for disjoint tuple {tuple:?}");
                    }
                }
            }
        }

        // High-address arithmetic boundaries without forging or dereferencing pointers.
        assert!(!ranges_overlap(
            (usize::MAX - 2, usize::MAX - 1),
            (usize::MAX - 1, usize::MAX)
        ));
        assert!(ranges_overlap(
            (usize::MAX - 2, usize::MAX),
            (usize::MAX - 1, usize::MAX)
        ));
        assert!(!ranges_overlap(
            (usize::MAX, usize::MAX),
            (usize::MAX - 1, usize::MAX)
        ));
    }
}
