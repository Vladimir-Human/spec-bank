// START_MODULE_CONTRACT
// Module: M-EXEC — runs audited slots under wasmtime 51.0.1 (SPEC.md §2.3 host protocol, §2.4 config).
// Contract:
//   - Slot::load = expected-SHA check -> audit::audit -> Module::new on the SAME buffer -> G0b probe.
//     Nothing unaudited is ever compiled or instantiated (R-SEC-G0.same-buffer, .no-deserialize: no cache,
//     no Module::deserialize*, no Module::from_file).
//   - Every call: host length check, slot_reset(), copy IN, optional OUT canary, fresh fuel + epoch
//     deadline, slot_eval(in_len), then ret/canary/IN checks (R-ABI.host-bounds .out-tail-canary .in-immutable).
//   - F mode = fresh Store + InstancePre::instantiate per call; W mode = one reused instance, reset before
//     every eval, never wiped; a trap poisons a WarmInstance (caller recreates).
//   - Fuel is deterministic; the epoch ticker (10 ms) caps wall time at 2 s (D14). Empty Linker; StoreLimits
//     1 MiB / 1 table / 1 element / 1 instance / 1 memory (R-SEC-G0.store-limits).
// END_MODULE_CONTRACT
// START_MODULE_MAP
// TrapKind Outcome CallStats CallOpts Geometry ENGINE_ID    frozen §8 types
// Engine (+ ticker thread), engine_features()                §2.4 config
// Slot::{load, call_fresh, call_raw_len, warm, ...}          F-mode execution + G0b probe
// WarmInstance::{call, poisoned}                             W-mode execution
// run_protocol / check_result / map_trap                     shared §2.3 steps
// END_MODULE_MAP

use crate::abi;
use crate::audit::{self, AuditReport};
use crate::error::{ErrCode, SbError, SbResult};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use wasmtime::{
    Config, Instance, InstancePre, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
    Trap, TypedFunc,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum TrapKind {
    FuelExhausted,
    MemoryOob,
    IntDivByZero,
    IntOverflow,
    Unreachable,
    StackOverflow,
    Interrupted,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum Outcome {
    Ok(Vec<u8>),
    SlotErr(i32),
    Trap(TrapKind),
    AbiViolation(String),
    HostReject(ErrCode),
}

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct CallStats {
    pub fuel_used: u64,
    pub fuel_budget: u64,
    pub elapsed_ns: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct CallOpts {
    pub fuel: u64,
    pub canary: bool,
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct Geometry {
    pub sp_init: u32,
    pub in_ptr: u32,
    pub in_cap: u32,
    pub out_ptr: u32,
    pub out_cap: u32,
}

pub const ENGINE_ID: &str = "wasmtime-51.0.1";
/// Epoch ticker period and soft wall-clock deadline target (200 × 10 ms ≈ 2 s per call).
pub const EPOCH_TICK: Duration = Duration::from_millis(10);
pub const EPOCH_DEADLINE_TICKS: u64 = 200;
/// Fuel for the G0b geometry probe (all six getters together).
pub const PROBE_FUEL: u64 = 10_000;
/// Fuel for instantiation itself (data-segment const exprs); not part of any reported fuel_used.
pub const INSTANTIATE_FUEL: u64 = 1_000_000;
pub const MAX_WASM_STACK: usize = 512 * 1024;

// START_BLOCK_ENGINE
struct Ticker {
    stop: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    heartbeat: Arc<AtomicU64>,
    last_tick_ms: Arc<AtomicU64>,
    started_at: Instant,
}
impl Drop for Ticker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

struct TickerExitGuard(Arc<AtomicBool>);
impl Drop for TickerExitGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// One per process: wasmtime::Engine with the §2.4 config + an epoch ticker thread (stops when the last clone drops).
#[derive(Clone)]
pub struct Engine {
    inner: wasmtime::Engine,
    _ticker: Arc<Ticker>,
}

/// Wasm features turned OFF in the wasmtime Config (mirrors Gate 0: no floats, refs, multi-value, SIMD, ...).
pub fn engine_disabled_features() -> wasmtime::WasmFeatures {
    use wasmtime::WasmFeatures as W;
    W::FLOATS
        | W::REFERENCE_TYPES
        | W::MULTI_VALUE
        | W::SATURATING_FLOAT_TO_INT
        | W::SIMD
        | W::RELAXED_SIMD
        | W::THREADS
        | W::SHARED_EVERYTHING_THREADS
        | W::MULTI_MEMORY
        | W::MEMORY64
        | W::TAIL_CALL
        | W::GC
        | W::FUNCTION_REFERENCES
        | W::EXCEPTIONS
        | W::LEGACY_EXCEPTIONS
        | W::COMPONENT_MODEL
        | W::WIDE_ARITHMETIC
        | W::CUSTOM_PAGE_SIZES
        | W::EXTENDED_CONST
        | W::STACK_SWITCHING
}

impl Engine {
    pub fn new() -> SbResult<Engine> {
        let mut c = Config::new();
        c.consume_fuel(true)
            .epoch_interruption(true)
            .cranelift_nan_canonicalization(true)
            .max_wasm_stack(MAX_WASM_STACK)
            .wasm_features(engine_disabled_features(), false);
        let inner = wasmtime::Engine::new(&c).map_err(|e| {
            SbError::new(
                ErrCode::ErrIo,
                format!("wasmtime engine config rejected: {e}"),
            )
        })?;
        let stop = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let heartbeat = Arc::new(AtomicU64::new(0));
        let last_tick_ms = Arc::new(AtomicU64::new(0));
        let started_at = Instant::now();
        let (eng, flag, exited_t, hb_t, last_ms_t) = (
            inner.clone(),
            stop.clone(),
            exited.clone(),
            heartbeat.clone(),
            last_tick_ms.clone(),
        );
        std::thread::Builder::new()
            .name("specbank-epoch".into())
            .spawn(move || {
                let _exit_guard = TickerExitGuard(exited_t);
                let tick_ms = EPOCH_TICK.as_millis().max(1) as u64;
                let mut total_ticks: u64 = 0;
                while !flag.load(Ordering::Relaxed) {
                    let next_ms = total_ticks.saturating_add(1).saturating_mul(tick_ms);
                    let now = Instant::now();
                    if let Some(next_tick) = started_at.checked_add(Duration::from_millis(next_ms))
                        && next_tick > now
                    {
                        std::thread::sleep(next_tick - now);
                    } else if started_at
                        .checked_add(Duration::from_millis(next_ms))
                        .is_none()
                    {
                        std::thread::sleep(EPOCH_TICK);
                    }
                    if flag.load(Ordering::Relaxed) {
                        break;
                    }
                    let elapsed_ms = started_at.elapsed().as_millis() as u64;
                    let target_ticks = (elapsed_ms / tick_ms).max(total_ticks + 1);
                    let delta = (target_ticks - total_ticks).min(EPOCH_DEADLINE_TICKS);
                    for _ in 0..delta {
                        eng.increment_epoch();
                    }
                    total_ticks = total_ticks.saturating_add(delta);
                    last_ms_t.store(elapsed_ms, Ordering::Release);
                    hb_t.fetch_add(1, Ordering::Release);
                }
            })
            .map_err(|e| SbError::new(ErrCode::ErrIo, format!("epoch ticker: {e}")))?;
        Ok(Engine {
            inner,
            _ticker: Arc::new(Ticker {
                stop,
                exited,
                heartbeat,
                last_tick_ms,
                started_at,
            }),
        })
    }

    pub fn id(&self) -> &'static str {
        ENGINE_ID
    }

    /// Returns `true` iff the epoch ticker thread has not exited and has ticked within the last
    /// 1000 ms (or this Engine was started less than 1000 ms ago). Used as a fail-closed watchdog
    /// by the embedding runtime (`M-RUNTIME`).
    pub fn is_ticker_alive(&self) -> bool {
        if self._ticker.stop.load(Ordering::Acquire) || self._ticker.exited.load(Ordering::Acquire)
        {
            return false;
        }
        let now_ms = self._ticker.started_at.elapsed().as_millis() as u64;
        let last_ms = self._ticker.last_tick_ms.load(Ordering::Acquire);
        now_ms.saturating_sub(last_ms) <= 1000
    }

    /// Monotonic count of epoch ticks recorded by this Engine's ticker thread.
    pub fn ticker_heartbeat(&self) -> u64 {
        self._ticker.heartbeat.load(Ordering::Acquire)
    }
}
// END_BLOCK_ENGINE

// START_BLOCK_STORE
struct StoreData {
    limits: StoreLimits,
}

fn new_store(engine: &wasmtime::Engine) -> Store<StoreData> {
    let limits = StoreLimitsBuilder::new()
        .memory_size(abi::MEM_BYTES as usize)
        .table_elements(1)
        .tables(1)
        .instances(1)
        .memories(1)
        .trap_on_grow_failure(false)
        .build();
    let mut store = Store::new(engine, StoreData { limits });
    store.limiter(|d| &mut d.limits);
    store
}

/// Resolved exports of one instance.
struct Handles {
    memory: Memory,
    reset: TypedFunc<(), ()>,
    eval: TypedFunc<i32, i32>,
}

fn handles(store: &mut Store<StoreData>, inst: &Instance) -> wasmtime::Result<Handles> {
    let memory = inst
        .get_memory(&mut *store, abi::EXPORT_MEMORY)
        .ok_or_else(|| wasmtime::format_err!("memory export missing"))?;
    let reset = inst.get_typed_func::<(), ()>(&mut *store, "slot_reset")?;
    let eval = inst.get_typed_func::<i32, i32>(&mut *store, "slot_eval")?;
    Ok(Handles {
        memory,
        reset,
        eval,
    })
}

fn map_trap(e: &wasmtime::Error) -> TrapKind {
    match e.downcast_ref::<Trap>() {
        Some(Trap::OutOfFuel) => TrapKind::FuelExhausted,
        Some(Trap::MemoryOutOfBounds) => TrapKind::MemoryOob,
        Some(Trap::IntegerDivisionByZero) => TrapKind::IntDivByZero,
        Some(Trap::IntegerOverflow) => TrapKind::IntOverflow,
        Some(Trap::UnreachableCodeReached) => TrapKind::Unreachable,
        Some(Trap::StackOverflow) => TrapKind::StackOverflow,
        Some(Trap::Interrupt) => TrapKind::Interrupted,
        _ => TrapKind::Other,
    }
}

fn fuel_left(store: &Store<StoreData>) -> u64 {
    store.get_fuel().unwrap_or(0)
}
// END_BLOCK_STORE

// START_BLOCK_PROTOCOL
/// What the protocol needs to know about the input: real bytes (normal call) or a raw length (ABI probe).
enum Input<'a> {
    Bytes(&'a [u8]),
    RawLen(i32),
}

/// §2.3 steps 2-6 on an instantiated store. Returns (outcome, fuel_used, trapped).
fn run_protocol(
    store: &mut Store<StoreData>,
    h: &Handles,
    geo: &Geometry,
    input: Input<'_>,
    opts: CallOpts,
) -> (Outcome, u64, bool) {
    // reset first (D4), with its own budget so fuel_used counts only slot_eval.
    if store.set_fuel(opts.fuel).is_err() {
        return (Outcome::Trap(TrapKind::Other), 0, true);
    }
    store.set_epoch_deadline(EPOCH_DEADLINE_TICKS);
    if let Err(e) = h.reset.call(&mut *store, ()) {
        return (Outcome::Trap(map_trap(&e)), 0, true);
    }
    let (in_ptr, out_ptr) = (geo.in_ptr as usize, geo.out_ptr as usize);
    let out_cap = geo.out_cap as usize;
    let arg = match input {
        Input::Bytes(b) => {
            let mem = h.memory.data_mut(&mut *store);
            mem[in_ptr..in_ptr + b.len()].copy_from_slice(b);
            b.len() as i32
        }
        Input::RawLen(n) => n,
    };
    if opts.canary {
        h.memory.data_mut(&mut *store)[out_ptr..out_ptr + out_cap].fill(abi::OUT_CANARY);
    }
    if store.set_fuel(opts.fuel).is_err() {
        return (Outcome::Trap(TrapKind::Other), 0, true);
    }
    // Single shared EPOCH_DEADLINE_TICKS wall budget covers slot_reset + slot_eval together (S1-02).
    let r = h.eval.call(&mut *store, arg);
    let used = opts.fuel.saturating_sub(fuel_left(store));
    let ret = match r {
        Ok(v) => v,
        Err(e) => return (Outcome::Trap(map_trap(&e)), used, true),
    };
    let mem = h.memory.data(&*store);
    // IN must be unchanged whatever the return value (strict immutability enforcement).
    if let Input::Bytes(b) = input
        && &mem[in_ptr..in_ptr + b.len()] != b
    {
        return (Outcome::AbiViolation("in_mutated".into()), used, false);
    }
    if ret < 0 {
        if opts.canary
            && mem[out_ptr..out_ptr + out_cap]
                .iter()
                .any(|&b| b != abi::OUT_CANARY)
        {
            return (Outcome::AbiViolation("out_err_dirty".into()), used, false);
        }
        return (Outcome::SlotErr(ret), used, false);
    }
    let ret_u = ret as usize;
    if ret_u > out_cap {
        return (Outcome::AbiViolation("ret>out_cap".into()), used, false);
    }
    if opts.canary
        && mem[out_ptr + ret_u..out_ptr + out_cap]
            .iter()
            .any(|&b| b != abi::OUT_CANARY)
    {
        return (Outcome::AbiViolation("out_tail".into()), used, false);
    }
    (
        Outcome::Ok(mem[out_ptr..out_ptr + ret_u].to_vec()),
        used,
        false,
    )
}
// END_BLOCK_PROTOCOL

// START_BLOCK_SLOT
/// An audited, compiled slot. Cheap to call concurrently (`&self`); each F call gets its own Store.
pub struct Slot {
    engine: wasmtime::Engine,
    _ticker: Arc<Ticker>,
    _module: Module,
    pre: InstancePre<StoreData>,
    geometry: Geometry,
    sha256: String,
    report: AuditReport,
}

fn g0b(code: ErrCode, detail: impl Into<String>) -> SbError {
    SbError::new(code, detail)
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slot")
            .field("sha256", &self.sha256)
            .field("geometry", &self.geometry)
            .finish()
    }
}

impl Slot {
    /// sha256 check (if expected given) -> audit::audit -> Module::new -> G0b probe. Nothing unaudited is ever instantiated.
    pub fn load(engine: &Engine, wasm: &[u8], expected_sha256: Option<&str>) -> SbResult<Slot> {
        let sha = abi::sha256_hex(wasm);
        if let Some(want) = expected_sha256
            && !want.eq_ignore_ascii_case(&sha)
        {
            return Err(SbError::new(
                ErrCode::ErrBankHashMismatch,
                format!("expected {want}, got {sha}"),
            ));
        }
        let report = audit::audit(wasm)?;
        let module = Module::new(&engine.inner, wasm)
            .map_err(|e| SbError::new(ErrCode::ErrWasmInvalid, format!("wasmtime compile: {e}")))?;
        let linker: Linker<StoreData> = Linker::new(&engine.inner);
        let pre = linker
            .instantiate_pre(&module)
            .map_err(|e| SbError::new(ErrCode::ErrWasmInvalid, format!("instantiate_pre: {e}")))?;
        let geometry = probe_geometry(&engine.inner, &pre, report.sp_init)?;
        Ok(Slot {
            engine: engine.inner.clone(),
            _ticker: engine._ticker.clone(),
            _module: module,
            pre,
            geometry,
            sha256: sha,
            report,
        })
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    pub fn geometry(&self) -> Geometry {
        self.geometry
    }
    pub fn audit_report(&self) -> &AuditReport {
        &self.report
    }

    fn instantiate(&self) -> wasmtime::Result<(Store<StoreData>, Handles)> {
        let mut store = new_store(&self.engine);
        // instantiation may evaluate const exprs (data offsets) under fuel + epoch accounting; give it fixed
        // budgets (reset and eval each get fresh opts.fuel + epoch deadline afterwards, so this never counts
        // toward fuel_used).
        store.set_fuel(INSTANTIATE_FUEL)?;
        store.set_epoch_deadline(EPOCH_DEADLINE_TICKS);
        let inst = self.pre.instantiate(&mut store)?;
        let h = handles(&mut store, &inst)?;
        Ok((store, h))
    }

    /// F mode: fresh Store + instance per call.
    pub fn call_fresh(&self, input: &[u8], opts: CallOpts) -> (Outcome, CallStats) {
        let t0 = Instant::now();
        let mut stats = CallStats {
            fuel_used: 0,
            fuel_budget: opts.fuel,
            elapsed_ns: 0,
        };
        if input.len() > self.geometry.in_cap as usize {
            stats.elapsed_ns = t0.elapsed().as_nanos() as u64;
            return (Outcome::HostReject(ErrCode::ErrInputTooLarge), stats);
        }
        let out = match self.instantiate() {
            Ok((mut store, h)) => {
                let (o, used, _) =
                    run_protocol(&mut store, &h, &self.geometry, Input::Bytes(input), opts);
                stats.fuel_used = used;
                o
            }
            Err(e) => Outcome::Trap(map_trap(&e)),
        };
        stats.elapsed_ns = t0.elapsed().as_nanos() as u64;
        (out, stats)
    }

    /// ABI probe: calls slot_eval(raw_len) on a fresh instance, bypassing the host length check (canary on).
    pub fn call_raw_len(&self, raw_len: i32, fuel: u64) -> (Outcome, CallStats) {
        let t0 = Instant::now();
        let opts = CallOpts { fuel, canary: true };
        let mut stats = CallStats {
            fuel_used: 0,
            fuel_budget: fuel,
            elapsed_ns: 0,
        };
        let out = match self.instantiate() {
            Ok((mut store, h)) => {
                let (o, used, _) =
                    run_protocol(&mut store, &h, &self.geometry, Input::RawLen(raw_len), opts);
                stats.fuel_used = used;
                o
            }
            Err(e) => Outcome::Trap(map_trap(&e)),
        };
        stats.elapsed_ns = t0.elapsed().as_nanos() as u64;
        (out, stats)
    }

    /// W mode: one reused instance (reset before every eval, memory never wiped).
    pub fn warm(&self) -> SbResult<WarmInstance> {
        let (store, h) = self
            .instantiate()
            .map_err(|e| SbError::new(ErrCode::ErrTrap, format!("warm instantiate: {e}")))?;
        Ok(WarmInstance {
            _ticker: self._ticker.clone(),
            store,
            h,
            geometry: self.geometry,
            poisoned: false,
        })
    }
}

/// G0b: fresh instance, INSTANTIATE_FUEL for active data init then PROBE_FUEL for the six getters, check §3.2 geometry.
fn probe_geometry(
    engine: &wasmtime::Engine,
    pre: &InstancePre<StoreData>,
    sp_init: u32,
) -> SbResult<Geometry> {
    let mut store = new_store(engine);
    let trap = |e: wasmtime::Error| g0b(ErrCode::ErrAbiGeometry, format!("probe trapped: {e}"));
    store.set_fuel(INSTANTIATE_FUEL).map_err(trap)?;
    store.set_epoch_deadline(EPOCH_DEADLINE_TICKS);
    let inst = pre.instantiate(&mut store).map_err(trap)?;
    store.set_fuel(PROBE_FUEL).map_err(trap)?;
    store.set_epoch_deadline(EPOCH_DEADLINE_TICKS);
    let mut get = |name: &str| -> SbResult<i32> {
        let f = inst
            .get_typed_func::<(), i32>(&mut store, name)
            .map_err(trap)?;
        f.call(&mut store, ()).map_err(trap)
    };
    let version = get("slot_abi_version")?;
    if version != abi::ABI_VERSION as i32 {
        return Err(g0b(
            ErrCode::ErrAbiVersion,
            format!("slot_abi_version() = {version}, need {}", abi::ABI_VERSION),
        ));
    }
    let caps = get("slot_cap_flags")?;
    let in_ptr = get("slot_in_ptr")? as u32;
    let in_cap = get("slot_in_cap")? as u32;
    let out_ptr = get("slot_out_ptr")? as u32;
    let out_cap = get("slot_out_cap")? as u32;
    let bad = |what: String| Err(g0b(ErrCode::ErrAbiGeometry, what));
    if caps != abi::CAPS_V1 as i32 {
        return bad(format!("slot_cap_flags() = {caps}, need {}", abi::CAPS_V1));
    }
    if in_cap != abi::IN_CAP || out_cap != abi::OUT_CAP {
        return bad(format!(
            "caps in={in_cap} out={out_cap}, need {}/{}",
            abi::IN_CAP,
            abi::OUT_CAP
        ));
    }
    if !in_ptr.is_multiple_of(16) || !out_ptr.is_multiple_of(16) {
        return bad(format!("unaligned buffers in={in_ptr} out={out_ptr}"));
    }
    if in_ptr < sp_init || out_ptr < sp_init {
        return bad(format!(
            "buffer below sp_init {sp_init}: in={in_ptr} out={out_ptr}"
        ));
    }
    let in_end = in_ptr.checked_add(in_cap);
    let out_end = out_ptr.checked_add(out_cap);
    let (Some(in_end), Some(out_end)) = (in_end, out_end) else {
        return bad("buffer end overflows u32".into());
    };
    if in_end > abi::MEM_BYTES || out_end > abi::MEM_BYTES {
        return bad(format!(
            "buffer past 1 MiB: in_end={in_end} out_end={out_end}"
        ));
    }
    if in_ptr < out_end && out_ptr < in_end {
        return bad(format!(
            "IN [{in_ptr},{in_end}) overlaps OUT [{out_ptr},{out_end})"
        ));
    }
    Ok(Geometry {
        sp_init,
        in_ptr,
        in_cap,
        out_ptr,
        out_cap,
    })
}
// END_BLOCK_SLOT

// START_BLOCK_WARM
/// W-mode instance. After any trap it is poisoned and refuses further calls; recreate via `Slot::warm`.
pub struct WarmInstance {
    _ticker: Arc<Ticker>,
    store: Store<StoreData>,
    h: Handles,
    geometry: Geometry,
    poisoned: bool,
}

impl WarmInstance {
    pub fn call(&mut self, input: &[u8], opts: CallOpts) -> (Outcome, CallStats) {
        let t0 = Instant::now();
        let mut stats = CallStats {
            fuel_used: 0,
            fuel_budget: opts.fuel,
            elapsed_ns: 0,
        };
        if input.len() > self.geometry.in_cap as usize {
            stats.elapsed_ns = t0.elapsed().as_nanos() as u64;
            return (Outcome::HostReject(ErrCode::ErrInputTooLarge), stats);
        }
        if self.poisoned {
            stats.elapsed_ns = t0.elapsed().as_nanos() as u64;
            return (Outcome::AbiViolation("warm_poisoned".into()), stats);
        }
        let (o, used, trapped) = run_protocol(
            &mut self.store,
            &self.h,
            &self.geometry,
            Input::Bytes(input),
            opts,
        );
        self.poisoned = trapped || matches!(o, Outcome::AbiViolation(_));
        stats.fuel_used = used;
        stats.elapsed_ns = t0.elapsed().as_nanos() as u64;
        (o, stats)
    }

    pub fn poisoned(&self) -> bool {
        self.poisoned
    }
}
// END_BLOCK_WARM
