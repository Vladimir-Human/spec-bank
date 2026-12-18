// START_MODULE_CONTRACT
// Module: M-AUDIT — Gate 0 static audit of an untrusted slot .wasm (SPEC.md §3.2, R-SEC-G0, R-PURE).
// Contract: audit(wasm) runs on the exact byte buffer that exec::Slot::load later hands to Module::new
//   (R-SEC-G0.same-buffer). Two phases:
//   (1) classify — wasmparser::Parser payload walk + operator reader, no feature gating, first violation
//       in section order wins and yields its precise ERR_WASM_* code;
//   (2) strict validate — Validator::new_with_features(SB_FEATURES) → ERR_WASM_INVALID.
// Invariants: R-PURE.no-imports .no-start .mem-16-fixed .no-grow .no-float .no-indirect .one-mut-global
//   .no-recursion .size-limits .data-above-sp; R-ABI.exports9; R-SEC-G0.features-shared .caps-derived.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// SB_FEATURES / sb_features()   validator feature set (also mirrored by exec::Engine)
// limits (MAX_*)               §3.2 size limits
// AuditReport, audit()          public entry
// classify()                    phase 1 (sections, exports, opcodes, call graph, data layout)
// op_allowed()                  opcode allowlist
// has_cycle()                   call-graph cycle detection (iterative DFS)
// END_MODULE_MAP

use crate::abi;
use crate::error::{ErrCode, SbError, SbResult};
use wasmparser::{
    BlockType, CompositeInnerType, DataKind, ExternalKind, Operator, Parser, Payload, RefType,
    TableInit, ValType, Validator, WasmFeatures,
};

pub const MAX_WASM_BYTES: usize = 131072;
pub const MAX_BODY_BYTES: usize = 65536;
pub const MAX_FUNCS: u32 = 2000;
pub const MAX_LOCALS: u64 = 50000;
pub const MAX_DATA_BYTES: u64 = 65536;

/// Validator feature bits (= 0x800000005 on wasmparser 0.263, measured at T0).
pub const SB_FEATURES: WasmFeatures = WasmFeatures::MUTABLE_GLOBAL
    .union(WasmFeatures::SIGN_EXTENSION)
    .union(WasmFeatures::BULK_MEMORY_OPT);

pub fn sb_features() -> WasmFeatures {
    SB_FEATURES
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditReport {
    pub sha256: String,
    pub wasm_bytes: usize,
    pub mem_pages: u32,
    pub sp_init: u32,
    pub data_end: u32,
    pub funcs: u32,
    pub caps_derived: u32,
    pub validator_features: u64,
}

fn err(code: ErrCode, detail: impl Into<String>) -> SbError {
    SbError::new(code, detail)
}

fn invalid(e: wasmparser::BinaryReaderError) -> SbError {
    err(ErrCode::ErrWasmInvalid, format!("malformed wasm: {e}"))
}

fn is_float(t: ValType) -> bool {
    matches!(t, ValType::F32 | ValType::F64)
}

/// Value types allowed anywhere (signatures, locals, globals, block types): i32 and i64 only.
fn check_valtype(t: ValType, ctx: &str) -> SbResult<()> {
    match t {
        ValType::I32 | ValType::I64 => Ok(()),
        ValType::F32 | ValType::F64 => Err(err(
            ErrCode::ErrWasmFloatForbidden,
            format!("float type in {ctx}"),
        )),
        other => Err(err(
            ErrCode::ErrWasmOpcodeForbidden,
            format!("value type {other:?} in {ctx}"),
        )),
    }
}

// START_BLOCK_OPCODE_ALLOWLIST
fn op_allowed(op: &Operator) -> bool {
    use Operator as O;
    matches!(
        op,
        O::Unreachable { .. }
            | O::Nop { .. }
            | O::Block { .. }
            | O::Loop { .. }
            | O::If { .. }
            | O::Else { .. }
            | O::End { .. }
            | O::Br { .. }
            | O::BrIf { .. }
            | O::BrTable { .. }
            | O::Return { .. }
            | O::Call { .. }
            | O::Drop { .. }
            | O::Select { .. }
            | O::LocalGet { .. }
            | O::LocalSet { .. }
            | O::LocalTee { .. }
            | O::GlobalGet { .. }
            | O::GlobalSet { .. }
            | O::I32Load { .. }
            | O::I64Load { .. }
            | O::I32Load8S { .. }
            | O::I32Load8U { .. }
            | O::I32Load16S { .. }
            | O::I32Load16U { .. }
            | O::I64Load8S { .. }
            | O::I64Load8U { .. }
            | O::I64Load16S { .. }
            | O::I64Load16U { .. }
            | O::I64Load32S { .. }
            | O::I64Load32U { .. }
            | O::I32Store { .. }
            | O::I64Store { .. }
            | O::I32Store8 { .. }
            | O::I32Store16 { .. }
            | O::I64Store8 { .. }
            | O::I64Store16 { .. }
            | O::I64Store32 { .. }
            | O::MemorySize { .. }
            | O::MemoryCopy { .. }
            | O::MemoryFill { .. }
            | O::I32Const { .. }
            | O::I64Const { .. }
            | O::I32Eqz { .. }
            | O::I32Eq { .. }
            | O::I32Ne { .. }
            | O::I32LtS { .. }
            | O::I32LtU { .. }
            | O::I32GtS { .. }
            | O::I32GtU { .. }
            | O::I32LeS { .. }
            | O::I32LeU { .. }
            | O::I32GeS { .. }
            | O::I32GeU { .. }
            | O::I64Eqz { .. }
            | O::I64Eq { .. }
            | O::I64Ne { .. }
            | O::I64LtS { .. }
            | O::I64LtU { .. }
            | O::I64GtS { .. }
            | O::I64GtU { .. }
            | O::I64LeS { .. }
            | O::I64LeU { .. }
            | O::I64GeS { .. }
            | O::I64GeU { .. }
            | O::I32Clz { .. }
            | O::I32Ctz { .. }
            | O::I32Popcnt { .. }
            | O::I32Add { .. }
            | O::I32Sub { .. }
            | O::I32Mul { .. }
            | O::I32DivS { .. }
            | O::I32DivU { .. }
            | O::I32RemS { .. }
            | O::I32RemU { .. }
            | O::I32And { .. }
            | O::I32Or { .. }
            | O::I32Xor { .. }
            | O::I32Shl { .. }
            | O::I32ShrS { .. }
            | O::I32ShrU { .. }
            | O::I32Rotl { .. }
            | O::I32Rotr { .. }
            | O::I64Clz { .. }
            | O::I64Ctz { .. }
            | O::I64Popcnt { .. }
            | O::I64Add { .. }
            | O::I64Sub { .. }
            | O::I64Mul { .. }
            | O::I64DivS { .. }
            | O::I64DivU { .. }
            | O::I64RemS { .. }
            | O::I64RemU { .. }
            | O::I64And { .. }
            | O::I64Or { .. }
            | O::I64Xor { .. }
            | O::I64Shl { .. }
            | O::I64ShrS { .. }
            | O::I64ShrU { .. }
            | O::I64Rotl { .. }
            | O::I64Rotr { .. }
            | O::I32WrapI64 { .. }
            | O::I64ExtendI32S { .. }
            | O::I64ExtendI32U { .. }
            | O::I32Extend8S { .. }
            | O::I32Extend16S { .. }
            | O::I64Extend8S { .. }
            | O::I64Extend16S { .. }
            | O::I64Extend32S { .. }
    )
}

fn check_blocktype(bt: BlockType, fidx: u32) -> SbResult<()> {
    match bt {
        BlockType::Empty => Ok(()),
        BlockType::Type(t) => check_valtype(t, &format!("block type of func {fidx}")),
        BlockType::FuncType(_) => Err(err(
            ErrCode::ErrWasmOpcodeForbidden,
            format!("multi-value block type in func {fidx}"),
        )),
    }
}
// END_BLOCK_OPCODE_ALLOWLIST

/// Some(f) if the directed call graph (edges[f] = callees) has a cycle through f (incl. self-loops).
fn has_cycle(edges: &[Vec<u32>]) -> Option<u32> {
    let n = edges.len();
    let mut color = vec![0u8; n]; // 0 white, 1 grey, 2 black
    for start in 0..n {
        if color[start] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        color[start] = 1;
        while let Some(top) = stack.last_mut() {
            let (node, next) = (top.0, top.1);
            if next < edges[node].len() {
                top.1 += 1;
                let callee = edges[node][next] as usize;
                if callee >= n {
                    continue; // phase 2 rejects bad indices
                }
                match color[callee] {
                    0 => {
                        color[callee] = 1;
                        stack.push((callee, 0));
                    }
                    1 => return Some(callee as u32),
                    _ => {}
                }
            } else {
                color[node] = 2;
                stack.pop();
            }
        }
    }
    None
}

// START_BLOCK_CLASSIFY
struct Classified {
    sp_init: u32,
    data_end: u32,
    funcs: u32,
}

fn const_i32(expr: &wasmparser::ConstExpr) -> Option<i32> {
    let mut r = expr.get_operators_reader();
    let v = match r.read().ok()? {
        Operator::I32Const { value } => value,
        _ => return None,
    };
    match r.read().ok()? {
        Operator::End => {}
        _ => return None,
    }
    if r.eof() { Some(v) } else { None }
}

fn classify(wasm: &[u8]) -> SbResult<Classified> {
    let mut func_types: Vec<(Vec<ValType>, Vec<ValType>)> = Vec::new();
    let mut func_sigs: Vec<u32> = Vec::new();
    let mut memories = 0u32;
    let mut tables = 0u32;
    let mut globals = 0u32;
    let mut sp_init: Option<u32> = None;
    let mut exports_seen = false;
    let mut edges: Vec<Vec<u32>> = Vec::new();
    let mut data_total: u64 = 0;
    let mut data_end: u32 = 0;
    let mut code_index: u32 = 0;

    for payload in Parser::new(0).parse_all(wasm) {
        let payload = payload.map_err(invalid)?;
        match payload {
            Payload::Version { encoding, .. } => {
                if encoding != wasmparser::Encoding::Module {
                    return Err(err(ErrCode::ErrWasmInvalid, "not a core wasm module"));
                }
            }
            Payload::TypeSection(r) => {
                for rg in r {
                    let rg = rg.map_err(invalid)?;
                    for st in rg.into_types() {
                        match &st.composite_type.inner {
                            CompositeInnerType::Func(ft) => {
                                for &t in ft.params().iter().chain(ft.results()) {
                                    check_valtype(t, "function signature")?;
                                }
                                func_types.push((ft.params().to_vec(), ft.results().to_vec()));
                            }
                            _ => {
                                return Err(err(
                                    ErrCode::ErrWasmOpcodeForbidden,
                                    "non-function (GC) type",
                                ));
                            }
                        }
                    }
                }
            }
            Payload::ImportSection(r) => {
                if r.count() > 0 {
                    return Err(err(
                        ErrCode::ErrWasmImportForbidden,
                        format!("{} import(s)", r.count()),
                    ));
                }
            }
            Payload::FunctionSection(r) => {
                if r.count() > MAX_FUNCS {
                    return Err(err(
                        ErrCode::ErrWasmTooLarge,
                        format!("{} functions > {MAX_FUNCS}", r.count()),
                    ));
                }
                for t in r {
                    func_sigs.push(t.map_err(invalid)?);
                }
            }
            Payload::TableSection(r) => {
                for t in r {
                    let t = t.map_err(invalid)?;
                    tables += 1;
                    let ok = tables <= 1
                        && t.ty.element_type == RefType::FUNCREF
                        && !t.ty.table64
                        && !t.ty.shared
                        && matches!(t.ty.maximum, Some(m) if m <= 1)
                        && t.ty.initial <= 1
                        && matches!(t.init, TableInit::RefNull);
                    if !ok {
                        return Err(err(
                            ErrCode::ErrWasmTableForbidden,
                            format!("table {:?} not allowed", t.ty),
                        ));
                    }
                }
            }
            Payload::MemorySection(r) => {
                for m in r {
                    let m = m.map_err(invalid)?;
                    memories += 1;
                    let ok = memories == 1
                        && !m.memory64
                        && !m.shared
                        && m.page_size_log2.is_none()
                        && m.initial == abi::MEM_PAGES as u64
                        && m.maximum == Some(abi::MEM_PAGES as u64);
                    if !ok {
                        return Err(err(
                            ErrCode::ErrWasmMemoryLimit,
                            format!("memory {m:?} (need exactly one 16/16 page memory)"),
                        ));
                    }
                }
            }
            Payload::TagSection(_) => {
                return Err(err(
                    ErrCode::ErrWasmOpcodeForbidden,
                    "tag section (exceptions)",
                ));
            }
            Payload::GlobalSection(r) => {
                for g in r {
                    let g = g.map_err(invalid)?;
                    globals += 1;
                    if is_float(g.ty.content_type) {
                        return Err(err(ErrCode::ErrWasmFloatForbidden, "float global"));
                    }
                    let init = const_i32(&g.init_expr);
                    let ok = globals == 1
                        && g.ty.content_type == ValType::I32
                        && g.ty.mutable
                        && !g.ty.shared
                        && init == Some(abi::STACK_SIZE as i32);
                    if !ok {
                        return Err(err(
                            ErrCode::ErrWasmGlobalForbidden,
                            format!(
                                "global #{globals}: need exactly one mutable i32 = {} (stack pointer)",
                                abi::STACK_SIZE
                            ),
                        ));
                    }
                    sp_init = Some(abi::STACK_SIZE);
                }
            }
            Payload::ExportSection(r) => {
                exports_seen = true;
                let mut seen: Vec<&str> = Vec::new();
                for e in r {
                    let e = e.map_err(invalid)?;
                    if seen.contains(&e.name) {
                        return Err(err(
                            ErrCode::ErrWasmExportMismatch,
                            format!("duplicate export {:?}", e.name),
                        ));
                    }
                    seen.push(e.name);
                    match e.kind {
                        ExternalKind::Global => {
                            return Err(err(
                                ErrCode::ErrWasmGlobalForbidden,
                                format!("exported global {:?}", e.name),
                            ));
                        }
                        ExternalKind::Table => {
                            return Err(err(
                                ErrCode::ErrWasmTableForbidden,
                                format!("exported table {:?}", e.name),
                            ));
                        }
                        ExternalKind::Memory => {
                            if e.name != abi::EXPORT_MEMORY || e.index != 0 {
                                return Err(err(
                                    ErrCode::ErrWasmExportMismatch,
                                    format!("memory export {:?}", e.name),
                                ));
                            }
                        }
                        ExternalKind::Func => {
                            let Some(&(_, np, nr)) =
                                abi::EXPORT_FUNCS.iter().find(|(n, _, _)| *n == e.name)
                            else {
                                return Err(err(
                                    ErrCode::ErrWasmExportMismatch,
                                    format!("unexpected export {:?}", e.name),
                                ));
                            };
                            let sig = func_sigs
                                .get(e.index as usize)
                                .and_then(|&t| func_types.get(t as usize))
                                .ok_or_else(|| {
                                    err(
                                        ErrCode::ErrWasmExportMismatch,
                                        format!("export {:?} has no signature", e.name),
                                    )
                                })?;
                            let want_p = vec![ValType::I32; np as usize];
                            let want_r = vec![ValType::I32; nr as usize];
                            if sig.0 != want_p || sig.1 != want_r {
                                return Err(err(
                                    ErrCode::ErrWasmExportMismatch,
                                    format!("export {:?} signature {:?}", e.name, sig),
                                ));
                            }
                        }
                        _ => {
                            return Err(err(
                                ErrCode::ErrWasmExportMismatch,
                                format!("unexpected export kind {:?}", e.name),
                            ));
                        }
                    }
                }
                let want = abi::EXPORT_FUNCS.len() + 1;
                if seen.len() != want {
                    return Err(err(
                        ErrCode::ErrWasmExportMismatch,
                        format!("{} exports, need exactly {want}", seen.len()),
                    ));
                }
            }
            Payload::StartSection { func, .. } => {
                return Err(err(
                    ErrCode::ErrWasmStartSectionForbidden,
                    format!("start function {func}"),
                ));
            }
            Payload::ElementSection(r) => {
                if r.count() > 0 {
                    return Err(err(
                        ErrCode::ErrWasmTableForbidden,
                        format!("{} element segment(s)", r.count()),
                    ));
                }
            }
            Payload::DataCountSection { .. } => {}
            Payload::CodeSectionStart { count, .. } => {
                if count > MAX_FUNCS {
                    return Err(err(
                        ErrCode::ErrWasmTooLarge,
                        format!("{count} function bodies > {MAX_FUNCS}"),
                    ));
                }
                edges = vec![Vec::new(); count as usize];
            }
            Payload::CodeSectionEntry(body) => {
                let fidx = code_index;
                code_index += 1;
                let blen = body.range().end - body.range().start;
                if blen > MAX_BODY_BYTES as u64 {
                    return Err(err(
                        ErrCode::ErrWasmTooLarge,
                        format!("func {fidx} body {blen} B > {MAX_BODY_BYTES}"),
                    ));
                }
                let mut nlocals: u64 = 0;
                for l in body.get_locals_reader().map_err(invalid)? {
                    let (n, t) = l.map_err(invalid)?;
                    nlocals += n as u64;
                    if nlocals > MAX_LOCALS {
                        return Err(err(
                            ErrCode::ErrWasmTooLarge,
                            format!("func {fidx}: > {MAX_LOCALS} locals"),
                        ));
                    }
                    check_valtype(t, &format!("locals of func {fidx}"))?;
                }
                let mut ops = body.get_operators_reader().map_err(invalid)?;
                while !ops.eof() {
                    let op = ops.read().map_err(invalid)?;
                    if !op_allowed(&op) {
                        let name = format!("{op:?}");
                        let short: String =
                            name.chars().take_while(|c| c.is_alphanumeric()).collect();
                        let code = if short.contains("F32") || short.contains("F64") {
                            ErrCode::ErrWasmFloatForbidden
                        } else {
                            ErrCode::ErrWasmOpcodeForbidden
                        };
                        return Err(err(code, format!("opcode {short} in func {fidx}")));
                    }
                    match op {
                        Operator::Block { blockty }
                        | Operator::Loop { blockty }
                        | Operator::If { blockty } => check_blocktype(blockty, fidx)?,
                        Operator::Call { function_index } => {
                            if let Some(e) = edges.get_mut(fidx as usize) {
                                e.push(function_index);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Payload::DataSection(r) => {
                for d in r {
                    let d = d.map_err(invalid)?;
                    let len = d.data.len() as u64;
                    match d.kind {
                        DataKind::Passive => {
                            return Err(err(ErrCode::ErrWasmDataLayout, "passive data segment"));
                        }
                        DataKind::Active {
                            memory_index,
                            offset_expr,
                        } => {
                            let off = const_i32(&offset_expr).ok_or_else(|| {
                                err(
                                    ErrCode::ErrWasmDataLayout,
                                    "data offset is not a single i32.const",
                                )
                            })?;
                            let off = off as u32 as u64;
                            let sp = sp_init.unwrap_or(abi::STACK_SIZE) as u64;
                            if memory_index != 0 {
                                return Err(err(
                                    ErrCode::ErrWasmDataLayout,
                                    format!(
                                        "data segment targets unsupported memory index {memory_index}"
                                    ),
                                ));
                            }
                            if off < sp {
                                return Err(err(
                                    ErrCode::ErrWasmDataLayout,
                                    format!("data offset {off} below sp_init {sp}"),
                                ));
                            }
                            let end = off + len;
                            if end > abi::MEM_BYTES as u64 {
                                return Err(err(
                                    ErrCode::ErrWasmDataLayout,
                                    format!("data end {end} > 1 MiB"),
                                ));
                            }
                            data_total += len;
                            if data_total > MAX_DATA_BYTES {
                                return Err(err(
                                    ErrCode::ErrWasmDataLayout,
                                    format!("total data {data_total} B > {MAX_DATA_BYTES}"),
                                ));
                            }
                            data_end = data_end.max(end as u32);
                        }
                    }
                }
            }
            Payload::CustomSection(c) => {
                return Err(err(
                    ErrCode::ErrWasmTooLarge,
                    format!("custom section {:?}", c.name()),
                ));
            }
            Payload::End(_) => {}
            other => {
                return Err(err(
                    ErrCode::ErrWasmInvalid,
                    format!("unexpected {} section", payload_name(&other)),
                ));
            }
        }
    }

    if memories != 1 {
        return Err(err(ErrCode::ErrWasmMemoryLimit, "no memory defined"));
    }
    let Some(sp) = sp_init else {
        return Err(err(
            ErrCode::ErrWasmGlobalForbidden,
            "missing stack-pointer global",
        ));
    };
    if !exports_seen {
        return Err(err(ErrCode::ErrWasmExportMismatch, "no export section"));
    }
    if let Some(f) = has_cycle(&edges) {
        return Err(err(
            ErrCode::ErrWasmRecursion,
            format!("call-graph cycle through func {f}"),
        ));
    }
    Ok(Classified {
        sp_init: sp,
        data_end: data_end.max(sp),
        funcs: func_sigs.len() as u32,
    })
}

fn payload_name(p: &Payload) -> &'static str {
    match p {
        Payload::ModuleSection { .. } => "module",
        Payload::InstanceSection(_) => "instance",
        Payload::CoreTypeSection(_) => "core type",
        Payload::ComponentSection { .. } => "component",
        Payload::UnknownSection { .. } => "unknown",
        _ => "other",
    }
}
// END_BLOCK_CLASSIFY

// START_BLOCK_AUDIT
/// Gate 0. Never instantiates anything. Same buffer in, report out.
pub fn audit(wasm: &[u8]) -> SbResult<AuditReport> {
    if wasm.len() > MAX_WASM_BYTES {
        return Err(err(
            ErrCode::ErrWasmTooLarge,
            format!("{} B > {MAX_WASM_BYTES}", wasm.len()),
        ));
    }
    let c = classify(wasm)?;
    Validator::new_with_features(SB_FEATURES)
        .validate_all(wasm)
        .map_err(|e| err(ErrCode::ErrWasmInvalid, format!("strict validation: {e}")))?;
    Ok(AuditReport {
        sha256: abi::sha256_hex(wasm),
        wasm_bytes: wasm.len(),
        mem_pages: abi::MEM_PAGES,
        sp_init: c.sp_init,
        data_end: c.data_end,
        funcs: c.funcs,
        // no imports => PURE; STATELESS capability reported here; finite G2 replay exercises it (D4, D17).
        caps_derived: abi::CAP_PURE | abi::CAP_STATELESS,
        validator_features: SB_FEATURES.bits(),
    })
}
// END_BLOCK_AUDIT

#[cfg(test)]
mod cycle_tests {
    use super::has_cycle;

    /// Independent cycle oracle via Warshall transitive closure over non-empty walks (length >= 1).
    fn warshall_cycle_vertices(n: usize, edges: &[Vec<u32>]) -> Vec<bool> {
        let mut reach = vec![vec![false; n]; n];
        for (u, callees) in edges.iter().enumerate() {
            for &v in callees {
                let v = v as usize;
                if v < n {
                    reach[u][v] = true;
                }
            }
        }
        for k in 0..n {
            for i in 0..n {
                if !reach[i][k] {
                    continue;
                }
                for j in 0..n {
                    if reach[k][j] {
                        reach[i][j] = true;
                    }
                }
            }
        }
        (0..n).map(|v| reach[v][v]).collect()
    }

    #[test]
    fn has_cycle_exhaustive_up_to_3_nodes() {
        let mut checked_n3 = 0usize;
        let mut cyclic_n3 = 0usize;
        for n in 0..=3usize {
            let total_graphs = 1u32 << (n * n);
            if n == 3 {
                assert_eq!(total_graphs, 512);
            }
            for mask in 0..total_graphs {
                let mut edges = vec![Vec::new(); n];
                for (u, row) in edges.iter_mut().enumerate() {
                    for v in 0..n {
                        let bit = u * n + v;
                        if ((mask >> bit) & 1) != 0 {
                            row.push(v as u32);
                        }
                    }
                }
                let cycle_verts = warshall_cycle_vertices(n, &edges);
                let oracle_has_cycle = cycle_verts.iter().any(|&b| b);
                let got = has_cycle(&edges);
                assert_eq!(
                    got.is_some(),
                    oracle_has_cycle,
                    "has_cycle mismatch for n={n} mask={mask:#x} edges={edges:?}: got={got:?} oracle={oracle_has_cycle}"
                );
                if let Some(witness) = got {
                    let w = witness as usize;
                    assert!(
                        w < n && cycle_verts[w],
                        "has_cycle returned non-cycle witness {witness} for n={n} mask={mask:#x} edges={edges:?}"
                    );
                }
                if n == 3 {
                    checked_n3 += 1;
                    if oracle_has_cycle {
                        cyclic_n3 += 1;
                    }
                }
            }
        }
        assert_eq!(checked_n3, 512);
        // Out of 512 labeled directed graphs on 3 nodes (with self-loops), exactly 25 are DAGs
        // (18 + 6 + 1 = 25), so 487 contain at least one directed cycle.
        assert_eq!(cyclic_n3, 487);

        // Out-of-range callee indices (rejected later by phase 2 validator) and duplicate edges
        // must not panic and must preserve cycle classification on in-range vertices.
        assert_eq!(has_cycle(&[vec![99, 1, 1], vec![42]]), None);
        assert_eq!(has_cycle(&[vec![99, 1, 1], vec![0, 55]]), Some(0));
    }
}
