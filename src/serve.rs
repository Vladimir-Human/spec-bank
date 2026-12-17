// START_MODULE_CONTRACT
// Module: M-SERVE (src/serve.rs)
// Purpose: Persistent stdio IPC server (`specbank serve --stdio [--binary|--ndjson]`) powered
//   by `SlotRuntime`, implementing the frozen 24-byte LE `SBX1` framing protocol and diagnostic
//   `--ndjson` mode (SPEC-V2.md §2.3).
// Scope:
//   - Strictly read-only (`SlotRuntime::open_readonly`); zero stray stdout bytes.
//   - Pre-allocation frame caps: req body <= 16 MiB, resp body <= 32 MiB, pilot <= 128 B,
//     ndjson line <= 32 MiB.
//   - Strict monotonic `id` from 1; unknown op/flags or truncated frame fails closed and terminates.
//   - Clean stdin EOF exits 0 immediately (< 100 ms).
// Depends: M-RUNTIME, M-ERROR, M-ABI, M-EXEC, M-PILOT
// Links: R-SDK.node-ipc-parity, R-SDK.read-only-runtime, R-SDK.one-snapshot-batch,
//   R-SDK.live-reload-monotonic
// Keywords: SBX1, stdio IPC, binary framing, ndjson, BigInt decimal strings, stdin EOF
// END_MODULE_CONTRACT
// START_MODULE_MAP
// ServeMode, ServeOpts       CLI configuration types for `specbank serve`
// run_stdio                  top-level stdio server entrypoint
// serve_binary_io            SBX1 24-byte binary framing loop over generic Read/Write
// serve_ndjson_io            diagnostic NDJSON framing loop over generic BufRead/Write
// END_MODULE_MAP

use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::abi;
use crate::custom;
use crate::error::{ErrCode, SbError, SbResult};
use crate::exec::Outcome;
use crate::pilot;
use crate::runtime::{
    self, MAX_BATCH_IN, MAX_BATCH_OUT, MAX_PILOT_BYTES, MAX_SINGLE_IN, SB_EMBED_ABI_VERSION,
    SB_RC_BAD_ARG, SB_RC_BAD_FORMAT, SB_RC_LIMIT, SB_RC_OK, SlotRuntime, bank_pos_u8,
    encode_meta_le, encode_outcome_fields, map_sb_error_rc, sanitize_error_msg, status_u8,
};

pub const SBX1_MAGIC: &[u8; 4] = b"SBX1";
pub const SBX1_HEADER_LEN: usize = 24;
pub const SBX1_PROTOCOL_CAPS: u32 = 0x0F;

pub const SB_OP_HELLO: u16 = 1;
pub const SB_OP_EVAL: u16 = 2;
pub const SB_OP_EVAL_BATCH: u16 = 3;
pub const SB_OP_RELOAD: u16 = 4;
pub const SB_OP_STATUS: u16 = 5;
pub const SB_OP_CLOSE: u16 = 6;

pub const SBX_FLAG_REQ: u16 = 0;
pub const SBX_FLAG_RESP: u16 = 1;

pub const MAX_IPC_REQ_BODY: usize = MAX_BATCH_IN; // 16 MiB
pub const MAX_IPC_RESP_BODY: usize = MAX_BATCH_OUT; // 32 MiB
pub const MAX_NDJSON_LINE: usize = 32 * 1024 * 1024; // 32 MiB

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeMode {
    Binary,
    Ndjson,
}

#[derive(Debug, Clone)]
pub struct ServeOpts {
    pub root: PathBuf,
    pub state: Option<PathBuf>,
    pub pilots_dir: Option<PathBuf>,
    pub mode: ServeMode,
}

/// Top-level `specbank serve --stdio [--binary|--ndjson]` entrypoint.
/// Zero stray stdout writes; exits `Ok(())` immediately on stdin EOF or `CLOSE`.
pub fn run_stdio(opts: ServeOpts) -> SbResult<()> {
    let rt = SlotRuntime::open_readonly(
        &opts.root,
        opts.state.as_deref(),
        opts.pilots_dir.as_deref(),
    )?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    match opts.mode {
        ServeMode::Binary => {
            let mut inp = BufReader::with_capacity(64 * 1024, stdin.lock());
            serve_binary_io(&rt, &mut inp, &mut out)
        }
        ServeMode::Ndjson => {
            let mut inp = BufReader::with_capacity(64 * 1024, stdin.lock());
            serve_ndjson_io(&rt, &mut inp, &mut out)
        }
    }
}

// START_BLOCK_BINARY_SBX1
enum HeaderRead {
    Eof,
    Header([u8; SBX1_HEADER_LEN]),
}

fn read_sbx1_header<R: Read>(reader: &mut R) -> SbResult<HeaderRead> {
    let mut hdr = [0u8; SBX1_HEADER_LEN];
    let mut got = 0usize;
    while got < SBX1_HEADER_LEN {
        match reader.read(&mut hdr[got..]) {
            Ok(0) => {
                if got == 0 {
                    return Ok(HeaderRead::Eof);
                }
                return Err(SbError::new(
                    ErrCode::ErrDotReplyMalformed,
                    format!("truncated SBX1 header: read {got} of {SBX1_HEADER_LEN} bytes"),
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(SbError::from(e)),
        }
    }
    Ok(HeaderRead::Header(hdr))
}

#[inline]
fn allocate_sbx1_body(len: usize) -> Vec<u8> {
    vec![0u8; len]
}

fn read_exact_body_with<R: Read, F: FnMut(usize) -> Vec<u8>>(
    reader: &mut R,
    len: usize,
    alloc_body: &mut F,
) -> SbResult<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let mut buf = alloc_body(len);
    debug_assert_eq!(buf.len(), len);
    let mut got = 0usize;
    while got < len {
        match reader.read(&mut buf[got..]) {
            Ok(0) => {
                return Err(SbError::new(
                    ErrCode::ErrDotReplyMalformed,
                    format!("truncated SBX1 body: read {got} of {len} bytes"),
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(SbError::from(e)),
        }
    }
    Ok(buf)
}

fn write_sbx1_response<W: Write>(
    writer: &mut W,
    op: u16,
    id: u64,
    rc: i32,
    body: &[u8],
) -> SbResult<()> {
    if body.len() > MAX_IPC_RESP_BODY {
        let msg = b"response body exceeds 32 MiB limit";
        return write_sbx1_response(writer, op, id, SB_RC_LIMIT, msg);
    }
    let mut hdr = [0u8; SBX1_HEADER_LEN];
    hdr[0..4].copy_from_slice(SBX1_MAGIC);
    hdr[4..6].copy_from_slice(&op.to_le_bytes());
    hdr[6..8].copy_from_slice(&SBX_FLAG_RESP.to_le_bytes());
    hdr[8..16].copy_from_slice(&id.to_le_bytes());
    hdr[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
    hdr[20..24].copy_from_slice(&rc.to_le_bytes());
    writer.write_all(&hdr)?;
    if !body.is_empty() {
        writer.write_all(body)?;
    }
    writer.flush()?;
    Ok(())
}

fn err_resp(err: &SbError) -> (i32, Vec<u8>) {
    (
        map_sb_error_rc(err),
        sanitize_error_msg(&err.detail).into_bytes(),
    )
}

fn parse_pilot_utf8(bytes: &[u8]) -> Result<&str, (i32, Vec<u8>)> {
    if bytes.is_empty() {
        return Err((SB_RC_BAD_ARG, b"pilot name must not be empty".to_vec()));
    }
    if bytes.len() > MAX_PILOT_BYTES {
        return Err((SB_RC_LIMIT, b"pilot name length out of range".to_vec()));
    }
    std::str::from_utf8(bytes)
        .map_err(|_| (SB_RC_BAD_FORMAT, b"pilot name is not valid UTF-8".to_vec()))
}

/// Runs the `SBX1` 24-byte LE binary-framed RPC loop over arbitrary `Read`/`Write` streams.
pub fn serve_binary_io<R: Read, W: Write>(
    rt: &SlotRuntime,
    reader: &mut R,
    writer: &mut W,
) -> SbResult<()> {
    serve_binary_io_with_hooks(rt, reader, writer, MAX_IPC_REQ_BODY, allocate_sbx1_body)
}

#[doc(hidden)]
pub fn serve_binary_io_with_hooks<R: Read, W: Write, F: FnMut(usize) -> Vec<u8>>(
    rt: &SlotRuntime,
    reader: &mut R,
    writer: &mut W,
    max_req_body: usize,
    mut alloc_body: F,
) -> SbResult<()> {
    let mut last_id: u64 = 0;

    loop {
        let hdr = match read_sbx1_header(reader)? {
            HeaderRead::Eof => return Ok(()),
            HeaderRead::Header(h) => h,
        };
        if &hdr[0..4] != SBX1_MAGIC {
            return Err(SbError::new(
                ErrCode::ErrDotReplyMalformed,
                "invalid SBX1 magic",
            ));
        }
        let op = u16::from_le_bytes(hdr[4..6].try_into().unwrap());
        let flags = u16::from_le_bytes(hdr[6..8].try_into().unwrap());
        let id = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let body_len = u32::from_le_bytes(hdr[16..20].try_into().unwrap()) as usize;
        let req_rc = i32::from_le_bytes(hdr[20..24].try_into().unwrap());

        if flags != SBX_FLAG_REQ || req_rc != 0 {
            return Err(SbError::new(
                ErrCode::ErrDotReplyMalformed,
                format!("invalid SBX1 request flags={flags} rc={req_rc}"),
            ));
        }
        if !(SB_OP_HELLO..=SB_OP_CLOSE).contains(&op) {
            return Err(SbError::new(
                ErrCode::ErrDotReplyMalformed,
                format!("unknown SBX1 op={op}"),
            ));
        }
        if (last_id == 0 && id != 1) || id <= last_id {
            return Err(SbError::new(
                ErrCode::ErrDotReplyMalformed,
                format!(
                    "invalid SBX1 id={id} (last={last_id}; must start at 1 and strictly increase)"
                ),
            ));
        }
        if body_len > max_req_body {
            return Err(SbError::new(
                ErrCode::ErrInputTooLarge,
                format!("SBX1 request body_len={body_len} exceeds {max_req_body}"),
            ));
        }
        last_id = id;

        let body = read_exact_body_with(reader, body_len, &mut alloc_body)?;

        match op {
            SB_OP_HELLO => {
                if body.len() != 4 {
                    write_sbx1_response(
                        writer,
                        op,
                        id,
                        SB_RC_BAD_FORMAT,
                        b"HELLO requires 4 B abi_ver",
                    )?;
                    continue;
                }
                let abi_ver = u32::from_le_bytes(body[0..4].try_into().unwrap());
                if abi_ver != SB_EMBED_ABI_VERSION {
                    write_sbx1_response(writer, op, id, SB_RC_BAD_ARG, b"unsupported abi_ver")?;
                    continue;
                }
                let mut resp = [0u8; 8];
                resp[0..4].copy_from_slice(&SB_EMBED_ABI_VERSION.to_le_bytes());
                resp[4..8].copy_from_slice(&SBX1_PROTOCOL_CAPS.to_le_bytes());
                write_sbx1_response(writer, op, id, SB_RC_OK, &resp)?;
            }
            SB_OP_EVAL => {
                let (rc, resp) = handle_binary_eval(rt, &body);
                write_sbx1_response(writer, op, id, rc, &resp)?;
            }
            SB_OP_EVAL_BATCH => {
                let (rc, resp) = handle_binary_eval_batch(rt, &body);
                write_sbx1_response(writer, op, id, rc, &resp)?;
            }
            SB_OP_RELOAD => {
                let (rc, resp) = handle_binary_reload(rt, &body);
                write_sbx1_response(writer, op, id, rc, &resp)?;
            }
            SB_OP_STATUS => {
                let (rc, resp) = handle_binary_status(rt, &body);
                write_sbx1_response(writer, op, id, rc, &resp)?;
            }
            SB_OP_CLOSE => {
                if !body.is_empty() {
                    write_sbx1_response(
                        writer,
                        op,
                        id,
                        SB_RC_BAD_FORMAT,
                        b"CLOSE expects empty body",
                    )?;
                    return Err(SbError::new(
                        ErrCode::ErrDotReplyMalformed,
                        "CLOSE frame had non-empty body",
                    ));
                }
                write_sbx1_response(writer, op, id, SB_RC_OK, &[])?;
                return Ok(());
            }
            _ => unreachable!(),
        }
    }
}

fn handle_binary_eval(rt: &SlotRuntime, body: &[u8]) -> (i32, Vec<u8>) {
    if body.len() < 10 {
        return (SB_RC_BAD_FORMAT, b"EVAL request too short".to_vec());
    }
    let pilot_len = u16::from_le_bytes(body[0..2].try_into().unwrap()) as usize;
    let eval_flags = u32::from_le_bytes(body[2..6].try_into().unwrap());
    let in_len = u32::from_le_bytes(body[6..10].try_into().unwrap()) as usize;
    if in_len > MAX_SINGLE_IN {
        return (SB_RC_LIMIT, b"EVAL input exceeds 1 MiB".to_vec());
    }
    let expected = match 10usize
        .checked_add(pilot_len)
        .and_then(|v| v.checked_add(in_len))
    {
        Some(v) => v,
        None => return (SB_RC_BAD_FORMAT, b"EVAL length overflow".to_vec()),
    };
    if expected != body.len() {
        return (SB_RC_BAD_FORMAT, b"EVAL frame length mismatch".to_vec());
    }
    let pilot_str = match parse_pilot_utf8(&body[10..10 + pilot_len]) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let key = match rt.parse_pilot(pilot_str) {
        Ok(k) => k,
        Err(e) => return err_resp(&e),
    };
    let input = &body[10 + pilot_len..];
    match rt.eval_one(&key, input, eval_flags) {
        Ok((snap, outcome, stats, used_warm)) => {
            let meta = encode_meta_le(&snap, &outcome, &stats, used_warm);
            let payload: &[u8] = match &outcome {
                Outcome::Ok(bytes) => bytes.as_slice(),
                _ => &[],
            };
            let mut out = Vec::with_capacity(64 + payload.len());
            out.extend_from_slice(&meta);
            out.extend_from_slice(payload);
            (SB_RC_OK, out)
        }
        Err(e) => err_resp(&e),
    }
}

fn handle_binary_eval_batch(rt: &SlotRuntime, body: &[u8]) -> (i32, Vec<u8>) {
    if body.len() < 6 {
        return (SB_RC_BAD_FORMAT, b"EVAL_BATCH request too short".to_vec());
    }
    let pilot_len = u16::from_le_bytes(body[0..2].try_into().unwrap()) as usize;
    let eval_flags = u32::from_le_bytes(body[2..6].try_into().unwrap());
    let pilot_end = match 6usize.checked_add(pilot_len) {
        Some(v) if v <= body.len() => v,
        _ => {
            return (
                SB_RC_BAD_FORMAT,
                b"EVAL_BATCH pilot_len out of bounds".to_vec(),
            );
        }
    };
    let pilot_str = match parse_pilot_utf8(&body[6..pilot_end]) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let key = match rt.parse_pilot(pilot_str) {
        Ok(k) => k,
        Err(e) => return err_resp(&e),
    };
    let sbq1 = &body[pilot_end..];
    let max_sbq1 = MAX_BATCH_IN.saturating_sub(6 + pilot_str.len());
    if sbq1.len() > max_sbq1 {
        return (
            SB_RC_LIMIT,
            b"EVAL_BATCH SBQ1 body exceeds framed 16 MiB limit".to_vec(),
        );
    }
    match rt.eval_batch(&key, sbq1, eval_flags) {
        Ok(sbr1) => (SB_RC_OK, sbr1),
        Err(e) => err_resp(&e),
    }
}

fn handle_binary_reload(rt: &SlotRuntime, body: &[u8]) -> (i32, Vec<u8>) {
    if body.len() < 4 {
        return (SB_RC_BAD_FORMAT, b"RELOAD request too short".to_vec());
    }
    let pilot_len = u16::from_le_bytes(body[0..2].try_into().unwrap()) as usize;
    let force = body[2];
    let reserved = body[3];
    if reserved != 0 || force > 1 {
        return (
            SB_RC_BAD_ARG,
            b"RELOAD invalid force/reserved byte".to_vec(),
        );
    }
    if 4usize.checked_add(pilot_len) != Some(body.len()) {
        return (SB_RC_BAD_FORMAT, b"RELOAD frame length mismatch".to_vec());
    }
    let pilot_str = match parse_pilot_utf8(&body[4..]) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let key = match rt.parse_pilot(pilot_str) {
        Ok(k) => k,
        Err(e) => return err_resp(&e),
    };
    match rt.reload(&key, force != 0) {
        Ok(rel) => {
            let snap = rel.snapshot();
            let mut out = Vec::with_capacity(20);
            out.push(if rel.updated() { 1 } else { 0 });
            out.push(bank_pos_u8(snap.active_pos));
            out.push(if snap.verified { 1 } else { 0 });
            out.push(status_u8(snap.status));
            out.extend_from_slice(&snap.r#gen.to_le_bytes());
            out.extend_from_slice(&snap.ledger_seq.to_le_bytes());
            (SB_RC_OK, out)
        }
        Err(e) => err_resp(&e),
    }
}

fn handle_binary_status(rt: &SlotRuntime, body: &[u8]) -> (i32, Vec<u8>) {
    if body.len() < 2 {
        return (SB_RC_BAD_FORMAT, b"STATUS request too short".to_vec());
    }
    let pilot_len = u16::from_le_bytes(body[0..2].try_into().unwrap()) as usize;
    if 2usize.checked_add(pilot_len) != Some(body.len()) {
        return (SB_RC_BAD_FORMAT, b"STATUS frame length mismatch".to_vec());
    }
    let pilot_str = match parse_pilot_utf8(&body[2..]) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let key = match rt.parse_pilot(pilot_str) {
        Ok(k) => k,
        Err(e) => return err_resp(&e),
    };
    match rt.status_json(&key) {
        Ok(json_bytes) => (SB_RC_OK, json_bytes),
        Err(e) => err_resp(&e),
    }
}
// END_BLOCK_BINARY_SBX1

// START_BLOCK_NDJSON
/// Bounded LF line reader preventing unbounded memory growth (`<= MAX_NDJSON_LINE`).
fn read_bounded_line<R: BufRead>(reader: &mut R, max_len: usize) -> SbResult<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(SbError::from(e)),
        };
        if chunk.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(SbError::new(
                ErrCode::ErrDotReplyMalformed,
                "truncated ndjson frame without trailing LF",
            ));
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_len {
                return Err(SbError::new(
                    ErrCode::ErrInputTooLarge,
                    format!("ndjson line exceeds {max_len} bytes"),
                ));
            }
            buf.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            break;
        } else {
            let take = chunk.len();
            if buf.len().saturating_add(take) > max_len {
                return Err(SbError::new(
                    ErrCode::ErrInputTooLarge,
                    format!("ndjson line exceeds {max_len} bytes"),
                ));
            }
            buf.extend_from_slice(chunk);
            reader.consume(take);
        }
    }
    let s = String::from_utf8(buf).map_err(|_| {
        SbError::new(
            ErrCode::ErrDotReplyMalformed,
            "ndjson line is not valid UTF-8",
        )
    })?;
    Ok(Some(s))
}

fn write_ndjson_line<W: Write>(writer: &mut W, val: &Value) -> SbResult<()> {
    let line =
        serde_json::to_string(val).map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?;
    if line.len() + 1 > MAX_NDJSON_LINE {
        return Err(SbError::new(
            ErrCode::ErrSourceTooLarge,
            "ndjson response line exceeds 32 MiB",
        ));
    }
    writer.write_all(line.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn parse_opt_u32_field(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    default: u32,
) -> Result<u32, (i32, &'static str)> {
    match obj.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or((SB_RC_BAD_ARG, "field must be u32 integer")),
    }
}

fn parse_opt_bool_field(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, (i32, &'static str)> {
    match obj.get(key) {
        None => Ok(default),
        Some(v) => v.as_bool().ok_or((SB_RC_BAD_ARG, "field must be boolean")),
    }
}

fn parse_ndjson_eval_input(obj: &serde_json::Map<String, Value>) -> Result<Vec<u8>, (i32, String)> {
    match (obj.get("in_hex"), obj.get("in_utf8")) {
        (Some(_), Some(_)) => Err((
            SB_RC_BAD_ARG,
            "cannot specify both in_hex and in_utf8".to_string(),
        )),
        (Some(v), None) => {
            let h = v
                .as_str()
                .ok_or_else(|| (SB_RC_BAD_FORMAT, "in_hex must be a string".to_string()))?;
            if h.len() > MAX_SINGLE_IN * 2 {
                return Err((
                    SB_RC_LIMIT,
                    format!("in_hex length exceeds {} byte input cap", MAX_SINGLE_IN),
                ));
            }
            pilot::hex_decode(h).map_err(|e| (SB_RC_BAD_FORMAT, sanitize_error_msg(&e.detail)))
        }
        (None, Some(v)) => {
            let u = v
                .as_str()
                .ok_or_else(|| (SB_RC_BAD_FORMAT, "in_utf8 must be a string".to_string()))?;
            if u.len() > MAX_SINGLE_IN {
                return Err((
                    SB_RC_LIMIT,
                    format!("in_utf8 length exceeds {} byte input cap", MAX_SINGLE_IN),
                ));
            }
            Ok(u.as_bytes().to_vec())
        }
        (None, None) => Ok(Vec::new()),
    }
}

/// Diagnostic `--ndjson` stdio loop: 1 UTF-8 LF JSON line per req/resp, serializing `id`,
/// `gen`, `ledger_seq`, and 64-bit stats as decimal strings (zero JS float precision loss).
pub fn serve_ndjson_io<R: BufRead, W: Write>(
    rt: &SlotRuntime,
    reader: &mut R,
    writer: &mut W,
) -> SbResult<()> {
    let mut last_id: u64 = 0;
    while let Some(raw_line) = read_bounded_line(reader, MAX_NDJSON_LINE)? {
        let trimmed = raw_line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            continue;
        }
        custom::reject_duplicate_json_keys(trimmed).map_err(|_| {
            SbError::new(
                ErrCode::ErrDotReplyMalformed,
                "duplicate key in ndjson request",
            )
        })?;
        let req: Value = serde_json::from_str(trimmed).map_err(|e| {
            SbError::new(
                ErrCode::ErrDotReplyMalformed,
                format!("invalid ndjson request: {e}"),
            )
        })?;
        let obj = req.as_object().ok_or_else(|| {
            SbError::new(
                ErrCode::ErrDotReplyMalformed,
                "ndjson request must be JSON object",
            )
        })?;
        let id_str = obj.get("id").and_then(|v| v.as_str()).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrDotReplyMalformed,
                "ndjson id must be decimal string",
            )
        })?;
        if id_str.is_empty() || !id_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SbError::new(
                ErrCode::ErrDotReplyMalformed,
                "ndjson id must be canonical decimal digits",
            ));
        }
        let id: u64 = id_str.parse().map_err(|_| {
            SbError::new(ErrCode::ErrDotReplyMalformed, "ndjson id is not valid u64")
        })?;
        if id.to_string() != id_str {
            return Err(SbError::new(
                ErrCode::ErrDotReplyMalformed,
                "ndjson id must be canonical decimal digits without leading zeros",
            ));
        }
        if (last_id == 0 && id != 1) || id <= last_id {
            return Err(SbError::new(
                ErrCode::ErrDotReplyMalformed,
                format!(
                    "invalid ndjson id={id} (last={last_id}; must start at 1 and strictly increase)"
                ),
            ));
        }
        last_id = id;

        let op = obj.get("op").and_then(|v| v.as_str()).ok_or_else(|| {
            SbError::new(ErrCode::ErrDotReplyMalformed, "ndjson op must be string")
        })?;

        match op {
            "hello" => {
                let abi_ver = match parse_opt_u32_field(obj, "abi_ver", SB_EMBED_ABI_VERSION) {
                    Ok(v) => v,
                    Err((rc, msg)) => {
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": rc, "error": format!("abi_ver: {msg}")}),
                        )?;
                        continue;
                    }
                };
                if abi_ver != SB_EMBED_ABI_VERSION {
                    write_ndjson_line(
                        writer,
                        &json!({"id": id.to_string(), "op": op, "rc": SB_RC_BAD_ARG, "error": "unsupported abi_ver"}),
                    )?;
                } else {
                    write_ndjson_line(
                        writer,
                        &json!({
                            "id": id.to_string(),
                            "op": op,
                            "rc": SB_RC_OK,
                            "abi_ver": SB_EMBED_ABI_VERSION,
                            "protocol_caps": SBX1_PROTOCOL_CAPS,
                        }),
                    )?;
                }
            }
            "eval" => {
                let Some(pilot_str) = obj.get("pilot").and_then(|v| v.as_str()) else {
                    write_ndjson_line(
                        writer,
                        &json!({"id": id.to_string(), "op": op, "rc": SB_RC_BAD_ARG, "error": "missing pilot"}),
                    )?;
                    continue;
                };
                let flags = match parse_opt_u32_field(obj, "flags", 0) {
                    Ok(v) => v,
                    Err((rc, msg)) => {
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": rc, "error": format!("flags: {msg}")}),
                        )?;
                        continue;
                    }
                };
                let input_bytes = match parse_ndjson_eval_input(obj) {
                    Ok(b) => b,
                    Err((rc, msg)) => {
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": rc, "error": msg}),
                        )?;
                        continue;
                    }
                };
                let res = rt
                    .parse_pilot(pilot_str)
                    .and_then(|k| rt.eval_one(&k, &input_bytes, flags));
                match res {
                    Ok((snap, outcome, stats, used_warm)) => {
                        let (outcome_kind, slot_ret, out_len, trap_kind, err_code) =
                            encode_outcome_fields(&outcome);
                        let out_hex = match &outcome {
                            Outcome::Ok(bytes) => abi::hex(bytes),
                            _ => String::new(),
                        };
                        write_ndjson_line(
                            writer,
                            &json!({
                                "id": id.to_string(),
                                "op": op,
                                "rc": SB_RC_OK,
                                "meta": {
                                    "outcome_kind": outcome_kind,
                                    "slot_ret": slot_ret,
                                    "out_len": out_len,
                                    "trap_kind": trap_kind,
                                    "fuel_used": stats.fuel_used.to_string(),
                                    "fuel_budget": stats.fuel_budget.to_string(),
                                    "elapsed_ns": stats.elapsed_ns.to_string(),
                                    "gen": snap.r#gen.to_string(),
                                    "ledger_seq": snap.ledger_seq.to_string(),
                                    "bank_pos": bank_pos_u8(snap.active_pos),
                                    "verified": snap.verified,
                                    "used_warm": used_warm,
                                    "status": status_u8(snap.status),
                                    "err_code": err_code,
                                },
                                "out_hex": out_hex,
                            }),
                        )?;
                    }
                    Err(e) => {
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": map_sb_error_rc(&e), "error": sanitize_error_msg(&e.detail)}),
                        )?;
                    }
                }
            }
            "eval_batch" => {
                let Some(pilot_str) = obj.get("pilot").and_then(|v| v.as_str()) else {
                    write_ndjson_line(
                        writer,
                        &json!({"id": id.to_string(), "op": op, "rc": SB_RC_BAD_ARG, "error": "missing pilot"}),
                    )?;
                    continue;
                };
                let flags = match parse_opt_u32_field(obj, "flags", 0) {
                    Ok(v) => v,
                    Err((rc, msg)) => {
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": rc, "error": format!("flags: {msg}")}),
                        )?;
                        continue;
                    }
                };
                let Some(sbq1_hex) = obj.get("sbq1_hex").and_then(|v| v.as_str()) else {
                    write_ndjson_line(
                        writer,
                        &json!({"id": id.to_string(), "op": op, "rc": SB_RC_BAD_FORMAT, "error": "missing sbq1_hex"}),
                    )?;
                    continue;
                };
                let max_sbq1 = MAX_BATCH_IN.saturating_sub(6 + pilot_str.len());
                if sbq1_hex.len() > max_sbq1 * 2 {
                    write_ndjson_line(
                        writer,
                        &json!({"id": id.to_string(), "op": op, "rc": SB_RC_LIMIT, "error": "sbq1_hex exceeds framed 16 MiB batch limit"}),
                    )?;
                    continue;
                }
                let sbq1 = match pilot::hex_decode(sbq1_hex) {
                    Ok(b) => b,
                    Err(e) => {
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": SB_RC_BAD_FORMAT, "error": sanitize_error_msg(&e.detail)}),
                        )?;
                        continue;
                    }
                };
                let res = rt
                    .parse_pilot(pilot_str)
                    .and_then(|k| rt.eval_batch(&k, &sbq1, flags));
                match res {
                    Ok(sbr1) => {
                        if sbr1.len() < 32 {
                            write_ndjson_line(
                                writer,
                                &json!({"id": id.to_string(), "op": op, "rc": runtime::SB_RC_HOST_ERR, "error": "internal error: truncated SBR1 batch header"}),
                            )?;
                            continue;
                        }
                        let gen_u64 = u64::from_le_bytes(sbr1[16..24].try_into().unwrap());
                        let seq_u64 = u64::from_le_bytes(sbr1[24..32].try_into().unwrap());
                        let id_s = id.to_string();
                        let gen_s = gen_u64.to_string();
                        let seq_s = seq_u64.to_string();
                        // Exact pre-check before hex allocation so oversized NDJSON batch replies
                        // return a bounded per-request error instead of killing the server loop.
                        let empty_envelope = serde_json::to_string(&json!({
                            "id": id_s,
                            "op": op,
                            "rc": SB_RC_OK,
                            "gen": gen_s,
                            "ledger_seq": seq_s,
                            "sbr1_hex": "",
                        }))
                        .map_err(|e| SbError::new(ErrCode::ErrIo, e.to_string()))?;
                        let est_total = sbr1
                            .len()
                            .checked_mul(2)
                            .and_then(|h| h.checked_add(empty_envelope.len()))
                            .and_then(|t| t.checked_add(1));
                        if est_total.is_none_or(|t| t > MAX_NDJSON_LINE) {
                            write_ndjson_line(
                                writer,
                                &json!({"id": id_s, "op": op, "rc": SB_RC_LIMIT, "error": "ndjson batch response exceeds 32 MiB line limit"}),
                            )?;
                            continue;
                        }
                        let resp_val = json!({
                            "id": id_s,
                            "op": op,
                            "rc": SB_RC_OK,
                            "gen": gen_s,
                            "ledger_seq": seq_s,
                            "sbr1_hex": abi::hex(&sbr1),
                        });
                        match write_ndjson_line(writer, &resp_val) {
                            Ok(()) => {}
                            Err(e) if e.code == ErrCode::ErrSourceTooLarge => {
                                write_ndjson_line(
                                    writer,
                                    &json!({"id": id.to_string(), "op": op, "rc": SB_RC_LIMIT, "error": "ndjson batch response exceeds 32 MiB line limit"}),
                                )?;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    Err(e) => {
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": map_sb_error_rc(&e), "error": sanitize_error_msg(&e.detail)}),
                        )?;
                    }
                }
            }
            "reload" => {
                let Some(pilot_str) = obj.get("pilot").and_then(|v| v.as_str()) else {
                    write_ndjson_line(
                        writer,
                        &json!({"id": id.to_string(), "op": op, "rc": SB_RC_BAD_ARG, "error": "missing pilot"}),
                    )?;
                    continue;
                };
                let force = match parse_opt_bool_field(obj, "force", false) {
                    Ok(v) => v,
                    Err((rc, msg)) => {
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": rc, "error": format!("force: {msg}")}),
                        )?;
                        continue;
                    }
                };
                let res = rt.parse_pilot(pilot_str).and_then(|k| rt.reload(&k, force));
                match res {
                    Ok(rel) => {
                        let snap = rel.snapshot();
                        write_ndjson_line(
                            writer,
                            &json!({
                                "id": id.to_string(),
                                "op": op,
                                "rc": SB_RC_OK,
                                "updated": rel.updated(),
                                "bank_pos": bank_pos_u8(snap.active_pos),
                                "verified": snap.verified,
                                "status": status_u8(snap.status),
                                "gen": snap.r#gen.to_string(),
                                "ledger_seq": snap.ledger_seq.to_string(),
                            }),
                        )?;
                    }
                    Err(e) => {
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": map_sb_error_rc(&e), "error": sanitize_error_msg(&e.detail)}),
                        )?;
                    }
                }
            }
            "status" => {
                let Some(pilot_str) = obj.get("pilot").and_then(|v| v.as_str()) else {
                    write_ndjson_line(
                        writer,
                        &json!({"id": id.to_string(), "op": op, "rc": SB_RC_BAD_ARG, "error": "missing pilot"}),
                    )?;
                    continue;
                };
                let res = rt.parse_pilot(pilot_str).and_then(|k| rt.status_json(&k));
                match res {
                    Ok(bytes) => {
                        let mut parsed: Value = match serde_json::from_slice::<Value>(&bytes) {
                            Ok(v) if v.is_object() => v,
                            _ => {
                                write_ndjson_line(
                                    writer,
                                    &json!({"id": id.to_string(), "op": op, "rc": runtime::SB_RC_HOST_ERR, "error": "internal error: malformed status JSON"}),
                                )?;
                                continue;
                            }
                        };
                        if let Some(map) = parsed.as_object_mut() {
                            for field in ["gen", "ledger_seq"] {
                                if let Some(n) = map.get(field).and_then(|v| v.as_u64()) {
                                    map.insert(field.to_string(), Value::String(n.to_string()));
                                }
                            }
                        }
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": SB_RC_OK, "status": parsed}),
                        )?;
                    }
                    Err(e) => {
                        write_ndjson_line(
                            writer,
                            &json!({"id": id.to_string(), "op": op, "rc": map_sb_error_rc(&e), "error": sanitize_error_msg(&e.detail)}),
                        )?;
                    }
                }
            }
            "close" => {
                write_ndjson_line(
                    writer,
                    &json!({"id": id.to_string(), "op": op, "rc": SB_RC_OK}),
                )?;
                return Ok(());
            }
            other => {
                return Err(SbError::new(
                    ErrCode::ErrDotReplyMalformed,
                    format!("unknown ndjson op: {}", sanitize_error_msg(other)),
                ));
            }
        }
    }
    Ok(())
}
// END_BLOCK_NDJSON
