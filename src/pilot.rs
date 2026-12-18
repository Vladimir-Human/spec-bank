// START_MODULE_CONTRACT
// Module: M-PILOT
// Purpose: Pilot catalog, spec/vector/hidden loaders, boundary/fuzz/canary/bench corpora, and strict binary output decoders.
// Scope: PilotId enum, Spec loader, golden/promoted/hidden JSONL loaders, deterministic SplitMix64 generators, strict LE wire decoders.
// Depends: M-ERROR, M-ABI, M-EXEC, M-REFERENCE
// Links: R-PILOT-PRICE, R-PILOT-HYGIENE, R-PILOT-SWM, R-GOLDEN, R-DIFF, R-CANARY, R-BENCH
// END_MODULE_CONTRACT
// START_MODULE_MAP
// PilotId            closed enum of the 3 SpecBank pilots
// Spec               per-pilot spec.json contract and fuel budget calculator
// Vector             input + expected Outcome pair (golden / promoted / hidden)
// pilot_dir          resolves pilots/<name> under repo root
// load_spec              parses pilots/<p>/spec.json
// load_vectors           parses golden.jsonl or state/<p>/promoted.jsonl
// load_hidden            parses pilots/<p>/hidden/witness_hidden.jsonl with reference expectations
// load_hidden_inputs_only parses hidden inputs with ZERO oracle calls (witness firewall)
// boundary_inputs        deterministic edge-case inputs per pilot
// fuzz_inputs        deterministic seeded structure-aware + byte-mutation corpus
// canary_samples     deterministic seeded Gate 4 canary inputs
// decode             strict little-endian wire decoder to JSON (rejects bad lengths / reserved bits)
// bench_corpus       deterministic benchmark payload batches per pilot
// END_MODULE_MAP

use std::fmt;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::abi::hex;
use crate::error::{ErrCode, SbError, SbResult};
use crate::exec::Outcome;
use crate::reference;
use crate::reference::swm::{encode_frame, encode_stream};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum PilotId {
    RuPriceNormalizer,
    RuTextHygiene,
    SwmFrameCodec,
}

impl PilotId {
    pub const ALL: [PilotId; 3] = [
        PilotId::RuPriceNormalizer,
        PilotId::RuTextHygiene,
        PilotId::SwmFrameCodec,
    ];

    pub fn name(self) -> &'static str {
        match self {
            PilotId::RuPriceNormalizer => "ru-price-normalizer",
            PilotId::RuTextHygiene => "ru-text-hygiene",
            PilotId::SwmFrameCodec => "swm-frame-codec",
        }
    }

    pub fn parse(s: &str) -> Option<PilotId> {
        match s {
            "ru-price-normalizer" => Some(PilotId::RuPriceNormalizer),
            "ru-text-hygiene" => Some(PilotId::RuTextHygiene),
            "swm-frame-codec" => Some(PilotId::SwmFrameCodec),
            _ => None,
        }
    }
}

impl fmt::Display for PilotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct Spec {
    pub name: String,
    pub lang: String,
    pub abi: u32,
    pub caps: u32,
    pub max_in: u32,
    pub fuel_base: u64,
    pub fuel_per_byte: u64,
    pub canary_k: u32,
    pub fuzz_n: u32,
    pub error_codes: Vec<i32>,
    pub out_kind: String,
}

impl Spec {
    pub fn fuel_budget(&self, len: usize) -> u64 {
        self.fuel_base
            .saturating_add(self.fuel_per_byte.saturating_mul(len as u64))
    }
}

#[derive(Debug, Clone)]
pub struct Vector {
    pub id: String,
    pub input: Vec<u8>,
    pub expect: Outcome,
}

pub fn pilot_dir(root: &Path, p: PilotId) -> PathBuf {
    root.join("pilots").join(p.name())
}

// START_BLOCK_LOADERS
pub fn hex_decode(s: &str) -> SbResult<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!("odd hex length: {}", bytes.len()),
        ));
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi =
            val(pair[0]).ok_or_else(|| SbError::new(ErrCode::ErrIo, "invalid hex character"))?;
        let lo =
            val(pair[1]).ok_or_else(|| SbError::new(ErrCode::ErrIo, "invalid hex character"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Parses and validates a built-in pilot's `spec.json` from an already-read byte buffer.
pub fn parse_spec_bytes(p: PilotId, raw: &[u8], path: &Path) -> SbResult<Spec> {
    let spec: Spec = serde_json::from_slice(raw).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("invalid spec.json {}: {e}", path.display()),
        )
    })?;
    if spec.name != p.name() {
        return Err(SbError::new(
            ErrCode::ErrIo,
            format!(
                "spec.json name mismatch: expected {}, got {}",
                p.name(),
                spec.name
            ),
        ));
    }
    Ok(spec)
}

pub fn load_spec(root: &Path, p: PilotId) -> SbResult<Spec> {
    let path = pilot_dir(root, p).join("spec.json");
    let raw = crate::fsx::read_file_bounded(&path, crate::bank::MAX_CONTRACT_FILE_BYTES)?;
    parse_spec_bytes(p, &raw, &path)
}

#[derive(serde::Deserialize)]
struct RawVectorLine {
    id: String,
    in_utf8: Option<String>,
    in_hex: Option<String>,
    ret: i32,
    out_hex: Option<String>,
}

pub fn load_vectors(path: &Path) -> SbResult<Vec<Vector>> {
    let raw = crate::fsx::read_file_bounded(path, crate::bank::MAX_CONTRACT_FILE_BYTES)?;
    let content = String::from_utf8(raw).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("vector file not valid UTF-8 {}: {e}", path.display()),
        )
    })?;
    let mut out = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: RawVectorLine = serde_json::from_str(trimmed).map_err(|e| {
            SbError::new(
                ErrCode::ErrIo,
                format!("vector JSON parse error {}:{} {e}", path.display(), idx + 1),
            )
        })?;
        if rec.id.trim().is_empty() {
            return Err(SbError::new(
                ErrCode::ErrIo,
                format!(
                    "vector missing non-empty id at {}:{}",
                    path.display(),
                    idx + 1
                ),
            ));
        }
        if !seen_ids.insert(rec.id.clone()) {
            return Err(SbError::new(
                ErrCode::ErrIo,
                format!(
                    "duplicate vector id {:?} in {} at line {}",
                    rec.id,
                    path.display(),
                    idx + 1
                ),
            ));
        }
        let input = match (rec.in_hex, rec.in_utf8) {
            (Some(h), None) => hex_decode(&h)?,
            (None, Some(u)) => u.into_bytes(),
            _ => {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!(
                        "vector {} must specify exactly one of in_hex or in_utf8",
                        rec.id
                    ),
                ));
            }
        };
        let expect = if rec.ret < 0 {
            Outcome::SlotErr(rec.ret)
        } else {
            let bytes = match rec.out_hex {
                Some(h) => hex_decode(&h)?,
                None if rec.ret == 0 => Vec::new(),
                None => {
                    return Err(SbError::new(
                        ErrCode::ErrIo,
                        format!("vector {} missing out_hex for ret={}", rec.id, rec.ret),
                    ));
                }
            };
            if bytes.len() != rec.ret as usize {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!(
                        "vector {} out_hex len {} != ret {}",
                        rec.id,
                        bytes.len(),
                        rec.ret
                    ),
                ));
            }
            Outcome::Ok(bytes)
        };
        out.push(Vector {
            id: rec.id,
            input,
            expect,
        });
    }
    Ok(out)
}

#[derive(serde::Deserialize)]
struct RawRepeat {
    pattern_hex: String,
    count: usize,
}

#[derive(serde::Deserialize)]
struct RawHiddenLine {
    id: String,
    pilot: Option<String>,
    encoding: String,
    #[serde(rename = "in")]
    input_field: String,
    repeat: Option<RawRepeat>,
    expect_ret: Option<i32>,
}

fn infer_pilot_from_path(path: &Path) -> Option<PilotId> {
    if let Some(parent) = path.parent()
        && parent.file_name().and_then(|s| s.to_str()) == Some("hidden")
        && let Some(grandparent) = parent.parent()
        && let Some(name) = grandparent.file_name().and_then(|s| s.to_str())
        && let Some(p) = PilotId::parse(name)
    {
        return Some(p);
    }
    for comp in path.components().rev() {
        if let Some(s) = comp.as_os_str().to_str()
            && let Some(p) = PilotId::parse(s)
        {
            return Some(p);
        }
    }
    None
}

fn infer_pilot_from_hidden(path: &Path, pilot_field: Option<&str>, id: &str) -> SbResult<PilotId> {
    let path_pilot = infer_pilot_from_path(path);
    if let Some(ps) = pilot_field {
        let field_pilot = PilotId::parse(ps).ok_or_else(|| {
            SbError::new(
                ErrCode::ErrUnknownPilot,
                format!("hidden vector {} has unknown pilot field '{}'", id, ps),
            )
        })?;
        if let Some(pp) = path_pilot
            && pp != field_pilot
        {
            return Err(SbError::new(
                ErrCode::ErrUnknownPilot,
                format!(
                    "hidden vector {} pilot field '{}' disagrees with path pilot '{}'",
                    id, field_pilot, pp
                ),
            ));
        }
        return Ok(field_pilot);
    }
    if let Some(pp) = path_pilot {
        return Ok(pp);
    }
    let upper = id.to_ascii_uppercase();
    if upper.contains("PRICE") {
        return Ok(PilotId::RuPriceNormalizer);
    }
    if upper.contains("HYG") {
        return Ok(PilotId::RuTextHygiene);
    }
    if upper.contains("SWM") {
        return Ok(PilotId::SwmFrameCodec);
    }
    Err(SbError::new(
        ErrCode::ErrUnknownPilot,
        format!(
            "cannot infer pilot for hidden vector {} at {}",
            id,
            path.display()
        ),
    ))
}

fn decode_hidden_line_input(rec: &RawHiddenLine) -> SbResult<Vec<u8>> {
    match rec.encoding.as_str() {
        "utf8" => Ok(rec.input_field.as_bytes().to_vec()),
        "hex" => hex_decode(&rec.input_field),
        "repeat" => {
            let rep = rec.repeat.as_ref().ok_or_else(|| {
                SbError::new(
                    ErrCode::ErrIo,
                    format!("hidden {} encoding=repeat missing repeat object", rec.id),
                )
            })?;
            let pat = hex_decode(&rep.pattern_hex)?;
            if pat.is_empty() && rep.count > 0 {
                return Err(SbError::new(
                    ErrCode::ErrIo,
                    format!(
                        "hidden {} encoding=repeat has empty pattern_hex with count={}",
                        rec.id, rep.count
                    ),
                ));
            }
            let tail = if rec.input_field.is_empty() {
                Vec::new()
            } else {
                hex_decode(&rec.input_field)?
            };
            let total = pat
                .len()
                .checked_mul(rep.count)
                .and_then(|v| v.checked_add(tail.len()))
                .ok_or_else(|| SbError::new(ErrCode::ErrIo, "repeat size overflow"))?;
            if total > crate::abi::IN_CAP as usize {
                return Err(SbError::new(
                    ErrCode::ErrInputTooLarge,
                    format!("hidden {} repeat len {} exceeds IN_CAP", rec.id, total),
                ));
            }
            let mut buf = Vec::with_capacity(total);
            for _ in 0..rep.count {
                buf.extend_from_slice(&pat);
            }
            buf.extend_from_slice(&tail);
            Ok(buf)
        }
        other => Err(SbError::new(
            ErrCode::ErrIo,
            format!("hidden {} unknown encoding {}", rec.id, other),
        )),
    }
}

const MAX_HIDDEN_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_HIDDEN_EXPANDED_BYTES: usize = 32 * 1024 * 1024;

fn read_hidden_records(path: &Path) -> SbResult<Vec<(RawHiddenLine, Vec<u8>)>> {
    let raw = crate::fsx::read_file_bounded(path, MAX_HIDDEN_FILE_BYTES)?;
    let content = std::str::from_utf8(&raw).map_err(|e| {
        SbError::new(
            ErrCode::ErrIo,
            format!("hidden file {} is not valid UTF-8: {}", path.display(), e),
        )
    })?;
    let mut out = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    let mut total_expanded: usize = 0;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: RawHiddenLine = serde_json::from_str(trimmed).map_err(|e| {
            SbError::new(
                ErrCode::ErrIo,
                format!("hidden JSON parse error {}:{} {e}", path.display(), idx + 1),
            )
        })?;
        if rec.id.trim().is_empty() {
            return Err(SbError::new(
                ErrCode::ErrIo,
                format!(
                    "hidden vector missing non-empty id at {}:{}",
                    path.display(),
                    idx + 1
                ),
            ));
        }
        if !seen_ids.insert(rec.id.clone()) {
            return Err(SbError::new(
                ErrCode::ErrIo,
                format!(
                    "duplicate hidden vector id {:?} in {} at line {}",
                    rec.id,
                    path.display(),
                    idx + 1
                ),
            ));
        }
        let input = decode_hidden_line_input(&rec)?;
        total_expanded = total_expanded.saturating_add(input.len());
        if total_expanded > MAX_HIDDEN_EXPANDED_BYTES {
            return Err(SbError::new(
                ErrCode::ErrInputTooLarge,
                format!(
                    "hidden file {} expanded size exceeds 32 MiB limit",
                    path.display()
                ),
            ));
        }
        out.push((rec, input));
    }
    Ok(out)
}

/// Parses raw input payloads from `witness_hidden.jsonl` (`utf8` / `hex` / `repeat`) with
/// ZERO oracle or reference calls and ZERO pilot inference (`R-CUSTOM.witness-firewall-no-exec`).
pub fn load_hidden_inputs_only(path: &Path) -> SbResult<Vec<Vec<u8>>> {
    let recs = read_hidden_records(path)?;
    Ok(recs.into_iter().map(|(_, input)| input).collect())
}

pub fn load_hidden(path: &Path) -> SbResult<Vec<Vector>> {
    let recs = read_hidden_records(path)?;
    let mut out = Vec::with_capacity(recs.len());
    for (rec, input) in recs {
        let pilot = infer_pilot_from_hidden(path, rec.pilot.as_deref(), &rec.id)?;
        let expect = reference::eval(pilot, &input);
        if let Some(er) = rec.expect_ret {
            let actual_ret = match &expect {
                Outcome::Ok(b) => Some(b.len() as i32),
                Outcome::SlotErr(e) => Some(*e),
                _ => None,
            };
            if actual_ret != Some(er) {
                return Err(SbError::new(
                    ErrCode::ErrOracleMismatch,
                    format!(
                        "hidden {} expect_ret={} disagrees with reference {:?}",
                        rec.id, er, actual_ret
                    ),
                ));
            }
        }
        out.push(Vector {
            id: rec.id,
            input,
            expect,
        });
    }
    Ok(out)
}
// END_BLOCK_LOADERS

// START_BLOCK_PRNG
#[derive(Clone)]
pub(crate) struct SplitMix64(u64);

impl SplitMix64 {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn usize_below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    pub(crate) fn u64_range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        if hi_inclusive <= lo {
            return lo;
        }
        let span = hi_inclusive - lo;
        if span == u64::MAX {
            self.next_u64()
        } else {
            lo + (self.next_u64() % (span + 1))
        }
    }

    pub(crate) fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.usize_below(items.len())]
    }
}
// END_BLOCK_PRNG

// START_BLOCK_BOUNDARY
pub fn boundary_inputs(p: PilotId) -> Vec<Vec<u8>> {
    match p {
        PilotId::RuPriceNormalizer => {
            let mut v: Vec<Vec<u8>> = vec![
                b"".to_vec(),
                b" ".to_vec(),
                "Нет цены".as_bytes().to_vec(),
                "1 ₽".as_bytes().to_vec(),
                "0,01 ₽".as_bytes().to_vec(),
                "0 ₽".as_bytes().to_vec(),
                "0,00 ₽".as_bytes().to_vec(),
                "-1 ₽".as_bytes().to_vec(),
                "\u{2212}100 ₽".as_bytes().to_vec(),
                "100 ₽ (было -200 ₽)".as_bytes().to_vec(),
                "100 ₽ / -10 г".as_bytes().to_vec(),
                "100 ₽ / -2 x 50 г".as_bytes().to_vec(),
                "100 ₽ / 2 x -50 г".as_bytes().to_vec(),
                "100000000 ₽".as_bytes().to_vec(), // exact 10^10 kop
                "100000000,01 ₽".as_bytes().to_vec(), // 10^10 + 1 kop -> -2
                "100 ₽ / 1000000 кг".as_bytes().to_vec(), // exact 10^12 qty_milli
                "100 ₽ / 1000000,001 кг".as_bytes().to_vec(), // > 10^12 -> -2
                "100 ₽ / 0,001 г".as_bytes().to_vec(), // qty_milli = 1
                "100000000 ₽ / 0,001 г".as_bytes().to_vec(), // max valid unit_price
                "100 ₽ / 0 г".as_bytes().to_vec(),
                "100 ₽ / 0 x 50 г".as_bytes().to_vec(),
                "100 ₽ / 1000 x 1 г".as_bytes().to_vec(),
                "100 ₽ / 1001 x 1 г".as_bytes().to_vec(),
                "299,5 ₽".as_bytes().to_vec(),
                "299.5 ₽".as_bytes().to_vec(),
                "299,05 ₽".as_bytes().to_vec(),
                "299,500 ₽".as_bytes().to_vec(),
                "1234567890123456 / 100,123 ₽".as_bytes().to_vec(),
                "100,123 ₽ / 1234567890123456".as_bytes().to_vec(),
                "1\u{00A0}234\u{202F}567,89 руб.".as_bytes().to_vec(),
                "1\u{2009}234\u{2007}567.89 р.".as_bytes().to_vec(),
                "1\t234 РУБ / 2×0,5 л".as_bytes().to_vec(),
                "100 ₽ / 3 шт.".as_bytes().to_vec(),
                "100 ₽ (было 100 ₽)".as_bytes().to_vec(),
                "800 ₽ (было 1000 ₽) -21%".as_bytes().to_vec(),
                "800 ₽ (было 1000 ₽) -21,01%".as_bytes().to_vec(),
                "800 ₽ (было 1000 ₽) 0%".as_bytes().to_vec(),
                "800 ₽ (было 1000 ₽) 100%".as_bytes().to_vec(),
                "800 ₽ 99,99%".as_bytes().to_vec(),
                "800 ₽ 0,01%".as_bytes().to_vec(),
                vec![0xFF, 0xFE],
                vec![0xC0, 0x80],
                vec![0xED, 0xA0, 0x80],
                vec![0xF4, 0x90, 0x80, 0x80],
            ];
            // Exact 4096 B valid and 4097 B too-long
            let mut exact = vec![b' '; 4096 - 6];
            exact.extend_from_slice("10 ₽".as_bytes());
            assert_eq!(exact.len(), 4096);
            v.push(exact);
            let mut over = vec![b'a'; 4097];
            over[0] = b'9';
            v.push(over);
            v.push(vec![b'7'; 65536]);
            v
        }
        PilotId::RuTextHygiene => {
            let mut v: Vec<Vec<u8>> = vec![
                b"".to_vec(),
                b"hello world".to_vec(),
                "Привет мир".as_bytes().to_vec(),
                "iPhone RTX OpenAI USB WASM".as_bytes().to_vec(),
                "\u{200B}\u{200C}\u{200D}\u{2060}\u{FEFF}\u{00AD}\u{2800}"
                    .as_bytes()
                    .to_vec(),
                "а\u{00A0}б\u{202F}в\u{2009}г\u{2007}д".as_bytes().to_vec(),
                "\u{201C}а\u{201D}\u{201E} \u{2018}б\u{2019}\u{201A} \u{2026} \u{2014} «в»"
                    .as_bytes()
                    .to_vec(),
                "Мoсква Сaнкт-Петербург Пpивет Тeст Хoд".as_bytes().to_vec(),
                "файлz домb котm".as_bytes().to_vec(),
                "ЁA ёa ЁB ёc".as_bytes().to_vec(),
                "Тест \u{1F680}\u{1F525} код".as_bytes().to_vec(),
                vec![0x81],
                vec![0xC1, 0xBF],
                vec![0xE0, 0x80, 0xAF],
                vec![0xED, 0xB0, 0x80],
                vec![0xF0, 0x80, 0x80, 0xAF],
                vec![0xF5, 0x80, 0x80, 0x80],
                vec![0xF0, 0x9F, 0x98],
            ];
            v.push(vec![b'a'; 131072]);
            let mut big_invis = Vec::with_capacity(65535);
            for _ in 0..10922 {
                big_invis.extend_from_slice("\u{200B}\u{2800}".as_bytes());
            }
            v.push(big_invis);
            v
        }
        PilotId::SwmFrameCodec => {
            let mut v: Vec<Vec<u8>> = Vec::new();
            for l in 0..=8 {
                v.push(vec![0u8; l]);
            }
            // 8 + 1, 8 + 23, 8 + 24 garbage
            for extra in [1usize, 19, 23, 24] {
                let mut b = 0u64.to_le_bytes().to_vec();
                b.extend(vec![0x42u8; extra]);
                v.push(b);
            }
            // Zero-length payload valid frame
            v.push(encode_stream(0, &[encode_frame(0, 1, 1, b"")]));
            // Check value payload "123456789"
            v.push(encode_stream(0, &[encode_frame(3, 64, 1, b"123456789")]));
            // u64::MAX - 1 -> u64::MAX valid, then u64::MAX -> u64::MAX replay
            v.push(encode_stream(
                u64::MAX - 1,
                &[encode_frame(0, 1, u64::MAX, b"ok")],
            ));
            v.push(encode_stream(
                u64::MAX,
                &[encode_frame(0, 1, u64::MAX, b"rep")],
            ));
            // Equal seq replay 0 -> 0
            v.push(encode_stream(0, &[encode_frame(0, 1, 0, b"eq")]));
            // Bad ver, bad flags, bad type 0 & 65, bad len 65537 & 0xFFFFFFFF
            let mut bad_ver = encode_frame(0, 1, 1, b"v");
            bad_ver[4] = 2;
            v.push(encode_stream(0, &[bad_ver]));

            let mut bad_flags = encode_frame(0x04, 1, 1, b"f");
            // recompute crc so flags is actually hit before crc
            let c = reference::swm::ieee_crc32(&bad_flags[..bad_flags.len() - 4]);
            let blen = bad_flags.len();
            bad_flags[blen - 4..].copy_from_slice(&c.to_le_bytes());
            v.push(encode_stream(0, &[bad_flags]));

            let bad_type0 = encode_frame(0, 0, 1, b"t0");
            v.push(encode_stream(0, &[bad_type0]));
            let bad_type65 = encode_frame(0, 65, 1, b"t65");
            v.push(encode_stream(0, &[bad_type65]));

            let mut bad_len_max = vec![0u8; 24];
            bad_len_max[0..4].copy_from_slice(b"SWM1");
            bad_len_max[4] = 1;
            bad_len_max[6..8].copy_from_slice(&1u16.to_le_bytes());
            bad_len_max[8..16].copy_from_slice(&1u64.to_le_bytes());
            bad_len_max[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
            v.push(encode_stream(0, &[bad_len_max]));

            // 1-byte truncated CRC (rem == 23 + plen)
            let mut trunc1 = encode_stream(0, &[encode_frame(0, 1, 1, b"abcdef")]);
            trunc1.pop();
            v.push(trunc1);

            // Bad CRC
            let mut bad_crc = encode_stream(0, &[encode_frame(0, 1, 1, b"crc")]);
            let last = bad_crc.len() - 1;
            bad_crc[last] ^= 0x01;
            v.push(bad_crc);

            // Max legal single payload = 65536 B
            v.push(encode_stream(
                0,
                &[encode_frame(1, 2, 1, &vec![0x5Au8; 65536])],
            ));

            // Max frame count: 5461 zero-payload frames (8 + 5461*24 = 131072 B)
            let mut dense = Vec::with_capacity(131072);
            dense.extend_from_slice(&0u64.to_le_bytes());
            for seq in 1..=5461u64 {
                dense.extend_from_slice(&encode_frame(0, ((seq % 64) + 1) as u16, seq, b""));
            }
            v.push(dense);

            v
        }
    }
}
// END_BLOCK_BOUNDARY

// START_BLOCK_GENERATORS
pub(crate) const PRICE_SPS: [char; 6] = [' ', '\t', '\u{00A0}', '\u{202F}', '\u{2009}', '\u{2007}'];
pub(crate) const HYG_INVIS: [char; 7] = [
    '\u{00AD}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{2800}', '\u{FEFF}',
];
const HYG_SPACES: [char; 4] = ['\u{00A0}', '\u{202F}', '\u{2009}', '\u{2007}'];
const HYG_PUNCT: [char; 7] = [
    '\u{201C}', '\u{201D}', '\u{201E}', '\u{2018}', '\u{2019}', '\u{201A}', '\u{2026}',
];
const CONFUSABLE_CHARS: [char; 19] = [
    'A', 'B', 'C', 'E', 'H', 'K', 'M', 'O', 'P', 'T', 'X', 'Y', 'a', 'c', 'e', 'o', 'p', 'x', 'y',
];

fn format_grouped(val: u64, sp: char) -> String {
    let s = val.to_string();
    if s.len() <= 3 {
        return s;
    }
    let mut out = String::with_capacity(s.len() + 6);
    let rem = s.len() % 3;
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (idx + 3 - rem).is_multiple_of(3) {
            out.push(sp);
        }
        out.push(ch);
    }
    out
}

fn gen_price_structured(rng: &mut SplitMix64, allow_error: bool) -> Vec<u8> {
    const NAMES: [&str; 8] = [
        "Молоко",
        "Сыр",
        "Кофе",
        "Чай",
        "Хлеб",
        "Йогурт",
        "Масло",
        "Крупа",
    ];
    const CURRS: [&str; 5] = ["₽", "руб", "руб.", "р.", "РУБ."];
    const UNITS: [&str; 6] = ["г", "гр", "кг", "мл", "л", "шт"];
    const MULS: [char; 3] = ['x', 'х', '×'];

    let mut s = String::new();
    s.push_str(rng.pick(&NAMES));
    s.push(' ');

    let mode = if allow_error { rng.usize_below(20) } else { 0 };
    let sp = *rng.pick(&PRICE_SPS);
    let dec = if rng.usize_below(2) == 0 { ',' } else { '.' };
    let curr = *rng.pick(&CURRS);

    if mode == 1 {
        // Invalid UTF-8 mutation
        let mut b = "Товар 100 ₽".to_string().into_bytes();
        let pos = rng.usize_below(b.len());
        b[pos] = 0xFE;
        return b;
    }
    if mode == 2 {
        // Overlong (> 4096 B)
        let n = 4097 + rng.usize_below(512);
        return vec![b'5'; n];
    }
    if mode == 3 {
        // No price
        return format!("{} {} шт без цены", rng.pick(&NAMES), rng.u64_range(1, 50)).into_bytes();
    }

    let price_int = match mode {
        4 => 0,
        5 => rng.u64_range(100_000_001, 999_999_999_999),
        6 => rng.u64_range(1_000_000_000_000_000, 9_999_999_999_999_999),
        _ => rng.u64_range(1, 999_999),
    };
    if mode == 7 {
        s.push(if rng.usize_below(2) == 0 {
            '-'
        } else {
            '\u{2212}'
        });
    }
    if rng.usize_below(2) == 0 {
        s.push_str(&format_grouped(price_int, sp));
    } else {
        s.push_str(&price_int.to_string());
    }
    match rng.usize_below(4) {
        0 => {}
        1 => {
            s.push(dec);
            s.push_str(&format!("{}", rng.u64_range(0, 9)));
        }
        2 => {
            s.push(dec);
            s.push_str(&format!("{:02}", rng.u64_range(0, 99)));
        }
        _ => {
            if allow_error && mode == 8 {
                s.push(dec);
                s.push_str(&format!("{:03}", rng.u64_range(0, 999)));
            } else {
                s.push(dec);
                s.push_str(&format!("{:02}", rng.u64_range(0, 99)));
            }
        }
    }
    if rng.usize_below(3) != 0 {
        s.push(*rng.pick(&PRICE_SPS));
    }
    s.push_str(curr);

    // Optional quantity
    if rng.usize_below(4) != 0 {
        s.push_str(" / ");
        if rng.usize_below(3) == 0 {
            let pk = if allow_error && mode == 9 {
                if rng.usize_below(2) == 0 { 0 } else { 1005 }
            } else {
                rng.u64_range(1, 12)
            };
            if allow_error && mode == 10 {
                s.push('-');
            }
            s.push_str(&pk.to_string());
            s.push(*rng.pick(&MULS));
        }
        let qv = if allow_error && mode == 11 {
            0
        } else {
            rng.u64_range(1, 2000)
        };
        if allow_error && mode == 12 {
            s.push('-');
        }
        s.push_str(&qv.to_string());
        if rng.usize_below(3) == 0 {
            s.push(dec);
            s.push_str(&format!("{:02}", rng.u64_range(0, 99)));
        }
        s.push(' ');
        s.push_str(rng.pick(&UNITS));
    }

    // Optional old price and discount claim
    if rng.usize_below(3) == 0 {
        let old_int = if allow_error && mode == 13 {
            price_int.saturating_sub(rng.u64_range(0, 100))
        } else {
            price_int + rng.u64_range(10, 5000)
        };
        s.push_str(" (было ");
        s.push_str(&format_grouped(old_int, *rng.pick(&PRICE_SPS)));
        s.push(' ');
        s.push_str(rng.pick(&CURRS));
        s.push(')');
        if rng.usize_below(2) == 0 {
            let pct = if allow_error && mode == 14 {
                rng.u64_range(0, 120)
            } else if old_int > price_int {
                ((old_int - price_int) * 100 / old_int).clamp(1, 99)
            } else {
                10
            };
            s.push_str(&format!(" -{}%", pct));
        }
    }

    s.into_bytes()
}

fn gen_hygiene_structured(rng: &mut SplitMix64, allow_invalid_utf8: bool) -> Vec<u8> {
    const CYR_WORDS: [&str; 10] = [
        "Москва",
        "работа",
        "привет",
        "ёжик",
        "текст",
        "система",
        "проверка",
        "товар",
        "код",
        "Ёлка",
    ];
    const LAT_WORDS: [&str; 8] = [
        "iPhone", "RTX", "OpenAI", "USB", "WASM", "SpecBank", "Clang", "Rust",
    ];
    let n_words = rng.usize_below(12) + 1;
    let mut s = String::new();
    for w in 0..n_words {
        if w > 0 {
            match rng.usize_below(5) {
                0 => s.push(*rng.pick(&HYG_SPACES)),
                1 => {
                    s.push(' ');
                    s.push(*rng.pick(&HYG_PUNCT));
                    s.push(' ');
                }
                2 => s.push_str(" \u{2014} "),
                _ => s.push(' '),
            }
        }
        match rng.usize_below(5) {
            0 => s.push_str(rng.pick(&LAT_WORDS)),
            1 => {
                // Mixed Cyrillic + confusable Latin + optional invisible inside
                s.push_str(rng.pick(&CYR_WORDS));
                if rng.usize_below(2) == 0 {
                    s.push(*rng.pick(&HYG_INVIS));
                }
                s.push(*rng.pick(&CONFUSABLE_CHARS));
                s.push_str("аб");
            }
            2 => {
                // Cyrillic with invisible inserted
                let word = *rng.pick(&CYR_WORDS);
                for (idx, ch) in word.chars().enumerate() {
                    if idx == 1 {
                        s.push(*rng.pick(&HYG_INVIS));
                    }
                    s.push(ch);
                }
            }
            3 => {
                s.push('«');
                s.push_str(rng.pick(&CYR_WORDS));
                s.push_str("» \u{1F680}");
            }
            _ => s.push_str(rng.pick(&CYR_WORDS)),
        }
    }

    let mut bytes = s.into_bytes();
    if allow_invalid_utf8 && rng.usize_below(8) == 0 && !bytes.is_empty() {
        let kind = rng.usize_below(4);
        match kind {
            0 => bytes.push(0x80),
            1 => bytes.extend_from_slice(&[0xC0, 0xAF]),
            2 => bytes.extend_from_slice(&[0xED, 0xA0, 0x80]),
            _ => bytes.extend_from_slice(&[0xF0, 0x9F, 0x9A]),
        }
    }
    bytes
}

fn gen_swm_structured(rng: &mut SplitMix64, allow_errors: bool) -> Vec<u8> {
    let prev_seq = rng.u64_range(0, 10_000);
    let n_frames = rng.usize_below(5);
    let mut seq = prev_seq;
    let mut frames = Vec::with_capacity(n_frames);
    for _ in 0..n_frames {
        seq = seq.saturating_add(rng.u64_range(1, 50));
        let plen = rng.usize_below(64);
        let mut payload = vec![0u8; plen];
        for b in &mut payload {
            *b = rng.next_u64() as u8;
        }
        let flags = (rng.next_u64() & 0x03) as u8;
        let msg_type = (rng.usize_below(64) + 1) as u16;
        frames.push(encode_frame(flags, msg_type, seq, &payload));
    }
    let mut stream = encode_stream(prev_seq, &frames);
    if allow_errors && rng.usize_below(3) == 0 {
        match rng.usize_below(9) {
            0 => {
                // Too short envelope
                let l = rng.usize_below(8);
                stream.truncate(l);
            }
            1 if stream.len() > 8 => {
                // Truncate tail
                let cut = rng.usize_below((stream.len() - 8).min(23)) + 1;
                stream.truncate(stream.len() - cut);
            }
            2 if stream.len() >= 12 => {
                // Bad magic
                stream[8] ^= 0xFF;
            }
            3 if stream.len() >= 13 => {
                // Bad version
                stream[12] = 2;
            }
            4 if stream.len() >= 14 => {
                // Bad flags
                stream[13] |= 0x04;
            }
            5 if stream.len() >= 16 => {
                // Bad type
                stream[14] = 0;
                stream[15] = 0;
            }
            6 if stream.len() >= 28 => {
                // Huge plen
                stream[24..28].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            }
            7 if stream.len() > 8 => {
                // Bitflip CRC/body
                let pos = 8 + rng.usize_below(stream.len() - 8);
                stream[pos] ^= 1 << (rng.usize_below(8));
            }
            8 if n_frames >= 2 => {
                // Replay by duplicating first frame
                let f0 = frames[0].clone();
                stream = encode_stream(prev_seq, &[f0.clone(), f0]);
            }
            _ => {}
        }
    }
    stream
}

pub fn fuzz_inputs(p: PilotId, seed: u64, n: u32) -> Vec<Vec<u8>> {
    let mut rng = SplitMix64::new(seed ^ ((p as u64 + 1).wrapping_mul(0xD6E8_FEB8_6659_FD93)));
    let mut out = Vec::with_capacity(n as usize);
    for i in 0..n {
        let mut item = match p {
            PilotId::RuPriceNormalizer => {
                if i % 10 == 9 {
                    let len = rng.usize_below(96);
                    (0..len).map(|_| rng.next_u64() as u8).collect()
                } else {
                    gen_price_structured(&mut rng, i % 2 == 1)
                }
            }
            PilotId::RuTextHygiene => {
                if i % 10 == 9 {
                    let len = rng.usize_below(128);
                    (0..len).map(|_| rng.next_u64() as u8).collect()
                } else {
                    gen_hygiene_structured(&mut rng, i % 3 == 2)
                }
            }
            PilotId::SwmFrameCodec => {
                if i % 10 == 9 {
                    let len = rng.usize_below(160);
                    (0..len).map(|_| rng.next_u64() as u8).collect()
                } else {
                    gen_swm_structured(&mut rng, i % 2 == 1)
                }
            }
        };
        if item.len() > crate::abi::IN_CAP as usize {
            item.truncate(crate::abi::IN_CAP as usize);
        }
        out.push(item);
    }
    out
}

pub fn canary_samples(p: PilotId, seed: u64, k: u32) -> Vec<Vec<u8>> {
    fuzz_inputs(p, seed ^ 0x4341_4E41_5259_5F31, k)
}
// END_BLOCK_GENERATORS

// START_BLOCK_DECODE
pub fn decode(p: PilotId, outcome: &Outcome) -> Value {
    match outcome {
        Outcome::SlotErr(code) => {
            let name = match (p, *code) {
                (PilotId::RuPriceNormalizer, -1) => "E_NO_PRICE",
                (PilotId::RuPriceNormalizer, -2) => "E_OVERFLOW",
                (PilotId::RuPriceNormalizer, -3) => "E_NONPOSITIVE",
                (PilotId::RuPriceNormalizer, -4) => "E_UTF8",
                (PilotId::RuPriceNormalizer, -5) => "E_TOO_LONG",
                (PilotId::RuPriceNormalizer, -6) => "E_DISCOUNT",
                (PilotId::RuPriceNormalizer, -7) => "E_BAD_DECIMAL",
                (PilotId::RuTextHygiene, -4) => "E_UTF8",
                (PilotId::SwmFrameCodec, -1) => "E_ENVELOPE",
                (_, -100) => "SLOT_E_IN_LEN",
                (_, -101) => "SLOT_E_OUT_CAP",
                (_, -102) => "SLOT_E_INTERNAL",
                _ => "E_UNKNOWN",
            };
            json!({"error_code": code, "error_name": name})
        }
        Outcome::Trap(kind) => json!({"trap": kind}),
        Outcome::AbiViolation(msg) => json!({"abi_violation": msg}),
        Outcome::HostReject(code) => json!({"host_reject": code}),
        Outcome::Ok(bytes) => match p {
            PilotId::RuPriceNormalizer => decode_price(bytes),
            PilotId::RuTextHygiene => decode_hygiene(bytes),
            PilotId::SwmFrameCodec => decode_swm(bytes),
        },
    }
}

fn decode_price(b: &[u8]) -> Value {
    if b.len() != 48 {
        return json!({"decode_error": format!("expected 48 bytes, got {}", b.len())});
    }
    let ver = b[0];
    let flags = b[1];
    let unit = b[2];
    let basis = b[3];
    if ver != 1 {
        return json!({"decode_error": format!("bad ver {}", ver)});
    }
    if (flags & !0x07) != 0 {
        return json!({"decode_error": format!("reserved flag bits set: 0x{:02x}", flags)});
    }
    if unit > 3 || basis > 3 {
        return json!({"decode_error": format!("bad unit={} basis={}", unit, basis)});
    }
    let has_old = (flags & 0x01) != 0;
    let has_qty = (flags & 0x02) != 0;
    let has_claim = (flags & 0x04) != 0;

    let pack_count = u32::from_le_bytes(b[4..8].try_into().unwrap());
    let price_kop = i64::from_le_bytes(b[8..16].try_into().unwrap());
    let old_kop = i64::from_le_bytes(b[16..24].try_into().unwrap());
    let qty_milli = u64::from_le_bytes(b[24..32].try_into().unwrap());
    let unit_price_kop = i64::from_le_bytes(b[32..40].try_into().unwrap());
    let disc_claim_bp = i32::from_le_bytes(b[40..44].try_into().unwrap());
    let disc_calc_bp = i32::from_le_bytes(b[44..48].try_into().unwrap());

    if !has_qty
        && (unit != 0 || basis != 0 || qty_milli != 0 || unit_price_kop != 0 || pack_count != 1)
    {
        return json!({"decode_error": "absent qty fields not normalized"});
    }
    if !has_old && (old_kop != 0 || disc_calc_bp != 0) {
        return json!({"decode_error": "absent old price fields not zero"});
    }
    if !has_claim && disc_claim_bp != 0 {
        return json!({"decode_error": "absent claim field not zero"});
    }

    let unit_name = match unit {
        0 => "none",
        1 => "g",
        2 => "ml",
        3 => "pcs",
        _ => unreachable!(),
    };
    let basis_name = match basis {
        0 => "none",
        1 => "per_kg",
        2 => "per_l",
        3 => "per_pcs",
        _ => unreachable!(),
    };

    json!({
        "ver": ver,
        "flags": flags,
        "has_old": has_old,
        "has_qty": has_qty,
        "has_claim": has_claim,
        "unit": unit_name,
        "unit_code": unit,
        "basis": basis_name,
        "basis_code": basis,
        "pack_count": pack_count,
        "price_kop": price_kop,
        "old_kop": old_kop,
        "qty_milli": qty_milli,
        "unit_price_kop": unit_price_kop,
        "disc_claim_bp": disc_claim_bp,
        "disc_calc_bp": disc_calc_bp,
    })
}

fn decode_hygiene(b: &[u8]) -> Value {
    if b.len() < 32 {
        return json!({"decode_error": format!("expected >=32 bytes, got {}", b.len())});
    }
    let clean_len = u32::from_le_bytes(b[0..4].try_into().unwrap());
    let word_count = u32::from_le_bytes(b[4..8].try_into().unwrap());
    let stripped_invisibles = u32::from_le_bytes(b[8..12].try_into().unwrap());
    let normalized_spaces = u32::from_le_bytes(b[12..16].try_into().unwrap());
    let normalized_punct = u32::from_le_bytes(b[16..20].try_into().unwrap());
    let em_dash_count = u32::from_le_bytes(b[20..24].try_into().unwrap());
    let homoglyph_words = u32::from_le_bytes(b[24..28].try_into().unwrap());
    let homoglyph_chars = u32::from_le_bytes(b[28..32].try_into().unwrap());
    if clean_len as usize != b.len() - 32 {
        return json!({"decode_error": format!("clean_len {} != tail len {}", clean_len, b.len() - 32)});
    }
    let Ok(clean_utf8) = std::str::from_utf8(&b[32..]) else {
        return json!({"decode_error": "cleaned payload is not valid UTF-8"});
    };
    json!({
        "clean_len": clean_len,
        "word_count": word_count,
        "stripped_invisibles": stripped_invisibles,
        "normalized_spaces": normalized_spaces,
        "normalized_punct": normalized_punct,
        "em_dash_count": em_dash_count,
        "homoglyph_words": homoglyph_words,
        "homoglyph_chars": homoglyph_chars,
        "clean_utf8": clean_utf8,
    })
}

fn decode_swm(b: &[u8]) -> Value {
    if b.len() < 24 || !(b.len() - 24).is_multiple_of(24) {
        return json!({"decode_error": format!("bad swm output len {}", b.len())});
    }
    let ver = u32::from_le_bytes(b[0..4].try_into().unwrap());
    let status = u32::from_le_bytes(b[4..8].try_into().unwrap());
    let frames_ok = u32::from_le_bytes(b[8..12].try_into().unwrap());
    let err_off = u32::from_le_bytes(b[12..16].try_into().unwrap());
    let last_seq = u64::from_le_bytes(b[16..24].try_into().unwrap());
    if ver != 1 || status > 8 {
        return json!({"decode_error": format!("bad ver={} or status={}", ver, status)});
    }
    if frames_ok as usize != (b.len() - 24) / 24 {
        return json!({"decode_error": format!("frames_ok {} != descriptor count {}", frames_ok, (b.len() - 24) / 24)});
    }
    if status == 0 && err_off != 0xFFFF_FFFF {
        return json!({"decode_error": format!("status=0 requires err_off=0xFFFFFFFF, got {}", err_off)});
    }
    let mut frames = Vec::with_capacity(frames_ok as usize);
    for idx in 0..frames_ok as usize {
        let base = 24 + idx * 24;
        let payload_off = u32::from_le_bytes(b[base..base + 4].try_into().unwrap());
        let plen = u32::from_le_bytes(b[base + 4..base + 8].try_into().unwrap());
        let seq = u64::from_le_bytes(b[base + 8..base + 16].try_into().unwrap());
        let msg_type = u16::from_le_bytes(b[base + 16..base + 18].try_into().unwrap());
        let flags = b[base + 18];
        let reserved = b[base + 19];
        let crc32 = u32::from_le_bytes(b[base + 20..base + 24].try_into().unwrap());
        if reserved != 0 || (flags & 0xFC) != 0 || !(1..=64).contains(&msg_type) {
            return json!({"decode_error": format!("bad descriptor {} reserved={} flags={} type={}", idx, reserved, flags, msg_type)});
        }
        frames.push(json!({
            "payload_off": payload_off,
            "plen": plen,
            "seq": seq,
            "msg_type": msg_type,
            "flags": flags,
            "crc32": hex(&crc32.to_be_bytes()),
        }));
    }
    let status_name = match status {
        0 => "OK",
        1 => "TRUNC",
        2 => "MAGIC",
        3 => "VER",
        4 => "FLAGS",
        5 => "TYPE",
        6 => "LEN",
        7 => "CRC",
        8 => "REPLAY",
        _ => unreachable!(),
    };
    json!({
        "ver": ver,
        "status": status,
        "status_name": status_name,
        "frames_ok": frames_ok,
        "err_off": err_off,
        "last_seq": last_seq,
        "frames": frames,
    })
}
// END_BLOCK_DECODE

// START_BLOCK_BENCH_CORPUS
pub fn bench_corpus(p: PilotId, mb: u32) -> Vec<Vec<u8>> {
    let scale = mb.max(1) as usize;
    let mut rng = SplitMix64::new(0x5350_4543_4241_4E4B ^ ((p as u64) << 16));
    match p {
        PilotId::RuPriceNormalizer => {
            let count = 256 * scale;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                items.push(gen_price_structured(&mut rng, false));
            }
            items
        }
        PilotId::RuTextHygiene => {
            // 16 chunks of ~64 KiB each = 1 MiB per mb unit, every chunk <= 131072 B
            let n_chunks = 16 * scale;
            let target = 65_536usize;
            let base_para = "Обзор рынка: «SpecBank» проверяет\u{00A0}тексты\u{202F}— быстро, чётко\u{2026} Смартфон iPhone 16 и видеокарта RTX 5090 работают с WASM. Скрытый\u{200B}маркер и пoдмена\u{2800}букв фиксируются “строго” и ‘точно’.\n";
            let mut chunks = Vec::with_capacity(n_chunks);
            for c in 0..n_chunks {
                let mut s = String::with_capacity(target + 256);
                let header = format!("# Раздел {} — проверка блока\n", c + 1);
                s.push_str(&header);
                while s.len() + base_para.len() <= target {
                    s.push_str(base_para);
                }
                chunks.push(s.into_bytes());
            }
            chunks
        }
        PilotId::SwmFrameCodec => {
            // 16 multi-frame valid streams of ~64 KiB each = 1 MiB per mb unit
            let n_streams = 16 * scale;
            let mut streams = Vec::with_capacity(n_streams);
            let mut seq: u64 = 0;
            for _ in 0..n_streams {
                let prev = seq;
                let mut buf = Vec::with_capacity(65_536);
                buf.extend_from_slice(&prev.to_le_bytes());
                while buf.len() + 24 + 1000 <= 65_536 {
                    seq += 1;
                    let mut payload = vec![0u8; 1000];
                    for chunk in payload.as_chunks_mut::<8>().0 {
                        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
                    }
                    let f = encode_frame((seq & 3) as u8, ((seq % 64) + 1) as u16, seq, &payload);
                    buf.extend_from_slice(&f);
                }
                streams.push(buf);
            }
            streams
        }
    }
}
// END_BLOCK_BENCH_CORPUS
