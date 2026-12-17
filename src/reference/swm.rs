// START_MODULE_CONTRACT
// Module: M-REFERENCE (src/reference/swm.rs)
// Purpose: Normative pure-Rust reference oracle for swm-frame-codec (SPEC.md §6.3).
// Scope: 8-byte prev_seq envelope, SWM1 frame parsing, IEEE CRC32 (0xEDB88320), wrap-proof bounds, strict replay monotonicity, 24+24*K LE output.
// Depends: M-ABI, M-ERROR, M-EXEC
// Links: R-PILOT-SWM.wire, R-PILOT-SWM.witness-traps, R-PILOT-SWM.three-impl-golden, R-DIFF
// END_MODULE_CONTRACT
// START_MODULE_MAP
// eval          normative reference entry point for swm-frame-codec
// encode_frame  constructs a valid SWM1 frame with IEEE CRC32 trailer
// encode_stream wraps prev_seq + frames into an input buffer
// ieee_crc32    IEEE 802.3 CRC32 (poly 0xEDB88320, check "123456789" == 0xCBF43926)
// END_MODULE_MAP

use crate::abi::IN_CAP;
use crate::error::ErrCode;
use crate::exec::Outcome;

pub const E_ENVELOPE: i32 = -1;
pub const MAX_PAYLOAD_LEN: u32 = 65536;
pub const STATUS_OK: u32 = 0;
pub const STATUS_TRUNC: u32 = 1;
pub const STATUS_MAGIC: u32 = 2;
pub const STATUS_VER: u32 = 3;
pub const STATUS_FLAGS: u32 = 4;
pub const STATUS_TYPE: u32 = 5;
pub const STATUS_LEN: u32 = 6;
pub const STATUS_CRC: u32 = 7;
pub const STATUS_REPLAY: u32 = 8;

/// IEEE CRC32 matching crc32fast::hash ("123456789" -> 0xCBF43926).
pub fn ieee_crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

/// Encode a single valid SWM1 frame (24 B overhead + payload).
pub fn encode_frame(flags: u8, msg_type: u16, seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(24 + payload.len());
    f.extend_from_slice(b"SWM1");
    f.push(1u8);
    f.push(flags);
    f.extend_from_slice(&msg_type.to_le_bytes());
    f.extend_from_slice(&seq.to_le_bytes());
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.extend_from_slice(payload);
    let crc = ieee_crc32(&f);
    f.extend_from_slice(&crc.to_le_bytes());
    f
}

/// Encode an envelope with prev_seq followed by concatenated raw frame buffers.
pub fn encode_stream(prev_seq: u64, frames: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = 8 + frames.iter().map(|f| f.len()).sum::<usize>();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&prev_seq.to_le_bytes());
    for f in frames {
        buf.extend_from_slice(f);
    }
    buf
}

struct FrameDesc {
    payload_off: u32,
    plen: u32,
    seq: u64,
    msg_type: u16,
    flags: u8,
    crc32: u32,
}

// START_BLOCK_EVAL
// START_CONTRACT: eval
// Purpose: Decode SWM1 frame stream with exact SPEC.md §6.3 check ordering and wrap-proof lengths.
// Inputs: raw bytes (max 131072 B; <8 returns SlotErr(-1)).
// Outputs: Outcome::Ok(24 + 24*frames_ok bytes) or Outcome::SlotErr(-1).
// Side effects: none.
// END_CONTRACT
pub fn eval(input: &[u8]) -> Outcome {
    if input.len() > IN_CAP as usize {
        return Outcome::HostReject(ErrCode::ErrInputTooLarge);
    }
    if input.len() < 8 {
        return Outcome::SlotErr(E_ENVELOPE);
    }

    let mut last_seq = u64::from_le_bytes(input[0..8].try_into().unwrap());
    let mut off: usize = 8;
    let mut status: u32 = STATUS_OK;
    let mut frames: Vec<FrameDesc> = Vec::new();

    while off < input.len() {
        let rem = input.len() - off;
        if rem < 24 {
            status = STATUS_TRUNC;
            break;
        }
        if &input[off..off + 4] != b"SWM1" {
            status = STATUS_MAGIC;
            break;
        }
        let ver = input[off + 4];
        if ver != 1 {
            status = STATUS_VER;
            break;
        }
        let flags = input[off + 5];
        if (flags & 0xFC) != 0 {
            status = STATUS_FLAGS;
            break;
        }
        let msg_type = u16::from_le_bytes([input[off + 6], input[off + 7]]);
        if !(1..=64).contains(&msg_type) {
            status = STATUS_TYPE;
            break;
        }
        let seq = u64::from_le_bytes(input[off + 8..off + 16].try_into().unwrap());
        let plen = u32::from_le_bytes(input[off + 16..off + 20].try_into().unwrap());
        if plen > MAX_PAYLOAD_LEN {
            status = STATUS_LEN;
            break;
        }
        let plen_u = plen as usize;
        if plen_u > rem - 24 {
            status = STATUS_TRUNC;
            break;
        }
        let calc_crc = ieee_crc32(&input[off..off + 20 + plen_u]);
        let wire_crc = u32::from_le_bytes(
            input[off + 20 + plen_u..off + 24 + plen_u]
                .try_into()
                .unwrap(),
        );
        if calc_crc != wire_crc {
            status = STATUS_CRC;
            break;
        }
        if seq <= last_seq {
            status = STATUS_REPLAY;
            break;
        }

        frames.push(FrameDesc {
            payload_off: (off + 20) as u32,
            plen,
            seq,
            msg_type,
            flags,
            crc32: wire_crc,
        });
        last_seq = seq;
        off += 24 + plen_u;
    }

    let err_off: u32 = if status != STATUS_OK {
        off as u32
    } else {
        0xFFFF_FFFF
    };
    let frames_ok = frames.len() as u32;

    let mut out = Vec::with_capacity(24 + 24 * frames.len());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&frames_ok.to_le_bytes());
    out.extend_from_slice(&err_off.to_le_bytes());
    out.extend_from_slice(&last_seq.to_le_bytes());
    for fd in frames {
        out.extend_from_slice(&fd.payload_off.to_le_bytes());
        out.extend_from_slice(&fd.plen.to_le_bytes());
        out.extend_from_slice(&fd.seq.to_le_bytes());
        out.extend_from_slice(&fd.msg_type.to_le_bytes());
        out.push(fd.flags);
        out.push(0u8);
        out.extend_from_slice(&fd.crc32.to_le_bytes());
    }

    Outcome::Ok(out)
}
// END_BLOCK_EVAL
