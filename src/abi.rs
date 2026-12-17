// START_MODULE_CONTRACT
// Module: M-ABI — Rust side of Core WASM ABI v1 (SPEC.md §2) + shared hashing helpers.
// Invariants: R-ABI.exports9 (EXPORT_FUNCS + "memory"), constants mirror include/slot_abi.h byte-for-byte
//   (tests/core.rs cross-checks the #define values parsed from SLOT_ABI_H).
// END_MODULE_CONTRACT
// START_MODULE_MAP
// ABI constants · EXPORT_FUNCS · SLOT_ABI_H · abi_h_sha256 · sha256_hex · crc32_hex · MEM_BYTES
// END_MODULE_MAP

use sha2::{Digest, Sha256};

pub const ABI_VERSION: u32 = 1;
pub const CAPS_V1: u32 = 3;
pub const CAP_PURE: u32 = 0x1;
pub const CAP_STATELESS: u32 = 0x2;
pub const IN_CAP: u32 = 131072;
pub const OUT_CAP: u32 = 262144;
pub const STACK_SIZE: u32 = 32768;
pub const MEM_PAGES: u32 = 16;
pub const PAGE_SIZE: u32 = 65536;
pub const MEM_BYTES: u32 = MEM_PAGES * PAGE_SIZE;
pub const OUT_CANARY: u8 = 0xA5;
pub const E_IN_LEN: i32 = -100;
pub const E_OUT_CAP: i32 = -101;
pub const E_INTERNAL: i32 = -102;

/// Exported functions: (name, i32 params, i32 results). Plus the `memory` export.
pub const EXPORT_FUNCS: [(&str, u8, u8); 8] = [
    ("slot_abi_version", 0, 1),
    ("slot_cap_flags", 0, 1),
    ("slot_in_ptr", 0, 1),
    ("slot_in_cap", 0, 1),
    ("slot_out_ptr", 0, 1),
    ("slot_out_cap", 0, 1),
    ("slot_reset", 0, 0),
    ("slot_eval", 1, 1),
];
pub const EXPORT_MEMORY: &str = "memory";

pub const SLOT_ABI_H: &str = include_str!("../include/slot_abi.h");

pub fn abi_h_sha256() -> String {
    sha256_hex(SLOT_ABI_H.as_bytes())
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Lowercase 8-hex IEEE CRC32 (crc32fast).
pub fn crc32_hex(bytes: &[u8]) -> String {
    format!("{:08x}", crc32fast::hash(bytes))
}

/// Lowercase hex of arbitrary bytes.
pub fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}
