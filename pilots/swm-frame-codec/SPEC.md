# Pilot Specification: `swm-frame-codec`

## Overview
Deterministic freestanding C99 (wasm32, ABI v1) zero-copy frame stream decoder for `SWM1` telemetry/control frames with IEEE 802.3 CRC32 verification, wrap-proof length validation, and strict monotonic replay sequence checking.

## ABI Contract
- Include only `#include "slot_abi.h"`.
- Implement `static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap);` and `static void slot_reset_impl(void);`, ending with `SLOT_DEFINE()`.
- Pure, stateless, deterministic, zero floats, zero recursion, zero function pointers, zero VLAs, zero libc.
- Never modify `in`; never write `out` at indices `>= return value`.

## Input Wire Format
- Envelope header: bytes `[0..8)` = `prev_seq` (`u64` little-endian).
  - If `n < 8`, return `-1` (`E_ENVELOPE`) with no output.
- Followed by `0` or more concatenated `SWM1` frames starting at offset `8`.
- Each frame has `24` bytes of overhead (`20`-byte header + `4`-byte trailer) plus `payload_len` bytes of payload:
  - `[+0..+4)`: `magic` = ASCII `"SWM1"` (`0x53 0x57 0x4D 0x31`)
  - `[+4]`: `ver` (`u8`, must equal `1`)
  - `[+5]`: `flags` (`u8`, only bits `0x03` permitted; bits `0xFC` must be `0`)
  - `[+6..+8)`: `msg_type` (`u16` LE, must be in `1..=64`)
  - `[+8..+16)`: `seq` (`u64` LE, must be strictly greater than previous accepted sequence number)
  - `[+16..+20)`: `payload_len` (`u32` LE, must be `<= 65536`)
  - `[+20..+20+payload_len)`: `payload` bytes
  - `[+20+payload_len..+24+payload_len)`: `crc32` (`u32` LE) = IEEE CRC32 (reflected polynomial `0xEDB88320`, init `0xFFFFFFFF`, final XOR `0xFFFFFFFF`; standard check `crc32("123456789") == 0xCBF43926`) computed over frame bytes `[+0 .. +20+payload_len)`.

## Normative Validation Loop & Check Precedence
Initialize `last = prev_seq`, `off = 8`, `frames_ok = 0`, `status = 0`.
While `off < n`:
1. `rem = n - off`. If `rem < 24` -> `status = 1` (`TRUNC`), stop.
2. If `in[off..off+4] != "SWM1"` -> `status = 2` (`MAGIC`), stop.
3. If `ver != 1` -> `status = 3` (`VER`), stop.
4. If `(flags & 0xFC) != 0` -> `status = 4` (`FLAGS`), stop.
5. If `msg_type < 1 || msg_type > 64` -> `status = 5` (`TYPE`), stop.
6. If `payload_len > 65536` -> `status = 6` (`LEN`), stop.
7. If `payload_len > rem - 24` -> `status = 1` (`TRUNC`), stop. (Wraparound-safe!)
8. Compute IEEE CRC32 over `in[off .. off + 20 + payload_len]`. If it does not equal `wire_crc` -> `status = 7` (`CRC`), stop.
9. If `seq <= last` -> `status = 8` (`REPLAY`), stop. (Strict monotonicity: equal sequence numbers are rejected.)
10. Emit zero-copy descriptor for this frame, set `last = seq`, `frames_ok += 1`, `off += 24 + payload_len`.

After loop: `err_off = (status != 0) ? off : 0xFFFFFFFF`.
Previously validated frames remain in the output when a later frame fails. Cross-call sequence persistence is managed by the caller via `prev_seq` and `last_seq`.

## Output Wire Format (`24 + 24 * frames_ok` bytes little-endian)
- Header (`24` bytes):
  - `[0..4]`: `u32 ver = 1`
  - `[4..8]`: `u32 status` (`0=OK, 1=TRUNC, 2=MAGIC, 3=VER, 4=FLAGS, 5=TYPE, 6=LEN, 7=CRC, 8=REPLAY`)
  - `[8..12]`: `u32 frames_ok`
  - `[12..16]`: `u32 err_off` (`0xFFFFFFFF` if `status == 0`, else byte offset of failing frame)
  - `[16..24]`: `u64 last_seq` (`prev_seq` if `frames_ok == 0`, else `seq` of last valid frame)
- Followed by `frames_ok` descriptors, each `24` bytes:
  - `[+0..+4]`: `u32 payload_off` (absolute offset in input = `frame_off + 20`)
  - `[+4..+8]`: `u32 payload_len`
  - `[+8..+16]`: `u64 seq`
  - `[+16..+18]`: `u16 msg_type`
  - `[+18]`: `u8 flags`
  - `[+19]`: `u8 reserved = 0`
  - `[+20..+24]`: `u32 crc32`
- Return value: `24 + 24 * frames_ok` (always `<= 131088`).
