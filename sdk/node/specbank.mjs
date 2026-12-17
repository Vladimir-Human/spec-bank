// START_MODULE_CONTRACT
// Module: M-SDK-NODE (sdk/node/specbank.mjs)
// Purpose: Zero-dependency Node.js v24 SpecBank v2 SDK communicating over `specbank serve --stdio --binary`
//   (SBX1 24-byte LE framing) with BigInt for all 64-bit fields, backpressure handling, bounded frames,
//   strict wire decoders (price48, hygiene32, swm24, shrinkflation), and clean child reaping.
// Scope: SpecBank client, SBX1/SBQ1/SBR1 codecs, SbEvalMeta decoder, pilot wire decoders.
// Depends: Node v24 built-ins only (node:buffer, node:child_process, node:fs, node:path, node:url).
// Links: M-SDK-NODE, M-SERVE, M-RUNTIME, R-SDK.node-ipc-parity, R-SDK.one-snapshot-batch,
//   R-SDK.live-reload-monotonic.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// Constants (SB_EMBED_ABI_VERSION, SB_RC, SB_FLAG, SB_OUTCOME, SB_TRAP, SB_BANK, SB_STATUS, SB_OP)
// SpecBankError, SpecBankWireError
// encodeSbq1, decodeSbr1, decodeEvalMeta
// decodePrice48, decodeHygiene32, decodeSwm24, decodeShrinkflation, decodeOutput
// SpecBank (open, eval, evalBatch, reload, status, close)
// END_MODULE_MAP

import { Buffer } from 'node:buffer';
import { spawn } from 'node:child_process';
import { accessSync, constants as fsConstants, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// START_BLOCK_CONSTANTS
export const SB_EMBED_ABI_VERSION = 1;

export const SB_RC = Object.freeze({
  OK: 0,
  NULL_PTR: -1,
  INVALID_HANDLE: -2,
  SPACE: -3,
  BAD_FORMAT: -4,
  LIMIT: -5,
  BAD_ARG: -6,
  NOT_READY: -7,
  INTEGRITY: -8,
  HOST_ERR: -9,
  PANIC: -99,
});

const RC_NAMES = new Map(Object.entries(SB_RC).map(([k, v]) => [v, `SB_RC_${k}`]));

export const SB_FLAG = Object.freeze({
  NO_CANARY: 1 << 0,
  WARM: 1 << 1,
  AUTO_RELOAD: 1 << 2,
  ALLOW_DEGRADED: 1 << 3,
  KNOWN_FLAGS: 0x0f,
});

export const SB_OUTCOME = Object.freeze({
  OK: 1,
  SLOT_ERR: 2,
  TRAP: 3,
  ABI_VIOLATION: 4,
  HOST_REJECT: 5,
});

const OUTCOME_NAMES = Object.freeze({
  1: 'Ok',
  2: 'SlotErr',
  3: 'Trap',
  4: 'AbiViolation',
  5: 'HostReject',
});

export const SB_TRAP = Object.freeze({
  NONE: 0,
  FUEL_EXHAUSTED: 1,
  MEMORY_OOB: 2,
  INT_DIV_BY_ZERO: 3,
  INT_OVERFLOW: 4,
  UNREACHABLE: 5,
  STACK_OVERFLOW: 6,
  INTERRUPTED: 7,
  OTHER: 8,
});

const TRAP_NAMES = Object.freeze({
  0: 'None',
  1: 'FuelExhausted',
  2: 'MemoryOob',
  3: 'IntDivByZero',
  4: 'IntOverflow',
  5: 'Unreachable',
  6: 'StackOverflow',
  7: 'Interrupted',
  8: 'Other',
});

export const SB_BANK = Object.freeze({
  A: 0,
  B: 1,
});

export const SB_STATUS = Object.freeze({
  HEALTHY: 0,
  DEGRADED: 1,
  DEGRADED_NEEDS_HEAL: 2,
});

const STATUS_NAMES = Object.freeze({
  0: 'HEALTHY',
  1: 'DEGRADED',
  2: 'DEGRADED_NEEDS_HEAL',
});

export const SB_OP = Object.freeze({
  HELLO: 1,
  EVAL: 2,
  EVAL_BATCH: 3,
  RELOAD: 4,
  STATUS: 5,
  CLOSE: 6,
});

const SBX_FLAG_REQ = 0;
const SBX_FLAG_RESP = 1;

export const SB_MAX_PILOT_BYTES = 128;
export const SB_MAX_SINGLE_IN = 1 * 1024 * 1024;
export const SB_MAX_BATCH_ITEMS = 4096;
export const SB_MAX_BATCH_IN = 16 * 1024 * 1024;
export const SB_MAX_BATCH_OUT = 32 * 1024 * 1024;
export const SB_MAX_IPC_REQ_BODY = 16 * 1024 * 1024;
export const SB_MAX_IPC_RESP_BODY = 32 * 1024 * 1024;
export const SB_DEFAULT_TIMEOUT_MS = 30_000;
export const SB_DEFAULT_STARTUP_TIMEOUT_MS = 15_000;
const MAX_TIMEOUT_MS = 2_147_483_647;

const UTF8_STRICT = new TextDecoder('utf-8', { fatal: true });
const UTF8_LOSSY = new TextDecoder('utf-8', { fatal: false });
// END_BLOCK_CONSTANTS

// START_BLOCK_ERRORS
export class SpecBankError extends Error {
  constructor(rc, message = '') {
    const rcNum = Number(rc);
    const rcName = RC_NAMES.get(rcNum) ?? `SB_RC(${rcNum})`;
    super(message ? `${rcName} (${rcNum}): ${message}` : `${rcName} (${rcNum})`);
    this.name = 'SpecBankError';
    this.rc = rcNum;
    this.rcName = rcName;
    this.detail = message;
  }
}

export class SpecBankWireError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SpecBankWireError';
  }
}
// END_BLOCK_ERRORS

// START_BLOCK_WIRE_CODECS
function toBuffer(input) {
  if (Buffer.isBuffer(input)) return input;
  if (typeof input === 'string') return Buffer.from(input, 'utf8');
  if (input instanceof Uint8Array) return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  if (ArrayBuffer.isView(input)) return Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  if (input instanceof ArrayBuffer) return Buffer.from(input);
  throw new TypeError(`expected Buffer, Uint8Array, or string, got ${typeof input}`);
}

/**
 * Decode 64-byte LE SbEvalMeta using BigInt for all 64-bit fields.
 */
function validateOutcomeFields(outcome_kind, slot_ret, out_len, trap_kind, ctxLabel) {
  if (
    outcome_kind !== SB_OUTCOME.OK &&
    outcome_kind !== SB_OUTCOME.SLOT_ERR &&
    outcome_kind !== SB_OUTCOME.TRAP &&
    outcome_kind !== SB_OUTCOME.ABI_VIOLATION &&
    outcome_kind !== SB_OUTCOME.HOST_REJECT
  ) {
    throw new SpecBankWireError(`bad ${ctxLabel} outcome_kind: ${outcome_kind}`);
  }
  if (trap_kind > SB_TRAP.OTHER) {
    throw new SpecBankWireError(`bad ${ctxLabel} trap_kind: ${trap_kind}`);
  }
  if (outcome_kind === SB_OUTCOME.OK) {
    if (trap_kind !== SB_TRAP.NONE || slot_ret < 0 || slot_ret !== out_len) {
      throw new SpecBankWireError(
        `inconsistent Ok ${ctxLabel}: slot_ret=${slot_ret}, out_len=${out_len}, trap_kind=${trap_kind}`
      );
    }
  } else {
    if (out_len !== 0) {
      throw new SpecBankWireError(`non-Ok ${ctxLabel} has non-zero out_len=${out_len}`);
    }
    if (outcome_kind === SB_OUTCOME.SLOT_ERR && slot_ret >= 0) {
      throw new SpecBankWireError(`SlotErr ${ctxLabel} has non-negative slot_ret=${slot_ret}`);
    }
  }
}

export function decodeEvalMeta(buf, offset = 0) {
  const b = toBuffer(buf);
  if (offset < 0 || offset + 64 > b.length) {
    throw new SpecBankWireError(`SbEvalMeta needs 64 bytes at offset ${offset}, have ${b.length}`);
  }
  const outcome_kind = b.readUInt32LE(offset + 0);
  const slot_ret = b.readInt32LE(offset + 4);
  const out_len = b.readUInt32LE(offset + 8);
  const trap_kind = b.readUInt32LE(offset + 12);
  const fuel_used = b.readBigUInt64LE(offset + 16);
  const fuel_budget = b.readBigUInt64LE(offset + 24);
  const elapsed_ns = b.readBigUInt64LE(offset + 32);
  const gen = b.readBigUInt64LE(offset + 40);
  const ledger_seq = b.readBigUInt64LE(offset + 48);
  const bank_pos = b.readUInt8(offset + 56);
  const verifiedByte = b.readUInt8(offset + 57);
  const usedWarmByte = b.readUInt8(offset + 58);
  const status = b.readUInt8(offset + 59);
  const err_code = b.readUInt32LE(offset + 60);
  validateOutcomeFields(outcome_kind, slot_ret, out_len, trap_kind, 'SbEvalMeta');
  if (bank_pos !== SB_BANK.A && bank_pos !== SB_BANK.B) {
    throw new SpecBankWireError(`bad SbEvalMeta bank_pos: ${bank_pos}`);
  }
  if ((verifiedByte !== 0 && verifiedByte !== 1) || (usedWarmByte !== 0 && usedWarmByte !== 1)) {
    throw new SpecBankWireError(`bad SbEvalMeta bool bytes: verified=${verifiedByte}, used_warm=${usedWarmByte}`);
  }
  if (status > SB_STATUS.DEGRADED_NEEDS_HEAL) {
    throw new SpecBankWireError(`bad SbEvalMeta status: ${status}`);
  }
  const verified = verifiedByte === 1;
  const used_warm = usedWarmByte === 1;
  return {
    outcome_kind,
    outcome_name: OUTCOME_NAMES[outcome_kind] ?? `Unknown(${outcome_kind})`,
    ok: outcome_kind === SB_OUTCOME.OK,
    slot_ret,
    out_len,
    trap_kind,
    trap_name: TRAP_NAMES[trap_kind] ?? `Unknown(${trap_kind})`,
    fuel_used,
    fuel_budget,
    elapsed_ns,
    gen,
    ledger_seq,
    bank_pos,
    bank_name: bank_pos === SB_BANK.A ? 'A' : 'B',
    verified,
    used_warm,
    status,
    status_name: STATUS_NAMES[status] ?? `Unknown(${status})`,
    err_code,
  };
}

/**
 * Encode an array of inputs into an SBQ1 batch request frame (SPEC-V2.md §2.3).
 */
export function encodeSbq1(items) {
  if (!Array.isArray(items)) {
    throw new TypeError('items must be an array');
  }
  const count = items.length;
  if (count < 1 || count > SB_MAX_BATCH_ITEMS) {
    throw new SpecBankError(SB_RC.LIMIT, `batch count ${count} out of range 1..=${SB_MAX_BATCH_ITEMS}`);
  }
  const bufs = new Array(count);
  let total = 16;
  for (let i = 0; i < count; i += 1) {
    const b = toBuffer(items[i]);
    bufs[i] = b;
    total += 4 + b.length;
    if (total > SB_MAX_BATCH_IN) {
      throw new SpecBankError(SB_RC.LIMIT, `SBQ1 batch exceeds ${SB_MAX_BATCH_IN} bytes`);
    }
  }
  const out = Buffer.allocUnsafe(total);
  out.write('SBQ1', 0, 4, 'ascii');
  out.writeUInt32LE(0, 4); // flags must be 0 in SBQ1; outer flags govern
  out.writeUInt32LE(count, 8);
  out.writeUInt32LE(0, 12); // reserved
  let off = 16;
  for (let i = 0; i < count; i += 1) {
    const b = bufs[i];
    out.writeUInt32LE(b.length, off);
    off += 4;
    if (b.length > 0) {
      b.copy(out, off);
      off += b.length;
    }
  }
  return out;
}

/**
 * Strictly decode an SBR1 batch response frame using BigInt for all 64-bit fields (SPEC-V2.md §2.3).
 */
export function decodeSbr1(raw) {
  const b = toBuffer(raw);
  if (b.length < 96 || b.length > SB_MAX_BATCH_OUT) {
    throw new SpecBankWireError(`invalid SBR1 size: ${b.length}`);
  }
  if (b[0] !== 0x53 || b[1] !== 0x42 || b[2] !== 0x52 || b[3] !== 0x31) {
    throw new SpecBankWireError(`bad SBR1 magic: ${b.subarray(0, 4).toString('hex')}`);
  }
  const flags = b.readUInt32LE(4);
  const count = b.readUInt32LE(8);
  const bank_pos = b.readUInt8(12);
  const verifiedByte = b.readUInt8(13);
  const usedWarmByte = b.readUInt8(14);
  const status = b.readUInt8(15);
  const gen = b.readBigUInt64LE(16);
  const ledger_seq = b.readBigUInt64LE(24);
  const wasm_sha256 = Buffer.from(b.subarray(32, 64));
  const spec_sha256 = Buffer.from(b.subarray(64, 96));

  if (count < 1 || count > SB_MAX_BATCH_ITEMS) {
    throw new SpecBankWireError(`bad SBR1 count: ${count}`);
  }
  if (bank_pos !== SB_BANK.A && bank_pos !== SB_BANK.B) {
    throw new SpecBankWireError(`bad SBR1 bank_pos: ${bank_pos}`);
  }
  if ((verifiedByte !== 0 && verifiedByte !== 1) || (usedWarmByte !== 0 && usedWarmByte !== 1)) {
    throw new SpecBankWireError(`bad SBR1 bool bytes: verified=${verifiedByte}, used_warm=${usedWarmByte}`);
  }
  if (status > SB_STATUS.DEGRADED_NEEDS_HEAL) {
    throw new SpecBankWireError(`bad SBR1 status: ${status}`);
  }

  const snapshot = {
    flags,
    count,
    bank_pos,
    bank_name: bank_pos === SB_BANK.A ? 'A' : 'B',
    verified: verifiedByte === 1,
    used_warm: usedWarmByte === 1,
    status,
    status_name: STATUS_NAMES[status] ?? `Unknown(${status})`,
    gen,
    ledger_seq,
    wasm_sha256,
    wasm_sha256_hex: wasm_sha256.toString('hex'),
    spec_sha256,
    spec_sha256_hex: spec_sha256.toString('hex'),
  };

  const items = new Array(count);
  let off = 96;
  for (let i = 0; i < count; i += 1) {
    if (off + 40 > b.length) {
      throw new SpecBankWireError(`truncated SBR1 item header at index ${i}`);
    }
    const outcome_kind = b.readUInt32LE(off + 0);
    const slot_ret = b.readInt32LE(off + 4);
    const out_len = b.readUInt32LE(off + 8);
    const trap_kind = b.readUInt32LE(off + 12);
    const fuel_used = b.readBigUInt64LE(off + 16);
    const fuel_budget = b.readBigUInt64LE(off + 24);
    const elapsed_ns = b.readBigUInt64LE(off + 32);
    off += 40;

    validateOutcomeFields(outcome_kind, slot_ret, out_len, trap_kind, `SBR1 item ${i}`);

    let data;
    if (outcome_kind === SB_OUTCOME.OK) {
      if (off + out_len > b.length) {
        throw new SpecBankWireError(`truncated SBR1 item payload at index ${i}`);
      }
      data = Buffer.from(b.subarray(off, off + out_len));
      off += out_len;
    } else {
      data = Buffer.alloc(0);
    }

    items[i] = {
      outcome_kind,
      outcome_name: OUTCOME_NAMES[outcome_kind] ?? `Unknown(${outcome_kind})`,
      ok: outcome_kind === SB_OUTCOME.OK,
      slot_ret,
      out_len,
      trap_kind,
      trap_name: TRAP_NAMES[trap_kind] ?? `Unknown(${trap_kind})`,
      fuel_used,
      fuel_budget,
      elapsed_ns,
      data,
    };
  }
  if (off !== b.length) {
    throw new SpecBankWireError(`trailing bytes in SBR1: consumed ${off}, total ${b.length}`);
  }
  return { snapshot, items };
}

function encodeSbx1Frame(op, flags, reqId, rc, body) {
  if (body.length > SB_MAX_IPC_REQ_BODY) {
    throw new SpecBankError(SB_RC.LIMIT, `SBX1 request body exceeds ${SB_MAX_IPC_REQ_BODY} bytes`);
  }
  const frame = Buffer.allocUnsafe(24 + body.length);
  frame.write('SBX1', 0, 4, 'ascii');
  frame.writeUInt16LE(op, 4);
  frame.writeUInt16LE(flags, 6);
  frame.writeBigUInt64LE(reqId, 8);
  frame.writeUInt32LE(body.length, 16);
  frame.writeInt32LE(rc, 20);
  if (body.length > 0) {
    body.copy(frame, 24);
  }
  return frame;
}
// END_BLOCK_WIRE_CODECS

// START_BLOCK_PILOT_DECODERS
const PRICE_UNITS = Object.freeze({ 0: 'none', 1: 'g', 2: 'ml', 3: 'pcs' });
const PRICE_BASES = Object.freeze({ 0: 'none', 1: 'per_kg', 2: 'per_l', 3: 'per_pcs' });
const SWM_STATUSES = Object.freeze({
  0: 'OK',
  1: 'TRUNC',
  2: 'MAGIC',
  3: 'VER',
  4: 'FLAGS',
  5: 'TYPE',
  6: 'LEN',
  7: 'CRC',
  8: 'REPLAY',
});

/**
 * Strict 48-byte LE decoder for ru-price-normalizer (BigInt for all 64-bit money/qty fields).
 */
export function decodePrice48(raw) {
  const b = toBuffer(raw);
  if (b.length !== 48) {
    throw new SpecBankWireError(`price48: expected 48 bytes, got ${b.length}`);
  }
  const ver = b.readUInt8(0);
  const flags = b.readUInt8(1);
  const unit = b.readUInt8(2);
  const basis = b.readUInt8(3);
  if (ver !== 1) throw new SpecBankWireError(`price48: bad ver ${ver}`);
  if ((flags & ~0x07) !== 0) {
    throw new SpecBankWireError(`price48: reserved flag bits set: 0x${flags.toString(16)}`);
  }
  if (unit > 3 || basis > 3) {
    throw new SpecBankWireError(`price48: bad unit=${unit} basis=${basis}`);
  }
  const has_old = (flags & 0x01) !== 0;
  const has_qty = (flags & 0x02) !== 0;
  const has_claim = (flags & 0x04) !== 0;

  const pack_count = b.readUInt32LE(4);
  const price_kop = b.readBigInt64LE(8);
  const old_kop = b.readBigInt64LE(16);
  const qty_milli = b.readBigUInt64LE(24);
  const unit_price_kop = b.readBigInt64LE(32);
  const disc_claim_bp = b.readInt32LE(40);
  const disc_calc_bp = b.readInt32LE(44);

  if (!has_qty && (unit !== 0 || basis !== 0 || qty_milli !== 0n || unit_price_kop !== 0n || pack_count !== 1)) {
    throw new SpecBankWireError('price48: absent qty fields not normalized');
  }
  if (!has_old && (old_kop !== 0n || disc_calc_bp !== 0)) {
    throw new SpecBankWireError('price48: absent old price fields not zero');
  }
  if (!has_claim && disc_claim_bp !== 0) {
    throw new SpecBankWireError('price48: absent claim field not zero');
  }

  return {
    ver,
    flags,
    has_old,
    has_qty,
    has_claim,
    unit: PRICE_UNITS[unit],
    unit_code: unit,
    basis: PRICE_BASES[basis],
    basis_code: basis,
    pack_count,
    price_kop,
    old_kop,
    qty_milli,
    unit_price_kop,
    disc_claim_bp,
    disc_calc_bp,
  };
}

/**
 * Strict 32+N byte LE decoder for ru-text-hygiene (fatal UTF-8 validation).
 */
export function decodeHygiene32(raw) {
  const b = toBuffer(raw);
  if (b.length < 32) {
    throw new SpecBankWireError(`hygiene32: expected >=32 bytes, got ${b.length}`);
  }
  const clean_len = b.readUInt32LE(0);
  const word_count = b.readUInt32LE(4);
  const stripped_invisibles = b.readUInt32LE(8);
  const normalized_spaces = b.readUInt32LE(12);
  const normalized_punct = b.readUInt32LE(16);
  const em_dash_count = b.readUInt32LE(20);
  const homoglyph_words = b.readUInt32LE(24);
  const homoglyph_chars = b.readUInt32LE(28);
  if (clean_len !== b.length - 32) {
    throw new SpecBankWireError(`hygiene32: clean_len ${clean_len} != tail len ${b.length - 32}`);
  }
  let clean_utf8;
  try {
    clean_utf8 = UTF8_STRICT.decode(b.subarray(32));
  } catch (err) {
    throw new SpecBankWireError(`hygiene32: cleaned payload is not valid UTF-8: ${err.message}`);
  }
  return {
    clean_len,
    word_count,
    stripped_invisibles,
    normalized_spaces,
    normalized_punct,
    em_dash_count,
    homoglyph_words,
    homoglyph_chars,
    clean_utf8,
  };
}

/**
 * Strict 24+24*K byte LE decoder for swm-frame-codec (BigInt for last_seq & frame seq).
 */
export function decodeSwm24(raw, rawInput = null) {
  const b = toBuffer(raw);
  if (b.length < 24 || (b.length - 24) % 24 !== 0) {
    throw new SpecBankWireError(`swm24: bad output len ${b.length}`);
  }
  const ver = b.readUInt32LE(0);
  const status = b.readUInt32LE(4);
  const frames_ok = b.readUInt32LE(8);
  const err_off = b.readUInt32LE(12);
  const last_seq = b.readBigUInt64LE(16);
  if (ver !== 1 || status > 8) {
    throw new SpecBankWireError(`swm24: bad ver=${ver} or status=${status}`);
  }
  if (frames_ok !== (b.length - 24) / 24) {
    throw new SpecBankWireError(`swm24: frames_ok ${frames_ok} != descriptor count ${(b.length - 24) / 24}`);
  }
  if (status === 0 && err_off !== 0xffffffff) {
    throw new SpecBankWireError(`swm24: status=0 requires err_off=0xFFFFFFFF, got ${err_off}`);
  }
  const inputLen =
    typeof rawInput === 'number'
      ? rawInput
      : rawInput != null
        ? toBuffer(rawInput).length
        : null;
  const frames = new Array(frames_ok);
  for (let i = 0; i < frames_ok; i += 1) {
    const base = 24 + i * 24;
    const payload_off = b.readUInt32LE(base + 0);
    const plen = b.readUInt32LE(base + 4);
    const seq = b.readBigUInt64LE(base + 8);
    const msg_type = b.readUInt16LE(base + 16);
    const flags = b.readUInt8(base + 18);
    const reserved = b.readUInt8(base + 19);
    const crc32 = b.readUInt32LE(base + 20);
    if (reserved !== 0 || (flags & 0xfc) !== 0 || msg_type < 1 || msg_type > 64) {
      throw new SpecBankWireError(
        `swm24: bad descriptor ${i} reserved=${reserved} flags=${flags} type=${msg_type}`
      );
    }
    if (payload_off < 28) {
      throw new SpecBankWireError(`swm24: descriptor ${i} payload_off=${payload_off} < 28`);
    }
    if (inputLen !== null && payload_off + plen + 4 > inputLen) {
      throw new SpecBankWireError(
        `swm24: descriptor ${i} slice [${payload_off}, ${payload_off + plen}+4) exceeds input ${inputLen}`
      );
    }
    frames[i] = {
      payload_off,
      plen,
      seq,
      msg_type,
      flags,
      crc32: crc32.toString(16).padStart(8, '0'),
    };
  }
  return {
    ver,
    status,
    status_name: SWM_STATUSES[status],
    frames_ok,
    err_off,
    last_seq,
    frames,
  };
}

const SHRINK_FAMILIES = Object.freeze({ 0: 'none', 1: 'kg', 2: 'l', 3: 'pcs' });

/**
 * Strict 48+8*K byte LE decoder for custom-pilots/ru-unit-shrinkflation
 * (BigInt for all 4 64-bit *_micro fields).
 */
export function decodeShrinkflation(raw) {
  const b = toBuffer(raw);
  if (b.length < 48 || b.length > 48 + 512 * 8) {
    throw new SpecBankWireError(`shrinkflation: bad output len ${b.length}`);
  }
  const ver = b.readUInt8(0);
  const flags = b.readUInt8(1);
  const primary_family = b.readUInt8(2);
  const family_order = b.readUInt8(3);
  const span_count = b.readUInt16LE(4);
  const reserved = b.readUInt16LE(6);
  const cleaned_cp_len = b.readUInt32LE(8);
  const invisibles_stripped = b.readUInt32LE(12);
  const kg_micro = b.readBigUInt64LE(16);
  const l_micro = b.readBigUInt64LE(24);
  const pcs_micro = b.readBigUInt64LE(32);
  const primary_qty_micro = b.readBigUInt64LE(40);

  if (ver !== 1) throw new SpecBankWireError(`shrinkflation: bad ver ${ver}`);
  if (reserved !== 0) throw new SpecBankWireError(`shrinkflation: non-zero reserved ${reserved}`);
  if (primary_family > 3) throw new SpecBankWireError(`shrinkflation: bad primary_family ${primary_family}`);
  if ((family_order & 0xc0) !== 0) {
    throw new SpecBankWireError(`shrinkflation: reserved family_order bits set: 0x${family_order.toString(16)}`);
  }
  if (span_count > 512) throw new SpecBankWireError(`shrinkflation: span_count ${span_count} > 512`);
  const expectedLen = 48 + span_count * 8;
  if (b.length !== expectedLen) {
    throw new SpecBankWireError(`shrinkflation: expected ${expectedLen} bytes for ${span_count} spans, got ${b.length}`);
  }

  const has_kg = (flags & 0x01) !== 0;
  const has_l = (flags & 0x02) !== 0;
  const has_pcs = (flags & 0x04) !== 0;
  const ambig_kg = (flags & 0x08) !== 0;
  const ambig_l = (flags & 0x10) !== 0;
  const ambig_pcs = (flags & 0x20) !== 0;
  const has_multipack = (flags & 0x40) !== 0;
  const had_invisibles = (flags & 0x80) !== 0;

  if ((has_kg && ambig_kg) || (has_l && ambig_l) || (has_pcs && ambig_pcs)) {
    throw new SpecBankWireError(`shrinkflation: HAS_* and AMBIG_* overlap in flags 0x${flags.toString(16)}`);
  }
  if (has_kg !== (kg_micro > 0n) || has_l !== (l_micro > 0n) || has_pcs !== (pcs_micro > 0n)) {
    throw new SpecBankWireError('shrinkflation: HAS_* flag disagrees with *_micro > 0');
  }
  if (had_invisibles !== (invisibles_stripped > 0)) {
    throw new SpecBankWireError('shrinkflation: HAD_INVISIBLES disagrees with invisibles_stripped > 0');
  }
  const expectedPrimary =
    primary_family === 0 ? 0n : primary_family === 1 ? kg_micro : primary_family === 2 ? l_micro : pcs_micro;
  if (primary_qty_micro !== expectedPrimary) {
    throw new SpecBankWireError(
      `shrinkflation: primary_qty_micro ${primary_qty_micro} != expected ${expectedPrimary}`
    );
  }

  const orderCodes = [family_order & 0x03, (family_order >> 2) & 0x03, (family_order >> 4) & 0x03];
  const family_order_names = orderCodes.filter((c) => c !== 0).map((c) => SHRINK_FAMILIES[c]);

  const spans = new Array(span_count);
  for (let i = 0; i < span_count; i += 1) {
    const start_cp = b.readUInt32LE(48 + i * 8);
    const end_cp = b.readUInt32LE(48 + i * 8 + 4);
    if (!(start_cp < end_cp && end_cp <= cleaned_cp_len)) {
      throw new SpecBankWireError(
        `shrinkflation: invalid span ${i}: [${start_cp}, ${end_cp}) vs cleaned_cp_len=${cleaned_cp_len}`
      );
    }
    spans[i] = [start_cp, end_cp];
  }

  return {
    ver,
    flags,
    has_kg,
    has_l,
    has_pcs,
    ambig_kg,
    ambig_l,
    ambig_pcs,
    has_multipack,
    had_invisibles,
    primary_family: SHRINK_FAMILIES[primary_family],
    primary_family_code: primary_family,
    family_order,
    family_order_names,
    span_count,
    cleaned_cp_len,
    invisibles_stripped,
    kg_micro,
    l_micro,
    pcs_micro,
    primary_qty_micro,
    spans,
  };
}

export function decodeOutput(pilot, raw, rawInput = null) {
  if (pilot === 'ru-price-normalizer' || pilot === 'price48') return decodePrice48(raw);
  if (pilot === 'ru-text-hygiene' || pilot === 'hygiene32') return decodeHygiene32(raw);
  if (pilot === 'swm-frame-codec' || pilot === 'swm24') return decodeSwm24(raw, rawInput);
  if (pilot === 'ru-unit-shrinkflation' || pilot === 'shrinkflation') return decodeShrinkflation(raw);
  throw new SpecBankWireError(`no built-in wire decoder for pilot ${pilot}`);
}
// END_BLOCK_PILOT_DECODERS

// START_BLOCK_STREAM_READER
/**
 * Chunked binary stream reader avoiding O(N^2) Buffer.concat on partial/coalesced IPC streams.
 */
class ChunkReader {
  constructor() {
    this._chunks = [];
    this._offset = 0;
    this._available = 0;
  }

  get available() {
    return this._available;
  }

  push(chunk) {
    if (chunk.length === 0) return;
    this._chunks.push(chunk);
    this._available += chunk.length;
  }

  take(n) {
    if (n === 0) return Buffer.alloc(0);
    if (n > this._available) return null;
    const first = this._chunks[0];
    const firstRem = first.length - this._offset;
    if (n <= firstRem) {
      const slice = Buffer.from(first.subarray(this._offset, this._offset + n));
      this._offset += n;
      this._available -= n;
      if (this._offset === first.length) {
        this._chunks.shift();
        this._offset = 0;
      }
      return slice;
    }
    const out = Buffer.allocUnsafe(n);
    let written = 0;
    while (written < n) {
      const head = this._chunks[0];
      const avail = head.length - this._offset;
      const takeNow = Math.min(avail, n - written);
      head.copy(out, written, this._offset, this._offset + takeNow);
      written += takeNow;
      this._offset += takeNow;
      this._available -= takeNow;
      if (this._offset === head.length) {
        this._chunks.shift();
        this._offset = 0;
      }
    }
    return out;
  }
}
// END_BLOCK_STREAM_READER

// START_BLOCK_CLIENT
function isExecutableFile(pathStr) {
  try {
    if (!statSync(pathStr).isFile()) return false;
    if (process.platform !== 'win32') {
      accessSync(pathStr, fsConstants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

function validatePathOpt(val, name, required) {
  if (val === undefined || val === null) {
    if (required) {
      throw new SpecBankError(SB_RC.BAD_ARG, `SpecBank.open requires { ${name} }`);
    }
    return null;
  }
  if (typeof val !== 'string') {
    throw new TypeError(`${name} must be a string, got ${typeof val}`);
  }
  if (val.length === 0) {
    throw new SpecBankError(SB_RC.BAD_ARG, `${name} must not be empty`);
  }
  if (val.includes('\0')) {
    throw new SpecBankError(SB_RC.BAD_ARG, `${name} must not contain NUL bytes`);
  }
  return val;
}

function validateTimeoutMs(val, name, defaultVal) {
  if (val === undefined) return defaultVal;
  if (typeof val !== 'number' || !Number.isFinite(val) || val <= 0) {
    throw new TypeError(`${name} must be a finite positive number, got ${val}`);
  }
  if (val > MAX_TIMEOUT_MS) {
    throw new RangeError(`${name} exceeds max timer delay ${MAX_TIMEOUT_MS} ms, got ${val}`);
  }
  return val;
}

function findExeOnPath(exeName) {
  const rawPath = process.env.PATH || process.env.Path || '';
  const sep = process.platform === 'win32' ? ';' : ':';
  for (const dir of rawPath.split(sep)) {
    if (!dir) continue;
    const cand = join(dir, exeName);
    if (isExecutableFile(cand)) return cand;
  }
  return null;
}

export function defaultBinPath() {
  if (process.env.SPECBANK_BIN) return resolve(process.env.SPECBANK_BIN);
  const here = dirname(fileURLToPath(import.meta.url));
  const repoRoot = resolve(here, '..', '..');
  const exe = process.platform === 'win32' ? 'specbank.exe' : 'specbank';
  // 1. Installed release archive sibling (`<prefix>/sdk/node/specbank.mjs` -> `<prefix>/bin/specbank`)
  const archiveBin = join(repoRoot, 'bin', exe);
  if (isExecutableFile(archiveBin)) return archiveBin;
  // 2. Binary on PATH
  const onPath = findExeOnPath(exe);
  if (onPath) return onPath;
  // 3. Checkout target/release (never silently falls back to debug builds)
  return join(repoRoot, 'target', 'release', exe);
}

function parseU64BigIntSource(source, fieldName) {
  if (typeof source !== 'string' || !/^(?:0|[1-9][0-9]*)$/.test(source)) {
    throw new SpecBankWireError(`status.${fieldName} must be an unsigned integer, got ${source}`);
  }
  const v = BigInt(source);
  if (v < 0n || v > 18446744073709551615n) {
    throw new SpecBankWireError(`status.${fieldName} exceeds u64 range: ${source}`);
  }
  return v;
}

/**
 * Parse SpecBank status JSON preserving exact 64-bit `gen` and `ledger_seq` as BigInt
 * via Node >= 22 JSON.parse source reviver (zero Number rounding loss above 2^53-1).
 */
export function parseStatusJson(jsonStr) {
  return JSON.parse(jsonStr, (key, value, context) => {
    if (key === 'gen' || key === 'ledger_seq') {
      if (!context || typeof context.source !== 'string') {
        throw new SpecBankWireError(
          `JSON.parse source reviver context.source is unavailable (Node >= 22 required) while parsing status.${key}`
        );
      }
      return parseU64BigIntSource(context.source, key);
    }
    return value;
  });
}

function encodePilot(pilot) {
  if (typeof pilot !== 'string' || pilot.length === 0) {
    throw new SpecBankError(SB_RC.BAD_ARG, 'pilot must be a non-empty string');
  }
  const b = Buffer.from(pilot, 'utf8');
  if (b.length > SB_MAX_PILOT_BYTES) {
    throw new SpecBankError(SB_RC.LIMIT, `pilot name exceeds ${SB_MAX_PILOT_BYTES} bytes`);
  }
  return b;
}

export class SpecBank {
  /**
   * Open a SpecBank v2 IPC session over `specbank serve --stdio --binary`.
   * @param {object} opts
   * @param {string} opts.root - SpecBank repository root
   * @param {string} [opts.state] - State directory override
   * @param {string} [opts.pilotsDir] - Custom pilots directory
   * @param {string} [opts.bin] - Explicit absolute path to specbank binary
   * @param {boolean} [opts.allowDegraded=false] - Allow evaluating DEGRADED/unverified banks (F-mode only)
   */
  static async open(opts) {
    if (!opts || typeof opts !== 'object') {
      throw new SpecBankError(SB_RC.BAD_ARG, 'SpecBank.open requires { root }');
    }
    const rootPath = validatePathOpt(opts.root, 'root', true);
    const statePath = validatePathOpt(opts.state, 'state', false);
    const pilotsDirPath = validatePathOpt(opts.pilotsDir, 'pilotsDir', false);
    const explicitBin = validatePathOpt(opts.bin, 'bin', false);
    if (opts.allowDegraded !== undefined && typeof opts.allowDegraded !== 'boolean') {
      throw new TypeError(`allowDegraded must be a boolean, got ${typeof opts.allowDegraded}`);
    }
    const timeoutMs = validateTimeoutMs(opts.timeoutMs, 'timeoutMs', SB_DEFAULT_TIMEOUT_MS);
    const startupTimeoutMs = validateTimeoutMs(
      opts.startupTimeoutMs,
      'startupTimeoutMs',
      SB_DEFAULT_STARTUP_TIMEOUT_MS
    );
    const binPath = resolve(explicitBin ?? defaultBinPath());
    if (!isExecutableFile(binPath)) {
      throw new SpecBankError(SB_RC.HOST_ERR, `specbank binary not found or not executable: ${binPath}`);
    }
    const args = ['--root', rootPath];
    if (statePath !== null) {
      args.push('--state', statePath);
    }
    if (pilotsDirPath !== null) {
      args.push('--pilots-dir', pilotsDirPath);
    }
    args.push('serve', '--stdio', '--binary');

    const child = spawn(binPath, args, {
      shell: false,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const client = new SpecBank(child, opts.allowDegraded === true, timeoutMs);
    try {
      const helloReq = Buffer.allocUnsafe(4);
      helloReq.writeUInt32LE(SB_EMBED_ABI_VERSION, 0);
      const resp = await client._rpc(SB_OP.HELLO, helloReq, startupTimeoutMs);
      if (resp.length !== 8) {
        throw new SpecBankWireError(`bad HELLO response length: ${resp.length}`);
      }
      const abiVer = resp.readUInt32LE(0);
      client.protocolCaps = resp.readUInt32LE(4);
      if (abiVer !== SB_EMBED_ABI_VERSION) {
        throw new SpecBankWireError(`ABI version mismatch: expected ${SB_EMBED_ABI_VERSION}, got ${abiVer}`);
      }
      return client;
    } catch (err) {
      await client.close();
      throw err;
    }
  }

  constructor(child, allowDegraded, timeoutMs = SB_DEFAULT_TIMEOUT_MS) {
    this._child = child;
    this.allowDegraded = allowDegraded;
    this.timeoutMs = validateTimeoutMs(timeoutMs, 'timeoutMs', SB_DEFAULT_TIMEOUT_MS);
    this.protocolCaps = 0;
    this._closed = false;
    this._fatalError = null;
    this._nextId = 1n;
    this._reader = new ChunkReader();
    this._pendingHeader = null; // { op, flags, id, bodyLen, rc }
    this._inflight = []; // [{ op, id, settled, timer, settle }]
    this._pendingRpcs = new Set(); // all queued + in-flight RPC records
    this._sendChain = Promise.resolve();
    this._queuedCount = 0;
    this._queuedBytes = 0;
    this._stderrBuf = [];
    this._stderrBytes = 0;
    this._closePromise = null;
    this._exited = false;
    this._exitPromise = new Promise((res) => {
      this._resolveExit = res;
    });

    // W10-S3-01: Attach child 'error' listener BEFORE touching stdio streams so synchronous/async
    // spawn errors (e.g. EMFILE/ENFILE) never escape as uncaught EventEmitter exceptions.
    child.on('error', (err) => {
      this._failAll(new SpecBankError(SB_RC.HOST_ERR, `specbank serve spawn error: ${err.message}`));
    });

    if (child.stderr) {
      child.stderr.on('data', (chunk) => {
        if (this._stderrBytes < 4096) {
          const take = chunk.subarray(0, 4096 - this._stderrBytes);
          this._stderrBuf.push(take);
          this._stderrBytes += take.length;
        }
      });
      child.stderr.on('error', (err) => {
        if (!this._closed && !this._exited) {
          this._abortProtocol(new SpecBankError(SB_RC.HOST_ERR, `IPC stderr error: ${err.message}`));
        }
      });
    }

    // V2-S1-01 (P0): Persistent stdin error listener prevents unhandled EventEmitter crashes
    // if the child closes the pipe asynchronously after write() already returned true.
    if (child.stdin) {
      child.stdin.on('error', (err) => {
        if (!this._closed && !this._exited) {
          this._abortProtocol(new SpecBankError(SB_RC.HOST_ERR, `IPC stdin error: ${err.message}`));
        }
      });
    }

    if (child.stdout) {
      child.stdout.on('data', (chunk) => {
        this._reader.push(chunk);
        this._drainFrames();
      });
      child.stdout.on('error', (err) => {
        if (!this._closed && !this._exited) {
          this._abortProtocol(new SpecBankError(SB_RC.HOST_ERR, `IPC stdout error: ${err.message}`));
        }
      });
      const onStdoutClosedEarly = () => {
        if (!this._closed && !this._exited) {
          this._abortProtocol(new SpecBankError(SB_RC.HOST_ERR, 'IPC stdout closed unexpectedly'));
        }
      };
      child.stdout.on('end', onStdoutClosedEarly);
      child.stdout.on('close', onStdoutClosedEarly);
    }

    child.on('close', (code, signal) => {
      this._exited = true;
      let extra = '';
      if (process.env.SPECBANK_DEBUG_STDERR === '1' && this._stderrBuf.length > 0) {
        const rawTail = UTF8_LOSSY.decode(Buffer.concat(this._stderrBuf))
          .replace(/[\x00-\x1f\x7f]+/g, ' ')
          .trim()
          .slice(0, 256);
        if (rawTail) extra = `, stderr=${rawTail}`;
      }
      this._failAll(
        new SpecBankError(
          SB_RC.HOST_ERR,
          `specbank serve exited (code=${code}, signal=${signal}${extra})`
        )
      );
      this._resolveExit({ code, signal });
    });
  }

  _failAll(err) {
    while (this._inflight.length > 0) {
      const req = this._inflight.shift();
      req.settle(false, err);
    }
    for (const req of Array.from(this._pendingRpcs)) {
      req.settle(false, err);
    }
  }

  _abortProtocol(err) {
    if (this._fatalError === null) {
      this._fatalError = err;
    }
    this._closed = true;
    this._failAll(this._fatalError);
    try {
      this._child.stdin.destroy();
    } catch { /* ignore */ }
    if (!this._exited) {
      try {
        this._child.kill();
      } catch { /* ignore */ }
    }
  }

  _drainFrames() {
    while (true) {
      if (this._fatalError !== null) return;
      if (this._pendingHeader === null) {
        if (this._reader.available < 24) return;
        const hdr = this._reader.take(24);
        if (hdr[0] !== 0x53 || hdr[1] !== 0x42 || hdr[2] !== 0x58 || hdr[3] !== 0x31) {
          this._abortProtocol(new SpecBankWireError(`bad SBX1 magic: ${hdr.subarray(0, 4).toString('hex')}`));
          return;
        }
        const op = hdr.readUInt16LE(4);
        const flags = hdr.readUInt16LE(6);
        const id = hdr.readBigUInt64LE(8);
        const bodyLen = hdr.readUInt32LE(16);
        const rc = hdr.readInt32LE(20);
        if (flags !== SBX_FLAG_RESP) {
          this._abortProtocol(new SpecBankWireError(`unexpected SBX1 flags=${flags}`));
          return;
        }
        if (bodyLen > SB_MAX_IPC_RESP_BODY) {
          this._abortProtocol(new SpecBankError(SB_RC.LIMIT, `SBX1 response body ${bodyLen} exceeds ${SB_MAX_IPC_RESP_BODY}`));
          return;
        }
        this._pendingHeader = { op, flags, id, bodyLen, rc };
      }

      const h = this._pendingHeader;
      if (this._reader.available < h.bodyLen) return;
      const body = this._reader.take(h.bodyLen);
      this._pendingHeader = null;

      const req = this._inflight.shift();
      if (!req) {
        this._abortProtocol(new SpecBankWireError(`unsolicited SBX1 frame op=${h.op} id=${h.id}`));
        return;
      }
      if (req.op !== h.op || req.id !== h.id) {
        req.settle(false, new SpecBankWireError(`SBX1 frame mismatch: got op=${h.op} id=${h.id}, want op=${req.op} id=${req.id}`));
        this._abortProtocol(new SpecBankWireError('SBX1 stream desynchronized'));
        return;
      }
      // W8-S5-06: Check monotonic deadline immediately before accepting/resolving a response.
      if (performance.now() >= req.deadlineMs) {
        req.failTimeout();
        return;
      }
      if (h.rc < 0) {
        const msg = body.length > 0 ? UTF8_LOSSY.decode(body) : '';
        req.settle(false, new SpecBankError(h.rc, msg));
      } else {
        req.settle(true, body);
      }
    }
  }

  _writeWithBackpressure(buf) {
    return new Promise((resolveWrite, rejectWrite) => {
      if (this._fatalError !== null) {
        rejectWrite(this._fatalError);
        return;
      }
      if (this._exited || this._child.stdin.destroyed) {
        rejectWrite(new SpecBankError(SB_RC.INVALID_HANDLE, 'IPC stdin closed'));
        return;
      }
      let settled = false;
      const finish = (err) => {
        if (settled) return;
        settled = true;
        this._child.stdin.off('drain', onDrain);
        this._child.stdin.off('close', onClose);
        if (err) {
          rejectWrite(new SpecBankError(SB_RC.HOST_ERR, `IPC write failed: ${err.message}`));
        } else {
          resolveWrite();
        }
      };
      const onDrain = () => finish(null);
      const onClose = () => finish(new Error('stdin closed before drain'));
      this._child.stdin.once('close', onClose);
      const ok = this._child.stdin.write(buf, (err) => {
        if (err) finish(err);
      });
      if (ok) {
        finish(null);
      } else {
        this._child.stdin.once('drain', onDrain);
      }
    });
  }

  _rpc(op, body, timeoutMs = this.timeoutMs) {
    if (this._fatalError !== null) {
      return Promise.reject(this._fatalError);
    }
    if (this._closed || this._exited) {
      return Promise.reject(new SpecBankError(SB_RC.INVALID_HANDLE, 'SpecBank client is closed'));
    }
    let effTimeoutMs;
    try {
      effTimeoutMs = validateTimeoutMs(timeoutMs, 'timeoutMs', this.timeoutMs);
    } catch (err) {
      return Promise.reject(err);
    }
    const frameBytes = 24 + body.length;
    if (this._queuedCount >= 1024 || this._queuedBytes + frameBytes > 64 * 1024 * 1024) {
      return Promise.reject(
        new SpecBankError(SB_RC.LIMIT, 'IPC send queue limit exceeded (too many pending requests)')
      );
    }
    const id = this._nextId;
    this._nextId += 1n;
    const frame = encodeSbx1Frame(op, SBX_FLAG_REQ, id, 0, body);
    this._queuedCount += 1;
    this._queuedBytes += frame.length;

    const deadlineMs = performance.now() + effTimeoutMs;
    const resultPromise = new Promise((resolveRpc, rejectRpc) => {
      const rec = {
        op,
        id,
        deadlineMs,
        settled: false,
        timer: null,
        failTimeout: () => {
          if (rec.settled) return;
          const opLabel = op === SB_OP.HELLO ? 'HELLO' : `op=${op}`;
          const err = new SpecBankError(
            SB_RC.HOST_ERR,
            `IPC ${opLabel} timed out after ${effTimeoutMs} ms`
          );
          this._abortProtocol(err);
          if (op !== SB_OP.CLOSE) {
            this.close().catch(() => {});
          }
        },
        settle: (isOk, value) => {
          if (rec.settled) return;
          rec.settled = true;
          if (rec.timer !== null) {
            clearTimeout(rec.timer);
            rec.timer = null;
          }
          this._pendingRpcs.delete(rec);
          if (isOk) {
            resolveRpc(value);
          } else {
            rejectRpc(value);
          }
        },
      };
      this._pendingRpcs.add(rec);

      // W6-S6-04 & W8-S5-06: Arm finite per-call deadline at enqueue (covers queueing, backpressure drain, and response).
      rec.timer = setTimeout(() => rec.failTimeout(), effTimeoutMs);
      if (typeof rec.timer.unref === 'function') rec.timer.unref();

      this._sendChain = this._sendChain
        .then(async () => {
          this._queuedCount = Math.max(0, this._queuedCount - 1);
          this._queuedBytes = Math.max(0, this._queuedBytes - frame.length);
          if (rec.settled) return;
          // W8-S5-06: Check monotonic deadline immediately BEFORE dispatch so overdue queued commands write 0 bytes.
          if (performance.now() >= rec.deadlineMs) {
            rec.failTimeout();
            return;
          }
          if (this._fatalError !== null) {
            throw this._fatalError;
          }
          if (this._exited || (this._closed && op !== SB_OP.CLOSE)) {
            throw new SpecBankError(SB_RC.INVALID_HANDLE, 'SpecBank child process already exited');
          }
          this._inflight.push(rec);
          await this._writeWithBackpressure(frame);
        })
        .catch((err) => {
          const idx = this._inflight.indexOf(rec);
          if (idx >= 0) this._inflight.splice(idx, 1);
          rec.settle(false, err);
          if (this._fatalError === null && op !== SB_OP.CLOSE) {
            this._abortProtocol(err);
            this.close().catch(() => {});
          }
        });
    });

    return resultPromise;
  }

  _buildFlags(opts = {}, allowWarm = false) {
    let flags = 0;
    if (opts.canary !== undefined && typeof opts.canary !== 'boolean') {
      throw new TypeError(`canary must be a boolean, got ${typeof opts.canary}`);
    }
    if (opts.warm !== undefined && typeof opts.warm !== 'boolean') {
      throw new TypeError(`warm must be a boolean, got ${typeof opts.warm}`);
    }
    if (opts.autoReload !== undefined && typeof opts.autoReload !== 'boolean') {
      throw new TypeError(`autoReload must be a boolean, got ${typeof opts.autoReload}`);
    }
    if (opts.allowDegraded !== undefined && typeof opts.allowDegraded !== 'boolean') {
      throw new TypeError(`allowDegraded must be a boolean, got ${typeof opts.allowDegraded}`);
    }
    if (opts.canary === false) flags |= SB_FLAG.NO_CANARY;
    if (allowWarm && opts.warm === true) flags |= SB_FLAG.WARM;
    if (opts.autoReload === true) flags |= SB_FLAG.AUTO_RELOAD;
    const effectiveDegraded =
      opts.allowDegraded !== undefined ? opts.allowDegraded : this.allowDegraded;
    if (typeof effectiveDegraded !== 'boolean') {
      throw new TypeError(`allowDegraded must be a boolean, got ${typeof effectiveDegraded}`);
    }
    if (effectiveDegraded) flags |= SB_FLAG.ALLOW_DEGRADED;
    return flags;
  }

  async eval(pilot, input, opts = {}) {
    const pilotBuf = encodePilot(pilot);
    const inBuf = toBuffer(input);
    const inputLen = inBuf.length;
    if (inputLen > SB_MAX_SINGLE_IN) {
      throw new SpecBankError(SB_RC.LIMIT, `input length ${inputLen} exceeds ${SB_MAX_SINGLE_IN}`);
    }
    const flags = this._buildFlags(opts, false);
    const req = Buffer.allocUnsafe(10 + pilotBuf.length + inputLen);
    req.writeUInt16LE(pilotBuf.length, 0);
    req.writeUInt32LE(flags, 2);
    req.writeUInt32LE(inputLen, 6);
    pilotBuf.copy(req, 10);
    if (inputLen > 0) inBuf.copy(req, 10 + pilotBuf.length);

    const resp = await this._rpc(SB_OP.EVAL, req, opts?.timeoutMs);
    if (resp.length < 64) {
      throw new SpecBankWireError(`EVAL response too short: ${resp.length}`);
    }
    const meta = decodeEvalMeta(resp, 0);
    const data = Buffer.from(resp.subarray(64));
    if (meta.outcome_kind === SB_OUTCOME.OK) {
      if (data.length !== meta.out_len) {
        throw new SpecBankWireError(`EVAL payload len ${data.length} != meta.out_len ${meta.out_len}`);
      }
    } else if (data.length !== 0) {
      throw new SpecBankWireError(`EVAL non-Ok outcome carried ${data.length} unexpected trailing bytes`);
    }
    return {
      ok: meta.ok,
      ret: meta.slot_ret,
      meta,
      data,
      decode: () => {
        if (!meta.ok) {
          throw new SpecBankWireError(`cannot decode non-Ok outcome (${meta.outcome_name}, ret=${meta.slot_ret})`);
        }
        return decodeOutput(pilot, data, inputLen);
      },
    };
  }

  async evalBatch(pilot, items, opts = {}) {
    const pilotBuf = encodePilot(pilot);
    const sbq1 = encodeSbq1(items);
    const expectedCount = items.length;
    const maxFramedSbq1 = SB_MAX_BATCH_IN - 6 - pilotBuf.length;
    if (sbq1.length > maxFramedSbq1) {
      throw new SpecBankError(
        SB_RC.LIMIT,
        `SBQ1 framed payload ${sbq1.length} exceeds IPC limit ${maxFramedSbq1} bytes`
      );
    }
    const flags = this._buildFlags(opts, true);
    const req = Buffer.allocUnsafe(6 + pilotBuf.length + sbq1.length);
    req.writeUInt16LE(pilotBuf.length, 0);
    req.writeUInt32LE(flags, 2);
    pilotBuf.copy(req, 6);
    sbq1.copy(req, 6 + pilotBuf.length);

    const resp = await this._rpc(SB_OP.EVAL_BATCH, req, opts?.timeoutMs);
    const decoded = decodeSbr1(resp);
    if (decoded.snapshot.count !== expectedCount || decoded.items.length !== expectedCount) {
      throw new SpecBankWireError(
        `SBR1 count mismatch: got snapshot=${decoded.snapshot.count} items=${decoded.items.length}, expected ${expectedCount}`
      );
    }
    return decoded;
  }

  async reload(pilot, force = false, opts = {}) {
    if (typeof force !== 'boolean') {
      throw new TypeError(`force must be a boolean, got ${typeof force}`);
    }
    const pilotBuf = encodePilot(pilot);
    const req = Buffer.allocUnsafe(4 + pilotBuf.length);
    req.writeUInt16LE(pilotBuf.length, 0);
    req.writeUInt8(force ? 1 : 0, 2);
    req.writeUInt8(0, 3);
    pilotBuf.copy(req, 4);

    const resp = await this._rpc(SB_OP.RELOAD, req, opts?.timeoutMs);
    if (resp.length !== 20) {
      throw new SpecBankWireError(`RELOAD response must be 20 bytes, got ${resp.length}`);
    }
    const updatedByte = resp.readUInt8(0);
    const bank_pos = resp.readUInt8(1);
    const verifiedByte = resp.readUInt8(2);
    const status = resp.readUInt8(3);
    if ((updatedByte !== 0 && updatedByte !== 1) || (verifiedByte !== 0 && verifiedByte !== 1)) {
      throw new SpecBankWireError(`bad RELOAD bool bytes: updated=${updatedByte}, verified=${verifiedByte}`);
    }
    if (bank_pos !== SB_BANK.A && bank_pos !== SB_BANK.B) {
      throw new SpecBankWireError(`bad RELOAD bank_pos: ${bank_pos}`);
    }
    if (status > SB_STATUS.DEGRADED_NEEDS_HEAL) {
      throw new SpecBankWireError(`bad RELOAD status: ${status}`);
    }
    const updated = updatedByte === 1;
    const verified = verifiedByte === 1;
    const gen = resp.readBigUInt64LE(4);
    const ledger_seq = resp.readBigUInt64LE(12);
    return {
      updated,
      bank_pos,
      bank_name: bank_pos === SB_BANK.A ? 'A' : 'B',
      verified,
      status,
      status_name: STATUS_NAMES[status] ?? `Unknown(${status})`,
      gen,
      ledger_seq,
    };
  }

  async status(pilot, opts = {}) {
    const pilotBuf = encodePilot(pilot);
    const req = Buffer.allocUnsafe(2 + pilotBuf.length);
    req.writeUInt16LE(pilotBuf.length, 0);
    pilotBuf.copy(req, 2);

    const resp = await this._rpc(SB_OP.STATUS, req, opts?.timeoutMs);
    return parseStatusJson(UTF8_STRICT.decode(resp));
  }

  close() {
    if (this._closePromise === null) {
      this._closePromise = this._closeImpl();
    }
    return this._closePromise;
  }

  async _waitExitBounded(timeoutMs) {
    if (this._exited) return true;
    let timer = null;
    try {
      return await Promise.race([
        this._exitPromise.then(() => true),
        new Promise((resolveWait) => {
          timer = setTimeout(() => resolveWait(false), timeoutMs);
          if (typeof timer.unref === 'function') timer.unref();
        }),
      ]);
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }

  async _closeImpl() {
    let exitedCleanly = this._exited;
    if (!this._exited && !this._closed) {
      try {
        const closeRpc = this._rpc(SB_OP.CLOSE, Buffer.alloc(0), 500);
        this._closed = true;
        let closeTimer = null;
        try {
          await Promise.race([
            closeRpc.catch(() => {}),
            new Promise((r) => {
              closeTimer = setTimeout(r, 500);
              if (typeof closeTimer.unref === 'function') closeTimer.unref();
            }),
          ]);
        } finally {
          if (closeTimer !== null) clearTimeout(closeTimer);
        }
      } catch {
        this._closed = true;
      }
      try {
        this._child.stdin.end();
      } catch { /* ignore */ }
      exitedCleanly = await this._waitExitBounded(500);
      if (!exitedCleanly) {
        try {
          this._child.kill('SIGTERM');
        } catch { /* ignore */ }
        exitedCleanly = await this._waitExitBounded(500);
        if (!exitedCleanly) {
          try {
            this._child.kill('SIGKILL');
          } catch { /* ignore */ }
          exitedCleanly = await this._waitExitBounded(500);
        }
      }
    } else {
      this._closed = true;
      if (!this._exited) {
        try {
          this._child.stdin.end();
        } catch { /* ignore */ }
        exitedCleanly = await this._waitExitBounded(500);
        if (!exitedCleanly) {
          try {
            this._child.kill('SIGKILL');
          } catch { /* ignore */ }
          exitedCleanly = await this._waitExitBounded(500);
        }
      } else {
        exitedCleanly = true;
      }
    }
    this._failAll(new SpecBankError(SB_RC.INVALID_HANDLE, 'SpecBank client closed'));
    try {
      this._child.stdout?.destroy();
      this._child.stderr?.destroy();
      this._child.stdin?.destroy();
    } catch { /* ignore */ }
    if (!exitedCleanly && !this._exited) {
      throw new SpecBankError(SB_RC.HOST_ERR, 'specbank serve child did not exit within bounded close timeout');
    }
  }
}
// END_BLOCK_CLIENT
