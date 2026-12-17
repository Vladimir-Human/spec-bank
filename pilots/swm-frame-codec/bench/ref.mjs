// Independent Node.js reference baseline for swm-frame-codec (SPEC.md §6.3).
import crypto from 'node:crypto';
import fs from 'node:fs';

const E_ENVELOPE = -1;
const MAX_PLEN = 65536;

const CRC32_TAB = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? ((c >>> 1) ^ 0xEDB88320) : (c >>> 1);
  }
  CRC32_TAB[i] = c >>> 0;
}

export function ieeeCrc32(buf, start, end) {
  let crc = 0xFFFFFFFF;
  for (let i = start; i < end; i++) {
    crc = CRC32_TAB[(crc ^ buf[i]) & 0xFF] ^ (crc >>> 8);
  }
  return (crc ^ 0xFFFFFFFF) >>> 0;
}

export function evalBytes(buf) {
  const n = buf.length;
  if (n < 8) return { ret: E_ENVELOPE, out: Buffer.alloc(0) };

  let lastSeq = buf.readBigUInt64LE(0);
  let off = 8;
  let status = 0;
  const frames = [];

  while (off < n) {
    const rem = n - off;
    if (rem < 24) { status = 1; break; }
    if (buf[off] !== 0x53 || buf[off + 1] !== 0x57 || buf[off + 2] !== 0x4D || buf[off + 3] !== 0x31) {
      status = 2;
      break;
    }
    const ver = buf[off + 4];
    if (ver !== 1) { status = 3; break; }
    const flags = buf[off + 5];
    if ((flags & 0xFC) !== 0) { status = 4; break; }
    const msgType = buf.readUInt16LE(off + 6);
    if (msgType < 1 || msgType > 64) { status = 5; break; }
    const seq = buf.readBigUInt64LE(off + 8);
    const plen = buf.readUInt32LE(off + 16);
    if (plen > MAX_PLEN) { status = 6; break; }
    if (plen > rem - 24) { status = 1; break; }

    const calcCrc = ieeeCrc32(buf, off, off + 20 + plen);
    const wireCrc = buf.readUInt32LE(off + 20 + plen);
    if (calcCrc !== wireCrc) { status = 7; break; }
    if (seq <= lastSeq) { status = 8; break; }

    frames.push({ payloadOff: off + 20, plen, seq, msgType, flags, crc: wireCrc });
    lastSeq = seq;
    off += 24 + plen;
  }

  const errOff = status !== 0 ? off : 0xFFFFFFFF;
  const out = Buffer.allocUnsafe(24 + frames.length * 24);
  out.writeUInt32LE(1, 0);
  out.writeUInt32LE(status, 4);
  out.writeUInt32LE(frames.length, 8);
  out.writeUInt32LE(errOff >>> 0, 12);
  out.writeBigUInt64LE(lastSeq, 16);

  for (let i = 0; i < frames.length; i++) {
    const f = frames[i];
    const base = 24 + i * 24;
    out.writeUInt32LE(f.payloadOff, base);
    out.writeUInt32LE(f.plen, base + 4);
    out.writeBigUInt64LE(f.seq, base + 8);
    out.writeUInt16LE(f.msgType, base + 16);
    out[base + 18] = f.flags;
    out[base + 19] = 0;
    out.writeUInt32LE(f.crc >>> 0, base + 20);
  }
  return { ret: out.length, out };
}

function loadCorpus(path) {
  const raw = fs.readFileSync(path);
  const items = [];
  let off = 0;
  const n = raw.length;
  while (off < n) {
    if (n - off < 4) {
      throw new Error(`truncated corpus length prefix at offset ${off} (remaining ${n - off} < 4)`);
    }
    const ln = raw.readUInt32LE(off);
    off += 4;
    if (ln > n - off) {
      throw new Error(`truncated corpus record at offset ${off}: declared ${ln} > remaining ${n - off}`);
    }
    items.push(raw.subarray(off, off + ln));
    off += ln;
  }
  return items;
}

function runBench(corpusPath, reps) {
  const items = loadCorpus(corpusPath);
  const nReps = Math.max(1, reps);
  const h = crypto.createHash('sha256');
  const retBuf = Buffer.alloc(4);
  for (const it of items) {
    const { ret, out } = evalBytes(it);
    retBuf.writeInt32LE(ret, 0);
    h.update(retBuf);
    if (ret >= 0) h.update(out);
  }
  const sha = h.digest('hex');

  const t0 = process.hrtime.bigint();
  for (let r = 0; r < nReps; r++) {
    for (const it of items) evalBytes(it);
  }
  const elapsed = Number(process.hrtime.bigint() - t0);
  const nsPerIter = Math.max(1, elapsed) / nReps;
  console.log(JSON.stringify({ ns_per_iter: nsPerIter, out_sha256: sha }));
}

function parsePositiveReps(raw) {
  if (typeof raw !== 'string' || !/^[1-9][0-9]*$/.test(raw)) {
    throw new Error(`invalid --reps value: ${JSON.stringify(raw)}`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1) {
    throw new Error(`--reps out of safe integer range: ${raw}`);
  }
  return n;
}

function parseHexStrict(s, label) {
  if (typeof s !== 'string' || s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) {
    throw new Error(`malformed hex in ${label}: ${JSON.stringify(s)}`);
  }
  return Buffer.from(s, 'hex');
}

function runGolden(path) {
  const lines = fs.readFileSync(path, 'utf8').split(/\r?\n/);
  let checked = 0;
  const failed = [];
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const v = JSON.parse(line);
    checked++;
    const hasHex = v.in_hex !== undefined && v.in_hex !== null;
    const hasUtf8 = v.in_utf8 !== undefined && v.in_utf8 !== null;
    if (hasHex === hasUtf8) {
      throw new Error(`record ${v.id ?? checked} must declare exactly one of in_hex or in_utf8`);
    }
    const buf = hasHex ? parseHexStrict(v.in_hex, `in_hex[${v.id ?? checked}]`) : Buffer.from(v.in_utf8, 'utf8');
    const { ret, out } = evalBytes(buf);
    const expHex = (v.out_hex || '').toLowerCase();
    const actHex = ret >= 0 ? out.toString('hex') : '';
    if (ret !== v.ret || (v.ret >= 0 && actHex !== expHex)) {
      failed.push({ id: v.id, exp_ret: v.ret, act_ret: ret, exp_hex: expHex, act_hex: actHex });
    }
  }
  const ok = checked > 0 && failed.length === 0;
  console.log(JSON.stringify({ ok, checked, failed }));
  process.exit(ok ? 0 : 1);
}

const args = process.argv.slice(2);
if (args.includes('--bench')) {
  const corpus = args[args.indexOf('--bench') + 1];
  const reps = args.includes('--reps') ? parsePositiveReps(args[args.indexOf('--reps') + 1]) : 1;
  runBench(corpus, reps);
} else if (args.includes('--golden')) {
  runGolden(args[args.indexOf('--golden') + 1]);
}
