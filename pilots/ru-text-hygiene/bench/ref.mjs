// Independent Node.js reference baseline for ru-text-hygiene (SPEC.md §6.2).
import crypto from 'node:crypto';
import fs from 'node:fs';

const E_UTF8 = -4;
const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const CONFUSABLE = new Set([...'ABCEHKMOPTXYaceopxy'].map((c) => c.codePointAt(0)));

export function evalBytes(buf) {
  let s;
  try {
    s = utf8Decoder.decode(buf);
  } catch {
    return { ret: E_UTF8, out: Buffer.alloc(0) };
  }

  const outParts = [];
  let wordCount = 0;
  let stripped = 0;
  let normSpaces = 0;
  let normPunct = 0;
  let emDash = 0;
  let homWords = 0;
  let homChars = 0;

  let inWord = false;
  let hasCyr = false;
  let confLat = 0;

  const flushWord = () => {
    if (inWord) {
      wordCount++;
      if (hasCyr && confLat > 0) {
        homWords++;
        homChars += confLat;
      }
      inWord = false;
      hasCyr = false;
      confLat = 0;
    }
  };

  for (let i = 0; i < s.length; ) {
    const cp = s.codePointAt(i);
    const step = cp > 0xFFFF ? 2 : 1;

    if (cp === 0x00AD || cp === 0x200B || cp === 0x200C || cp === 0x200D ||
        cp === 0x2060 || cp === 0x2800 || cp === 0xFEFF) {
      stripped++;
      i += step;
      continue;
    }
    if (cp === 0x00A0 || cp === 0x202F || cp === 0x2009 || cp === 0x2007) {
      flushWord();
      outParts.push(' ');
      normSpaces++;
      i += step;
      continue;
    }
    if (cp === 0x201C || cp === 0x201D || cp === 0x201E) {
      flushWord();
      outParts.push('"');
      normPunct++;
      i += step;
      continue;
    }
    if (cp === 0x2018 || cp === 0x2019 || cp === 0x201A) {
      flushWord();
      outParts.push("'");
      normPunct++;
      i += step;
      continue;
    }
    if (cp === 0x2026) {
      flushWord();
      outParts.push('...');
      normPunct++;
      i += step;
      continue;
    }
    if (cp === 0x2014) {
      flushWord();
      outParts.push('\u2014');
      emDash++;
      i += step;
      continue;
    }

    outParts.push(step === 1 ? s[i] : s.slice(i, i + 2));
    if ((cp >= 0x0410 && cp <= 0x044F) || cp === 0x0401 || cp === 0x0451) {
      inWord = true;
      hasCyr = true;
    } else if ((cp >= 0x41 && cp <= 0x5A) || (cp >= 0x61 && cp <= 0x7A)) {
      inWord = true;
      if (CONFUSABLE.has(cp)) confLat++;
    } else {
      flushWord();
    }
    i += step;
  }
  flushWord();

  const cleanBuf = Buffer.from(outParts.join(''), 'utf8');
  const out = Buffer.allocUnsafe(32 + cleanBuf.length);
  out.writeUInt32LE(cleanBuf.length, 0);
  out.writeUInt32LE(wordCount, 4);
  out.writeUInt32LE(stripped, 8);
  out.writeUInt32LE(normSpaces, 12);
  out.writeUInt32LE(normPunct, 16);
  out.writeUInt32LE(emDash, 20);
  out.writeUInt32LE(homWords, 24);
  out.writeUInt32LE(homChars, 28);
  cleanBuf.copy(out, 32);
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
