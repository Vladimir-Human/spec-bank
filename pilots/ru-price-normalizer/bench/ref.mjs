// Independent Node.js reference baseline for ru-price-normalizer (SPEC.md §6.1).
import crypto from 'node:crypto';
import fs from 'node:fs';

const MAX_IN = 4096;
const MAX_PRICE_KOP = 10_000_000_000n;
const MAX_QTY_MILLI = 1_000_000_000_000n;
const MAX_PACK = 1000n;

const E_NO_PRICE = -1;
const E_OVERFLOW = -2;
const E_NONPOSITIVE = -3;
const E_UTF8 = -4;
const E_TOO_LONG = -5;
const E_DISCOUNT = -6;
const E_BAD_DECIMAL = -7;

const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function isSp(cp) {
  return cp === 0x20 || cp === 0x09 || cp === 0xA0 || cp === 0x202F || cp === 0x2009 || cp === 0x2007;
}
function isDigit(cp) {
  return cp >= 0x30 && cp <= 0x39;
}
function isLetter(cp) {
  return (cp >= 0x41 && cp <= 0x5A) || (cp >= 0x61 && cp <= 0x7A) ||
         (cp >= 0x0410 && cp <= 0x044F) || cp === 0x0401 || cp === 0x0451;
}
function foldCp(cp) {
  if (cp >= 0x41 && cp <= 0x5A) return cp + 32;
  if (cp >= 0x0410 && cp <= 0x042F) return cp + 0x20;
  if (cp === 0x0401) return 0x0451;
  return cp;
}
function isSign(cp) {
  return cp === 0x2D || cp === 0x2212;
}
function isMulSep(cp) {
  const f = foldCp(cp);
  return f === 0x78 || f === 0x0445 || f === 0x00D7;
}

function toCodePoints(str) {
  const cps = [];
  for (let i = 0; i < str.length; ) {
    const cp = str.codePointAt(i);
    cps.push(cp);
    i += cp > 0xFFFF ? 2 : 1;
  }
  return cps;
}

function parseNum(cps, pos) {
  const n = cps.length;
  const sign = pos > 0 && isSign(cps[pos - 1]);
  let cur = pos;
  let k = 0;
  let intVal = 0n;
  while (cur < n && isDigit(cps[cur])) {
    k++;
    if (k <= 15) intVal = intVal * 10n + BigInt(cps[cur] - 48);
    cur++;
  }
  let intDigits = k;
  if (k <= 3) {
    while (
      cur + 4 <= n &&
      isSp(cps[cur]) &&
      isDigit(cps[cur + 1]) &&
      isDigit(cps[cur + 2]) &&
      isDigit(cps[cur + 3]) &&
      (cur + 4 === n || !isDigit(cps[cur + 4]))
    ) {
      intDigits += 3;
      if (intDigits <= 15) {
        intVal = intVal * 1000n +
          BigInt((cps[cur + 1] - 48) * 100 + (cps[cur + 2] - 48) * 10 + (cps[cur + 3] - 48));
      }
      cur += 4;
    }
  }
  if (intDigits > 15) return { err: E_OVERFLOW };

  let fracVal = 0n;
  let fracDigits = 0;
  if (cur + 1 < n && (cps[cur] === 0x2C || cps[cur] === 0x2E) && isDigit(cps[cur + 1])) {
    cur++;
    while (cur < n && isDigit(cps[cur])) {
      if (fracDigits < 3) fracVal = fracVal * 10n + BigInt(cps[cur] - 48);
      fracDigits++;
      cur++;
    }
  }
  return { err: 0, sign, intVal, fracVal, fracDigits, start: pos, end: cur };
}

function matchCurrency(cps, p) {
  const n = cps.length;
  if (p >= n) return -1;
  if (cps[p] === 0x20BD) return p + 1;
  if (p + 3 <= n && foldCp(cps[p]) === 0x0440 && foldCp(cps[p + 1]) === 0x0443 && foldCp(cps[p + 2]) === 0x0431) {
    if (p + 3 < n && cps[p + 3] === 0x2E) return p + 4;
    if (p + 3 === n || !isLetter(cps[p + 3])) return p + 3;
  }
  if (p + 2 <= n && foldCp(cps[p]) === 0x0440 && cps[p + 1] === 0x2E) return p + 2;
  return -1;
}

function matchUnit(cps, p) {
  const n = cps.length;
  if (p >= n) return null;
  const c0 = foldCp(cps[p]);
  if (p + 2 <= n && (p + 2 === n || !isLetter(cps[p + 2]))) {
    const c1 = foldCp(cps[p + 1]);
    if (c0 === 0x0433 && c1 === 0x0440) return { end: p + 2, unit: 1, basis: 1, scale: 1000n };
    if (c0 === 0x043A && c1 === 0x0433) return { end: p + 2, unit: 1, basis: 1, scale: 1_000_000n };
    if (c0 === 0x043C && c1 === 0x043B) return { end: p + 2, unit: 2, basis: 2, scale: 1000n };
    if (c0 === 0x0448 && c1 === 0x0442) return { end: p + 2, unit: 3, basis: 3, scale: 1000n };
  }
  if (p + 1 === n || !isLetter(cps[p + 1])) {
    if (c0 === 0x0433) return { end: p + 1, unit: 1, basis: 1, scale: 1000n };
    if (c0 === 0x043B) return { end: p + 1, unit: 2, basis: 2, scale: 1_000_000n };
  }
  return null;
}

export function evalBytes(buf) {
  if (buf.length > MAX_IN) return { ret: E_TOO_LONG, out: Buffer.alloc(0) };
  let text;
  try {
    text = utf8Decoder.decode(buf);
  } catch {
    return { ret: E_UTF8, out: Buffer.alloc(0) };
  }

  const cps = toCodePoints(text);
  const n = cps.length;
  let price = null;
  let oldPrice = null;
  let qty = null;
  let claim = null;
  let pendingPack = null;

  for (let i = 0; i < n; ) {
    if (!isDigit(cps[i])) {
      i++;
      continue;
    }
    const num = parseNum(cps, i);
    if (num.err < 0) return { ret: num.err, out: Buffer.alloc(0) };
    let p = num.end;
    while (p < n && isSp(cps[p])) p++;

    const currEnd = matchCurrency(cps, p);
    if (currEnd >= 0) {
      if (num.fracDigits >= 3) return { ret: E_BAD_DECIMAL, out: Buffer.alloc(0) };
      if (!price) price = num;
      else if (!oldPrice) oldPrice = num;
      pendingPack = null;
      i = currEnd;
      continue;
    }

    if (num.end < n && cps[num.end] === 0x25 && num.fracDigits <= 2) {
      if (!claim) claim = num;
      pendingPack = null;
      i = num.end + 1;
      continue;
    }

    if (num.fracDigits <= 3) {
      const um = matchUnit(cps, p);
      if (um) {
        if (!qty) {
          let packSign = false;
          let packCount = 1n;
          if (pendingPack) {
            const adj = (!num.sign && pendingPack.sepEnd === num.start) ||
                        (num.sign && pendingPack.sepEnd + 1 === num.start);
            if (adj) {
              packSign = pendingPack.num.sign;
              packCount = pendingPack.num.intVal;
            }
          }
          qty = {
            packSign,
            packCount,
            valSign: num.sign,
            intVal: num.intVal,
            fracVal: num.fracVal,
            fracDigits: num.fracDigits,
            unit: um.unit,
            basis: um.basis,
            scale: um.scale,
          };
        }
        pendingPack = null;
        i = um.end;
        continue;
      }
    }

    if (num.fracDigits === 0 && p < n && isMulSep(cps[p])) {
      let q = p + 1;
      while (q < n && isSp(cps[q])) q++;
      pendingPack = { num, sepEnd: q };
      i = q;
      continue;
    }

    pendingPack = null;
    i = num.end;
  }

  if (!price) return { ret: E_NO_PRICE, out: Buffer.alloc(0) };
  if (price.sign) return { ret: E_NONPOSITIVE, out: Buffer.alloc(0) };
  if (oldPrice && oldPrice.sign) return { ret: E_NONPOSITIVE, out: Buffer.alloc(0) };
  if (qty && (qty.packSign || qty.valSign)) return { ret: E_NONPOSITIVE, out: Buffer.alloc(0) };

  const toKop = (nm) => {
    const fk = nm.fracDigits === 1 ? nm.fracVal * 10n : (nm.fracDigits >= 2 ? nm.fracVal : 0n);
    return nm.intVal * 100n + fk;
  };

  const priceKop = toKop(price);
  if (priceKop === 0n) return { ret: E_NONPOSITIVE, out: Buffer.alloc(0) };
  if (priceKop > MAX_PRICE_KOP) return { ret: E_OVERFLOW, out: Buffer.alloc(0) };

  let oldKop = 0n;
  if (oldPrice) {
    oldKop = toKop(oldPrice);
    if (oldKop > MAX_PRICE_KOP) return { ret: E_OVERFLOW, out: Buffer.alloc(0) };
  }

  let packCount = 1;
  let unit = 0;
  let basis = 0;
  let qtyMilli = 0n;
  if (qty) {
    if (qty.packCount < 1n || qty.packCount > MAX_PACK) return { ret: E_OVERFLOW, out: Buffer.alloc(0) };
    const frac3 = qty.fracDigits === 1 ? qty.fracVal * 100n :
                  qty.fracDigits === 2 ? qty.fracVal * 10n :
                  qty.fracDigits === 3 ? qty.fracVal : 0n;
    const single = qty.scale === 1000n
      ? qty.intVal * 1000n + frac3
      : qty.intVal * 1_000_000n + frac3 * 1000n;
    if (single > MAX_QTY_MILLI) return { ret: E_OVERFLOW, out: Buffer.alloc(0) };
    const total = qty.packCount * single;
    if (total > MAX_QTY_MILLI) return { ret: E_OVERFLOW, out: Buffer.alloc(0) };
    if (total === 0n) return { ret: E_NONPOSITIVE, out: Buffer.alloc(0) };
    packCount = Number(qty.packCount);
    unit = qty.unit;
    basis = qty.basis;
    qtyMilli = total;
  }

  let discClaimBp = 0;
  if (claim) {
    if (claim.intVal >= 100n) return { ret: E_DISCOUNT, out: Buffer.alloc(0) };
    const fk = claim.fracDigits === 1 ? claim.fracVal * 10n : (claim.fracDigits >= 2 ? claim.fracVal : 0n);
    const bp = claim.intVal * 100n + fk;
    if (bp <= 0n || bp >= 10_000n) return { ret: E_DISCOUNT, out: Buffer.alloc(0) };
    discClaimBp = Number(bp);
  }

  let discCalcBp = 0;
  if (oldPrice) {
    if (oldKop <= priceKop) return { ret: E_DISCOUNT, out: Buffer.alloc(0) };
    discCalcBp = Number(((oldKop - priceKop) * 10_000n + oldKop / 2n) / oldKop);
    if (claim && Math.abs(discCalcBp - discClaimBp) > 100) {
      return { ret: E_DISCOUNT, out: Buffer.alloc(0) };
    }
  }

  let unitPriceKop = 0n;
  if (qty) {
    const mul = basis === 3 ? 1000n : 1_000_000n;
    unitPriceKop = (priceKop * mul + qtyMilli / 2n) / qtyMilli;
  }

  const flags = (oldPrice ? 1 : 0) | (qty ? 2 : 0) | (claim ? 4 : 0);
  const out = Buffer.alloc(48);
  out[0] = 1;
  out[1] = flags;
  out[2] = unit;
  out[3] = basis;
  out.writeUInt32LE(packCount, 4);
  out.writeBigInt64LE(priceKop, 8);
  out.writeBigInt64LE(oldKop, 16);
  out.writeBigUInt64LE(qtyMilli, 24);
  out.writeBigInt64LE(unitPriceKop, 32);
  out.writeInt32LE(discClaimBp, 40);
  out.writeInt32LE(discCalcBp, 44);
  return { ret: 48, out };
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
