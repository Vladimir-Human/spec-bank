#!/usr/bin/env node
// START_MODULE_CONTRACT
// PURPOSE: Fail-closed GRACE EBT verification driver for SpecBank v1+v2.
// SCOPE: Normalized-LF codeHash (incl. crates, sdk, integrations, custom-pilots), strict XML/GRACE
//   trace check, static R-SEC-UI zero-innerHTML check, cargo release build (bin + specbank-ffi cdylib)
//   + test run, Python ctypes SDK suite, Node IPC SDK suite, custom pilot & integrations suite,
//   `specbank verify --json`, Node v24 V8 second-engine WASM parity over golden + promoted + witness
//   vectors, 3-impl Rust/Python/Node golden agreement, optional --ui Playwright E2E, read-only --ci
//   mode (reusing prebuilt release binaries + explicit FFI binary SHA-256 / provenance binding or
//   explicit `unchecked` FFI provenance + temp-dir evidence roundtrip with zero .grace/evidence
//   mutations), and atomic publication of evidence.json, latest.json, history.jsonl, runtime.log.
// DEPENDS: Node v24 built-ins (child_process, crypto, fs, os, path, url, WebAssembly);
//   cargo, python, node, target/release/specbank(.exe), target/release/specbank_ffi(.dll/.so/.dylib).
// LINKS: M-VERIFY; M-CLI; M-PILOTS-DATA; M-WEB; M-FFI; M-SDK-PY; M-SDK-NODE; M-CUSTOM-PILOT; M-INTEG;
//   R-SEC-UI.no-innerhtml; R-DIFF.v8-parity; R-PILOT-PRICE.three-impl-golden;
//   R-PILOT-HYGIENE.three-impl-golden; R-PILOT-SWM.three-impl-golden; R-UI.e2e-cycle;
//   R-EVIDENCE.code-hash-bound; R-EVIDENCE.runtime-log; R-SDK; R-INTEG; DF-EVIDENCE.
// KEYWORDS: GRACE EBT, V8 parity, codeHash, fail-closed, runtime.log, evidence.json, latest.json,
//   history.jsonl, specbank-ffi, sdk_python, sdk_node, integrations_test.
// END_MODULE_CONTRACT
// START_MODULE_MAP
// computeCodeHash: Normalized-LF SHA-256 (16 hex) across all normative code, tests, pilots, web, templates, fixtures, crates, sdk, integrations, custom-pilots, and GRACE XML.
// withEvidenceLockSync: Inter-process lockfile (.grace/evidence/.verify.lock) serializing evidence reads, runtime.log/history.jsonl appends, and atomic publication.
// parseRequirementsXml, parseGraphXml, parseVerificationXml: Strict stack-validated XML parsers with zero silent error drops.
// parseSingleTargetOutput, runAllCargoTests: Runs every cargo release test target individually for exact file attribution with summary cross-check.
// parseScriptSuiteOutput, runScriptSuite: Runs Python/Node v2 test suites and attributes each passing test to verification/index.xml fail-closed.
// runV8Parity: Independent Node v24 WebAssembly (V8) execution over golden, promoted (>=1 required), and hidden witness corpora with §2.3 protocol checks.
// runThreeImplGolden, evaluateThreeImplPilot: Runs ref.py --golden and ref.mjs --golden and requires Rust G1 agreement for all 3 pilots.
// checkWebNoInnerHtml: Static grep asserting zero innerHTML/outerHTML/insertAdjacentHTML/document.write/eval/new Function in web/.
// sanitizeVerdictDetail, formatRuntimeVerdict, parseRuntimeLog, appendRuntimeVerdicts: Single-line verified runtime verdict serializer, parser, and torn-tail-safe appender.
// traceGrace, traceGraceStatic, summarizeRequirementRows, appendHistory: Fail-closed GRACE invariant/requirement rollup (live & read-only CI static symbol verification, keeping mapped separate from verified) and true append-only history writer.
// parseVerifyCliArgs, detectHostTarget, loadFfiProvenanceFile, verifyFfiProvenance: Explicit FFI native library digest/schema/target provenance binding (never self-hashing consumer DLL as expected; `unchecked` in --ci without binding).
// main, isMain: End-to-end orchestrator writing evidence.json, latest.json, history.jsonl, runtime.log (or isolated temp dir under --ci) and exiting 0 iff ok.
// END_MODULE_MAP

import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  appendFileSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(fileURLToPath(import.meta.url));
const TARGET_DIR = join(ROOT, 'target');
const PINNED_CARGO_ENV = { ...process.env, CARGO_TARGET_DIR: TARGET_DIR };
delete PINNED_CARGO_ENV.PYTHONOPTIMIZE;
const GRACE_DIR = join(ROOT, '.grace');
const REQ_XML = join(GRACE_DIR, 'context', 'requirements.xml');
const GRAPH_XML = join(GRACE_DIR, 'graph', 'index.xml');
const VERIF_XML = join(GRACE_DIR, 'verification', 'index.xml');
const MANUAL_XML = join(GRACE_DIR, 'verification', 'manual.xml');
const EVIDENCE_DIR = join(GRACE_DIR, 'evidence');
const EVIDENCE_JSON = join(EVIDENCE_DIR, 'evidence.json');
const LATEST_JSON = join(EVIDENCE_DIR, 'latest.json');
const HISTORY_JSONL = join(EVIDENCE_DIR, 'history.jsonl');
const RUNTIME_LOG = join(EVIDENCE_DIR, 'runtime.log');
const VERIFY_LOCK = join(EVIDENCE_DIR, '.verify.lock');

const PILOTS = [
  { id: 'ru-price-normalizer', req: 'R-PILOT-PRICE' },
  { id: 'ru-text-hygiene', req: 'R-PILOT-HYGIENE' },
  { id: 'swm-frame-codec', req: 'R-PILOT-SWM' },
];

const ABI_IN_CAP = 131072;
const ABI_OUT_CAP = 262144;
const ABI_STACK_SIZE = 32768;
const ABI_MEM_BYTES = 16 * 65536;
const ABI_CANARY = 0xa5;
const ABI_EXPORTS = [
  'memory',
  'slot_abi_version',
  'slot_cap_flags',
  'slot_in_ptr',
  'slot_in_cap',
  'slot_out_ptr',
  'slot_out_cap',
  'slot_reset',
  'slot_eval',
];

const slash = (p) => p.replace(/\\/g, '/');
const asciiCmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
export const utf8Cmp = (a, b) => Buffer.compare(Buffer.from(String(a), 'utf8'), Buffer.from(String(b), 'utf8'));

function lstatAllowNotFound(p) {
  try {
    return lstatSync(p);
  } catch (err) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
}

// START_BLOCK_FILE_IO_AND_HASH
function atomicWriteSync(filePath, content) {
  mkdirSync(dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  writeFileSync(tmp, content, Buffer.isBuffer(content) ? { flag: 'wx' } : { encoding: 'utf8', flag: 'wx' });
  let lastErr = null;
  for (let attempt = 0; attempt < 6; attempt += 1) {
    try {
      renameSync(tmp, filePath);
      return;
    } catch (err) {
      lastErr = err;
      if (err && (err.code === 'EPERM' || err.code === 'EACCES' || err.code === 'EBUSY')) {
        const waitMs = 10 * (1 << attempt);
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, waitMs);
        continue;
      }
      break;
    }
  }
  try { unlinkSync(tmp); } catch { /* ignore */ }
  throw lastErr;
}

function walkFiles(dirAbs, baseAbs, out) {
  const dirSt = lstatAllowNotFound(dirAbs);
  if (dirSt === null) return;
  if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) {
    throw new Error(`normative code directory is not a regular directory: ${dirAbs}`);
  }
  const entries = readdirSync(dirAbs, { withFileTypes: true }).sort((a, b) => utf8Cmp(a.name, b.name));
  for (const ent of entries) {
    if (ent.name === '.git' || ent.name === 'target' || ent.name === 'state' || ent.name === '__pycache__' || ent.name === 'node_modules' || ent.name === '.tmp') {
      continue;
    }
    const full = join(dirAbs, ent.name);
    const st = lstatSync(full);
    if (st.isSymbolicLink()) {
      throw new Error(`symlink forbidden in normative code tree: ${full}`);
    }
    if (st.isDirectory()) {
      walkFiles(full, baseAbs, out);
    } else if (st.isFile()) {
      out.push(slash(relative(baseAbs, full)));
    } else {
      throw new Error(`unexpected non-regular entry in normative code tree: ${full}`);
    }
  }
}

export function normativeCodeFiles(root = ROOT) {
  const rels = [];
  for (const single of [
    'Cargo.toml',
    'Cargo.lock',
    'build.rs',
    'verify.mjs',
    '.grace/context/requirements.xml',
    '.grace/graph/index.xml',
    '.grace/verification/index.xml',
  ]) {
    const full = join(root, single);
    const st = lstatAllowNotFound(full);
    if (st === null) continue;
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`mandatory normative path is not a regular file: ${single}`);
    }
    rels.push(single);
  }
  for (const dir of [
    'src',
    'include',
    'tests',
    'pilots',
    'web',
    'templates',
    'fixtures',
    'crates',
    'sdk',
    'integrations',
    'custom-pilots',
  ]) {
    walkFiles(join(root, dir), root, rels);
  }
  return [...new Set(rels)].sort(utf8Cmp);
}

function normalizeLfBytes(buf) {
  if (buf.includes(0)) return buf;
  // Strip CR immediately before LF without altering UTF-8 bytes
  let crlfCount = 0;
  for (let i = 0; i + 1 < buf.length; i += 1) {
    if (buf[i] === 0x0d && buf[i + 1] === 0x0a) crlfCount += 1;
  }
  if (crlfCount === 0) return buf;
  const out = Buffer.allocUnsafe(buf.length - crlfCount);
  let w = 0;
  for (let i = 0; i < buf.length; i += 1) {
    if (buf[i] === 0x0d && i + 1 < buf.length && buf[i + 1] === 0x0a) continue;
    out[w] = buf[i];
    w += 1;
  }
  return out;
}

export function computeCodeHash(root = ROOT) {
  const files = normativeCodeFiles(root);
  const h = createHash('sha256');
  for (const rel of files) {
    const raw = readFileSync(join(root, rel));
    const norm = normalizeLfBytes(raw);
    h.update(`${rel}\n`, 'utf8');
    h.update(norm);
  }
  const fullSha256 = h.digest('hex');
  return { codeHash: fullSha256.slice(0, 16), fullSha256, fileCount: files.length };
}
// END_BLOCK_FILE_IO_AND_HASH

// START_BLOCK_XML_PARSER
function unescapeXml(s) {
  return String(s).replace(/&(quot|apos|lt|gt|amp);/g, (_, e) => ({
    quot: '"',
    apos: "'",
    lt: '<',
    gt: '>',
    amp: '&',
  })[e]);
}

function findTagEndOutsideQuotes(s, start) {
  let quote = null;
  for (let i = start; i < s.length; i += 1) {
    const ch = s[i];
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '/' && s[i + 1] === '>') return { pos: i + 1, selfClosing: true };
    if (ch === '>') return { pos: i, selfClosing: false };
  }
  return { pos: -1, selfClosing: false };
}

function scanAttrs(s, start) {
  const attrs = {};
  const errors = [];
  let pos = start;
  const len = s.length;
  while (pos < len) {
    let sawSpace = false;
    while (pos < len && /\s/.test(s[pos])) { pos += 1; sawSpace = true; }
    if (pos >= len) {
      errors.push('unclosed opening tag');
      return { attrs, errors, end: pos, selfClosing: false, closed: false };
    }
    if (s[pos] === '>') return { attrs, errors, end: pos + 1, selfClosing: false, closed: true };
    if (s[pos] === '/' && s[pos + 1] === '>') return { attrs, errors, end: pos + 2, selfClosing: true, closed: true };
    if (!sawSpace) errors.push('missing whitespace between attributes');
    const nameMatch = /^[A-Za-z_:][\w:.-]*/.exec(s.slice(pos));
    if (!nameMatch) {
      errors.push(`malformed attribute near ${JSON.stringify(s.slice(pos, pos + 20))}`);
      const gt = findTagEndOutsideQuotes(s, pos);
      return { attrs, errors, end: gt.pos < 0 ? len : gt.pos + 1, selfClosing: gt.selfClosing, closed: gt.pos >= 0 };
    }
    const name = nameMatch[0];
    pos += name.length;
    while (pos < len && /\s/.test(s[pos])) pos += 1;
    if (s[pos] !== '=') {
      errors.push(`attribute "${name}" missing "="`);
      const gt = findTagEndOutsideQuotes(s, pos);
      return { attrs, errors, end: gt.pos < 0 ? len : gt.pos + 1, selfClosing: gt.selfClosing, closed: gt.pos >= 0 };
    }
    pos += 1;
    while (pos < len && /\s/.test(s[pos])) pos += 1;
    const quote = s[pos];
    if (quote !== '"' && quote !== "'") {
      errors.push(`attribute "${name}" must be quoted`);
      const gt = findTagEndOutsideQuotes(s, pos);
      return { attrs, errors, end: gt.pos < 0 ? len : gt.pos + 1, selfClosing: gt.selfClosing, closed: gt.pos >= 0 };
    }
    pos += 1;
    const qEnd = s.indexOf(quote, pos);
    if (qEnd < 0) {
      errors.push(`unclosed quote for attribute "${name}"`);
      return { attrs, errors, end: len, selfClosing: false, closed: false };
    }
    if (Object.hasOwn(attrs, name)) errors.push(`duplicate attribute "${name}"`);
    attrs[name] = unescapeXml(s.slice(pos, qEnd));
    pos = qEnd + 1;
  }
  errors.push('unclosed opening tag');
  return { attrs, errors, end: len, selfClosing: false, closed: false };
}

function walkXml(xml, rootName, handlers = {}) {
  const s = String(xml ?? '');
  const xmlErrors = [];
  const stack = [];
  let seenRoot = false;
  let rootClosed = false;
  let pos = 0;
  const len = s.length;
  while (pos < len) {
    const lt = s.indexOf('<', pos);
    if (lt < 0) {
      const tail = s.slice(pos);
      if (tail.trim()) {
        if (stack.length === 0) xmlErrors.push(rootClosed ? `unexpected text after </${rootName}>` : `unexpected text before <${rootName}>`);
        else handlers.onText?.(tail, stack);
      }
      break;
    }
    if (lt > pos) {
      const text = s.slice(pos, lt);
      if (stack.length === 0) {
        if (text.trim()) xmlErrors.push(rootClosed ? `unexpected text after </${rootName}>` : `unexpected text before <${rootName}>`);
      } else {
        handlers.onText?.(text, stack);
      }
    }
    if (s.startsWith('<!--', lt)) {
      const end = s.indexOf('-->', lt + 4);
      if (end < 0) { xmlErrors.push('unclosed comment'); break; }
      pos = end + 3;
      continue;
    }
    if (s.startsWith('<?', lt)) {
      const end = s.indexOf('?>', lt + 2);
      if (end < 0) { xmlErrors.push('unclosed processing instruction'); break; }
      pos = end + 2;
      continue;
    }
    if (s.startsWith('</', lt)) {
      const m = /^<\/([A-Za-z_:][\w:.-]*)\s*>/.exec(s.slice(lt));
      if (!m) {
        xmlErrors.push(`malformed closing tag near ${JSON.stringify(s.slice(lt, lt + 30))}`);
        const gt = s.indexOf('>', lt + 2);
        pos = gt < 0 ? len : gt + 1;
        continue;
      }
      const closeName = m[1];
      pos = lt + m[0].length;
      if (stack.length === 0) {
        xmlErrors.push(`unexpected closing </${closeName}>`);
        continue;
      }
      const top = stack[stack.length - 1];
      if (top.name !== closeName) {
        xmlErrors.push(`mismatched closing </${closeName}> (expected </${top.name}>)`);
        let idx = -1;
        for (let k = stack.length - 1; k >= 0; k -= 1) {
          if (stack[k].name === closeName) { idx = k; break; }
        }
        if (idx >= 0) {
          while (stack.length - 1 > idx) {
            const abandoned = stack.pop();
            xmlErrors.push(`unclosed <${abandoned.name}>`);
          }
          const popped = stack.pop();
          if (idx === 0) rootClosed = true;
          else handlers.onClose?.(popped, stack);
        }
        continue;
      }
      const popped = stack.pop();
      if (stack.length === 0) rootClosed = true;
      else handlers.onClose?.(popped, stack);
      continue;
    }
    const m = /^<([A-Za-z_:][\w:.-]*)/.exec(s.slice(lt));
    if (!m) {
      xmlErrors.push(`malformed tag near ${JSON.stringify(s.slice(lt, lt + 20))}`);
      pos = lt + 1;
      continue;
    }
    const name = m[1];
    const scanned = scanAttrs(s, lt + 1 + name.length);
    for (const e of scanned.errors) xmlErrors.push(`<${name}>: ${e}`);
    if (!scanned.closed) break;
    pos = scanned.end;
    if (stack.length === 0) {
      if (seenRoot) xmlErrors.push(`multiple root elements`);
      else if (name !== rootName) xmlErrors.push(`expected <${rootName}> root, got <${name}>`);
      seenRoot = true;
      if (scanned.selfClosing) { rootClosed = true; continue; }
      stack.push({ name, attrs: scanned.attrs });
      continue;
    }
    const frame = handlers.onOpen?.(name, scanned.attrs, stack) || { name, attrs: scanned.attrs };
    if (scanned.selfClosing) handlers.onClose?.(frame, stack);
    else stack.push(frame);
  }
  while (stack.length > 0) {
    const unclosed = stack.pop();
    xmlErrors.push(`unclosed <${unclosed.name}>`);
  }
  if (!seenRoot) xmlErrors.push(`missing <${rootName}> root element`);
  return xmlErrors;
}

const splitIds = (s) => String(s || '').split(',').map((x) => x.trim()).filter(Boolean);
const splitWords = (s) => String(s || '').trim().split(/\s+/).filter(Boolean);

export function parseRequirementsXml(xml) {
  const entries = [];
  let current = null;
  const xmlErrors = walkXml(xml, 'requirements', {
    onOpen(name, attrs) {
      if (name === 'requirement' || name === 'rule') {
        current = {
          id: attrs.id || '',
          status: attrs.status || 'accepted',
          source: attrs.source || '',
          says: '',
          invariants: [],
        };
        return { name, attrs, entry: current };
      }
      if (name === 'invariant' && current) {
        return {
          name,
          attrs,
          inv: {
            id: attrs.id || '',
            owners: splitWords(attrs.owner),
            proof: splitWords(attrs.proof),
            text: '',
          },
        };
      }
      return { name, attrs, text: '' };
    },
    onText(text, stack) {
      const top = stack[stack.length - 1];
      if (!top) return;
      if (top.name === 'says' && current) current.says += text;
      else if (top.inv) top.inv.text += text;
    },
    onClose(frame) {
      if ((frame.name === 'requirement' || frame.name === 'rule') && frame.entry) {
        frame.entry.says = frame.entry.says.replace(/\s+/g, ' ').trim();
        entries.push(frame.entry);
        current = null;
      } else if (frame.name === 'invariant' && frame.inv && current) {
        frame.inv.text = frame.inv.text.replace(/\s+/g, ' ').trim();
        current.invariants.push(frame.inv);
      }
    },
  });
  return { entries, xmlErrors };
}

export function parseGraphXml(xml) {
  const modules = new Set();
  const moduleReqs = new Map();
  const moduleFiles = new Map();
  const moduleDeps = new Map();
  const flows = new Set();
  const flowModules = new Map();
  const dupModules = [];
  const xmlErrors = walkXml(xml, 'graph', {
    onOpen(name, attrs) {
      if (name === 'module' && attrs.id) {
        if (modules.has(attrs.id)) dupModules.push(attrs.id);
        modules.add(attrs.id);
        moduleReqs.set(attrs.id, new Set(splitWords(attrs.requirements)));
        moduleFiles.set(attrs.id, splitIds(attrs.file));
        moduleDeps.set(attrs.id, splitIds(attrs.depends).filter((d) => d.startsWith('M-')));
      } else if (name === 'flow' && attrs.id) {
        flows.add(attrs.id);
        flowModules.set(attrs.id, splitIds(attrs.modules));
      }
      return { name, attrs };
    },
  });
  return { modules, moduleReqs, moduleFiles, moduleDeps, flows, flowModules, dupModules, xmlErrors };
}

export function parseVerificationXml(xml) {
  const tests = [];
  const gaps = [];
  const unsupportedEvidence = [];
  const parseErrors = [];
  const seenTestKeys = new Set();
  let inEntry = false;
  const xmlErrors = walkXml(xml, 'verification', {
    onOpen(name, attrs) {
      if (name === 'entry') {
        inEntry = true;
        return { name, attrs };
      }
      if (name === 'check' || name === 'marker') {
        unsupportedEvidence.push(`unsupported <${name}> tag in verification/index.xml`);
        return { name, attrs };
      }
      if (Object.hasOwn(attrs, 'marker')) {
        unsupportedEvidence.push(`unsupported marker= attribute on <${name}>`);
      }
      if (name === 'test') {
        if (!inEntry) parseErrors.push(`<test title="${attrs.title || ''}"> outside <entry>`);
        const fileNorm = slash(attrs.file || '');
        const titleStr = attrs.title || '';
        const reqAttr = attrs.requirements ?? attrs.covers ?? '';
        const reqs = splitIds(reqAttr);
        const hasCoverage = Object.hasOwn(attrs, 'coverage');
        if (!fileNorm || !titleStr) {
          parseErrors.push(`verification/index.xml: <test> missing file or title`);
        } else {
          const tk = `${fileNorm}\0${titleStr}`;
          if (seenTestKeys.has(tk)) {
            parseErrors.push(`verification/index.xml: duplicate <test> ${fileNorm}::${titleStr}`);
          }
          seenTestKeys.add(tk);
        }
        if (hasCoverage && reqs.length > 0) {
          parseErrors.push(`test "${titleStr}" (${fileNorm}) mixes coverage= and requirements=`);
        }
        if (!hasCoverage && reqs.length === 0) {
          parseErrors.push(`test "${titleStr}" (${fileNorm}) declares neither requirements= nor coverage=`);
        }
        tests.push({
          file: fileNorm,
          title: titleStr,
          requirements: reqs,
          indirect: hasCoverage,
        });
      }
      if (name === 'gap') {
        return {
          name,
          attrs,
          gap: {
            id: attrs.id || '',
            requirements: splitIds(attrs.requirements ?? attrs.covers ?? ''),
            reason: '',
          },
        };
      }
      return { name, attrs };
    },
    onText(text, stack) {
      const top = stack[stack.length - 1];
      if (top?.gap) top.gap.reason += text;
    },
    onClose(frame) {
      if (frame.name === 'entry') inEntry = false;
      if (frame.gap) {
        frame.gap.reason = frame.gap.reason.replace(/\s+/g, ' ').trim();
        gaps.push(frame.gap);
      }
    },
  });
  return { tests, gaps, unsupportedEvidence, parseErrors, xmlErrors };
}
// END_BLOCK_XML_PARSER

function pidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

export function withEvidenceLockSync(fn, { lockPath = VERIFY_LOCK, timeoutMs = 30_000, staleMs = 600_000 } = {}) {
  mkdirSync(dirname(lockPath), { recursive: true });
  const deadline = Date.now() + timeoutMs;
  const ownerToken = randomBytes(16).toString('hex');
  const payload = `${JSON.stringify({ pid: process.pid, token: ownerToken, at: new Date().toISOString() })}\n`;
  let acquired = false;
  let lastStatErr = null;
  while (!acquired) {
    try {
      const fd = openSync(lockPath, 'wx');
      try {
        writeFileSync(fd, payload, 'utf8');
      } finally {
        closeSync(fd);
      }
      acquired = true;
      break;
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      let vanished = false;
      try {
        const st = statSync(lockPath);
        lastStatErr = null;
        const age = Date.now() - st.mtimeMs;
        let reclaimable = false;
        try {
          const info = JSON.parse(readFileSync(lockPath, 'utf8'));
          if (info && Number.isInteger(info.pid) && info.pid > 0) {
            // Never steal a lock owned by a confirmed live PID regardless of age (e.g., OS sleep).
            reclaimable = !pidAlive(info.pid);
          } else {
            reclaimable = age > staleMs;
          }
        } catch {
          // Lock file may still be mid-write or corrupt; only reclaim if older than staleMs.
          reclaimable = age > staleMs;
        }
        if (reclaimable) {
          const recoverPath = `${lockPath}.recover`;
          let recFd = null;
          let ownsGuard = false;
          try {
            recFd = openSync(recoverPath, 'wx');
            ownsGuard = true;
            writeFileSync(recFd, JSON.stringify({ pid: process.pid, ts: new Date().toISOString() }), 'utf8');
            closeSync(recFd);
            recFd = null;
            // Re-verify lock is still stale/dead under exclusive recovery guard so two reclaimers
            // cannot unlink a fresh winner's lock.
            try {
              const st2 = statSync(lockPath);
              const age2 = Date.now() - st2.mtimeMs;
              let stillReclaimable = false;
              try {
                const info2 = JSON.parse(readFileSync(lockPath, 'utf8'));
                if (info2 && Number.isInteger(info2.pid) && info2.pid > 0) {
                  stillReclaimable = !pidAlive(info2.pid);
                } else {
                  stillReclaimable = age2 > staleMs;
                }
              } catch {
                stillReclaimable = age2 > staleMs;
              }
              if (stillReclaimable) {
                unlinkSync(lockPath);
                vanished = true;
              }
            } catch (recheckErr) {
              if (recheckErr?.code === 'ENOENT') vanished = true;
            }
          } catch (recErr) {
            // W6R2-S5-03: Losing contender NEVER removes a live verifier's recovery guard.
            // Only remove an orphaned guard if its recorded owner PID is confirmed dead.
            if (recErr?.code === 'EEXIST') {
              try {
                const rinfo = JSON.parse(readFileSync(recoverPath, 'utf8'));
                if (rinfo && Number.isInteger(rinfo.pid) && rinfo.pid > 0 && !pidAlive(rinfo.pid)) {
                  unlinkSync(recoverPath);
                }
              } catch {
                // Unreadable/mid-write guard: leave intact and retry until lock deadline (fail closed).
              }
            }
          } finally {
            if (recFd !== null) {
              try { closeSync(recFd); } catch { /* ignore */ }
            }
            if (ownsGuard) {
              try { unlinkSync(recoverPath); } catch { /* ignore */ }
            }
          }
        }
      } catch (statErr) {
        if (statErr?.code === 'ENOENT') {
          vanished = true;
          lastStatErr = null;
        } else {
          lastStatErr = statErr;
        }
      }
      if (Date.now() >= deadline) {
        const suffix = lastStatErr ? ` (last error: ${lastStatErr.code || lastStatErr.message})` : '';
        throw new Error(`timed out waiting for evidence lock: ${lockPath}${suffix}`);
      }
      if (!vanished) {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
      }
    }
  }
  try {
    return fn();
  } finally {
    try {
      const current = JSON.parse(readFileSync(lockPath, 'utf8'));
      if (current && current.token === ownerToken) {
        unlinkSync(lockPath);
      }
    } catch { /* lock already gone or not owned by us */ }
  }
}

function appendLinesLocked(filePath, lines) {
  if (!lines.length) return;
  mkdirSync(dirname(filePath), { recursive: true });
  let prefix = '';
  if (existsSync(filePath)) {
    const raw = readFileSync(filePath);
    if (raw.length > 0 && raw[raw.length - 1] !== 0x0a) prefix = '\n';
  }
  appendFileSync(filePath, `${prefix}${lines.join('\n')}\n`, 'utf8');
}

// START_BLOCK_RUNTIME_LOG
const VERDICT_RE = /^(\S+) \[(R-[A-Z0-9-]+\.[a-z0-9]+(?:-[a-z0-9]+)*)\] (ok|fail): (.+) code=([0-9a-f]{16})$/;

export function sanitizeVerdictDetail(detail, maxLen = 240) {
  const cleaned = String(detail ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return 'checked';
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 3)}...` : cleaned;
}

export function formatRuntimeVerdict(ts, id, ok, detail, hash) {
  const cleanDetail = sanitizeVerdictDetail(detail);
  const line = `${ts} [${id}] ${ok ? 'ok' : 'fail'}: ${cleanDetail} code=${hash}`;
  if (!VERDICT_RE.test(line)) {
    throw new Error(`refusing to emit malformed runtime verdict: ${JSON.stringify(line)}`);
  }
  return line;
}

export function parseRuntimeLog(text, hash) {
  const byInvariant = {};
  const verdicts = [];
  let malformed = 0;
  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = VERDICT_RE.exec(line);
    if (!m || !/^\d{4}-\d{2}-\d{2}T/.test(m[1]) || !Number.isFinite(Date.parse(m[1]))) {
      malformed += 1;
      continue;
    }
    if (m[5] !== hash) continue;
    const entry = byInvariant[m[2]] ??= { ok: 0, fail: 0, last: null, lastAt: null };
    entry[m[3]] += 1;
    // Use append order (latest appended record wins) rather than wall-clock timestamps so clock steps cannot mask a later fail.
    entry.last = m[3];
    entry.lastAt = m[1];
    verdicts.push({ at: m[1], id: m[2], verdict: m[3], detail: m[4], codeHash: m[5] });
  }
  return { byInvariant, verdicts, malformed };
}

export function appendRuntimeVerdicts(filePath, lines) {
  if (!lines.length) return;
  for (const line of lines) {
    if (line.includes('\n') || line.includes('\r') || !VERDICT_RE.test(line)) {
      throw new Error(`refusing to append invalid runtime verdict line: ${JSON.stringify(line)}`);
    }
  }
  appendLinesLocked(filePath, lines);
}
// END_BLOCK_RUNTIME_LOG

// START_BLOCK_CHECKS
function checkWebNoInnerHtml() {
  const webDir = join(ROOT, 'web');
  const required = ['index.html', 'app.js', 'style.css'];
  const missing = required.filter((f) => !existsSync(join(webDir, f)));
  const hits = [];
  const forbidden = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b|\beval\s*\(|\bnew\s+Function\b|javascript\s*:/gi;
  const inlineHandler = /\son[a-z]+\s*=/gi;
  const rels = [];
  walkFiles(webDir, ROOT, rels);
  for (const rel of rels) {
    const text = readFileSync(join(ROOT, rel), 'utf8');
    const lines = text.split(/\r?\n/);
    const isHtml = rel.endsWith('.html') || rel.endsWith('.htm');
    for (let idx = 0; idx < lines.length; idx += 1) {
      forbidden.lastIndex = 0;
      const m = forbidden.exec(lines[idx]);
      if (m) hits.push(`${rel}:${idx + 1}: ${m[0]}`);
      if (isHtml) {
        inlineHandler.lastIndex = 0;
        const hm = inlineHandler.exec(lines[idx]);
        if (hm) hits.push(`${rel}:${idx + 1}: ${hm[0].trim()}`);
      }
    }
  }
  return { pass: missing.length === 0 && hits.length === 0, filesScanned: rels.length, missing, hits };
}

function sanitizeNote(note, maxLen = 512) {
  let s = String(note ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ');
  for (const rootVariant of [ROOT, ROOT.replace(/\\/g, '/'), ROOT.replace(/\\/g, '\\\\')]) {
    if (rootVariant) {
      s = s.split(rootVariant).join('<REPO>');
    }
  }
  s = s
    .replace(/[A-Za-z]:(?:\\\\|\\|\/)Users(?:\\\\|\\|\/)[^\\/"' \t\r\n<>|`,;:()*?]+/gi, '<HOME>')
    .replace(/\/(?:Users|home)\/[^\\/"' \t\r\n<>|`,;:()*?]+/g, '<HOME>')
    .trim();
  if (s.length > maxLen) s = `${s.slice(0, maxLen - 3)}...`;
  return s;
}

let cachedPythonBin = null;
function findPython() {
  if (cachedPythonBin !== null) return cachedPythonBin;
  const envPy = process.env.SPECBANK_PYTHON;
  if (envPy && envPy.trim()) {
    cachedPythonBin = envPy.trim();
    return cachedPythonBin;
  }
  const cands = process.platform === 'win32' ? ['python', 'python3'] : ['python3', 'python'];
  for (const bin of cands) {
    const probe = spawnSync(bin, ['--version'], {
      encoding: 'utf8',
      windowsHide: true,
      shell: false,
      timeout: 5_000,
    });
    if (probe.status === 0) {
      cachedPythonBin = bin;
      return cachedPythonBin;
    }
  }
  cachedPythonBin = cands[0];
  return cachedPythonBin;
}

function runCommand(cmd, args, { cwd = ROOT, env = process.env, timeout = 300_000 } = {}) {
  const res = spawnSync(cmd, args, {
    cwd,
    env,
    encoding: 'utf8',
    windowsHide: true,
    shell: false,
    timeout,
    maxBuffer: 32 * 1024 * 1024,
  });
  if (res.error || res.status === null) {
    const errMsg = res.error ? String(res.error.message || res.error) : `terminated by signal ${res.signal || 'unknown'}`;
    return {
      ...res,
      status: res.status ?? -1,
      stdout: res.stdout || '',
      stderr: res.stderr ? `${res.stderr}\n${errMsg}` : errMsg,
    };
  }
  return res;
}

function parseSingleTargetOutput(file, stdout, stderr) {
  const combined = `${stdout || ''}\n${stderr || ''}`;
  const results = [];
  let summaryPassed = 0;
  let summaryFailed = 0;
  let summaryIgnored = 0;
  let summaryCount = 0;

  for (const rawLine of combined.split(/\r?\n/)) {
    const line = rawLine.trim();
    const testMatch = /^test\s+(\S+)\s+\.\.\.\s+(ok|FAILED|ignored)\b/.exec(line);
    if (testMatch) {
      const title = testMatch[1];
      const status = testMatch[2];
      results.push({
        file,
        title,
        ok: status !== 'FAILED',
        skipped: status === 'ignored',
      });
      continue;
    }
    const sumMatch = /^test result:\s+(?:ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;/.exec(line);
    if (sumMatch) {
      summaryCount += 1;
      summaryPassed += Number(sumMatch[1]);
      summaryFailed += Number(sumMatch[2]);
      summaryIgnored += Number(sumMatch[3]);
    }
  }
  return { results, summaryCount, summaryPassed, summaryFailed, summaryIgnored };
}

function runAllCargoTests() {
  const targets = [
    { file: 'src/lib.rs', args: ['test', '--locked', '--release', '--target-dir', TARGET_DIR, '-p', 'specbank', '--lib'] },
    { file: 'src/main.rs', args: ['test', '--locked', '--release', '--target-dir', TARGET_DIR, '-p', 'specbank', '--bin', 'specbank'] },
    { file: 'crates/specbank-ffi/src/lib.rs', args: ['test', '--locked', '--release', '--target-dir', TARGET_DIR, '-p', 'specbank-ffi', '--lib'] },
  ];
  const testsDir = join(ROOT, 'tests');
  if (existsSync(testsDir)) {
    const rsFiles = readdirSync(testsDir).filter((f) => f.endsWith('.rs')).sort(utf8Cmp);
    for (const f of rsFiles) {
      const stem = f.slice(0, -3);
      targets.push({ file: `tests/${f}`, args: ['test', '--locked', '--release', '--target-dir', TARGET_DIR, '--test', stem] });
    }
  }
  targets.push({ file: 'doc-tests', args: ['test', '--locked', '--release', '--target-dir', TARGET_DIR, '--doc'] });

  const compileRes = runCommand('cargo', ['test', '--workspace', '--locked', '--release', '--target-dir', TARGET_DIR, '--no-run'], { env: PINNED_CARGO_ENV });
  if (compileRes.status !== 0) {
    return {
      ok: false,
      exitStatus: compileRes.status,
      results: [],
      summaryCount: 0,
      summaryPassed: 0,
      summaryFailed: 0,
      summaryIgnored: 0,
      error: `cargo test --release --no-run exited ${compileRes.status}: ${(compileRes.stderr || compileRes.stdout).trim().slice(-300)}`,
    };
  }

  const allResults = [];
  let summaryCount = 0;
  let summaryPassed = 0;
  let summaryFailed = 0;
  let summaryIgnored = 0;
  let worstStatus = 0;

  for (const t of targets) {
    const r = runCommand('cargo', t.args, { env: PINNED_CARGO_ENV });
    if (r.status !== 0 && worstStatus === 0) worstStatus = r.status ?? -1;
    const p = parseSingleTargetOutput(t.file, r.stdout, r.stderr);
    allResults.push(...p.results);
    summaryCount += p.summaryCount;
    summaryPassed += p.summaryPassed;
    summaryFailed += p.summaryFailed;
    summaryIgnored += p.summaryIgnored;
  }

  const ok = worstStatus === 0
    && summaryCount >= targets.length
    && allResults.length > 0
    && summaryPassed === allResults.filter((x) => x.ok && !x.skipped).length
    && summaryFailed === 0
    && summaryIgnored === 0
    && !allResults.some((r) => !r.ok || r.skipped);

  return {
    ok,
    exitStatus: worstStatus,
    results: allResults,
    summaryCount,
    summaryPassed,
    summaryFailed,
    summaryIgnored,
    error: ok ? null : `exit=${worstStatus}, passed=${summaryPassed}, failed=${summaryFailed}, ignored=${summaryIgnored}`,
  };
}

export function parseScriptSuiteOutput(
  file,
  stdout,
  passLineRe,
  sentinelRe,
  exitStatus,
  {
    failLineRe = /^(?:\[FAIL\]|FAIL)\s+([A-Za-z0-9_]+)\b/,
    skipLineRe = /^(?:\[SKIP\]|SKIP)\s+([A-Za-z0-9_]+)\b/,
  } = {},
) {
  const results = [];
  const seen = new Set();
  const duplicateTitles = [];
  const sentinelMatches = [];
  for (const rawLine of String(stdout || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const pm = passLineRe.exec(line);
    if (pm && pm[1]) {
      if (seen.has(pm[1])) duplicateTitles.push(pm[1]);
      else {
        seen.add(pm[1]);
        results.push({ file, title: pm[1], ok: true, skipped: false });
      }
      continue;
    }
    const fm = failLineRe ? failLineRe.exec(line) : null;
    if (fm && fm[1]) {
      if (seen.has(fm[1])) duplicateTitles.push(fm[1]);
      else {
        seen.add(fm[1]);
        results.push({ file, title: fm[1], ok: false, skipped: false });
      }
      continue;
    }
    const sm = skipLineRe ? skipLineRe.exec(line) : null;
    if (sm && sm[1]) {
      if (seen.has(sm[1])) duplicateTitles.push(sm[1]);
      else {
        seen.add(sm[1]);
        results.push({ file, title: sm[1], ok: true, skipped: true });
      }
      continue;
    }
    const sent = sentinelRe.exec(line);
    if (sent) sentinelMatches.push(sent);
  }
  const hasSentinel = sentinelMatches.length === 1;
  let sentinelCountsOk = true;
  if (hasSentinel && sentinelMatches[0].length >= 3) {
    const reportedPassed = Number(sentinelMatches[0][1]);
    const reportedTotal = Number(sentinelMatches[0][2]);
    const actualPassed = results.filter((r) => r.ok && !r.skipped).length;
    sentinelCountsOk = Number.isInteger(reportedPassed)
      && Number.isInteger(reportedTotal)
      && reportedPassed === reportedTotal
      && reportedPassed === results.length
      && actualPassed === reportedPassed;
  }
  const passedCount = results.filter((r) => r.ok && !r.skipped).length;
  const failedCount = results.filter((r) => !r.ok).length;
  const skippedCount = results.filter((r) => r.skipped).length;
  const ok = exitStatus === 0
    && hasSentinel
    && sentinelCountsOk
    && duplicateTitles.length === 0
    && results.length > 0
    && failedCount === 0
    && skippedCount === 0;
  return {
    ok,
    results,
    hasSentinel,
    sentinelMatches: sentinelMatches.length,
    sentinelCountsOk,
    duplicateTitles,
    passedCount,
    failedCount,
    skippedCount,
  };
}

function runScriptSuite(file, cmd, scriptArgs, passLineRe, sentinelRe) {
  const scriptPath = join(ROOT, file);
  if (!existsSync(scriptPath)) {
    return {
      ok: false,
      exitStatus: -1,
      results: [],
      passedCount: 0,
      failedCount: 0,
      skippedCount: 0,
      error: `missing ${file}`,
    };
  }
  const res = runCommand(cmd, [scriptPath, ...scriptArgs], { env: PINNED_CARGO_ENV, timeout: 300_000 });
  const parsed = parseScriptSuiteOutput(file, res.stdout, passLineRe, sentinelRe, res.status);
  const protoDetail = [
    `exit=${res.status}`,
    `parsed=${parsed.results.length}`,
    `passed=${parsed.passedCount}`,
    `failed=${parsed.failedCount}`,
    `skipped=${parsed.skippedCount}`,
    `sentinels=${parsed.sentinelMatches}`,
    ...(parsed.sentinelCountsOk ? [] : ['countMismatch=true']),
    ...(parsed.duplicateTitles.length ? [`dups=${parsed.duplicateTitles.join(',')}`] : []),
  ].join(', ');
  const error = parsed.ok
    ? null
    : `${file} failed (${protoDetail}): ${sanitizeVerdictDetail((res.stderr || res.stdout || '').trim().slice(-300))}`;
  return {
    ok: parsed.ok,
    exitStatus: res.status ?? -1,
    results: parsed.results,
    passedCount: parsed.passedCount,
    failedCount: parsed.failedCount,
    skippedCount: parsed.skippedCount,
    error,
  };
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
export const FFI_PROVENANCE_SCHEMA = 'specbank.build-provenance.v1';
const TARGET_TRIPLE_RE = /^[A-Za-z0-9_]+-[A-Za-z0-9_]+-[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)?$/;
const MIN_BUILTIN_NEGATIVE_PROOFS = 25;
const MIN_BUILTIN_MUTANTS = 9;

function normalizeSha256Hex(v) {
  if (typeof v !== 'string' || !SHA256_HEX_RE.test(v)) return null;
  return v.toLowerCase();
}

function normalizeTargetTriple(v) {
  if (typeof v !== 'string') return null;
  const trimmed = v.trim();
  if (trimmed.length === 0 || trimmed.length > 128) return null;
  if (trimmed.toLowerCase() === 'unknown') return null;
  if (!TARGET_TRIPLE_RE.test(trimmed)) return null;
  return trimmed;
}

let cachedHostTarget = undefined;
export function detectHostTarget() {
  if (cachedHostTarget !== undefined) return cachedHostTarget;
  const rustcRes = runCommand('rustc', ['-vV'], { timeout: 10_000 });
  if (rustcRes.status === 0 && rustcRes.stdout) {
    for (const line of rustcRes.stdout.split(/\r?\n/)) {
      if (line.startsWith('host:')) {
        const parsed = normalizeTargetTriple(line.slice('host:'.length));
        if (parsed) {
          cachedHostTarget = parsed;
          return cachedHostTarget;
        }
      }
    }
  }
  let inferred = null;
  if (process.platform === 'win32') {
    if (process.arch === 'x64') inferred = 'x86_64-pc-windows-msvc';
    else if (process.arch === 'arm64') inferred = 'aarch64-pc-windows-msvc';
  } else if (process.platform === 'linux') {
    if (process.arch === 'x64') inferred = 'x86_64-unknown-linux-gnu';
    else if (process.arch === 'arm64') inferred = 'aarch64-unknown-linux-gnu';
  } else if (process.platform === 'darwin') {
    if (process.arch === 'x64') inferred = 'x86_64-apple-darwin';
    else if (process.arch === 'arm64') inferred = 'aarch64-apple-darwin';
  }
  cachedHostTarget = inferred;
  return cachedHostTarget;
}

function hashFileSha256(filePath) {
  const st = lstatAllowNotFound(filePath);
  if (st === null || st.isSymbolicLink() || !st.isFile()) return null;
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

export function parseVerifyCliArgs(args) {
  let wantJson = false;
  let wantUi = false;
  let wantQuick = false;
  let wantCi = false;
  let wantHelp = false;
  let expectedFfiSha256 = null;
  let ffiProvenancePath = null;
  let expectedTarget = null;

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--json') wantJson = true;
    else if (a === '--ui') wantUi = true;
    else if (a === '--quick') wantQuick = true;
    else if (a === '--ci') wantCi = true;
    else if (a === '-h' || a === '--help') wantHelp = true;
    else if (a === '--expected-ffi-sha256' || a.startsWith('--expected-ffi-sha256=')) {
      if (expectedFfiSha256 !== null) {
        return { error: 'Duplicate --expected-ffi-sha256 argument' };
      }
      const raw = a.startsWith('--expected-ffi-sha256=')
        ? a.slice('--expected-ffi-sha256='.length)
        : args[++i];
      const norm = normalizeSha256Hex(raw);
      if (!norm) {
        return { error: '--expected-ffi-sha256 requires a 64-character hex SHA-256 digest' };
      }
      expectedFfiSha256 = norm;
    } else if (a === '--ffi-provenance' || a.startsWith('--ffi-provenance=')) {
      if (ffiProvenancePath !== null) {
        return { error: 'Duplicate --ffi-provenance argument' };
      }
      const raw = a.startsWith('--ffi-provenance=')
        ? a.slice('--ffi-provenance='.length)
        : args[++i];
      if (typeof raw !== 'string' || raw.trim().length === 0) {
        return { error: '--ffi-provenance requires a non-empty file path' };
      }
      ffiProvenancePath = raw;
    } else if (a === '--expected-target' || a.startsWith('--expected-target=')) {
      if (expectedTarget !== null) {
        return { error: 'Duplicate --expected-target argument' };
      }
      const raw = a.startsWith('--expected-target=')
        ? a.slice('--expected-target='.length)
        : args[++i];
      const norm = normalizeTargetTriple(raw);
      if (!norm) {
        return { error: '--expected-target requires a valid non-unknown Rust target triple (e.g. x86_64-unknown-linux-gnu)' };
      }
      expectedTarget = norm;
    } else {
      return { error: `Unknown argument: ${a}` };
    }
  }
  if (wantCi && wantQuick) {
    return { error: 'Cannot combine --ci with --quick; CI requires full gate verification' };
  }
  return {
    error: null,
    wantJson,
    wantUi,
    wantQuick,
    wantCi,
    wantHelp,
    expectedFfiSha256,
    ffiProvenancePath,
    expectedTarget,
  };
}

export function loadFfiProvenanceFile(filePath) {
  if (!existsSync(filePath)) {
    return { ok: false, provenance: null, error: `FFI provenance file not found: ${filePath}` };
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(filePath, 'utf8'));
  } catch (err) {
    return { ok: false, provenance: null, error: `invalid FFI provenance JSON: ${err.message}` };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, provenance: null, error: 'FFI provenance JSON must be an object' };
  }
  if (parsed.schema !== FFI_PROVENANCE_SCHEMA) {
    return {
      ok: false,
      provenance: null,
      error: `FFI provenance schema must be '${FFI_PROVENANCE_SCHEMA}' (got ${JSON.stringify(parsed.schema ?? null)})`,
    };
  }
  const sourceSha256 = normalizeSha256Hex(parsed.sourceSha256);
  const ffiBinarySha256 = normalizeSha256Hex(parsed.ffiBinarySha256);
  const target = normalizeTargetTriple(parsed.target);
  const profile = parsed.profile === undefined || parsed.profile === null
    ? null
    : (typeof parsed.profile === 'string' && parsed.profile.trim().length > 0 ? parsed.profile.trim() : '');
  const binarySha256 = parsed.binarySha256 === undefined || parsed.binarySha256 === null
    ? null
    : normalizeSha256Hex(parsed.binarySha256);

  if (!sourceSha256) {
    return { ok: false, provenance: null, error: 'FFI provenance missing valid 64-hex sourceSha256' };
  }
  if (!ffiBinarySha256) {
    return { ok: false, provenance: null, error: 'FFI provenance missing valid 64-hex ffiBinarySha256' };
  }
  if (!target) {
    return { ok: false, provenance: null, error: 'FFI provenance missing valid non-unknown target triple' };
  }
  if (profile === '') {
    return { ok: false, provenance: null, error: 'FFI provenance profile must be a non-empty string when present' };
  }
  if (parsed.binarySha256 !== undefined && parsed.binarySha256 !== null && !binarySha256) {
    return { ok: false, provenance: null, error: 'FFI provenance binarySha256 must be a valid 64-hex digest when present' };
  }
  return {
    ok: true,
    provenance: { schema: parsed.schema, sourceSha256, target, profile, binarySha256, ffiBinarySha256 },
    error: null,
  };
}

export function verifyFfiProvenance({
  mode,
  actualBeforeSha256,
  actualAfterSha256,
  builtSha256 = null,
  expectedSha256 = null,
  provenance = null,
  provenanceError = null,
  expectedTarget = null,
  hostTarget = detectHostTarget(),
  fullSourceSha256Before,
  fullSourceSha256After,
  cliBinarySha256 = null,
}) {
  const notes = [];
  const normBefore = normalizeSha256Hex(actualBeforeSha256);
  const normAfter = normalizeSha256Hex(actualAfterSha256);
  const normBuilt = builtSha256 === null ? null : normalizeSha256Hex(builtSha256);
  const normExpected = expectedSha256 === null ? null : normalizeSha256Hex(expectedSha256);
  const normExpectedTarget = expectedTarget === null ? null : normalizeTargetTriple(expectedTarget);
  const normHostTarget = hostTarget === null ? null : normalizeTargetTriple(hostTarget);
  const hasExplicitExpected = expectedSha256 !== null;
  const hasProvenance = provenance !== null || provenanceError !== null;

  const bindingParts = [];
  if (mode === 'local') bindingParts.push('local-build');
  if (hasExplicitExpected) bindingParts.push('expected-sha256');
  if (hasProvenance) bindingParts.push('provenance-json');
  const binding = bindingParts.length > 0 ? bindingParts.join('+') : 'none';

  if (hasExplicitExpected && !normExpected) {
    notes.push('FFI provenance: --expected-ffi-sha256 is not a valid 64-hex SHA-256 digest');
  }
  if (expectedTarget !== null) {
    if (!normExpectedTarget) {
      notes.push('FFI provenance: --expected-target is not a valid non-unknown target triple');
    } else if (normHostTarget && normExpectedTarget !== normHostTarget) {
      notes.push(`FFI provenance expected-target mismatch with host: expected=${normExpectedTarget} host=${normHostTarget}`);
    }
  }
  if (provenanceError) {
    notes.push(`FFI provenance: ${provenanceError}`);
  }
  if (!normBefore) {
    notes.push('FFI provenance: native FFI library missing or unreadable before verification');
  } else if (!normAfter) {
    notes.push('FFI provenance: native FFI library missing or unreadable at final check');
  } else if (normBefore !== normAfter) {
    notes.push(`FFI provenance: mid-run FFI library change detected (before=${normBefore} after=${normAfter})`);
  }

  if (mode === 'local') {
    if (!normBuilt) {
      notes.push('FFI provenance: freshly built FFI library SHA-256 was not captured before tests');
    } else if (normBefore && normBuilt !== normBefore) {
      notes.push(`FFI provenance: FFI library changed after build (built=${normBuilt} observed=${normBefore})`);
    } else if (normAfter && normBuilt !== normAfter) {
      notes.push(`FFI provenance: FFI library changed before publication (built=${normBuilt} locked=${normAfter})`);
    }
  }

  let provExpected = null;
  let provSource = null;
  let provTarget = null;
  if (provenance !== null) {
    if (provenance.schema !== FFI_PROVENANCE_SCHEMA) {
      notes.push(`FFI provenance JSON schema must be '${FFI_PROVENANCE_SCHEMA}' (got ${JSON.stringify(provenance.schema ?? null)})`);
    }
    provExpected = normalizeSha256Hex(provenance.ffiBinarySha256);
    provSource = normalizeSha256Hex(provenance.sourceSha256);
    provTarget = normalizeTargetTriple(provenance.target);
    if (!provExpected) notes.push('FFI provenance JSON missing valid 64-hex ffiBinarySha256');
    if (!provSource) notes.push('FFI provenance JSON missing valid 64-hex sourceSha256');
    if (!provTarget) {
      notes.push('FFI provenance JSON missing valid non-unknown target triple');
    } else {
      const wantTarget = normExpectedTarget ?? normHostTarget;
      if (!wantTarget) {
        notes.push('FFI provenance: unable to determine expected host target triple (pass --expected-target)');
      } else if (provTarget !== wantTarget) {
        notes.push(`FFI provenance target mismatch: producer=${provTarget} expected=${wantTarget}`);
      }
    }
    if (provenance.profile != null && provenance.profile !== 'release') {
      notes.push(`FFI provenance JSON profile must be 'release' (got ${String(provenance.profile)})`);
    }
    if (provSource && (provSource !== fullSourceSha256Before || provSource !== fullSourceSha256After)) {
      notes.push(`FFI provenance sourceSha256 mismatch: producer=${provSource} verifier=${fullSourceSha256After}`);
    }
    if (provExpected && normBefore && provExpected !== normBefore) {
      notes.push(`FFI provenance ffiBinarySha256 mismatch: producer=${provExpected} actual=${normBefore}`);
    }
    if (provExpected && normAfter && provExpected !== normAfter) {
      notes.push(`FFI provenance ffiBinarySha256 mismatch at final check: producer=${provExpected} actual=${normAfter}`);
    }
    if (provenance.binarySha256 != null) {
      const provCli = normalizeSha256Hex(provenance.binarySha256);
      if (!provCli || !cliBinarySha256 || provCli !== cliBinarySha256) {
        notes.push(`FFI provenance binarySha256 mismatch: producer=${provCli ?? 'invalid'} actual=${cliBinarySha256 ?? 'missing'}`);
      }
    }
  }

  if (normExpected) {
    if (provExpected && normExpected !== provExpected) {
      notes.push(`FFI provenance conflict: --expected-ffi-sha256=${normExpected} != provenance.ffiBinarySha256=${provExpected}`);
    }
    if (normBefore && normExpected !== normBefore) {
      notes.push(`FFI binary SHA-256 mismatch: expected=${normExpected} actual=${normBefore}`);
    }
    if (normAfter && normExpected !== normAfter) {
      notes.push(`FFI binary SHA-256 mismatch at final check: expected=${normExpected} actual=${normAfter}`);
    }
  }

  let status;
  if (notes.length > 0) {
    status = 'fail';
  } else if (mode === 'ci' && binding === 'none') {
    status = 'unchecked';
  } else {
    status = 'verified';
  }

  const boundExpected = provExpected ?? normExpected ?? (mode === 'local' ? normBuilt : null);
  const boundSource = provSource ?? (mode === 'local' ? fullSourceSha256After : null);

  return {
    status,
    ok: status !== 'fail',
    binding,
    actualSha256: normAfter ?? normBefore,
    expectedSha256: status === 'unchecked' ? null : boundExpected,
    sourceSha256: status === 'unchecked' ? null : boundSource,
    target: status === 'unchecked' ? null : (provTarget ?? normExpectedTarget ?? null),
    notes,
  };
}

export function canPublishEvidence(
  evidenceObj,
  {
    hashBefore,
    hashLocked,
    midRunEdit,
    wantQuick,
    isPartial = false,
    fullHashBefore = null,
    fullHashLocked = null,
    binarySha256 = null,
    ffiBinarySha256Before = null,
    ffiBinarySha256Locked = null,
    ffiProvenanceOk = true,
  },
) {
  const buildPinOk = (fullHashBefore === null || (
    typeof fullHashBefore === 'string'
    && fullHashBefore.length === 64
    && fullHashBefore === fullHashLocked
    && evidenceObj?.source_tree_present === true
    && evidenceObj?.built_source_sha256 === fullHashBefore
    && evidenceObj?.disk_source_sha256 === fullHashBefore
  )) && (binarySha256 === null || (
    typeof binarySha256 === 'string'
    && binarySha256.length === 64
    && evidenceObj?.binary_sha256 === binarySha256
  )) && ((ffiBinarySha256Before === null && ffiBinarySha256Locked === null) || (
    typeof ffiBinarySha256Before === 'string'
    && SHA256_HEX_RE.test(ffiBinarySha256Before)
    && typeof ffiBinarySha256Locked === 'string'
    && ffiBinarySha256Before.toLowerCase() === ffiBinarySha256Locked.toLowerCase()
  )) && Boolean(ffiProvenanceOk);
  return Boolean(
    !wantQuick
    && !isPartial
    && !midRunEdit
    && typeof hashBefore === 'string'
    && hashBefore.length === 16
    && hashBefore === hashLocked
    && buildPinOk
    && evidenceObj
    && typeof evidenceObj === 'object'
    && !Array.isArray(evidenceObj)
    && evidenceObj.schema === 'specbank.evidence.v1'
    && evidenceObj.code_hash === hashBefore
    && evidenceObj.pilots
    && typeof evidenceObj.pilots === 'object'
    && !Array.isArray(evidenceObj.pilots)
    && PILOTS.every(({ id }) => {
      const p = evidenceObj.pilots[id];
      return Boolean(p && typeof p === 'object' && !Array.isArray(p) && p.gates && typeof p.gates === 'object');
    }),
  );
}

function loadJsonlVectors(path) {
  if (!existsSync(path)) return [];
  const out = [];
  const text = readFileSync(path, 'utf8');
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const obj = JSON.parse(line);
    let inputBuf;
    if (typeof obj.in_hex === 'string') {
      inputBuf = Buffer.from(obj.in_hex, 'hex');
    } else if (typeof obj.in_utf8 === 'string') {
      inputBuf = Buffer.from(obj.in_utf8, 'utf8');
    } else {
      throw new Error(`Vector missing in_utf8/in_hex in ${path}: ${line.slice(0, 80)}`);
    }
    let outHex = null;
    if (typeof obj.out_hex === 'string') {
      if (obj.out_hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(obj.out_hex)) {
        throw new Error(`Invalid out_hex in ${path}: ${obj.id || line.slice(0, 60)}`);
      }
      outHex = obj.out_hex.toLowerCase();
    }
    if (typeof obj.ret === 'number' && obj.ret >= 0) {
      if (outHex === null || outHex.length !== obj.ret * 2) {
        throw new Error(`Vector ${obj.id || ''} in ${path} has ret=${obj.ret} but out_hex len=${outHex === null ? 'null' : outHex.length}`);
      }
    }
    out.push({
      id: obj.id || '',
      input: inputBuf,
      ret: obj.ret,
      out_hex: outHex,
    });
  }
  return out;
}

function loadHiddenInputs(path) {
  if (!existsSync(path)) return [];
  const out = [];
  const text = readFileSync(path, 'utf8');
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const obj = JSON.parse(line);
    let buf;
    if (obj.encoding === 'utf8') {
      buf = Buffer.from(obj.in ?? '', 'utf8');
    } else if (obj.encoding === 'hex') {
      buf = Buffer.from((obj.in ?? '').replace(/\s+/g, ''), 'hex');
    } else if (obj.encoding === 'repeat' && obj.repeat) {
      const pat = Buffer.from(obj.repeat.pattern_hex, 'hex');
      const chunks = [];
      for (let i = 0; i < obj.repeat.count; i += 1) chunks.push(pat);
      if (typeof obj.in === 'string' && obj.in.length > 0) {
        chunks.push(Buffer.from(obj.in, 'hex'));
      }
      buf = Buffer.concat(chunks);
    } else {
      throw new Error(`Unsupported hidden vector encoding in ${path}: ${obj.encoding}`);
    }
    out.push({ id: obj.id || '', input: buf });
  }
  return out;
}

function evalV8Instance(inst, inputBuf) {
  const ex = inst.exports;
  if (inputBuf.length > ABI_IN_CAP) {
    return { ret: -100, out: Buffer.alloc(0) };
  }
  const inPtr = ex.slot_in_ptr() >>> 0;
  const inCap = ex.slot_in_cap() >>> 0;
  const outPtr = ex.slot_out_ptr() >>> 0;
  const outCap = ex.slot_out_cap() >>> 0;
  const mem = new Uint8Array(ex.memory.buffer);
  mem.set(inputBuf, inPtr);
  mem.fill(ABI_CANARY, outPtr, outPtr + outCap);
  ex.slot_reset();
  const ret = ex.slot_eval(inputBuf.length) | 0;
  // Verify IN immutability
  for (let i = 0; i < inputBuf.length; i += 1) {
    if (mem[inPtr + i] !== inputBuf[i]) {
      throw new Error(`V8 ABI violation: IN mutated at offset ${i}`);
    }
  }
  if (ret > outCap) {
    throw new Error(`V8 ABI violation: ret ${ret} > out_cap ${outCap}`);
  }
  if (ret >= 0) {
    for (let i = ret; i < outCap; i += 1) {
      if (mem[outPtr + i] !== ABI_CANARY) {
        throw new Error(`V8 ABI violation: OUT tail canary overwritten at offset ${i} (ret=${ret})`);
      }
    }
    return { ret, out: Buffer.from(mem.subarray(outPtr, outPtr + ret)) };
  }
  for (let i = 0; i < outCap; i += 1) {
    if (mem[outPtr + i] !== ABI_CANARY) {
      throw new Error(`V8 ABI violation: OUT canary overwritten on negative return at offset ${i} (ret=${ret})`);
    }
  }
  return { ret, out: Buffer.alloc(0) };
}

function packCorpus(inputs) {
  const parts = [];
  for (const buf of inputs) {
    const hdr = Buffer.allocUnsafe(4);
    hdr.writeUInt32LE(buf.length, 0);
    parts.push(hdr, buf);
  }
  return Buffer.concat(parts);
}

function hashOutcomes(outcomes) {
  const h = createHash('sha256');
  const hdr = Buffer.allocUnsafe(4);
  for (const o of outcomes) {
    hdr.writeInt32LE(o.ret, 0);
    h.update(hdr);
    if (o.ret >= 0) h.update(o.out);
  }
  return h.digest('hex');
}

export function runV8Parity(tempStateDir, evidence, { requirePromotedFor = ['ru-price-normalizer'] } = {}) {
  const perPilot = {};
  let totalGolden = 0;
  let totalPromoted = 0;
  let totalWitness = 0;
  let totalVectors = 0;
  let allPass = true;
  const notes = [];

  for (const { id: pilot } of PILOTS) {
    const pEv = evidence?.pilots?.[pilot];
    if (!pEv || !pEv.good_wasm_sha256) {
      allPass = false;
      notes.push(`V8 parity: missing good_wasm_sha256 for ${pilot}`);
      perPilot[pilot] = { pass: false, golden: 0, promoted: 0, witnessVectors: 0 };
      continue;
    }
    const wasmPath = join(tempStateDir, pilot, 'banks', `${pEv.good_wasm_sha256}.wasm`);
    if (!existsSync(wasmPath)) {
      allPass = false;
      notes.push(`V8 parity: missing bank file ${wasmPath}`);
      perPilot[pilot] = { pass: false, golden: 0, promoted: 0, witnessVectors: 0 };
      continue;
    }
    const wasmBytes = readFileSync(wasmPath);
    const actualSha = createHash('sha256').update(wasmBytes).digest('hex');
    if (actualSha !== pEv.good_wasm_sha256) {
      allPass = false;
      notes.push(`V8 parity: SHA mismatch on ${pilot} bank`);
      perPilot[pilot] = { pass: false, golden: 0, promoted: 0, witnessVectors: 0 };
      continue;
    }

    try {
      const mod = new WebAssembly.Module(wasmBytes);
      const imports = WebAssembly.Module.imports(mod);
      if (imports.length !== 0) {
        throw new Error(`expected 0 imports, got ${imports.length}`);
      }
      const exportsList = WebAssembly.Module.exports(mod).map((e) => e.name).sort(asciiCmp);
      const expectedExports = [...ABI_EXPORTS].sort(asciiCmp);
      if (JSON.stringify(exportsList) !== JSON.stringify(expectedExports)) {
        throw new Error(`export mismatch: got ${exportsList.join(',')}`);
      }

      const warmInst = new WebAssembly.Instance(mod, {});
      const ex = warmInst.exports;
      const ver = ex.slot_abi_version() | 0;
      const caps = ex.slot_cap_flags() | 0;
      const inPtr = ex.slot_in_ptr() >>> 0;
      const inCap = ex.slot_in_cap() >>> 0;
      const outPtr = ex.slot_out_ptr() >>> 0;
      const outCap = ex.slot_out_cap() >>> 0;
      if (ver !== 1 || caps !== 3 || inCap !== ABI_IN_CAP || outCap !== ABI_OUT_CAP) {
        throw new Error(`bad ABI probe: ver=${ver} caps=${caps} inCap=${inCap} outCap=${outCap}`);
      }
      if (ex.memory.buffer.byteLength !== ABI_MEM_BYTES) {
        throw new Error(`bad memory size: ${ex.memory.buffer.byteLength}`);
      }
      if (inPtr < ABI_STACK_SIZE || outPtr < ABI_STACK_SIZE || (inPtr & 15) !== 0 || (outPtr & 15) !== 0) {
        throw new Error(`bad alignment/stack bounds: inPtr=${inPtr} outPtr=${outPtr}`);
      }
      if (inPtr + inCap > ABI_MEM_BYTES || outPtr + outCap > ABI_MEM_BYTES || !(inPtr + inCap <= outPtr || outPtr + outCap <= inPtr)) {
        throw new Error(`overlapping or OOB buffers: in=[${inPtr},+${inCap}] out=[${outPtr},+${outCap}]`);
      }

      // Raw ABI probes
      for (const badLen of [-1, 131073, -2147483648]) {
        const probeInst = new WebAssembly.Instance(mod, {});
        const pr = probeInst.exports.slot_eval(badLen) | 0;
        if (pr !== -100) {
          throw new Error(`raw ABI probe slot_eval(${badLen}) returned ${pr}, expected -100`);
        }
      }

      // Golden U promoted vectors in F mode AND W mode (forward & reverse)
      const goldenPath = join(ROOT, 'pilots', pilot, 'golden.jsonl');
      const promotedPath = join(tempStateDir, pilot, 'promoted.jsonl');
      const golden = loadJsonlVectors(goldenPath);
      const promoted = loadJsonlVectors(promotedPath);
      if (golden.length < 40) {
        throw new Error(`expected >= 40 golden vectors for ${pilot}, found ${golden.length}`);
      }
      if (requirePromotedFor.includes(pilot) && promoted.length < 1) {
        throw new Error(`expected >= 1 witness-promoted vector in ${promotedPath} for ${pilot}`);
      }
      const vectors = [...golden, ...promoted];

      for (const v of vectors) {
        const freshInst = new WebAssembly.Instance(mod, {});
        const fRes = evalV8Instance(freshInst, v.input);
        const wRes = evalV8Instance(warmInst, v.input);
        if (fRes.ret !== v.ret) {
          throw new Error(`V8 F mismatch on ${v.id}: got ret=${fRes.ret}, expected ${v.ret}`);
        }
        if (v.ret >= 0) {
          const fHex = fRes.out.toString('hex');
          if (v.out_hex !== null && fHex !== v.out_hex) {
            throw new Error(`V8 F output mismatch on ${v.id}`);
          }
        }
        if (wRes.ret !== fRes.ret || !wRes.out.equals(fRes.out)) {
          throw new Error(`V8 W-forward != F on ${v.id}`);
        }
      }
      // W-reverse check
      for (let i = vectors.length - 1; i >= 0; i -= 1) {
        const v = vectors[i];
        const wRes = evalV8Instance(warmInst, v.input);
        if (wRes.ret !== v.ret || (v.ret >= 0 && v.out_hex !== null && wRes.out.toString('hex') !== v.out_hex)) {
          throw new Error(`V8 W-reverse mismatch on ${v.id}`);
        }
      }

      // Hidden witness vectors: verify V8 output SHA == ref.mjs & ref.py output SHA
      const hiddenPath = join(ROOT, 'pilots', pilot, 'hidden', 'witness_hidden.jsonl');
      const hidden = loadHiddenInputs(hiddenPath);
      const hiddenOutcomes = [];
      for (const hVec of hidden) {
        const freshInst = new WebAssembly.Instance(mod, {});
        hiddenOutcomes.push(evalV8Instance(freshInst, hVec.input));
      }
      const v8WitnessSha = hashOutcomes(hiddenOutcomes);

      const corpusFile = join(tempStateDir, `${pilot}-witness-corpus.bin`);
      writeFileSync(corpusFile, packCorpus(hidden.map((h) => h.input)));
      const refMjs = join(ROOT, 'pilots', pilot, 'bench', 'ref.mjs');
      const refPy = join(ROOT, 'pilots', pilot, 'bench', 'ref.py');
      const nodeRes = runCommand(process.execPath, [refMjs, '--bench', corpusFile, '--reps', '1']);
      const pyRes = runCommand(findPython(), [refPy, '--bench', corpusFile, '--reps', '1']);
      if (nodeRes.status !== 0) {
        throw new Error(`ref.mjs witness bench failed: ${(nodeRes.stderr || nodeRes.stdout).trim()}`);
      }
      if (pyRes.status !== 0) {
        throw new Error(`ref.py witness bench failed: ${(pyRes.stderr || pyRes.stdout).trim()}`);
      }
      const nodeJson = JSON.parse(nodeRes.stdout.trim());
      const pyJson = JSON.parse(pyRes.stdout.trim());
      if (nodeJson.out_sha256 !== v8WitnessSha || pyJson.out_sha256 !== v8WitnessSha) {
        throw new Error(`V8 witness SHA mismatch: v8=${v8WitnessSha} node=${nodeJson.out_sha256} py=${pyJson.out_sha256}`);
      }

      perPilot[pilot] = { pass: true, golden: golden.length, promoted: promoted.length, witnessVectors: hidden.length };
      totalGolden += golden.length;
      totalPromoted += promoted.length;
      totalWitness += hidden.length;
      totalVectors += vectors.length + hidden.length;
    } catch (err) {
      allPass = false;
      notes.push(`V8 parity ${pilot}: ${err.message}`);
      perPilot[pilot] = { pass: false, error: err.message, golden: 0, promoted: 0, witnessVectors: 0 };
    }
  }

  return { pass: allPass, totalGolden, totalPromoted, totalWitness, totalVectors, perPilot, notes };
}

export function evaluateThreeImplPilot(pilotResult, rustG1Ok) {
  const ok = Boolean(pilotResult?.pass && rustG1Ok);
  return {
    ok,
    rustOk: Boolean(rustG1Ok),
    detail: `golden=${pilotResult?.goldenCount ?? 0} rust=${rustG1Ok ? 'ok' : 'fail'} py=${pilotResult?.pyChecked ?? 0} node=${pilotResult?.jsChecked ?? 0}`,
  };
}

function runThreeImplGolden() {
  const perPilot = {};
  let allPass = true;
  const notes = [];
  for (const { id: pilot, req } of PILOTS) {
    const goldenPath = join(ROOT, 'pilots', pilot, 'golden.jsonl');
    const refPy = join(ROOT, 'pilots', pilot, 'bench', 'ref.py');
    const refMjs = join(ROOT, 'pilots', pilot, 'bench', 'ref.mjs');
    const goldenCount = loadJsonlVectors(goldenPath).length;
    const py = runCommand(findPython(), [refPy, '--golden', goldenPath]);
    const js = runCommand(process.execPath, [refMjs, '--golden', goldenPath]);
    let pyOk = false;
    let jsOk = false;
    let pyChecked = 0;
    let jsChecked = 0;
    let detail = '';
    try {
      if (py.status === 0) {
        const j = JSON.parse(py.stdout.trim());
        pyOk = j.ok === true && Array.isArray(j.failed) && j.failed.length === 0 && j.checked === goldenCount;
        pyChecked = j.checked || 0;
      } else {
        detail += `py exit ${py.status}: ${(py.stderr || py.stdout).trim().slice(0, 120)}; `;
      }
    } catch (e) {
      detail += `py parse error: ${e.message}; `;
    }
    try {
      if (js.status === 0) {
        const j = JSON.parse(js.stdout.trim());
        jsOk = j.ok === true && Array.isArray(j.failed) && j.failed.length === 0 && j.checked === goldenCount;
        jsChecked = j.checked || 0;
      } else {
        detail += `node exit ${js.status}: ${(js.stderr || js.stdout).trim().slice(0, 120)}; `;
      }
    } catch (e) {
      detail += `node parse error: ${e.message}; `;
    }
    const pass = goldenCount >= 40 && pyOk && jsOk;
    if (!pass) {
      allPass = false;
      notes.push(`3-impl golden ${pilot}: golden=${goldenCount} py=${pyOk}(${pyChecked}) node=${jsOk}(${jsChecked}) ${detail}`.trim());
    }
    perPilot[pilot] = { req, pass, goldenCount, pyChecked, jsChecked, detail: detail.trim() };
  }
  return { pass: allPass, perPilot, notes };
}
// END_BLOCK_CHECKS

// START_BLOCK_TRACE
const VALID_PROOF = new Set(['test', 'log', 'screen']);
const INACTIVE = new Set(['planned', 'external', 'dropped']);
const STATE_ORDER = ['failing', 'stale', 'untraced', 'gap-only', 'manual', 'verified'];
const worstState = (states) => STATE_ORDER.find((s) => states.includes(s)) || 'verified';

export function traceGrace(reqParsed, graphParsed, verifParsed, testResults, runtimeParsed) {
  const key = (file, title) => `${file}\0${title}`;
  const ran = new Map();
  for (const r of testResults) {
    const k = key(r.file, r.title);
    const prev = ran.get(k);
    const rank = (x) => (!x.ok ? 2 : x.skipped ? 1 : 0);
    if (!prev || rank(r) > rank(prev)) ran.set(k, r);
  }

  const parseErrors = [
    ...reqParsed.xmlErrors.map((e) => `requirements.xml: ${e}`),
    ...graphParsed.xmlErrors.map((e) => `graph/index.xml: ${e}`),
    ...verifParsed.xmlErrors.map((e) => `verification/index.xml: ${e}`),
    ...verifParsed.parseErrors,
  ];
  const unsupportedEvidence = [...verifParsed.unsupportedEvidence];
  if (existsSync(MANUAL_XML)) {
    unsupportedEvidence.push('verification/manual.xml exists but is unsupported by verify.mjs');
  }

  const seenIds = new Set();
  const duplicateIds = new Set(graphParsed.dupModules);
  const declaredIds = new Set();
  const declaredReqIds = new Set();
  const invalidOwners = new Set();
  const missingReverseLinks = new Set();

  for (const r of reqParsed.entries) {
    if (!r.id) parseErrors.push('requirements.xml: requirement missing id');
    else {
      if (seenIds.has(r.id)) duplicateIds.add(r.id);
      seenIds.add(r.id);
      declaredIds.add(r.id);
      declaredReqIds.add(r.id);
    }
    if (!INACTIVE.has(r.status) && r.invariants.length === 0) {
      parseErrors.push(`requirements.xml: active requirement ${r.id} has 0 invariants`);
    }
    for (const inv of r.invariants) {
      if (!inv.id) parseErrors.push(`requirements.xml: invariant under ${r.id} missing id`);
      else {
        if (seenIds.has(inv.id)) duplicateIds.add(inv.id);
        seenIds.add(inv.id);
        declaredIds.add(inv.id);
      }
      for (const owner of inv.owners) {
        if (!graphParsed.modules.has(owner)) {
          invalidOwners.add(`${inv.id}:${owner}`);
        } else if (graphParsed.moduleReqs && !graphParsed.moduleReqs.get(owner)?.has(r.id)) {
          missingReverseLinks.add(`${owner}->${r.id}`);
        }
      }
      if (inv.proof.length !== 1 || !VALID_PROOF.has(inv.proof[0])) {
        parseErrors.push(`requirements.xml: ${inv.id} must declare exactly one valid proof (test|log|screen)`);
      }
    }
  }

  // Validate graph/index.xml file paths, module depends, module requirement refs, and flow module refs
  if (graphParsed.moduleFiles) {
    for (const [modId, files] of graphParsed.moduleFiles.entries()) {
      for (const f of files) {
        const checkPath = f.endsWith('/*') ? f.slice(0, -2) : f;
        if (!existsSync(join(ROOT, checkPath))) {
          parseErrors.push(`graph/index.xml: module ${modId} references missing path ${f}`);
        }
      }
    }
  }
  if (graphParsed.moduleDeps) {
    for (const [modId, deps] of graphParsed.moduleDeps.entries()) {
      for (const d of deps) {
        if (!graphParsed.modules.has(d)) {
          parseErrors.push(`graph/index.xml: module ${modId} depends on unknown module ${d}`);
        }
      }
    }
  }
  if (graphParsed.moduleReqs) {
    for (const [modId, reqs] of graphParsed.moduleReqs.entries()) {
      for (const reqId of reqs) {
        if (!declaredReqIds.has(reqId)) {
          parseErrors.push(`graph/index.xml: module ${modId} references unknown requirement ${reqId}`);
        }
      }
    }
  }
  if (graphParsed.flowModules) {
    for (const [flowId, mods] of graphParsed.flowModules.entries()) {
      for (const m of mods) {
        if (!graphParsed.modules.has(m)) {
          parseErrors.push(`graph/index.xml: flow ${flowId} references unknown module ${m}`);
        }
      }
    }
  }

  const unknownIds = new Set();
  const testsById = new Map();
  const gapsById = new Map();
  const recordedKeys = new Set();
  const notRun = [];

  for (const t of verifParsed.tests) {
    const k = key(t.file, t.title);
    recordedKeys.add(k);
    const res = ran.get(k);
    const outcome = !res ? 'not-run' : !res.ok ? 'fail' : res.skipped ? 'skipped' : 'pass';
    if (outcome === 'not-run') notRun.push({ file: t.file, title: t.title });
    if (t.indirect) continue;
    for (const id of t.requirements) {
      if (!declaredIds.has(id)) {
        unknownIds.add(id);
        continue;
      }
      if (!testsById.has(id)) testsById.set(id, []);
      testsById.get(id).push({ file: t.file, title: t.title, result: outcome });
    }
  }

  for (const g of verifParsed.gaps) {
    for (const id of g.requirements) {
      if (!declaredIds.has(id)) {
        unknownIds.add(id);
        continue;
      }
      if (!gapsById.has(id)) gapsById.set(id, []);
      gapsById.get(id).push(g);
    }
  }

  const unrecorded = [];
  const failedTests = [];
  const skippedTests = [];
  for (const r of ran.values()) {
    if (!recordedKeys.has(key(r.file, r.title))) {
      unrecorded.push({ file: r.file, title: r.title });
    }
    if (!r.ok) failedTests.push({ file: r.file, title: r.title });
    if (r.skipped) skippedTests.push({ file: r.file, title: r.title });
  }

  const reqStates = [];
  const invCounts = { total: 0, verified: 0, manual: 0, gapOnly: 0, untraced: 0, stale: 0, failing: 0 };
  const nonPassing = [];

  for (const r of reqParsed.entries) {
    const active = !INACTIVE.has(r.status);
    const invRows = [];
    for (const inv of r.invariants) {
      const tList = testsById.get(inv.id) || [];
      const gList = gapsById.get(inv.id) || [];
      const log = runtimeParsed.byInvariant[inv.id] || { ok: 0, fail: 0, last: null };
      const channel = inv.proof[0] || 'test';
      let state;
      if (tList.some((t) => t.result === 'fail') || log.last === 'fail') {
        state = 'failing';
      } else if (tList.some((t) => t.result === 'not-run' || t.result === 'skipped')) {
        state = 'stale';
      } else if (channel === 'screen') {
        state = 'manual';
      } else if (
        (channel === 'test' && tList.length > 0 && tList.every((t) => t.result === 'pass'))
        || (channel === 'log' && log.last === 'ok')
      ) {
        state = 'verified';
      } else {
        state = gList.length > 0 ? 'gap-only' : 'untraced';
      }
      if (active) {
        invCounts.total += 1;
        if (state === 'verified') invCounts.verified += 1;
        else if (state === 'manual') invCounts.manual += 1;
        else if (state === 'gap-only') invCounts.gapOnly += 1;
        else if (state === 'untraced') invCounts.untraced += 1;
        else if (state === 'stale') invCounts.stale += 1;
        else if (state === 'failing') invCounts.failing += 1;
        if (state !== 'verified') {
          nonPassing.push({
            id: inv.id,
            state,
            proof: channel,
            gaps: gList.map((g) => g.id),
          });
        }
      }
      invRows.push({ id: inv.id, state, owners: inv.owners, proof: channel, logOk: log.ok, logFail: log.fail });
    }
    const rState = active ? worstState(invRows.map((x) => x.state)) : r.status;
    reqStates.push({
      id: r.id,
      status: r.status,
      state: rState,
      invariants: invRows,
    });
  }

  return {
    reqStates,
    invCounts,
    nonPassing,
    parseErrors,
    unsupportedEvidence,
    duplicateIds: [...duplicateIds],
    unknownIds: [...unknownIds],
    invalidOwners: [...invalidOwners],
    missingReverseLinks: [...missingReverseLinks],
    unrecorded,
    notRun,
    failedTests,
    skippedTests,
  };
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function rustStaticCandidateFiles(relFile, title) {
  const candidates = [];
  if (relFile === 'src/lib.rs' && title.includes('::')) {
    const modParts = title.split('::').slice(0, -1);
    for (let len = modParts.length; len >= 1; len -= 1) {
      const sub = modParts.slice(0, len).join('/');
      candidates.push(`src/${sub}.rs`, `src/${sub}/mod.rs`);
    }
  }
  candidates.push(relFile);
  return candidates;
}

export function traceGraceStatic(reqParsed, graphParsed, verifParsed, runtimeParsed, { requireUiLog = false } = {}) {
  const base = traceGrace(reqParsed, graphParsed, verifParsed, [], runtimeParsed);
  const fileCache = new Map();
  const readCached = (relPath) => {
    let text = fileCache.get(relPath);
    if (text === undefined) {
      const absPath = join(ROOT, relPath);
      text = existsSync(absPath) ? readFileSync(absPath, 'utf8') : null;
      fileCache.set(relPath, text);
    }
    return text;
  };
  const missingTestSymbols = [];
  const testsById = new Map();
  const gapsById = new Map();

  for (const t of verifParsed.tests) {
    let symbolFound = false;
    if (t.file.endsWith('.rs')) {
      const leaf = t.title.split('::').pop();
      const symRe = new RegExp(`\\bfn\\s+${escapeRegExp(leaf)}\\s*\\(`);
      for (const candFile of rustStaticCandidateFiles(t.file, t.title)) {
        const text = readCached(candFile);
        if (text !== null && symRe.test(text)) {
          symbolFound = true;
          break;
        }
      }
    } else {
      const text = readCached(t.file);
      if (text !== null) {
        if (t.file.endsWith('.py')) {
          symbolFound = new RegExp(`\\bdef\\s+(?:test_)?${escapeRegExp(t.title)}\\s*\\(`).test(text);
        } else if (t.file.endsWith('.mjs') || t.file.endsWith('.js')) {
          symbolFound = new RegExp(`\\bfunction\\s+${escapeRegExp(t.title)}\\s*\\(`).test(text);
        }
      }
    }
    if (!symbolFound) {
      missingTestSymbols.push(`${t.file}::${t.title}`);
    }
    if (t.indirect) continue;
    for (const id of t.requirements) {
      if (!testsById.has(id)) testsById.set(id, []);
      testsById.get(id).push({ file: t.file, title: t.title, symbolFound });
    }
  }

  for (const g of verifParsed.gaps) {
    for (const id of g.requirements) {
      if (!gapsById.has(id)) gapsById.set(id, []);
      gapsById.get(id).push(g);
    }
  }

  const reqStates = [];
  const invCounts = { total: 0, mapped: 0, verified: 0, manual: 0, gapOnly: 0, untraced: 0, stale: 0, failing: 0 };
  const nonPassing = [];
  const blockingNonPassing = [];

  for (const r of reqParsed.entries) {
    const active = !INACTIVE.has(r.status);
    const invRows = [];
    for (const inv of r.invariants) {
      const tList = testsById.get(inv.id) || [];
      const gList = gapsById.get(inv.id) || [];
      const log = runtimeParsed.byInvariant[inv.id] || { ok: 0, fail: 0, last: null };
      const channel = inv.proof[0] || 'test';
      let state;
      if (log.last === 'fail' || tList.some((t) => !t.symbolFound)) {
        state = 'failing';
      } else if (channel === 'screen') {
        state = 'manual';
      } else if (channel === 'test' && tList.length > 0) {
        state = 'mapped';
      } else if (channel === 'log' && log.last === 'ok') {
        state = 'verified';
      } else {
        state = gList.length > 0 ? 'gap-only' : 'untraced';
      }
      if (active) {
        invCounts.total += 1;
        if (state === 'mapped') invCounts.mapped += 1;
        else if (state === 'verified') invCounts.verified += 1;
        else if (state === 'manual') invCounts.manual += 1;
        else if (state === 'gap-only') invCounts.gapOnly += 1;
        else if (state === 'untraced') invCounts.untraced += 1;
        else if (state === 'stale') invCounts.stale += 1;
        else if (state === 'failing') invCounts.failing += 1;
        if (state !== 'mapped' && state !== 'verified') {
          const entry = {
            id: inv.id,
            state,
            proof: channel,
            gaps: gList.map((g) => g.id),
          };
          nonPassing.push(entry);
          const allowedUiGap = !requireUiLog
            && inv.id === 'R-UI.e2e-cycle'
            && state === 'gap-only'
            && gList.some((g) => g.id === 'G-UI-E2E');
          if (!allowedUiGap) {
            blockingNonPassing.push(entry);
          }
        }
      }
      invRows.push({ id: inv.id, state, owners: inv.owners, proof: channel, logOk: log.ok, logFail: log.fail });
    }
    const ciStateOrder = ['failing', 'stale', 'untraced', 'gap-only', 'manual', 'mapped', 'verified'];
    const rState = active ? (ciStateOrder.find((s) => invRows.some((x) => x.state === s)) || 'verified') : r.status;
    reqStates.push({
      id: r.id,
      status: r.status,
      state: rState,
      invariants: invRows,
    });
  }

  return {
    ...base,
    reqStates,
    invCounts,
    nonPassing,
    blockingNonPassing,
    missingTestSymbols,
    mappedTestsCount: verifParsed.tests.length,
  };
}
export function summarizeRequirementRows(reqStates) {
  return reqStates.map((r) => ({
    id: r.id,
    status: r.status,
    state: r.state,
    verified: r.invariants.filter((i) => i.state === 'verified').length,
    mapped: r.invariants.filter((i) => i.state === 'mapped').length,
    total: r.invariants.length,
  }));
}
// END_BLOCK_TRACE

// START_BLOCK_MAIN
function printTable(record) {
  const modeTag = record.mode === 'ci' ? ' | mode=ci (read-only)' : '';
  const ffiShaTag = record.ffiBinarySha256 ? record.ffiBinarySha256.slice(0, 12) : 'missing';
  console.log(`SpecBank GRACE EBT Verification | code=${record.codeHash}${modeTag} | ok=${record.ok}${record.partial ? ' (PARTIAL)' : ''}`);
  if (record.mode === 'ci') {
    console.log(`  build=${record.gates.cargoBuild} ffi=${record.gates.cargoBuildFfi} ffi-prov=${record.gates.ffiProvenance} (ffiSha=${ffiShaTag}) grace-xml-trace=${record.gates.graceXmlTrace} (mappedTests=${record.mappedTestsCount ?? 0})`);
    console.log(`  specbank-verify=${record.gates.specbankVerify} v8-parity=${record.gates.v8Parity} 3impl-golden=${record.gates.threeImplGolden} web-no-innerhtml=${record.gates.webNoInnerHtml} ui-e2e=${record.gates.uiE2e}`);
    const tracedTotal = (record.invariants.mapped ?? 0) + (record.invariants.verified ?? 0) + (record.invariants.gapOnly ?? 0);
    console.log(`  invariants: ${tracedTotal}/${record.invariants.total} traced (${record.invariants.mapped ?? 0} test-mapped, ${record.invariants.verified} live-verified, ${record.invariants.gapOnly} gap-only, ${record.invariants.untraced} untraced, ${record.invariants.failing} failing)`);
  } else {
    console.log(`  build=${record.gates.cargoBuild} ffi=${record.gates.cargoBuildFfi} ffi-prov=${record.gates.ffiProvenance} (ffiSha=${ffiShaTag}) test=${record.gates.cargoTest} (${record.tests.passed}/${record.tests.total} passed, ${record.tests.failed} failed, ${record.tests.ignored} ignored)`);
    console.log(`  sdk-py=${record.gates.sdkPython} sdk-node=${record.gates.sdkNode} integrations=${record.gates.integrations}`);
    console.log(`  specbank-verify=${record.gates.specbankVerify} v8-parity=${record.gates.v8Parity} 3impl-golden=${record.gates.threeImplGolden} web-no-innerhtml=${record.gates.webNoInnerHtml} ui-e2e=${record.gates.uiE2e}`);
    console.log(`  invariants: ${record.invariants.verified}/${record.invariants.total} verified, ${record.invariants.gapOnly} gap-only, ${record.invariants.untraced} untraced, ${record.invariants.stale} stale, ${record.invariants.failing} failing`);
  }
  console.log('');
  if (record.mode === 'ci') {
    console.log('ID                    STATUS     STATE      VERIFIED/MAPPED/TOTAL');
    console.log('--------------------  ---------  ---------  ---------------------');
    for (const r of record.requirements) {
      const idCol = r.id.padEnd(20);
      const stCol = r.status.padEnd(9);
      const rsCol = r.state.padEnd(9);
      console.log(`${idCol}  ${stCol}  ${rsCol}  ${r.verified}v+${r.mapped ?? 0}m/${r.total}`);
    }
  } else {
    console.log('ID                    STATUS     STATE      INVARIANTS');
    console.log('--------------------  ---------  ---------  ----------');
    for (const r of record.requirements) {
      const idCol = r.id.padEnd(20);
      const stCol = r.status.padEnd(9);
      const rsCol = r.state.padEnd(9);
      const cell = (r.mapped ?? 0) > 0 ? `${r.verified}v+${r.mapped}m/${r.total}` : `${r.verified}/${r.total}`;
      console.log(`${idCol}  ${stCol}  ${rsCol}  ${cell}`);
    }
  }
  if (record.notes.length > 0) {
    console.log('\nBlocking notes:');
    for (const n of record.notes) console.log(`  - ${n}`);
  }
}

export function appendHistory(record, filePath = HISTORY_JSONL) {
  const entry = JSON.stringify({
    at: record.at,
    codeHash: record.codeHash,
    ok: record.ok,
    ...(record.partial ? { partial: true } : {}),
    tests: record.tests,
    invariants: record.invariants,
    failed: record.failed,
    notes: record.notes,
  });
  appendLinesLocked(filePath, [entry]);
}

function main() {
  const cli = parseVerifyCliArgs(process.argv.slice(2));
  if (cli.error) {
    console.error(cli.error);
    process.exit(2);
  }
  if (cli.wantHelp) {
    console.log('Usage: node verify.mjs [--ui] [--json] [--quick] [--ci] [--expected-ffi-sha256 <64-hex>] [--ffi-provenance <path>] [--expected-target <triple>]');
    process.exit(0);
  }
  const { wantJson, wantUi, wantQuick, wantCi, expectedFfiSha256, ffiProvenancePath, expectedTarget } = cli;
  const provLoad = ffiProvenancePath !== null ? loadFfiProvenanceFile(ffiProvenancePath) : null;

  const startedAt = new Date().toISOString();
  const notes = [];
  const { codeHash: hashBefore, fullSha256: fullHashBefore, fileCount } = computeCodeHash(ROOT);

  // 1. Static web/ zero-innerHTML check
  const webCheck = checkWebNoInnerHtml();
  if (!webCheck.pass) {
    notes.push(`R-SEC-UI.no-innerhtml failed: missing=[${webCheck.missing.join(',')}] hits=[${webCheck.hits.join('; ')}]`);
  }

  // 2. Parse GRACE XMLs
  const reqParsed = existsSync(REQ_XML)
    ? parseRequirementsXml(readFileSync(REQ_XML, 'utf8'))
    : { entries: [], xmlErrors: ['missing .grace/context/requirements.xml'] };
  const graphParsed = existsSync(GRAPH_XML)
    ? parseGraphXml(readFileSync(GRAPH_XML, 'utf8'))
    : { modules: new Set(), moduleReqs: new Map(), flows: new Set(), dupModules: [], xmlErrors: ['missing .grace/graph/index.xml'] };
  const verifParsed = existsSync(VERIF_XML)
    ? parseVerificationXml(readFileSync(VERIF_XML, 'utf8'))
    : { tests: [], gaps: [], unsupportedEvidence: [], parseErrors: [], xmlErrors: ['missing .grace/verification/index.xml'] };

  const binName = process.platform === 'win32' ? 'specbank.exe' : 'specbank';
  const specbankBin = join(TARGET_DIR, 'release', binName);
  const ffiLibName = process.platform === 'win32'
    ? 'specbank_ffi.dll'
    : process.platform === 'darwin'
      ? 'libspecbank_ffi.dylib'
      : 'libspecbank_ffi.so';
  const ffiLibPath = join(TARGET_DIR, 'release', ffiLibName);

  // 3. Release build (or prebuilt binary check in --ci mode to avoid double-building Rust)
  let cargoBuildOk;
  let cargoBuildFfiOk;
  let builtFfiSha256 = null;
  let ffiShaBefore = null;
  if (wantCi) {
    cargoBuildOk = existsSync(specbankBin);
    if (!cargoBuildOk) {
      notes.push(`prebuilt release binary missing for --ci (${specbankBin}); run cargo build --workspace --release --locked first`);
    }
    ffiShaBefore = hashFileSha256(ffiLibPath);
    cargoBuildFfiOk = cargoBuildOk && ffiShaBefore !== null;
    if (!cargoBuildFfiOk) {
      notes.push(`prebuilt specbank-ffi release library missing for --ci (${ffiLibPath})`);
    }
  } else {
    const buildRes = runCommand('cargo', ['build', '--workspace', '--release', '--locked', '--target-dir', TARGET_DIR], { env: PINNED_CARGO_ENV });
    cargoBuildOk = buildRes.status === 0;
    if (!cargoBuildOk) {
      notes.push(`cargo build --workspace --release --locked exited ${buildRes.status}: ${(buildRes.stderr || buildRes.stdout).trim().slice(-400)}`);
    }
    // Capture freshly built native FFI library SHA-256 BEFORE Cargo/SDK/integration tests run,
    // and re-verify it under lock at final publication.
    builtFfiSha256 = cargoBuildOk ? hashFileSha256(ffiLibPath) : null;
    ffiShaBefore = builtFfiSha256;
    cargoBuildFfiOk = cargoBuildOk && builtFfiSha256 !== null;
    if (!cargoBuildFfiOk) {
      notes.push(`specbank-ffi release library missing after workspace build (libExists=${existsSync(ffiLibPath)})`);
    }
  }

  // 4 & 4b. Cargo & SDK/integration suites (skipped in --ci where CI runs them prior to verify.mjs --ci)
  let parsedTests = { ok: true, exitStatus: 0, results: [], summaryCount: 0, summaryPassed: 0, summaryFailed: 0, summaryIgnored: 0, error: null };
  let sdkPyRes = { ok: true, exitStatus: 0, results: [], passedCount: 0, failedCount: 0, skippedCount: 0, error: null };
  let sdkNodeRes = { ok: true, exitStatus: 0, results: [], passedCount: 0, failedCount: 0, skippedCount: 0, error: null };
  let integRes = { ok: true, exitStatus: 0, results: [], passedCount: 0, failedCount: 0, skippedCount: 0, error: null };
  if (!wantCi) {
    parsedTests = cargoBuildOk && cargoBuildFfiOk
      ? runAllCargoTests()
      : { ok: false, exitStatus: -1, results: [], summaryCount: 0, summaryPassed: 0, summaryFailed: 0, summaryIgnored: 0, error: 'skipped due to build failure' };
    if (!parsedTests.ok) {
      notes.push(`cargo test --release --locked failed: ${parsedTests.error}`);
    }

    const pyBin = findPython();
    sdkPyRes = cargoBuildOk && cargoBuildFfiOk
      ? runScriptSuite('tests/sdk_python.py', pyBin, [], /^\[PASS\]\s+([A-Za-z0-9_]+)\b/, /^ALL PYTHON SDK TESTS PASSED$/)
      : { ok: false, exitStatus: -1, results: [], passedCount: 0, failedCount: 0, skippedCount: 0, error: 'skipped due to build failure' };
    if (!sdkPyRes.ok) notes.push(sdkPyRes.error);

    sdkNodeRes = cargoBuildOk
      ? runScriptSuite('tests/sdk_node.mjs', process.execPath, [], /^\[PASS\]\s+([A-Za-z0-9_]+)\b/, /^ALL NODE SDK TESTS PASSED$/)
      : { ok: false, exitStatus: -1, results: [], passedCount: 0, failedCount: 0, skippedCount: 0, error: 'skipped due to build failure' };
    if (!sdkNodeRes.ok) notes.push(sdkNodeRes.error);

    integRes = cargoBuildOk && cargoBuildFfiOk
      ? runScriptSuite('tests/integrations_test.py', pyBin, [], /^PASS\s+([A-Za-z0-9_]+)\b/, /^OK:\s+(\d+)\/(\d+)\s+integration tests passed$/)
      : { ok: false, exitStatus: -1, results: [], passedCount: 0, failedCount: 0, skippedCount: 0, error: 'skipped due to build failure' };
    if (!integRes.ok) notes.push(integRes.error);
  }
  const cargoTestOk = parsedTests.ok;

  const allTestResults = [
    ...parsedTests.results,
    ...sdkPyRes.results,
    ...sdkNodeRes.results,
    ...integRes.results,
  ];
  const totalTestsPassed = parsedTests.summaryPassed + sdkPyRes.passedCount + sdkNodeRes.passedCount + integRes.passedCount;
  const totalTestsFailed = parsedTests.summaryFailed + sdkPyRes.failedCount + sdkNodeRes.failedCount + integRes.failedCount;
  const totalTestsIgnored = parsedTests.summaryIgnored + sdkPyRes.skippedCount + sdkNodeRes.skippedCount + integRes.skippedCount;
  const totalTestsCount = allTestResults.length;

  // 5. specbank verify --json on fresh temp state dir + V8 parity
  const binarySha256 = (cargoBuildOk && existsSync(specbankBin))
    ? createHash('sha256').update(readFileSync(specbankBin)).digest('hex')
    : null;
  const tempStateDir = mkdtempSync(join(tmpdir(), 'specbank-verify-'));
  let evidenceObj = null;
  let specbankVerifyOk = false;
  let v8Result = { pass: false, totalGolden: 0, totalPromoted: 0, totalWitness: 0, totalVectors: 0, perPilot: {}, notes: ['not run'] };
  let threeImplResult = { pass: false, perPilot: {}, notes: ['not run'] };
  let uiResult = null;
  let stagedUiPngs = new Map();

  try {
    if (cargoBuildOk && existsSync(specbankBin)) {
      const sbArgs = ['--root', ROOT, '--state', tempStateDir, 'verify', '--json'];
      if (wantQuick) sbArgs.push('--quick');
      const sbRes = runCommand(specbankBin, sbArgs, {
        env: { ...PINNED_CARGO_ENV, SPECBANK_NO_WRITE_EVIDENCE: '1' },
        timeout: 600_000,
      });
      let parsedJson = null;
      try {
        parsedJson = JSON.parse(sbRes.stdout.trim());
      } catch {
        notes.push(`specbank verify --json invalid JSON (exit ${sbRes.status}): ${(sbRes.stderr || sbRes.stdout).trim().slice(-300)}`);
      }
      if (parsedJson && parsedJson.schema === 'specbank.evidence.v1') {
        evidenceObj = parsedJson;
        if (evidenceObj.code_hash !== hashBefore) {
          notes.push(`code_hash mismatch between verify.mjs (${hashBefore}) and specbank verify (${evidenceObj.code_hash})`);
        }
        if (evidenceObj.source_tree_present !== true) {
          notes.push(`source_tree_present must be true in repo checkout (got ${String(evidenceObj.source_tree_present)})`);
        }
        if (evidenceObj.built_source_sha256 !== fullHashBefore) {
          notes.push(`built_source_sha256 mismatch: verify.mjs disk=${fullHashBefore}, specbank built=${evidenceObj.built_source_sha256 ?? 'missing'}`);
        }
        if (evidenceObj.disk_source_sha256 !== fullHashBefore) {
          notes.push(`disk_source_sha256 mismatch: verify.mjs disk=${fullHashBefore}, specbank disk=${evidenceObj.disk_source_sha256 ?? 'missing'}`);
        }
        if (!binarySha256 || evidenceObj.binary_sha256 !== binarySha256) {
          notes.push(`binary_sha256 mismatch: target/release/${binName}=${binarySha256 ?? 'missing'}, specbank=${evidenceObj.binary_sha256 ?? 'missing'}`);
        }
      } else if (parsedJson) {
        notes.push(`specbank verify --json returned non-evidence JSON (exit=${sbRes.status}, error_code=${parsedJson.error_code ?? 'none'}): ${sanitizeVerdictDetail(parsedJson.detail ?? '')}`);
      }
      specbankVerifyOk = sbRes.status === 0
        && evidenceObj?.verdict === 'PASS'
        && evidenceObj?.code_hash === hashBefore
        && evidenceObj?.source_tree_present === true
        && evidenceObj?.built_source_sha256 === fullHashBefore
        && evidenceObj?.disk_source_sha256 === fullHashBefore
        && Boolean(binarySha256)
        && evidenceObj?.binary_sha256 === binarySha256;
      if (!specbankVerifyOk) {
        notes.push(`specbank verify --json failed (exit=${sbRes.status}, verdict=${evidenceObj?.verdict ?? 'null'})`);
      }
    } else {
      notes.push(`missing release binary ${specbankBin}`);
    }

    // 6. V8 second-engine WASM parity
    if (evidenceObj) {
      v8Result = runV8Parity(tempStateDir, evidenceObj);
      if (!v8Result.pass) notes.push(...v8Result.notes);
      for (const { id: pilot } of PILOTS) {
        if (evidenceObj.pilots?.[pilot]) {
          evidenceObj.pilots[pilot].v8_parity = Boolean(v8Result.perPilot[pilot]?.pass);
        }
      }
    }

    // 7. 3-implementation golden agreement (Rust reference already passed G1; verify ref.py & ref.mjs)
    threeImplResult = runThreeImplGolden();
    if (!threeImplResult.pass) notes.push(...threeImplResult.notes);

    // 8. Optional --ui Playwright E2E (always run into fresh per-run temp screens dir so stale PNGs can never masquerade as fresh)
    if (wantUi) {
      const e2eScript = join(ROOT, 'tests', 'e2e', 'ui_e2e.py');
      if (!existsSync(e2eScript)) {
        uiResult = { pass: false, screens: [], detail: 'missing tests/e2e/ui_e2e.py' };
        notes.push('UI E2E failed: missing tests/e2e/ui_e2e.py');
      } else {
        const tempScreensDir = mkdtempSync(join(tmpdir(), 'specbank-ui-screens-'));
        try {
          const uiRun = runCommand(findPython(), [e2eScript, '--screens-dir', tempScreensDir], {
            env: {
              ...PINNED_CARGO_ENV,
              SPECBANK_BIN: specbankBin,
              SPECBANK_E2E_SCREENS_DIR: tempScreensDir,
            },
            timeout: 300_000,
          });
          const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
          const screens = existsSync(tempScreensDir)
            ? readdirSync(tempScreensDir).filter((f) => f.endsWith('.png')).sort(utf8Cmp)
            : [];
          const validScreens = [];
          const runStagedPngs = new Map();
          for (const f of screens) {
            try {
              const raw = readFileSync(join(tempScreensDir, f));
              if (raw.length >= 24 && raw.subarray(0, 8).equals(PNG_MAGIC)) {
                validScreens.push(f);
                runStagedPngs.set(f, raw);
              }
            } catch {
              // ignore unreadable file; fails validScreens.length === screens.length check
            }
          }
          const uiOk = uiRun.status === 0 && screens.length > 0 && validScreens.length === screens.length;
          // W6R2-S5-02: Do NOT overwrite canonical .grace/evidence/ui/*.png here!
          // Stage validated PNG buffers in memory and publish ONLY inside withEvidenceLockSync()
          // when canPublishEvidence(...) approves a full, hash-matched, unedited run.
          if (uiOk) {
            stagedUiPngs = runStagedPngs;
          }
          const rawFailDetail = uiRun.status === 0 && validScreens.length !== screens.length
            ? `invalid PNG files (${validScreens.length}/${screens.length} valid)`
            : `exit=${uiRun.status}: ${(uiRun.stderr || uiRun.stdout).trim().slice(-300)}`;
          uiResult = {
            pass: uiOk,
            screens: validScreens,
            detail: uiOk
              ? `passed (${validScreens.length} fresh PNG screenshots)`
              : sanitizeVerdictDetail(sanitizeNote(rawFailDetail)),
          };
          if (!uiOk) notes.push(`UI E2E failed: ${uiResult.detail}`);
          if (evidenceObj) {
            evidenceObj.ui_e2e = { pass: uiResult.pass, screens: uiResult.screens };
          }
        } finally {
          try { rmSync(tempScreensDir, { recursive: true, force: true }); } catch { /* ignore */ }
        }
      }
    }
  } finally {
    try { rmSync(tempStateDir, { recursive: true, force: true }); } catch { /* ignore */ }
  }

  // 9. Mid-run edit check
  const { codeHash: hashAfter, fullSha256: fullHashAfter } = computeCodeHash(ROOT);
  const midRunEdit = hashBefore !== hashAfter || fullHashBefore !== fullHashAfter;
  if (midRunEdit) {
    notes.push(`mid-run code edit detected: before=${hashBefore} after=${hashAfter}`);
  }

  // Combine external ref.py/ref.mjs checks with Rust G1 verification
  const threeImplEval = {};
  let threeImplAllOk = threeImplResult.pass;
  for (const { id: pilot, req } of PILOTS) {
    const r = threeImplResult.perPilot[pilot];
    const g1 = evidenceObj?.pilots?.[pilot]?.gates?.g1;
    const rustG1Ok = Boolean(specbankVerifyOk && g1?.pass === true && (g1?.n ?? 0) >= (r?.goldenCount ?? 0));
    const ev = evaluateThreeImplPilot(r, rustG1Ok);
    threeImplEval[pilot] = { req, ...ev };
    if (!ev.ok) {
      threeImplAllOk = false;
      if (r?.pass && !rustG1Ok) {
        notes.push(`3-impl golden ${pilot}: Rust G1 did not verify (${ev.detail})`);
      }
    }
  }

  // 10-14. Read-only --ci mode writes exclusively to os.tmpdir() (never touching .grace/evidence/*);
  // normal mode serializes all evidence reads, appends, and atomic publication under inter-process lock.
  const record = wantCi ? (() => {
    const ciEvidenceDir = mkdtempSync(join(tmpdir(), 'specbank-verify-ci-'));
    const ciRuntimeLog = join(ciEvidenceDir, 'runtime.log');
    const ciEvidenceJson = join(ciEvidenceDir, 'evidence.json');
    const ciLatestJson = join(ciEvidenceDir, 'latest.json');
    const ciHistoryJsonl = join(ciEvidenceDir, 'history.jsonl');
    try {
      const verdictTs = new Date().toISOString();
      const v8VerifiedOk = Boolean(specbankVerifyOk && v8Result.pass);
      const v8PassCount = Object.values(v8Result.perPilot).filter((x) => x.pass).length;
      const tempVerdicts = [
        formatRuntimeVerdict(
          verdictTs,
          'R-DIFF.v8-parity',
          v8VerifiedOk,
          `pilots=${v8PassCount}/3 golden=${v8Result.totalGolden} promoted=${v8Result.totalPromoted} witness=${v8Result.totalWitness} total=${v8Result.totalVectors} V8==wasmtime+0xA5+IN-immutable`,
          hashAfter,
        ),
      ];
      if (uiResult) {
        tempVerdicts.push(
          formatRuntimeVerdict(verdictTs, 'R-UI.e2e-cycle', uiResult.pass, sanitizeNote(uiResult.detail), hashAfter),
        );
      }
      appendRuntimeVerdicts(ciRuntimeLog, tempVerdicts);

      let runtimeParsed = parseRuntimeLog(readFileSync(ciRuntimeLog, 'utf8'), hashAfter);
      if (runtimeParsed.malformed > 0) {
        notes.push(`temp runtime.log has ${runtimeParsed.malformed} malformed line(s)`);
      }
      let trace = traceGraceStatic(reqParsed, graphParsed, verifParsed, runtimeParsed, { requireUiLog: wantUi });

      if (trace.parseErrors.length) notes.push(...trace.parseErrors);
      if (trace.unsupportedEvidence.length) notes.push(...trace.unsupportedEvidence);
      if (trace.duplicateIds.length) notes.push(`duplicate IDs: ${trace.duplicateIds.join(', ')}`);
      if (trace.unknownIds.length) notes.push(`unknown IDs: ${trace.unknownIds.join(', ')}`);
      if (trace.invalidOwners.length) notes.push(`invalid owners: ${trace.invalidOwners.join(', ')}`);
      if (trace.missingReverseLinks.length) notes.push(`missing reverse graph links: ${trace.missingReverseLinks.join(', ')}`);
      if (trace.missingTestSymbols.length) {
        notes.push(`missing test symbols (${trace.missingTestSymbols.length}): ${trace.missingTestSymbols.slice(0, 8).join(', ')}`);
      }

      const otherBlocking = trace.blockingNonPassing.filter((x) => x.id !== 'R-EVIDENCE.runtime-log');
      if (otherBlocking.length > 0) {
        notes.push(`blocking non-traced invariants (${otherBlocking.length}): ${otherBlocking.map((x) => `${x.id}=${x.state}`).join(', ')}`);
      }

      const ALLOWED_KILL_STAGES = new Set(['g0', 'g1', 'g2', 'g3']);
      const negTotal = evidenceObj?.negative_proofs?.length ?? 0;
      const negPass = evidenceObj?.negative_proofs?.filter((n) => n.expected === n.actual && n.state_unchanged).length ?? 0;
      const secTotal = evidenceObj?.security_tests?.length ?? 0;
      const secPass = evidenceObj?.security_tests?.filter((s) => s.pass).length ?? 0;
      let mutTotal = 0;
      let mutKilled = 0;
      if (evidenceObj?.pilots) {
        for (const p of Object.values(evidenceObj.pilots)) {
          for (const m of p.mutants || []) {
            mutTotal += 1;
            if (ALLOWED_KILL_STAGES.has(m.killed_by)) mutKilled += 1;
          }
        }
      }
      const evidenceProofsOk = negTotal >= MIN_BUILTIN_NEGATIVE_PROOFS && negPass === negTotal
        && secTotal > 0 && secPass === secTotal
        && mutTotal >= MIN_BUILTIN_MUTANTS && mutKilled === mutTotal;
      if (!evidenceProofsOk) {
        notes.push(`evidence proof counts incomplete: negative=${negPass}/${negTotal} sec=${secPass}/${secTotal} mutants=${mutKilled}/${mutTotal}`);
      }

      const graceXmlTraceOk = trace.parseErrors.length === 0
        && trace.unsupportedEvidence.length === 0
        && trace.duplicateIds.length === 0
        && trace.unknownIds.length === 0
        && trace.invalidOwners.length === 0
        && trace.missingReverseLinks.length === 0
        && trace.missingTestSymbols.length === 0
        && otherBlocking.length === 0;

      const ffiShaAfter = hashFileSha256(ffiLibPath);
      const ffiProv = verifyFfiProvenance({
        mode: 'ci',
        actualBeforeSha256: ffiShaBefore,
        actualAfterSha256: ffiShaAfter,
        builtSha256: null,
        expectedSha256: expectedFfiSha256,
        provenance: provLoad?.provenance ?? null,
        provenanceError: provLoad?.error ?? null,
        expectedTarget,
        fullSourceSha256Before: fullHashBefore,
        fullSourceSha256After: fullHashAfter,
        cliBinarySha256: binarySha256,
      });
      if (!ffiProv.ok) {
        notes.push(...ffiProv.notes);
      }

      const preLogOk = !midRunEdit
        && cargoBuildOk
        && cargoBuildFfiOk
        && ffiProv.ok
        && specbankVerifyOk
        && v8VerifiedOk
        && threeImplAllOk
        && webCheck.pass
        && evidenceProofsOk
        && (!wantUi || Boolean(uiResult?.pass))
        && runtimeParsed.malformed === 0
        && graceXmlTraceOk;

      const summaryLine = formatRuntimeVerdict(
        new Date().toISOString(),
        'R-EVIDENCE.runtime-log',
        preLogOk,
        `mode=ci verdict=${preLogOk ? 'PASS' : 'FAIL'} pilots=${PILOTS.length} negative=${negPass}/${negTotal} sec=${secPass}/${secTotal} mutants=${mutKilled}/${mutTotal} promoted=${v8Result.totalPromoted} v8=${v8Result.pass ? 'ok' : 'fail'} ffi_prov=${ffiProv.status}`,
        hashAfter,
      );
      appendRuntimeVerdicts(ciRuntimeLog, [summaryLine]);
      runtimeParsed = parseRuntimeLog(readFileSync(ciRuntimeLog, 'utf8'), hashAfter);
      trace = traceGraceStatic(reqParsed, graphParsed, verifParsed, runtimeParsed, { requireUiLog: wantUi });

      const publishGateOk = canPublishEvidence(evidenceObj, {
        hashBefore,
        hashLocked: hashAfter,
        fullHashBefore,
        fullHashLocked: fullHashAfter,
        binarySha256,
        ffiBinarySha256Before: ffiShaBefore,
        ffiBinarySha256Locked: ffiShaAfter,
        ffiProvenanceOk: ffiProv.ok,
        midRunEdit,
        wantQuick: false,
        isPartial: false,
      });
      if (!publishGateOk) {
        notes.push('evidence publication guard failed for --ci temp roundtrip');
      }

      const finalOk = preLogOk
        && publishGateOk
        && trace.blockingNonPassing.length === 0
        && trace.invCounts.total > 0
        && (trace.invCounts.mapped + trace.invCounts.verified + (wantUi ? 0 : trace.invCounts.gapOnly)) === trace.invCounts.total
        && runtimeParsed.malformed === 0;

      if (publishGateOk && evidenceObj) {
        evidenceObj.verdict = finalOk ? 'PASS' : 'FAIL';
        atomicWriteSync(ciEvidenceJson, `${JSON.stringify(evidenceObj, null, 2)}\n`);
      }

      const rec = {
        schema: 'specbank.grace.latest.v1',
        mode: 'ci',
        at: startedAt,
        codeHash: hashAfter,
        fullSourceSha256: fullHashAfter,
        builtSourceSha256: evidenceObj?.built_source_sha256 ?? null,
        binarySha256,
        ffiBinarySha256: ffiProv.actualSha256,
        ffiProvenance: {
          status: ffiProv.status,
          binding: ffiProv.binding,
          expectedSha256: ffiProv.expectedSha256,
          sourceSha256: ffiProv.sourceSha256,
          target: ffiProv.target,
        },
        codeFiles: fileCount,
        mappedTestsCount: trace.mappedTestsCount,
        ok: finalOk,
        gates: {
          cargoBuild: cargoBuildOk ? 'prebuilt' : 'fail',
          cargoBuildFfi: cargoBuildFfiOk ? 'prebuilt' : 'fail',
          ffiProvenance: ffiProv.status,
          cargoTest: 'external-ci',
          sdkPython: 'external-ci',
          sdkNode: 'external-ci',
          integrations: 'external-ci',
          graceXmlTrace: graceXmlTraceOk ? 'pass' : 'fail',
          specbankVerify: specbankVerifyOk ? 'pass' : 'fail',
          v8Parity: v8Result.pass ? 'pass' : 'fail',
          threeImplGolden: threeImplAllOk ? 'pass' : 'fail',
          webNoInnerHtml: webCheck.pass ? 'pass' : 'fail',
          uiE2e: wantUi ? (uiResult?.pass ? 'pass' : 'fail') : 'skip',
        },
        tests: {
          total: 0,
          passed: 0,
          failed: 0,
          ignored: 0,
        },
        invariants: trace.invCounts,
        runtime: {
          verdicts: runtimeParsed.verdicts.length,
          malformed: runtimeParsed.malformed,
        },
        requirements: summarizeRequirementRows(trace.reqStates),
        nonPassing: trace.nonPassing,
        failed: [],
        notes: notes.map((n) => sanitizeNote(n)),
      };

      appendHistory(rec, ciHistoryJsonl);
      atomicWriteSync(ciLatestJson, `${JSON.stringify(rec)}\n`);
      return rec;
    } finally {
      try { rmSync(ciEvidenceDir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
  })() : withEvidenceLockSync(() => {
    // Re-check code_hash and freshly built FFI library digest AFTER acquiring lock so edits or
    // native library swaps during tests or lock contention fail closed.
    const { codeHash: hashLocked, fullSha256: fullHashLocked } = computeCodeHash(ROOT);
    const midRunEditLocked = midRunEdit || hashBefore !== hashLocked || fullHashBefore !== fullHashLocked;
    if (!midRunEdit && (hashBefore !== hashLocked || fullHashBefore !== fullHashLocked)) {
      notes.push(`mid-run code edit detected while waiting for evidence lock: before=${hashBefore} locked=${hashLocked}`);
    }
    const ffiBinarySha256Locked = hashFileSha256(ffiLibPath);
    const ffiProv = verifyFfiProvenance({
      mode: 'local',
      actualBeforeSha256: ffiShaBefore,
      actualAfterSha256: ffiBinarySha256Locked,
      builtSha256: builtFfiSha256,
      expectedSha256: expectedFfiSha256,
      provenance: provLoad?.provenance ?? null,
      provenanceError: provLoad?.error ?? null,
      expectedTarget,
      fullSourceSha256Before: fullHashBefore,
      fullSourceSha256After: fullHashLocked,
      cliBinarySha256: binarySha256,
    });
    if (ffiProv.status !== 'verified') {
      notes.push(...ffiProv.notes);
    }

    const isPartialRun = wantQuick || !wantUi;
    const verdictTs = new Date().toISOString();
    const newVerdictLines = [];
    const v8VerifiedOk = Boolean(specbankVerifyOk && v8Result.pass);
    if (!midRunEditLocked && !isPartialRun) {
      const v8PassCount = Object.values(v8Result.perPilot).filter((x) => x.pass).length;
      newVerdictLines.push(
        formatRuntimeVerdict(
          verdictTs,
          'R-DIFF.v8-parity',
          v8VerifiedOk,
          `pilots=${v8PassCount}/3 golden=${v8Result.totalGolden} promoted=${v8Result.totalPromoted} witness=${v8Result.totalWitness} total=${v8Result.totalVectors} V8==wasmtime+0xA5+IN-immutable`,
          hashLocked,
        ),
      );
      if (uiResult) {
        newVerdictLines.push(
          formatRuntimeVerdict(verdictTs, 'R-UI.e2e-cycle', uiResult.pass, sanitizeNote(uiResult.detail), hashLocked),
        );
      }
      appendRuntimeVerdicts(RUNTIME_LOG, newVerdictLines);
    }

    // 11. Preliminary GRACE trace (before final R-EVIDENCE.runtime-log verdict)
    let runtimeParsed = parseRuntimeLog(existsSync(RUNTIME_LOG) ? readFileSync(RUNTIME_LOG, 'utf8') : '', hashLocked);
    if (runtimeParsed.malformed > 0) {
      notes.push(`runtime.log has ${runtimeParsed.malformed} malformed line(s)`);
    }
    let trace = traceGrace(reqParsed, graphParsed, verifParsed, allTestResults, runtimeParsed);

    if (trace.parseErrors.length) notes.push(...trace.parseErrors);
    if (trace.unsupportedEvidence.length) notes.push(...trace.unsupportedEvidence);
    if (trace.duplicateIds.length) notes.push(`duplicate IDs: ${trace.duplicateIds.join(', ')}`);
    if (trace.unknownIds.length) notes.push(`unknown IDs: ${trace.unknownIds.join(', ')}`);
    if (trace.invalidOwners.length) notes.push(`invalid owners: ${trace.invalidOwners.join(', ')}`);
    if (trace.missingReverseLinks.length) notes.push(`missing reverse graph links: ${trace.missingReverseLinks.join(', ')}`);
    if (trace.unrecorded.length) notes.push(`unrecorded tests (${trace.unrecorded.length}): ${trace.unrecorded.slice(0, 8).map((t) => `${t.file}::${t.title}`).join(', ')}`);
    if (trace.notRun.length) notes.push(`recorded tests not run (${trace.notRun.length}): ${trace.notRun.slice(0, 8).map((t) => `${t.file}::${t.title}`).join(', ')}`);
    if (trace.skippedTests.length) notes.push(`skipped tests (${trace.skippedTests.length})`);

    // Require ALL active invariants (except R-EVIDENCE.runtime-log before its own verdict) to be verified
    const otherNonVerifiedInvs = trace.nonPassing.filter((x) => x.id !== 'R-EVIDENCE.runtime-log');
    if (otherNonVerifiedInvs.length > 0) {
      notes.push(`non-verified invariants (${otherNonVerifiedInvs.length}): ${otherNonVerifiedInvs.map((x) => `${x.id}=${x.state}`).join(', ')}`);
      if (!wantUi && otherNonVerifiedInvs.some((x) => x.id === 'R-UI.e2e-cycle' && x.state === 'gap-only')) {
        notes.push(`run \`node verify.mjs --ui\` to verify R-UI.e2e-cycle (all ${trace.invCounts.total}/${trace.invCounts.total} invariants required for full PASS)`);
      }
    }

    const ALLOWED_KILL_STAGES = new Set(['g0', 'g1', 'g2', 'g3']);
    const negTotal = evidenceObj?.negative_proofs?.length ?? 0;
    const negPass = evidenceObj?.negative_proofs?.filter((n) => n.expected === n.actual && n.state_unchanged).length ?? 0;
    const secTotal = evidenceObj?.security_tests?.length ?? 0;
    const secPass = evidenceObj?.security_tests?.filter((s) => s.pass).length ?? 0;
    let mutTotal = 0;
    let mutKilled = 0;
    if (evidenceObj?.pilots) {
      for (const p of Object.values(evidenceObj.pilots)) {
        for (const m of p.mutants || []) {
          mutTotal += 1;
          if (ALLOWED_KILL_STAGES.has(m.killed_by)) mutKilled += 1;
        }
      }
    }
    const evidenceProofsOk = negTotal >= MIN_BUILTIN_NEGATIVE_PROOFS && negPass === negTotal
      && secTotal > 0 && secPass === secTotal
      && mutTotal >= MIN_BUILTIN_MUTANTS && mutKilled === mutTotal;
    if (!evidenceProofsOk) {
      notes.push(`evidence proof counts incomplete: negative=${negPass}/${negTotal} sec=${secPass}/${secTotal} mutants=${mutKilled}/${mutTotal}`);
    }

    const preLogOk = !isPartialRun
      && !midRunEditLocked
      && cargoBuildOk
      && cargoBuildFfiOk
      && ffiProv.status === 'verified'
      && cargoTestOk
      && sdkPyRes.ok
      && sdkNodeRes.ok
      && integRes.ok
      && specbankVerifyOk
      && v8VerifiedOk
      && threeImplAllOk
      && webCheck.pass
      && evidenceProofsOk
      && (!wantUi || Boolean(uiResult?.pass))
      && runtimeParsed.malformed === 0
      && trace.parseErrors.length === 0
      && trace.unsupportedEvidence.length === 0
      && trace.duplicateIds.length === 0
      && trace.unknownIds.length === 0
      && trace.invalidOwners.length === 0
      && trace.missingReverseLinks.length === 0
      && trace.unrecorded.length === 0
      && trace.notRun.length === 0
      && trace.failedTests.length === 0
      && trace.skippedTests.length === 0
      && otherNonVerifiedInvs.length === 0;

    // 12. Append final R-EVIDENCE.runtime-log verdict line (only on full unedited runs so partial runs never poison evidence)
    if (!midRunEditLocked && !isPartialRun) {
      const finalVerdict = preLogOk ? 'PASS' : 'FAIL';
      const summaryLine = formatRuntimeVerdict(
        new Date().toISOString(),
        'R-EVIDENCE.runtime-log',
        preLogOk,
        `verdict=${finalVerdict} pilots=${PILOTS.length} negative=${negPass}/${negTotal} sec=${secPass}/${secTotal} mutants=${mutKilled}/${mutTotal} promoted=${v8Result.totalPromoted} v8=${v8Result.pass ? 'ok' : 'fail'} ffi=${cargoBuildFfiOk ? 'ok' : 'fail'} ffi_prov=${ffiProv.status} sdk_py=${sdkPyRes.ok ? 'ok' : 'fail'} sdk_node=${sdkNodeRes.ok ? 'ok' : 'fail'} integ=${integRes.ok ? 'ok' : 'fail'}`,
        hashLocked,
      );
      appendRuntimeVerdicts(RUNTIME_LOG, [summaryLine]);
      runtimeParsed = parseRuntimeLog(readFileSync(RUNTIME_LOG, 'utf8'), hashLocked);
      trace = traceGrace(reqParsed, graphParsed, verifParsed, allTestResults, runtimeParsed);
    }

    const finalOk = preLogOk
      && trace.nonPassing.length === 0
      && trace.invCounts.total > 0
      && trace.invCounts.verified === trace.invCounts.total
      && runtimeParsed.malformed === 0;

    const isPartial = isPartialRun;

    // 13. Write .grace/evidence/evidence.json (and canonical UI screenshots) ONLY for schema-valid, hash-matched, unedited full runs
    if (canPublishEvidence(evidenceObj, {
      hashBefore,
      hashLocked,
      fullHashBefore,
      fullHashLocked,
      binarySha256,
      ffiBinarySha256Before: builtFfiSha256,
      ffiBinarySha256Locked,
      ffiProvenanceOk: ffiProv.status === 'verified',
      midRunEdit: midRunEditLocked,
      wantQuick,
      isPartial,
    })) {
      if (uiResult?.pass && stagedUiPngs.size > 0) {
        const uiScreensDir = join(EVIDENCE_DIR, 'ui');
        mkdirSync(uiScreensDir, { recursive: true });
        for (const [f, raw] of stagedUiPngs.entries()) {
          atomicWriteSync(join(uiScreensDir, f), raw);
        }
        for (const old of readdirSync(uiScreensDir)) {
          if (old.endsWith('.png') && !stagedUiPngs.has(old)) {
            try { unlinkSync(join(uiScreensDir, old)); } catch { /* ignore */ }
          }
        }
      }
      evidenceObj.verdict = finalOk ? 'PASS' : 'FAIL';
      atomicWriteSync(EVIDENCE_JSON, `${JSON.stringify(evidenceObj, null, 2)}\n`);
    }

    // 14. Build compact latest.json record
    const rec = {
      schema: 'specbank.grace.latest.v1',
      at: startedAt,
      codeHash: hashLocked,
      fullSourceSha256: fullHashLocked,
      builtSourceSha256: evidenceObj?.built_source_sha256 ?? null,
      binarySha256,
      ffiBinarySha256: ffiProv.actualSha256,
      ffiProvenance: {
        status: ffiProv.status,
        binding: ffiProv.binding,
        expectedSha256: ffiProv.expectedSha256,
        sourceSha256: ffiProv.sourceSha256,
        target: ffiProv.target,
      },
      codeFiles: fileCount,
      ok: finalOk,
      ...(isPartial ? { partial: true } : {}),
      gates: {
        cargoBuild: cargoBuildOk ? 'pass' : 'fail',
        cargoBuildFfi: cargoBuildFfiOk ? 'pass' : 'fail',
        ffiProvenance: ffiProv.status,
        cargoTest: cargoTestOk ? 'pass' : 'fail',
        sdkPython: sdkPyRes.ok ? 'pass' : 'fail',
        sdkNode: sdkNodeRes.ok ? 'pass' : 'fail',
        integrations: integRes.ok ? 'pass' : 'fail',
        specbankVerify: specbankVerifyOk ? 'pass' : 'fail',
        v8Parity: v8Result.pass ? 'pass' : 'fail',
        threeImplGolden: threeImplAllOk ? 'pass' : 'fail',
        webNoInnerHtml: webCheck.pass ? 'pass' : 'fail',
        uiE2e: wantUi ? (uiResult?.pass ? 'pass' : 'fail') : 'skip',
      },
      tests: {
        total: totalTestsCount,
        passed: totalTestsPassed,
        failed: totalTestsFailed,
        ignored: totalTestsIgnored,
      },
      invariants: trace.invCounts,
      runtime: {
        verdicts: runtimeParsed.verdicts.length,
        malformed: runtimeParsed.malformed,
      },
      requirements: summarizeRequirementRows(trace.reqStates),
      nonPassing: trace.nonPassing,
      failed: trace.failedTests,
      notes: notes.map((n) => sanitizeNote(n)),
    };

    if (!midRunEditLocked) {
      appendHistory(rec);
      if (!isPartial) {
        atomicWriteSync(LATEST_JSON, `${JSON.stringify(rec)}\n`);
      }
    }
    return rec;
  });

  if (wantJson) {
    process.stdout.write(`${JSON.stringify(record)}\n`);
  } else {
    printTable(record);
  }
  process.exitCode = record.ok ? 0 : 1;
}

function isMain() {
  if (!process.argv[1]) return false;
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const entryPath = realpathSync(resolve(process.argv[1]));
    return process.platform === 'win32'
      ? selfPath.toLowerCase() === entryPath.toLowerCase()
      : selfPath === entryPath;
  } catch {
    return false;
  }
}

if (isMain()) {
  main();
}
