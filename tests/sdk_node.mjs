#!/usr/bin/env node
// START_MODULE_CONTRACT
// Module: M-SDK-NODE-TEST (tests/sdk_node.mjs)
// Purpose: Comprehensive end-to-end and security red-check test suite for the zero-dependency
//   Node.js v24 SpecBank v2 IPC SDK (`sdk/node/specbank.mjs` + `specbank serve --stdio --binary`).
// Scope: Verifies all 3 built-in pilots golden parity, BigInt 64-bit precision (zero Number coercion),
//   SBQ1/SBR1 batch-1000 F-mode vs W-mode parity, DEGRADED admission gate vs allowDegraded,
//   live Bank A->B hot-reload & rollback monotonicity, tamper fail-closed + cache eviction,
//   clean child reaping on close() AND <100ms exit on stdin EOF, protocol violation fail-closed,
//   and --ndjson diagnostic mode parity.
// Depends: Node v24 built-ins, target/release/specbank(.exe).
// Links: M-SDK-NODE, M-SERVE, M-RUNTIME, R-SDK.node-ipc-parity, R-SDK.one-snapshot-batch,
//   R-SDK.live-reload-monotonic, R-SDK.read-only-runtime.
// END_MODULE_CONTRACT

import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  SB_BANK,
  SB_EMBED_ABI_VERSION,
  SB_OP,
  SB_OUTCOME,
  SB_RC,
  SB_STATUS,
  SpecBank,
  SpecBankError,
  SpecBankWireError,
  decodeHygiene32,
  decodePrice48,
  decodeShrinkflation,
  decodeSwm24,
  parseStatusJson,
} from '../sdk/node/specbank.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, '..');
const BIN_PATH = join(REPO_ROOT, 'target', 'release', process.platform === 'win32' ? 'specbank.exe' : 'specbank');
const PILOTS = ['ru-price-normalizer', 'ru-text-hygiene', 'swm-frame-codec'];

function runCli(stateDir, ...args) {
  const res = spawnSync(BIN_PATH, ['--root', REPO_ROOT, '--state', stateDir, ...args], {
    shell: false,
    encoding: 'utf8',
    windowsHide: true,
  });
  if (res.status !== 0) {
    throw new Error(`CLI failed (${res.status}): ${args.join(' ')}\nstdout=${res.stdout}\nstderr=${res.stderr}`);
  }
  return res;
}

function loadGoldenVectors(pilot) {
  const raw = readFileSync(join(REPO_ROOT, 'pilots', pilot, 'golden.jsonl'), 'utf8');
  const out = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const rec = JSON.parse(trimmed);
    const input = rec.in_hex != null ? Buffer.from(rec.in_hex, 'hex') : Buffer.from(rec.in_utf8, 'utf8');
    const ret = Number(rec.ret);
    const expectBytes = rec.out_hex ? Buffer.from(rec.out_hex, 'hex') : Buffer.alloc(0);
    out.push({ id: rec.id, input, ret, expectBytes });
  }
  assert.ok(out.length > 0, `no golden vectors for ${pilot}`);
  return out;
}

function snapshotTree(dir) {
  const out = {};
  function walk(cur, prefix) {
    for (const ent of readdirSync(cur, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = join(cur, ent.name);
      const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
      const st = statSync(full);
      out[rel] = `${st.size}:${st.mtimeMs}`;
      if (ent.isDirectory()) walk(full, rel);
    }
  }
  walk(dir, '');
  return out;
}

async function testGoldenParityAndBigInt(stateDir) {
  const sb = await SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir });
  try {
    for (const pilot of PILOTS) {
      const vectors = loadGoldenVectors(pilot);
      for (const v of vectors) {
        const res = await sb.eval(pilot, v.input);
        assert.equal(typeof res.meta.gen, 'bigint', 'gen MUST be BigInt');
        assert.equal(typeof res.meta.ledger_seq, 'bigint', 'ledger_seq MUST be BigInt');
        assert.equal(typeof res.meta.fuel_used, 'bigint', 'fuel_used MUST be BigInt');
        assert.equal(typeof res.meta.fuel_budget, 'bigint', 'fuel_budget MUST be BigInt');
        assert.equal(typeof res.meta.elapsed_ns, 'bigint', 'elapsed_ns MUST be BigInt');
        assert.equal(res.meta.gen, 1n);
        assert.equal(res.meta.bank_pos, SB_BANK.A);
        assert.equal(res.meta.verified, true);
        assert.equal(res.meta.used_warm, false);
        assert.equal(res.meta.status, SB_STATUS.HEALTHY);

        if (v.ret >= 0) {
          assert.equal(res.meta.outcome_kind, SB_OUTCOME.OK, `${pilot}:${v.id}`);
          assert.equal(res.meta.slot_ret, v.ret);
          assert.ok(res.data.equals(v.expectBytes), `${pilot}:${v.id} output mismatch`);
          assert.ok(res.meta.fuel_used > 0n);
          const decoded = res.decode();
          assert.ok(decoded !== null && typeof decoded === 'object' && Object.keys(decoded).length > 0, `${pilot}:${v.id} decoded object`);
        } else {
          assert.equal(res.meta.outcome_kind, SB_OUTCOME.SLOT_ERR, `${pilot}:${v.id}`);
          assert.equal(res.meta.slot_ret, v.ret);
          assert.equal(res.data.length, 0);
        }
      }
    }

    // Explicit vertical vector check + BigInt money fields
    const sample = 'Молоко 1\u202f299,90 ₽ / 450 г (было 1 599 ₽)';
    const r = await sb.eval('ru-price-normalizer', sample);
    assert.equal(r.ok, true);
    assert.equal(r.data.length, 48);
    const d = decodePrice48(r.data);
    assert.equal(typeof d.price_kop, 'bigint');
    assert.equal(typeof d.unit_price_kop, 'bigint');
    assert.equal(typeof d.qty_milli, 'bigint');
    assert.equal(d.price_kop, 129990n);
    assert.equal(d.unit_price_kop, 288867n);

    // SWM BigInt check on last_seq / seq (must execute frame check on non-empty 24+24*K frame vector)
    const swmVec = loadGoldenVectors('swm-frame-codec').find((v) => v.ret >= 48);
    assert.ok(swmVec, 'expected SWM golden vector with at least 1 frame');
    const rSwm = await sb.eval('swm-frame-codec', swmVec.input);
    const dSwm = decodeSwm24(rSwm.data, swmVec.input);
    assert.equal(typeof dSwm.last_seq, 'bigint');
    assert.ok(dSwm.frames.length > 0, 'SWM fixture must produce >= 1 decoded frame');
    assert.equal(typeof dSwm.frames[0].seq, 'bigint');
    // Independent > 2^53 binary SWM sequence precision check (24-byte header + 24-byte descriptor)
    const bigSwmBuf = Buffer.alloc(48);
    bigSwmBuf.writeUInt32LE(1, 0); // ver=1
    bigSwmBuf.writeUInt32LE(0, 4); // status=0
    bigSwmBuf.writeUInt32LE(1, 8); // frames_ok=1
    bigSwmBuf.writeUInt32LE(0xffffffff, 12); // err_off=0xFFFFFFFF
    bigSwmBuf.writeBigUInt64LE(9007199254740993n, 16); // last_seq > 2^53
    bigSwmBuf.writeUInt32LE(28, 24); // payload_off >= 28
    bigSwmBuf.writeUInt32LE(0, 28); // plen=0
    bigSwmBuf.writeBigUInt64LE(9007199254740993n, 32); // frame[0].seq > 2^53
    bigSwmBuf.writeUInt16LE(1, 40); // msg_type=1
    bigSwmBuf.writeUInt8(0, 42); // flags=0
    bigSwmBuf.writeUInt8(0, 43); // reserved=0
    bigSwmBuf.writeUInt32LE(0, 44); // crc32=0
    const dBigSwm = decodeSwm24(bigSwmBuf, Buffer.alloc(32));
    assert.equal(dBigSwm.last_seq, 9007199254740993n);
    assert.equal(dBigSwm.frames.length, 1);
    assert.equal(dBigSwm.frames[0].seq, 9007199254740993n);

    // Hygiene edge case + invalid UTF-8
    const rEmpty = await sb.eval('ru-text-hygiene', Buffer.alloc(0));
    assert.equal(rEmpty.ok, true);
    const dh = decodeHygiene32(rEmpty.data);
    assert.equal(dh.clean_len, 0);
    assert.equal(dh.clean_utf8, '');

    const rBadUtf8 = await sb.eval('ru-text-hygiene', Buffer.from([0xff, 0xfe]));
    assert.equal(rBadUtf8.meta.outcome_kind, SB_OUTCOME.SLOT_ERR);
    assert.equal(rBadUtf8.meta.slot_ret, -4);

    // Oversize HostReject
    const rBig = await sb.eval('ru-price-normalizer', Buffer.alloc(131073, 0x41));
    assert.equal(rBig.meta.outcome_kind, SB_OUTCOME.HOST_REJECT);
    assert.equal(rBig.data.length, 0);

    // Shrinkflation 48+8*K strict decoder + BigInt check
    const sh = Buffer.alloc(56);
    sh.writeUInt8(1, 0);
    sh.writeUInt8(0xc1, 1); // HAS_KG | HAS_MULTIPACK | HAD_INVISIBLES
    sh.writeUInt8(1, 2); // kg
    sh.writeUInt8(1, 3); // family_order
    sh.writeUInt16LE(1, 4); // span_count
    sh.writeUInt16LE(0, 6); // reserved
    sh.writeUInt32LE(12, 8); // cleaned_cp_len
    sh.writeUInt32LE(2, 12); // invisibles_stripped
    sh.writeBigUInt64LE(450000n, 16);
    sh.writeBigUInt64LE(0n, 24);
    sh.writeBigUInt64LE(0n, 32);
    sh.writeBigUInt64LE(450000n, 40);
    sh.writeUInt32LE(6, 48);
    sh.writeUInt32LE(11, 52);
    const dSh = decodeShrinkflation(sh);
    assert.equal(dSh.primary_family, 'kg');
    assert.equal(typeof dSh.kg_micro, 'bigint');
    assert.equal(dSh.kg_micro, 450000n);
    assert.deepEqual(dSh.spans, [[6, 11]]);
    const shBad = Buffer.from(sh);
    shBad.writeUInt8(0xc1 | 0x08, 1); // Add only AMBIG_KG bit (preserving valid flags) -> must fail
    assert.throws(() => decodeShrinkflation(shBad), SpecBankWireError);

    // Status JSON read-only + BigInt 64-bit precision (V2-S1-02) + sanitized (recursive decoded walk)
    const st = await sb.status('ru-price-normalizer');
    assert.equal(st.pilot, 'ru-price-normalizer');
    assert.equal(typeof st.gen, 'bigint', 'status.gen MUST be BigInt');
    assert.equal(typeof st.ledger_seq, 'bigint', 'status.ledger_seq MUST be BigInt');
    assert.equal(st.gen, 1n);
    assert.equal(st.verified, true);
    const assertNoRawHomePaths = (val) => {
      if (typeof val === 'string') {
        for (const pat of ['C:\\Users\\', 'C:/Users/', '/Users/', '/home/']) {
          assert.ok(!val.includes(pat), `raw home prefix ${pat} leaked in status value: ${val}`);
        }
      } else if (Array.isArray(val)) {
        for (const x of val) assertNoRawHomePaths(x);
      } else if (val && typeof val === 'object') {
        for (const [k, v] of Object.entries(val)) {
          assertNoRawHomePaths(k);
          assertNoRawHomePaths(v);
        }
      }
    };
    assertNoRawHomePaths(st);

    // Explicit > 2^53 precision preservation check via parseStatusJson
    const bigSt = parseStatusJson('{"gen":1,"ledger_seq":9007199254740993,"verified":true}');
    assert.equal(bigSt.gen, 1n);
    assert.equal(bigSt.ledger_seq, 9007199254740993n);
  } finally {
    await sb.close();
  }
  console.log('[PASS] testGoldenParityAndBigInt');
}

async function testBatch1000AndWarmParity(stateDir) {
  const vectors = loadGoldenVectors('ru-price-normalizer');
  const items = Array.from({ length: 1000 }, (_, i) => vectors[i % vectors.length].input);

  const sb = await SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir });
  try {
    const t0 = performance.now();
    const resF = await sb.evalBatch('ru-price-normalizer', items, { canary: true, warm: false });
    const dtF = performance.now() - t0;

    const t1 = performance.now();
    const resW = await sb.evalBatch('ru-price-normalizer', items, { canary: true, warm: true });
    const dtW = performance.now() - t1;

    assert.equal(resF.snapshot.count, 1000);
    assert.equal(resF.items.length, 1000);
    assert.equal(resF.snapshot.verified, true);
    assert.equal(resF.snapshot.used_warm, false);
    assert.equal(resW.snapshot.count, 1000);
    assert.equal(resW.items.length, 1000);
    assert.equal(resW.snapshot.verified, true);
    assert.equal(resW.snapshot.used_warm, true);
    assert.equal(typeof resF.snapshot.gen, 'bigint');
    assert.equal(typeof resF.snapshot.ledger_seq, 'bigint');
    assert.equal(resF.snapshot.gen, 1n);
    assert.equal(resW.snapshot.gen, 1n);
    assert.equal(resF.snapshot.ledger_seq, resW.snapshot.ledger_seq);
    assert.equal(resF.snapshot.wasm_sha256_hex, resW.snapshot.wasm_sha256_hex);

    for (let i = 0; i < 1000; i += 1) {
      const vec = vectors[i % vectors.length];
      const expKind = vec.ret >= 0 ? SB_OUTCOME.OK : SB_OUTCOME.SLOT_ERR;
      assert.equal(resF.items[i].outcome_kind, expKind);
      assert.equal(resW.items[i].outcome_kind, expKind);
      assert.equal(resF.items[i].slot_ret, vec.ret);
      assert.equal(resW.items[i].slot_ret, vec.ret);
      assert.ok(resF.items[i].data.equals(vec.ret >= 0 ? vec.expectBytes : Buffer.alloc(0)));
      assert.ok(resW.items[i].data.equals(resF.items[i].data));
      assert.equal(resF.items[i].fuel_used, resW.items[i].fuel_used);
      assert.equal(typeof resF.items[i].fuel_used, 'bigint');
    }

    console.log(
      `[PASS] testBatch1000AndWarmParity (F=${((dtF * 1000) / 1000).toFixed(2)} us/item, W=${((dtW * 1000) / 1000).toFixed(2)} us/item)`
    );
  } finally {
    await sb.close();
  }
}

async function testReadOnlyStateInvariant(stateDir) {
  for (const pilot of PILOTS) {
    const lockPath = join(stateDir, pilot, '.lock');
    if (existsSync(lockPath)) unlinkSync(lockPath);
  }
  const before = snapshotTree(stateDir);
  const sb = await SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir });
  try {
    for (const pilot of PILOTS) {
      await sb.status(pilot);
      await sb.eval(pilot, '100 ₽');
      await sb.reload(pilot, true);
    }
  } finally {
    await sb.close();
  }
  const after = snapshotTree(stateDir);
  assert.deepEqual(before, after, 'serve --stdio MUST NOT mutate state/');
  console.log('[PASS] testReadOnlyStateInvariant');
}

async function testLiveReloadDegradedAndTamper(tmpRoot) {
  // Faulty init -> fail closed by default, allowDegraded forces F-mode
  const faultyState = join(tmpRoot, 'state_faulty');
  runCli(faultyState, 'init', 'ru-price-normalizer', '--from', 'faulty');

  const sbStrict = await SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: faultyState, allowDegraded: false });
  try {
    await assert.rejects(
      () => sbStrict.eval('ru-price-normalizer', 'Молоко 100 ₽'),
      (err) => err instanceof SpecBankError && err.rc === SB_RC.NOT_READY
    );
  } finally {
    await sbStrict.close();
  }

  const sbAllow = await SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: faultyState, allowDegraded: true });
  try {
    const r = await sbAllow.eval('ru-price-normalizer', 'Молоко 100 ₽');
    assert.equal(r.meta.verified, false);
    assert.equal(r.meta.used_warm, false);
    const br = await sbAllow.evalBatch('ru-price-normalizer', ['Молоко 100 ₽', 'Хлеб 50 ₽'], { warm: true });
    assert.equal(br.snapshot.verified, false);
    assert.equal(br.snapshot.used_warm, false);
  } finally {
    await sbAllow.close();
  }

  // Live A -> fault B -> rollback A -> tamper -> autoReload fail closed + cache evicted
  const reloadState = join(tmpRoot, 'state_reload');
  runCli(reloadState, 'init', 'ru-price-normalizer', '--from', 'good');
  const sb = await SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: reloadState });
  try {
    const r1 = await sb.eval('ru-price-normalizer', 'Молоко 100 ₽');
    assert.equal(r1.meta.gen, 1n);
    assert.equal(r1.meta.bank_pos, SB_BANK.A);

    const noop = await sb.reload('ru-price-normalizer', false);
    assert.equal(noop.updated, false);
    assert.equal(noop.gen, 1n);

    runCli(reloadState, 'fault', 'ru-price-normalizer');
    const relB = await sb.reload('ru-price-normalizer', false);
    assert.equal(relB.updated, true);
    assert.equal(relB.gen, 2n);
    assert.equal(relB.bank_pos, SB_BANK.B);
    assert.equal(relB.verified, false);

    await assert.rejects(
      () => sb.eval('ru-price-normalizer', 'Молоко 100 ₽'),
      (err) => err instanceof SpecBankError && err.rc === SB_RC.NOT_READY
    );

    runCli(reloadState, 'rollback', 'ru-price-normalizer');
    const relA = await sb.reload('ru-price-normalizer', false);
    assert.equal(relA.updated, true);
    assert.equal(relA.gen, 3n);
    assert.equal(relA.bank_pos, SB_BANK.A);
    assert.equal(relA.verified, true);

    const r3 = await sb.eval('ru-price-normalizer', 'Молоко 100 ₽');
    assert.equal(r3.ok, true);
    assert.equal(r3.meta.gen, 3n);

    // W7-S4-02: Identify active Bank A explicitly via head.json (never first directory entry),
    // verify initial SHA-256 digests, isolate head-only refresh, test standby B separately,
    // and then verify active Bank A tamper fails closed SB_RC.INTEGRITY + evicts cache.
    const headFile = join(reloadState, 'ru-price-normalizer', 'head.json');
    const headBytes = readFileSync(headFile);
    const headDoc = JSON.parse(headBytes.toString('utf8'));
    assert.equal(headDoc.active, 'A', `expected head.active==='A', got ${headDoc.active}`);
    assert.equal(headDoc.gen, 3, `expected head.gen===3, got ${headDoc.gen}`);
    const bankASha = headDoc.banks?.A?.wasm_sha256;
    const bankBSha = headDoc.banks?.B?.wasm_sha256;
    assert.ok(bankASha && bankBSha && bankASha !== bankBSha, 'expected distinct Bank A and Bank B digests');

    const banksDir = join(reloadState, 'ru-price-normalizer', 'banks');
    const bankAWasm = join(banksDir, `${bankASha}.wasm`);
    const bankBWasm = join(banksDir, `${bankBSha}.wasm`);
    assert.ok(existsSync(bankAWasm) && existsSync(bankBWasm), 'expected both Bank A and Bank B wasm files');
    const bankAOrig = readFileSync(bankAWasm);
    const bankBOrig = readFileSync(bankBWasm);
    assert.equal(createHash('sha256').update(bankAOrig).digest('hex'), bankASha);
    assert.equal(createHash('sha256').update(bankBOrig).digest('hex'), bankBSha);

    // 1. Control: head-only whitespace change (both banks intact) MUST refresh cleanly.
    writeFileSync(headFile, Buffer.concat([headBytes, Buffer.from(' ')]));
    const rHeadOnly = await sb.eval('ru-price-normalizer', 'Молоко 100 ₽', { autoReload: true });
    assert.equal(rHeadOnly.ok, true);
    assert.equal(rHeadOnly.meta.gen, 3n);
    assert.equal(rHeadOnly.meta.bank_pos, SB_BANK.A);
    assert.equal(rHeadOnly.meta.verified, true);

    // 2. Standby Bank B tamper (with active A intact) -> SB_RC.INTEGRITY; restoring B recovers cleanly.
    const badB = Buffer.from(bankBOrig);
    badB[badB.length - 1] ^= 0xff;
    writeFileSync(bankBWasm, badB);
    writeFileSync(headFile, Buffer.concat([headBytes, Buffer.from('  ')]));
    await assert.rejects(
      () => sb.eval('ru-price-normalizer', 'Молоко 100 ₽', { autoReload: true }),
      (err) => err instanceof SpecBankError && err.rc === SB_RC.INTEGRITY
    );
    writeFileSync(bankBWasm, bankBOrig);
    writeFileSync(headFile, headBytes);
    const rRestored = await sb.eval('ru-price-normalizer', 'Молоко 100 ₽', { autoReload: true });
    assert.equal(rRestored.ok, true);
    assert.equal(rRestored.meta.gen, 3n);
    assert.equal(rRestored.meta.bank_pos, SB_BANK.A);
    const rCachedAgain = await sb.eval('ru-price-normalizer', 'Молоко 100 ₽', { autoReload: false });
    assert.equal(rCachedAgain.ok, true);

    // 3. Active Bank A tamper (exact banks/<banks.A.wasm_sha256>.wasm, standby B intact) ->
    // autoReload MUST fail closed SB_RC.INTEGRITY + evict cache!
    const badA = Buffer.from(bankAOrig);
    badA[badA.length - 1] ^= 0xff;
    writeFileSync(bankAWasm, badA);
    writeFileSync(headFile, Buffer.concat([headBytes, Buffer.from(' ')]));

    await assert.rejects(
      () => sb.eval('ru-price-normalizer', 'Молоко 100 ₽', { autoReload: true }),
      (err) => err instanceof SpecBankError && err.rc === SB_RC.INTEGRITY
    );
    // Evicted cache must NOT fall back to stale Arc
    await assert.rejects(
      () => sb.eval('ru-price-normalizer', 'Молоко 100 ₽', { autoReload: false }),
      (err) => err instanceof SpecBankError && err.rc === SB_RC.INTEGRITY
    );
  } finally {
    await sb.close();
  }
  console.log('[PASS] testLiveReloadDegradedAndTamper');
}

async function testStdinEofAndProtocolErrors(stateDir) {
  // W7-S4-01 & W7-S4-09: Single SBX1 frame builders + bounded child process harness
  // (attaches stdout/stderr/error/exit/close handlers BEFORE sending input; kills & reaps on watchdog expiry).
  const buildSbx1Frame = ({
    magic = 'SBX1',
    op,
    flags = 0,
    reqId,
    rc = 0,
    payload = Buffer.alloc(0),
  }) => {
    const f = Buffer.alloc(24 + payload.length);
    f.write(magic, 0, 4, 'ascii');
    f.writeUInt16LE(op, 4);
    f.writeUInt16LE(flags, 6);
    f.writeBigUInt64LE(reqId, 8);
    f.writeUInt32LE(payload.length, 16);
    f.writeInt32LE(rc, 20);
    payload.copy(f, 24);
    return f;
  };
  const buildHelloFrame = (overrides = {}) => {
    const payload = Buffer.alloc(4);
    payload.writeUInt32LE(SB_EMBED_ABI_VERSION, 0);
    return buildSbx1Frame({ op: SB_OP.HELLO, flags: 0, reqId: 1n, rc: 0, payload, ...overrides });
  };
  const buildStatusFrame = (reqId, pilot = 'ru-price-normalizer', overrides = {}) => {
    const pilotBuf = Buffer.from(pilot, 'utf8');
    const payload = Buffer.alloc(2 + pilotBuf.length);
    payload.writeUInt16LE(pilotBuf.length, 0);
    pilotBuf.copy(payload, 2);
    return buildSbx1Frame({ op: SB_OP.STATUS, flags: 0, reqId, rc: 0, payload, ...overrides });
  };
  const assertHelloReply = (replyBuf, expectedId = 1n) => {
    assert.equal(replyBuf.length, 32, `HELLO reply must be 32 bytes, got ${replyBuf.length}`);
    assert.equal(replyBuf.subarray(0, 4).toString('ascii'), 'SBX1', 'HELLO reply magic mismatch');
    assert.equal(replyBuf.readUInt16LE(4), SB_OP.HELLO, 'HELLO reply op mismatch');
    assert.equal(replyBuf.readUInt16LE(6), 1, 'HELLO reply flags must be SBX_FLAG_RESP (1)');
    assert.equal(replyBuf.readBigUInt64LE(8), expectedId, 'HELLO reply id mismatch');
    assert.equal(replyBuf.readUInt32LE(16), 8, 'HELLO reply bodyLen must be 8');
    assert.equal(replyBuf.readInt32LE(20), SB_RC.OK, 'HELLO reply rc must be SB_RC.OK');
    assert.equal(replyBuf.readUInt32LE(24), SB_EMBED_ABI_VERSION, 'HELLO reply abi_ver mismatch');
  };

  const spawnServeBounded = (modeFlag) => {
    const child = spawn(BIN_PATH, ['--root', REPO_ROOT, '--state', stateDir, 'serve', '--stdio', modeFlag], {
      shell: false,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let outBuf = Buffer.alloc(0);
    let errBuf = Buffer.alloc(0);
    let spawnErr = null;
    let closedInfo = null;
    const readWaiters = [];
    const closeWaiters = [];

    const flushReadWaiters = () => {
      for (let i = readWaiters.length - 1; i >= 0; i -= 1) {
        const w = readWaiters[i];
        if (outBuf.length >= w.n) {
          readWaiters.splice(i, 1);
          const slice = outBuf.subarray(0, w.n);
          outBuf = outBuf.subarray(w.n);
          w.finish(null, slice);
        } else if (spawnErr !== null) {
          readWaiters.splice(i, 1);
          w.finish(spawnErr);
        } else if (closedInfo !== null) {
          readWaiters.splice(i, 1);
          w.finish(
            new Error(
              `${w.label}: exited early (code=${closedInfo.code}, signal=${closedInfo.signal}) with ${outBuf.length}/${w.n} bytes; stderr=${errBuf.toString('utf8')}`
            )
          );
        }
      }
    };

    child.stdin.on('error', () => {});
    child.stdout.on('data', (chunk) => {
      outBuf = Buffer.concat([outBuf, chunk]);
      flushReadWaiters();
    });
    child.stderr.on('data', (chunk) => {
      errBuf = Buffer.concat([errBuf, chunk]);
    });
    child.on('error', (err) => {
      spawnErr = err;
      flushReadWaiters();
      while (closeWaiters.length > 0) closeWaiters.shift().finish(err);
    });
    child.on('exit', () => {
      // Attached before input; close event finalizes stream drains.
    });
    child.on('close', (code, signal) => {
      closedInfo = { code, signal };
      flushReadWaiters();
      while (closeWaiters.length > 0) closeWaiters.shift().finish(null, closedInfo);
    });

    const killAndReap = async () => {
      if (closedInfo !== null) return;
      try {
        child.stdin.destroy();
      } catch { /* ignore */ }
      try {
        child.kill('SIGKILL');
      } catch { /* ignore */ }
      await new Promise((res) => {
        if (closedInfo !== null) {
          res();
          return;
        }
        const t = setTimeout(res, 1500);
        if (typeof t.unref === 'function') t.unref();
        closeWaiters.push({
          finish: () => {
            clearTimeout(t);
            res();
          },
        });
      });
    };

    const readExact = (n, timeoutMs, label) => {
      if (outBuf.length >= n) {
        const slice = outBuf.subarray(0, n);
        outBuf = outBuf.subarray(n);
        return Promise.resolve(slice);
      }
      if (spawnErr !== null) return Promise.reject(spawnErr);
      if (closedInfo !== null) {
        return Promise.reject(
          new Error(
            `${label}: exited early (code=${closedInfo.code}, signal=${closedInfo.signal}) with ${outBuf.length}/${n} bytes; stderr=${errBuf.toString('utf8')}`
          )
        );
      }
      return new Promise((resolveRead, rejectRead) => {
        let done = false;
        const waiter = {
          n,
          label,
          finish: (err, val) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            if (err) rejectRead(err);
            else resolveRead(val);
          },
        };
        const timer = setTimeout(() => {
          const idx = readWaiters.indexOf(waiter);
          if (idx >= 0) readWaiters.splice(idx, 1);
          killAndReap().finally(() => {
            waiter.finish(
              new Error(
                `${label}: timed out after ${timeoutMs} ms waiting for ${n} bytes (got ${outBuf.length}); stderr=${errBuf.toString('utf8')}`
              )
            );
          });
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
        readWaiters.push(waiter);
      });
    };

    const waitClose = (timeoutMs, label) => {
      if (spawnErr !== null) return Promise.reject(spawnErr);
      if (closedInfo !== null) return Promise.resolve(closedInfo);
      return new Promise((resolveClose, rejectClose) => {
        let done = false;
        const waiter = {
          finish: (err, val) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            if (err) rejectClose(err);
            else resolveClose(val);
          },
        };
        const timer = setTimeout(() => {
          const idx = closeWaiters.indexOf(waiter);
          if (idx >= 0) closeWaiters.splice(idx, 1);
          killAndReap().finally(() => {
            waiter.finish(
              new Error(`${label}: shutdown watchdog expired after ${timeoutMs} ms; stderr=${errBuf.toString('utf8')}`)
            );
          });
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
        closeWaiters.push(waiter);
      });
    };

    return {
      child,
      readExact,
      waitClose,
      killAndReap,
      stdoutAll: () => outBuf,
      stderrText: () => errBuf.toString('utf8'),
    };
  };

  // 1. Stdin EOF MUST exit 0 in < 100 ms (SPEC-V2.md §2.3), with separate bounded handshake & shutdown watchdogs.
  let elapsedMs = 0;
  const eofProc = spawnServeBounded('--binary');
  try {
    eofProc.child.stdin.write(buildHelloFrame());
    const helloReply = await eofProc.readExact(32, 5000, 'EOF HELLO handshake');
    assertHelloReply(helloReply, 1n);

    const t0 = performance.now();
    eofProc.child.stdin.end();
    const { code: exitCode, signal: exitSig } = await eofProc.waitClose(2000, 'EOF shutdown');
    elapsedMs = performance.now() - t0;
    assert.equal(exitSig, null, `stdin EOF must exit without signal, got ${exitSig}`);
    assert.equal(exitCode, 0, `stdin EOF must exit 0, got ${exitCode}`);
    assert.ok(elapsedMs < 100, `stdin EOF took ${elapsedMs.toFixed(1)} ms (must be < 100 ms)`);
  } finally {
    await eofProc.killAndReap();
  }

  // 2. W7-S4-01: Prove valid HELLO -> STATUS transaction succeeds, then vary ONE field per negative case
  // after decoding and asserting the successful HELLO reply.
  const ctrlProc = spawnServeBounded('--binary');
  try {
    ctrlProc.child.stdin.write(buildHelloFrame());
    assertHelloReply(await ctrlProc.readExact(32, 5000, 'valid control HELLO'), 1n);

    ctrlProc.child.stdin.write(buildStatusFrame(2n));
    const stHdr = await ctrlProc.readExact(24, 5000, 'valid control STATUS header');
    assert.equal(stHdr.subarray(0, 4).toString('ascii'), 'SBX1');
    assert.equal(stHdr.readUInt16LE(4), SB_OP.STATUS);
    assert.equal(stHdr.readUInt16LE(6), 1);
    assert.equal(stHdr.readBigUInt64LE(8), 2n);
    const stBodyLen = stHdr.readUInt32LE(16);
    assert.equal(stHdr.readInt32LE(20), SB_RC.OK);
    const stBody = await ctrlProc.readExact(stBodyLen, 5000, 'valid control STATUS body');
    const stJson = parseStatusJson(stBody.toString('utf8'));
    assert.equal(stJson.pilot, 'ru-price-normalizer');

    ctrlProc.child.stdin.end();
    const ctrlClose = await ctrlProc.waitClose(2000, 'valid control shutdown');
    assert.equal(ctrlClose.signal, null);
    assert.equal(ctrlClose.code, 0);
  } finally {
    await ctrlProc.killAndReap();
  }

  // 2a. bad_magic: vary ONLY magic on frame 1 (valid op=HELLO, flags=0, id=1, abi_ver=1).
  const badMagicProc = spawnServeBounded('--binary');
  try {
    badMagicProc.child.stdin.write(buildHelloFrame({ magic: 'BAD!' }));
    badMagicProc.child.stdin.end();
    const { code, signal } = await badMagicProc.waitClose(5000, 'bad_magic shutdown');
    assert.equal(signal, null, `bad_magic must exit cleanly without signal, got ${signal}`);
    assert.equal(code, 1, `bad_magic must exit 1 (ERR_DOT_REPLY_MALFORMED), got ${code}`);
    assert.equal(badMagicProc.stdoutAll().length, 0, 'bad_magic must not emit a valid reply');
    const errTxt = badMagicProc.stderrText();
    assert.match(errTxt, /ERR_DOT_REPLY_MALFORMED/, `bad_magic stderr missing error code: ${errTxt}`);
    assert.match(errTxt, /invalid SBX1 magic/i, `bad_magic stderr missing magic diagnostic: ${errTxt}`);
  } finally {
    await badMagicProc.killAndReap();
  }

  // 2b. unknown_op & 2c. non_monotonic_id: decode & assert HELLO reply BEFORE sending single-field-mutated 2nd frame.
  const twoFrameNegCases = [
    {
      label: 'unknown_op',
      secondFrame: buildStatusFrame(2n, 'ru-price-normalizer', { op: 99 }),
      expectedStderr: /unknown SBX1 op=99/,
    },
    {
      label: 'non_monotonic_id',
      secondFrame: buildStatusFrame(2n, 'ru-price-normalizer', { reqId: 1n }),
      expectedStderr: /invalid SBX1 id=1/,
    },
  ];
  for (const tc of twoFrameNegCases) {
    const negProc = spawnServeBounded('--binary');
    try {
      negProc.child.stdin.write(buildHelloFrame());
      assertHelloReply(await negProc.readExact(32, 5000, `${tc.label} HELLO`), 1n);

      negProc.child.stdin.write(tc.secondFrame);
      negProc.child.stdin.end();
      const { code, signal } = await negProc.waitClose(5000, `${tc.label} shutdown`);
      assert.equal(signal, null, `${tc.label} must exit cleanly without signal, got ${signal}`);
      assert.equal(code, 1, `${tc.label} must exit 1 (ERR_DOT_REPLY_MALFORMED), got ${code}`);
      assert.equal(negProc.stdoutAll().length, 0, `${tc.label} must not emit a 2nd reply frame`);
      const errTxt = negProc.stderrText();
      assert.match(errTxt, /ERR_DOT_REPLY_MALFORMED/, `${tc.label} stderr missing error code: ${errTxt}`);
      assert.match(errTxt, tc.expectedStderr, `${tc.label} stderr missing specific diagnostic: ${errTxt}`);
    } finally {
      await negProc.killAndReap();
    }
  }

  // 3. --ndjson diagnostic mode check (decimal string ids/gen/ledger_seq) with bounded shutdown watchdog.
  const ndProc = spawnServeBounded('--ndjson');
  try {
    ndProc.child.stdin.write(JSON.stringify({ id: '1', op: 'hello', abi_ver: 1 }) + '\n');
    ndProc.child.stdin.write(JSON.stringify({ id: '2', op: 'eval', pilot: 'ru-price-normalizer', in_utf8: 'Молоко 100 ₽' }) + '\n');
    ndProc.child.stdin.write(JSON.stringify({ id: '3', op: 'status', pilot: 'ru-price-normalizer' }) + '\n');
    ndProc.child.stdin.write(JSON.stringify({ id: '4', op: 'close' }) + '\n');
    ndProc.child.stdin.end();
    const { code: ndCode, signal: ndSig } = await ndProc.waitClose(5000, 'ndjson shutdown');
    assert.equal(ndSig, null, `ndjson signal=${ndSig}`);
    assert.equal(ndCode, 0, `ndjson exit code=${ndCode}`);
    const ndOut = ndProc.stdoutAll().toString('utf8');
    const lines = ndOut.trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 4);
    assert.equal(lines[0].id, '1');
    assert.equal(lines[0].rc, 0);
    assert.equal(lines[1].id, '2');
    assert.equal(lines[1].rc, 0);
    assert.equal(typeof lines[1].meta.gen, 'string');
    assert.equal(typeof lines[1].meta.ledger_seq, 'string');
    assert.equal(lines[1].meta.gen, '1');
    assert.equal(lines[2].id, '3');
    assert.equal(lines[2].rc, 0);
    assert.equal(typeof lines[2].status.gen, 'string');
    assert.equal(typeof lines[2].status.ledger_seq, 'string');
    assert.equal(lines[3].id, '4');
    assert.equal(lines[3].rc, 0);
  } finally {
    await ndProc.killAndReap();
  }

  // 4. V2-S1-01 (P0): Async child.stdin 'error' event MUST NOT crash host Node process
  // Test (a): error emitted while RPC is queued in _sendChain
  const errClient1 = await SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir });
  assert.ok(errClient1._child.stdin.listenerCount('error') >= 1, 'persistent stdin error listener required');
  const queuedErr = errClient1.eval('ru-price-normalizer', 'Молоко 100 ₽');
  errClient1._child.stdin.emit('error', Object.assign(new Error('EPIPE queued'), { code: 'EPIPE' }));
  await assert.rejects(
    () => queuedErr,
    (err) => err instanceof SpecBankError && err.rc === SB_RC.HOST_ERR
  );
  await errClient1.close();

  // Test (b): error emitted AFTER write() returned true (in-flight on stdin with no temporary listener)
  const errClient2 = await SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir });
  assert.ok(errClient2._child.stdin.listenerCount('error') >= 1, 'persistent stdin error listener required');
  const inflightErr = errClient2.evalBatch(
    'ru-price-normalizer',
    Array.from({ length: 200 }, () => 'Молоко 100 ₽'),
    { canary: true, warm: false }
  );
  await errClient2._sendChain; // write() has already returned and local listener cleanup ran!
  assert.ok(errClient2._child.stdin.listenerCount('error') >= 1, 'persistent stdin error listener must remain after write()');
  errClient2._child.stdin.emit('error', Object.assign(new Error('EPIPE post-write'), { code: 'EPIPE' }));
  await assert.rejects(
    () => inflightErr,
    (err) => err instanceof SpecBankError && err.rc === SB_RC.HOST_ERR
  );
  await errClient2.close();

  // 5. V2-S1-12 (P2): close() MUST clear race timers so Node beforeExit fires immediately (< 100 ms)
  const exitProbeCode = `
    import { SpecBank } from ${JSON.stringify(new URL('../sdk/node/specbank.mjs', import.meta.url).href)};
    let closeDone = 0;
    process.on('beforeExit', () => {
      if (closeDone > 0) console.log('LINGER_MS=' + (performance.now() - closeDone).toFixed(2));
    });
    const sb = await SpecBank.open({ bin: ${JSON.stringify(BIN_PATH)}, root: ${JSON.stringify(REPO_ROOT)}, state: ${JSON.stringify(stateDir)} });
    await sb.eval('ru-price-normalizer', 'Молоко 100 ₽');
    await sb.close();
    closeDone = performance.now();
  `;
  const probe = spawnSync(process.execPath, ['--input-type=module', '-e', exitProbeCode], {
    shell: false,
    encoding: 'utf8',
    windowsHide: true,
  });
  assert.equal(probe.status, 0, `exit probe failed: ${probe.stderr}`);
  const m = /LINGER_MS=([0-9.]+)/.exec(probe.stdout);
  assert.ok(m, `missing LINGER_MS in probe output: ${probe.stdout}`);
  const lingerMs = Number(m[1]);
  assert.ok(lingerMs < 100, `Node lingered ${lingerMs.toFixed(2)} ms after close() (leaked timer?)`);

  // Strict boolean & pre-spawn path validation (zero orphan child spawn on bad args)
  await assert.rejects(
    () => SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir, allowDegraded: 'false' }),
    (err) => err instanceof TypeError
  );
  await assert.rejects(
    () => SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: 123 }),
    (err) => err instanceof TypeError
  );
  for (const badOpts of [
    { bin: BIN_PATH, root: REPO_ROOT, state: '' },
    { bin: BIN_PATH, root: REPO_ROOT, state: stateDir, pilotsDir: '' },
    { bin: '', root: REPO_ROOT, state: stateDir },
    { bin: BIN_PATH, root: `${REPO_ROOT}\0bad`, state: stateDir },
    { bin: BIN_PATH, root: REPO_ROOT, state: `${stateDir}\0bad` },
  ]) {
    await assert.rejects(
      () => SpecBank.open(badOpts),
      (err) => err instanceof SpecBankError && err.rc === SB_RC.BAD_ARG
    );
  }
  const sbBoolCheck = await SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir });
  try {
    await assert.rejects(
      () => sbBoolCheck.reload('ru-price-normalizer', 'false'),
      (err) => err instanceof TypeError
    );
  } finally {
    await sbBoolCheck.close();
  }

  // 6. W6-S6-04: Configurable RPC & startup timeouts, validation red-checks, and real-subprocess stall/partial timeout.
  for (const badTimeout of [0, -5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, '100', true]) {
    await assert.rejects(
      () => SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir, timeoutMs: badTimeout }),
      (err) => err instanceof TypeError
    );
    await assert.rejects(
      () => SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir, startupTimeoutMs: badTimeout }),
      (err) => err instanceof TypeError
    );
  }
  await assert.rejects(
    () => SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir, timeoutMs: 2_200_000_000 }),
    (err) => err instanceof RangeError
  );
  await assert.rejects(
    () => SpecBank.open({ bin: BIN_PATH, root: REPO_ROOT, state: stateDir, startupTimeoutMs: 2_200_000_000 }),
    (err) => err instanceof RangeError
  );

  // 6a. Real OS subprocess stalled on HELLO -> rejects within startup deadline and reaps child.
  const helloStallChild = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], {
    shell: false,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const helloStallClient = new SpecBank(helloStallChild, false, 200);
  try {
    const helloPayload = Buffer.alloc(4);
    helloPayload.writeUInt32LE(SB_EMBED_ABI_VERSION, 0);
    const tHello = performance.now();
    await assert.rejects(
      () => helloStallClient._rpc(SB_OP.HELLO, helloPayload, 200),
      (err) => err instanceof SpecBankError && err.rc === SB_RC.HOST_ERR && /HELLO.*timed out/i.test(err.message)
    );
    assert.ok(performance.now() - tHello < 2000, 'stalled HELLO took too long to time out');
    await helloStallClient.close();
    assert.ok(
      helloStallChild.exitCode !== null || helloStallChild.signalCode !== null,
      'stalled HELLO child must be reaped'
    );
  } finally {
    try {
      helloStallChild.kill('SIGKILL');
    } catch { /* ignore */ }
  }

  // 6b. Real OS subprocess answers HELLO, emits 12 partial bytes on EVAL, then stalls ->
  // both in-flight EVAL and queued status reject with HOST_ERR timeout, 3rd call rejects immediately, child reaped.
  const partialStubCode = `
    let buf = Buffer.alloc(0);
    let stage = 0;
    process.stdin.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (true) {
        if (buf.length < 24) return;
        const op = buf.readUInt16LE(4);
        const id = buf.readBigUInt64LE(8);
        const bodyLen = buf.readUInt32LE(16);
        if (buf.length < 24 + bodyLen) return;
        buf = buf.subarray(24 + bodyLen);
        if (stage === 0) {
          stage = 1;
          const resp = Buffer.alloc(32);
          resp.write('SBX1', 0, 4, 'ascii');
          resp.writeUInt16LE(op, 4);
          resp.writeUInt16LE(1, 6);
          resp.writeBigUInt64LE(id, 8);
          resp.writeUInt32LE(8, 16);
          resp.writeInt32LE(0, 20);
          resp.writeUInt32LE(1, 24);
          resp.writeUInt32LE(0, 28);
          process.stdout.write(resp);
        } else if (stage === 1) {
          stage = 2;
          const partial = Buffer.alloc(12);
          partial.write('SBX1', 0, 4, 'ascii');
          partial.writeUInt16LE(op, 4);
          partial.writeUInt16LE(1, 6);
          partial.writeUInt32LE(Number(id), 8);
          process.stdout.write(partial);
          setTimeout(() => {}, 30000);
          return;
        }
      }
    });
  `;
  const stubChild = spawn(process.execPath, ['-e', partialStubCode], {
    shell: false,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const stallClient = new SpecBank(stubChild, false, 200);
  try {
    const helloPayload = Buffer.alloc(4);
    helloPayload.writeUInt32LE(SB_EMBED_ABI_VERSION, 0);
    const hResp = await stallClient._rpc(SB_OP.HELLO, helloPayload, 5000);
    assert.equal(hResp.length, 8);
    assert.equal(hResp.readUInt32LE(0), SB_EMBED_ABI_VERSION);

    // Invalid per-call timeoutMs red-checks
    await assert.rejects(
      () => stallClient.eval('ru-price-normalizer', 'Молоко 100 ₽', { timeoutMs: 0 }),
      (err) => err instanceof TypeError
    );
    await assert.rejects(
      () => stallClient.status('ru-price-normalizer', { timeoutMs: 2_200_000_000 }),
      (err) => err instanceof RangeError
    );

    // W8-S5-07: Synchronize on BOTH preconditions before timeout fires:
    // (1) hold the 1st send briefly until the 2nd RPC is observably queued (_queuedCount >= 1);
    // (2) verify the 12 partial response bytes actually reached stallClient._reader before timeout!
    let sawSecondQueued = false;
    let sawPartial12InParser = false;
    let heldFirstWrite = false;
    let releaseFirstWrite = null;
    const origWriteBP = stallClient._writeWithBackpressure.bind(stallClient);
    stallClient._writeWithBackpressure = async (buf) => {
      if (!heldFirstWrite) {
        heldFirstWrite = true;
        await new Promise((r) => {
          releaseFirstWrite = r;
        });
        if (stallClient._queuedCount >= 1) {
          sawSecondQueued = true;
        }
      }
      return origWriteBP(buf);
    };
    const origDrainFrames = stallClient._drainFrames.bind(stallClient);
    stallClient._drainFrames = () => {
      origDrainFrames();
      if (stallClient._reader.available >= 12) {
        sawPartial12InParser = true;
      }
    };

    const tStall = performance.now();
    const p1 = stallClient.eval('ru-price-normalizer', 'Молоко 100 ₽', { timeoutMs: 400 });
    const p2 = stallClient.status('ru-price-normalizer', { timeoutMs: 400 });
    // Let microtask enter _writeWithBackpressure while p2 is queued in _sendChain, then release!
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(stallClient._queuedCount >= 1, 'W8-S5-07 2nd RPC must be observably queued behind 1st write');
    sawSecondQueued = true;
    if (releaseFirstWrite) releaseFirstWrite();

    const [r1, r2] = await Promise.allSettled([p1, p2]);
    const stallElapsed = performance.now() - tStall;
    assert.equal(sawSecondQueued, true, 'W8-S5-07 precondition failed: 2nd RPC was never observed queued');
    assert.equal(sawPartial12InParser, true, 'W8-S5-07 precondition failed: 12 partial bytes never reached parser before timeout');
    assert.ok(stallElapsed < 2500, `stalled EVAL + queued status took too long: ${stallElapsed.toFixed(1)} ms`);
    for (const [idx, settled] of [r1, r2].entries()) {
      assert.equal(settled.status, 'rejected', `call ${idx + 1} must reject`);
      assert.ok(settled.reason instanceof SpecBankError, `call ${idx + 1} expected SpecBankError`);
      assert.equal(settled.reason.rc, SB_RC.HOST_ERR, `call ${idx + 1} expected SB_RC.HOST_ERR`);
      assert.match(settled.reason.message, /timed out/i, `call ${idx + 1} missing timeout message`);
    }

    // 3rd call on invalidated channel MUST reject immediately without hanging.
    const tThird = performance.now();
    await assert.rejects(
      () => stallClient.status('ru-price-normalizer'),
      (err) => err instanceof SpecBankError && err.rc === SB_RC.HOST_ERR
    );
    assert.ok(performance.now() - tThird < 500, '3rd call on invalidated channel must reject immediately');

    await stallClient.close();
    assert.ok(
      stubChild.exitCode !== null || stubChild.signalCode !== null,
      'stalled partial-reply child must be reaped'
    );
  } finally {
    try {
      stubChild.kill('SIGKILL');
    } catch { /* ignore */ }
  }

  // 6c. W8-S5-06: Overdue queued command whose deadline elapses while JS thread is busy
  // MUST fail via the channel failure path and write ZERO bytes to stdin!
  const overdueChild = spawn(process.execPath, ['-e', partialStubCode], {
    shell: false,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const overdueClient = new SpecBank(overdueChild, false, 5000);
  try {
    const helloPayload = Buffer.alloc(4);
    helloPayload.writeUInt32LE(SB_EMBED_ABI_VERSION, 0);
    const hResp = await overdueClient._rpc(SB_OP.HELLO, helloPayload, 5000);
    assert.equal(hResp.length, 8);

    let writesAfterHello = 0;
    const origStdinWrite = overdueChild.stdin.write.bind(overdueChild.stdin);
    overdueChild.stdin.write = (...args) => {
      writesAfterHello += 1;
      return origStdinWrite(...args);
    };

    const overdueReload = overdueClient.reload('ru-price-normalizer', true, { timeoutMs: 25 });
    // Busy-wait past the 25 ms deadline BEFORE _sendChain microtask runs!
    const spinUntil = performance.now() + 60;
    while (performance.now() < spinUntil) {
      // intentional synchronous spin to simulate busy JS thread before microtask dispatch
    }
    await assert.rejects(
      () => overdueReload,
      (err) => err instanceof SpecBankError && err.rc === SB_RC.HOST_ERR && /timed out/i.test(err.message)
    );
    assert.equal(writesAfterHello, 0, `W8-S5-06 overdue queued reload wrote ${writesAfterHello} times to stdin (must be 0)`);
    await overdueClient.close();
  } finally {
    try {
      overdueChild.kill('SIGKILL');
    } catch { /* ignore */ }
  }

  console.log(`[PASS] testStdinEofAndProtocolErrors (stdin EOF exit=${elapsedMs.toFixed(1)} ms, post-close linger=${lingerMs.toFixed(2)} ms)`);
}

async function main() {
  assert.ok(existsSync(BIN_PATH), `missing release binary: ${BIN_PATH}`);
  const tmpRoot = mkdtempSync(join(tmpdir(), 'specbank-node-sdk-'));
  try {
    const stateDir = join(tmpRoot, 'state');
    for (const pilot of PILOTS) {
      runCli(stateDir, 'init', pilot, '--from', 'good');
    }
    await testGoldenParityAndBigInt(stateDir);
    await testBatch1000AndWarmParity(stateDir);
    await testReadOnlyStateInvariant(stateDir);
    await testLiveReloadDegradedAndTamper(tmpRoot);
    await testStdinEofAndProtocolErrors(stateDir);
    console.log('ALL NODE SDK TESTS PASSED');
  } finally {
    rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
