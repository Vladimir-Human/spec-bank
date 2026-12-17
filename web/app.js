/* SpecBank Mission Control Client (v2)
 * Strict DOM hygiene: uses createElement, textContent, replaceChildren, dataset, classList only.
 * Zero inline handlers, zero dynamic code strings, zero external requests.
 */

(function () {
  "use strict";

  const POLL_MS = 1000;
  const STATE_OVERDUE_MS = 4000;
  const STATE_POLL_TIMEOUT_MS = 10000;
  const AUX_GET_TIMEOUT_MS = 15000;
  const BUILTIN_PILOTS = [
    "ru-price-normalizer",
    "ru-text-hygiene",
    "swm-frame-codec",
  ];

  const PRESETS = {
    "ru-price-normalizer": [
      {
        label: "NBSP 1 299,90 ₽ / 450 г",
        mode: "utf8",
        value: "Молоко 1\u202F299,90 ₽ / 450 г (было 1 599 ₽)",
      },
      {
        label: "1-dec 299,5 ₽ / 250 г",
        mode: "utf8",
        value: "Кофе 299,5 ₽ / 250 г",
      },
      {
        label: "Negative -150 ₽",
        mode: "utf8",
        value: "-150,00 ₽ / 500 г",
      },
      {
        label: "Fake discount 500 vs 300",
        mode: "utf8",
        value: "Чай 500 ₽ (было 300 ₽)",
      },
      {
        label: "G-PRICE-056 Overflow",
        mode: "utf8",
        value: "0,01 ₽ / 999999999999999.99 ₽",
      },
    ],
    "ru-text-hygiene": [
      {
        label: "Homoglyph + invisibles",
        mode: "utf8",
        value: "Мoсква р\u200Bа\u2800бoта «тест» — iPhone 16 Pro",
      },
      {
        label: "Quotes & NBSP",
        mode: "utf8",
        value: "\u201CПривет\u201D\u00A0мир\u2026 — RTX 5090",
      },
      {
        label: "Bad UTF-8 (hex)",
        mode: "hex",
        value: "f09f9a",
      },
      {
        label: "ZWSP + Braille blank",
        mode: "utf8",
        value: "Пр\u200Bи\u2800в\u00ADет",
      },
    ],
    "swm-frame-codec": [
      {
        label: "Empty valid stream (prev=0)",
        mode: "hex",
        value: "0000000000000000",
      },
      {
        label: "Valid 1-frame (seq=1, 'hi')",
        mode: "hex",
        value: "000000000000000053574d31010001000100000000000000020000006869c098304d",
      },
      {
        label: "Truncated envelope (7 B)",
        mode: "hex",
        value: "01020304050607",
      },
      {
        label: "G-SWM-011 Trunc (-1B)",
        mode: "hex",
        value: "000000000000000053574d31010002000500000000000000080000007472756e632d6d65e12f3a",
      },
      {
        label: "G-SWM-012 Replay (seq==prev)",
        mode: "hex",
        value: "070000000000000053574d3101000200070000000000000009000000657175616c2d736571b164464b",
      },
      {
        label: "G-SWM-014 Bad CRC32",
        mode: "hex",
        value: "0a0000000000000053574d3101000200050000000000000004000000626f7468cbc225ef",
      },
    ],
    "ru-unit-shrinkflation": [
      {
        label: "Молоко 930 мл",
        mode: "utf8",
        value: "Молоко Домик в деревне 3.2% 930 мл",
      },
      {
        label: "Чай 25 x 2 г",
        mode: "utf8",
        value: "Чай черный 25 x 2 г",
      },
      {
        label: "False-pos 5G / 3.5 л.с.",
        mode: "utf8",
        value: "Триммер 3.5 л.с. 5G модель 8500G",
      },
    ],
  };

  const state = {
    pilot: "ru-price-normalizer",
    viewSeq: 0,
    mutationFence: 0,
    fleetReqSeq: 0,
    diffReqSeq: 0,
    inboxReqSeq: 0,
    actorFilter: "ALL",
    busy: false,
    pollInFlight: false,
    pollReqId: 0,
    pollStartedAt: 0,
    pollController: null,
    pendingRefresh: false,
    pollTick: 0,
    lastSyncAt: null,
    lastSyncAtMs: null,
    staleError: null,
    latestState: null,
    lastGenKey: null,
    lastDiffKey: null,
    lastEval: null,
    lastCursor: null,
    lastReceipt: null,
    lastStageInfo: null,
    inboxConfigured: false,
    inboxFiles: [],
    selectedInboxFile: null,
  };

  function getToken() {
    const meta = document.querySelector('meta[name="sb-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function qs(sel, root) {
    return (root || document).querySelector(sel);
  }

  function qsa(sel, root) {
    return Array.from((root || document).querySelectorAll(sel));
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function shortHash(h) {
    if (!h || typeof h !== "string") return "—";
    if (h.length <= 16) return h;
    return h.slice(0, 12) + "…" + h.slice(-6);
  }

  function formatSigned(n, suffix) {
    const num = Number(n || 0);
    const sign = num > 0 ? "+" : "";
    return sign + num + (suffix ? " " + suffix : "");
  }

  function showBanner(level, tag, message) {
    const banner = qs("#op-banner");
    const tagEl = qs("#op-banner-tag");
    const msgEl = qs("#op-banner-msg");
    if (!banner || !tagEl || !msgEl) return;
    banner.dataset.level = level;
    banner.dataset.tag = tag;
    tagEl.textContent = tag;
    msgEl.textContent = message;
    banner.classList.remove("is-hidden");
  }

  function clearStaleBanner() {
    const banner = qs("#op-banner");
    if (banner && banner.dataset.tag && banner.dataset.tag.startsWith("STALE")) {
      banner.classList.add("is-hidden");
    }
  }

  function setBusy(busy, activeBtn) {
    state.busy = busy;
    const actionButtons = [
      "btn-init",
      "btn-fault",
      "btn-attack",
      "btn-stage",
      "btn-heal",
      "btn-witness",
      "btn-rollback",
      "btn-bench",
    ];
    for (const id of actionButtons) {
      const btn = qs('[data-testid="' + id + '"]');
      if (!btn) continue;
      btn.disabled = busy;
      btn.dataset.busy = busy && btn === activeBtn ? "true" : "false";
    }
    for (const btn of qsa('[data-testid="btn-inbox-heal"]')) {
      btn.disabled = busy;
    }
  }

  async function apiGet(path, withToken, timeoutOrOpts) {
    const headers = {};
    if (withToken) {
      headers["X-SpecBank-Token"] = getToken();
    }
    let timeoutMs = 0;
    let externalCtrl = null;
    if (typeof timeoutOrOpts === "number") {
      timeoutMs = timeoutOrOpts;
    } else if (timeoutOrOpts && typeof timeoutOrOpts === "object") {
      timeoutMs = typeof timeoutOrOpts.timeoutMs === "number" ? timeoutOrOpts.timeoutMs : 0;
      externalCtrl = timeoutOrOpts.controller || null;
    }
    const useAbort =
      (timeoutMs > 0 || externalCtrl !== null) && typeof AbortController !== "undefined";
    const controller = externalCtrl || (useAbort ? new AbortController() : null);
    let timedOut = false;
    let timerId = null;
    if (controller && timeoutMs > 0) {
      timerId = setTimeout(() => {
        timedOut = true;
        try {
          controller.abort();
        } catch (_e) {
          // ignore
        }
      }, timeoutMs);
    }
    try {
      const fetchOpts = {
        method: "GET",
        mode: "same-origin",
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        headers,
      };
      if (controller) {
        fetchOpts.signal = controller.signal;
      }
      const res = await fetch(path, fetchOpts);
      let body;
      try {
        body = await res.json();
      } catch (_parseErr) {
        if (timedOut) {
          const toErr = new Error("Request timed out after " + timeoutMs + " ms");
          toErr.code = "TIMEOUT";
          throw toErr;
        }
        if (controller && controller.signal && controller.signal.aborted) {
          const abErr = new Error("Request aborted");
          abErr.code = "ABORTED";
          throw abErr;
        }
        body = {
          ok: false,
          error_code: "ERR_IO",
          detail: "Invalid JSON response (" + res.status + ")",
        };
      }
      return { status: res.status, body };
    } catch (err) {
      if (timedOut) {
        const toErr = new Error("Request timed out after " + timeoutMs + " ms");
        toErr.code = "TIMEOUT";
        throw toErr;
      }
      if (controller && controller.signal && controller.signal.aborted) {
        const abErr = new Error("Request aborted");
        abErr.code = "ABORTED";
        throw abErr;
      }
      throw err;
    } finally {
      if (timerId !== null) clearTimeout(timerId);
    }
  }

  const LONG_POST_PATHS = new Set([
    "/api/heal",
    "/api/bench",
    "/api/witness",
    "/api/attack",
    "/api/stage",
    "/api/init",
  ]);
  const POST_LONG_TIMEOUT_MS = 60_000;
  const POST_SHORT_TIMEOUT_MS = 15_000;

  async function apiPost(path, payload, timeoutMs) {
    // W10-S1-02: Bound POST mutations with an AbortController deadline so a stalled request
    // surfaces an unknown-outcome timeout and releases the global UI lock.
    const effTimeoutMs =
      typeof timeoutMs === "number" && timeoutMs > 0
        ? timeoutMs
        : LONG_POST_PATHS.has(path)
          ? POST_LONG_TIMEOUT_MS
          : POST_SHORT_TIMEOUT_MS;
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    let timedOut = false;
    let timerId = null;
    if (controller) {
      timerId = setTimeout(() => {
        timedOut = true;
        try {
          controller.abort();
        } catch (_e) {
          // ignore
        }
      }, effTimeoutMs);
    }
    try {
      const fetchOpts = {
        method: "POST",
        mode: "same-origin",
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        headers: {
          "Content-Type": "application/json",
          "X-SpecBank-Token": getToken(),
        },
        body: JSON.stringify(payload),
      };
      if (controller) fetchOpts.signal = controller.signal;
      const res = await fetch(path, fetchOpts);
      const body = await res.json().catch(() => ({
        ok: false,
        error_code: "ERR_IO",
        detail: "Invalid JSON response (" + res.status + ")",
      }));
      return { status: res.status, body };
    } catch (err) {
      if (timedOut) {
        const abErr = new Error(
          "POST " + path + " timed out after " + effTimeoutMs + "ms (server outcome unknown; refreshing state)"
        );
        abErr.code = "TIMEOUT";
        throw abErr;
      }
      throw err;
    } finally {
      if (timerId !== null) clearTimeout(timerId);
    }
  }

  function copyTextToClipboard(text, label) {
    if (!text) {
      showBanner("warn", "COPY", "Nothing available to copy for " + label + ".");
      return;
    }
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard
        .writeText(text)
        .then(() => {
          showBanner("ok", "COPIED", "Copied " + label + " to clipboard.");
        })
        .catch(() => {
          showBanner("warn", "COPY", "Clipboard write blocked by browser context.");
        });
    } else {
      showBanner("warn", "COPY", "Clipboard API unavailable in this browser context.");
    }
  }

  function renderBankCard(cardEl, bankKey, info, lastEval) {
    if (!cardEl) return;
    const rolePill = qs('[data-testid="role-pill"]', cardEl);
    const genInstalled = qs('[data-testid="gen-installed"]', cardEl);
    const originChip = qs('[data-testid="origin-chip"]', cardEl);
    const shaEl = qs('[data-testid="sha"]', cardEl);
    const crcEl = qs('[data-testid="crc32"]', cardEl);
    const bytesEl = qs('[data-testid="wasm-bytes"]', cardEl);
    const fuelGauge = qs('[data-testid="fuel-gauge"]', cardEl);
    const fuelText = qs('[data-testid="fuel-text"]', cardEl);

    if (!info) {
      cardEl.dataset.role = "empty";
      cardEl.dataset.verified = "false";
      if (rolePill) rolePill.textContent = "EMPTY";
      if (genInstalled) genInstalled.textContent = "gen —";
      if (originChip) originChip.textContent = "origin —";
      if (shaEl) {
        shaEl.textContent = "—";
        shaEl.dataset.sha256 = "";
        shaEl.title = "Not installed";
      }
      if (crcEl) crcEl.textContent = "—";
      if (bytesEl) bytesEl.textContent = "—";
      if (fuelGauge) {
        fuelGauge.max = 100;
        fuelGauge.value = 0;
      }
      if (fuelText) fuelText.textContent = "0 / 0";
      for (const pill of qsa(".gate-pill", cardEl)) {
        setGatePillStatus(pill, pill.dataset.gate || "g0", "pending");
      }
      return;
    }

    const isActive = Boolean(info.active);
    cardEl.dataset.role = isActive ? "active" : "standby";
    cardEl.dataset.verified = info.verified ? "true" : "false";

    if (rolePill) {
      rolePill.textContent = isActive
        ? info.verified
          ? "ACTIVE · VERIFIED"
          : "ACTIVE · UNVERIFIED"
        : "STANDBY";
    }
    if (genInstalled) {
      genInstalled.textContent = "gen " + (info.gen_installed ?? "—");
    }
    if (originChip) {
      originChip.textContent = String(info.origin || "init").toUpperCase();
    }
    if (shaEl) {
      const fullSha = info.sha256 || info.wasm_sha256 || "";
      shaEl.textContent = shortHash(fullSha);
      shaEl.dataset.sha256 = fullSha;
      shaEl.title = fullSha;
    }
    if (crcEl) {
      crcEl.textContent = info.crc32 || "—";
    }
    if (bytesEl) {
      const pages = info.mem_pages ?? 16;
      const bytes = info.wasm_bytes ?? 0;
      bytesEl.textContent = bytes + " B · " + pages + "p";
    }

    let fuelUsed = 0;
    let fuelBudget = 100000;
    if (
      lastEval &&
      lastEval.bank === bankKey &&
      typeof lastEval.fuel_budget === "number" &&
      lastEval.fuel_budget > 0
    ) {
      fuelUsed = Number(lastEval.fuel_used || 0);
      fuelBudget = Number(lastEval.fuel_budget);
    } else if (
      lastEval &&
      lastEval.standby &&
      lastEval.standby.bank === bankKey &&
      typeof lastEval.standby.fuel_budget === "number" &&
      lastEval.standby.fuel_budget > 0
    ) {
      fuelUsed = Number(lastEval.standby.fuel_used || 0);
      fuelBudget = Number(lastEval.standby.fuel_budget);
    } else if (
      typeof info.fuel_used === "number" &&
      typeof info.fuel_budget === "number" &&
      info.fuel_budget > 0
    ) {
      fuelUsed = info.fuel_used;
      fuelBudget = info.fuel_budget;
    }

    if (fuelGauge) {
      fuelGauge.max = Math.max(1, fuelBudget);
      fuelGauge.value = Math.min(fuelBudget, Math.max(0, fuelUsed));
    }
    if (fuelText) {
      const pct = fuelBudget > 0 ? ((fuelUsed / fuelBudget) * 100).toFixed(1) : "0.0";
      fuelText.textContent = fuelUsed + " / " + fuelBudget + " (" + pct + "%)";
    }

    const gates = info.gates || {};
    for (const g of ["g0", "g1", "g2", "g3", "g4"]) {
      const pill = qs('[data-gate="' + g + '"]', cardEl);
      if (!pill) continue;
      setGatePillStatus(pill, g, gates[g]);
    }
  }

  const GATE_LABELS = {
    g0: "G0 AUDIT",
    g1: "G1 GOLDEN",
    g2: "G2 STATE",
    g3: "G3 ORACLE",
    g4: "G4 CANARY",
  };
  const GATE_GLYPHS = {
    pass: "✓",
    fail: "✕",
    skip: "–",
    pending: "·",
  };

  function setGatePillStatus(pill, gateKey, rawStatus) {
    const raw = String(rawStatus || "pending").toLowerCase();
    const st = ["pass", "fail", "skip", "pending"].includes(raw) ? raw : "pending";
    const base = GATE_LABELS[gateKey] || String(gateKey || "").toUpperCase();
    pill.dataset.status = st;
    pill.textContent = base + " " + GATE_GLYPHS[st];
    const full = base + ": " + st.toUpperCase();
    pill.setAttribute("aria-label", full);
    pill.title = full;
  }

  function renderKvGrid(entries) {
    const grid = el("div", "kv-grid");
    for (const [k, v] of entries) {
      const item = el("div", k === "input" ? "kv-item kv-item-wide" : "kv-item");
      item.appendChild(el("span", "kv-key", k));
      item.appendChild(el("span", "kv-val", v));
      grid.appendChild(item);
    }
    return grid;
  }

  function renderDecodedBlock(frag, label, decoded, outHex) {
    if (decoded && typeof decoded === "object") {
      const decEntries = Object.entries(decoded).map(([k, v]) => [
        k,
        typeof v === "object" && v !== null ? JSON.stringify(v) : String(v),
      ]);
      if (decEntries.length > 0) {
        frag.appendChild(el("div", "tele-label", label));
        frag.appendChild(renderKvGrid(decEntries));
      }
    }
    if (outHex) {
      frag.appendChild(el("div", "tele-label", "RAW OUTPUT HEX"));
      frag.appendChild(el("pre", "code-block", outHex));
    }
  }

  function renderEvalOutput(ev) {
    const box = qs('[data-testid="eval-output"]');
    if (!box) return;
    if (!ev) {
      box.replaceChildren(
        el(
          "p",
          "empty-state",
          "Run an evaluation against the active bank to inspect decoded output, fuel usage, latency, and sample generation."
        )
      );
      return;
    }

    const frag = document.createDocumentFragment();
    const hdr = el("div", "kv-header");
    // S4-16: check API error_code first, then trap, then SlotErr, then valid numeric ret >= 0.
    let ok = false;
    let pillText = "ERR: UNKNOWN";
    if (ev.error_code) {
      pillText = "ERR: " + ev.error_code;
    } else if (ev.trap) {
      pillText = "TRAP: " + ev.trap;
    } else if (typeof ev.ret === "number" && ev.ret < 0) {
      pillText = "SLOT ERR " + ev.ret;
    } else if (ev.ok !== false && typeof ev.ret === "number" && ev.ret >= 0) {
      ok = true;
      pillText = "OK · ret=" + ev.ret;
    } else if (ev.ok === false) {
      pillText = "ERR: EVAL_FAILED";
    }
    const pill = el("span", "verdict-pill " + (ok ? "verdict-pass" : "verdict-fail"), pillText);
    hdr.appendChild(pill);
    hdr.appendChild(
      el(
        "span",
        "mono muted",
        "bank " + (ev.bank || "—") + " · gen " + (ev.gen ?? "—") + " · sample_gen " + (ev.sample_gen ?? "—")
      )
    );
    frag.appendChild(hdr);

    const summaryEntries = [
      ["ret", ev.ret ?? "—"],
      ["fuel_used", (ev.fuel_used ?? 0) + " / " + (ev.fuel_budget ?? 0)],
      ["elapsed_us", (ev.elapsed_us ?? 0) + " µs"],
      ["bank / gen", (ev.bank || "—") + " / g" + (ev.sample_gen ?? ev.gen ?? "—")],
    ];
    if (ev.input_echo !== undefined && ev.input_echo !== null) {
      summaryEntries.push(["input", String(ev.input_echo)]);
    }
    frag.appendChild(renderKvGrid(summaryEntries));

    renderDecodedBlock(frag, "DECODED OUTPUT", ev.decoded, ev.out_hex);

    if (ev.detail && !ok) {
      frag.appendChild(el("pre", "code-block", ev.detail));
    }

    // Compare A vs B standby output section (present when compare=true)
    if (Object.prototype.hasOwnProperty.call(ev, "standby")) {
      const cmp = el("div", "eval-compare-box");
      cmp.dataset.testid = "eval-compare-box";
      const cmpHdr = el("div", "kv-header");
      if (ev.standby === null) {
        cmpHdr.appendChild(el("span", "verdict-pill verdict-warn", "COMPARE: NO STANDBY BANK"));
        cmp.appendChild(cmpHdr);
      } else {
        const sb = ev.standby;
        const cmpMatch = String(ev.compare_match || (ev.outputs_differ ? "DIFFERENT" : "EQUAL"));
        let cmpLabel = "A vs B: OUTPUTS IDENTICAL";
        let cmpClass = "verdict-pass";
        if (cmpMatch === "INDETERMINATE") {
          cmpLabel = "A vs B: INDETERMINATE (TRAP/ERROR)";
          cmpClass = "verdict-fail";
        } else if (cmpMatch === "DIFFERENT" || ev.outputs_differ) {
          cmpLabel = "A vs B: OUTPUTS DIFFER";
          cmpClass = "verdict-warn";
        } else if (typeof ev.ret === "number" && ev.ret < 0) {
          cmpLabel = "A vs B: MATCHING SLOT ERR (" + ev.ret + ")";
          cmpClass = "verdict-pass";
        }
        cmpHdr.appendChild(el("span", "verdict-pill " + cmpClass, cmpLabel));
        cmpHdr.appendChild(
          el(
            "span",
            "mono muted",
            "standby bank " + (sb.bank || "—") + " · ret=" + (sb.ret ?? "—")
          )
        );
        cmp.appendChild(cmpHdr);
        const sbSummary = [
          ["standby bank", sb.bank || "—"],
          ["standby ret", sb.ret ?? (sb.trap ? "TRAP:" + sb.trap : "—")],
          ["standby fuel", (sb.fuel_used ?? 0) + " / " + (sb.fuel_budget ?? 0)],
          ["standby elapsed", (sb.elapsed_us ?? 0) + " µs"],
        ];
        cmp.appendChild(renderKvGrid(sbSummary));
        renderDecodedBlock(cmp, "STANDBY DECODED OUTPUT", sb.decoded, sb.out_hex);
      }
      frag.appendChild(cmp);
    }

    box.replaceChildren(frag);
  }

  function renderDiff(data, errDetail) {
    const body = qs('[data-testid="diff-body"]');
    const meta = qs('[data-testid="diff-summary-meta"]');
    if (!body) return;

    if (errDetail) {
      if (meta) meta.textContent = "A (left) → B (right) · error";
      body.replaceChildren(el("p", "empty-state", "Diff error: " + errDetail));
      return;
    }

    if (!data) {
      if (meta) meta.textContent = "A (left) → B (right) · expand to inspect";
      body.replaceChildren(
        el(
          "p",
          "empty-state",
          "Expand to load the read-only Bank A (left) vs Bank B (right) C99 source diff and cached public-golden fuel delta."
        )
      );
      return;
    }

    if (!data.available) {
      const reason = String(data.reason || "UNAVAILABLE");
      if (meta) meta.textContent = "A (left) → B (right) · " + reason;
      let msg = "Diff unavailable (" + reason + ").";
      if (reason === "NO_STANDBY") {
        msg = "Single bank installed (NO_STANDBY). Heal or inject a fault into standby to inspect Bank A vs Bank B diff.";
      } else if (reason === "UNINITIALIZED") {
        msg = "Pilot is not initialized yet.";
      } else if (reason === "DIFF_LIMIT") {
        msg = "Source diff exceeded safe rendering bounds (<= 2M comps / <= 2000 lines / <= 256 KiB).";
      }
      body.replaceChildren(el("p", "empty-state", msg));
      return;
    }

    const added = Number(data.lines_added || 0);
    const removed = Number(data.lines_removed || 0);
    const wasmDelta = Number(data.wasm_bytes_delta || 0);
    const fd = data.fuel_delta || null;
    if (meta) {
      let summaryTxt =
        "A → B · +" + added + " / -" + removed + " lines · wasm " + formatSigned(wasmDelta, "B");
      if (fd) {
        summaryTxt += " · golden fuel " + formatSigned(fd.delta_fuel, "");
      }
      meta.textContent = summaryTxt;
    }

    const frag = document.createDocumentFragment();
    const strip = el("div", "diff-meta-strip");
    const ba = data.bank_a || {};
    const bb = data.bank_b || {};
    strip.appendChild(
      el(
        "span",
        "meta-chip",
        "LEFT BANK A (" +
          (ba.active ? "ACTIVE" : "STANDBY") +
          "): " +
          shortHash(ba.wasm_sha256) +
          " · crc " +
          (ba.crc32 || "—") +
          " · " +
          (ba.wasm_bytes ?? 0) +
          " B"
      )
    );
    strip.appendChild(
      el(
        "span",
        "meta-chip",
        "RIGHT BANK B (" +
          (bb.active ? "ACTIVE" : "STANDBY") +
          "): " +
          shortHash(bb.wasm_sha256) +
          " · crc " +
          (bb.crc32 || "—") +
          " · " +
          (bb.wasm_bytes ?? 0) +
          " B"
      )
    );
    strip.appendChild(
      el(
        "span",
        "meta-chip",
        "WASM Δ " + formatSigned(wasmDelta, "B") + " · SRC +" + added + " / -" + removed
      )
    );
    if (fd) {
      const mmText =
        (fd.a_mismatches || fd.b_mismatches)
          ? " · mismatches A=" + (fd.a_mismatches ?? 0) + " B=" + (fd.b_mismatches ?? 0)
          : "";
      strip.appendChild(
        el(
          "span",
          "meta-chip",
          "GOLDEN FUEL A=" +
            fd.a_total_fuel +
            " → B=" +
            fd.b_total_fuel +
            " (" +
            formatSigned(fd.delta_fuel, "") +
            ") · pass " +
            fd.a_pass +
            "/" +
            fd.vectors +
            " → " +
            fd.b_pass +
            "/" +
            fd.vectors +
            mmText +
            " · cache=" +
            (data.fuel_delta_cached ? "HIT" : "MISS")
        )
      );
    } else if (data.fuel_delta_reason) {
      strip.appendChild(el("span", "meta-chip", "GOLDEN FUEL: " + data.fuel_delta_reason));
    }
    frag.appendChild(strip);

    const hunks = Array.isArray(data.hunks) ? data.hunks : [];
    if (data.eol_only) {
      frag.appendChild(
        el(
          "p",
          "empty-state",
          "Line endings / trailing newline differ only (A: " +
            (ba.eol || "LF") +
            ", final_lf=" +
            String(Boolean(ba.final_lf)) +
            "; B: " +
            (bb.eol || "LF") +
            ", final_lf=" +
            String(Boolean(bb.final_lf)) +
            ")."
        )
      );
      body.replaceChildren(frag);
      return;
    }
    if (data.identical || hunks.length === 0) {
      frag.appendChild(
        el("p", "empty-state", "Bank A (left) and Bank B (right) have identical C99 source bytes.")
      );
      body.replaceChildren(frag);
      return;
    }

    const flatRows = [];
    for (const h of hunks) {
      flatRows.push({ isHunk: true, header: h.header || "@@" });
      const lines = Array.isArray(h.lines) ? h.lines : [];
      for (const ln of lines) {
        flatRows.push({ isHunk: false, ln });
      }
    }

    const view = el("div", "diff-view");
    view.dataset.testid = "diff-lines";
    view.tabIndex = 0;
    view.setAttribute("role", "region");
    view.setAttribute("aria-label", "Bank A vs Bank B source diff");

    const PAGE_SIZE = 200;
    let rendered = 0;
    function appendRows(limit) {
      const chunk = document.createDocumentFragment();
      const target = Math.min(flatRows.length, rendered + limit);
      for (let i = rendered; i < target; i++) {
        const entry = flatRows[i];
        if (entry.isHunk) {
          const hRow = el("div", "diff-line");
          hRow.dataset.kind = "hunk";
          hRow.appendChild(el("span", "diff-ln", ""));
          hRow.appendChild(el("span", "diff-ln", ""));
          hRow.appendChild(el("span", "diff-sig", "@@"));
          hRow.appendChild(el("span", "diff-code", entry.header));
          chunk.appendChild(hRow);
        } else {
          const ln = entry.ln;
          const kind = ln.kind === "add" || ln.kind === "del" ? ln.kind : "same";
          const row = el("div", "diff-line");
          row.dataset.kind = kind;
          row.appendChild(el("span", "diff-ln", ln.old_line != null ? String(ln.old_line) : ""));
          row.appendChild(el("span", "diff-ln", ln.new_line != null ? String(ln.new_line) : ""));
          row.appendChild(
            el("span", "diff-sig", kind === "add" ? "+" : kind === "del" ? "-" : " ")
          );
          row.appendChild(el("span", "diff-code", ln.text ?? ""));
          chunk.appendChild(row);
        }
      }
      rendered = target;
      view.appendChild(chunk);
    }

    appendRows(PAGE_SIZE);
    frag.appendChild(view);

    if (rendered < flatRows.length) {
      const moreBtn = el(
        "button",
        "sb-btn sb-btn-sm",
        "Show more lines (" + (flatRows.length - rendered) + " remaining)"
      );
      moreBtn.type = "button";
      moreBtn.dataset.testid = "btn-diff-more";
      moreBtn.addEventListener("click", () => {
        appendRows(PAGE_SIZE);
        const rem = flatRows.length - rendered;
        if (rem <= 0) {
          moreBtn.remove();
        } else {
          moreBtn.textContent = "Show more lines (" + rem + " remaining)";
        }
      });
      frag.appendChild(moreBtn);
    }
    body.replaceChildren(frag);
  }

  function evalMatchesHeadGen(ev, head) {
    if (!ev || !head) return false;
    const evGen =
      ev.sample_gen !== undefined && ev.sample_gen !== null ? ev.sample_gen : ev.gen;
    return evGen !== undefined && evGen !== null && Number(evGen) === Number(head.gen);
  }

  function stageBindingMatchesHead(stageInfo, head, cards) {
    if (!stageInfo || !head) return false;
    const binding = stageInfo.incident && stageInfo.incident.binding;
    if (!binding) return false;
    const activePos = String(head.active || "");
    const activeCard = cards && activePos ? cards[activePos] : null;
    if (!activeCard) return false;
    const expectedAttempt = Number(head.attempts_used ?? 0) + 1;
    const activeSha = String(activeCard.wasm_sha256 || activeCard.sha256 || "");
    return (
      Number(binding.base_gen) === Number(head.gen) &&
      String(binding.base_bank || "") === activePos &&
      String(binding.base_wasm_sha256 || "") === activeSha &&
      Number(binding.attempt) === expectedAttempt &&
      (!binding.spec_sha256 || !head.spec_sha || String(binding.spec_sha256) === String(head.spec_sha))
    );
  }

  function diffMatchesLatestState(diffBody, latestState) {
    if (!diffBody || !latestState) return false;
    const head = latestState.head || null;
    const cards = latestState.cards || {};
    if (!latestState.initialized || !head) {
      return !diffBody.available && diffBody.reason === "UNINITIALIZED";
    }
    if (!diffBody.available && diffBody.reason === "UNINITIALIZED") {
      return false;
    }
    if (Number(diffBody.gen) !== Number(head.gen)) {
      return false;
    }
    if (diffBody.active && head.active && String(diffBody.active) !== String(head.active)) {
      return false;
    }
    const hasA = Boolean(cards.A);
    const hasB = Boolean(cards.B);
    if (diffBody.available) {
      if (!hasA || !hasB) return false;
      const shaA = String((cards.A && (cards.A.wasm_sha256 || cards.A.sha256)) || "");
      const shaB = String((cards.B && (cards.B.wasm_sha256 || cards.B.sha256)) || "");
      const dShaA = String((diffBody.bank_a && diffBody.bank_a.wasm_sha256) || "");
      const dShaB = String((diffBody.bank_b && diffBody.bank_b.wasm_sha256) || "");
      return shaA === dShaA && shaB === dShaB;
    }
    if (diffBody.reason === "NO_STANDBY") {
      return !(hasA && hasB);
    }
    return hasA && hasB;
  }

  function renderDotInboxPending(pilotSlug) {
    const statusEl = qs('[data-testid="dot-inbox-status"]');
    const listEl = qs('[data-testid="dot-inbox-list"]');
    if (statusEl) statusEl.textContent = "LOADING";
    if (listEl) {
      listEl.replaceChildren(
        el("span", "empty-state", "Loading Dot inbox for " + pilotSlug + "…")
      );
    }
  }

  function renderDotInbox(configured, files, errDetail, scanPilot, scanViewSeq) {
    const statusEl = qs('[data-testid="dot-inbox-status"]');
    const listEl = qs('[data-testid="dot-inbox-list"]');
    if (!listEl) return;

    const rowPilot = scanPilot || state.pilot;
    const rowViewSeq = typeof scanViewSeq === "number" ? scanViewSeq : state.viewSeq;
    state.inboxConfigured = Boolean(configured);
    state.inboxFiles = Array.isArray(files) ? files : [];

    // Reconcile selectedInboxFile strictly against eligible (matching, un-ingested) entries.
    if (errDetail || !configured || state.inboxFiles.length === 0) {
      state.selectedInboxFile = null;
    } else if (state.selectedInboxFile) {
      const keep = state.inboxFiles.find(
        (f) =>
          f.name === state.selectedInboxFile.name &&
          f.entry_id === state.selectedInboxFile.entry_id &&
          f.binding_matches_head &&
          !f.already_ingested
      );
      if (!keep) {
        state.selectedInboxFile = null;
      }
    }

    if (errDetail) {
      if (statusEl) statusEl.textContent = "ERROR";
      listEl.replaceChildren(el("span", "empty-state", "Dot inbox scan failed: " + errDetail));
      return;
    }

    if (!configured) {
      if (statusEl) statusEl.textContent = "UNCONFIGURED";
      listEl.replaceChildren(
        el(
          "span",
          "empty-state",
          "Unconfigured — launch `specbank ui --dot-inbox <dir>` to enable one-click closed-loop Dot reply healing."
        )
      );
      return;
    }

    if (statusEl) {
      statusEl.textContent = "CONFIGURED · " + state.inboxFiles.length + " file(s)";
    }

    if (state.inboxFiles.length === 0) {
      listEl.replaceChildren(
        el("span", "empty-state", "No matching .md reply files in Dot inbox for " + rowPilot + ".")
      );
      return;
    }

    const frag = document.createDocumentFragment();
    for (const f of state.inboxFiles) {
      const row = el("div", "inbox-row");
      row.dataset.entryId = String(f.entry_id || "");

      const info = el("div", "inbox-row-info");
      info.appendChild(el("span", "inbox-filename", f.name || "reply.md"));
      info.appendChild(el("span", "meta-chip", String(f.kind || "unknown").toUpperCase()));
      info.appendChild(
        el(
          "span",
          "muted",
          "g" + (f.base_gen ?? 0) + " · a" + (f.attempt ?? 0) + " · " + (f.bytes ?? 0) + " B · " + (f.sha256_short || "")
        )
      );
      if (f.binding_matches_head) {
        info.appendChild(el("span", "verdict-pill verdict-pass", "BINDING MATCH"));
      } else {
        info.appendChild(el("span", "verdict-pill verdict-warn", "BINDING MISMATCH"));
      }
      if (f.already_ingested) {
        info.appendChild(el("span", "meta-chip", "INGESTED"));
      }
      row.appendChild(info);

      const actions = el("div", "inbox-row-actions");
      const healBtn = el("button", "sb-btn sb-btn-sm sb-btn-emerald", "Heal from Inbox");
      healBtn.type = "button";
      healBtn.dataset.testid = "btn-inbox-heal";
      healBtn.dataset.inboxFile = String(f.name || "");
      healBtn.dataset.entryId = String(f.entry_id || "");
      healBtn.setAttribute("aria-label", "Heal from Inbox: " + String(f.name || "reply.md"));
      healBtn.disabled = state.busy;
      healBtn.addEventListener("click", () => {
        if (rowPilot !== state.pilot || rowViewSeq !== state.viewSeq) {
          return;
        }
        state.selectedInboxFile = { name: f.name, entry_id: f.entry_id };
        triggerInboxHeal(f.name, f.entry_id, rowPilot, rowViewSeq);
      });
      actions.appendChild(healBtn);
      row.appendChild(actions);

      frag.appendChild(row);
    }
    listEl.replaceChildren(frag);
  }

  function receiptIdentityKey(r) {
    if (!r || typeof r !== "object") return "";
    const b = r.binding || {};
    return [
      String(r.verdict || ""),
      String(r.stage || ""),
      String(r.check || ""),
      String(r.error_code || ""),
      String(r.failure_fingerprint || ""),
      String(r.attempt ?? ""),
      String(r.seed || ""),
      String(r.bank_active_sha256 || ""),
      String(b.base_gen ?? ""),
      String(b.candidate_src_sha256 || ""),
      String(b.candidate_wasm_sha256 || ""),
      String(r.diagnostic || ""),
    ].join("|");
  }

  function stateCursorFromData(data) {
    const head = (data && data.head) || null;
    const tail = Array.isArray(data && data.ledger_tail) ? data.ledger_tail : [];
    const tailSeq = tail.length > 0 && tail[tail.length - 1].seq != null
      ? Number(tail[tail.length - 1].seq)
      : null;
    const hasLedgerSeq = Boolean(
      (head && head.ledger_seq !== undefined && head.ledger_seq !== null) || tailSeq !== null
    );
    const rawSeq =
      head && head.ledger_seq !== undefined && head.ledger_seq !== null
        ? Number(head.ledger_seq)
        : tailSeq !== null
          ? tailSeq
          : 0;
    const rawGen = head && head.gen !== undefined && head.gen !== null ? Number(head.gen) : 0;
    const ledgerTip = head && head.ledger_tip ? String(head.ledger_tip) : "";
    return {
      hasLedgerSeq,
      ledgerSeq: Number.isFinite(rawSeq) ? rawSeq : 0,
      gen: Number.isFinite(rawGen) ? rawGen : 0,
      ledgerTip,
    };
  }

  function compareCursors(a, b) {
    if (!a || !b) return 0;
    if (a.hasLedgerSeq && b.hasLedgerSeq && a.ledgerSeq !== b.ledgerSeq) {
      return a.ledgerSeq - b.ledgerSeq;
    }
    return a.gen - b.gen;
  }

  function setLocalActionReceipt(receipt, path, body) {
    if (!receipt || typeof receipt !== "object") return;
    const prev = stateCursorFromData(state.latestState);
    const explicitSeq =
      body && body.ledger_seq !== undefined && body.ledger_seq !== null
        ? Number(body.ledger_seq)
        : null;
    const explicitGen =
      body && body.gen !== undefined && body.gen !== null ? Number(body.gen) : null;
    const minCursor = {
      hasLedgerSeq: explicitSeq !== null || prev.hasLedgerSeq,
      ledgerSeq:
        explicitSeq !== null && Number.isFinite(explicitSeq)
          ? explicitSeq
          : prev.hasLedgerSeq
            ? prev.ledgerSeq + 1
            : 0,
      gen: explicitGen !== null && Number.isFinite(explicitGen) ? explicitGen : prev.gen,
      ledgerTip: "",
    };
    state.lastStageInfo = null;
    state.lastReceipt = Object.assign(
      {
        _ts: Date.now(),
        _provisional: true,
        _serverSynced: false,
        _isAttack: path === "/api/attack",
        _isHeal: path === "/api/heal",
        _minCursor: minCursor,
        _cursor: null,
        _idKey: receiptIdentityKey(receipt),
      },
      receipt
    );
  }

  function reconcileServerReceipt(data) {
    if (!data || data.initialized === false) {
      state.lastCursor = null;
      state.lastReceipt = null;
      return;
    }
    const srvCursor = stateCursorFromData(data);
    const srvReceipt = data.last_receipt || null;
    const cur = state.lastReceipt;

    if (!srvReceipt) {
      if (!cur) return;
      if (!cur._provisional) {
        if (!cur._cursor || compareCursors(srvCursor, cur._cursor) >= 0) {
          state.lastReceipt = null;
        }
        return;
      }
      if (compareCursors(srvCursor, cur._minCursor) >= 0) {
        state.lastReceipt = null;
      }
      return;
    }

    const srvKey = receiptIdentityKey(srvReceipt);
    if (!cur) {
      state.lastReceipt = Object.assign(
        {
          _serverSynced: true,
          _provisional: false,
          _ts: 1,
          _cursor: srvCursor,
          _idKey: srvKey,
        },
        srvReceipt
      );
      return;
    }

    if (cur._provisional) {
      if (srvKey === cur._idKey) {
        // Server confirmed our local provisional receipt: preserve _ts, _isAttack, _isHeal.
        state.lastReceipt = Object.assign(
          {
            _serverSynced: true,
            _provisional: false,
            _ts: cur._ts || Date.now(),
            _isAttack: Boolean(cur._isAttack),
            _isHeal: Boolean(cur._isHeal),
            _cursor: srvCursor,
            _idKey: srvKey,
          },
          srvReceipt
        );
        return;
      }
      if (compareCursors(srvCursor, cur._minCursor) >= 0) {
        // Authoritative server cursor reached/passed local action with a different receipt (e.g. Tab B): supersede immediately.
        state.lastReceipt = Object.assign(
          {
            _serverSynced: true,
            _provisional: false,
            _ts: Date.now(),
            _cursor: srvCursor,
            _idKey: srvKey,
          },
          srvReceipt
        );
      }
      return;
    }

    // Already server-synced receipt.
    const cmp = cur._cursor ? compareCursors(srvCursor, cur._cursor) : 1;
    // W8-S5-01: Never admit an older cursor regression within the same pilot epoch, even if ledgerTip differs.
    if (cmp < 0) {
      return;
    }
    if (cur._idKey === srvKey) {
      // Identical receipt: advance cursor monotonically WITHOUT changing _ts (preserves V2-S3-17 Copy Prompt focus).
      if (!cur._cursor || cmp > 0) {
        cur._cursor = srvCursor;
      }
      return;
    }

    state.lastReceipt = Object.assign(
      {
        _serverSynced: true,
        _provisional: false,
        _ts: Date.now(),
        _cursor: srvCursor,
        _idKey: srvKey,
      },
      srvReceipt
    );
  }

  function renderReceipt(receipt, stageInfo) {
    const box = qs('[data-testid="receipt-panel"]');
    const subtitle = qs("#receipt-subtitle");
    if (!box) return;

    const showStage = Boolean(stageInfo && (!receipt || stageInfo._ts > (receipt._ts || 0)));
    let renderKey = "empty";
    if (showStage) {
      renderKey =
        "stage:" +
        String(stageInfo._ts ?? 0) +
        ":" +
        String(stageInfo.incident_id || "") +
        ":" +
        String(stageInfo.pack_rel || "") +
        ":" +
        String(Boolean(stageInfo.witness_firewall_verified)) +
        ":" +
        String(stageInfo.home_paths_rewritten ?? 0) +
        ":" +
        (Array.isArray(stageInfo.files) ? stageInfo.files.join(",") : "") +
        ":" +
        String((stageInfo.prompt_md || "").length);
    } else if (receipt) {
      renderKey =
        "receipt:" +
        String(receipt._ts ?? 0) +
        ":" +
        String(receipt._isAttack ? 1 : 0) +
        ":" +
        String(receipt._isHeal ? 1 : 0) +
        ":" +
        String(receipt._idKey || receiptIdentityKey(receipt));
    }
    if (box.dataset.renderKey === renderKey) {
      return;
    }
    box.dataset.renderKey = renderKey;

    if (showStage) {
      if (subtitle) subtitle.textContent = "STAGED PACK · " + (stageInfo.incident_id || "ready");
      const frag = document.createDocumentFragment();
      const hdr = el("div", "kv-header");
      hdr.appendChild(el("span", "verdict-pill verdict-warn", "STAGED FOR DOCTOR"));
      hdr.appendChild(
        el(
          "span",
          "mono muted",
          "witness_firewall_verified=" + String(Boolean(stageInfo.witness_firewall_verified))
        )
      );
      frag.appendChild(hdr);

      const copyBar = el("div", "stage-copy-bar");
      const btnCopyPrompt = el("button", "sb-btn sb-btn-sm sb-btn-amber", "Copy Prompt");
      btnCopyPrompt.type = "button";
      btnCopyPrompt.dataset.testid = "btn-copy-prompt";
      btnCopyPrompt.addEventListener("click", () => {
        copyTextToClipboard(stageInfo.prompt_md || "", "prompt-doctor.md");
      });
      copyBar.appendChild(btnCopyPrompt);

      const btnCopyRel = el("button", "sb-btn sb-btn-sm", "Copy Rel-Path");
      btnCopyRel.type = "button";
      btnCopyRel.dataset.testid = "btn-copy-pack-rel";
      btnCopyRel.addEventListener("click", () => {
        copyTextToClipboard(stageInfo.pack_rel || "", "pack_rel");
      });
      copyBar.appendChild(btnCopyRel);
      frag.appendChild(copyBar);

      frag.appendChild(
        renderKvGrid([
          ["incident_id", stageInfo.incident_id || "—"],
          ["witness_firewall_verified", String(Boolean(stageInfo.witness_firewall_verified))],
          ["home_paths_rewritten", String(stageInfo.home_paths_rewritten ?? 0)],
          ["pack_rel", stageInfo.pack_rel || "—"],
        ])
      );
      if (Array.isArray(stageInfo.files) && stageInfo.files.length > 0) {
        frag.appendChild(el("div", "tele-label", "STAGED FILES (ALLOWLIST)"));
        frag.appendChild(el("pre", "code-block", stageInfo.files.join("\n")));
      }
      box.replaceChildren(frag);
      return;
    }

    if (!receipt) {
      if (subtitle) subtitle.textContent = "NO RECEIPT YET";
      box.replaceChildren(
        el(
          "p",
          "empty-state",
          "Attack rejections, gate failures, witness receipts, and staged pack firewall reports appear here."
        )
      );
      return;
    }

    const verdict = String(receipt.verdict || "REJECTED").toUpperCase();
    if (subtitle) {
      subtitle.textContent =
        (receipt.stage || "—").toUpperCase() + " · " + (receipt.error_code || verdict);
    }

    const frag = document.createDocumentFragment();
    const hdr = el("div", "kv-header");
    hdr.appendChild(
      el(
        "span",
        "verdict-pill " + (verdict === "ACCEPTED" ? "verdict-pass" : "verdict-fail"),
        verdict + (receipt.error_code ? " · " + receipt.error_code : "")
      )
    );
    hdr.appendChild(
      el(
        "span",
        "mono muted",
        "stage=" + (receipt.stage || "—") + " · check=" + (receipt.check || "—")
      )
    );
    frag.appendChild(hdr);

    // Gate status strip reflecting where this candidate/attack passed or failed
    const stageStr = String(receipt.stage || "").toLowerCase();
    const gateStatus = {
      g0: "pending",
      g1: "pending",
      g2: "pending",
      g3: "pending",
      g4: "pending",
    };
    if (verdict === "ACCEPTED") {
      gateStatus.g0 = "pass";
      gateStatus.g1 = "pass";
      gateStatus.g2 = "pass";
      gateStatus.g3 = "pass";
      gateStatus.g4 = "pass";
    } else if (stageStr === "g0" || stageStr === "g0b" || stageStr === "precompile" || stageStr === "compile") {
      gateStatus.g0 = "fail";
    } else if (stageStr === "g1") {
      gateStatus.g0 = "pass";
      gateStatus.g1 = "fail";
    } else if (stageStr === "g2") {
      // S4-17: attack fixtures skip G1, whereas heal candidates (explicit _isHeal or incident_id != null) passed G1.
      const isAttack = Boolean(receipt._isAttack || (!receipt._isHeal && !receipt.incident_id));
      gateStatus.g0 = "pass";
      gateStatus.g1 = isAttack ? "skip" : "pass";
      gateStatus.g2 = "fail";
    } else if (stageStr === "g3") {
      gateStatus.g0 = "pass";
      gateStatus.g1 = "pass";
      gateStatus.g2 = "pass";
      gateStatus.g3 = "fail";
    } else if (stageStr === "g4") {
      gateStatus.g0 = "pass";
      gateStatus.g1 = "pass";
      gateStatus.g2 = "pass";
      gateStatus.g3 = "pass";
      gateStatus.g4 = "fail";
    }
    const strip = el("div", "gates-strip");
    const gateLabels = [
      ["g0", "G0 AUDIT"],
      ["g1", "G1 GOLDEN"],
      ["g2", "G2 STATE"],
      ["g3", "G3 ORACLE"],
      ["g4", "G4 CANARY"],
    ];
    for (const [gk] of gateLabels) {
      const gp = el("span", "gate-pill");
      gp.dataset.gate = gk;
      setGatePillStatus(gp, gk, gateStatus[gk]);
      strip.appendChild(gp);
    }
    frag.appendChild(strip);

    const kvs = [
      ["error_code", receipt.error_code || "NONE"],
      ["stage / check", (receipt.stage || "—") + " / " + (receipt.check || "—")],
      ["bank_active_unchanged", String(receipt.bank_active_unchanged ?? true)],
      ["bank_active_sha256", shortHash(receipt.bank_active_sha256)],
      ["attempt", (receipt.attempt ?? 0) + " (rem " + (receipt.attempts_remaining ?? 0) + ")"],
      ["fuel", (receipt.fuel_used ?? 0) + " / " + (receipt.fuel_budget ?? 0)],
    ];
    if (receipt.failure_fingerprint) {
      kvs.push(["fingerprint", shortHash(receipt.failure_fingerprint)]);
    }
    if (receipt.seed) {
      kvs.push(["seed", receipt.seed]);
    }
    frag.appendChild(renderKvGrid(kvs));

    if (receipt.diagnostic) {
      frag.appendChild(el("div", "tele-label", "DIAGNOSTIC"));
      frag.appendChild(el("pre", "code-block", receipt.diagnostic));
    }

    if (receipt.failing_input) {
      const fi = receipt.failing_input;
      frag.appendChild(
        el(
          "div",
          "tele-label",
          "FAILING INPUT" + (fi.shrunk ? " (SHRUNK)" : "")
        )
      );
      frag.appendChild(
        el(
          "pre",
          "code-block",
          "len=" +
            fi.len +
            " sha256=" +
            shortHash(fi.sha256) +
            (fi.utf8 ? "\nutf8: " + fi.utf8 : "") +
            (fi.hex ? "\nhex: " + fi.hex : "")
        )
      );
    }

    if (receipt.compiler_stderr_redacted) {
      frag.appendChild(el("div", "tele-label", "REDACTED COMPILER STDERR"));
      frag.appendChild(el("pre", "code-block", receipt.compiler_stderr_redacted));
    }

    box.replaceChildren(frag);
  }

  function renderTimeline(entries) {
    const list = qs('[data-testid="timeline-list"]');
    if (!list) return;
    const all = Array.isArray(entries) ? entries : [];
    const filtered =
      state.actorFilter === "ALL"
        ? all
        : all.filter((e) => String(e.actor || "").toUpperCase() === state.actorFilter);

    if (filtered.length === 0) {
      list.replaceChildren(
        el(
          "li",
          "empty-state",
          all.length === 0
            ? "Ledger is empty. Initialize a pilot to start the hash-chained audit trail."
            : "No ledger entries for actor filter " + state.actorFilter + "."
        )
      );
      return;
    }

    const frag = document.createDocumentFragment();
    const reversed = filtered.slice().reverse();
    for (const item of reversed) {
      const actor = String(item.actor || "HOST").toUpperCase();
      const li = el("li", "timeline-item");
      li.dataset.seq = String(item.seq ?? 0);
      li.dataset.gen = String(item.gen ?? 0);
      li.dataset.actor = actor;

      li.appendChild(el("span", "muted", "#" + (item.seq ?? 0)));
      const actorEl = el("span", "actor-tag", actor);
      actorEl.dataset.actor = actor;
      li.appendChild(actorEl);

      const mainText =
        String(item.event || "event") +
        (item.detail ? " — " + item.detail : "");
      const detailEl = el("span", "timeline-detail", mainText);
      detailEl.title = mainText;
      li.appendChild(detailEl);

      li.appendChild(
        el(
          "span",
          "timeline-meta",
          "g" + (item.gen ?? 0) + " · " + (item.active || "—")
        )
      );
      frag.appendChild(li);
    }
    list.replaceChildren(frag);
  }

  function renderBench(bench) {
    const box = qs('[data-testid="bench-panel"]');
    const subtitle = qs("#bench-subtitle");
    if (!box) return;

    if (!bench || !Array.isArray(bench.treatments) || bench.treatments.length === 0) {
      if (subtitle) subtitle.textContent = "IDLE";
      box.replaceChildren(
        el(
          "p",
          "empty-state",
          "Run ABBA Bench to verify SHA-256 output parity across Core WASM (F/W), Native Rust, Python 3.13, and Node v24 before measuring throughput and A/A noise floor."
        )
      );
      return;
    }

    if (subtitle) {
      const mode = bench.mode || "quick";
      const aaStatus = bench.aa_noise_floor && bench.aa_noise_floor.noisy ? "NOISY" : "CLEAN";
      subtitle.textContent = mode.toUpperCase() + " · A/A " + aaStatus;
    }

    const frag = document.createDocumentFragment();
    const summary = el("div", "bench-summary-row");
    summary.appendChild(
      el(
        "span",
        "verdict-pill " + (bench.sha_parity ? "verdict-pass" : "verdict-fail"),
        bench.sha_parity
          ? "SHA-256 PARITY OK · " + shortHash(bench.output_sha256)
          : "SHA-256 PARITY MISMATCH"
      )
    );
    const aaText = bench.aa_noise_floor
      ? "A/A noise floor: " +
        (bench.aa_noise_floor.noisy ? "NOISY" : "PASS") +
        " (" +
        bench.aa_noise_floor.summary +
        ")"
      : "ABBA " + (bench.superblocks || 0) + " superblocks";
    summary.appendChild(el("span", "mono muted", aaText));
    frag.appendChild(summary);

    const maxScore = Math.max(
      1e-9,
      ...bench.treatments.map((t) => Number(t.mb_per_s || t.ops_per_s || 0))
    );

    const list = el("div", "bench-list");
    for (const t of bench.treatments) {
      const row = el("div", "bench-row");
      const top = el("div", "bench-row-top");
      top.appendChild(el("span", "bench-name", t.id + " · " + t.label));

      const opsStr = Number(t.ops_per_s || 0).toFixed(1) + " ops/s";
      const mbStr = Number(t.mb_per_s || 0).toFixed(2) + " MB/s";
      // Distinguish true per-call tail latencies from external pass-mean approximations without mislabeling p95 as p99.
      const isPerCall =
        t.latency_kind === "per_call" ||
        (!t.latency_kind && (t.id === "W" || t.id === "F" || t.id === "R"));
      let latStr;
      if (isPerCall) {
        const p50Part = typeof t.p50_us === "number" ? "p50 " + t.p50_us.toFixed(1) + " µs" : "p50 n/a";
        const tailPart =
          typeof t.p99_us === "number"
            ? "p99 " + t.p99_us.toFixed(1) + " µs"
            : typeof t.p95_us === "number"
              ? "p95 " + t.p95_us.toFixed(1) + " µs"
              : "tail n/a";
        latStr = p50Part + " · " + tailPart;
      } else {
        latStr =
          typeof t.avg_op_us === "number"
            ? "avg/op " + t.avg_op_us.toFixed(1) + " µs (pass-mean)"
            : "avg/op n/a (pass-mean)";
      }
      top.appendChild(
        el("span", "bench-metrics", opsStr + " · " + mbStr + " · " + latStr)
      );
      row.appendChild(top);

      const bar = el("progress", "bench-bar");
      bar.dataset.kind = String(t.id || "W");
      bar.max = maxScore;
      bar.value = Math.max(0, Number(t.mb_per_s || t.ops_per_s || 0));
      bar.setAttribute(
        "aria-label",
        String(t.id || "W") + " " + String(t.label || "") + " throughput: " + mbStr
      );
      row.appendChild(bar);

      list.appendChild(row);
    }
    frag.appendChild(list);

    if (Array.isArray(bench.abba_pairs) && bench.abba_pairs.length > 0) {
      const pairLines = bench.abba_pairs.map(
        (p) =>
          p.pair +
          ": median_ratio=" +
          Number(p.median_ratio).toFixed(3) +
          " (95% CI [" +
          Number(p.ci_low).toFixed(3) +
          ", " +
          Number(p.ci_high).toFixed(3) +
          "])"
      );
      frag.appendChild(el("pre", "code-block", pairLines.join("\n")));
    }

    box.replaceChildren(frag);
  }

  function renderPresets() {
    const container = qs('[data-testid="preset-chips"]');
    if (!container) return;
    const list = PRESETS[state.pilot] || [];
    const frag = document.createDocumentFragment();
    for (const preset of list) {
      const btn = el("button", "preset-chip", preset.label);
      btn.type = "button";
      btn.addEventListener("click", () => {
        const inputEl = qs('[data-testid="eval-input"]');
        const modeEl = qs('[data-testid="eval-mode"]');
        if (modeEl) modeEl.value = preset.mode;
        if (inputEl) inputEl.value = preset.value;
      });
      frag.appendChild(btn);
    }
    container.replaceChildren(frag);
  }

  function abortInFlightStatePoll() {
    state.pollReqId += 1;
    const prevCtrl = state.pollController;
    state.pollController = null;
    state.pollInFlight = false;
    state.pollStartedAt = 0;
    state.pendingRefresh = false;
    if (prevCtrl) {
      try {
        prevCtrl.abort();
      } catch (_e) {
        // ignore
      }
    }
  }

  function switchPilot(slug) {
    if (state.pilot === slug) return;
    // S4-03 & V2-S3-10: bump monotonic viewSeq and synchronously clear all pilot-scoped state & DOM.
    state.viewSeq += 1;
    abortInFlightStatePoll();
    state.diffReqSeq += 1;
    state.inboxReqSeq += 1;
    state.pilot = slug;
    state.latestState = null;
    state.lastGenKey = null;
    state.lastDiffKey = null;
    state.lastEval = null;
    state.lastCursor = null;
    state.lastReceipt = null;
    state.lastStageInfo = null;
    state.inboxFiles = [];
    state.selectedInboxFile = null;
    state.lastSyncAt = null;
    state.lastSyncAtMs = null;
    state.staleError = null;
    clearStaleBanner();
    const bannerEl = qs("#op-banner");
    if (bannerEl) bannerEl.classList.add("is-hidden");
    const dotReplyEl = qs('[data-testid="heal-dot-reply"]');
    if (dotReplyEl) dotReplyEl.value = "";

    const genBadge = qs('[data-testid="gen-badge"]');
    const activeBadge = qs('[data-testid="active-badge"]');
    const statusBadge = qs('[data-testid="status-badge"]');
    const witnessBadge = qs('[data-testid="badge-witness-isolated"]');
    const specShaEl = qs("#spec-sha-readout");
    const attemptsEl = qs("#attempts-readout");
    const promotedEl = qs("#promoted-readout");
    if (genBadge) genBadge.textContent = "GEN —";
    if (activeBadge) activeBadge.textContent = "ACTIVE: —";
    if (statusBadge) {
      statusBadge.textContent = "LOADING";
      statusBadge.dataset.status = "UNINITIALIZED";
    }
    if (witnessBadge) witnessBadge.textContent = "WITNESS ISOLATED";
    if (specShaEl) specShaEl.textContent = "spec —";
    if (attemptsEl) attemptsEl.textContent = "attempts 0/3";
    if (promotedEl) promotedEl.textContent = "promoted 0";

    for (const other of qsa(".pilot-pill")) {
      const sel = other.dataset.pilot === slug;
      other.classList.toggle("is-selected", sel);
      other.setAttribute("aria-current", sel ? "true" : "false");
    }
    renderPresets();
    const inputEl = qs('[data-testid="eval-input"]');
    const modeEl = qs('[data-testid="eval-mode"]');
    const firstPreset = (PRESETS[slug] || [])[0];
    if (firstPreset && inputEl && modeEl) {
      modeEl.value = firstPreset.mode;
      inputEl.value = firstPreset.value;
    } else if (inputEl && modeEl) {
      modeEl.value = "utf8";
      inputEl.value = "";
    }
    renderBankCard(qs('[data-testid="card-bank-a"]'), "A", null, null);
    renderBankCard(qs('[data-testid="card-bank-b"]'), "B", null, null);
    renderDiff(null, null);
    renderDotInboxPending(slug);
    renderEvalOutput(null);
    renderReceipt(null, null);
    renderTimeline([]);
    renderBench(null);
    // V2-S3-06: initial auto-diff for the switched pilot is triggered by renderState once lastDiffKey is set.
    refreshState();
    refreshDotInbox();
  }

  function renderFleet(fleetData) {
    const nav = qs('[data-testid="pilot-switch"]');
    if (!nav || !fleetData || !Array.isArray(fleetData.pilots)) return;

    const seenCustom = new Set();
    let customIdx = 0;

    for (const item of fleetData.pilots) {
      const slug = String(item.pilot || "");
      if (!slug) continue;
      const isCustom = item.kind === "custom" || !BUILTIN_PILOTS.includes(slug);
      const escapedSlug =
        typeof CSS !== "undefined" && typeof CSS.escape === "function"
          ? CSS.escape(slug)
          : slug.replace(/["\\]/g, "\\$&");
      let pill = qs('[data-testid="pilot-' + escapedSlug + '"]', nav);
      if (isCustom) {
        customIdx += 1;
        seenCustom.add(slug);
        if (!pill) {
          pill = el("button", "pilot-pill pilot-pill-custom");
          pill.type = "button";
          pill.dataset.testid = "pilot-" + slug;
          pill.dataset.pilot = slug;

          const dot = el("span", "fleet-dot");
          dot.dataset.status = "UNINITIALIZED";
          dot.setAttribute("aria-hidden", "true");
          pill.appendChild(dot);

          pill.appendChild(el("span", "pill-code", "C" + customIdx));
          pill.appendChild(el("span", "pill-name", slug));

          const tele = el("span", "pill-tele", "g0");
          tele.dataset.testid = "fleet-tele-" + slug;
          pill.appendChild(tele);

          pill.addEventListener("click", () => switchPilot(slug));
          nav.appendChild(pill);
        }
      }
      if (!pill) continue;
      const isSelected = state.pilot === slug;
      pill.classList.toggle("is-selected", isSelected);
      pill.setAttribute("aria-current", isSelected ? "true" : "false");

      const dot = qs(".fleet-dot", pill);
      const tele = qs(".pill-tele", pill);
      const st = String(item.status || "UNINITIALIZED");
      if (dot) dot.dataset.status = st;
      let teleText = "g0";
      if (item.initialized && item.active) {
        teleText = "g" + (item.gen ?? 0) + "·" + item.active;
      } else if (item.recovery_required || st === "RECOVERY_REQUIRED") {
        teleText = "RECOV";
      } else if (st === "TAMPERED") {
        teleText = "TAMPER";
      } else if (st === "ERROR") {
        teleText = "ERR";
      }
      if (tele) {
        tele.textContent = teleText;
      }
      pill.setAttribute("aria-label", slug + " · " + st + " · " + teleText);
    }

    for (const oldCustom of qsa(".pilot-pill-custom", nav)) {
      if (!seenCustom.has(oldCustom.dataset.pilot || "")) {
        oldCustom.remove();
      }
    }
  }

  function renderState(data) {
    // W8-S5-01 / W10-S1-01: Reject cursor regressions within the same pilot epoch BEFORE mutating
    // state or DOM, returning false so callers do NOT advance lastSyncAt or clear STALE.
    if (data && data.initialized !== false) {
      const nextCursor = stateCursorFromData(data);
      if (state.lastCursor && compareCursors(nextCursor, state.lastCursor) < 0) {
        return false;
      }
      state.lastCursor = nextCursor;
    } else {
      state.lastCursor = null;
    }
    state.latestState = data;

    const genBadge = qs('[data-testid="gen-badge"]');
    const activeBadge = qs('[data-testid="active-badge"]');
    const statusBadge = qs('[data-testid="status-badge"]');
    const witnessBadge = qs('[data-testid="badge-witness-isolated"]');
    const cspBadge = qs('[data-testid="badge-csp"]');
    const specShaEl = qs("#spec-sha-readout");
    const attemptsEl = qs("#attempts-readout");
    const promotedEl = qs("#promoted-readout");

    const head = data.head || null;
    const statusText = String(data.status || (head ? head.status : "UNINITIALIZED"));

    if (genBadge) genBadge.textContent = "GEN " + (head ? head.gen : 0);
    if (activeBadge) activeBadge.textContent = "ACTIVE: " + (head ? head.active : "—");
    if (statusBadge) {
      statusBadge.textContent = statusText;
      statusBadge.dataset.status = statusText;
    }
    if (witnessBadge && head && head.hidden_commit) {
      witnessBadge.textContent = "WITNESS ISOLATED · " + head.hidden_commit.slice(0, 8);
    } else if (witnessBadge) {
      witnessBadge.textContent = "WITNESS ISOLATED";
    }
    if (cspBadge && data.ui) {
      cspBadge.textContent =
        "CSP " + String(data.ui.csp || "strict").toUpperCase() + " · " + (data.ui.host || "127.0.0.1");
    }
    if (specShaEl) {
      specShaEl.textContent = "spec " + shortHash(head && head.spec_sha);
    }
    if (attemptsEl) {
      attemptsEl.textContent = "attempts " + (head ? head.attempts_used : 0) + "/3";
    }
    if (promotedEl) {
      promotedEl.textContent = "promoted " + (head ? head.promoted_count : 0);
    }

    const cards = data.cards || {};
    const genKey = state.pilot + ":" + (head ? head.gen : 0) + ":" + (head ? head.active : "");
    if (state.lastGenKey !== null && state.lastGenKey !== genKey) {
      state.lastEval = null;
    }
    state.lastGenKey = genKey;
    const effectiveEval = state.lastEval || data.last_eval || null;
    // V2-S3-07: fuel gauges accept ONLY measurements from the current head generation.
    const cardEval = evalMatchesHeadGen(effectiveEval, head) ? effectiveEval : null;
    renderBankCard(qs('[data-testid="card-bank-a"]'), "A", cards.A || null, cardEval);
    renderBankCard(qs('[data-testid="card-bank-b"]'), "B", cards.B || null, cardEval);

    // V2-S3-08: drop staged pack copy bar whenever head binding diverges (e.g. rollback/fault/heal).
    if (state.lastStageInfo && !stageBindingMatchesHead(state.lastStageInfo, head, cards)) {
      state.lastStageInfo = null;
    }

    reconcileServerReceipt(data);
    renderReceipt(state.lastReceipt, state.lastStageInfo);
    renderTimeline(data.ledger_tail || []);
    renderBench(data.last_bench || null);

    if (state.lastEval) {
      renderEvalOutput(state.lastEval);
    } else if (data.last_eval) {
      renderEvalOutput(data.last_eval);
    } else {
      renderEvalOutput(null);
    }

    // V2-S3-06: keep diff panel synced with gen / bank changes (including initial load after pilot switch).
    const diffKey =
      state.pilot +
      ":" +
      (head ? head.gen : 0) +
      ":" +
      (cards.A ? cards.A.wasm_sha256 : "") +
      ":" +
      (cards.B ? cards.B.wasm_sha256 : "");
    const diffPanel = qs('[data-testid="diff-panel"]');
    if (state.lastDiffKey !== diffKey) {
      state.diffReqSeq += 1;
      state.lastDiffKey = diffKey;
      renderDiff(null, null);
      if (diffPanel && diffPanel.open) {
        refreshDiff();
      }
    }
    return true;
  }

  function markPollStale(code, detail) {
    state.staleError = { code, detail };
    const statusBadge = qs('[data-testid="status-badge"]');
    if (statusBadge) {
      statusBadge.textContent = "STALE · " + code;
      statusBadge.dataset.status = "STALE";
    }
    const syncNote = state.lastSyncAt
      ? " (last sync " + state.lastSyncAt + ")"
      : " (never synced)";
    showBanner("error", "STALE · " + code, "Stale state — " + detail + syncNote);
  }

  async function refreshFleet() {
    state.fleetReqSeq += 1;
    const reqSeq = state.fleetReqSeq;
    const reqFence = state.mutationFence;
    try {
      const { body } = await apiGet("/api/fleet", false, STATE_POLL_TIMEOUT_MS);
      if (reqSeq !== state.fleetReqSeq || reqFence !== state.mutationFence) {
        return;
      }
      if (body && body.ok) {
        renderFleet(body);
      }
    } catch (_err) {
      // Fleet telemetry is supplementary; primary poll handles STALE signaling.
    }
  }

  async function refreshDiff() {
    const reqPilot = state.pilot;
    const reqViewSeq = state.viewSeq;
    state.diffReqSeq += 1;
    const reqDiffSeq = state.diffReqSeq;
    try {
      const { status, body } = await apiGet(
        "/api/diff?pilot=" + encodeURIComponent(reqPilot),
        true,
        AUX_GET_TIMEOUT_MS
      );
      if (
        reqPilot !== state.pilot ||
        reqViewSeq !== state.viewSeq ||
        reqDiffSeq !== state.diffReqSeq
      ) {
        return;
      }
      if (body && body.ok) {
        if (!state.latestState || !diffMatchesLatestState(body, state.latestState)) {
          state.lastDiffKey = null;
          renderDiff(null, null);
          if (!state.pollInFlight) {
            refreshState();
          }
          return;
        }
        renderDiff(body, null);
      } else {
        const msg =
          ((body && body.error_code) || "HTTP_" + status) +
          ": " +
          ((body && body.detail) || "Failed to load diff");
        renderDiff(null, msg);
      }
    } catch (err) {
      if (
        reqPilot === state.pilot &&
        reqViewSeq === state.viewSeq &&
        reqDiffSeq === state.diffReqSeq
      ) {
        renderDiff(null, String(err && err.message ? err.message : err));
      }
    }
  }

  async function refreshDotInbox() {
    const reqPilot = state.pilot;
    const reqViewSeq = state.viewSeq;
    state.inboxReqSeq += 1;
    const reqInboxSeq = state.inboxReqSeq;
    try {
      const { status, body } = await apiGet(
        "/api/dot-inbox?pilot=" + encodeURIComponent(reqPilot),
        true,
        AUX_GET_TIMEOUT_MS
      );
      if (
        reqPilot !== state.pilot ||
        reqViewSeq !== state.viewSeq ||
        reqInboxSeq !== state.inboxReqSeq
      ) {
        return;
      }
      if (body && body.ok) {
        renderDotInbox(body.configured, body.files, null, reqPilot, reqViewSeq);
      } else {
        renderDotInbox(
          false,
          [],
          ((body && body.error_code) || "HTTP_" + status) +
            ": " +
            ((body && body.detail) || "Inbox query failed"),
          reqPilot,
          reqViewSeq
        );
      }
    } catch (err) {
      if (
        reqPilot === state.pilot &&
        reqViewSeq === state.viewSeq &&
        reqInboxSeq === state.inboxReqSeq
      ) {
        renderDotInbox(false, [], String(err && err.message ? err.message : err), reqPilot, reqViewSeq);
      }
    }
  }

  async function refreshState() {
    if (state.pollInFlight) {
      const ageMs = state.pollStartedAt > 0 ? Date.now() - state.pollStartedAt : 0;
      if (ageMs >= STATE_POLL_TIMEOUT_MS) {
        // W6-S6-02: Overdue watchdog — abort stalled read, mark STALE, release lock, and retry now.
        abortInFlightStatePoll();
        markPollStale(
          "TIMEOUT",
          "State poll exceeded " + Math.round(STATE_POLL_TIMEOUT_MS / 1000) + "s deadline"
        );
      } else {
        if (ageMs >= STATE_OVERDUE_MS && !state.staleError) {
          markPollStale(
            "STALLED",
            "State poll unresponsive for " + (ageMs / 1000).toFixed(1) + "s"
          );
        }
        state.pendingRefresh = true;
        return;
      }
    }
    state.pollInFlight = true;
    state.pollReqId += 1;
    const myPollId = state.pollReqId;
    state.pollStartedAt = Date.now();
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    state.pollController = controller;
    const reqPilot = state.pilot;
    const reqSeq = state.viewSeq;
    const reqFence = state.mutationFence;
    try {
      const { status, body } = await apiGet(
        "/api/state?pilot=" + encodeURIComponent(reqPilot),
        false,
        { timeoutMs: STATE_POLL_TIMEOUT_MS, controller }
      );
      // S4-03 & W6-S6-02: discard stale or superseded response.
      if (
        myPollId !== state.pollReqId ||
        reqPilot !== state.pilot ||
        reqSeq !== state.viewSeq ||
        reqFence !== state.mutationFence
      ) {
        return;
      }
      if (body && body.ok) {
        // W10-S1-01: Advance lastSyncAt and clear STALE ONLY when renderState accepts the snapshot.
        const accepted = renderState(body);
        if (accepted) {
          const now = Date.now();
          state.lastSyncAt = new Date(now).toISOString();
          state.lastSyncAtMs = now;
          state.staleError = null;
          clearStaleBanner();
        } else if (
          state.lastSyncAtMs !== null &&
          Date.now() - state.lastSyncAtMs >= STATE_STALE_AFTER_MS
        ) {
          markPollStale("STALE_CURSOR", "Rejected regressed state cursor past freshness window");
        }
      } else {
        // S4-04: surface poll failure explicitly so previous HEALTHY status is never left unmarked.
        const code = (body && body.error_code) || "HTTP_" + status;
        const detail = (body && body.detail) || "Failed to refresh pilot state";
        markPollStale(code, detail);
      }
    } catch (err) {
      if (
        myPollId === state.pollReqId &&
        reqPilot === state.pilot &&
        reqSeq === state.viewSeq &&
        reqFence === state.mutationFence
      ) {
        const code = err && err.code === "TIMEOUT" ? "TIMEOUT" : "NET_ERR";
        markPollStale(code, String(err && err.message ? err.message : err));
      }
    } finally {
      if (myPollId === state.pollReqId) {
        state.pollInFlight = false;
        state.pollStartedAt = 0;
        state.pollController = null;
        if (state.pendingRefresh) {
          state.pendingRefresh = false;
          refreshState();
        }
      }
    }
  }

  async function runAction(btnTestId, path, payload, onResult) {
    if (state.busy) return;
    state.mutationFence += 1;
    const reqPilot = state.pilot;
    const reqSeq = state.viewSeq;
    const btn = qs('[data-testid="' + btnTestId + '"]');
    setBusy(true, btn);
    try {
      const { status, body } = await apiPost(path, payload);
      state.mutationFence += 1;
      const sameView = reqPilot === state.pilot && reqSeq === state.viewSeq;
      if (sameView) {
        if (body && body.receipt) {
          setLocalActionReceipt(body.receipt, path, body);
          renderReceipt(state.lastReceipt, null);
        }
        if (onResult) {
          onResult(status, body);
        } else if (body && body.ok) {
          showBanner("ok", "OK", path + " completed.");
        } else {
          showBanner(
            "error",
            (body && body.error_code) || "HTTP " + status,
            (body && body.detail) || "Operation rejected."
          );
        }
      }
      abortInFlightStatePoll();
      await refreshState();
      refreshFleet();
      if (state.inboxConfigured) {
        refreshDotInbox();
      }
    } catch (err) {
      state.mutationFence += 1;
      if (reqPilot === state.pilot && reqSeq === state.viewSeq) {
        const tag = err && err.code === "TIMEOUT" ? "TIMEOUT" : "NET";
        showBanner("error", tag, String(err && err.message ? err.message : err));
      }
      if (err && err.code === "TIMEOUT") {
        abortInFlightStatePoll();
        refreshState();
      }
    } finally {
      setBusy(false, null);
    }
  }

  function triggerInboxHeal(inboxFile, entryId, expectedPilot, expectedViewSeq) {
    if (
      (expectedPilot && expectedPilot !== state.pilot) ||
      (typeof expectedViewSeq === "number" && expectedViewSeq !== state.viewSeq)
    ) {
      return;
    }
    const payload = {
      pilot: state.pilot,
      source: "dot_inbox",
      inbox_file: inboxFile,
    };
    if (entryId) {
      payload.entry_id = entryId;
    }
    runAction("btn-heal", "/api/heal", payload, (_s, body) => {
      if (body && body.ok) {
        showBanner(
          "ok",
          "HEALED",
          "Healed from Dot inbox '" + inboxFile + "' (gen " + (body.gen ?? "—") + ")."
        );
      } else if (body && body.heal_verdict === "ACCEPTED") {
        showBanner(
          "warn",
          "RELOAD FAILED",
          (body.error_code || "ERR_IO") + ": " + (body.detail || "Heal accepted, but post-heal reload failed.")
        );
      } else {
        showBanner(
          "error",
          (body && body.error_code) || "REJECTED",
          (body && body.detail) || "Dot inbox heal candidate rejected."
        );
      }
    });
  }

  async function exportReport(format, btnTestId) {
    const btn = qs('[data-testid="' + btnTestId + '"]');
    if (btn) {
      btn.disabled = true;
      btn.dataset.busy = "true";
    }
    try {
      const url =
        "/api/report?pilot=" +
        encodeURIComponent(state.pilot) +
        "&format=" +
        encodeURIComponent(format);
      const res = await fetch(url, {
        method: "GET",
        mode: "same-origin",
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        headers: {
          "X-SpecBank-Token": getToken(),
        },
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({
          error_code: "HTTP_" + res.status,
          detail: "Failed to export report",
        }));
        showBanner(
          "error",
          body.error_code || "HTTP_" + res.status,
          body.detail || "Export report failed."
        );
        return;
      }
      const disp = res.headers.get("content-disposition") || "";
      const match = /filename="([^"]+)"/.exec(disp);
      const filename = match ? match[1] : "specbank-" + state.pilot + "." + format;
      const blob = await res.blob();
      const objUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objUrl;
      link.download = filename;
      link.rel = "noopener";
      link.className = "is-hidden";
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(objUrl), 1000);
      showBanner("ok", "EXPORT", "Exported " + filename + " (" + blob.size + " B).");
    } catch (err) {
      showBanner("error", "EXPORT", String(err && err.message ? err.message : err));
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.dataset.busy = "false";
      }
    }
  }

  function wireEvents() {
    for (const p of BUILTIN_PILOTS) {
      const pill = qs('[data-testid="pilot-' + p + '"]');
      if (!pill) continue;
      pill.addEventListener("click", () => switchPilot(p));
    }

    for (const chip of qsa(".filter-chip")) {
      chip.addEventListener("click", () => {
        state.actorFilter = chip.dataset.filter || "ALL";
        for (const c of qsa(".filter-chip")) {
          const pressed = c === chip;
          c.classList.toggle("is-selected", pressed);
          c.setAttribute("aria-pressed", pressed ? "true" : "false");
        }
        renderTimeline((state.latestState && state.latestState.ledger_tail) || []);
      });
    }

    const diffPanel = qs('[data-testid="diff-panel"]');
    if (diffPanel) {
      diffPanel.addEventListener("toggle", () => {
        if (diffPanel.open) {
          refreshDiff();
        }
      });
    }

    const btnDiffRefresh = qs('[data-testid="btn-diff-refresh"]');
    if (btnDiffRefresh) {
      btnDiffRefresh.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (diffPanel && !diffPanel.open) {
          diffPanel.open = true;
        } else {
          refreshDiff();
        }
      });
    }

    const btnInboxRefresh = qs('[data-testid="btn-inbox-refresh"]');
    if (btnInboxRefresh) {
      btnInboxRefresh.addEventListener("click", () => refreshDotInbox());
    }

    const btnExportJson = qs('[data-testid="btn-export-json"]');
    if (btnExportJson) {
      btnExportJson.addEventListener("click", () => exportReport("json", "btn-export-json"));
    }

    const btnExportMd = qs('[data-testid="btn-export-md"]');
    if (btnExportMd) {
      btnExportMd.addEventListener("click", () => exportReport("md", "btn-export-md"));
    }

    const healSelect = qs('[data-testid="select-heal-source"]');
    const dotBox = qs("#dot-reply-box");
    if (healSelect && dotBox) {
      healSelect.addEventListener("change", () => {
        dotBox.classList.toggle("is-hidden", healSelect.value !== "dot_reply");
        if (healSelect.value === "dot_inbox") {
          refreshDotInbox();
        }
      });
    }

    const btnInit = qs('[data-testid="btn-init"]');
    if (btnInit) {
      btnInit.addEventListener("click", () => {
        const fromSel = qs('[data-testid="select-init-from"]');
        const from = fromSel ? fromSel.value : "faulty";
        runAction("btn-init", "/api/init", { pilot: state.pilot, from }, (_s, body) => {
          if (body && body.ok) {
            showBanner(
              "ok",
              "INIT",
              "Initialized " + state.pilot + " from " + from + " (gen " + (body.gen ?? 1) + ")."
            );
          } else {
            showBanner(
              "error",
              (body && body.error_code) || "ERR",
              (body && body.detail) || "Init failed."
            );
          }
        });
      });
    }

    const btnFault = qs('[data-testid="btn-fault"]');
    if (btnFault) {
      btnFault.addEventListener("click", () => {
        runAction("btn-fault", "/api/fault", { pilot: state.pilot }, (_s, body) => {
          if (body && body.ok) {
            showBanner("warn", "FAULT", "Injected Bank A/standby faulty slot (gen " + (body.gen ?? "—") + ").");
          } else {
            showBanner(
              "error",
              (body && body.error_code) || "ERR",
              (body && body.detail) || "Fault inject failed."
            );
          }
        });
      });
    }

    const btnAttack = qs('[data-testid="btn-attack"]');
    if (btnAttack) {
      btnAttack.addEventListener("click", () => {
        const kindSel = qs('[data-testid="select-attack"]');
        const kind = kindSel ? kindSel.value : "import";
        runAction("btn-attack", "/api/attack", { pilot: state.pilot, kind }, (_s, body) => {
          if (body && body.receipt) {
            showBanner(
              "ok",
              "BLOCKED",
              "Attack '" + kind + "' rejected at " + body.receipt.stage + " (" + body.receipt.error_code + "); active bank unchanged."
            );
          } else {
            showBanner(
              "error",
              (body && body.error_code) || "ERR",
              (body && body.detail) || "Attack probe failed."
            );
          }
        });
      });
    }

    const btnStage = qs('[data-testid="btn-stage"]');
    if (btnStage) {
      btnStage.addEventListener("click", () => {
        runAction("btn-stage", "/api/stage", { pilot: state.pilot }, (_s, body) => {
          if (body && body.ok) {
            state.lastStageInfo = Object.assign({ _ts: Date.now() }, body);
            renderReceipt(state.lastReceipt, state.lastStageInfo);
            showBanner(
              "ok",
              "STAGED",
              "Incident " + (body.incident_id || "") + " staged (witness_firewall_verified=" + String(body.witness_firewall_verified) + ")."
            );
          } else {
            showBanner(
              "error",
              (body && body.error_code) || "ERR",
              (body && body.detail) || "Stage failed."
            );
          }
        });
      });
    }

    const btnHeal = qs('[data-testid="btn-heal"]');
    if (btnHeal) {
      btnHeal.addEventListener("click", () => {
        const source = healSelect ? healSelect.value : "reference_fix";
        if (source === "dot_inbox") {
          const sel = state.selectedInboxFile;
          const picked =
            (sel &&
              state.inboxFiles.find(
                (f) =>
                  f.name === sel.name &&
                  f.entry_id === sel.entry_id &&
                  f.binding_matches_head &&
                  !f.already_ingested
              )) ||
            state.inboxFiles.find((f) => f.binding_matches_head && !f.already_ingested) ||
            null;
          if (!picked || !picked.name) {
            state.selectedInboxFile = null;
            showBanner("warn", "INBOX", "No matching un-ingested Dot inbox file available to heal.");
            return;
          }
          triggerInboxHeal(picked.name, picked.entry_id, state.pilot, state.viewSeq);
          return;
        }
        const payload = { pilot: state.pilot, source };
        if (source === "dot_reply") {
          const replyEl = qs('[data-testid="heal-dot-reply"]');
          payload.reply = replyEl ? replyEl.value : "";
        }
        runAction("btn-heal", "/api/heal", payload, (_s, body) => {
          if (body && body.ok) {
            showBanner(
              "ok",
              "HEALED",
              "Standby verified G0–G4 and promoted to active (gen " + (body.gen ?? "—") + ")."
            );
          } else if (body && body.heal_verdict === "ACCEPTED") {
            showBanner(
              "warn",
              "RELOAD FAILED",
              (body.error_code || "ERR_IO") + ": " + (body.detail || "Heal accepted, but reload failed.")
            );
          } else {
            showBanner(
              "error",
              (body && body.error_code) || "REJECTED",
              (body && body.detail) || "Heal candidate rejected."
            );
          }
        });
      });
    }

    const btnWitness = qs('[data-testid="btn-witness"]');
    if (btnWitness) {
      btnWitness.addEventListener("click", () => {
        runAction("btn-witness", "/api/witness", { pilot: state.pilot }, (_s, body) => {
          if (body && body.ok) {
            const msg = body.clean
              ? "Witness clean — hidden pool and seeded probes matched active bank."
              : body.rolled_back
              ? "Witness hit! Counterexample promoted and active bank rolled back (gen " + body.new_gen + ")."
              : "Witness hit! Both banks failed — DEGRADED_NEEDS_HEAL.";
            showBanner(body.clean ? "ok" : "warn", "WITNESS", msg);
          } else {
            showBanner(
              "error",
              (body && body.error_code) || "ERR",
              (body && body.detail) || "Witness failed."
            );
          }
        });
      });
    }

    const btnRollback = qs('[data-testid="btn-rollback"]');
    if (btnRollback) {
      btnRollback.addEventListener("click", () => {
        runAction("btn-rollback", "/api/rollback", { pilot: state.pilot }, (_s, body) => {
          if (body && body.ok) {
            showBanner("warn", "ROLLBACK", "Swapped active bank to standby (monotonic gen " + (body.gen ?? "—") + ").");
          } else {
            showBanner(
              "error",
              (body && body.error_code) || "ERR",
              (body && body.detail) || "Rollback failed."
            );
          }
        });
      });
    }

    const btnBench = qs('[data-testid="btn-bench"]');
    if (btnBench) {
      btnBench.addEventListener("click", () => {
        runAction("btn-bench", "/api/bench", { pilot: state.pilot }, (_s, body) => {
          if (body && body.ok) {
            renderBench(body.bench || body);
            showBanner("ok", "BENCH", "ABBA benchmark finished with SHA-256 output parity.");
          } else {
            showBanner(
              "error",
              (body && body.error_code) || "ERR",
              (body && body.detail) || "Benchmark failed."
            );
          }
        });
      });
    }

    const btnEval = qs('[data-testid="btn-eval"]');
    if (btnEval) {
      btnEval.addEventListener("click", async () => {
        const reqPilot = state.pilot;
        const reqSeq = state.viewSeq;
        const reqFence = state.mutationFence;
        const inputEl = qs('[data-testid="eval-input"]');
        const modeEl = qs('[data-testid="eval-mode"]');
        const cmpEl = qs('[data-testid="toggle-compare"]');
        const mode = modeEl ? modeEl.value : "utf8";
        const val = inputEl ? inputEl.value : "";
        const payload = { pilot: reqPilot };
        if (mode === "hex") {
          payload.input_hex = val;
        } else {
          payload.input_utf8 = val;
        }
        if (cmpEl && cmpEl.checked) {
          payload.compare = true;
        }
        btnEval.dataset.busy = "true";
        btnEval.disabled = true;
        try {
          const { body } = await apiPost("/api/eval", payload);
          // S4-03: ignore late eval response if pilot changed during request.
          if (reqPilot !== state.pilot || reqSeq !== state.viewSeq) {
            return;
          }
          const evObj = Object.assign({ input_echo: val }, body);
          state.lastEval = evObj;
          renderEvalOutput(evObj);
          // V2-S3-07: update bank fuel gauges ONLY when fence & sample_gen match current head.
          if (
            reqFence === state.mutationFence &&
            state.latestState &&
            evalMatchesHeadGen(evObj, state.latestState.head || null)
          ) {
            const cards = state.latestState.cards || {};
            renderBankCard(qs('[data-testid="card-bank-a"]'), "A", cards.A || null, evObj);
            renderBankCard(qs('[data-testid="card-bank-b"]'), "B", cards.B || null, evObj);
          }
        } catch (err) {
          if (reqPilot === state.pilot && reqSeq === state.viewSeq) {
            showBanner("error", "EVAL", String(err && err.message ? err.message : err));
          }
        } finally {
          btnEval.dataset.busy = "false";
          btnEval.disabled = false;
        }
      });
    }
  }

  function init() {
    renderPresets();
    const inputEl = qs('[data-testid="eval-input"]');
    const modeEl = qs('[data-testid="eval-mode"]');
    const first = (PRESETS[state.pilot] || [])[0];
    if (first && inputEl && modeEl) {
      modeEl.value = first.mode;
      inputEl.value = first.value;
    }
    wireEvents();
    refreshState();
    refreshFleet();
    refreshDotInbox();
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) {
        refreshState();
        refreshFleet();
      }
    });
    setInterval(() => {
      if (document.hidden) return;
      state.pollTick += 1;
      refreshState();
      if (state.pollTick % 3 === 0) {
        refreshFleet();
      }
    }, POLL_MS);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
