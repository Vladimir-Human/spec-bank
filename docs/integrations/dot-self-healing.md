# Optional Blind-Repair Workflow (`stage` / `ingest-dot` / `dot-harness`)

You do not need an external reviewer, AI assistant, or inbox directory to use SpecBank. You can author and test C99 parsers directly with `specbank build` and `specbank heal <pilot> --src candidate.c`.

When you **do** want an untrusted human contributor or an external read-only AI reviewer to propose a parser fix without access to your host machine, private witness holdouts, or state store, SpecBank provides an optional blind-repair loop built around `specbank stage`, `specbank heal --from-dot`, `specbank ingest-dot`, and `specbank doctor-status`.

## 1. How the blind-repair loop works

```text
  Fault or Witness hit
         │
         ▼
  specbank stage <pilot>
    ├─ Allowlisted 8-file incident pack (zero globs)
    ├─ Fail-closed secret scrubber (host paths, tokens, PEM)
    └─ Hidden-witness scanner (blocks unpromoted holdout needles; at most 1 promoted vector)
         │
         ▼  (manual copy/upload or optional dot-harness pipeline)
  Untrusted Author / External Reviewer (DOCTOR)
    └─ Produces single flat reply <pilot>.md (or <pilot>__<tag>.md)
       ending with <!-- END_OF_REPORT -->
         │
         ▼
  Direct CLI: specbank heal <pilot> --from-dot <reply.md>
  OR Inbox CLI: specbank ingest-dot --dir <inbox> [--with-witness]
    ├─ Open-handle single-link check, <= 1 MiB, NUL/UTF-8 check
    ├─ Strict reply parser + CAS binding check + attempt/cycle/quarantine guards
    ├─ Full G0–G3 compile, audit, golden, stateful, fuzz, differential & law funnel
    └─ Atomic swap (Bank A <-> B, gen+1) + G4 smoke canary (plus --with-witness on ingest-dot)
```

## 2. Step-by-step CLI workflow

### Step 1: Stage a scrubbed incident pack

When a pilot enters `DEGRADED` or `DEGRADED_NEEDS_HEAL` (for example after a fault or Witness counterexample), stage an allowlisted pack:

```bash
specbank --state ./demo-state stage ru-price-normalizer --json
```

`stage` writes exactly **8 allowlisted files** into the staged incident directory — never a wildcard copy of your repository:

1. `incident.json`: current binding tuple `(spec_sha256, base_gen, base_wasm_sha256, attempt)`, ABI constraints, and failing evidence.
2. `prompt-doctor.md`: concise repair brief and strict reply format contract.
3. `slot_abi.h`: trusted guest header.
4. `active_slot.c`: current active C99 source.
5. `pilot_spec.md`: pilot specification.
6. `public_vectors.jsonl`: public golden cases plus at most one promoted regression vector.
7. `pack-1.txt`: combined copy-paste bundle.
8. `manifest.json`: file list and SHA-256 digests.

Before writing any file, the fail-closed scrubber checks the final bytes for host paths and secret patterns (`ERR_SECRET_LEAK`, exit `3`), and checks against protected needles derived from **unpromoted, unconsumed** hidden witness vectors (`ERR_WITNESS_LEAK`, exit `3`). Specifically (`src/doctor.rs`, `src/witness.rs`), vectors already promoted to `promoted.jsonl` or recorded in `witness_consumed.jsonl` are excluded; for every remaining hidden input `x`, the scanner checks lowercase and uppercase SHA-256 hex, hex encoding (quoted `"hex"` when `len < 4` bytes, bare hex when `len >= 4` bytes), and for inputs `>= 8` bytes both raw bytes and JSON-escaped UTF-8. If any check trips, staging aborts and writes nothing.

### Step 2: Candidate reply format contract

Whether authored by a contributor or an external model, a reply passed to `heal --from-dot` or placed in the inbox must satisfy all of the following rules:

- Valid UTF-8 with no embedded NULs, LF or CRLF line endings (no bare CR), total size `<= 1 MiB`.
- At most 5 prose lines before the code blocks and zero stray text between or after them.
- Exactly **one** fenced `json` block containing the echoed binding tuple (parsed with strict duplicate-key and unknown-field rejection).
- Exactly **one** payload block: either a fenced `c` block enclosing the candidate between `/* SPECBANK_CANDIDATE_BEGIN */` and `/* SPECBANK_CANDIDATE_END */`, or an explicit `UNSAT` / `SPEC_CONFLICT` block declaring the specification contradictory.
- The final non-empty line outside any fence must be the exact standalone sentinel `<!-- END_OF_REPORT -->` (detects truncated outputs).

### Step 3: Verify and apply (CLI vs Mission Control UI)

**Direct CLI (`heal`):**

```bash
specbank --state ./demo-state heal ru-price-normalizer --from-dot ./replies/ru-price-normalizer.md --json
```

**Inbox CLI (`ingest-dot`, with optional `--with-witness`):**

```bash
# Single pass (read-only on inbox by default via --archive-mode keep)
specbank --state ./demo-state ingest-dot --dir ./inbox --with-witness --json

# Debounced polling watcher (400 ms torn-write settle window)
specbank --state ./demo-state ingest-dot --dir ./inbox --watch --with-witness --archive-mode keep
```

Check active incidents and inbox metadata read-only at any time (never mutates state and never prints raw Markdown or host paths):

```bash
specbank --state ./demo-state doctor-status --inbox ./inbox --json
```

**Mission Control UI Dot Inbox panel (`specbank --state ./demo-state ui --dot-inbox ./inbox`):**

The UI panel shares the same bounded open-handle inbox scanner (`src/inbox.rs`), but differs from `ingest-dot --with-witness` in two explicit ways:
- Clicking **Heal** on an inbox entry directly runs `heal` and reloads the bank — it does **not** automatically run Witness. To obtain a Witness receipt after UI Heal, click the separate **Witness** action in the control panel.
- Two-phase `--with-witness` crash-resume semantics apply strictly to `specbank ingest-dot`, not the UI Heal button.

## 3. Guards enforced during ingestion

- **CAS binding & retry cap:** `(spec_sha256, base_gen, base_wasm_sha256, attempt)` must match `head.json` (`ERR_STALE_INCIDENT` / `ERR_ATTEMPTS_EXHAUSTED`, exit `5`), and the full echoed binding must match the active incident (`ERR_BINDING_MISMATCH`, exit `1`). Maximum **3** attempts per incident; an attempt is consumed only once a candidate reaches G1+. On eligible G1–G4 candidate rejections where attempts remain, `ingest-dot` auto-restages the next attempt pack.
- **Cycle and quarantine prevention:** resubmitting a previously tried SHA or the failing base SHA fails with `ERR_CONVERGENCE_CYCLE`; resubmitting a witness-quarantined SHA fails with `ERR_QUARANTINED`. Neither wastes an attempt.
- **Idempotency & two-phase witness resume (`ingest-dot`):** every ingested file is keyed by a content-addressed `op_id` in `ingested_replies.jsonl`. If `ingest-dot --with-witness` is interrupted after promotion, re-running `ingest-dot` resumes only the pending witness phase without re-running `heal`.
- **Open-handle containment & two-step no-clobber archival:** rejects subdirectories, symlinks, reparse points, and multi-hard-link files (`nNumberOfLinks == 1` on Windows; `fstat` single-link check on Unix). With `--archive-mode move`, POSIX uses a **same-filesystem two-step no-clobber archive** (`hard_link` + `unlink`): creating the archive link fails if the destination name is occupied (never overwriting an existing archived file), but because `hard_link` and `unlink` are two syscalls, a crash between them leaves two names pointing to the same inode (`nlink == 2`). Subsequent ingestion refuses that file under the single-link rule until you pause ingestion, reconcile `op_id` and receipt records, and remove the duplicate source link.

## 4. Pairing with `dot-harness` (optional companion)

If you use the standalone companion CLI [`Vladimir-Human/dot-harness`](https://github.com/Vladimir-Human/dot-harness) (an independent zero-dependency Node.js tool for secret-screened staging, SQLite queueing, and arrival watching), keep the two tools decoupled through a separate flat inbox directory:

1. Generate the incident pack locally with `specbank stage <pilot>`.
2. Run your external review and wait until `dot-watch` / `dot-triage` finishes final batch verification without revocation. Copy the **envelope-checked** flat `<pilot>.md` output into SpecBank's separate inbox directory (`dot-harness` validates transfer stability and envelope framing only — it does not validate SpecBank's JSON binding tuple, candidate markers, or C99 source).
3. Run `specbank ingest-dot --dir <inbox> --with-witness` (or use Mission Control's Dot Inbox **Heal** followed by a separate **Witness** action). That validates schema, CAS binding, C99 lint, compilation, and pre-swap gates **G0–G3**, atomically swaps the bank, runs post-swap smoke canary **G4** (auto-rolling back on failure), and then runs the requested **Witness** phase (automatic under CLI `--with-witness`; a separate manual click after UI Heal). If serving traffic must wait until both G4 and Witness finish, run the trial against an isolated state directory or hold traffic and verify the resulting generation and digest before resuming.

Neither tool requires the other: `specbank` has zero Node.js runtime dependency for `stage`, `heal`, or `ingest-dot`, and private witness fixtures stay strictly on the SpecBank host.
