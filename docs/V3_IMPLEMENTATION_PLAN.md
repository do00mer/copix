# Sentinel AI v3.0 — Implementation Plan

_Date: 2026-11-20. Approach: incremental upgrade on git tag `v2.0-baseline`. Each phase ends with the full test suite green (or an explicitly documented blocker) and a commit._

## Phase 1 — Audit (DONE)
- Extracted zip, fresh venv, `pytest -q` → 142 passed (independently reproduced).
- Read every core module; pipeline order and gaps recorded in `V3_GAP_ANALYSIS.md`.
- Baseline preserved: git tag `v2.0-baseline`. `_incoming` ≡ `legacy/v0.2` verified.

## Phase 2 — Design (DONE)
- `V3_ARCHITECTURE.md`: pipeline, data model, state machine, verification criteria,
  confidence factors, threat model. This plan.

## Phase 3 — Evidence foundation
- `sentinel/evidence.py`: normalization wrapper, evidence IDs, provenance, redaction
  (cookies/auth/sensitive params/env values/token-like strings), bounded snippets,
  observation vs derived separation.
- Hook into `risk.prepare` output (all findings normalized before persistence).
- Tests: `tests/test_evidence.py` (redaction, bounds, provenance, legacy wrap,
  injection-safety of stored text).

## Phase 4 — Verification engine
- `sentinel/verification/__init__.py` (orchestrator), `context.py` (technology/route/
  content-type fit), `strategies.py` (XSS context parser, SQLi comparison, SSTI
  random operands, CORS second origin, exposure/TLS/listing/api reproduction,
  CVE fingerprint reliability), `retest.py` (per-finding budget, append-only
  observations, reproducibility record).
- Detectors stop emitting `confirmed`; direct-evidence categories become candidates
  confirmed only by verification.
- Engine stages renumbered; AI moved last.
- Tests: `tests/test_retesting.py`, `tests/test_verification.py`; update
  `tests/test_validation.py` to the new contract (documented behavior change).

## Phase 5 — Confidence + false positives
- `sentinel/confidence.py` (factors, breakdown, classify with transition rules),
  `sentinel/false_positive.py` (verdicts per architecture §6).
- Finding model + store migration for new fields; legacy `false_positive`→`rejected`.
- Tests: `tests/test_confidence.py`, `tests/test_false_positive.py`,
  store-migration test.

## Phase 6 — Benchmark
- `tests/fixtures/vulnerable/`, `tests/fixtures/clean/`: realistic labs incl. FP
  traps (encoded/comment reflection, generic errors, static SSTI echo, soft-404,
  WAF block, public CORS wildcard, version words in text).
- `tests/benchmark/`: expected-outcome manifests, per-module TP/FP/TN/FN, precision/
  recall/F1/reproducibility, holdout split, metrics JSON artifact.
- Honest reporting: targets (95% confirmed precision, ≤2% clean FP, 95%
  reproducibility) are goals; report measured values with sample sizes.

## Phase 7 — Detection improvements (benchmark-driven)
- Fix SQL signature over-matching, randomize SSTI operands at detection time,
  CORS/exposure refinements; regression test per corrected FP/FN.

## Phase 8 — Intelligence + AI + correlation
- Expand curated CVE DB (trusted sources, dates, KEV flags, ranges), staleness
  warning, fingerprint ambiguity handling.
- AI: six capabilities, untrusted-content hardening, runs last.
- Correlation: evidence refs per step, refresh fixes, hypothetical labeling.

## Phase 9 — Product UX
- `remediation.py` + `comparison.py` + API endpoints; bilingual UI (ar RTL/en LTR),
  simple/technical views, rescan comparison view; report updates.

## Phase 10 — Hardening & release
- Full regression + security tests; Windows install/start/run_tests verification;
  packaging cleanup (remove `_incoming` after re-verification); all deliverable docs
  (`VERIFICATION_ENGINE.md`, `CONFIDENCE_MODEL.md`, `FALSE_POSITIVE_POLICY.md`,
  `BENCHMARK_METHODOLOGY.md`, `SECURITY_MODEL.md`, `V3_RELEASE_REPORT.md`), README,
  release notes; version bump to 3.0.0.

## Execution rules
- No phase marked complete with failing tests.
- No mocked success presented as real functionality; benchmarks run against real
  local HTTP labs through the real safety-controlled client.
- Blockers documented with exact cause; independent work continues.