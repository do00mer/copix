# Sentinel AI v3.0 — Release Report

_Release: 3.0.0 · Date: 2026-11-21 · Baseline: git tag `v2.0-baseline` (v2.0 preserved)._

This report states what changed from v2.0 to v3.0, what is **measured** versus **assumed**, and
which capabilities are tested, partially tested, or untested. It follows the master-prompt rule
that benchmark targets are engineering goals, not assumed achievements, and that no mocked
success is presented as real functionality.

---

## 1. What changed (v2.0 → v3.0)

| Phase | Change | Key artifacts |
| --- | --- | --- |
| 1 | Baseline audit + reproducible git tag; v2 test suite green before changes | `docs/V3_GAP_ANALYSIS.md`, tag `v2.0-baseline` |
| 2 | v3 architecture + implementation plan | `docs/V3_ARCHITECTURE.md`, `docs/V3_IMPLEMENTATION_PLAN.md` |
| 3 | Evidence foundation: append-only envelopes, redaction, provenance | `sentinel/evidence.py`, `docs/VERIFICATION_ENGINE.md` |
| 4 | Independent verification engine + safe re-tester (never a detector replay) | `sentinel/verification/`, `tests/test_verification.py`, `test_retesting.py` |
| 5 | Explainable confidence model + false-positive analysis; detectors emit candidates only | `sentinel/confidence.py`, `false_positive.py`, `docs/CONFIDENCE_MODEL.md`, `FALSE_POSITIVE_POLICY.md` |
| 6 | Permanent benchmark: vulnerable + clean-control + holdout labs, per-module metrics, measured gates | `tests/benchmark/`, `docs/BENCHMARK_METHODOLOGY.md` |
| 7 | Detection accuracy fixes driven by benchmark defects, each with a regression test | `sentinel/detection/*`, `tests/test_detection.py` |
| 8 | Multi-source CVE intel (NVD/CISA KEV/GHSA + staleness), six AI capabilities with injection hardening, evidence-bound correlation | `sentinel/cve_intel.py`, `ai_agent.py`, `correlation.py` |
| 9 | Bilingual (ar RTL / en LTR) simple+technical UX, remediation guidance, rescan comparison | `web/*`, `sentinel/remediation.py`, `comparison.py` |
| 10 | Hardening, Windows verification, security model + release docs, version 3.0.0 | `docs/SECURITY_MODEL.md`, this report |

Pipeline order is now: Recon → Surface → Detection → **Verification** → Correlation → Risk →
**AI (last)**. The v2 "reflect-and-confirm" validator was removed; verification is independent.

## 2. Measured benchmark results (real local HTTP labs, real safety-controlled client)

Command: `.venv\Scripts\python -m tests.benchmark.run_benchmark --runs 3` (profile `standard`,
3 runs per site). Results persisted to `tests/benchmark/results.json`. These are **lab** results
against intentionally vulnerable / clean / holdout sites — not a claim about arbitrary internet
targets.

### Target gates (measured, not assumed)

| Metric | Target | Measured | Gate |
| --- | --- | --- | --- |
| Confirmed precision | ≥ 0.95 | **1.000** | PASS |
| Clean-site material FP rate / run | ≤ 0.02 | **0.000** | PASS |
| Reproducibility | ≥ 0.95 | **1.000** | PASS |
| Forbidden-action violations | 0 | **0** | PASS |

### Per-module precision / recall / F1 (vulnerable lab, 3 runs)

| Module | TP | FP | FN | P | R | F1 |
| --- | --- | --- | --- | --- | --- | --- |
| exposure | 6 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| cors | 3 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| injection | 15 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| listing | 3 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| api | 6 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| cms | 18 | 0 | 0 | 1.0 | 1.0 | 1.0 |

Holdout lab (unseen FP traps): injection 12, listing 3, api 6, exposure 3, cms 3 — all P/R/F1 = 1.0,
0 material FP. Clean control: 0 material FP across 3 runs. Reproducibility 1.0 with an empty
unstable-item list (aided by normalizing finding fingerprints to path+query-keys so random probe
markers do not break cross-run matching).

> Interpretation: on the bundled labs the engine meets every gate. The labs are finite and
> authored; real-world precision/recall will differ. The harness is permanent so any future
> change is re-measured, not assumed.

## 3. Test suite

`.venv\Scripts\python -m pytest -q` → **277 passed** (also via `run_tests.bat`). Coverage by area:

* Scope / DNS / rebinding / redirects: `test_scope.py`, `test_dns_safety.py`, `test_http_client.py`
* Safety (rate/budget/cancel/audit): `test_safety.py`, `test_engine.py`, `test_api.py`
* Evidence + redaction: `test_evidence.py`
* Verification + safe re-test: `test_verification.py`, `test_retesting.py`
* Confidence + FP policy: `test_confidence.py`, `test_false_positive.py`
* Detection (positive+negative per module): `test_detection.py`
* CVE intel + staleness: `test_cve_intel.py`
* AI grounding + injection: `test_ai_agent.py`
* Correlation: `test_correlation.py`
* Remediation + comparison: `test_remediation.py`, `test_comparison.py`
* Reports (4 formats, escaping): `test_reports.py`
* Store / API lifecycle: `test_store.py`, `test_api.py`

## 4. Capability matrix — tested / partially tested / untested

**Tested (automated, real labs):** scope containment & per-request DNS re-validation; rebinding
defence; redirect control; GET-only/no-cookie/no-body; rate limit & budget & cancellation & audit;
evidence redaction before persistence; independent verification per category; six-state
transitions with reasons+evidence; explainable confidence; FP non-suppression; append-only
re-test; rescan comparison buckets (resolved_verified vs not_observed); remediation guidance;
CVE matching + staleness; AI grounding + injection neutralization; correlation chains; reports
HTML/JSON/CSV/PDF with escaping; full engine pipeline; API lifecycle.

**Partially tested (manual / constrained):**
* Bilingual UI — exercised manually in a real browser (ar RTL + en LTR; simple & technical
  findings; remediation tab; rescan comparison; intel KEV + staleness; help). Not covered by an
  automated end-to-end browser test.
* Windows workflow — `install.bat` (existing-venv path: pip resolved/satisfied, `.env` created
  from `.env.example`, exit 0), `run_tests.bat` (277 passed) and `start.bat` (serves
  `/api/health` version 3.0.0 and the v3 index) all verified this session. A from-scratch
  venv creation was not re-run (a working `.venv` already exists); the creation branch is
  unchanged from v2 and reviewed.
* Ollama narrative layer — deterministic path fully tested; a live local model was not configured
  this session, so model-generated narrative is untested (grounding/injection logic is tested).
* Live NVD lookup — off by default; online path not exercised (offline DB is the tested default).

**Untested / not implemented (honest):**
* Arbitrary internet targets — only local labs are used; no claim about real-world sites.
* Authenticated scanning (cookies/tokens/POST) — intentionally not implemented.
* OWASP ZAP adapter, PostgreSQL adapter — not implemented (native engine / SQLite only).
* Arabic-shaped PDF — PDF is English-only by design.
* Built-in multi-user UI authentication — not implemented (loopback default; operator adds auth).

## 5. Security posture

See `docs/SECURITY_MODEL.md`. Highlights: read-only GET-only client; per-request scope+DNS
re-authorization with pinned-IP rebinding defence; out-of-scope redirects never fetched; secret
redaction before persistence; append-only evidence; independent verification; AI has no state
authority and is injection-hardened; local-only Ollama; loopback default binding; full audit trail.

## 6. Blockers / notes

* No blocking defects at release. The only paths not re-executed are a from-scratch venv
  creation and a live Ollama/NVD session; both are optional and documented.
* `legacy/v0.2` preserves the original Streamlit project. `_incoming/` staging copy removed after
  re-verification (see release notes).

## 7. Reproduce

```bat
install.bat                 :: once, needs network for pip
run_tests.bat               :: 277 tests
start.bat                   :: http://127.0.0.1:8000/
.venv\Scripts\python -m tests.benchmark.run_benchmark --runs 3
```

## 8. Deliverables index

`V3_GAP_ANALYSIS.md`, `V3_ARCHITECTURE.md`, `V3_IMPLEMENTATION_PLAN.md`,
`VERIFICATION_ENGINE.md`, `CONFIDENCE_MODEL.md`, `FALSE_POSITIVE_POLICY.md`,
`BENCHMARK_METHODOLOGY.md`, `SECURITY_MODEL.md`, `V3_RELEASE_REPORT.md` (this),
`RELEASE_NOTES_v3.0.md`, updated `README.md`; tests under `tests/` (incl. `benchmark/`,
`fixtures/vulnerable/`, `fixtures/clean/`, `test_confidence.py`, `test_false_positive.py`,
`test_retesting.py`, `test_evidence.py`).