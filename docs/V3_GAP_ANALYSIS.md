# Sentinel AI v3.0 — Gap Analysis (v2.0 baseline audit)

_Date: 2026-11-20. Baseline: zip `SentinelAI-v2.0-Windows.zip` (2026-11-19), preserved as git tag `v2.0-baseline`._

## 1. Baseline verification (independently executed)

- Environment: Windows 10, Python 3.13.17, fresh `.venv`, `pip install -r requirements.txt` succeeded.
- Command: `.venv/Scripts/python -m pytest -q` → **142 passed, 1 warning in 16.29s**.
  The documented claim in `docs/STATUS.md` (142 passing, 2026-11-19) is reproduced.
- One deprecation warning: `starlette.testclient` + `httpx` (upstream; harmless).

## 2. Actual pipeline execution order (engine.py)

1. `recon.run_recon` (root fetch, robots/sitemap/security.txt, DNS, fingerprint)
2. `surface.run_surface` (bounded crawl, forms, params, JS routes, graph)
3. Detection: 10 modules in `detection.MODULES` order → `ctx.indicators`
4. `risk.prepare` (dedupe by fingerprint, SEN-xxx IDs) → persisted
5. **AI analysis (`ai_agent.analyze`) — runs BEFORE validation**
6. `correlation.run` (5 static chain templates)
7. `validation.run` (re-probe suspected findings; same URL, same payload)
8. `correlation.refresh`, `risk.sort_findings`, `risk.build_summary` → persisted

All outbound HTTP goes through `SafeFetcher` → `assert_target` + `resolve_target`
(per-request DNS re-resolution, all-address authorization, pinned IP, TLS hostname
verification) → `SafetyController.before_request` (cancel check, hard budget,
per-host rate limit). GET only; cookies stripped; redirects followed only when the
destination independently passes scope. This core is sound and is **retained**.

## 3. Confirmed strengths (retain, do not rewrite)

- Scope/DNS/safety core (`scope.py`, `http_client.py`, `safety.py`) — thorough, well tested.
- SQLite store with WAL, composite finding keys, legacy migration, `reset_stale()` recovery.
- Evidence-bound AI (invented-CVE rejection, deterministic fallback, local Ollama only).
- Chain rule: confirmed only when every step confirmed.
- Conservative defaults: headers/cookies/auth/API indicators are informational, not vulns.
- Report escaping, SSE, audit trail, cancellation with partial persistence.
- Windows delivery scripts exist and are documented as manually verified in v2.0.

## 4. Gaps vs the v3.0 master prompt

### G1 — XSS reflection is upgraded to CONFIRMED (critical accuracy defect)
`validation.py:57-65`: a reproduced unescaped marker reflection sets
`status=confirmed, confidence=high`. The master prompt explicitly forbids equating
reflected input with executable XSS. Reflection inside comments, `<textarea>`,
`<title>`, or escaped attribute contexts is not executable. **No reflection-context
analysis exists anywhere.**

### G2 — Verification is repetition, not independence
`validation.run` re-requests the *same probe URL with the same payload*. That proves
reproducibility only. There is no second, differently-constructed check for any
category (no comparative SQLi check, no second SSTI expression with fresh operands,
no second-origin CORS probe, no context parsing).

### G3 — No centralized evidence layer
Evidence is ad-hoc dicts built per module. Missing: normalized schema, provenance
(which request/stage produced it), systematic secret redaction (only `.env` keys are
redacted), bounded snippet policy, raw-observation vs derived-conclusion separation,
evidence IDs referenced by status changes.

### G4 — No false-positive analysis module
No WAF/CDN/rate-limit/cache/soft-404/dynamic-content detection. All failed
reproductions collapse into `unable_to_verify`; the prompt requires distinguishing
contradicted / not reproducible / insufficient evidence / verification blocked /
inconclusive, and forbids silent suppression.

### G5 — No confidence engine
`confidence` is a static label chosen by each detector; nothing computes or explains
it from evidence quality. No scoring breakdown, no documented model.

### G6 — Status model incomplete
v2 states: confirmed / suspected / informational / unable_to_verify / false_positive.
v3 requires: CONFIRMED / SUSPECTED / INFORMATIONAL / INCONCLUSIVE / UNABLE_TO_VERIFY /
REJECTED, with explicit, tested transition rules and per-change explanations.
No exploitability or coverage-limitation fields per finding.

### G7 — No benchmark infrastructure
Tests assert module behavior but never measure precision/recall/F1/reproducibility.
The clean control site is trivial (one page + 404s) — it cannot trigger realistic
false positives (encoded reflection, generic errors, CORS wildcard on public data,
soft-404s, WAF blocks, version strings in text). No holdout set. No per-module metrics.

### G8 — Detector heuristics with known FP scenarios
- `injection.SQL_SIGNATURES` includes bare `"postgresql"`, `"jdbc"`, `"sqlstate"` —
  a search page reflecting the word "postgresql" (absent from baseline) matches.
- SSTI uses a **fixed** arithmetic constant (`7919*3=23757`); a page echoing that
  digit string statically would match. Operands must be randomized per probe.
- SQLi "server error after quote" is informational (good) but never re-tested.
- CORS: reflected origin + credentials → `confirmed` from a single probe; no second
  origin, no check whether the resource actually carries non-public data.
- Exposure: single GET → confirmed; no reproducibility re-check, no soft-404
  comparison when the baseline 404s with status 200 and varying bodies.
- CMS/CVE: version matches are suspected (good) but never validated for fingerprint
  reliability; ambiguous fingerprints are not downgraded.

### G9 — CVE intelligence is thin and stale
7 curated entries, `updated: 2025-01-01` (~23 months old at audit time). No staleness
warning, no per-entry source verification metadata, no CISA KEV flag, no expanded
coverage, no ambiguity handling for product identity.

### G10 — AI layer gaps
- Runs before validation, so its narrative describes pre-verification statuses.
- Website-derived evidence snippets are passed to Ollama without injection-hardening
  (no untrusted-data framing/neutralization of instruction-like content).
- No distinct capabilities (evidence interpreter, FP investigator, verification
  planner, remediation assistant, report explainer, correlation analyst).

### G11 — Correlation gaps
Chain steps carry no evidence references; `refresh()` leaves a stale `note` in the
informational branch; no explicit hypothetical-vs-verified labeling beyond `note`;
no recalculation hooks after status changes other than the single refresh call.

### G12 — No remediation system
Per-finding remediation is one generic sentence. No technology-aware guidance, no
configuration examples, no official references, no user-facing verification steps.

### G13 — No rescan comparison / RESOLVED semantics
Nothing compares two assessments of the same target. "Disappeared from scan" is not
distinguished from "verified fixed". No new/resolved/persistent/changed tracking.

### G14 — UX gaps
Arabic-only UI; no English LTR toggle; no simple/technical two-level finding views;
no coverage-limitation presentation per finding; no remediation workflow UI.

### G15 — Product/Windows gaps
- New finding fields will need a schema migration (v2 migration pattern exists).
- `install.bat`/`start.bat` work but have no version/upgrade checks.
- Duplicate legacy trees: `_incoming/sentinel_ai_v02` and `legacy/v0.2` are
  **byte-identical** (verified with `diff -rq`), contain the obsolete v0.2 prototype,
  and are referenced by no active code. Keep until Phase 10 packaging review.

### G16 — Security posture (retain + document)
Local API has no authentication (documented loopback-only deployment). Acceptable for
the single-user Windows product; must stay bound to loopback by default and be
documented as a prerequisite for any multi-user deployment. Authenticated scanning
remains out of scope (explicit future capability).

## 5. Architecture decision

**Incremental upgrade, not rewrite.** The safety/scope/store/report core is verified
working (142 tests). v3 adds a verification pipeline between detection and risk:

```
detection → evidence normalization → context analysis → independent verification
→ safe re-testing → false-positive analysis → confidence evaluation → risk
→ correlation → AI (last, explanatory only)
```

New modules: `sentinel/evidence.py`, `sentinel/verification/` (context, strategies,
retest), `sentinel/false_positive.py`, `sentinel/confidence.py`,
`sentinel/remediation.py`, `sentinel/comparison.py`. `validation.py` is replaced by
the verification pipeline (its reproduction behavior is preserved as the re-test
stage). Finding model gains backward-compatible fields; store gains columns via the
existing migration pattern.

## 6. Baseline risks to watch during upgrade

- Do not break the 142 existing tests; where behavior intentionally changes
  (XSS confirmation rule), update the affected tests with documented justification.
- Keep every outbound request inside `SafeFetcher`/`SafetyController`.
- Keep AI unable to change statuses; keep deterministic engine fully functional offline.