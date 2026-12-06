# Sentinel AI v3.0 — Architecture

_Status: design approved for implementation, 2026-11-20. Baseline: git tag `v2.0-baseline` (142 tests passing). See `V3_GAP_ANALYSIS.md` for the audit that motivates every change._

## 1. Decision: incremental upgrade

The v2.0 safety core (`scope.py`, `http_client.py`, `safety.py`), store, API shell,
report generators and Windows delivery are retained. v3 inserts a verification
pipeline between detection and risk, and adds product layers (remediation,
comparison, bilingual UX). No component is replaced without a gap-analysis reference.

## 2. Pipeline (v3)

```
Stage 1  recon            (retained)
Stage 2  surface          (retained)
Stage 3  detection        (10 modules; emit CANDIDATES only — max status "suspected")
Stage 4  evidence         (normalize, redact, provenance, evidence IDs)
Stage 5  verification     (context analysis → independent verification → safe re-test)
Stage 6  false-positive   (alternative explanations, contradiction handling)
Stage 7  confidence       (explainable score + final state classification)
Stage 8  correlation+risk (chains with evidence refs; summary; coverage)
Stage 9  AI               (LAST — explanatory only, sees final states)
```

Every outbound request still flows through `SafeFetcher` + `SafetyController`
(scope, per-request DNS re-validation, pinned IP, budget, per-host rate limit,
cancellation, GET-only, no cookies). The re-test engine adds a **per-finding request
cap** on top of the global budget.

## 3. Data model changes (backward compatible)

`Finding` gains fields with safe defaults; old rows load unchanged:

| Field | Type | Meaning |
| --- | --- | --- |
| `confidence_score` | int 0–100 | explainable evidence-quality score |
| `confidence_breakdown` | list[dict] | per-factor points + reason (audit trail) |
| `exploitability` | str | `not_assessed` / `configuration_weakness` / `potential` / `demonstrated_read_only` |
| `coverage_note` | str | what the observation covers (sampled endpoint vs application) |
| `verification_history` | list[dict] | every stage decision: method, result, explanation, evidence refs, timestamp |
| `state_reason` | str | why the finding holds its current state |

Severity, confidence, verification state, exploitability and coverage remain
**separate fields** and are never merged into one number.

### 3.1 Finding states

`confirmed`, `suspected`, `informational`, `inconclusive`, `unable_to_verify`, `rejected`.

Legacy `false_positive` is migrated to `rejected` on load (same meaning, v3 name).

### 3.2 State transition rules (explicit, tested)

| From | To | Allowed when |
| --- | --- | --- |
| suspected | confirmed | category verification criteria satisfied: independent check passed **and** observation reproduced (≥2 observations) |
| suspected | suspected | observation valid; verification insufficient or unavailable, no contradiction |
| suspected | inconclusive | verification attempted; results ambiguous (non-deterministic target, partial reproduction) |
| suspected | unable_to_verify | verification blocked: budget, network failure, scope/DNS block, or no safe method exists |
| suspected | rejected | contradictory evidence demonstrates the observation is not the claimed vulnerability |
| informational | informational | configuration observations are facts about sampled responses; never upgraded to confirmed by heuristic |
| any | any | AI **never** transitions state; only the deterministic pipeline may |

Rules enforced in one place: `confidence.classify()`; every transition appends a
`verification_history` entry with explanation + evidence references. A single failed
re-test never auto-rejects (it yields inconclusive/unable_to_verify unless a
contradiction is demonstrated). Nothing is silently discarded.

### 3.3 Normalized evidence

Every evidence item gets:

```json
{
  "evidence_id": "EV-<hash12>",
  "kind": "observation" | "derived",
  "provenance": {"stage": "detection|verification|retest", "module": "...",
                  "request_url": "...", "method": "GET", "ts": "..."},
  "data": { ...bounded, redacted fields... }
}
```

- Legacy flat dicts are wrapped as `kind=observation` with provenance inferred.
- Redaction before persistence: cookie values, Authorization headers, query values
  of sensitive parameter names, `.env`-style values, long token-like strings.
- Snippets bounded (≤400 chars); response bodies never stored whole.
- Raw observations and derived conclusions are never mixed in one item.
- All evidence text is escaped at render time (HTML reports/UI already escape;
  verified by regression tests).

## 4. Verification strategies (independent from detection)

Independence = different logic and/or different stimulus, not a replay of the
detector. Each strategy defines: valid observation, sufficient confirmation,
insufficient evidence, inconclusive conditions, invalidation conditions.

| Category | Independent method | CONFIRMED requires |
| --- | --- | --- |
| XSS | HTML-parse the reflection context of a **fresh** marker probe; classify executable (element in HTML body / script data / attribute breakout) vs inert (comment, textarea, title, style, encoded) | fresh marker parses as executable content in ≥2 independent responses; inert-context reflection → rejected |
| SQLi | quote-balancing comparison (`N'` errors, `N''` restores baseline) and, for numeric params, arithmetic equivalence (`N` vs `N-1+1` style safe comparison); error signature must be absent from baseline | reproducible error signature **plus** a positive comparative signal; signature alone stays suspected |
| SSTI | two **random-operand** expressions in different syntaxes; check evaluation, not reflection | both fresh expressions evaluated server-side (results match computed products, raw syntax not merely echoed) |
| CORS | second probe with a different random origin; inspect credentials + Vary | arbitrary-origin reflection reproduced with 2 origins **and** `Allow-Credentials: true`; exploitability stays `potential` (authenticated data exposure not demonstrated without credentials) |
| Exposure | cache-busted re-GET + signature re-match + soft-404 comparison | signature reproduced on independent request, body differs from soft-404 baseline |
| TLS | second handshake observation | weakness reproduced (direct handshake evidence) |
| Listing / API docs | re-fetch + structural re-parse | structure reproduced |
| CMS / CVE | fingerprint-reliability review (generator meta vs asset `ver=`); **never exploitation** | never confirmed — stays suspected/informational with reliability note |
| Headers / cookies / auth indicators | none (configuration facts) | remain informational |

All verification stimuli are harmless GET markers/comparisons inside scope. No
POST/PUT/PATCH/DELETE, no form submission, no brute force, no data extraction.

## 5. Safe re-testing engine

`verification/retest.py`: per-finding cap (default 6 requests), unique markers,
records original vs verification observations **separately** (append-only evidence),
timestamps, method, limitations, reproducibility outcome. Inherits every global
safety control; re-validates DNS/authorization per request via `SafeFetcher`.

## 6. False-positive analysis

`false_positive.py` examines alternative explanations and emits a verdict:
`contradicted`, `not_reproducible`, `insufficient_evidence`, `blocked`,
`inconclusive`, `consistent`. Checks: signature/marker present in baseline or
without payload (static content), soft-404 equality, WAF/CDN block pages
(403/429 + known headers), rate limiting, cache headers, non-deterministic
baselines, redirect chains, framework error pages. Contradiction downgrades to
`rejected` with the contradicting evidence cited; a lone failed reproduction never
rejects.

## 7. Confidence engine (explainable, additive)

`confidence.py` — score = sum of documented factors (max 100):

| Factor | Max | Rationale |
| --- | --- | --- |
| Evidence directness | 30 | direct demonstration > signature > version/passive indicator |
| Reproducibility | 25 | ≥2 consistent observations required for confirmation |
| Independent verification | 25 | the core v3 guarantee; replay of detector earns 0 |
| Context consistency | 10 | technology/route/content-type fit |
| Alternative explanations | 10 | none found > plausible alternatives > contradiction |

Labels: high ≥70, medium 40–69, low <40. Weights are ordinal (directness and
independence dominate); benchmark results validate the thresholds, and any change
must be re-benchmarked. CONFIRMED is gated by the category criteria in §4, **not**
by the score alone. Every factor stores points + reason in `confidence_breakdown`.

## 8. AI layer (assistant, never authority)

Runs last. Six deterministic capabilities with optional Ollama narrative:
evidence interpreter, FP investigator, verification planner, remediation assistant,
report explainer, correlation analyst. Website-derived text is framed as untrusted
data (instruction-like sequences neutralized, length-bounded) before any model call.
Model output cannot change states/scores; ungrounded CVE references reject the
output (retained from v2). No external AI services; local Ollama only; full
functionality without AI.

## 9. Correlation, remediation, comparison

- Chains: steps carry finding IDs + evidence refs; status recomputed from current
  finding states after every change; confirmed only if all steps confirmed;
  hypothetical chains explicitly labeled; duplicate/circular links prevented.
- `remediation.py`: per-category, technology-aware guidance (root cause, fix, safe
  config example, official references, user verification steps). Never modifies the
  target.
- `comparison.py`: match by fingerprint across assessments of the same host.
  Buckets: new / persistent / resolved_verified / not_observed / severity_changed /
  confidence_changed. **RESOLVED requires the new assessment to have re-tested the
  affected endpoint and satisfied the category's negative verification criteria**;
  mere disappearance is `not_observed` (coverage-limited), never proof of a fix.

## 10. UX

Bilingual SPA (Arabic RTL default, English LTR toggle, persisted choice). Two
finding views: SIMPLE (plain language, severity, confidence, state, action) and
TECHNICAL (evidence, request/response metadata, verification history, limitations).
Workflow: add site → authorize → scan → progress → summary → findings → remediation
→ rescan → comparison. Coverage limitations shown per finding and per assessment.

## 11. Storage & Windows

New finding columns added via `PRAGMA table_info` + `ALTER TABLE ADD COLUMN`
(same pattern as the v2 key migration). `reset_stale()` recovery retained.
install/start/run_tests scripts retained, with startup checks improved.
`_incoming/` (byte-identical to `legacy/v0.2`, unreferenced) removed only at
packaging time after re-verification.

## 12. Threat model (product itself)

- Malicious target content → XSS in UI/reports: all rendering escapes (regression
  tested); CSP on API responses retained.
- Prompt injection via target content → AI: untrusted-data framing, no state
  authority, grounded-CVE filter.
- DNS rebinding / scope escape → retained per-request validation + pinning.
- Secret leakage via evidence → redaction before persistence (§3.3).
- Unauthorized scanning → mandatory authorization fields, scope allowlists,
  private-IP denial unless explicit lab mode.
- Local API exposure → loopback bind by default; multi-user auth documented as a
  prerequisite, not implemented (single-user product).