# Sentinel AI v3 — Verification Engine

Status: implemented (Phase 4). All behavior described here is exercised by
`tests/test_verification.py` and `tests/test_retesting.py` against the local
vulnerable/clean labs. No benchmark target is claimed by this document.

## Purpose

Detection produces **candidates**. Only the verification engine may promote a
candidate to `CONFIRMED`, and only when category-specific criteria are met by an
**independent** stimulus — different logic and/or different input than the
original detector. Replaying the detector's exact request is never verification.

## Pipeline position

```
detection → evidence normalization → context analysis → independent verification
          → (Phase 5: false-positive analysis → confidence) → correlation/risk → AI
```

Code: `sentinel/verification/` (`__init__.py` orchestrator, `context.py`,
`strategies.py`, `reflection.py`, `retest.py`).

## Safe re-testing (`SafeRetester`)

- Every request passes the same gate as detection: per-request DNS
  re-resolution, all-address authorization, scope/scheme/port/path checks,
  TLS hostname verification, no out-of-scope redirects, GET only, no cookies.
- Per-finding cap: **6 requests** on top of the global request budget.
- Budget exhaustion, scope blocks and network failures produce a `blocked`
  verdict — never a silent pass or a false confirmation.
- Cancellation (`ScanCancelled`) propagates immediately.
- Every re-test response is appended to the finding's evidence as a new
  observation with `provenance.stage = "retest"`. Original detection evidence
  is never modified or removed (append-only, tested).

## Context analysis (pre-verification)

`context.analyze` records environmental consistency as a derived evidence item:
observed technologies, content type, generic SQL signatures, template-engine
fingerprints, asset-query version reliability, whether the URL was crawled.
Notes inform the explanation; they never by themselves confirm or reject.

## Per-category confirmation criteria

| Category | Independent stimulus | Confirms only when | Never confirms on |
|---|---|---|---|
| Reflected XSS | Two **fresh** random markers `"<token><sentinel{token}>` | Both responses parse the marker as a real element / event attribute / `javascript:` URL (executable context) | Substring reflection; encoded output; attribute/text/comment/textarea reflection; script-data reflection without demonstrated JS breakout |
| SQL injection (error-based) | Baseline vs `'` vs `''` vs arithmetic `(n+1)-1` | Signature reproduced **and** (balanced quotes restore baseline status without signature **or** arithmetic body equals baseline) | Error signature alone; signature present in baseline; signature word inside reflected input |
| SSTI | Two **random-operand** expressions, `{{a*b}}` and `${c*d}` | Both evaluated: product present, raw syntax consumed, product absent from baseline | Fixed-constant match; static content containing the number; mere reflection |
| CORS | A **second, different** random origin | Origin reflected **and** `Access-Control-Allow-Credentials: true` | Single-origin reflection; allowlist behavior; reflection without credentials (→ informational) |
| Sensitive file exposure | Cache-busted re-GET (`?svrecheck=<rand>`) | File-type signature matcher reproduces on the independent request | A single 200 response; soft-404 lookalikes |
| TLS weakness | Fresh handshake | Same failure / deprecated protocol / weak cipher / expiry re-observed | — |
| Directory listing | Independent re-fetch | Index structure re-parsed | — |
| Public API docs | Independent re-fetch | Spec re-parsed or Swagger UI present | — |
| CVE / version match | **None — no exploitation is ever attempted** | Never dynamically confirmed; fingerprint reliability reviewed (generator/header vs asset query string) | Version match alone |

Script execution, data extraction, authentication bypass and state change are
**never** attempted. Confirmed XSS/SQLi/SSTI/CORS carry exploitability
`potential`; confirmed exposure carries `demonstrated_read_only`; confirmed
TLS/listing/API-docs carry `configuration_weakness`.

## State transition rules (tested)

| Strategy verdict | Resulting state | Rationale |
|---|---|---|
| `confirmed` | CONFIRMED | Category criteria met, reproduced, evidence recorded |
| `contradicted` | REJECTED | Evidence invalidates the candidate (inert reflection, baseline signature, allowlist CORS, static SSTI match) |
| `downgrade_informational` | INFORMATIONAL | Real observation, not a vulnerability (CORS without credentials) |
| `inconclusive` | INCONCLUSIVE | Mixed/unstable signals; manual review needed |
| `not_reproduced` | INCONCLUSIVE | One failed reproduction never auto-suppresses a candidate |
| `blocked` | UNABLE_TO_VERIFY | Safety controls, budget or network prevented testing; reason recorded in `coverage_note` |
| `not_confirmed` | stays SUSPECTED | Reproduced but confirmation criteria unmet; alternative explanations remain |
| `not_applicable` | stays SUSPECTED | No safe dynamic test exists (version/intel indicators, unknown categories); candidate preserved, never discarded |

Additional guarantees:

- The orchestrator itself never upgrades a state; only a strategy verdict with
  recorded evidence refs can produce CONFIRMED. AI has no role in this stage.
- Every transition appends a `verification_history` entry (stage, method,
  verdict, explanation, evidence refs, timestamp) and a derived evidence item
  referencing the underlying observations.
- Informational findings receive a coverage note ("Observation of sampled
  responses only.") without sending any request.
- Already-confirmed findings pass through untouched.

## Reflection context classification

`reflection.py` parses responses with the standard-library HTML parser and
classifies where the marker actually lands:

- **Executable**: parsed element, `on*` event attribute, `javascript:` URL.
- **Unproven**: script data (JS breakout not demonstrated).
- **Inert**: plain attribute, text node, comment, inert container
  (`textarea`, `title`, `style`, `template`, `noscript`, `xmp`, `iframe`),
  HTML-encoded output.

Malformed HTML never aborts verification; parsing is bounded to 400 KB.

## Known limitations

- XSS confirmation demonstrates HTML injection into an executable context, not
  script execution (no browser is used). CSP may still block exploitation;
  exploitability stays `potential`.
- Error-based SQLi verification cannot confirm blind/boolean/time-based cases;
  those remain suspected or informational. Timing attacks are out of scope by
  policy.
- CORS confirmation does not demonstrate authenticated data exposure (no
  credentials are ever sent).
- Verification samples the affected endpoint only; coverage notes say so.