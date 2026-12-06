# Sentinel AI v3 — Confidence Model

Status: implemented (Phase 5), exercised by `tests/test_confidence.py`.

## What confidence means

Confidence answers one question: **how strongly does the recorded evidence
support this finding as classified?** It is deliberately separate from:

- **Severity** — potential impact if the weakness is real.
- **Verification status** — CONFIRMED / SUSPECTED / INFORMATIONAL /
  INCONCLUSIVE / UNABLE_TO_VERIFY / REJECTED.
- **Exploitability** — not_assessed / configuration_weakness / potential /
  demonstrated_read_only.
- **Coverage** — how much of the target was actually sampled.

A critical-severity finding can have low confidence (e.g. an unverified CVE
version match). A low-severity informational observation can have medium
confidence. The score **never** changes a finding's state: CONFIRMED is gated
by category verification criteria (see VERIFICATION_ENGINE.md), not by a number.

For REJECTED findings the score expresses confidence **in the rejection**.

## Factor model (weights sum to 100)

Every award is recorded with a human-readable reason in
`finding.confidence_breakdown`, so any score can be audited factor by factor.

| Factor | Weight | Why this weight |
|---|---|---|
| Directness | 30 | The largest single question is whether the evidence observes the claimed behavior itself (demonstrated injection, reproduced signature) or only an indirect indicator (a version string, a parameter name). Direct demonstration: 30. Direct observation awaiting confirmation: 20. Informational observation: 15. Indirect indicator: 10. |
| Reproducibility | 25 | A behavior seen on independent requests is far less likely to be a transient artifact, cache effect or sampling accident. Reproduced: 25. Partial/unstable: 10. Failed once: 5 (never 0-driven suppression). Informational single observation: 10. No reproduction: 0. |
| Independent verification | 25 | Repetition of the *same* probe proves little; a *different* stimulus meeting category criteria is what separates detection from confirmation. Criteria met (or contradiction produced): 25. Reclassified by re-test: 20. Ran but criteria unmet: 10. Mixed: 5. Not possible/blocked: 0. |
| Context consistency | 10 | Environment matters (content type, technology fingerprints, generic signatures) but is supporting evidence, never decisive on its own. Consistent without caveats: 10. Caveats noted: 5. Inconsistent: 0. No analysis: 5 (neutral). |
| Alternative explanations | 10 | Explicit false-positive analysis lists plausible alternatives and which are ruled out. All ruled out: 10. Some open: 5. Open alternatives after a failed confirmation (`not_confirmed`): 0. |

Directness + reproducibility + independence carry 80% of the weight because
they measure the evidence itself; context and alternatives carry 20% because
they are interpretive modifiers. These are engineering choices, documented
here so they can be challenged and tuned against benchmark results — not
claimed as validated truths.

## Labels

- `high`: score ≥ 70
- `medium`: 40–69
- `low`: < 40

Thresholds place "reproduced but unconfirmed" (typically 60–65) in medium and
"indirect indicator without dynamic verification" (typically 15–25) in low,
which matches the intended reading order for a non-technical owner.

## Worked examples (measured by tests)

| Case | Factors (D/R/I/C/A) | Score | Label |
|---|---|---|---|
| XSS confirmed via context parse | 30/25/25/10/5 (CSP open) | 95 | high |
| SQLi reproduced, criteria unmet | 20/25/10/10/0 | 65 | medium |
| CVE asset-version match | 10/0/0/10/5 | 25 | low |
| Verification blocked | 20/0/0/10/5 | 35 | low |
| Rejection by contradiction | 30/25/25/10/10 | 100 | high |
| Informational header observation | 15/10/0/5/10 | 40 | medium |

## Guarantees

- Deterministic: same evidence → same score (tested).
- Explainable: every factor award carries a reason string (tested).
- State-safe: `evaluate()` never mutates `status` (tested for all six states).
- Bounded: each award is clamped to its factor weight.
- The AI layer has no input into this computation.