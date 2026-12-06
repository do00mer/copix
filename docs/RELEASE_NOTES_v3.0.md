# Sentinel AI v3.0.0 — Release Notes

_2026-11-21 · Supersedes v2.0 (baseline preserved at git tag `v2.0-baseline`)._

## Highlights

* **Evidence-driven pipeline.** Recon → Surface → Detection → Verification → Correlation →
  Risk → AI (last). Every finding carries append-only, redacted evidence with provenance.
* **Independent verification.** Re-checks use fresh requests and new random markers/operands/
  origins — never a detector replay. Version-only CVE matches are never confirmed.
* **Six honest states.** confirmed / suspected / informational / inconclusive / unable_to_verify /
  rejected, with explicit transition rules and a recorded reason + evidence refs per change.
  The AI can never upgrade a finding to confirmed.
* **Explainable confidence.** A documented weighted breakdown (directness, reproducibility,
  independent verification, context consistency, alternative explanations) kept separate from
  severity, state, exploitability and coverage.
* **False-positive discipline.** Failed verification downgrades with reasons; candidates are never
  silently discarded. Rescan disappearance is `not_observed`, not proof of a fix.
* **Permanent benchmark.** Vulnerable + clean-control + holdout labs with per-module
  precision/recall/F1 and measured gates. v3.0 measured: confirmed precision 1.0, clean FP 0.0,
  reproducibility 1.0, forbidden violations 0 (3 runs/site, local labs).
* **Multi-source CVE intel.** Offline DB with NVD / CISA KEV / GHSA provenance, KEV flags, version
  ranges and a 180-day staleness policy surfaced in the UI; live NVD opt-in.
* **Hardened local AI.** Six capabilities (evidence interpreter, FP investigator, verification
  planner, remediation assistant, report explainer, correlation analyst); prompt-injection
  neutralization; grounding rejects invented CVEs/evidence; deterministic engine works without AI.
* **Bilingual product UX.** Arabic RTL + English LTR, Simple and Technical views, per-category
  remediation guidance (guidance only — never modifies the target), and rescan comparison with
  verification-gated `resolved_verified`.
* **Explainable reports.** HTML/JSON/CSV/PDF now include state reasons, verification history with
  evidence refs, confidence breakdown and a prioritized remediation plan.

## Safety (unchanged guarantees, re-verified)

GET-only, cookie-less, no form submission, no state-changing verbs; per-request scope + DNS
re-validation with pinned-IP rebinding defence; out-of-scope redirects never fetched; rate limit +
hard budget + cancellation; secret redaction before persistence; full audit trail; loopback default.

## Fixes / behaviour changes

* Finding fingerprints normalized to path + query-keys (random probe markers dropped) so the same
  issue matches across rescans; unchanged labs now compare as fully persistent.
* Removed the v2 reflect-and-confirm validator; detectors emit candidates only.
* Soft-404 / weak-indicator false positives eliminated (regression-tested).
* CORS finding URL canonicalized for stable matching.

## Packaging

* Version bumped to **3.0.0** (API `/api/health`, User-Agent, docs).
* Removed the `_incoming/` staging duplicate after byte-level re-verification against the
  preserved, git-tracked `legacy/v0.2`.
* Windows `install.bat` / `start.bat` / `run_tests.bat` verified this release.

## Upgrade notes

* No schema migration required for existing stores; new fields (verification history, confidence
  breakdown, remediation, comparison) are additive. Older assessments simply lack the new
  explainability fields and render with graceful fallbacks.
* `OLLAMA_MODEL` empty (default) runs the deterministic engine; set it to enable local narrative.
* Reports/UI remain local-only; no telemetry, no cloud AI.

## Known limitations

Unauthenticated-only; bounded crawl/JS regex coverage; small offline CVE subset; SQLite single
node; no built-in UI auth; English-only PDF; absence of findings ≠ security. See
`V3_RELEASE_REPORT.md` for the tested / partially-tested / untested matrix.