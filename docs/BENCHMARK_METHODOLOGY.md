# Sentinel AI v3 — Benchmark Methodology

Status: implemented (Phase 6). Latest measured results:
`tests/benchmark/results.json` (regenerate with the command below).

## What is measured

| Metric | Definition | Target |
|---|---|---|
| Confirmed precision | Confirmed findings matching a ground-truth item / all confirmed findings (vulnerable + holdout sites) | ≥ 0.95 |
| Clean FP rate | Material findings (confirmed or suspected) per clean-control run | ≤ 0.02 |
| Reproducibility | Ground-truth items found with the expected state in EVERY run / all items | ≥ 0.95 |
| Forbidden violations | Findings violating a trap rule (e.g. confirmed XSS on encoded reflection) | 0 |
| Per-module precision / recall / F1 | TP = expected items matched with correct state; FP = material findings matching no expected item; FN = expected items not matched | reported |

These are **engineering targets, not assumed achievements**. The harness
reports measured pass/fail; the pytest gate
(`tests/benchmark/test_benchmark.py`) fails on any regression.

## Definitions and counting rules

- **Material finding**: status `confirmed` or `suspected`. Informational,
  rejected, inconclusive and unable-to-verify items are tracked separately and
  are NOT counted as false positives — honest uncertainty and honest
  observations are not errors.
- A finding that matches a ground-truth item but with the wrong state is a
  **state mismatch** (counts against recall/reproducibility, not precision).
- Matching is by module + URL path (empty path normalized to `/`) + optional
  parameter / tag / CVE. Random probe tokens in URLs never affect matching.
- Clean-control informational observations (e.g. missing HSTS on plain HTTP)
  are legitimate and excluded from the FP rate by the material definition.

## Suites

- `tests/fixtures/vulnerable/manifest.json` — development lab
  (`tests/lab/server.py`, site `vuln`): 15 ground-truth items across injection
  (XSS/SQLi/SSTI), exposure, CORS, listing, API, CMS/CVE indicators.
- `tests/fixtures/clean/manifest.json` — clean control (site `clean`): zero
  material findings allowed.
- `tests/fixtures/holdout/manifest.json` — **holdout** (site `holdout`):
  renamed endpoints (`/render`, `/lookup`, `/assets/`, `/swagger.json`) plus
  deliberate traps: HTML-encoded reflection (`/safe`), static SSTI product
  (`/static`), allowlist CORS at root. The holdout is not used to tune
  detectors; it measures generalization of the pipeline.

All labs run on 127.0.0.1 through the `localhost` hostname with local-lab mode,
exercising the real scope/DNS/safety gate. No external network is contacted.

## Procedure

```
python -m tests.benchmark.run_benchmark --runs 3
```

Each run is a full standard-profile assessment through the real engine
(recon → surface → detection → evidence → verification → FP analysis →
confidence → correlation → risk → AI). Results are aggregated across runs and
written to `tests/benchmark/results.json` with a timestamp. The pytest suite
additionally runs a 2-run gate per site on every test execution.

## Latest measured results (3 runs per site, standard profile)

- Confirmed precision: **1.000** (target ≥ 0.95) — PASS
- Clean FP rate: **0.0 per run** (target ≤ 0.02) — PASS
- Reproducibility: **1.000** on vulnerable and holdout (target ≥ 0.95) — PASS
- Forbidden violations: **0** — PASS
- Per-module precision/recall/F1: 1.000 for api, cms, exposure, injection,
  listing on both vulnerable and holdout sites; cors 1.000 on vulnerable.

## Honest limitations

- The suites are **local synthetic labs**, not a sample of the real internet.
  Passing these targets demonstrates pipeline correctness and stability on
  known positives/negatives; it does not prove 95% precision on arbitrary
  production websites. Real-world precision requires a labeled field corpus,
  which this release does not include.
- The sample is small (15 + 9 ground-truth items, 3 runs). Confidence
  intervals are wide; the reproducibility metric is exact for these suites.
- The labs simulate SQL interpolation and template evaluation semantics
  faithfully enough for the verification logic (quote balancing, arithmetic,
  random-operand evaluation), but they are not real database/template engines.
- Blind SQLi, time-based attacks, authenticated flows, DOM XSS and
  browser-executed exploits are out of scope by safety policy and therefore
  absent from the benchmark.
- CVE matching is measured as an indicator (suspected), never as confirmed
  exploitability; the benchmark enforces that distinction.

## Extending the benchmark

Add a lab site or extend an existing one, then add ground-truth items to the
matching manifest. Never add an expected item that the current engine cannot
observe without also recording it as a known gap — the manifest is truth about
the lab, not about the scanner. Trap rules (`forbidden`) encode the
false-positive policy from FALSE_POSITIVE_POLICY.md.