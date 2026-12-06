# Sentinel AI v2.0 — Delivery Status

> **Superseded (historical).** This document records the **v2.0** baseline only. For the current
> v3.0 delivery status, measured benchmark results and the tested/partially-tested/untested
> capability matrix, see [`V3_RELEASE_REPORT.md`](V3_RELEASE_REPORT.md) and
> [`RELEASE_NOTES_v3.0.md`](RELEASE_NOTES_v3.0.md). Current suite: **277 passed**.

_Last verified: 2026-11-19. Test command: `.venv\Scripts\python.exe -m pytest -q` → **142 passed**._

This document lists what is implemented, how it is verified, what is intentionally missing and
which limitations remain. A feature is only marked "Done" when a test or a manual check backs it.

## Completed features

| Area | Feature | Evidence |
| --- | --- | --- |
| Authorization | Mandatory `authorization_confirmed` + `authorized_by`; rejected with HTTP 422 | `tests/test_api.py` |
| Scope | Exact + wildcard hosts, schemes, ports, allowed/denied paths, IP ranges | `tests/test_scope.py` |
| Scope | Path canonicalization, traversal/duplicate-slash/control-char handling, trailing-slash routes preserved | `tests/test_scope.py`, engine test (API endpoint reached) |
| DNS safety | All-address validation, private/loopback/reserved/multicast blocking, lab-mode opt-in (`::1` handled) | `tests/test_dns_safety.py` |
| DNS rebinding | Re-resolution per request + pinned-IP connection + TLS hostname verification | `tests/test_http_client.py` |
| HTTP safety | GET only, no cookies, no redirect following unless in scope, size caps, revalidation per request | `tests/test_http_client.py` |
| Rate limit / budget | Token-bucket rate limiter, hard request budget, `partial` status on exhaustion | `tests/test_safety.py`, `tests/test_engine.py` |
| Cancellation | Cancel before/during a scan; partial results persisted and labelled | `tests/test_engine.py`, `tests/test_api.py` |
| Audit | Per-request + control audit rows in SQLite and `audit.jsonl` | `tests/test_engine.py`, `tests/test_api.py` |
| Recon | Root/robots/sitemap, headers, cookies, TLS, technology fingerprinting, passive DNS | `tests/test_detection.py`, `tests/test_engine.py` |
| Surface | Bounded crawl, forms, parameters, JS routes (deduplicated), dependency graph, out-of-scope links | `tests/test_engine.py` |
| Detection | 10 modules: headers, cookies, tls, listing, cms, auth, cors, api, exposure, injection | `tests/test_detection.py` (positive + negative per module) |
| Exposure | `.env` / `.git` / backup paths with secret-value redaction | `tests/test_detection.py` |
| CMS / CVE | WordPress/Drupal/Joomla markers, plugin/theme versions, offline CVE matching | `tests/test_cve_intel.py`, `tests/test_engine.py` |
| AI layer | Deterministic hypotheses; optional Ollama; grounded output only; invented CVEs rejected | `tests/test_ai_agent.py` |
| Correlation | Candidate chains; Confirmed only when all steps confirmed; refresh after validation | `tests/test_correlation.py` |
| Validation | XSS reflection reproduction, SQL error signature, SSTI arithmetic reproduction | `tests/test_validation.py` |
| Findings | Stable IDs, fingerprint de-duplication, severity/confidence/status separation, CVSS when justified | `tests/test_engine.py`, `tests/test_reports.py` |
| Reports | HTML, JSON, CSV, PDF; escaping of hostile finding text | `tests/test_reports.py`, `tests/test_api.py` |
| API | Full lifecycle, filters/search, surface, events, SSE stream, audit, intel endpoints | `tests/test_api.py` |
| UI | Arabic RTL SPA: dashboard, new assessment, assessments list, live stages, findings detail/filters, CVE intel, help | Manual browser verification (see below) |
| Windows delivery | `install.bat`, `start.bat`, `run_tests.bat`, `requirements.txt`, `.env.example`, `scope.example.json` | Manual check |

## Intentionally not implemented

These are outside the safety contract of this release and are **not** hidden:

1. **DDoS / stress testing** — prohibited.
2. **Brute force / credential stuffing** — prohibited.
3. **Credential theft or user-data extraction** — prohibited.
4. **Persistence, backdoors, file/config modification, data deletion/change** — prohibited.
5. **Destructive exploitation** — prohibited.
6. **Any request outside the authorized scope** — blocked by design.
7. **Authenticated scanning** (cookies/tokens/POST) — not supported in v2.0; probes are cookie-less GETs.
8. **OWASP ZAP adapter** — the optional adapter from the specification was not built; the native engine
   is self-contained. No ZAP license/scope control is needed because ZAP is not used.
9. **PostgreSQL backend** — SQLite only; schema is portable but no adapter exists.
10. **Cloud AI** — no external model calls; only optional local Ollama.
11. **Multi-user authentication for the UI** — none; bind to loopback or front it with your own auth.
12. **Arabic text shaping in PDF** — PDF reports are English-only by design.

## Defects found and fixed during verification

| Defect | Impact | Fix |
| --- | --- | --- |
| IPv6 loopback `::1` treated as reserved | Local labs could not be scanned | Private/loopback addresses skip the reserved check and are governed by local-lab mode |
| `Emitter.log` bound the data dict to the stage argument | Assessment could crash with a SQLite binding error | Parameter order corrected to `(message, level, data, stage)` |
| WordPress plugin/theme version search only looked 12 chars ahead | Versions in normal asset URLs were missed | Search extends to the end of the asset URL token |
| Path canonicalization stripped trailing slashes | `/api/users/` became `/api/users`, so distinct routes 404'd | Trailing slashes are preserved (except root) |
| JS route extraction ran once per crawled page | Duplicate endpoint records and repeated fetches | Global route/endpoint dedupe plus a JS body cache |
| `findings.id` was the global primary key | A second assessment crashed on `SEN-001` | Composite `(assessment_id, id)` key plus an automatic legacy-schema migration |
| Live UI refresh only reloaded the record | Findings tab stayed at 0 after completion until a manual reload | Refresh reloads findings, surface, events and audit |
| Analysis tab passed a pre-joined string to `table()` | "rows.map is not a function" on the AI tab | Rows are passed as an array |

## Known limitations

* Coverage is bounded by page/depth/route/request budgets; findings outside the crawled surface are missed.
* Injection modules produce *Suspected* findings unless a harmless marker is reproduced; no exploitation.
* SQL error signatures are heuristic and may be absent when errors are suppressed.
* The offline CVE set has 7 curated entries (updated 2025-01-01); version matches are indicators only.
* JS route discovery is regex-based and misses endpoints built at runtime.
* Header/cookie observations describe the sampled responses, not every route.
* The AI narrative is disabled unless Ollama is running and `OLLAMA_MODEL` is set; even then it is
  explanatory and cannot override deterministic statuses.
* The local pytest labs advertise themselves as `localhost` and require local-lab mode; this is a
  test environment, not a production target.
* Absence of findings is explicitly reported as non-proof of security.

## Test inventory (142 tests)

| File | Focus |
| --- | --- |
| `test_scope.py` | URL normalization, host/path policy, redirect verdicts, scope files |
| `test_safety.py` | Rate limiter, budget, cancellation, blocking, audit stats |
| `test_dns_safety.py` | Address authorization, private/reserved blocking, lab mode, per-request resolution |
| `test_http_client.py` | GET semantics, cookie suppression, redirect policy, revalidation, truncation, TLS context |
| `test_detection.py` | Every module against the vulnerable lab and the clean control site |
| `test_validation.py` | Reproduction-based upgrades and non-upgrades |
| `test_correlation.py` | All-confirmed chain rule and refresh after validation |
| `test_ai_agent.py` | Grounding, invented-CVE rejection, model failure fallback |
| `test_cve_intel.py` | Version comparison, range matching, severity mapping, offline lookup |
| `test_reports.py` | Format magic bytes, escaping, JSON/CSV/PDF content |
| `test_engine.py` | Full pipeline, clean-site controls, passive profile, budget exhaustion, cancellation |
| `test_api.py` | HTTP contract, lifecycle, filters, reports, SSE, error codes |
| `test_store.py` | Per-assessment finding IDs and legacy schema migration |

## Manual verification log

* 2026-11-19 — `pytest -q`: 142 passed.
* 2026-11-19 — `install.bat` executed end-to-end: `.venv` reused, dependencies satisfied, `.env`
  created from `.env.example`.
* 2026-11-19 — `start.bat` executed on `SENTINEL_PORT=8011`: `/api/health` returned 200.
* 2026-11-19 — `run_tests.bat` executed: 142 passed.
* 2026-11-19 — Browser session against the local vulnerable lab on `http://localhost:8765`
  (local-lab mode): dashboard, new-assessment form, scope/DNS preview (`127.0.0.1`, `::1` shown
  with the lab warning), two full standard scans, live progress, findings list (31 findings),
  severity filter (critical → 2), CVE search (`CVE-2020-35489` → 1), evidence panel, surface tab,
  AI analysis tab, live log (34 events), report tab (54 audit rows), and all four report downloads
  (HTML/JSON/CSV/PDF) were exercised. Secret values in the `.env` finding were redacted.

