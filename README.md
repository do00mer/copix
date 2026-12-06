# Vulnexa AI v3.0 — منصة تقييم أمني قائمة على الأدلة · Evidence-driven security assessment

**Vulnexa AI** (formerly Sentinel AI) is a local-first, AI-assisted platform for **authorized** web application security
assessment. v3.0 is evidence-driven: every finding carries redacted, append-only evidence; suspected
issues are re-checked by an **independent** verification engine; confidence, severity, verification
state, exploitability and coverage are kept separate; and the UI is fully bilingual
(Arabic RTL / English LTR) with Simple and Technical views, remediation guidance and rescan comparison.

> **الاستخدام المصرح فقط.** لا تشغّل هذه الأداة إلا على أنظمة تملكها أو لديك تصريح كتابي صريح
> بتقييمها. الأداة غير تدميرية بطبيعتها، لكن سوء الاستخدام مسؤولية المشغّل.
>
> **Authorized use only.** Run Vulnexa AI only against systems you own or are explicitly authorized
> in writing to assess. The engine is non-destructive by design; misuse is the operator's responsibility.

---

## 1. The v3 pipeline

Each stage is visible live in the UI; AI runs **last** and never sets a finding's state.

1. **Recon** — bounded same-scope fetch of root / `robots.txt` / `sitemap.xml`, headers, cookies,
   TLS state, passive technology fingerprinting, passive DNS.
2. **Attack surface** — bounded in-scope crawl; forms, parameters, JS-derived endpoints, dependency
   graph, out-of-scope links (recorded, never fetched).
3. **Detection** — 10 modules emit **candidates with evidence only**:
   `headers_config`, `cookies`, `tls_config`, `listing`, `cms`, `auth`, `cors`, `api_security`,
   `exposure`, `injection`.
4. **Verification** — independent re-checks with fresh requests and new random markers/operands/
   origins (never a detector replay): HTML-context parsing for XSS, baseline/quote/arithmetic for
   SQLi, two random-operand expressions for SSTI, a second random origin for CORS, cache-busted
   recheck for exposure, re-handshake for TLS. Version-only CVE matches are never confirmed.
5. **Correlation** — evidence-bound candidate chains; a chain is confirmed only when every step is
   confirmed, otherwise it stays a labelled hypothesis.
6. **Risk** — de-duplication by stable fingerprint, `SEN-###` IDs, severity/confidence/state/
   exploitability separation, CVSS only when justified, coverage + explicit limitations.
7. **AI** — deterministic analysis always runs; an optional **local** Ollama model adds narrative.
   Output is grounded (invented CVEs/evidence rejected) and injection-hardened; it has no state authority.

### Six finding states

`confirmed` · `suspected` · `informational` · `inconclusive` · `unable_to_verify` · `rejected`.
Transitions follow explicit rules; every change records a reason plus evidence references. A failed
verification downgrades with reasons — candidates are never silently discarded, and the AI can never
upgrade a finding to `confirmed`.

### Explainable confidence

A documented weighted breakdown — directness (30), reproducibility (25), independent verification
(25), context consistency (10), alternative explanations (10) — shown per finding with the reason for
each awarded weight. Confidence never changes the verification state.

### Detection coverage (indicators, not exploitation)

| Area | What is checked |
| --- | --- |
| Security headers | CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy, COOP/CORP, banner disclosure |
| Cookies | `Secure`, `HttpOnly`, `SameSite`, prefix rules, over-broad `Domain`, session naming |
| TLS | Negotiated protocol, cipher strength, certificate expiry; refuses invalid certs (no downgrade) |
| Directory listing | Auto-index pages on already-crawled paths |
| CMS | WordPress/Drupal/Joomla markers, plugin/theme asset versions, version-based CVE matches (suspected) |
| Auth / Authz | Reachable admin/login, login forms without CSRF token, unauthenticated API reachability, IDOR-shaped refs |
| CORS | Arbitrary `Origin` reflection, wildcard + credentials, missing `Vary: Origin` |
| API | OpenAPI/Swagger exposure, unauthenticated JSON endpoints, version hints |
| Exposure | `.env`, `.git/HEAD`, backup/config files — secret **values redacted** |
| Injection | Reflected XSS marker, SQL error signatures, SSTI arithmetic reflection — confirmed only by independent reproduction |

### Deliberately not implemented

No DDoS/stress, no brute force/credential stuffing, no credential theft, no user-data extraction, no
persistence/backdoors, no file/config modification, no destructive exploitation, no way to leave the
authorized scope. Authenticated scanning (cookies/tokens/POST) is not supported: probes are cookie-less GETs.

---

## 2. Safety model (summary)

Full detail in [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md).

* Mandatory `authorization_confirmed` + `authorized_by` (API rejects otherwise).
* Scope policy: exact/`*.wildcard` hosts, schemes, ports, allowed/denied path prefixes (denied wins),
  optional IP ranges; path canonicalization before matching.
* **Per-request** DNS re-resolution; all resolved addresses must be authorized; private/loopback/
  reserved blocked unless operator enables local-lab mode; pinned-IP connection + TLS hostname
  verification (DNS-rebinding defence); out-of-scope redirects never fetched.
* GET-only, no cookies, no bodies, no form submission; rate limit (default 2 req/s) + hard budget
  (default 150); timeouts + cooperative cancellation; partial results labelled.
* Secret redaction **before** persistence (JWT/Bearer/Basic/`KEY=value`, sensitive query params,
  recursive structured redaction, bounded snippets).
* Append-only evidence envelopes (`EV-…`) with provenance; full audit trail (`data/audit.jsonl` + SQLite).
* AI: local-only Ollama, untrusted-data framing, injection-pattern neutralization, grounding checks.

---

## 3. Requirements

* Windows 10/11 (tested on 10.0.18362, x64); Python **3.11+** (tested 3.13).
* Offline operation works out of the box (bundled CVE subset). Optional: local
  [Ollama](https://ollama.com/) for narrative AI; optional NVD API key for live lookups.

## 4. Install / run / test (Windows)

```bat
install.bat      :: creates .venv, installs requirements.txt, copies .env.example -> .env
start.bat        :: http://127.0.0.1:8000/ (opens browser)
run_tests.bat    :: pytest suite
```

Manual equivalents:

```bat
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
.venv\Scripts\python.exe -m uvicorn sentinel.api:app --host 127.0.0.1 --port 8000
.venv\Scripts\python.exe -m pytest -q
```

The server binds loopback by default and has **no multi-user login**; put it behind your own
auth/reverse proxy before exposing it to untrusted networks.

## 5. Tests & benchmark (measured, not assumed)

* The repository includes a pytest suite covering vulnerable, clean-control and holdout local labs (`tests/lab/server.py`) through the safety-controlled client. Run it locally or review the CI results before relying on a release.
* Benchmark: `.venv\Scripts\python -m tests.benchmark.run_benchmark --runs 3`.
  The benchmark report contains the previously recorded lab measurements; these have not been independently re-run as part of this repository packaging pass. Per-module precision/recall/F1 and the
  holdout results are in [`docs/BENCHMARK_METHODOLOGY.md`](docs/BENCHMARK_METHODOLOGY.md) and
  `tests/benchmark/results.json`. These are lab results, not a claim about arbitrary internet targets.

> A successful scan is not proof of detection quality: every module has negative tests, and findings
> remain indicators unless independently reproduced.

## 6. Configuration (`.env`)

| Variable | Default | Meaning |
| --- | --- | --- |
| `SENTINEL_DATA_DIR` | `./data` | SQLite DB, audit log, reports |
| `SENTINEL_HOST` / `SENTINEL_PORT` | `127.0.0.1` / `8000` | Web server binding |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | Local model endpoint |
| `OLLAMA_MODEL` | *(empty)* | Empty disables the model; deterministic analysis still runs |
| `OLLAMA_TIMEOUT` | `45` | Model request timeout (s) |
| `SENTINEL_NVD_ONLINE` | `false` | Enable live NVD lookups |
| `NVD_API_KEY` | *(empty)* | Raises NVD rate limit |
| `SENTINEL_USER_AGENT` | `VulnexaAI/3.0 …` | Sent with every request |

`scope.example.json` shows a complete scope policy.

## 7. Using the UI (bilingual)

Toggle **English / عربي** (RTL↔LTR) and **Simple / Technical** views; both persist locally.

1. **New assessment** — target URL, authorizer, optional program/policy; confirm authorization;
   choose a profile: `passive` (1 page, no active probes), `standard` (25 pages, depth 2, 6 probe
   params — default), `deep` (60 pages, depth 3, 12 probe params). Narrow hosts/paths/ports/IPs;
   enable local-lab mode only for systems you own. Preview scope + DNS before starting.
2. **Assessment view** — tabs: Overview, Findings, Attack surface, **Remediation plan**,
   **Rescan comparison**, AI analysis, Live log, Report & audit.
   * *Simple view* shows plain-language "what does this mean / what should I do" (Arabic or English).
   * *Technical view* adds confidence score + breakdown, verification history with evidence refs,
     state reason, exploitability, coverage note and raw redacted evidence.
3. **Remediation plan** — prioritized, per-category guidance (Arabic plain summary + English fix
   steps, config example, official references). **Guidance only — Vulnexa AI never modifies the target.**
4. **Rescan comparison** — match a newer run against an older one of the same host. Buckets: new /
   persistent / severity_changed / confidence_changed / **resolved_verified** / not_observed.
   `resolved_verified` requires an active re-test of the affected path plus satisfied negative
   criteria; mere disappearance is `not_observed` and is never presented as proof of a fix.
5. **CVE intelligence** — offline DB with NVD/CISA KEV/GHSA provenance, KEV flags and a staleness
   banner; matches produce `suspected` only.

## 8. Reports

HTML / JSON / CSV / PDF, each including coverage, limitations, chains, redacted evidence, state
reasons, verification history, confidence breakdown and the prioritized remediation plan.
PDF is English-only (Arabic is not shaped); HTML/JSON/CSV are Arabic-aware.

## 9. Project layout

```
sentinel/
  api.py            FastAPI: lifecycle, SSE, findings, remediation, compare, reports
  engine.py         7-stage orchestration, persistence, cancellation
  recon.py          Stage 1 — passive recon
  surface.py        Stage 2 — bounded crawl, forms, params, graph
  detection/        Stage 3 — 10 candidate modules
  verification/     Stage 4 — independent strategies + safe re-tester (context, reflection, retest)
  correlation.py    Stage 5 — evidence-bound candidate chains
  risk.py           Stage 6 — de-dup, IDs, scoring, summary
  ai_agent.py       Stage 7 — deterministic + optional grounded, injection-hardened Ollama
  evidence.py       Append-only envelopes, redaction, provenance
  confidence.py     Explainable weighted confidence
  false_positive.py Alternative-explanation / non-suppression analysis
  comparison.py     Rescan buckets with verification-gated resolution
  remediation.py    Per-category guidance catalog (guidance only)
  cve_intel.py      Multi-source offline CVE DB + staleness
  scope.py / safety.py / http_client.py   Scope+DNS, rate/budget/audit, pinned-IP GET client
  store.py          SQLite (WAL)
  reports.py        HTML / JSON / CSV / PDF
  intel/cve_db.json Curated offline CVE subset (NVD/CISA KEV/GHSA)
web/                Bilingual RTL/LTR single-page UI (vanilla HTML/CSS/JS)
tests/              Pytest suite + local labs + permanent benchmark
docs/               Architecture, verification, confidence, FP policy, benchmark, security, release
legacy/v0.2         Original Streamlit project (preserved)
```

## 10. Known limitations (honest)

1. Unauthenticated only; authenticated/state-changing flows out of reach by design.
2. Indicators, not exploits; injection confirmed only by independent harmless reproduction.
3. Small offline CVE subset (12 curated entries); staleness surfaced; live NVD optional/off.
4. Bounded crawl; regex-based JS analysis misses dynamic endpoints.
5. No ZAP/DAST integration; native engine is self-contained.
6. SQLite single node; no PostgreSQL adapter.
7. AI optional and local; deterministic path is the source of truth.
8. PDF English-only; UI bilingual (ar RTL / en LTR).
9. No built-in UI authentication; bind loopback or add your own.
10. Absence of findings ≠ security; coverage/limitations always reported.

See [`docs/V3_RELEASE_REPORT.md`](docs/V3_RELEASE_REPORT.md) for the tested / partially-tested /
untested capability matrix and [`docs/RELEASE_NOTES_v3.0.md`](docs/RELEASE_NOTES_v3.0.md) for changes.

## 11. Troubleshooting

* **Port in use** — set `SENTINEL_PORT` or stop the other process.
* **Blocked private address** — expected; enable local-lab mode only for systems you own.
* **`dnspython` missing** — recon falls back to the system resolver with fewer passive records.
* **Ollama errors** — leave `OLLAMA_MODEL` empty; the scan continues deterministically.
* **Empty PDF** — ensure `reportlab` installed (`pip install -r requirements.txt`).