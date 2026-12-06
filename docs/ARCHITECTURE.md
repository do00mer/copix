# Sentinel AI — Architecture

## Runtime topology

```
Browser (Arabic RTL SPA, /web)
   │  fetch /api/*  +  EventSource /api/assessments/{id}/stream
   ▼
FastAPI app (sentinel/api.py)  ── SQLite (WAL) + JSONL audit log
   │
   ▼
EngineManager (sentinel/engine.py) — one background thread per assessment
   │
   ▼
run_assessment()
   ├─ ScanContext (policy, profile, safety, fetcher, store, emitter)
   ├─ Stage 1 recon        sentinel/recon.py
   ├─ Stage 2 surface      sentinel/surface.py
   ├─ Stage 3 detection    sentinel/detection/* (10 modules)
   ├─ Stage 4 AI           sentinel/ai_agent.py
   ├─ Stage 5 correlation  sentinel/correlation.py
   ├─ Stage 6 validation   sentinel/validation.py
   └─ Stage 7 risk         sentinel/risk.py
```

Every outbound request goes through `SafeFetcher` (`sentinel/http_client.py`), which consults
`SafetyController` (`sentinel/safety.py`) and `scope.py` before opening a socket.

## Trust boundaries

| Boundary | Control |
| --- | --- |
| Operator → API | Authorization confirmation, authorizer identity, Pydantic validation |
| API → target URL | `canonical_path`, host/port/scheme/path allowlists, denied paths |
| Hostname → IP | mandatory re-resolution, all-addresses authorization, private/reserved blocking |
| IP → socket | connection pinned to the validated IP; TLS SNI/hostname verification preserved |
| Response → engine | size/time caps, HTML parse isolation, per-module exception isolation |
| AI → findings | deterministic analysis always runs; model output is grounded and rejected when ungrounded |
| Findings → report | severity/confidence/status kept separate; limitations and coverage always emitted |

## Scope model

`ScopePolicy` is a frozen dataclass built from a JSON-compatible dict. Hostnames are either exact
or `*.suffix` wildcards. Paths are canonicalized (percent-decoding up to three rounds, traversal
collapse, duplicate-slash collapse, backslash/control-char rejection) while preserving trailing
slashes because `/api/users/` and `/api/users` can be different routes. Denied paths take
precedence over allowed paths, and matching respects segment boundaries (`/admin` does not match
`/administrator`).

Local-lab mode (`allow_private_networks`) is the only way to reach private/loopback addresses;
`::1` is treated as loopback (not reserved) so local labs work while still requiring opt-in.

## DNS-rebinding defence

1. Parse and validate the URL (no network).
2. Resolve the hostname on every request (`resolve_target`).
3. Reject if any resolved address is unauthorized, non-public without lab mode, or outside
   `allowed_ip_ranges`.
4. Connect to the chosen validated IP with `http.client`, setting the Host header to the hostname
   and, for HTTPS, an SNI/`server_hostname` context with `CERT_REQUIRED` and `check_hostname=True`.

Because validation is repeated per request and the socket is pinned to the validated address, a
rebinding attacker cannot swap DNS between validation and connection.

## Non-destructive probe design

* `GET` only, no cookies, no credentials, no POST.
* Rate limiter enforces the configured requests/second; budget caps total requests.
* Markers are unique and harmless:
  * XSS: a unique angle-bracket marker; confirmed only when it is reflected unencoded.
  * SQLi: a single quote; only a database error signature marks it *Suspected*.
  * SSTI: `{{7919*3}}` / `${7919*3}`; confirmed only when `23757` is returned.
* Version- and header-based observations never upgrade to Confirmed.

## Findings lifecycle

1. Modules emit `Finding` dataclasses with evidence and a detection method.
2. `risk.prepare` de-duplicates by fingerprint and assigns stable `SEN-###` IDs.
3. `ai_agent.analyze` adds hypotheses that cite finding IDs; invented CVEs are discarded.
4. `correlation.run` builds chains; `refresh` downgrades chains when validation changes a step.
5. `validation.run` reproduces suspected issues; results carry `validated_by` / notes.
6. `risk.build_summary` computes severity/confidence/status counts, risk score, coverage and the
   explicit limitations list.

## Storage

SQLite (`data/sentinel.db`, WAL) holds assessments, findings, surface graph, events and audit rows.
`data/audit.jsonl` is an append-only mirror. `Store.reset_stale()` marks assessments left `running`
by a crash as `interrupted` on startup. The schema uses no SQLite-only types, so a PostgreSQL
adapter is a contained future change.

## Live updates

The engine emits events to SQLite; the UI polls `/api/assessments/{id}/events` and optionally
consumes `/api/assessments/{id}/stream` (SSE, `after=<event id>`). This keeps the browser
independent of worker threads and survives reconnects.

## Reports

`reports.generate_report` returns `(bytes, media_type, filename)` for `html|json|csv|pdf`.
HTML is a single self-contained document with escaped evidence; JSON bundles the full record;
CSV is one row per finding; PDF is generated with ReportLab (English text only because the
built-in fonts do not shape Arabic).
