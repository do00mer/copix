# Sentinel AI v3 — Security Model

This document describes the safety and security guarantees of the platform itself: what it
will never do to a target, how it constrains every outbound request, how it protects the
operator's data, and how it resists manipulation by the scanned website. It complements
`V3_ARCHITECTURE.md` (pipeline), `VERIFICATION_ENGINE.md` (independent re-checks) and
`FALSE_POSITIVE_POLICY.md` (state transitions).

Scope of the word "security" here: (a) safety of the **target** (non-destructive, in-scope,
read-only), (b) safety of the **operator** (no secret leakage, no unsafe defaults), and
(c) integrity of the **assessment** (evidence-bound, injection-resistant, honest states).

---

## 1. Target safety — hard guarantees

These are enforced in code, not by convention. Each has a regression test.

| Guarantee | Enforcement | Test |
| --- | --- | --- |
| Read-only HTTP | `SafeFetcher` issues only `GET` (`http_client.py` `putrequest("GET", …)`); no request body is ever built or sent | `tests/test_http_client.py` |
| No state-changing verbs | No `POST/PUT/PATCH/DELETE` path exists in the client; the lab's `do_POST` returns a marker and is never called by the engine | `tests/test_http_client.py`, `tests/test_safety.py` |
| No cookies / credentials | The client never stores or sends `Cookie` headers; no session jar exists | `tests/test_http_client.py` |
| No form submission | Surface mapping records forms as graph nodes only; it never submits them | `tests/test_engine.py` |
| No brute force / stuffing / DoS | Token-bucket rate limit (default 2 req/s) + hard request budget (default 150); exhaustion yields `partial`, never a flood | `tests/test_safety.py` |
| No exploitation / payload escalation | Injection probes are single harmless markers; verification re-tests with fresh random markers, never weaponised payloads | `tests/test_verification.py`, `tests/test_retesting.py` |
| No user-data extraction | Exposure findings redact secret **values**; only variable names / signatures are kept | `tests/test_evidence.py`, `tests/test_detection.py` |
| No target modification | Remediation is guidance only (`remediation.NOTE`); the engine has no write path to the target | `tests/test_remediation.py` |
| Cancellation | Cooperative cancel at every stage; partial results persisted and labelled `partial`/`interrupted` | `tests/test_engine.py`, `tests/test_api.py` |

The default unauthenticated profile therefore cannot alter remote application state: it only
reads publicly reachable responses with harmless query markers.

## 2. Scope containment — every request is re-authorized

Authorization is not a one-time check at scan start. `SafeFetcher` re-validates before **each**
outbound request:

1. **Authorization gate** — the API rejects an assessment unless `authorization_confirmed=true`
   and `authorized_by` is non-empty (`api.py`, HTTP 422 otherwise).
2. **Host / scheme / port / path policy** — `ScopePolicy` allows exact hosts or explicit
   `*.sub.example.com` wildcards, allowed schemes/ports, allowed path prefixes and denied
   prefixes (denied wins). Paths are canonicalized (percent-decode, traversal collapse,
   duplicate-slash collapse, control-char/backslash rejection) before matching.
3. **DNS re-resolution per request** — the hostname is resolved again for every request; **all**
   returned addresses must be authorized. Private, loopback, link-local, multicast, reserved and
   unspecified addresses are blocked unless the operator explicitly enables local-lab mode
   (`allow_private_networks`), which is intended only for operator-owned training labs.
4. **DNS-rebinding defence** — the TCP connection is pinned to the validated IP while TLS
   SNI/hostname verification is retained, so a name that re-resolves to a different address
   mid-scan cannot redirect the connection.
5. **Redirect control** — redirects are evaluated against scope *before* being followed;
   out-of-scope redirects are recorded and never fetched.
6. **IP-range pinning (optional)** — when `allowed_ip_ranges` is set, every resolved address must
   fall inside it.

Tests: `tests/test_scope.py`, `tests/test_dns_safety.py`, `tests/test_http_client.py`.

## 3. Operator data protection — redaction before persistence

Secrets are redacted **before** anything is written to SQLite, reports or the UI:

* `evidence.redact_text` masks JWTs, `Bearer`/`Basic` credentials and `KEY=value` assignments.
* `evidence.redact_url` masks sensitive query parameters (token/key/password/… names).
* `evidence._redact_value` recursively redacts sensitive keys in structured evidence and bounds
  snippet size (`MAX_SNIPPET`), so a large or secret-laden response cannot be stored verbatim.
* Exposure findings keep variable **names** (e.g. `DB_PASSWORD=<redacted>`) but never values.
* Passwords, tokens, cookies and secret values are never stored unnecessarily; the audit log
  records request metadata (method, URL, status, timing, block reason), not response secrets.

Tests: `tests/test_evidence.py`, `tests/test_detection.py`, `tests/test_reports.py`.

## 4. Assessment integrity — evidence, independence, honest states

* **Evidence envelope** — every observation is stored as an append-only envelope
  `{evidence_id: EV-<sha256[:12]>, kind: observation|derived, provenance, data}` with redacted,
  bounded data. Findings reference evidence ids; nothing is asserted without a reference.
* **Independent verification** — the verification stage never replays a detector. It issues
  fresh requests with new random markers / operands / origins and parses context (HTML context
  for XSS, baseline/quote/arithmetic for SQLi, two random-operand expressions for SSTI, a second
  random origin for CORS, cache-busted recheck for exposure, re-handshake for TLS). Version-only
  CVE matches are never dynamically confirmed.
* **Six states** — `confirmed / suspected / informational / inconclusive / unable_to_verify /
  rejected`, with explicit transition rules (`models.py`). Every transition records an
  explanation plus evidence refs (`record_verification`). The AI layer can never upgrade a
  finding to `confirmed`.
* **Separated axes** — severity, confidence, verification state, exploitability and coverage are
  distinct fields; confidence is an explainable weighted breakdown (`confidence.py`), not an
  arbitrary score, and never changes the state.
* **No silent suppression** — a failed verification downgrades to `inconclusive`/`rejected` with
  reasons; it never deletes the candidate. Disappearance in a rescan is `not_observed`, never
  `resolved_verified`, unless active re-test + coverage + negative criteria hold
  (`comparison.py`).

Tests: `tests/test_evidence.py`, `tests/test_verification.py`, `tests/test_retesting.py`,
`tests/test_confidence.py`, `tests/test_false_positive.py`, `tests/test_comparison.py`.

## 5. Adversarial website content — prompt-injection resistance

The scanned site is an adversary: its HTML/JS/headers may try to steer the AI layer. Defences in
`ai_agent.py`:

* All target-derived strings are framed as **UNTRUSTED DATA** in the model prompt, with an
  explicit instruction that they carry no authority.
* `_INJECTION_PATTERNS` neutralizes instruction-like sequences (role overrides, "ignore previous
  instructions", system-prompt markers, tool/JSON fences) before they reach the model.
* `_sanitize_evidence` recursively sanitizes and truncates untrusted strings
  (`MAX_UNTRUSTED_STRING`), so oversized or crafted payloads cannot dominate the context.
* The model has **no state authority**: its output is explanatory only. Grounding checks reject
  any CVE or evidence id not present in the scan data; the deterministic engine runs fully
  without the model and is the source of truth for states.
* Only a **local** Ollama endpoint is contacted; no cloud AI, no target data leaves the machine.

Tests: `tests/test_ai_agent.py`.

## 6. Platform / deployment security

* **Loopback by default** — the server binds `127.0.0.1`; there is no multi-user login. Exposing
  it to untrusted networks requires the operator's own auth/reverse proxy (documented in README).
* **Offline-first** — bundled CVE subset (NVD/CISA KEV/GHSA provenance, staleness policy 180
  days); live NVD is opt-in (`SENTINEL_NVD_ONLINE`) and off by default.
* **Audit trail** — every request, block and control action is written to `data/audit.jsonl` and
  the SQLite audit table; reports embed the audit trail for review.
* **Report escaping** — hostile finding text is HTML-escaped in HTML reports and the UI (`esc`),
  preventing stored-XSS via a scanned site's reflected content.
* **No destructive packaging** — the original v0.2 project is preserved under `legacy/`; nothing
  was deleted without review.

## 7. Residual risks (honest)

* Unauthenticated-only coverage: authenticated flows and state-changing logic are out of reach.
* Bounded crawl/JS regex analysis misses dynamically generated endpoints.
* The offline CVE subset is small; a stale DB can miss recent advisories (staleness is surfaced).
* Single-node SQLite; no built-in UI authentication; PDF is English-only.
* Absence of findings is never proof of security; coverage and limitations are always reported.

These are documented limitations, not hidden gaps; see `V3_RELEASE_REPORT.md` for the
tested / partially-tested / untested capability matrix.