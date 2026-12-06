"""Stage 5 — Intelligent correlation: link indicators into candidate attack chains.

A chain is only marked Confirmed when *every* step is confirmed. Otherwise it is
reported as Suspected (or Informational) and explicitly labeled hypothetical.
Every step carries its finding ID and the evidence IDs it rests on.
"""
from __future__ import annotations

from . import evidence
from .context import ScanContext
from .models import Finding, SEVERITY_ORDER
from .models import utc_now


def _with_tag(findings: list[Finding], *tags: str) -> list[Finding]:
    return [f for f in findings
            if f.status not in ("false_positive", "rejected") and any(tag in f.tags for tag in tags)]


def _header_finding(findings: list[Finding], needle: str) -> list[Finding]:
    return [f for f in findings
            if f.module == "headers" and needle in f.title and f.status not in ("false_positive", "rejected")]


def _evidence_ids(finding: Finding) -> list[str]:
    return [item["evidence_id"] for item in finding.evidence
            if evidence.is_normalized(item)]


def _chain_status(statuses: list[str]) -> str:
    if statuses and all(status == "confirmed" for status in statuses):
        return "confirmed"
    if any(status in ("confirmed", "suspected") for status in statuses):
        return "suspected"
    return "informational"


def _chain_note(status: str) -> str:
    if status == "confirmed":
        return "All steps are confirmed by read-only evidence."
    return "Not all steps are confirmed; this chain is a hypothesis, not a proven exploit."


def _make_chain(chain_id: str, title: str, steps: list[Finding], narrative: str,
                impact: str, tags: list[str]) -> dict:
    unique: list[Finding] = []
    seen: set = set()
    for step in steps:
        key = step.id or id(step)
        if key in seen:
            continue
        seen.add(key)
        unique.append(step)
    steps = unique
    status = _chain_status([step.status for step in steps])
    return {
        "id": chain_id,
        "title": title,
        "status": status,
        "hypothetical": status != "confirmed",
        "narrative": narrative,
        "impact": impact,
        "tags": tags,
        "steps": [
            {
                "finding_id": step.id,
                "title": step.title,
                "status": step.status,
                "severity": step.severity,
                "url": step.url,
                "evidence_ids": _evidence_ids(step),
            }
            for step in steps
        ],
        "note": _chain_note(status),
        "created_at": utc_now(),
    }


def run(ctx: ScanContext, findings: list[Finding]) -> list[dict]:
    chains: list[dict] = []

    docs = _with_tag(findings, "api-docs")
    unauthenticated = _with_tag(findings, "unauthenticated-api")
    if docs and unauthenticated:
        chains.append(_make_chain(
            "CHAIN-001",
            "Public API documentation plus unauthenticated data endpoints",
            [docs[0], unauthenticated[0]],
            "A public API specification describes operations, and at least one discovered "
            "endpoint returned JSON without credentials. If authorization is not enforced "
            "server-side, this could expose more data than intended.",
            "Potential unauthorized data access. Not proven: the endpoint may be public by design.",
            ["api", "access-control"],
        ))

    cve_hits = _with_tag(findings, "cve-match")
    admin = _with_tag(findings, "admin-interface")
    if cve_hits and admin:
        chains.append(_make_chain(
            "CHAIN-002",
            "Outdated component with an exposed administrative interface",
            [cve_hits[0], admin[0]],
            "A component version matches a published advisory, and an administrative "
            "interface is publicly reachable. Exploitability depends on the advisory's "
            "preconditions and on authentication controls, which were not bypassed.",
            "If the advisory applies and the interface is weakly protected, compromise "
            "impact could be significant. Manual verification is required.",
            ["cms", "auth"],
        ))

    xss = _with_tag(findings, "xss-reflect")
    csp = _header_finding(findings, "Content-Security-Policy")
    if xss and csp:
        chains.append(_make_chain(
            "CHAIN-003",
            "Unescaped reflection without a Content-Security-Policy",
            [xss[0], csp[0]],
            "Input is reflected without HTML escaping and the root response has no CSP, "
            "which removes a key browser-side mitigation if a script execution context "
            "can be reached.",
            "Potential client-side script execution if the reflection context is executable.",
            ["injection", "headers"],
        ))

    cors = _with_tag(findings, "cors-reflect")
    if cors and unauthenticated:
        chains.append(_make_chain(
            "CHAIN-004",
            "Permissive CORS with unauthenticated API data",
            [cors[0], unauthenticated[0]],
            "The server reflects arbitrary origins in CORS headers, and API endpoints "
            "return data without credentials. Any website could read that data from a "
            "victim's browser.",
            "Cross-origin disclosure of data that is not intended to be public.",
            ["cors", "api"],
        ))

    env_exposure = [f for f in findings
                    if f.module == "exposure" and "Environment file" in f.title
                    and f.status not in ("false_positive", "rejected")]
    if env_exposure and admin:
        chains.append(_make_chain(
            "CHAIN-005",
            "Exposed environment file with a reachable authentication entry point",
            [env_exposure[0], admin[0]],
            "A publicly readable environment file may disclose secrets. An administrative "
            "login interface is also reachable. Reuse of exposed secrets was not tested.",
            "Potential credential compromise if the exposed values are valid and reusable.",
            ["exposure", "auth"],
        ))

    seen_step_sets: set[frozenset] = set()
    unique_chains: list[dict] = []
    for chain in chains:
        key = frozenset(step["finding_id"] or step["title"] for step in chain["steps"])
        if key in seen_step_sets:
            continue
        seen_step_sets.add(key)
        unique_chains.append(chain)
        ctx.log(f"Chain {chain['id']} — {chain['title']} [{chain['status']}]", "info")

    return unique_chains


def refresh(chains: list[dict], findings: list[Finding]) -> list[dict]:
    """Re-evaluate chain status after verification using current finding states.

    A chain never keeps a stale Confirmed label: status is recomputed from the
    current steps, and a missing step makes the chain unevaluable (informational).
    """
    status_by_id = {f.id: f for f in findings}
    for chain in chains:
        missing = False
        for step in chain["steps"]:
            current = status_by_id.get(step["finding_id"])
            if current is None:
                missing = True
                continue
            step["status"] = current.status
            step["severity"] = current.severity
            step["evidence_ids"] = _evidence_ids(current)
        statuses = [step["status"] for step in chain["steps"]]
        if missing:
            chain["status"] = "informational"
            chain["note"] = ("A step finding is no longer present; the chain cannot be "
                             "evaluated and is kept only as a hypothesis.")
        else:
            chain["status"] = _chain_status(statuses)
            chain["note"] = _chain_note(chain["status"])
        chain["hypothetical"] = chain["status"] != "confirmed"
    return chains


def severity_rank(chain: dict) -> int:
    severities = [SEVERITY_ORDER.get(step.get("severity", "info"), 9)
                  for step in chain.get("steps", [])]
    return min(severities) if severities else 9
