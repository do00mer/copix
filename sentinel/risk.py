"""Stage 7 — Findings and risk engine: de-duplication, IDs, scoring and coverage."""
from __future__ import annotations

from .models import CONFIDENCE_ORDER, SEVERITY_ORDER, Finding, STATUS_LABELS, utc_now

SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}
STATUS_RANK = {"confirmed": 0, "suspected": 1, "informational": 2,
               "inconclusive": 3, "unable_to_verify": 4, "rejected": 5}


def _merge(target: Finding, other: Finding) -> None:
    if other.severity in SEVERITY_WEIGHT and \
            SEVERITY_ORDER[other.severity] < SEVERITY_ORDER[target.severity]:
        target.severity = other.severity
    if STATUS_RANK[other.status] < STATUS_RANK[target.status]:
        target.status = other.status
    if CONFIDENCE_ORDER[other.confidence] < CONFIDENCE_ORDER[target.confidence]:
        target.confidence = other.confidence
    for tag in other.tags:
        if tag not in target.tags:
            target.tags.append(tag)
    for item in other.evidence:
        if item not in target.evidence:
            target.evidence.append(item)
    if other.cve and not target.cve:
        target.cve = other.cve
    if other.cvss and not target.cvss:
        target.cvss = other.cvss
        target.cvss_vector = other.cvss_vector


def prepare(findings: list[Finding]) -> list[Finding]:
    """Merge duplicates, assign stable-to-assessment IDs and sort by risk."""
    unique: dict[str, Finding] = {}
    for finding in findings:
        existing = unique.get(finding.fingerprint)
        if existing:
            _merge(existing, finding)
        else:
            unique[finding.fingerprint] = finding

    ordered = sorted(
        unique.values(),
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 9),
            CONFIDENCE_ORDER.get(f.confidence, 9),
            STATUS_RANK.get(f.status, 9),
            f.title,
        ),
    )
    for index, finding in enumerate(ordered, start=1):
        finding.id = f"SEN-{index:03d}"
    return ordered


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 9),
            STATUS_RANK.get(f.status, 9),
            CONFIDENCE_ORDER.get(f.confidence, 9),
            f.id,
        ),
    )


def build_summary(*, ctx, findings: list[Finding], chains: list[dict],
                  validation_outcomes: list[dict], safety_stats: dict,
                  elapsed_seconds: float, incomplete: bool = False,
                  error: str | None = None) -> dict:
    severity = {key: 0 for key in SEVERITY_ORDER}
    status = {key: 0 for key in STATUS_LABELS}
    category: dict[str, int] = {}
    confidence = {key: 0 for key in CONFIDENCE_ORDER}
    for finding in findings:
        severity[finding.severity] = severity.get(finding.severity, 0) + 1
        status[finding.status] = status.get(finding.status, 0) + 1
        category[finding.category] = category.get(finding.category, 0) + 1
        confidence[finding.confidence] = confidence.get(finding.confidence, 0) + 1

    risk_score = min(100, sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings))
    if risk_score == 0:
        rating = "No material findings from the collected evidence"
    elif risk_score < 10:
        rating = "Informational / low-signal"
    elif risk_score < 40:
        rating = "Low to moderate signal"
    elif risk_score < 80:
        rating = "Elevated signal"
    else:
        rating = "High signal"

    surface = getattr(ctx, "surface", {}) or {}
    recon = getattr(ctx, "recon", {}) or {}
    profile = getattr(getattr(ctx, "profile", None), "name", "unknown")
    policy = getattr(ctx, "policy", None)

    limitations = [
        "Non-destructive assessment: no exploitation, no authentication attempts, no POST "
        "submissions and no data modification.",
        "Coverage is bounded by the configured page/page-depth/request budget; findings "
        "outside the crawled surface may be missed.",
        "Header and cookie observations reflect the sampled responses only.",
        "CVE matches are version-based indicators and do not prove exploitability.",
        "Absence of findings is not proof that the target is secure.",
    ]
    if getattr(ctx, "profile", None) and not ctx.profile.active_probes:
        limitations.append(
            "Passive profile: active reflection/error probes and extra path checks were not run."
        )
    if incomplete:
        limitations.append("Assessment did not complete all stages; treat coverage as partial.")
    if error:
        limitations.append(f"Assessment error: {error}")
    if not (getattr(ctx, "ai", {}) or {}).get("narrative"):
        pass

    coverage = {
        "profile": profile,
        "pages_crawled": len(surface.get("pages", [])),
        "forms": len(surface.get("forms", [])),
        "parameters": len(surface.get("params", [])),
        "endpoints": len(surface.get("endpoints", [])),
        "external_hosts": len(surface.get("external_dependencies", [])),
        "requests_sent": safety_stats.get("requests_sent", 0),
        "request_budget": safety_stats.get("budget", 0),
        "blocked_requests": safety_stats.get("requests_blocked", 0),
        "modules_run": list(getattr(ctx, "modules_run", [])),
        "modules_skipped": list(getattr(ctx, "modules_skipped", [])),
        "warnings": list(getattr(ctx, "warnings", []))[:20],
        "technologies": [t.get("name") for t in recon.get("technologies", [])],
        "elapsed_seconds": round(elapsed_seconds, 1),
        "incomplete": incomplete,
    }
    if policy is not None:
        coverage["scope"] = {
            "allowed_hosts": list(policy.allowed_hosts),
            "allowed_paths": list(policy.allowed_paths),
            "denied_paths": list(policy.denied_paths),
            "allowed_ports": list(policy.allowed_ports),
            "rate_limit_rps": policy.requests_per_second,
        }

    severity_ranked = sorted(SEVERITY_ORDER, key=lambda key: SEVERITY_ORDER[key])
    distribution = []
    for key in severity_ranked:
        count = severity.get(key, 0)
        distribution.append({
            "severity": key,
            "count": count,
            "percent": round((count / len(findings)) * 100) if findings else 0,
        })

    return {
        "generated_at": utc_now(),
        "risk_score": risk_score,
        "rating": rating,
        "severity_counts": severity,
        "confidence_counts": confidence,
        "status_counts": status,
        "category_counts": category,
        "distribution": distribution,
        "chains": chains,
        "validation_outcomes": validation_outcomes,
        "coverage": coverage,
        "limitations": limitations,
        "statement": (
            "Scores and severities summarise the collected evidence. They are not a "
            "certification and must not be read as a claim that the target is secure or "
            "insecure overall."
        ),
    }
