"""Explainable confidence engine (v3).

Confidence answers: "how strongly does recorded evidence support this finding
as classified?" It is computed from five documented factors, never from an
opaque model score, and it NEVER changes a finding's state — CONFIRMED is gated
by category verification criteria, not by this score.

Factor weights and their reasoning are documented in docs/CONFIDENCE_MODEL.md.
For REJECTED findings the score expresses confidence in the rejection itself.
"""
from __future__ import annotations

from .evidence import first_observation, is_normalized
from .models import Finding

WEIGHTS = {
    "directness": 30,
    "reproducibility": 25,
    "independent_verification": 25,
    "context_consistency": 10,
    "alternative_explanations": 10,
}

HIGH_THRESHOLD = 70
MEDIUM_THRESHOLD = 40

_REPRODUCED_VERDICTS = {"confirmed", "contradicted", "downgrade_informational",
                        "not_confirmed"}


def _last_verification(finding: Finding) -> dict | None:
    for entry in reversed(finding.verification_history):
        if entry.get("stage") == "verification":
            return entry
    return None


def _derived_data(finding: Finding, stage: str) -> dict | None:
    for item in finding.evidence:
        if is_normalized(item) and item["kind"] == "derived" \
                and item["provenance"].get("stage") == stage:
            return item["data"]
    return None


def _directness(finding: Finding) -> tuple[int, str]:
    if finding.status in ("confirmed", "rejected"):
        return WEIGHTS["directness"], (
            "The classified behavior was directly demonstrated by recorded evidence.")
    if finding.status == "informational":
        return 15, ("Direct observation of configuration or content; no vulnerability "
                    "is claimed.")
    if first_observation(finding).get("request_url"):
        return 20, ("Direct observation of target behavior, not yet independently "
                    "confirmed.")
    return 10, "Indirect indicator (fingerprint or passive observation only)."


def _reproducibility(finding: Finding, verdict: str | None) -> tuple[int, str]:
    if verdict in _REPRODUCED_VERDICTS:
        return WEIGHTS["reproducibility"], (
            "Behavior reproduced on independent verification requests.")
    if verdict == "inconclusive":
        return 10, "Reproduction was partial or unstable across requests."
    if verdict == "not_reproduced":
        return 5, "The original observation did not reproduce on re-test."
    if finding.status == "informational":
        return 10, "Observed once; informational items are not re-tested."
    return 0, "No successful reproduction was recorded."


def _independence(finding: Finding, verdict: str | None,
                  vdata: dict | None) -> tuple[int, str]:
    if vdata is not None and not vdata.get("independent", True):
        return 0, "No independent verification was possible for this indicator."
    awards = {
        "confirmed": (WEIGHTS["independent_verification"],
                      "Independent strategy met the category confirmation criteria."),
        "contradicted": (WEIGHTS["independent_verification"],
                         "Independent strategy produced contradicting evidence."),
        "downgrade_informational": (20, "Independent re-test reclassified the observation."),
        "not_confirmed": (10, "Independent re-test ran but confirmation criteria were unmet."),
        "inconclusive": (5, "Independent re-test produced mixed signals."),
    }
    if verdict in awards:
        return awards[verdict]
    return 0, "No independent verification result is recorded."


def _context(finding: Finding) -> tuple[int, str]:
    data = _derived_data(finding, "context")
    if data is None:
        return 5, "No context analysis recorded (neutral)."
    if not data.get("consistent", True):
        return 0, "Environment is inconsistent with the claimed weakness."
    if data.get("notes"):
        return 5, "Context caveats noted: " + "; ".join(data["notes"])[:200]
    return WEIGHTS["context_consistency"], (
        "Observed environment is consistent with the claimed weakness.")


def _alternatives(finding: Finding, verdict: str | None) -> tuple[int, str]:
    data = _derived_data(finding, "fp_analysis")
    if data is None:
        if finding.status in ("confirmed", "rejected", "informational"):
            return WEIGHTS["alternative_explanations"], (
                "No unresolved alternative explanations for this classification.")
        return 5, "Alternative explanations were not formally analyzed."
    remaining = data.get("remaining", [])
    if not remaining:
        return WEIGHTS["alternative_explanations"], (
            "Known alternative explanations were ruled out by evidence.")
    if verdict == "not_confirmed":
        return 0, ("Alternative explanations remain plausible: "
                   + "; ".join(remaining)[:200])
    return 5, ("Some alternative explanations remain open: "
               + "; ".join(remaining)[:200])


def evaluate(finding: Finding) -> dict:
    """Compute and attach the confidence score/breakdown. Never changes status."""
    entry = _last_verification(finding)
    verdict = entry.get("result") if entry else None
    vdata = _derived_data(finding, "verification")
    scorers = {
        "directness": lambda: _directness(finding),
        "reproducibility": lambda: _reproducibility(finding, verdict),
        "independent_verification": lambda: _independence(finding, verdict, vdata),
        "context_consistency": lambda: _context(finding),
        "alternative_explanations": lambda: _alternatives(finding, verdict),
    }
    breakdown = []
    total = 0
    for factor, weight in WEIGHTS.items():
        awarded, reason = scorers[factor]()
        awarded = max(0, min(weight, awarded))
        total += awarded
        breakdown.append({"factor": factor, "weight": weight,
                          "awarded": awarded, "reason": reason})
    label = "high" if total >= HIGH_THRESHOLD else \
        "medium" if total >= MEDIUM_THRESHOLD else "low"
    finding.confidence_score = total
    finding.confidence_breakdown = breakdown
    finding.confidence = label
    return {"score": total, "label": label, "breakdown": breakdown}


def run(ctx, findings: list[Finding]) -> list[Finding]:
    for finding in findings:
        evaluate(finding)
    ctx.log("Confidence evaluation completed for "
            f"{len(findings)} finding(s) (explainable factor model).", "info")
    return findings


__all__ = ["WEIGHTS", "HIGH_THRESHOLD", "MEDIUM_THRESHOLD", "evaluate", "run"]