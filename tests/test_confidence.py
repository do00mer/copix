"""Confidence engine: explainable factor model, never changes state."""
from __future__ import annotations

from sentinel import confidence, evidence, verification
from sentinel.models import Finding
from tests.helpers import build_context
from tests.test_verification import xss_finding


def make_finding(status: str = "suspected", **kwargs) -> Finding:
    fields = {
        "module": "injection", "category": "injection", "title": "t",
        "description": "t", "url": "https://example.com/x", "severity": "high",
        "confidence": "medium", "status": status, "impact": "", "remediation": "",
        "detection_method": "t",
        "evidence": [{"request_url": "https://example.com/x?q=1"}],
    }
    fields.update(kwargs)
    finding = Finding(**fields)
    evidence.normalize_finding(finding)
    return finding


def attach_verdict(finding: Finding, verdict: str, *, independent: bool = True,
                   remaining: list[str] | None = None,
                   context: dict | None = None) -> None:
    finding.record_verification("verification", "test-method", verdict, "explanation")
    evidence.add_derived(finding, "verdict", stage="verification", refs=[],
                         details={"verdict": verdict, "independent": independent,
                                  "reproduced": verdict in ("confirmed", "contradicted",
                                                            "not_confirmed")})
    evidence.add_derived(finding, "context", stage="context", refs=[],
                         details=context or {"consistent": True, "notes": []})
    evidence.add_derived(finding, "fp", stage="fp_analysis", refs=[],
                         details={"remaining": remaining or []})


def test_weights_sum_to_100_and_breakdown_is_explainable():
    assert sum(confidence.WEIGHTS.values()) == 100
    finding = make_finding()
    attach_verdict(finding, "confirmed")
    result = confidence.evaluate(finding)
    assert result["score"] == sum(item["awarded"] for item in result["breakdown"])
    for item in result["breakdown"]:
        assert item["factor"] in confidence.WEIGHTS
        assert item["weight"] == confidence.WEIGHTS[item["factor"]]
        assert 0 <= item["awarded"] <= item["weight"]
        assert item["reason"]


def test_confirmed_with_full_evidence_is_high():
    finding = make_finding(status="confirmed")
    attach_verdict(finding, "confirmed")
    result = confidence.evaluate(finding)
    assert result["label"] == "high"
    assert result["score"] >= confidence.HIGH_THRESHOLD
    assert finding.confidence_score == result["score"]
    assert finding.confidence_breakdown == result["breakdown"]


def test_evaluate_never_changes_state():
    for status in ("confirmed", "suspected", "informational", "inconclusive",
                   "unable_to_verify", "rejected"):
        finding = make_finding(status=status)
        attach_verdict(finding, "not_confirmed")
        confidence.evaluate(finding)
        assert finding.status == status


def test_version_match_indicator_is_low_confidence():
    finding = make_finding(evidence=[{"observed_version": "5.2"}], tags=["cve-match"])
    attach_verdict(finding, "not_applicable", independent=False,
                   remaining=["version spoofable", "backported fix"])
    result = confidence.evaluate(finding)
    assert result["label"] == "low"
    independence = next(i for i in result["breakdown"]
                        if i["factor"] == "independent_verification")
    assert independence["awarded"] == 0


def test_reproduced_but_unconfirmed_is_medium_with_zero_alternatives_factor():
    finding = make_finding()
    attach_verdict(finding, "not_confirmed",
                   remaining=["generic error handler reacts to quotes"])
    result = confidence.evaluate(finding)
    assert result["label"] == "medium"
    alternatives = next(i for i in result["breakdown"]
                        if i["factor"] == "alternative_explanations")
    assert alternatives["awarded"] == 0


def test_blocked_verification_is_low():
    finding = make_finding(status="unable_to_verify")
    attach_verdict(finding, "blocked", independent=False,
                   remaining=["unknown — verification could not run"])
    assert confidence.evaluate(finding)["label"] == "low"


def test_rejection_confidence_is_high_when_contradiction_reproduced():
    finding = make_finding(status="rejected")
    attach_verdict(finding, "contradicted")
    assert confidence.evaluate(finding)["label"] == "high"


def test_informational_observation_is_medium():
    finding = make_finding(status="informational", severity="info")
    assert confidence.evaluate(finding)["label"] == "medium"


def test_inconsistent_context_scores_zero_on_that_factor():
    finding = make_finding()
    attach_verdict(finding, "not_confirmed",
                   context={"consistent": False, "notes": ["non-HTML reflection"]})
    result = confidence.evaluate(finding)
    factor = next(i for i in result["breakdown"]
                  if i["factor"] == "context_consistency")
    assert factor["awarded"] == 0


def test_evaluation_is_deterministic():
    finding = make_finding()
    attach_verdict(finding, "confirmed")
    first = confidence.evaluate(finding)
    second = confidence.evaluate(finding)
    assert first == second


def test_pipeline_attaches_confidence_to_verified_findings(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = xss_finding(vuln_lab.url, "/reflect")
    verification.run(ctx, [finding])
    assert finding.status == "confirmed"
    assert finding.confidence == "high"
    assert finding.confidence_score >= confidence.HIGH_THRESHOLD
    assert len(finding.confidence_breakdown) == 5