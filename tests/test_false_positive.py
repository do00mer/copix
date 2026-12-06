"""False-positive analysis: explanation layer, never a suppression layer."""
from __future__ import annotations

from sentinel import evidence, false_positive, verification
from sentinel.models import Finding
from tests.helpers import build_context
from tests.test_verification import xss_finding


def make_finding(**kwargs) -> Finding:
    fields = {
        "module": "injection", "category": "injection", "title": "t",
        "description": "t", "url": "https://example.com/x", "severity": "high",
        "confidence": "medium", "status": "suspected", "impact": "", "remediation": "",
        "detection_method": "t", "evidence": [{"request_url": "https://example.com/x"}],
    }
    fields.update(kwargs)
    return Finding(**fields)


def test_analysis_never_changes_state(vuln_lab):
    ctx = build_context(vuln_lab.url)
    for verdict in ("confirmed", "contradicted", "not_confirmed", "not_reproduced",
                    "inconclusive", "blocked", "not_applicable"):
        finding = make_finding(tags=["xss-reflect"])
        false_positive.analyze(ctx, finding, verdict)
        assert finding.status == "suspected"


def test_confirmed_xss_rules_out_inert_reflection_but_not_csp(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(tags=["xss-reflect"])
    info = false_positive.analyze(ctx, finding, "confirmed")
    inert = next(a for a in info["alternatives"] if "inert" in a["explanation"])
    assert inert["ruled_out"] is True
    csp = next(a for a in info["alternatives"] if "Content-Security-Policy" in a["explanation"])
    assert csp["ruled_out"] is False
    assert any("Content-Security-Policy" in r for r in info["remaining"])


def test_unconfirmed_sqli_keeps_generic_error_alternative(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(tags=["sqli-error"])
    info = false_positive.analyze(ctx, finding, "not_confirmed")
    assert any("generic error handler" in r for r in info["remaining"])
    assert "suspected" in info["note"]


def test_single_failed_reproduction_is_not_suppressed(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(tags=["xss-reflect"])
    info = false_positive.analyze(ctx, finding, "not_reproduced")
    assert "not suppressed" in info["note"]
    assert finding.status == "suspected"


def test_version_match_alternatives_are_never_auto_ruled_out(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(tags=["cve-match"], cve="CVE-2020-35489")
    for verdict in ("confirmed", "not_applicable", "contradicted"):
        info = false_positive.analyze(ctx, finding, verdict)
        assert all(not a["ruled_out"] for a in info["alternatives"])
        assert len(info["remaining"]) == 2


def test_contradicted_note_preserves_audit_trail(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(tags=["xss-reflect"])
    info = false_positive.analyze(ctx, finding, "contradicted")
    assert "preserved" in info["note"]


def test_run_only_analyzes_verified_findings(vuln_lab):
    ctx = build_context(vuln_lab.url)
    verified = make_finding(tags=["xss-reflect"])
    verified.record_verification("verification", "m", "confirmed", "e")
    unverified = make_finding(tags=["xss-reflect"])
    results = false_positive.run(ctx, [verified, unverified])
    assert len(results) == 1
    assert results[0]["finding"] == verified.fingerprint


def test_pipeline_records_fp_analysis_as_derived_evidence(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = xss_finding(vuln_lab.url, "/reflect-inert")
    verification.run(ctx, [finding])
    assert finding.status == "rejected"
    fp_items = [e for e in finding.evidence
                if e["kind"] == "derived"
                and e["provenance"]["stage"] == "fp_analysis"]
    assert len(fp_items) == 1
    assert fp_items[0]["data"]["verdict"] == "contradicted"
    assert fp_items[0]["data"]["based_on"]  # references verification observations
    stages = [h["stage"] for h in finding.verification_history]
    assert "false_positive" in stages