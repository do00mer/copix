"""Remediation guidance: advisory only, categorised, prioritised, traceable."""
from __future__ import annotations

import pytest

from sentinel import remediation


def finding(category="injection", tags=None, status="suspected", severity="high",
            cve="", finding_id="SEN-001"):
    return {
        "id": finding_id, "category": category, "tags": tags or [],
        "status": status, "severity": severity, "cve": cve,
        "title": "test finding", "url": "https://example.com/",
    }


def test_every_category_has_complete_guidance():
    for category, entry in remediation.CATALOG.items():
        assert entry["plain_ar"].strip(), category
        assert entry["root_cause"].strip(), category
        assert entry["fix"], category
        assert entry["verify"], category
        assert all(ref.startswith("https://") for ref in entry["references"]), category


def test_guidance_for_injection_xss_has_refinement():
    guidance = remediation.guidance_for(finding(tags=["xss", "xss-reflect"]))
    assert guidance["category"] == "injection"
    assert "first_step" in guidance
    assert "CSP" in guidance["first_step"] or "Encode" in guidance["first_step"]
    assert "never modifies" in guidance["note"]


def test_guidance_for_cve_prepends_nvd_reference():
    guidance = remediation.guidance_for(finding(category="cms", tags=["cve-match"],
                                                cve="CVE-2020-11022"))
    assert guidance["references"][0] == "https://nvd.nist.gov/vuln/detail/CVE-2020-11022"
    assert guidance["cve"] == "CVE-2020-11022"


def test_unknown_category_falls_back_safely():
    guidance = remediation.guidance_for(finding(category="mystery"))
    assert guidance["fix"]
    assert guidance["references"]


def test_plan_groups_material_findings_only():
    findings = [
        finding(category="injection", severity="high", finding_id="SEN-001"),
        finding(category="injection", severity="medium", finding_id="SEN-002"),
        finding(category="tls", severity="critical", finding_id="SEN-003"),
        finding(category="configuration", status="informational", finding_id="SEN-004"),
        finding(category="api", status="rejected", finding_id="SEN-005"),
        finding(category="access_control", status="unable_to_verify", finding_id="SEN-006"),
    ]
    plan = remediation.plan(findings)
    assert plan["material_findings"] == 4
    categories = [step["category"] for step in plan["steps"]]
    assert categories[0] == "tls"  # critical first
    assert "configuration" not in categories
    assert "api" not in categories
    injection_step = next(s for s in plan["steps"] if s["category"] == "injection")
    assert injection_step["finding_ids"] == ["SEN-001", "SEN-002"]
    assert injection_step["priority"] == "high"
    assert "never modifies" in plan["note"]


def test_plan_empty_when_no_material_findings():
    plan = remediation.plan([finding(status="informational"), finding(status="rejected")])
    assert plan["steps"] == []
    assert plan["material_findings"] == 0


@pytest.mark.parametrize("state", sorted(remediation.MATERIAL_STATES))
def test_all_material_states_are_planned(state):
    plan = remediation.plan([finding(status=state)])
    assert plan["material_findings"] == 1