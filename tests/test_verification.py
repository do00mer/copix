"""Independent verification: state transitions, evidence integrity, context parsing.

These tests exercise the v3 contract: confirmation requires category-specific
criteria met by an independent stimulus, never a replay of the detector.
"""
from __future__ import annotations

import copy
from urllib.parse import urlencode

from sentinel import evidence, verification
from sentinel.models import Finding
from sentinel.verification.reflection import classify_reflection, strongest_context
from tests.helpers import build_context

SQL_SIG = "you have an error in your sql syntax"


def make_finding(url: str, *, param: str = "", payload: str = "",
                 extra_evidence: dict | None = None, **overrides) -> Finding:
    data = {"request_url": url}
    if param:
        data["parameter"] = param
    if payload:
        data["payload"] = payload
    data.update(extra_evidence or {})
    fields = {
        "module": "injection", "category": "injection", "title": "Test indicator",
        "description": "test", "url": url, "severity": "high", "confidence": "medium",
        "status": "suspected", "impact": "test", "remediation": "test",
        "detection_method": "test", "param": param, "evidence": [data],
    }
    fields.update(overrides)
    finding = Finding(**fields)
    evidence.normalize_finding(finding, stage="detection")
    return finding


def xss_finding(base: str, path: str, param: str = "q") -> Finding:
    url = f"{base}{path}?" + urlencode({param: '"sntest<sentinelsntest>'})
    return make_finding(url, param=param, payload='"sntest<sentinelsntest>',
                        extra_evidence={"marker": "<sentinelsntest>"},
                        tags=["injection", "xss-reflect"])


# ------------------------------------------------------------------ XSS
def test_xss_executable_context_is_confirmed(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = xss_finding(vuln_lab.url, "/reflect")
    findings, outcomes = verification.run(ctx, [finding])
    assert findings[0].status == "confirmed"
    assert findings[0].confidence == "high"
    assert findings[0].exploitability == "potential"
    assert outcomes[0]["verdict"] == "confirmed"
    assert findings[0].validated_by
    stages = [h["stage"] for h in findings[0].verification_history]
    assert stages == ["context", "verification", "false_positive"]


def test_xss_inert_container_reflection_is_rejected(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = xss_finding(vuln_lab.url, "/reflect-inert")
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "rejected"
    assert "non-executable" in findings[0].state_reason


def test_xss_encoded_reflection_is_rejected(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = xss_finding(vuln_lab.url, "/reflect-safe")
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "rejected"


def test_xss_not_reproduced_is_inconclusive_not_suppressed(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = xss_finding(vuln_lab.url, "/page2")
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "inconclusive"
    assert "does not prove" in findings[0].state_reason


def test_original_evidence_is_never_overwritten(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = xss_finding(vuln_lab.url, "/reflect")
    original = copy.deepcopy(finding.evidence)
    verification.run(ctx, [finding])
    assert finding.evidence[:len(original)] == original
    assert len(finding.evidence) > len(original)
    retest_items = [e for e in finding.evidence
                    if e["provenance"]["stage"] == "retest"]
    assert len(retest_items) == 2  # two fresh-marker probes
    assert all(e["kind"] == "observation" for e in retest_items)


# ------------------------------------------------------------------ SQLi
def sqli_finding(base: str, path: str, signature: str = SQL_SIG) -> Finding:
    url = f"{base}{path}?" + urlencode({"id": "1'"})
    return make_finding(url, param="id", payload="1'",
                        extra_evidence={"signature": signature},
                        tags=["injection", "sqli-error"])


def test_sqli_confirmed_via_balancing_and_arithmetic(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = sqli_finding(vuln_lab.url, "/search")
    findings, outcomes = verification.run(ctx, [finding])
    assert findings[0].status == "confirmed"
    assert findings[0].exploitability == "potential"
    assert outcomes[0]["requests"] <= 6
    purposes = [e["data"].get("purpose") for e in finding.evidence
                if e["provenance"]["stage"] == "retest"]
    assert "sqli-baseline" in purposes
    assert "sqli-single-quote" in purposes
    assert "sqli-double-quote" in purposes
    assert "sqli-arithmetic" in purposes


def test_sqli_signature_present_in_baseline_is_rejected(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = sqli_finding(vuln_lab.url, "/db-error", signature="postgresql")
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "rejected"
    assert "baseline" in findings[0].state_reason


def test_sqli_error_without_second_signal_stays_suspected(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = sqli_finding(vuln_lab.url, "/quote-error")
    findings, outcomes = verification.run(ctx, [finding])
    assert findings[0].status == "suspected"
    assert outcomes[0]["verdict"] == "not_confirmed"
    assert "alternative explanation" in findings[0].state_reason


# ------------------------------------------------------------------ SSTI
def test_ssti_confirmed_with_fresh_random_operands(vuln_lab):
    ctx = build_context(vuln_lab.url)
    url = vuln_lab.url + "/ssti?" + urlencode({"name": "{{7919*3}}"})
    finding = make_finding(url, param="name", payload="{{7919*3}}",
                           extra_evidence={"expected_result": "23757"},
                           tags=["injection", "ssti"])
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "confirmed"
    expressions = [e["data"]["expression"] for e in finding.evidence
                   if e["provenance"]["stage"] == "retest"
                   and "expression" in e["data"]]
    assert len(expressions) == 2
    assert all("7919" not in expr for expr in expressions)
    assert any(expr.startswith("{{") for expr in expressions)
    assert any(expr.startswith("${") for expr in expressions)


def test_ssti_reflection_only_is_not_confirmed(vuln_lab):
    ctx = build_context(vuln_lab.url)
    url = vuln_lab.url + "/reflect?" + urlencode({"q": "{{7919*3}}"})
    finding = make_finding(url, param="q", payload="{{7919*3}}",
                           extra_evidence={"expected_result": "23757"},
                           tags=["injection", "ssti"])
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "inconclusive"


# ------------------------------------------------------------------ CORS
def cors_finding(base: str, path: str = "/", credentials: bool = True) -> Finding:
    url = base + path
    return make_finding(
        url, module="cors", category="configuration",
        extra_evidence={"request_origin": "https://sentinel-probe.invalid",
                        "access_control_allow_origin": "https://sentinel-probe.invalid",
                        "access_control_allow_credentials": credentials},
        tags=["cors", "cors-reflect"])


def test_cors_second_origin_with_credentials_confirmed(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = cors_finding(vuln_lab.url)
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "confirmed"
    assert findings[0].exploitability == "potential"
    assert "not demonstrated" in findings[0].validated_by


def test_cors_allowlist_is_rejected(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = cors_finding(vuln_lab.url, "/cors-allowlist")
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "rejected"
    assert "allowlist" in findings[0].state_reason


def test_cors_without_credentials_is_informational(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = cors_finding(vuln_lab.url, "/cors-public", credentials=False)
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "informational"


# ------------------------------------------------------------------ exposure / listing / api
def test_exposure_cachebusted_recheck_confirms(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(vuln_lab.url + "/.env", module="exposure",
                           category="information_disclosure",
                           extra_evidence={"path": "/.env"}, tags=["exposure"])
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "confirmed"
    assert findings[0].exploitability == "demonstrated_read_only"
    retest = [e for e in finding.evidence if e["provenance"]["stage"] == "retest"]
    assert "svrecheck=" in retest[0]["data"]["request_url"]


def test_listing_recheck_confirms(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(vuln_lab.url + "/files/", module="listing",
                           category="information_disclosure", tags=["listing"])
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "confirmed"
    assert findings[0].exploitability == "configuration_weakness"


def test_api_docs_recheck_confirms(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(vuln_lab.url + "/openapi.json", module="api",
                           category="configuration", tags=["api-docs"])
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "confirmed"


# ------------------------------------------------------------------ version matches / misc
def test_version_match_is_never_dynamically_confirmed(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(vuln_lab.url + "/", module="cms", severity="critical",
                           extra_evidence={"version_evidence": "asset query ver=5.2"},
                           tags=["cve-match"], cve="CVE-2020-35489")
    findings, outcomes = verification.run(ctx, [finding])
    assert findings[0].status == "suspected"
    assert outcomes[0]["verdict"] == "not_applicable"
    assert outcomes[0]["requests"] == 0
    assert findings[0].coverage_note


def test_unknown_category_is_preserved_not_discarded(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(vuln_lab.url + "/", module="headers",
                           category="configuration", tags=["header-missing"])
    findings, outcomes = verification.run(ctx, [finding])
    assert findings[0].status == "suspected"
    assert "preserved" in findings[0].state_reason
    assert outcomes[0]["requests"] == 0


def test_out_of_scope_verification_is_unable_to_verify(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = xss_finding("http://outside.invalid", "/reflect")
    findings, _ = verification.run(ctx, [finding])
    assert findings[0].status == "unable_to_verify"
    assert findings[0].coverage_note


def test_informational_findings_get_coverage_note_without_requests(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(vuln_lab.url + "/", status="informational",
                           severity="info", tags=["header-missing"])
    findings, outcomes = verification.run(ctx, [finding])
    assert findings[0].coverage_note
    assert outcomes == []


def test_already_confirmed_findings_pass_through(vuln_lab):
    ctx = build_context(vuln_lab.url)
    finding = make_finding(vuln_lab.url + "/", status="confirmed", severity="critical")
    findings, outcomes = verification.run(ctx, [finding])
    assert findings[0].status == "confirmed"
    assert outcomes == []


# ------------------------------------------------------------------ reflection parser units
TOKEN = "svtok"
MARKER = "sentinelsvtok"


def contexts(html: str) -> set[str]:
    return {c["context"] for c in classify_reflection(html, TOKEN, MARKER)}


def test_event_attribute_is_executable():
    assert strongest_context(classify_reflection(
        f'<div onclick="x(\'{TOKEN}\')">t</div>', TOKEN, MARKER)) == "executable"


def test_javascript_url_is_executable():
    assert strongest_context(classify_reflection(
        f'<a href="javascript:alert(\'{TOKEN}\')">t</a>', TOKEN, MARKER)) == "executable"


def test_plain_attribute_is_inert():
    assert strongest_context(classify_reflection(
        f'<div title="{TOKEN}">t</div>', TOKEN, MARKER)) == "inert"


def test_script_data_is_unproven_not_executable():
    assert strongest_context(classify_reflection(
        f'<script>var x = "{TOKEN}";</script>', TOKEN, MARKER)) == "script"


def test_comment_is_inert():
    assert strongest_context(classify_reflection(
        f"<!-- {TOKEN} -->", TOKEN, MARKER)) == "inert"


def test_marker_inside_textarea_is_inert():
    assert "inert_container" in contexts(
        f"<textarea>{TOKEN}<{MARKER}></textarea>")


def test_real_element_is_executable():
    assert "element" in contexts(f"<body><p>{TOKEN}<{MARKER}></p></body>")


def test_encoded_marker_is_not_an_element():
    assert "element" not in contexts(
        f"<p>{TOKEN}&lt;{MARKER}&gt;</p>")