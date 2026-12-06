"""Phase 3 — evidence normalization, redaction, provenance and bounded storage."""
from __future__ import annotations

from sentinel import evidence
from sentinel.models import Finding


def _finding(**kwargs) -> Finding:
    defaults = dict(module="injection", category="injection", title="t",
                    description="d", url="http://localhost/x", severity="high",
                    confidence="medium", status="suspected")
    defaults.update(kwargs)
    return Finding(**defaults)


def test_normalize_wraps_legacy_dict():
    item = evidence.normalize_item({"request_url": "http://localhost/x?q=1",
                                    "marker": "<sentinelabc>"},
                                   stage="detection", module="injection")
    assert evidence.is_normalized(item)
    assert item["kind"] == "observation"
    assert item["provenance"]["stage"] == "detection"
    assert item["provenance"]["module"] == "injection"
    assert item["provenance"]["request_url"] == "http://localhost/x?q=1"
    assert item["data"]["marker"] == "<sentinelabc>"
    assert item["evidence_id"].startswith("EV-")


def test_normalize_is_idempotent():
    item = evidence.normalize_item({"a": 1}, stage="detection", module="m")
    again = evidence.normalize_item(item, stage="verification", module="m")
    assert again == item


def test_sensitive_keys_redacted():
    item = evidence.normalize_item(
        {"password": "hunter2", "api_key": "abcd1234", "cookie": "sid=secretvalue",
         "normal": "visible"},
        stage="detection", module="m")
    assert item["data"]["password"] == evidence.REDACTED
    assert item["data"]["api_key"] == evidence.REDACTED
    assert item["data"]["cookie"] == "sid=<redacted>"
    assert item["data"]["normal"] == "visible"


def test_secret_assignments_redacted_in_text():
    text = "SECRET_KEY=super-secret-value DB_PASSWORD=lab-password ok=1"
    cleaned = evidence.redact_text(text)
    assert "super-secret-value" not in cleaned
    assert "lab-password" not in cleaned
    assert "ok=1" in cleaned


def test_bearer_and_jwt_redacted():
    text = ("Authorization: Bearer abcdef123456789 token "
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456")
    cleaned = evidence.redact_text(text)
    assert "abcdef123456789" not in cleaned
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned


def test_sensitive_query_values_masked():
    url = "http://localhost/login?user=bob&password=hunter2&token=abc123&page=2"
    masked = evidence.redact_url(url)
    assert "hunter2" not in masked
    assert "abc123" not in masked
    assert "user=bob" in masked
    assert "page=2" in masked


def test_snippets_bounded():
    item = evidence.normalize_item({"snippet": "x" * 5000}, stage="detection", module="m")
    assert len(item["data"]["snippet"]) <= evidence.MAX_SNIPPET + 1


def test_lists_and_depth_bounded():
    item = evidence.normalize_item({"rows": list(range(200))}, stage="detection", module="m")
    assert len(item["data"]["rows"]) <= evidence.MAX_LIST_ITEMS
    deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": "too deep"}}}}}}}
    item = evidence.normalize_item(deep, stage="detection", module="m")
    assert "too deep" not in str(item["data"])


def test_observation_and_derived_separated():
    finding = _finding(evidence=[{"request_url": "http://localhost/x", "marker": "m1"}])
    evidence.normalize_finding(finding)
    obs_id = evidence.add_observation(finding, {"marker": "m2"}, stage="retest",
                                      request_url="http://localhost/x")
    der_id = evidence.add_derived(finding, "Reflection reproduced twice.",
                                  stage="verification", refs=[obs_id])
    kinds = [item["kind"] for item in finding.evidence]
    assert kinds == ["observation", "observation", "derived"]
    derived = finding.evidence[-1]
    assert derived["data"]["based_on"] == [obs_id]
    assert derived["evidence_id"] == der_id
    assert len(evidence.observation_ids(finding)) == 2


def test_append_only_original_evidence_preserved():
    finding = _finding(evidence=[{"marker": "original"}])
    evidence.normalize_finding(finding)
    original = finding.evidence[0]
    evidence.add_observation(finding, {"marker": "verification"}, stage="retest")
    assert finding.evidence[0] == original
    assert len(finding.evidence) == 2


def test_first_observation_skips_derived():
    finding = _finding(evidence=[{"marker": "first"}])
    evidence.normalize_finding(finding)
    evidence.add_derived(finding, "conclusion", stage="verification", refs=[])
    # derived appended after; first observation still returned
    assert evidence.first_observation(finding)["marker"] == "first"


def test_hostile_html_stored_as_data_not_executed():
    payload = "<script>alert(1)</script><img src=x onerror=alert(2)>"
    item = evidence.normalize_item({"snippet": payload}, stage="detection", module="m")
    # stored verbatim as data (escaping happens at render); must remain a plain string
    assert isinstance(item["data"]["snippet"], str)
    assert item["data"]["snippet"] == payload


def test_provenance_records_stage_and_time():
    finding = _finding()
    evidence.add_observation(finding, {"status": 200}, stage="verification",
                             module="verifier", request_url="http://localhost/x")
    prov = finding.evidence[0]["provenance"]
    assert prov["stage"] == "verification"
    assert prov["module"] == "verifier"
    assert prov["method"] == "GET"
    assert prov["ts"]