"""Rescan comparison: disappearance is never proof of a fix."""
from __future__ import annotations

import pytest

from sentinel import comparison
from sentinel.models import Finding
from sentinel.store import Store


def make_finding(finding_id, *, title="Reflected input", url="https://example.com/search",
                 param="q", category="injection", severity="high", confidence="medium",
                 status="suspected", module="injection"):
    return Finding(
        module=module, category=category, title=title, description="test",
        url=url, param=param, severity=severity, confidence=confidence,
        status=status, detection_method="test", id=finding_id,
    )


def create(store, assessment_id, host="example.com", profile="standard"):
    store.create_assessment(
        assessment_id=assessment_id, target_url=f"https://{host}/",
        host=host, profile=profile, authorized_by="QA",
        program_name="", policy_url="", scope={"allowed_hosts": [host]},
    )


def cover(store, assessment_id, paths):
    nodes = [{"id": f"page:{p}", "kind": "page", "label": p,
              "url": f"https://example.com{p}", "meta": {}} for p in paths]
    store.replace_surface(assessment_id, nodes, [])


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "sentinel.db")


def buckets(result):
    return {item["finding_id"]: item["bucket"] for item in result["items"]}


def test_persistent_new_and_changed(store):
    create(store, "OLD")
    create(store, "NEW")
    store.replace_findings("OLD", [
        make_finding("SEN-001"),
        make_finding("SEN-002", title="SQL error", severity="high"),
        make_finding("SEN-003", title="Missing header", category="configuration",
                     severity="low", status="informational"),
    ])
    store.replace_findings("NEW", [
        make_finding("SEN-001"),
        make_finding("SEN-002", title="SQL error", severity="critical"),
        make_finding("SEN-003", title="Missing header", category="configuration",
                     severity="low", confidence="high", status="informational"),
        make_finding("SEN-004", title="Open admin", url="https://example.com/admin",
                     param="", category="access_control"),
    ])
    result = comparison.compare(store, "OLD", "NEW")
    assert buckets(result) == {
        "SEN-001": "persistent",
        "SEN-002": "severity_changed",
        "SEN-003": "confidence_changed",
        "SEN-004": "new",
    }
    assert result["counts"]["persistent"] == 1
    assert result["counts"]["new"] == 1


def test_resolved_verified_requires_active_retest_of_path(store):
    create(store, "OLD")
    create(store, "NEW")
    store.replace_findings("OLD", [make_finding("SEN-001")])
    store.replace_findings("NEW", [])
    cover(store, "NEW", ["/", "/search"])
    result = comparison.compare(store, "OLD", "NEW")
    item = result["items"][0]
    assert item["bucket"] == "resolved_verified"
    assert "negative verification criteria" in item["explanation"]


def test_disappearance_without_coverage_is_not_observed(store):
    create(store, "OLD")
    create(store, "NEW")
    store.replace_findings("OLD", [make_finding("SEN-001")])
    store.replace_findings("NEW", [])
    cover(store, "NEW", ["/"])  # /search never re-tested
    result = comparison.compare(store, "OLD", "NEW")
    item = result["items"][0]
    assert item["bucket"] == "not_observed"
    assert "coverage" in item["explanation"]


def test_passive_rescan_cannot_verify_resolution(store):
    create(store, "OLD")
    create(store, "NEW", profile="passive")
    store.replace_findings("OLD", [make_finding("SEN-001")])
    store.replace_findings("NEW", [])
    cover(store, "NEW", ["/", "/search"])
    result = comparison.compare(store, "OLD", "NEW")
    item = result["items"][0]
    assert item["bucket"] == "not_observed"
    assert "passive" in item["explanation"]
    assert result["new_active_probes"] is False


def test_same_category_still_present_blocks_resolution(store):
    create(store, "OLD")
    create(store, "NEW")
    store.replace_findings("OLD", [make_finding("SEN-001")])
    # Different parameter -> different fingerprint, same category at same path.
    store.replace_findings("NEW", [make_finding("SEN-009", param="id")])
    cover(store, "NEW", ["/", "/search"])
    result = comparison.compare(store, "OLD", "NEW")
    by_id = buckets(result)
    assert by_id["SEN-001"] == "not_observed"
    assert by_id["SEN-009"] == "new"
    old_item = next(i for i in result["items"] if i["finding_id"] == "SEN-001")
    assert "not resolved" in old_item["explanation"]


def test_rejected_baseline_findings_are_ignored(store):
    create(store, "OLD")
    create(store, "NEW")
    store.replace_findings("OLD", [make_finding("SEN-001", status="rejected")])
    store.replace_findings("NEW", [])
    cover(store, "NEW", ["/", "/search"])
    result = comparison.compare(store, "OLD", "NEW")
    assert result["items"] == []


def test_informational_disappearance_makes_no_fix_claim(store):
    create(store, "OLD")
    create(store, "NEW")
    store.replace_findings("OLD", [make_finding("SEN-001", status="informational",
                                                severity="info")])
    store.replace_findings("NEW", [])
    cover(store, "NEW", ["/", "/search"])
    result = comparison.compare(store, "OLD", "NEW")
    item = result["items"][0]
    assert item["bucket"] == "not_observed"
    assert "no fix claim" in item["explanation"]


def test_different_hosts_rejected(store):
    create(store, "OLD", host="example.com")
    create(store, "NEW", host="other.example")
    with pytest.raises(ValueError):
        comparison.compare(store, "OLD", "NEW")


def test_missing_assessment_rejected(store):
    create(store, "OLD")
    with pytest.raises(KeyError):
        comparison.compare(store, "OLD", "NOPE")


def test_statement_documents_resolution_semantics(store):
    create(store, "OLD")
    create(store, "NEW")
    result = comparison.compare(store, "OLD", "NEW")
    assert "never treated as proof" in result["statement"]
    assert set(result["counts"]) == set(comparison.BUCKETS)