"""Correlation rules: a chain is Confirmed only when every step is Confirmed."""
from __future__ import annotations

from sentinel import evidence
from sentinel.correlation import _make_chain, refresh, run
from sentinel.models import Finding
from tests.helpers import NullStore, build_context


def make_finding(finding_title: str, status: str = "confirmed", tags=None,
                 module: str = "api", severity: str = "medium",
                 cve: str = "") -> Finding:
    return Finding(
        module=module, category="test", title=finding_title, description="test",
        url="https://example.com/", severity=severity, confidence="high",
        status=status, impact="test", remediation="test", detection_method="test",
        tags=tags or [], cve=cve,
    )


def ctx():
    ctx = build_context("http://localhost:1")
    ctx.emitter = type("E", (), {"stage": lambda *a, **k: None,
                                 "log": lambda *a, **k: None})()
    ctx.log = lambda message, level="info", data=None: None
    return ctx


def test_chain_requires_all_steps_confirmed():
    steps = [make_finding("a"), make_finding("b")]
    assert _make_chain("C", "t", steps, "n", "i", [])["status"] == "confirmed"

    steps = [make_finding("a"), make_finding("b", status="suspected")]
    chain = _make_chain("C", "t", steps, "n", "i", [])
    assert chain["status"] == "suspected"
    assert "not a proven exploit" in chain["note"]

    steps = [make_finding("a", status="informational"),
             make_finding("b", status="informational")]
    assert _make_chain("C", "t", steps, "n", "i", [])["status"] == "informational"


def test_run_builds_expected_chains():
    findings = [
        make_finding("Public API spec", tags=["api-docs"]),
        make_finding("Open API endpoint", status="informational",
                     tags=["unauthenticated-api"]),
        make_finding("Reflected input", status="suspected",
                     module="injection", tags=["xss-reflect"]),
        make_finding("Security header not observed: Content-Security-Policy",
                     status="informational", module="headers"),
        make_finding("jQuery CVE", status="suspected", module="cms", cve="CVE-2020-11022",
                     tags=["cve-match"]),
        make_finding("Admin reachable", status="informational", module="auth",
                     tags=["admin-interface"]),
        make_finding("Environment file exposed", status="confirmed", module="exposure"),
        make_finding("CORS reflects origin", status="confirmed", module="cors",
                     tags=["cors-reflect"]),
    ]
    chains = run(ctx(), findings)
    ids = {chain["id"] for chain in chains}
    assert ids == {"CHAIN-001", "CHAIN-002", "CHAIN-003", "CHAIN-004", "CHAIN-005"}
    statuses = {chain["id"]: chain["status"] for chain in chains}
    # API docs confirmed + informational endpoint is not a proven exploit.
    assert statuses["CHAIN-001"] == "suspected"
    assert statuses["CHAIN-003"] == "suspected"


def test_refresh_recomputes_after_validation():
    confirmed = make_finding("Public API spec", tags=["api-docs"])
    endpoint = make_finding("Open API endpoint", tags=["unauthenticated-api"])
    chain = _make_chain("CHAIN-001", "t", [confirmed, endpoint], "n", "i", [])
    assert chain["status"] == "confirmed"

    confirmed.id = "SEN-001"
    endpoint.id = "SEN-002"
    chain["steps"][0]["finding_id"] = "SEN-001"
    chain["steps"][1]["finding_id"] = "SEN-002"

    endpoint.status = "unable_to_verify"
    refreshed = refresh([chain], [confirmed, endpoint])
    assert refreshed[0]["status"] == "suspected"
    assert refreshed[0]["steps"][1]["status"] == "unable_to_verify"


# -- Phase 8: evidence refs, dedup, hypothetical labeling, refresh fixes -------
def test_steps_carry_evidence_ids():
    step = make_finding("a", tags=["api-docs"])
    step.id = "SEN-001"
    evidence.normalize_finding(step, stage="detection")
    evidence.add_observation(step, {"status": 200}, stage="detection")
    chain = _make_chain("C", "t", [step], "n", "i", [])
    ids = chain["steps"][0]["evidence_ids"]
    assert ids and all(eid.startswith("EV-") for eid in ids)
    assert set(ids) == {item["evidence_id"] for item in step.evidence}


def test_duplicate_steps_are_collapsed():
    step = make_finding("a")
    step.id = "SEN-001"
    chain = _make_chain("C", "t", [step, step], "n", "i", [])
    assert len(chain["steps"]) == 1


def test_hypothetical_label_tracks_status():
    confirmed = _make_chain("C", "t", [make_finding("a")], "n", "i", [])
    assert confirmed["hypothetical"] is False
    suspected = _make_chain("C", "t", [make_finding("a", status="suspected")], "n", "i", [])
    assert suspected["hypothetical"] is True
    assert "hypothesis" in suspected["note"]


def test_refresh_with_missing_step_is_unevaluable():
    step = make_finding("a")
    step.id = "SEN-001"
    chain = _make_chain("C", "t", [step], "n", "i", [])
    assert chain["status"] == "confirmed"
    refreshed = refresh([chain], [])
    assert refreshed[0]["status"] == "informational"
    assert refreshed[0]["hypothetical"] is True
    assert "no longer present" in refreshed[0]["note"]


def test_refresh_never_keeps_stale_confirmed():
    first = make_finding("a")
    second = make_finding("b")
    first.id, second.id = "SEN-001", "SEN-002"
    chain = _make_chain("C", "t", [first, second], "n", "i", [])
    assert chain["status"] == "confirmed"
    second.status = "rejected"
    refreshed = refresh([chain], [first, second])
    assert refreshed[0]["status"] == "suspected"
    assert refreshed[0]["hypothetical"] is True
    first.status = "rejected"
    refreshed = refresh([chain], [first, second])
    assert refreshed[0]["status"] == "informational"


def test_refresh_updates_step_evidence_ids():
    step = make_finding("a")
    step.id = "SEN-001"
    chain = _make_chain("C", "t", [step], "n", "i", [])
    assert chain["steps"][0]["evidence_ids"] == []
    evidence.add_observation(step, {"status": 200}, stage="retest")
    refreshed = refresh([chain], [step])
    assert refreshed[0]["steps"][0]["evidence_ids"]
