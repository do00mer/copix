"""End-to-end assessment engine behaviour on the local lab."""
from __future__ import annotations

import threading
import time

from sentinel.engine import run_assessment
from tests.helpers import create_record, run_lab_assessment


def test_full_standard_assessment(vuln_lab, store):
    assessment_id = run_lab_assessment(store, vuln_lab.url)
    record = store.get_assessment(assessment_id)
    findings = store.get_findings(assessment_id)

    assert record["status"] == "completed"
    assert record["progress"] == 100
    assert record["summary"]["coverage"]["profile"] == "standard"
    assert len(findings) >= 10

    tags = {tag for finding in findings for tag in finding["tags"]}
    assert {"xss-reflect", "sqli-error", "ssti", "cors-reflect",
            "admin-interface", "cve-match", "api-docs",
            "unauthenticated-api"} <= tags

    cves = {finding["cve"] for finding in findings if finding["cve"]}
    assert "CVE-2020-35489" in cves

    confirmed_modules = {f["module"] for f in findings if f["status"] == "confirmed"}
    assert "exposure" in confirmed_modules
    xss = [f for f in findings if "xss-reflect" in f["tags"]]
    assert xss and all(f["status"] == "confirmed" for f in xss)
    # XSS must be confirmed by a second read-only request, not assumed.
    assert all(f["validated_by"] for f in xss)

    sqli = [f for f in findings if "sqli-error" in f["tags"]]
    # v3: quote-balancing + arithmetic comparison on the lab confirm SQLi.
    assert sqli and sqli[0]["status"] == "confirmed"

    summary = record["summary"]
    assert summary["risk_score"] > 0
    assert summary["severity_counts"]["critical"] >= 1
    assert len(summary["chains"]) >= 4
    chain_statuses = {chain["status"] for chain in summary["chains"]}
    assert "suspected" in chain_statuses or "confirmed" in chain_statuses
    for chain in summary["chains"]:
        if chain["status"] == "confirmed":
            assert all(step["status"] == "confirmed" for step in chain["steps"])
    assert summary["coverage"]["requests_sent"] <= summary["coverage"]["request_budget"]
    assert summary["limitations"]
    assert "secure" in summary["statement"].lower()

    audit = store.get_audit(assessment_id)
    assert any(entry["action"] == "http_request" for entry in audit)

    surface = store.get_surface(assessment_id)
    assert surface["nodes"] and surface["edges"]
    assert any(node["kind"] == "parameter" for node in surface["nodes"])


def test_clean_lab_produces_no_material_findings(clean_lab, store):
    assessment_id = run_lab_assessment(store, clean_lab.url)
    record = store.get_assessment(assessment_id)
    findings = store.get_findings(assessment_id)

    assert record["status"] == "completed"
    assert all(f["severity"] in {"info", "low"} for f in findings)
    assert not any(f["module"] in {"injection", "exposure", "api", "cms",
                                   "cors", "cookies"} for f in findings)
    assert record["summary"]["severity_counts"]["critical"] == 0
    assert record["summary"]["severity_counts"]["high"] == 0


def test_passive_profile_skips_active_modules(vuln_lab, store):
    assessment_id = run_lab_assessment(store, vuln_lab.url, profile="passive")
    record = store.get_assessment(assessment_id)
    findings = store.get_findings(assessment_id)
    assert record["status"] == "completed"
    assert not any("xss-reflect" in f["tags"] for f in findings)
    skipped = {item["module"] for item in record["summary"]["coverage"]["modules_skipped"]}
    assert {"injection", "exposure", "api", "cors"} <= skipped
    assert any("Passive profile" in item for item in record["summary"]["limitations"])


def test_request_budget_produces_partial_assessment(vuln_lab, store):
    assessment_id = run_lab_assessment(store, vuln_lab.url, max_requests=1)
    record = store.get_assessment(assessment_id)
    assert record["status"] == "partial"
    assert record["summary"]["coverage"]["incomplete"] is True
    assert record["summary"]["coverage"]["requests_sent"] == 1
    assert any("did not complete" in item for item in record["summary"]["limitations"])


def test_cancellation_before_start(vuln_lab, store):
    assessment_id = create_record(store, vuln_lab.url)
    cancel = threading.Event()
    cancel.set()
    run_assessment(store, assessment_id, cancel)
    record = store.get_assessment(assessment_id)
    assert record["status"] == "cancelled"
    assert record["summary"]["cancelled"] is True


def test_cancellation_during_run_keeps_partial_results(vuln_lab, store):
    assessment_id = create_record(store, vuln_lab.url, requests_per_second=1.0,
                                  max_requests=200)
    cancel = threading.Event()
    thread = threading.Thread(
        target=run_assessment, args=(store, assessment_id, cancel), daemon=True,
    )
    thread.start()
    time.sleep(0.4)
    cancel.set()
    thread.join(timeout=15)
    assert not thread.is_alive()

    record = store.get_assessment(assessment_id)
    assert record["status"] in {"cancelled", "completed"}
    if record["status"] == "cancelled":
        assert record["summary"]["cancelled"] is True
