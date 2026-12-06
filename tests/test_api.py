"""HTTP API integration tests (FastAPI TestClient against the local lab)."""
from __future__ import annotations

import time
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from sentinel.api import create_app
from sentinel.config import WEB_DIR
from tests.helpers import create_record


@pytest.fixture()
def client(tmp_path):
    app = create_app(tmp_path / "api-test.db", WEB_DIR)
    with TestClient(app) as test_client:
        yield test_client


def assessment_payload(vuln_lab, **overrides) -> dict:
    port = urlsplit(vuln_lab.url).port
    payload = {
        "target_url": vuln_lab.url + "/",
        "authorization_confirmed": True,
        "authorized_by": "QA Team",
        "program_name": "Sentinel Lab",
        "profile": "standard",
        "scope": {
            "allowed_hosts": ["localhost"],
            "allowed_schemes": ["http"],
            "allowed_ports": [port],
            "allowed_paths": ["/"],
            "denied_paths": [],
            "allowed_ip_ranges": [],
            "allow_private_networks": True,
            "requests_per_second": 40,
            "max_requests": 400,
            "timeout_seconds": 5,
        },
    }
    payload.update(overrides)
    return payload


def wait_for_terminal(client: TestClient, assessment_id: str,
                      timeout: float = 60.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        response = client.get(f"/api/assessments/{assessment_id}")
        assert response.status_code == 200
        record = response.json()
        if record["status"] in {"completed", "failed", "cancelled", "partial"} \
                and not record["running"]:
            return record
        time.sleep(0.15)
    raise AssertionError("assessment did not reach a terminal state in time")


# -- meta / UI -------------------------------------------------------------
def test_health_capabilities_and_security_headers(client):
    health = client.get("/api/health")
    assert health.status_code == 200 and health.json()["status"] == "ok"
    caps = client.get("/api/capabilities").json()
    assert caps["report_formats"] == ["html", "json", "csv", "pdf"]
    assert {m["name"] for m in caps["modules"]} >= {"injection", "exposure"}

    index = client.get("/")
    assert index.status_code == 200
    assert index.headers["Content-Security-Policy"].startswith("default-src")
    assert index.headers["X-Content-Type-Options"] == "nosniff"
    assert index.headers["X-Frame-Options"] == "DENY"
    assert "Sentinel" in index.text
    assert client.get("/static/app.js").status_code == 200


# -- validation ------------------------------------------------------------
def test_authorization_and_scope_validation(client, vuln_lab):
    payload = assessment_payload(vuln_lab)
    payload["authorization_confirmed"] = False
    response = client.post("/api/assessments", json=payload)
    assert response.status_code == 422
    assert "authorization" in response.json()["detail"].lower()

    payload = assessment_payload(vuln_lab)
    payload["scope"]["allowed_hosts"] = ["example.com"]
    response = client.post("/api/assessments", json=payload)
    assert response.status_code == 422

    payload = assessment_payload(vuln_lab, target_url="ftp://localhost/")
    response = client.post("/api/assessments", json=payload)
    assert response.status_code == 422


def test_scope_preview_lists_resolution_and_warnings(client, vuln_lab):
    response = client.post("/api/scope/preview", json=assessment_payload(vuln_lab))
    assert response.status_code == 200
    data = response.json()
    assert "127.0.0.1" in data["resolved_addresses"]
    assert any("Local-lab mode" in warning for warning in data["warnings"])


# -- full assessment -------------------------------------------------------
def test_assessment_lifecycle_and_reports(client, vuln_lab):
    created = client.post("/api/assessments", json=assessment_payload(vuln_lab))
    assert created.status_code == 201
    assessment_id = created.json()["id"]
    assert assessment_id.startswith("ASM-")

    record = wait_for_terminal(client, assessment_id)
    assert record["status"] == "completed"
    assert record["findings_total"] > 0
    assert record["running"] is False
    assert record["summary"]["coverage"]["requests_sent"] > 0

    findings = client.get(f"/api/assessments/{assessment_id}/findings").json()
    assert findings["total"] > 5

    critical = client.get(
        f"/api/assessments/{assessment_id}/findings", params={"severity": "critical"}
    ).json()
    assert critical["total"] >= 1
    assert all(f["severity"] == "critical" for f in critical["findings"])

    search = client.get(
        f"/api/assessments/{assessment_id}/findings", params={"q": "Environment"}
    ).json()
    assert search["total"] >= 1

    detail = client.get(
        f"/api/assessments/{assessment_id}/findings/{findings['findings'][0]['id']}"
    )
    assert detail.status_code == 200

    surface = client.get(f"/api/assessments/{assessment_id}/surface").json()
    assert surface["nodes"]

    events = client.get(f"/api/assessments/{assessment_id}/events").json()["events"]
    assert any(event["stage"] == "detection" for event in events)

    audit = client.get(f"/api/assessments/{assessment_id}/audit").json()["entries"]
    assert any(entry["action"] == "http_request" for entry in audit)

    listing = client.get("/api/assessments").json()["assessments"]
    assert any(item["id"] == assessment_id for item in listing)

    html = client.get(f"/api/assessments/{assessment_id}/report/html")
    assert html.status_code == 200
    assert "attachment" in html.headers["content-disposition"]
    assert b"<!doctype html>" in html.content.lower()

    pdf = client.get(f"/api/assessments/{assessment_id}/report/pdf")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")

    json_report = client.get(f"/api/assessments/{assessment_id}/report/json")
    assert json_report.status_code == 200
    assert json_report.json()["assessment"]["id"] == assessment_id

    csv_report = client.get(f"/api/assessments/{assessment_id}/report/csv")
    assert csv_report.status_code == 200
    assert csv_report.content.startswith(b"\xef\xbb\xbf")

    bad = client.get(f"/api/assessments/{assessment_id}/report/docx")
    assert bad.status_code == 400
    missing = client.get("/api/assessments/ASM-NOPE/report/html")
    assert missing.status_code == 404

    stream = client.get(f"/api/assessments/{assessment_id}/stream", params={"after": 10**9})
    assert "event: end" in stream.text

    completed_cancel = client.post(f"/api/assessments/{assessment_id}/cancel")
    assert completed_cancel.status_code == 409


# -- cancellation ----------------------------------------------------------
def test_cancel_unknown_and_queued_assessment(client, vuln_lab):
    assert client.get("/api/assessments/ASM-UNKNOWN").status_code == 404
    assert client.post("/api/assessments/ASM-UNKNOWN/cancel").status_code == 404

    store = client.app.state.store
    assessment_id = create_record(store, vuln_lab.url, assessment_id="ASM-QUEUED-01")

    response = client.post(f"/api/assessments/{assessment_id}/cancel")
    assert response.status_code == 200
    assert client.get(f"/api/assessments/{assessment_id}").json()["status"] == "cancelled"
    assert client.post(f"/api/assessments/{assessment_id}/cancel").status_code == 409


# -- intel -----------------------------------------------------------------
def test_intel_endpoints(client):
    local = client.get("/api/intel/local").json()
    assert len(local["entries"]) >= 5
    known = client.get("/api/intel/cve/CVE-2020-35489")
    assert known.status_code == 200
    assert known.json()["cve"] == "CVE-2020-35489"
    assert client.get("/api/intel/cve/CVE-1999-0001").status_code == 404
    assert client.get("/api/intel/cve/garbage").status_code == 404


# -- remediation & comparison ----------------------------------------------
def test_remediation_endpoint(client, vuln_lab):
    from sentinel.models import Finding

    assert client.get("/api/assessments/ASM-UNKNOWN/remediation").status_code == 404
    store = client.app.state.store
    assessment_id = create_record(store, vuln_lab.url, assessment_id="ASM-REMED-01")
    store.replace_findings(assessment_id, [Finding(
        module="injection", category="injection", title="Reflected input",
        description="test", url=vuln_lab.url + "/reflect?q=x", param="q",
        severity="high", confidence="medium", status="suspected",
        tags=["xss"], detection_method="test", id="SEN-001",
    )])
    data = client.get(f"/api/assessments/{assessment_id}/remediation").json()
    assert data["material_findings"] == 1
    assert data["steps"][0]["category"] == "injection"
    assert "never modifies" in data["note"]


def test_compare_endpoint(client, vuln_lab):
    from sentinel.models import Finding

    store = client.app.state.store
    base = create_record(store, vuln_lab.url, assessment_id="ASM-CMP-BASE")
    new = create_record(store, vuln_lab.url, assessment_id="ASM-CMP-NEW")
    other_host = create_record(store, "http://otherhost.invalid/", assessment_id="ASM-CMP-OTHER")
    finding = Finding(
        module="injection", category="injection", title="Reflected input",
        description="test", url=vuln_lab.url + "/reflect?q=x", param="q",
        severity="high", confidence="medium", status="suspected",
        detection_method="test", id="SEN-001",
    )
    store.replace_findings(base, [finding])
    store.replace_findings(new, [])
    store.replace_surface(new, [{"id": "page:/reflect", "kind": "page",
                                 "label": "/reflect", "url": vuln_lab.url + "/reflect",
                                 "meta": {}}], [])

    assert client.get(f"/api/assessments/{base}/compare/ASM-UNKNOWN").status_code == 404
    assert client.get(f"/api/assessments/{base}/compare/{other_host}").status_code == 400
    data = client.get(f"/api/assessments/{base}/compare/{new}").json()
    assert data["counts"]["resolved_verified"] == 1
    assert "never treated as proof" in data["statement"]
