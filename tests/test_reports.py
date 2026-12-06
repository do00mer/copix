"""Report generation: HTML/JSON/CSV/PDF integrity and escaping."""
from __future__ import annotations

import csv
import io
import json

import pytest

from sentinel.models import Finding
from sentinel.reports import generate_report
from sentinel.store import Store


@pytest.fixture()
def populated_store(store: Store) -> Store:
    store.create_assessment(
        assessment_id="ASM-REPORT-0001", target_url="https://example.com/",
        host="example.com", profile="standard", authorized_by="QA Team",
        program_name="Example program", policy_url="https://example.com/policy",
        scope={"allowed_hosts": ["example.com"], "allowed_ports": [443],
               "allowed_paths": ["/"], "denied_paths": [], "allowed_schemes": ["https"]},
    )
    findings = [
        Finding(
            module="exposure", category="information_disclosure",
            title="Environment file exposed", description="Read-only GET of /.env.",
            url="https://example.com/.env", severity="critical", confidence="high",
            status="confirmed", impact="Secrets may be disclosed.",
            remediation="Remove the file and rotate secrets.", detection_method="GET",
            cwe="CWE-538", owasp="A05", id="SEN-001",
            evidence=[{"path": "/.env", "variable_names": ["SECRET_KEY=<redacted>"]}],
            tags=["exposure"],
        ),
        Finding(
            module="injection", category="injection",
            title="Reflected input <script>alert(1)</script>", description="Marker test.",
            url="https://example.com/search?q=1", severity="high", confidence="medium",
            status="suspected", impact="Potential XSS.", remediation="Encode output.",
            detection_method="Marker probe", cwe="CWE-79", owasp="A03", id="SEN-002",
            evidence=[{"request_url": "https://example.com/search?q=%22marker%22",
                       "marker": "<sentinelmarker>"}],
            tags=["injection", "xss-reflect"],
        ),
    ]
    store.replace_findings("ASM-REPORT-0001", findings)
    store.update_assessment(
        "ASM-REPORT-0001",
        summary_json=json.dumps({
            "risk_score": 60,
            "rating": "Elevated signal",
            "severity_counts": {"critical": 1, "high": 1, "medium": 0,
                                "low": 0, "info": 0},
            "status_counts": {"confirmed": 1, "suspected": 1, "informational": 0,
                              "unable_to_verify": 0, "false_positive": 0},
            "distribution": [],
            "coverage": {"pages_crawled": 3, "forms": 1, "parameters": 2,
                         "requests_sent": 12, "request_budget": 150,
                         "profile": "standard", "elapsed_seconds": 1.2},
            "chains": [],
            "limitations": ["Non-destructive assessment.", "Coverage is bounded."],
            "statement": "Not a certification.",
        }),
    )
    return store


@pytest.mark.parametrize("fmt,magic", [
    ("html", b"<!doctype html>"),
    ("json", b"{"),
    ("csv", b"\xef\xbb\xbf"),
    ("pdf", b"%PDF"),
])
def test_report_formats_generate(populated_store, fmt, magic):
    body, filename, mimetype = generate_report(populated_store, "ASM-REPORT-0001", fmt)
    assert body.lower().startswith(magic.lower())
    assert filename.endswith("." + fmt)
    assert "ASM-REPORT-0001" in filename


def test_html_escapes_finding_content(populated_store):
    body, _, mimetype = generate_report(populated_store, "ASM-REPORT-0001", "html")
    html = body.decode("utf-8")
    assert mimetype.startswith("text/html")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "Environment file exposed" in html
    assert "https://example.com/.env" in html
    assert "Non-destructive assessment." in html


def test_json_report_contains_all_sections(populated_store):
    body, _, mimetype = generate_report(populated_store, "ASM-REPORT-0001", "json")
    payload = json.loads(body)
    assert mimetype.startswith("application/json")
    assert payload["assessment"]["id"] == "ASM-REPORT-0001"
    assert len(payload["findings"]) == 2
    assert payload["findings"][0]["severity_label"] in {"Critical", "High"}
    assert payload["assessment"]["summary"]["limitations"]
    assert "audit" in payload


def test_csv_report_has_header_and_rows(populated_store):
    body, _, _ = generate_report(populated_store, "ASM-REPORT-0001", "csv")
    text = body.decode("utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(text)))
    assert len(rows) == 2
    assert {"id", "title", "severity", "status", "url"} <= set(rows[0].keys())


def test_pdf_report_is_well_formed(populated_store):
    body, _, mimetype = generate_report(populated_store, "ASM-REPORT-0001", "pdf")
    assert mimetype == "application/pdf"
    assert body.startswith(b"%PDF") and body.rstrip().endswith(b"%%EOF")
    assert len(body) > 1000


def test_unknown_format_and_missing_assessment(populated_store):
    with pytest.raises(ValueError):
        generate_report(populated_store, "ASM-REPORT-0001", "docx")
    with pytest.raises(LookupError):
        generate_report(populated_store, "ASM-MISSING", "html")


def test_reports_include_remediation_plan(populated_store):
    html_bytes, _, _ = generate_report(populated_store, "ASM-REPORT-0001", "html")
    html = html_bytes.decode("utf-8")
    assert "خطة الإصلاح المقترحة" in html
    assert "never modifies" in html
    assert "السبب الجذري" in html

    json_bytes, _, _ = generate_report(populated_store, "ASM-REPORT-0001", "json")
    payload = json.loads(json_bytes)
    assert payload["remediation"]["material_findings"] == 2
    assert payload["remediation"]["steps"]

    csv_bytes, _, _ = generate_report(populated_store, "ASM-REPORT-0001", "csv")
    header = next(csv.reader(io.StringIO(csv_bytes.decode("utf-8"))))
    for column in ("confidence_score", "exploitability", "state_reason"):
        assert column in header

    pdf_bytes, _, _ = generate_report(populated_store, "ASM-REPORT-0001", "pdf")
    assert pdf_bytes.startswith(b"%PDF")


def test_html_report_shows_verification_history_and_confidence(populated_store):
    findings = populated_store.get_findings("ASM-REPORT-0001")
    target = findings[0]
    populated_store.replace_findings("ASM-REPORT-0001", [])
    from sentinel.models import Finding as F
    finding = F(
        module="exposure", category="information_disclosure", title="Exposed file",
        description="test", url="https://example.com/.env", severity="critical",
        confidence="high", status="confirmed", detection_method="GET", id="SEN-001",
        state_reason="Independently re-fetched and content matched.",
        confidence_score=85,
        confidence_breakdown=[{"factor": "directness", "weight": 30, "awarded": 30,
                               "reason": "Direct observation"}],
    )
    finding.record_verification("verification", "independent-refetch", "confirmed",
                                "Second fetch matched.", ["EV-abc123"])
    populated_store.replace_findings("ASM-REPORT-0001", [finding])
    html_bytes, _, _ = generate_report(populated_store, "ASM-REPORT-0001", "html")
    html = html_bytes.decode("utf-8")
    assert "Independently re-fetched" in html
    assert "independent-refetch" in html
    assert "EV-abc123" in html
    assert "85/100" in html
    assert "Direct observation" in html
