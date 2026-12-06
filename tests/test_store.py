"""Store regressions: finding IDs are per-assessment, legacy schemas migrate."""
from __future__ import annotations

import sqlite3

from sentinel.models import Finding
from sentinel.store import Store


def make_finding(finding_id: str, title: str = "test") -> Finding:
    return Finding(
        module="test", category="test", title=title, description="test",
        url="https://example.com/", severity="low", confidence="high",
        status="informational", impact="", remediation="", detection_method="test",
        id=finding_id,
    )


def create_assessment(store: Store, assessment_id: str) -> None:
    store.create_assessment(
        assessment_id=assessment_id, target_url="https://example.com/",
        host="example.com", profile="standard", authorized_by="QA",
        program_name="", policy_url="", scope={"allowed_hosts": ["example.com"]},
    )


def test_same_finding_ids_coexist_across_assessments(tmp_path):
    store = Store(tmp_path / "sentinel.db")
    create_assessment(store, "ASM-A")
    create_assessment(store, "ASM-B")

    store.replace_findings("ASM-A", [make_finding("SEN-001", "first")])
    store.replace_findings("ASM-B", [make_finding("SEN-001", "second")])

    assert store.get_finding("ASM-A", "SEN-001")["title"] == "first"
    assert store.get_finding("ASM-B", "SEN-001")["title"] == "second"

    store.replace_findings("ASM-A", [make_finding("SEN-001", "first updated")])
    assert store.get_finding("ASM-A", "SEN-001")["title"] == "first updated"
    assert store.get_finding("ASM-B", "SEN-001")["title"] == "second"


def test_legacy_findings_table_is_migrated(tmp_path):
    path = tmp_path / "legacy.db"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE findings (
            id TEXT PRIMARY KEY,
            assessment_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            module TEXT NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            url TEXT NOT NULL,
            method TEXT NOT NULL DEFAULT 'GET',
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL,
            status TEXT NOT NULL,
            impact TEXT NOT NULL DEFAULT '',
            remediation TEXT NOT NULL DEFAULT '',
            detection_method TEXT NOT NULL DEFAULT '',
            cwe TEXT NOT NULL DEFAULT '',
            owasp TEXT NOT NULL DEFAULT '',
            cve TEXT NOT NULL DEFAULT '',
            cvss REAL,
            cvss_vector TEXT NOT NULL DEFAULT '',
            param TEXT NOT NULL DEFAULT '',
            tags_json TEXT NOT NULL DEFAULT '[]',
            evidence_json TEXT NOT NULL DEFAULT '[]',
            validated_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE INDEX idx_findings_assessment ON findings(assessment_id);
        INSERT INTO findings (id, assessment_id, fingerprint, module, category, title,
                              description, url, severity, confidence, status, created_at)
        VALUES ('SEN-001', 'ASM-OLD', 'fp', 'test', 'test', 'legacy title',
                'desc', 'https://example.com/', 'low', 'high', 'informational',
                '2026-01-01T00:00:00+00:00');
    """)
    conn.commit()
    conn.close()

    store = Store(path)
    assert store.get_finding("ASM-OLD", "SEN-001")["title"] == "legacy title"

    create_assessment(store, "ASM-NEW")
    store.replace_findings("ASM-NEW", [make_finding("SEN-001", "new title")])
    assert store.get_finding("ASM-OLD", "SEN-001")["title"] == "legacy title"
    assert store.get_finding("ASM-NEW", "SEN-001")["title"] == "new title"


def test_v2_schema_gains_v3_columns_and_rejected_status(tmp_path):
    path = tmp_path / "v2.db"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE findings (
            id TEXT NOT NULL,
            assessment_id TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            module TEXT NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            url TEXT NOT NULL,
            method TEXT NOT NULL DEFAULT 'GET',
            severity TEXT NOT NULL,
            confidence TEXT NOT NULL,
            status TEXT NOT NULL,
            impact TEXT NOT NULL DEFAULT '',
            remediation TEXT NOT NULL DEFAULT '',
            detection_method TEXT NOT NULL DEFAULT '',
            cwe TEXT NOT NULL DEFAULT '',
            owasp TEXT NOT NULL DEFAULT '',
            cve TEXT NOT NULL DEFAULT '',
            cvss REAL,
            cvss_vector TEXT NOT NULL DEFAULT '',
            param TEXT NOT NULL DEFAULT '',
            tags_json TEXT NOT NULL DEFAULT '[]',
            evidence_json TEXT NOT NULL DEFAULT '[]',
            validated_by TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            PRIMARY KEY (assessment_id, id)
        );
        INSERT INTO findings (id, assessment_id, fingerprint, module, category, title,
                              description, url, severity, confidence, status, created_at)
        VALUES ('SEN-001', 'ASM-V2', 'fp', 'test', 'test', 'v2 finding',
                'desc', 'https://example.com/', 'low', 'high', 'false_positive',
                '2026-01-01T00:00:00+00:00');
    """)
    conn.commit()
    conn.close()

    store = Store(path)
    finding = store.get_finding("ASM-V2", "SEN-001")
    assert finding["status"] == "rejected"
    assert finding["confidence_score"] == 0
    assert finding["confidence_breakdown"] == []
    assert finding["exploitability"] == "not_assessed"
    assert finding["verification_history"] == []


def test_v3_fields_round_trip(tmp_path):
    store = Store(tmp_path / "v3.db")
    create_assessment(store, "ASM-V3")
    finding = make_finding("SEN-001")
    finding.confidence_score = 82
    finding.confidence_breakdown = [{"factor": "directness", "points": 30, "max": 30,
                                     "reason": "direct demonstration"}]
    finding.exploitability = "potential"
    finding.coverage_note = "Sampled endpoint only."
    finding.state_reason = "Independent verification passed."
    finding.record_verification("verification", "context-parse", "confirmed",
                                "Executable context reproduced.", ["EV-abc"])
    store.replace_findings("ASM-V3", [finding])

    loaded = store.get_finding("ASM-V3", "SEN-001")
    assert loaded["confidence_score"] == 82
    assert loaded["confidence_breakdown"][0]["factor"] == "directness"
    assert loaded["exploitability"] == "potential"
    assert loaded["coverage_note"] == "Sampled endpoint only."
    assert loaded["state_reason"] == "Independent verification passed."
    assert loaded["verification_history"][0]["evidence_refs"] == ["EV-abc"]
