"""SQLite persistence layer (PostgreSQL-friendly: all access goes through this module)."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

from .config import DB_PATH, ensure_dirs
from .models import (
    CONFIDENCE_ORDER,
    SEVERITY_LABELS,
    SEVERITY_ORDER,
    STATUS_LABELS,
    Finding,
    utc_now,
)

FINDINGS_DDL = """
CREATE TABLE IF NOT EXISTS findings (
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
    confidence_score INTEGER NOT NULL DEFAULT 0,
    confidence_breakdown_json TEXT NOT NULL DEFAULT '[]',
    exploitability TEXT NOT NULL DEFAULT 'not_assessed',
    coverage_note TEXT NOT NULL DEFAULT '',
    verification_history_json TEXT NOT NULL DEFAULT '[]',
    state_reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (assessment_id, id)
);
"""

V3_FINDING_COLUMNS = {
    "confidence_score": "INTEGER NOT NULL DEFAULT 0",
    "confidence_breakdown_json": "TEXT NOT NULL DEFAULT '[]'",
    "exploitability": "TEXT NOT NULL DEFAULT 'not_assessed'",
    "coverage_note": "TEXT NOT NULL DEFAULT ''",
    "verification_history_json": "TEXT NOT NULL DEFAULT '[]'",
    "state_reason": "TEXT NOT NULL DEFAULT ''",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    target_url TEXT NOT NULL,
    host TEXT NOT NULL,
    profile TEXT NOT NULL,
    status TEXT NOT NULL,
    phase TEXT NOT NULL DEFAULT 'queued',
    progress INTEGER NOT NULL DEFAULT 0,
    authorized_by TEXT NOT NULL,
    program_name TEXT NOT NULL DEFAULT '',
    policy_url TEXT NOT NULL DEFAULT '',
    scope_json TEXT NOT NULL,
    summary_json TEXT NOT NULL DEFAULT '{}',
    ai_json TEXT NOT NULL DEFAULT '{}',
    error TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    stage TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_assessment ON events(assessment_id, id);
""" + FINDINGS_DDL + """
CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
CREATE TABLE IF NOT EXISTS surface_nodes (
    assessment_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    label TEXT NOT NULL,
    url TEXT NOT NULL DEFAULT '',
    meta_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (assessment_id, node_id)
);
CREATE TABLE IF NOT EXISTS surface_edges (
    assessment_id TEXT NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    relation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    assessment_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    level TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_assessment ON audit_log(assessment_id, id);
CREATE TABLE IF NOT EXISTS intel_cache (
    key TEXT PRIMARY KEY,
    fetched_at TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
"""


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _loads(value: str | None, fallback: Any) -> Any:
    if not value:
        return fallback
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return fallback


def _migrate_findings_key(conn: sqlite3.Connection) -> None:
    """Rebuild legacy findings tables where ``id`` alone was the primary key.

    Finding IDs are per-assessment (SEN-001, SEN-002 ...), so the key must be
    (assessment_id, id) or a second assessment collides with the first.
    """
    info = conn.execute("PRAGMA table_info(findings)").fetchall()
    if not info:
        return
    pk = [row["name"] for row in sorted(info, key=lambda row: row["pk"]) if row["pk"]]
    if pk == ["assessment_id", "id"]:
        return
    conn.execute("ALTER TABLE findings RENAME TO findings_legacy")
    conn.execute("DROP INDEX IF EXISTS idx_findings_assessment")
    conn.execute(FINDINGS_DDL)
    columns = (
        "id, assessment_id, fingerprint, module, category, title, description, url, "
        "method, severity, confidence, status, impact, remediation, detection_method, "
        "cwe, owasp, cve, cvss, cvss_vector, param, tags_json, evidence_json, "
        "validated_by, created_at"
    )
    conn.execute(f"INSERT INTO findings ({columns}) SELECT {columns} FROM findings_legacy")
    conn.execute("DROP TABLE findings_legacy")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id)")


def _migrate_v3_columns(conn: sqlite3.Connection) -> None:
    info = conn.execute("PRAGMA table_info(findings)").fetchall()
    if not info:
        return
    existing = {row["name"] for row in info}
    for column, ddl in V3_FINDING_COLUMNS.items():
        if column not in existing:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {column} {ddl}")
    conn.execute("UPDATE findings SET status='rejected' WHERE status='false_positive'")


class Store:
    def __init__(self, path: str | Path = DB_PATH):
        ensure_dirs()
        self.path = str(path)
        self._lock = threading.Lock()
        with self._session() as conn:
            conn.executescript(SCHEMA)
            _migrate_findings_key(conn)
            _migrate_v3_columns(conn)
            conn.commit()
            conn.execute("PRAGMA journal_mode=WAL")

    @contextmanager
    def _session(self):
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=15000")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    # -- assessments ------------------------------------------------------
    def create_assessment(self, *, assessment_id: str, target_url: str, host: str,
                          profile: str, authorized_by: str, program_name: str,
                          policy_url: str, scope: dict) -> None:
        now = utc_now()
        with self._lock, self._session() as conn:
            conn.execute(
                """INSERT INTO assessments
                   (id, created_at, updated_at, target_url, host, profile, status, phase,
                    progress, authorized_by, program_name, policy_url, scope_json)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (assessment_id, now, now, target_url, host, profile, "queued", "queued",
                 0, authorized_by, program_name, policy_url, _json(scope)),
            )

    def update_assessment(self, assessment_id: str, **fields: Any) -> None:
        allowed = {
            "status", "phase", "progress", "summary_json", "ai_json", "error",
            "updated_at",
        }
        payload = {k: v for k, v in fields.items() if k in allowed}
        payload["updated_at"] = utc_now()
        assignments = ", ".join(f"{key} = ?" for key in payload)
        with self._lock, self._session() as conn:
            conn.execute(
                f"UPDATE assessments SET {assignments} WHERE id = ?",
                (*payload.values(), assessment_id),
            )

    def get_assessment(self, assessment_id: str) -> dict | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT * FROM assessments WHERE id = ?", (assessment_id,)
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["scope"] = _loads(data.pop("scope_json"), {})
        data["summary"] = _loads(data.pop("summary_json"), {})
        data["ai"] = _loads(data.pop("ai_json"), {})
        return data

    def get_status(self, assessment_id: str) -> str | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT status FROM assessments WHERE id = ?", (assessment_id,)
            ).fetchone()
        return row["status"] if row else None

    def list_assessments(self, limit: int = 50) -> list[dict]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT id, created_at, updated_at, target_url, host, profile, status, "
                "phase, progress, program_name, error FROM assessments "
                "ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def reset_stale(self) -> int:
        """Mark assessments interrupted by a process restart."""
        with self._lock, self._session() as conn:
            cursor = conn.execute(
                "UPDATE assessments SET status='interrupted', phase='interrupted', "
                "error='Assessment interrupted by server restart.' "
                "WHERE status IN ('queued','running')"
            )
            return cursor.rowcount

    # -- events -----------------------------------------------------------
    def add_event(self, assessment_id: str, stage: str, message: str,
                  level: str = "info", data: dict | None = None) -> int:
        with self._lock, self._session() as conn:
            cursor = conn.execute(
                "INSERT INTO events (assessment_id, ts, stage, level, message, data_json) "
                "VALUES (?,?,?,?,?,?)",
                (assessment_id, utc_now(), stage, level, message, _json(data or {})),
            )
            return int(cursor.lastrowid)

    def events_after(self, assessment_id: str, last_id: int = 0,
                     limit: int = 400) -> list[dict]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM events WHERE assessment_id = ? AND id > ? "
                "ORDER BY id ASC LIMIT ?",
                (assessment_id, last_id, limit),
            ).fetchall()
        events = []
        for row in rows:
            item = dict(row)
            item["data"] = _loads(item.pop("data_json"), {})
            events.append(item)
        return events

    # -- findings ---------------------------------------------------------
    def replace_findings(self, assessment_id: str, findings: Iterable[Finding]) -> None:
        rows = []
        for finding in findings:
            data = finding.to_dict()
            rows.append((
                data["id"], assessment_id, data["fingerprint"], data["module"],
                data["category"], data["title"], data["description"], data["url"],
                data["method"], data["severity"], data["confidence"], data["status"],
                data["impact"], data["remediation"], data["detection_method"],
                data["cwe"], data["owasp"], data["cve"], data["cvss"],
                data["cvss_vector"], data["param"], _json(data["tags"]),
                _json(data["evidence"]), data["validated_by"], data["created_at"],
                data["confidence_score"], _json(data["confidence_breakdown"]),
                data["exploitability"], data["coverage_note"],
                _json(data["verification_history"]), data["state_reason"],
            ))
        with self._lock, self._session() as conn:
            conn.execute("DELETE FROM findings WHERE assessment_id = ?", (assessment_id,))
            conn.executemany(
                """INSERT INTO findings
                   (id, assessment_id, fingerprint, module, category, title, description,
                    url, method, severity, confidence, status, impact, remediation,
                    detection_method, cwe, owasp, cve, cvss, cvss_vector, param,
                    tags_json, evidence_json, validated_by, created_at,
                    confidence_score, confidence_breakdown_json, exploitability,
                    coverage_note, verification_history_json, state_reason)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                rows,
            )

    def get_findings(self, assessment_id: str, severity: str | None = None,
                     confidence: str | None = None, category: str | None = None,
                     status: str | None = None, search: str | None = None) -> list[dict]:
        query = "SELECT * FROM findings WHERE assessment_id = ?"
        params: list[Any] = [assessment_id]
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if confidence:
            query += " AND confidence = ?"
            params.append(confidence)
        if category:
            query += " AND category = ?"
            params.append(category)
        if status:
            query += " AND status = ?"
            params.append(status)
        if search:
            query += " AND (title LIKE ? OR url LIKE ? OR description LIKE ? OR cve LIKE ?)"
            like = f"%{search}%"
            params.extend([like, like, like, like])
        with self._session() as conn:
            rows = conn.execute(query, params).fetchall()
        findings = []
        for row in rows:
            item = dict(row)
            item["tags"] = _loads(item.pop("tags_json"), [])
            item["evidence"] = _loads(item.pop("evidence_json"), [])
            item["confidence_breakdown"] = _loads(item.pop("confidence_breakdown_json"), [])
            item["verification_history"] = _loads(item.pop("verification_history_json"), [])
            if item["status"] == "false_positive":
                item["status"] = "rejected"
            item["severity_label"] = SEVERITY_LABELS.get(item["severity"], item["severity"])
            item["status_label"] = STATUS_LABELS.get(item["status"], item["status"])
            findings.append(item)
        findings.sort(key=lambda f: (
            SEVERITY_ORDER.get(f["severity"], 9),
            CONFIDENCE_ORDER.get(f["confidence"], 9),
            f["title"],
        ))
        return findings

    def get_finding(self, assessment_id: str, finding_id: str) -> dict | None:
        for finding in self.get_findings(assessment_id):
            if finding["id"] == finding_id:
                return finding
        return None

    # -- surface ----------------------------------------------------------
    def replace_surface(self, assessment_id: str, nodes: list[dict],
                        edges: list[dict]) -> None:
        node_rows = [
            (assessment_id, node["id"], node["kind"], node["label"],
             node.get("url", ""), _json(node.get("meta", {})))
            for node in nodes
        ]
        edge_rows = [
            (assessment_id, edge["source"], edge["target"], edge["relation"])
            for edge in edges
        ]
        with self._lock, self._session() as conn:
            conn.execute("DELETE FROM surface_nodes WHERE assessment_id = ?", (assessment_id,))
            conn.execute("DELETE FROM surface_edges WHERE assessment_id = ?", (assessment_id,))
            conn.executemany(
                "INSERT OR IGNORE INTO surface_nodes (assessment_id, node_id, kind, label, url, meta_json) "
                "VALUES (?,?,?,?,?,?)",
                node_rows,
            )
            conn.executemany(
                "INSERT INTO surface_edges (assessment_id, source, target, relation) "
                "VALUES (?,?,?,?)",
                edge_rows,
            )

    def get_surface(self, assessment_id: str) -> dict:
        with self._session() as conn:
            nodes = [dict(row) for row in conn.execute(
                "SELECT * FROM surface_nodes WHERE assessment_id = ?", (assessment_id,)
            ).fetchall()]
            edges = [dict(row) for row in conn.execute(
                "SELECT * FROM surface_edges WHERE assessment_id = ?", (assessment_id,)
            ).fetchall()]
        for node in nodes:
            node["meta"] = _loads(node.pop("meta_json"), {})
        return {"nodes": nodes, "edges": edges}

    # -- audit ------------------------------------------------------------
    def add_audit(self, assessment_id: str, actor: str, action: str,
                  detail: str, level: str = "info") -> None:
        with self._lock, self._session() as conn:
            conn.execute(
                "INSERT INTO audit_log (ts, assessment_id, actor, action, detail, level) "
                "VALUES (?,?,?,?,?,?)",
                (utc_now(), assessment_id, actor, action, detail[:4000], level),
            )

    def get_audit(self, assessment_id: str, limit: int = 500) -> list[dict]:
        with self._session() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE assessment_id = ? ORDER BY id DESC LIMIT ?",
                (assessment_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    # -- stats ------------------------------------------------------------
    def stats(self) -> dict:
        with self._session() as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM assessments").fetchone()["c"]
            completed = conn.execute(
                "SELECT COUNT(*) AS c FROM assessments WHERE status='completed'"
            ).fetchone()["c"]
            active = conn.execute(
                "SELECT COUNT(*) AS c FROM assessments WHERE status IN ('queued','running')"
            ).fetchone()["c"]
            severity = {
                row["severity"]: row["c"] for row in conn.execute(
                    "SELECT severity, COUNT(*) AS c FROM findings GROUP BY severity"
                ).fetchall()
            }
            recent = conn.execute(
                "SELECT id, created_at, target_url, status, progress, profile, host "
                "FROM assessments ORDER BY created_at DESC LIMIT 8"
            ).fetchall()
            totals = conn.execute(
                "SELECT COUNT(*) AS c FROM findings"
            ).fetchone()["c"]
        return {
            "total_assessments": total,
            "completed_assessments": completed,
            "active_assessments": active,
            "total_findings": totals,
            "critical_findings": severity.get("critical", 0),
            "high_findings": severity.get("high", 0),
            "severity": {key: severity.get(key, 0)
                         for key in ("critical", "high", "medium", "low", "info")},
            "recent": [dict(row) for row in recent],
        }

    # -- intel cache ------------------------------------------------------
    def cache_get(self, key: str) -> tuple[str, Any] | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT fetched_at, payload_json FROM intel_cache WHERE key = ?", (key,)
            ).fetchone()
        if not row:
            return None
        return row["fetched_at"], _loads(row["payload_json"], None)

    def cache_set(self, key: str, payload: Any) -> None:
        with self._lock, self._session() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO intel_cache (key, fetched_at, payload_json) VALUES (?,?,?)",
                (key, utc_now(), _json(payload)),
            )
