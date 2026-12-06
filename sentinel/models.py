"""Shared data models for findings and assessment requests."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import BaseModel, Field, field_validator

from .scope import ScopeError, ScopePolicy, normalize_url

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}
STATUS_LABELS = {
    "confirmed": "Confirmed",
    "suspected": "Suspected",
    "informational": "Informational",
    "inconclusive": "Inconclusive",
    "unable_to_verify": "Unable to Verify",
    "rejected": "Rejected",
}
# v2 legacy name -> v3 state
LEGACY_STATUS_MAP = {"false_positive": "rejected"}
EXPLOITABILITY_LABELS = {
    "not_assessed": "Not assessed",
    "configuration_weakness": "Configuration weakness",
    "potential": "Potential",
    "demonstrated_read_only": "Demonstrated (read-only evidence)",
}
SEVERITY_LABELS = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
}

PROFILE_NAMES = ("passive", "standard", "deep")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Finding:
    module: str
    category: str
    title: str
    description: str
    url: str
    severity: str = "info"
    confidence: str = "medium"
    status: str = "informational"
    method: str = "GET"
    impact: str = ""
    remediation: str = ""
    detection_method: str = ""
    cwe: str = ""
    owasp: str = ""
    cve: str = ""
    cvss: float | None = None
    cvss_vector: str = ""
    param: str = ""
    tags: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    id: str = ""
    fingerprint: str = ""
    validated_by: str = ""
    created_at: str = field(default_factory=utc_now)
    confidence_score: int = 0
    confidence_breakdown: list[dict[str, Any]] = field(default_factory=list)
    exploitability: str = "not_assessed"
    coverage_note: str = ""
    verification_history: list[dict[str, Any]] = field(default_factory=list)
    state_reason: str = ""

    def __post_init__(self) -> None:
        self.severity = (self.severity or "info").lower()
        self.confidence = (self.confidence or "medium").lower()
        self.status = (self.status or "informational").lower()
        self.status = LEGACY_STATUS_MAP.get(self.status, self.status)
        if self.severity not in SEVERITY_ORDER:
            self.severity = "info"
        if self.confidence not in CONFIDENCE_ORDER:
            self.confidence = "low"
        if self.status not in STATUS_LABELS:
            self.status = "informational"
        if self.exploitability not in EXPLOITABILITY_LABELS:
            self.exploitability = "not_assessed"
        if not self.fingerprint:
            # Probe payloads carry random per-run markers; identity must depend on
            # the path and parameter names only, or rescans never match.
            parts = urlsplit(self.url)
            keys = "&".join(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}))
            stable_url = parts.path + ("?" + keys if keys else "")
            raw = "|".join([self.module, self.title, stable_url, self.param]).lower()
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    def record_verification(self, stage: str, method: str, result: str,
                            explanation: str, evidence_refs: list[str] | None = None) -> None:
        """Append an append-only verification decision with evidence references."""
        self.verification_history.append({
            "stage": stage,
            "method": method,
            "result": result,
            "explanation": explanation,
            "evidence_refs": list(evidence_refs or []),
            "ts": utc_now(),
        })

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        allowed = {key for key in cls.__dataclass_fields__}
        return cls(**{key: value for key, value in data.items() if key in allowed})

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABELS.get(self.severity, self.severity)

    @property
    def status_label(self) -> str:
        return STATUS_LABELS.get(self.status, self.status)


class ScopeOptions(BaseModel):
    allowed_hosts: list[str] | None = None
    allowed_schemes: list[str] | None = None
    allowed_ports: list[int] | None = None
    allowed_paths: list[str] = Field(default_factory=lambda: ["/"])
    denied_paths: list[str] = Field(default_factory=list)
    allowed_ip_ranges: list[str] = Field(default_factory=list)
    allow_private_networks: bool = False
    requests_per_second: float = 2.0
    max_requests: int = 150
    timeout_seconds: float = 8.0


class AssessmentCreate(BaseModel):
    target_url: str
    authorization_confirmed: bool = False
    authorized_by: str = ""
    program_name: str = ""
    policy_url: str = ""
    profile: Literal["passive", "standard", "deep"] = "standard"
    scope: ScopeOptions = Field(default_factory=ScopeOptions)

    @field_validator("target_url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        try:
            return normalize_url(value)
        except ScopeError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("authorized_by")
    @classmethod
    def _validate_authorizer(cls, value: str) -> str:
        return value.strip()

    def build_scope(self) -> dict[str, Any]:
        """Build a fully explicit scope policy around the validated target."""
        host = (urlsplit(self.target_url).hostname or "").lower()
        scheme = (urlsplit(self.target_url).scheme or "https").lower()
        port = urlsplit(self.target_url).port or (443 if scheme == "https" else 80)

        hosts = [h.strip() for h in (self.scope.allowed_hosts or []) if h.strip()]
        if not hosts:
            hosts = [host]
        if host not in hosts and not any(
            h.startswith("*.") and host.endswith("." + h[2:].lower()) for h in hosts
        ):
            raise ValueError(
                f"The target host {host!r} is not covered by the allowed hosts list."
            )

        schemes = self.scope.allowed_schemes or ["https", "http"]
        ports = self.scope.allowed_ports or sorted({80, 443, port})

        payload = {
            "allowed_hosts": hosts,
            "allowed_schemes": schemes,
            "allowed_ports": ports,
            "allowed_paths": self.scope.allowed_paths or ["/"],
            "denied_paths": self.scope.denied_paths,
            "allowed_ip_ranges": self.scope.allowed_ip_ranges,
            "allow_private_networks": self.scope.allow_private_networks,
            "requests_per_second": self.scope.requests_per_second,
            "max_requests": self.scope.max_requests,
            "timeout_seconds": self.scope.timeout_seconds,
        }
        policy = ScopePolicy.from_dict(payload)
        return policy.to_dict()

    def validate_authorization(self) -> None:
        if not self.authorization_confirmed:
            raise ValueError(
                "Explicit authorization confirmation is required before an assessment."
            )
        if len(self.authorized_by) < 2:
            raise ValueError("Record who authorized this assessment (authorized_by).")
