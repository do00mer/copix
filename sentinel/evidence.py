"""Centralized evidence layer: normalization, redaction, provenance, bounded storage.

Every evidence item persisted or reported by Sentinel v3 is a normalized envelope:

    {"evidence_id": "EV-...", "kind": "observation"|"derived",
     "provenance": {...}, "data": {...}}

Raw observations and derived conclusions are kept separate. Secret values are
redacted before persistence. Snippets are bounded. Legacy flat evidence dicts
(from v2 detectors) are wrapped transparently.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .models import utc_now

REDACTED = "<redacted>"
MAX_SNIPPET = 400
MAX_LIST_ITEMS = 30
MAX_DEPTH = 6

SENSITIVE_KEYS = {
    "password", "passwd", "pass", "secret", "secret_key", "token", "access_token",
    "refresh_token", "authorization", "cookie", "set-cookie", "api_key", "apikey",
    "private_key", "client_secret", "session", "sessionid", "credentials",
}

SENSITIVE_PARAM_NAMES = {
    "password", "passwd", "pass", "secret", "token", "access_token", "api_key",
    "apikey", "key", "auth", "session", "sessionid", "csrf", "csrf_token",
    "csrftoken", "_token", "signature", "sig",
}

_ASSIGN_RE = re.compile(
    r"(?i)\b((?:[a-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)"
    r"[a-z0-9_]*|authorization|cookie)\s*[=:]\s*)([^\s,;'\"&]{4,})"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/-]{8,}=*")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BASIC_AUTH_RE = re.compile(r"(?i)\b(basic\s+)[A-Za-z0-9+/]{8,}=*")


def redact_text(text: str) -> str:
    """Remove secret-looking values from free text while keeping it inspectable."""
    if not isinstance(text, str) or not text:
        return text
    text = _JWT_RE.sub(REDACTED, text)
    text = _BEARER_RE.sub(r"\1" + REDACTED, text)
    text = _BASIC_AUTH_RE.sub(r"\1" + REDACTED, text)
    text = _ASSIGN_RE.sub(r"\1" + REDACTED, text)
    return text


def redact_url(url: str) -> str:
    """Mask values of sensitive query parameters, keep names and structure."""
    if not isinstance(url, str) or "?" not in url:
        return url
    try:
        parts = urlsplit(url)
        query = parse_qsl(parts.query, keep_blank_values=True)
    except ValueError:
        return url
    masked = [
        (name, REDACTED if name.lower() in SENSITIVE_PARAM_NAMES else value)
        for name, value in query
    ]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(masked), ""))


def _redact_value(key: str, value: Any, depth: int) -> Any:
    if depth > MAX_DEPTH:
        return "<truncated>"
    lowered = key.lower()
    if lowered in SENSITIVE_KEYS and isinstance(value, str) and value:
        if lowered in {"cookie", "set-cookie"}:
            name = value.split("=", 1)[0].strip()
            return f"{name}={REDACTED}" if name else REDACTED
        return REDACTED
    return _walk(value, depth + 1)


def _walk(value: Any, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        return "<truncated>"
    if isinstance(value, str):
        text = redact_text(value)
        if len(text) > MAX_SNIPPET:
            text = text[:MAX_SNIPPET] + "…"
        return text
    if isinstance(value, dict):
        return {str(k): _redact_value(str(k), v, depth) for k, v in list(value.items())[:40]}
    if isinstance(value, (list, tuple)):
        return [_walk(item, depth + 1) for item in list(value)[:MAX_LIST_ITEMS]]
    return value


def _evidence_id(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    return "EV-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def is_normalized(item: Any) -> bool:
    return (
        isinstance(item, dict)
        and isinstance(item.get("evidence_id"), str)
        and item.get("kind") in ("observation", "derived")
        and isinstance(item.get("provenance"), dict)
        and isinstance(item.get("data"), dict)
    )


def normalize_item(item: dict, *, stage: str = "detection", module: str = "",
                   kind: str = "observation") -> dict:
    """Wrap a raw evidence dict into the normalized envelope (idempotent)."""
    if is_normalized(item):
        return item
    data = dict(item)
    request_url = str(data.get("request_url") or data.get("url") or "")
    provenance = {
        "stage": stage,
        "module": module or str(data.get("module", "")),
        "request_url": redact_url(request_url),
        "method": "GET",
        "ts": utc_now(),
    }
    if "request_url" in data:
        data["request_url"] = redact_url(str(data["request_url"]))
    cleaned = _walk(data)
    envelope = {"kind": kind, "provenance": provenance, "data": cleaned}
    envelope["evidence_id"] = _evidence_id(envelope)
    return envelope


def normalize_finding(finding, *, stage: str = "detection") -> None:
    finding.evidence = [
        normalize_item(item if isinstance(item, dict) else {"value": item},
                       stage=stage, module=finding.module)
        for item in finding.evidence
    ]


def add_observation(finding, data: dict, *, stage: str, module: str = "",
                    request_url: str = "") -> str:
    """Append a new raw observation; never overwrites existing evidence."""
    payload = dict(data)
    if request_url and "request_url" not in payload:
        payload["request_url"] = request_url
    item = normalize_item(payload, stage=stage, module=module or finding.module,
                          kind="observation")
    finding.evidence.append(item)
    return item["evidence_id"]


def add_derived(finding, conclusion: str, *, stage: str, refs: list[str],
                module: str = "", details: dict | None = None) -> str:
    """Append a derived conclusion that references existing observation IDs."""
    payload = {
        "conclusion": conclusion,
        "based_on": list(refs),
        **(details or {}),
    }
    item = normalize_item(payload, stage=stage, module=module or finding.module,
                          kind="derived")
    finding.evidence.append(item)
    return item["evidence_id"]


def observation_ids(finding) -> list[str]:
    return [item["evidence_id"] for item in finding.evidence
            if is_normalized(item) and item["kind"] == "observation"]


def first_observation(finding) -> dict:
    """Return the data dict of the first observation (legacy-compatible view)."""
    for item in finding.evidence:
        if is_normalized(item):
            if item["kind"] == "observation":
                return item["data"]
        elif isinstance(item, dict):
            return item
    return {}


__all__ = [
    "REDACTED", "MAX_SNIPPET", "redact_text", "redact_url", "normalize_item",
    "normalize_finding", "add_observation", "add_derived", "observation_ids",
    "first_observation", "is_normalized",
]