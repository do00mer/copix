"""Shared helpers for detection modules."""
from __future__ import annotations

import re

from ..http_client import FetchResponse
from ..models import Finding

CWE_TITLES = {
    "CWE-16": "Configuration",
    "CWE-22": "Path Traversal",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting",
    "CWE-89": "SQL Injection",
    "CWE-94": "Code Injection",
    "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-200": "Exposure of Sensitive Information",
    "CWE-209": "Generation of Error Message Containing Sensitive Information",
    "CWE-306": "Missing Authentication for Critical Function",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-352": "Cross-Site Request Forgery",
    "CWE-538": "Insertion of Sensitive Information into Externally-Accessible File",
    "CWE-548": "Exposure of Information Through Directory Listing",
    "CWE-614": "Sensitive Cookie Without 'Secure' Attribute",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-942": "Permissive Cross-domain Policy with Untrusted Domains",
    "CWE-1004": "Sensitive Cookie Without 'HttpOnly' Flag",
    "CWE-1275": "Sensitive Cookie with Improper SameSite Attribute",
    "CWE-1333": "Inefficient Regular Expression Complexity",
}

OWASP_2021 = {
    "A01": "A01:2021 — Broken Access Control",
    "A02": "A02:2021 — Cryptographic Failures",
    "A03": "A03:2021 — Injection",
    "A04": "A04:2021 — Insecure Design",
    "A05": "A05:2021 — Security Misconfiguration",
    "A06": "A06:2021 — Vulnerable and Outdated Components",
    "A07": "A07:2021 — Identification and Authentication Failures",
    "A08": "A08:2021 — Software and Data Integrity Failures",
}


def finding(*, module: str, category: str, title: str, description: str, url: str,
            severity: str, confidence: str, status: str, impact: str,
            remediation: str, detection_method: str, cwe: str = "", owasp: str = "",
            evidence: list[dict] | None = None, param: str = "", tags: list[str] | None = None,
            cve: str = "", cvss: float | None = None, cvss_vector: str = "",
            method: str = "GET") -> Finding:
    return Finding(
        module=module,
        category=category,
        title=title,
        description=description,
        url=url,
        severity=severity,
        confidence=confidence,
        status=status,
        impact=impact,
        remediation=remediation,
        detection_method=detection_method,
        cwe=cwe,
        owasp=OWASP_2021.get(owasp, owasp),
        cve=cve,
        cvss=cvss,
        cvss_vector=cvss_vector,
        param=param,
        tags=tags or [],
        evidence=evidence or [],
        method=method,
    )


def header_view(response: FetchResponse) -> dict[str, str]:
    merged: dict[str, str] = {}
    for key, value in response.headers:
        lowered = key.lower()
        merged[lowered] = f"{merged[lowered]}, {value}" if lowered in merged else value
    return merged


def is_html(response: FetchResponse) -> bool:
    ctype = response.content_type
    return ctype in ("", "text/html", "application/xhtml+xml") or "html" in ctype


def safe_excerpt(text: str, limit: int = 220) -> str:
    cleaned = re.sub(r"\s+", " ", text).strip()
    return cleaned[:limit] + ("…" if len(cleaned) > limit else "")


def snippet_around(text: str, needle: str, radius: int = 110) -> str:
    index = text.find(needle)
    if index < 0:
        return ""
    start = max(0, index - radius)
    end = min(len(text), index + len(needle) + radius)
    return re.sub(r"\s+", " ", text[start:end]).strip()


def redact_env(text: str, max_keys: int = 25) -> list[str]:
    keys: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key = line.split("=", 1)[0].strip()
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,60}", key):
            keys.append(f"{key}=<redacted>")
        if len(keys) >= max_keys:
            break
    return keys


def json_top_level_keys(text: str, limit: int = 12) -> list[str]:
    import json

    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return []
    if isinstance(data, dict):
        return list(data.keys())[:limit]
    if isinstance(data, list):
        return ["<array>"] + (list(data[0].keys())[:limit - 1] if data and isinstance(data[0], dict) else [])
    return []
