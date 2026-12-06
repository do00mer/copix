"""TLS transport observations from the negotiated connection."""
from __future__ import annotations

import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from ..context import ScanContext
from ..models import Finding
from .base import finding

NAME = "tls"
TITLE = "TLS configuration"

WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}


def _expiry(not_after: str | None) -> datetime | None:
    if not not_after:
        return None
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
    except (ValueError, TypeError):
        return None


def run(ctx: ScanContext) -> list[Finding]:
    root = ctx.root
    if not root:
        return []
    results: list[Finding] = []

    if urlsplit(root.url).scheme == "https" and root.error and "TLS" in root.error:
        results.append(finding(
            module=NAME, category="tls",
            title="TLS certificate verification failed",
            description="Sentinel could not validate the server certificate, so the "
                        "connection was refused rather than downgraded.",
            url=root.url, severity="high", confidence="medium", status="suspected",
            impact="Users may be unable to connect, or may be exposed to interception "
                   "if they bypass warnings.",
            remediation="Install a valid certificate chain, renew expired certificates "
                        "and serve the correct hostname.",
            cwe="CWE-295", owasp="A02",
            detection_method="TLS handshake with certificate verification enabled.",
            evidence=[{"error": root.error}],
            tags=["tls"],
        ))
        return results

    tls = root.tls or {}
    if not tls:
        return results

    version = tls.get("version") or ""
    if version in WEAK_PROTOCOLS:
        results.append(finding(
            module=NAME, category="tls",
            title=f"Deprecated TLS protocol negotiated ({version})",
            description=f"The connection was negotiated using {version}, which is "
                        "deprecated and considered weak.",
            url=root.url, severity="high", confidence="medium", status="suspected",
            impact="Traffic may be decryptable or subject to protocol weaknesses.",
            remediation="Disable TLS 1.0/1.1 and require TLS 1.2 or newer.",
            cwe="CWE-326", owasp="A02",
            detection_method="TLS handshake inspection.",
            evidence=[{"negotiated_version": version, "cipher": tls.get("cipher")}],
            tags=["tls"],
        ))

    bits = tls.get("cipher_bits")
    if isinstance(bits, int) and bits < 128:
        results.append(finding(
            module=NAME, category="tls",
            title=f"Weak TLS cipher strength ({bits}-bit)",
            description="The negotiated cipher suite uses fewer than 128 bits.",
            url=root.url, severity="medium", confidence="medium", status="suspected",
            impact="Encrypted traffic may be more susceptible to cryptanalysis.",
            remediation="Prefer AEAD cipher suites with at least 128-bit keys.",
            cwe="CWE-326", owasp="A02",
            detection_method="TLS handshake inspection.",
            evidence=[{"cipher": tls.get("cipher"), "bits": bits}],
            tags=["tls"],
        ))

    cert = tls.get("certificate") or {}
    expires = _expiry(cert.get("not_after"))
    if expires:
        days = (expires - datetime.now(timezone.utc)).days
        detail = {
            "subject": cert.get("subject"),
            "issuer": cert.get("issuer"),
            "not_after": cert.get("not_after"),
            "days_remaining": days,
        }
        if days < 0:
            results.append(finding(
                module=NAME, category="tls",
                title="TLS certificate has expired",
                description=f"The certificate expired {abs(days)} day(s) ago.",
                url=root.url, severity="high", confidence="medium", status="suspected",
                impact="Browsers warn users and encrypted connections may be refused.",
                remediation="Renew and deploy the certificate before it expires.",
                cwe="CWE-298", owasp="A02",
                detection_method="Certificate validity inspection.",
                evidence=[detail], tags=["tls"],
            ))
        elif days <= 30:
            results.append(finding(
                module=NAME, category="tls",
                title="TLS certificate expires soon",
                description=f"The certificate expires in {days} day(s).",
                url=root.url, severity="medium", confidence="high", status="informational",
                impact="An expiry during operation would break TLS for users.",
                remediation="Schedule certificate renewal and monitor expiry.",
                cwe="CWE-298", owasp="A02",
                detection_method="Certificate validity inspection.",
                evidence=[detail], tags=["tls"],
            ))

    return results
