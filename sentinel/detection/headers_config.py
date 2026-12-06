"""Security configuration headers — observations only, never auto-escalated."""
from __future__ import annotations

from urllib.parse import urlsplit

from ..context import ScanContext
from ..models import Finding
from .base import finding, header_view, is_html

NAME = "headers"
TITLE = "Security configuration headers"

HEADERS = {
    "content-security-policy": (
        "Content-Security-Policy", "info",
        "CSP was not observed on the response. CSP limits the impact of some "
        "content-injection issues, but its absence alone is not exploitable.",
        "Define a Content-Security-Policy that matches how the application loads "
        "scripts, styles and frames.",
    ),
    "x-content-type-options": (
        "X-Content-Type-Options", "info",
        "X-Content-Type-Options: nosniff was not observed; some browsers may "
        "sniff responses into a different type.",
        "Send `X-Content-Type-Options: nosniff` on all responses.",
    ),
    "referrer-policy": (
        "Referrer-Policy", "info",
        "No Referrer-Policy was observed; URL information may leak to third "
        "parties through the Referer header.",
        "Send a restrictive Referrer-Policy such as `strict-origin-when-cross-origin`.",
    ),
    "permissions-policy": (
        "Permissions-Policy", "info",
        "No Permissions-Policy was observed; browser features are not explicitly "
        "restricted.",
        "Send a Permissions-Policy that disables unused browser features.",
    ),
}


def run(ctx: ScanContext) -> list[Finding]:
    root = ctx.root
    if not root:
        return []
    headers = header_view(root)
    results: list[Finding] = []
    scheme = urlsplit(root.url).scheme

    for key, (display, severity, description, remediation) in HEADERS.items():
        if key in headers:
            continue
        results.append(finding(
            module=NAME, category="configuration",
            title=f"Security header not observed: {display}",
            description=description, url=root.url, severity=severity,
            confidence="high", status="informational",
            impact="Reduced defence-in-depth; impact depends on the application.",
            remediation=remediation, cwe="CWE-693", owasp="A05",
            detection_method="Response header inspection (single root request).",
            evidence=[{"response_headers": sorted(headers.keys()),
                       "missing_header": display}],
            tags=["headers"],
        ))

    if scheme == "https" and "strict-transport-security" not in headers:
        results.append(finding(
            module=NAME, category="configuration",
            title="HTTP Strict Transport Security (HSTS) not observed",
            description="The HTTPS response did not include Strict-Transport-Security, "
                        "so browsers are not instructed to prefer HTTPS for future visits.",
            url=root.url, severity="low", confidence="high", status="informational",
            impact="Users remain exposed to protocol downgrade/SSL-stripping attacks "
                   "on hostile networks.",
            remediation="Send `Strict-Transport-Security` with an appropriate max-age "
                        "after confirming all subdomains support HTTPS.",
            cwe="CWE-319", owasp="A02",
            detection_method="Response header inspection.",
            evidence=[{"scheme": scheme, "hsts_present": False}],
            tags=["headers", "tls"],
        ))

    csp = headers.get("content-security-policy", "")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
        results.append(finding(
            module=NAME, category="configuration",
            title="Clickjacking protection not observed",
            description="Neither X-Frame-Options nor a CSP frame-ancestors directive "
                        "was observed on the root response.",
            url=root.url, severity="low", confidence="high", status="informational",
            impact="Pages may be framed by other origins; whether this is exploitable "
                   "depends on the application's sensitive actions.",
            remediation="Send `X-Frame-Options: DENY` or CSP `frame-ancestors 'none'`.",
            cwe="CWE-693", owasp="A05",
            detection_method="Response header inspection.",
            evidence=[{"x_frame_options": False, "csp_frame_ancestors": False}],
            tags=["headers"],
        ))

    disclosure = [name for name in ("server", "x-powered-by", "x-aspnet-version",
                                    "x-generator", "x-runtime", "x-version")
                  if name in headers]
    if disclosure:
        results.append(finding(
            module=NAME, category="information_disclosure",
            title="Technology disclosure via response headers",
            description="Response headers expose server or framework details. This is "
                        "an information observation, not a vulnerability by itself.",
            url=root.url, severity="info", confidence="high", status="informational",
            impact="Assists targeted reconnaissance; no direct impact alone.",
            remediation="Minimise version/banner headers where operationally possible.",
            cwe="CWE-200", owasp="A05",
            detection_method="Response header inspection.",
            evidence=[{"headers": {name: headers[name] for name in disclosure}}],
            tags=["headers", "fingerprint"],
        ))

    if scheme == "http":
        results.append(finding(
            module=NAME, category="configuration",
            title="Target reachable over plain HTTP",
            description="The assessed URL uses HTTP, so traffic between users and the "
                        "server is not encrypted in transit.",
            url=root.url, severity="low", confidence="high", status="informational",
            impact="Credentials or session data could be intercepted on the network.",
            remediation="Redirect HTTP to HTTPS and enable HSTS for the production host.",
            cwe="CWE-319", owasp="A02",
            detection_method="URL scheme inspection.",
            evidence=[{"scheme": "http", "status": root.status}],
            tags=["headers", "tls"],
        ))

    if is_html(root) and not headers.get("content-type"):
        results.append(finding(
            module=NAME, category="configuration",
            title="Response Content-Type header not observed",
            description="The root HTML response did not include a Content-Type header.",
            url=root.url, severity="info", confidence="medium", status="informational",
            impact="Browsers may interpret the response differently than intended.",
            remediation="Return an explicit `Content-Type: text/html; charset=utf-8`.",
            cwe="CWE-16", owasp="A05",
            detection_method="Response header inspection.",
            evidence=[{"headers": sorted(headers.keys())}],
            tags=["headers"],
        ))

    return results
