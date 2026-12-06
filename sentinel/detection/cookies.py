"""Cookie attribute review (observations of Set-Cookie on the root response)."""
from __future__ import annotations

from urllib.parse import urlsplit

from ..context import ScanContext
from ..models import Finding
from .base import finding

NAME = "cookies"
TITLE = "Cookie security attributes"


def parse_set_cookie(raw: str) -> tuple[str, dict[str, str]]:
    segments = [segment.strip() for segment in raw.split(";")]
    name = segments[0].split("=", 1)[0].strip() if segments else ""
    attributes: dict[str, str] = {}
    for segment in segments[1:]:
        if not segment:
            continue
        if "=" in segment:
            key, value = segment.split("=", 1)
            attributes[key.strip().lower()] = value.strip()
        else:
            attributes[segment.strip().lower()] = ""
    return name, attributes


def run(ctx: ScanContext) -> list[Finding]:
    root = ctx.root
    if not root:
        return []
    raw_cookies = root.header_all("Set-Cookie")
    if not raw_cookies:
        return []
    scheme = urlsplit(root.url).scheme
    results: list[Finding] = []

    for raw in raw_cookies[:12]:
        name, attrs = parse_set_cookie(raw)
        if not name:
            continue
        flags = sorted(attrs.keys())
        prefix = f"Cookie `{name}`"

        if scheme == "https" and "secure" not in attrs:
            results.append(finding(
                module=NAME, category="configuration",
                title=f"{prefix} is missing the Secure attribute",
                description="The cookie was set over HTTPS without the Secure flag, so "
                            "the browser may also send it over unencrypted HTTP.",
                url=root.url, severity="low", confidence="high", status="informational",
                impact="Session or preference data could leak if an HTTP endpoint exists.",
                remediation="Add the `Secure` attribute to all cookies set over HTTPS.",
                cwe="CWE-614", owasp="A02",
                detection_method="Set-Cookie attribute inspection.",
                evidence=[{"cookie": name, "attributes": flags, "scheme": scheme}],
                tags=["cookies", "session"],
            ))

        if "httponly" not in attrs:
            results.append(finding(
                module=NAME, category="configuration",
                title=f"{prefix} is missing the HttpOnly attribute",
                description="The cookie is readable from JavaScript because HttpOnly was "
                            "not observed. Only meaningful for cookies that do not need "
                            "client-side access.",
                url=root.url, severity="info", confidence="high", status="informational",
                impact="An XSS flaw could read the cookie value.",
                remediation="Add `HttpOnly` to session and authentication cookies.",
                cwe="CWE-1004", owasp="A05",
                detection_method="Set-Cookie attribute inspection.",
                evidence=[{"cookie": name, "attributes": flags}],
                tags=["cookies", "session"],
            ))

        if "samesite" not in attrs:
            results.append(finding(
                module=NAME, category="configuration",
                title=f"{prefix} does not set the SameSite attribute",
                description="No SameSite attribute was observed; browsers fall back to "
                            "their default policy, which may vary.",
                url=root.url, severity="info", confidence="medium", status="informational",
                impact="Cross-site request behaviour depends on browser defaults.",
                remediation="Set `SameSite=Lax` or `SameSite=Strict` unless cross-site "
                            "delivery is explicitly required.",
                cwe="CWE-1275", owasp="A05",
                detection_method="Set-Cookie attribute inspection.",
                evidence=[{"cookie": name, "attributes": flags}],
                tags=["cookies"],
            ))

        samesite = attrs.get("samesite", "").lower()
        if samesite == "none" and "secure" not in attrs:
            results.append(finding(
                module=NAME, category="configuration",
                title=f"{prefix} uses SameSite=None without Secure",
                description="SameSite=None requires the Secure attribute; browsers will "
                            "reject this cookie.",
                url=root.url, severity="low", confidence="high", status="informational",
                impact="Cookie may be dropped, breaking authentication or state.",
                remediation="Add `Secure` when using `SameSite=None`.",
                cwe="CWE-1275", owasp="A05",
                detection_method="Set-Cookie attribute inspection.",
                evidence=[{"cookie": name, "attributes": flags}],
                tags=["cookies"],
            ))

        if name.startswith("__Host-") and (
            "secure" not in attrs or attrs.get("path", "/") != "/" or "domain" in attrs
        ):
            results.append(finding(
                module=NAME, category="configuration",
                title=f"{prefix} violates the __Host- prefix rules",
                description="A __Host- cookie must be Secure, have Path=/ and must not "
                            "include a Domain attribute.",
                url=root.url, severity="medium", confidence="high", status="informational",
                impact="The browser may reject the cookie, weakening session handling.",
                remediation="Set `__Host-` cookies with Secure, Path=/ and no Domain.",
                cwe="CWE-16", owasp="A05",
                detection_method="Set-Cookie attribute inspection.",
                evidence=[{"cookie": name, "attributes": flags}],
                tags=["cookies", "session"],
            ))

    return results
