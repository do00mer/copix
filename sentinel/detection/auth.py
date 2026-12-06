"""Authentication and authorization indicators (no login attempts are ever made)."""
from __future__ import annotations

from urllib.parse import urljoin, urlsplit

from ..context import ScanContext
from ..models import Finding
from ..scope import ScopeError, ScopeViolation
from ..safety import BudgetExceeded
from .base import finding, is_html

NAME = "auth"
TITLE = "Authentication and access control"

ADMIN_PATHS = ("admin/", "admin/login", "administrator/", "wp-admin/", "login", "dashboard")
ID_PARAMS = {
    "id", "uid", "user_id", "userid", "account_id", "accountid", "order_id", "orderid",
    "invoice_id", "profile_id", "document_id", "doc_id", "customer_id", "pid",
}
LOGIN_HINTS = ("login", "sign in", "signin", "password", "dashboard", "administration")


def _origin(base: str) -> str:
    parts = urlsplit(base)
    return f"{parts.scheme}://{parts.netloc}"


def run(ctx: ScanContext) -> list[Finding]:
    results: list[Finding] = []

    for form in ctx.surface.get("forms", []):
        if not form.get("is_login"):
            continue
        action = form.get("action", "")
        if not form.get("has_csrf"):
            results.append(finding(
                module=NAME, category="authentication",
                title="Login form without a visible anti-CSRF token",
                description="The login form did not include a recognisable CSRF token field. "
                            "Modern browsers default to SameSite=Lax, which may mitigate "
                            "login CSRF, so this is an indicator only.",
                url=form.get("page", ctx.base_url), severity="low",
                confidence="medium", status="informational",
                impact="If CSRF protections are absent server-side, login CSRF may be possible.",
                remediation="Verify server-side CSRF protection and SameSite cookies; do not "
                            "rely on the field name alone.",
                cwe="CWE-352", owasp="A01",
                detection_method="HTML form inspection (no form submission).",
                evidence=[{"form_action": action, "method": form.get("method"),
                           "input_names": [i["name"] for i in form.get("inputs", [])][:20]}],
                tags=["auth", "csrf"],
            ))
        if urlsplit(action).scheme == "http" and urlsplit(form.get("page", "")).scheme == "https":
            results.append(finding(
                module=NAME, category="authentication",
                title="Login form submits over plain HTTP",
                description="The login form action uses HTTP while the page is served over "
                            "HTTPS, so credentials would be transmitted unencrypted.",
                url=form.get("page", ctx.base_url), severity="medium",
                confidence="high", status="suspected",
                impact="Credentials could be intercepted in transit.",
                remediation="Submit authentication forms over HTTPS only.",
                cwe="CWE-319", owasp="A02",
                detection_method="HTML form inspection.",
                evidence=[{"form_action": action, "page": form.get("page")}],
                tags=["auth", "tls"],
            ))

    if ctx.profile.active_probes:
        origin = _origin(ctx.base_url)
        checked = 0
        for path in ADMIN_PATHS:
            if checked >= 5:
                break
            url = urljoin(origin + "/", path)
            try:
                response = ctx.get(url, cache=True)
            except (ScopeViolation, ScopeError) as exc:
                ctx.log(f"Admin interface check skipped {path}: {exc}", "info")
                continue
            except BudgetExceeded:
                ctx.log("Request budget exhausted during auth checks.", "warning")
                break
            checked += 1
            if response.error or response.status != 200 or not is_html(response):
                continue
            text = response.text[:20_000].lower()
            if not any(hint in text for hint in LOGIN_HINTS):
                continue
            results.append(finding(
                module=NAME, category="authentication",
                title="Administrative or login interface publicly reachable",
                description="An administrative/login page returned HTTP 200 without any "
                            "authentication challenge. Public reachability is not proof of "
                            "an authentication bypass.",
                url=response.url, severity="info", confidence="medium",
                status="informational",
                impact="Exposes an authentication entry point to the public internet; "
                       "review rate limiting, MFA and access restrictions manually.",
                remediation="Restrict administrative interfaces by network, require strong "
                            "authentication and monitor login attempts.",
                cwe="CWE-306", owasp="A01",
                detection_method="Unauthenticated GET of common administrative paths.",
                evidence=[{"path": f"/{path}", "status": response.status}],
                tags=["auth", "admin-interface"],
            ))

    seen_params: dict[str, list[str]] = {}
    for item in ctx.surface.get("params", []):
        name = item["name"].lower()
        value = str(item.get("sample_value", ""))
        if name in ID_PARAMS and value.isdigit():
            seen_params.setdefault(name, [])
            if item["url"] not in seen_params[name] and len(seen_params[name]) < 5:
                seen_params[name].append(item["url"])

    for name, urls in seen_params.items():
        results.append(finding(
            module=NAME, category="access_control",
            title=f"Numeric object identifier parameter observed: `{name}`",
            description="A link uses a numeric object identifier. This is an IDOR *indicator* "
                        "only; authorization must be verified manually with test accounts.",
            url=urls[0], severity="info", confidence="low", status="informational",
            impact="If object ownership is not enforced server-side, object-level "
                   "authorization (BOLA/IDOR) may be possible.",
            remediation="Enforce object-level authorization server-side and prefer "
                        "unguessable identifiers where appropriate.",
            cwe="CWE-639", owasp="A01",
            detection_method="Passive link/parameter inspection (no identifiers modified).",
            evidence=[{"parameter": name, "examples": urls}],
            tags=["auth", "idor-indicator"],
        ))

    return results
