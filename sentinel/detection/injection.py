"""Injection indicators using bounded, non-destructive GET markers.

No exploit payloads, no POST bodies, no shell commands, no timing attacks.
Each probe is a single harmless GET that places a unique marker in one
parameter; the response is compared with the baseline response.
"""
from __future__ import annotations

import random
import string
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..context import ScanContext
from ..models import Finding
from ..safety import BudgetExceeded
from ..scope import ScopeError, ScopeViolation, UnsafeTarget
from .base import finding, is_html, snippet_around

NAME = "injection"
TITLE = "Injection indicators"

SKIP_PARAMS = {
    "submit", "button", "csrf", "csrf_token", "csrftoken", "_token", "authenticity_token",
    "token", "password", "passwd", "email", "session", "sessionid", "logout",
}
STATE_HINTS = (
    "delete", "destroy", "remove", "logout", "signout", "unsubscribe", "reset",
    "upload", "checkout", "purchase", "buy", "pay", "transfer", "revoke",
)

TRAVERSAL_PARAMS = {
    "file", "filename", "filepath", "path", "template", "include", "doc", "document",
    "download", "folder", "dir", "src", "source", "pdf", "img", "image",
}
COMMAND_PARAMS = {
    "cmd", "exec", "command", "ping", "host", "ip", "shell", "run", "process", "system",
}

# Specific driver/engine error phrases only. Bare technology words ("postgresql",
# "jdbc", "sqlstate") over-match on pages that merely mention or reflect them.
SQL_SIGNATURES = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysqli_sql_exception",
    "supplied argument is not a valid mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg::syntaxerror",
    "syntax error at or near",
    "unterminated quoted string",
    "sqlite error",
    "sqlite3.sqlexception",
    "sqlstate[",
    "ora-0",
    "microsoft ole db",
    "sql command not properly ended",
    "jdbc.sqlexception",
    "java.sql.sqlsyntaxerrorexception",
)


def _rand(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase, k=n))


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    updated = []
    found = False
    for key, current in query:
        if key == name:
            updated.append((key, value))
            found = True
        else:
            updated.append((key, current))
    if not found:
        updated.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(updated), ""))


def _candidates(ctx: ScanContext) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    items: list[dict] = []
    for item in ctx.surface.get("params", []):
        name = item.get("name", "")
        lowered = name.lower()
        if not name or lowered in SKIP_PARAMS or item.get("sensitive"):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_\[\].-]{1,40}", name):
            continue
        path = urlsplit(item["url"]).path.lower()
        if any(hint in path for hint in STATE_HINTS):
            continue
        key = (item["url"], name)
        if key in seen:
            continue
        seen.add(key)
        items.append(item)
    items.sort(key=lambda item: 0 if item.get("source") == "link" else 1)
    return items


def _baseline(ctx: ScanContext, url: str) -> object | None:
    try:
        return ctx.get(url)
    except (ScopeViolation, ScopeError, UnsafeTarget) as exc:
        ctx.log(f"Baseline fetch skipped for {url}: {exc}", "info")
        return None


def _xss(ctx: ScanContext, candidates: list[dict]) -> list[Finding]:
    results: list[Finding] = []
    limit = min(5, max(1, ctx.profile.max_probe_params // 2))
    for item in candidates[:limit]:
        ctx.check_cancel()
        url, name = item["url"], item["name"]
        baseline = _baseline(ctx, url)
        if baseline is None or baseline.error:
            continue
        token = "sn" + _rand(8)
        payload = f'"{token}<sentinel{token}>'
        marker = f"<sentinel{token}>"
        probe_url = _with_param(url, name, payload)
        try:
            response = ctx.probe(probe_url)
        except (ScopeViolation, ScopeError, UnsafeTarget) as exc:
            ctx.log(f"XSS probe skipped for {url}: {exc}", "info")
            continue
        except BudgetExceeded:
            ctx.log("Request budget exhausted during XSS reflection probes.", "warning")
            break
        if response.error or not is_html(response):
            continue
        text = response.text
        if marker not in text:
            continue
        results.append(finding(
            module=NAME, category="injection",
            title="Reflected input is not HTML-escaped (XSS indicator)",
            description="A unique marker with angle brackets was reflected verbatim into "
                        "an HTML response. This is strong evidence of unescaped output, "
                        "but safe confirmation of script execution was not attempted.",
            url=response.url, severity="high", confidence="medium",
            status="suspected", param=name,
            impact="If reflection occurs in an executable context, cross-site scripting "
                   "could run script in a victim's browser.",
            remediation="Apply context-aware output encoding and a restrictive CSP; "
                        "validate on the server as well.",
            cwe="CWE-79", owasp="A03",
            detection_method="One benign GET with a unique angle-bracket marker; "
                             "response compared with the baseline.",
            evidence=[{
                "request_url": probe_url,
                "parameter": name,
                "marker": marker,
                "payload": payload,
                "content_type": response.content_type,
                "snippet": snippet_around(text, marker),
            }],
            tags=["injection", "xss", "xss-reflect"],
        ))
    return results


def _sqli(ctx: ScanContext, candidates: list[dict]) -> list[Finding]:
    results: list[Finding] = []
    preferred = ("id", "q", "search", "query", "s", "cat", "category", "product",
                 "item", "page", "sort", "filter", "name", "view")
    ordered = sorted(
        candidates, key=lambda item: preferred.index(item["name"].lower())
        if item["name"].lower() in preferred else len(preferred)
    )
    for item in ordered[:4]:
        ctx.check_cancel()
        url, name = item["url"], item["name"]
        baseline = _baseline(ctx, url)
        if baseline is None or baseline.error:
            continue
        original = str(item.get("sample_value") or "1")
        payload = (original if original.isdigit() else "1") + "'"
        probe_url = _with_param(url, name, payload)
        try:
            response = ctx.probe(probe_url)
        except (ScopeViolation, ScopeError, UnsafeTarget):
            continue
        except BudgetExceeded:
            ctx.log("Request budget exhausted during SQL error probes.", "warning")
            break
        if response.error:
            continue
        baseline_lower = baseline.text.lower()
        probe_lower = response.text.lower()
        for signature in SQL_SIGNATURES:
            if signature in probe_lower and signature not in baseline_lower:
                results.append(finding(
                    module=NAME, category="injection",
                    title="Database error signature triggered by a quote character",
                    description="A single quote appended to one GET parameter produced a "
                                "database error signature that was absent from the baseline "
                                "response. This indicates unsanitised input reaching a query; "
                                "no data was read, extracted or modified.",
                    url=response.url, severity="high", confidence="medium",
                    status="suspected", param=name,
                    impact="If the parameter is interpolated into SQL, data disclosure or "
                           "modification could be possible. Manual verification is required.",
                    remediation="Use parameterised queries and validate input types; never "
                                "concatenate input into SQL.",
                    cwe="CWE-89", owasp="A03",
                    detection_method="One benign quote-character GET compared with baseline.",
                    evidence=[{
                        "request_url": probe_url,
                        "parameter": name,
                        "payload": payload,
                        "signature": signature,
                        "status": response.status,
                        "snippet": snippet_around(response.text, signature, 120),
                    }],
                    tags=["injection", "sqli", "sqli-error"],
                ))
                break
        else:
            if response.status >= 500 > baseline.status:
                results.append(finding(
                    module=NAME, category="injection",
                    title="Server error after a quote character",
                    description="The application returned a server error for a quote "
                                "character while the baseline succeeded. No database error "
                                "signature was observed, so this is a weak indicator.",
                    url=response.url, severity="low", confidence="low",
                    status="informational", param=name,
                    impact="May indicate unhandled input reaching a parser; not proof of SQL injection.",
                    remediation="Validate and safely handle unexpected input; avoid verbose errors.",
                    cwe="CWE-20", owasp="A03",
                    detection_method="One GET probe compared with baseline.",
                    evidence=[{"request_url": probe_url, "baseline_status": baseline.status,
                               "probe_status": response.status}],
                    tags=["injection", "sqli-indicator"],
                ))
    return results


def _ssti(ctx: ScanContext, candidates: list[dict]) -> list[Finding]:
    results: list[Finding] = []
    for item in candidates[:2]:
        ctx.check_cancel()
        url, name = item["url"], item["name"]
        baseline = _baseline(ctx, url)
        if baseline is None or baseline.error:
            continue
        token = "sn" + _rand(6)
        # Random operands per probe: a page statically containing one fixed
        # product can never match, and verification re-tests with fresh ones.
        a, b = random.randint(1000, 9999), random.randint(1000, 9999)
        c, d = random.randint(1000, 9999), random.randint(1000, 9999)
        expected = str(a * b)
        payload = "{{%d*%d}}${%d*%d}" % (a, b, c, d) + token
        probe_url = _with_param(url, name, payload)
        try:
            response = ctx.probe(probe_url)
        except (ScopeViolation, ScopeError, UnsafeTarget):
            continue
        except BudgetExceeded:
            break
        if response.error or response.status >= 500:
            continue
        if expected in response.text and expected not in baseline.text:
            results.append(finding(
                module=NAME, category="injection",
                title="Template expression appears to be evaluated (SSTI indicator)",
                description="An arithmetic expression placed in a parameter appears to have "
                            "been evaluated by a server-side template engine. No code "
                            "execution was attempted.",
                url=response.url, severity="high", confidence="low",
                status="suspected", param=name,
                impact="If confirmed, server-side template injection can lead to data "
                       "exposure or remote code execution.",
                remediation="Do not render user input as templates; use sandboxed, "
                            "logic-less templates and strict allowlists.",
                cwe="CWE-94", owasp="A03",
                detection_method="One GET with an arithmetic template marker; response "
                                 "compared with baseline.",
                evidence=[{"request_url": probe_url, "parameter": name,
                           "payload": payload, "expected_result": expected,
                           "marker": token}],
                tags=["injection", "ssti"],
            ))
    return results


def _passive_indicators(ctx: ScanContext) -> list[Finding]:
    results: list[Finding] = []
    traversal: dict[str, set[str]] = {}
    command: dict[str, set[str]] = {}
    for item in ctx.surface.get("params", []):
        name = item["name"].lower()
        if name in TRAVERSAL_PARAMS:
            traversal.setdefault(name, set()).add(item["url"])
        if name in COMMAND_PARAMS:
            command.setdefault(name, set()).add(item["url"])

    if traversal:
        results.append(finding(
            module=NAME, category="injection",
            title="File/path parameters observed (path-traversal indicator)",
            description="Parameters commonly used to reference files were observed. No "
                        "traversal payload was sent; this is a review indicator only.",
            url=sorted({u for urls in traversal.values() for u in urls})[0],
            severity="info", confidence="low", status="informational",
            impact="If these parameters build filesystem paths without validation, path "
                   "traversal may be possible.",
            remediation="Normalise and allowlist file paths; never trust client-provided paths.",
            cwe="CWE-22", owasp="A03",
            detection_method="Passive parameter-name inspection.",
            evidence=[{"parameters": sorted(traversal)[:10],
                       "examples": sorted({u for urls in traversal.values() for u in urls})[:5]}],
            tags=["injection", "traversal-indicator"],
        ))

    if command:
        results.append(finding(
            module=NAME, category="injection",
            title="Command-like parameters observed (command-injection indicator)",
            description="Parameters whose names suggest system commands or hosts were "
                        "observed. No command payload was sent, by design.",
            url=sorted({u for urls in command.values() for u in urls})[0],
            severity="info", confidence="low", status="informational",
            impact="If these parameters reach a shell or network utility, command "
                   "injection or SSRF may be possible.",
            remediation="Avoid shelling out with user input; use safe APIs and strict allowlists.",
            cwe="CWE-78", owasp="A03",
            detection_method="Passive parameter-name inspection.",
            evidence=[{"parameters": sorted(command)[:10],
                       "examples": sorted({u for urls in command.values() for u in urls})[:5]}],
            tags=["injection", "command-indicator"],
        ))
    return results


def run(ctx: ScanContext) -> list[Finding]:
    results = _passive_indicators(ctx)
    if not ctx.profile.active_probes:
        ctx.skip_module(NAME, "passive profile does not send injection probes")
        return results
    candidates = _candidates(ctx)
    if not candidates:
        ctx.log("No probe-eligible parameters were discovered.", "info")
        return results
    results.extend(_xss(ctx, candidates))
    results.extend(_sqli(ctx, candidates))
    results.extend(_ssti(ctx, candidates))
    ctx.log(f"Injection probes completed ({len(candidates)} eligible parameters)", "info")
    return results
