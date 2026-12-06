"""API exposure indicators: public specifications and unauthenticated endpoints."""
from __future__ import annotations

import json
from urllib.parse import urljoin, urlsplit

from ..context import ScanContext
from ..models import Finding
from ..scope import ScopeError, ScopeViolation
from ..safety import BudgetExceeded
from .base import finding, json_top_level_keys

NAME = "api"
TITLE = "API security"

DOC_PATHS = ("openapi.json", "swagger.json", "api-docs", "swagger-ui.html", "docs", "api/swagger.json")


def _origin(base: str) -> str:
    parts = urlsplit(base)
    return f"{parts.scheme}://{parts.netloc}"


def _spec_info(text: str) -> dict | None:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    if "openapi" in data or "swagger" in data:
        paths = data.get("paths") if isinstance(data.get("paths"), dict) else {}
        return {
            "version": data.get("openapi") or data.get("swagger"),
            "title": (data.get("info") or {}).get("title", "") if isinstance(data.get("info"), dict) else "",
            "paths": list(paths.keys())[:10],
            "path_count": len(paths),
        }
    return None


def run(ctx: ScanContext) -> list[Finding]:
    if not ctx.profile.active_probes:
        ctx.skip_module(NAME, "passive profile does not request API paths")
        return []

    results: list[Finding] = []
    origin = _origin(ctx.base_url)

    for path in DOC_PATHS:
        ctx.check_cancel()
        url = urljoin(origin + "/", path)
        try:
            response = ctx.get(url, cache=True)
        except (ScopeViolation, ScopeError) as exc:
            ctx.log(f"API doc check skipped {path}: {exc}", "info")
            continue
        except BudgetExceeded:
            ctx.log("Request budget exhausted during API checks.", "warning")
            break
        if response.error or response.status != 200:
            continue

        spec = _spec_info(response.text)
        if spec:
            results.append(finding(
                module=NAME, category="api",
                title="Public API specification exposed",
                description="An OpenAPI/Swagger specification is reachable without "
                            "authentication and describes the available API operations.",
                url=response.url, severity="low", confidence="medium", status="suspected",
                impact="Attackers gain a complete map of API operations, parameters and "
                       "schemas, reducing discovery effort.",
                remediation="Require authentication for API documentation in production, "
                            "or publish only the intended public contract.",
                cwe="CWE-200", owasp="A05",
                detection_method="Read-only GET of common specification paths.",
                evidence=[{"path": f"/{path}", "spec_version": spec["version"],
                           "api_title": spec["title"], "path_count": spec["path_count"],
                           "example_paths": spec["paths"]}],
                tags=["api", "api-docs", "exposure"],
            ))
            continue

        lowered = response.text[:20_000].lower()
        if "swagger-ui" in lowered or "swagger ui" in lowered:
            results.append(finding(
                module=NAME, category="api",
                title="Interactive API documentation UI exposed",
                description="A Swagger UI page is publicly reachable.",
                url=response.url, severity="low", confidence="medium", status="suspected",
                impact="API operations and parameters are disclosed; 'Try it out' may "
                       "invoke operations depending on authorization.",
                remediation="Restrict interactive documentation to authenticated users.",
                cwe="CWE-200", owasp="A05",
                detection_method="Read-only GET of common documentation paths.",
                evidence=[{"path": f"/{path}"}],
                tags=["api", "api-docs", "exposure"],
            ))

    if ctx.surface:
        seen: set[str] = set()
        probed = 0
        for endpoint in ctx.surface.get("endpoints", []):
            if probed >= 6 or probed >= ctx.profile.max_api_endpoints:
                break
            url = endpoint.get("url", "")
            path = urlsplit(url).path.lower()
            if "/api/" not in path or url in seen:
                continue
            if any(hint in path for hint in ("delete", "remove", "logout", "reset", "upload")):
                continue
            seen.add(url)
            try:
                response = ctx.get(url, cache=True)
            except (ScopeViolation, ScopeError):
                continue
            except BudgetExceeded:
                break
            probed += 1
            if response.error or response.status != 200:
                continue
            if "json" not in response.content_type:
                continue
            keys = json_top_level_keys(response.text)
            results.append(finding(
                module=NAME, category="api",
                title="API endpoint responds without authentication",
                description="A GET request without cookies or credentials returned JSON. "
                            "This does not prove missing authorization — the data may be "
                            "intentionally public.",
                url=response.url, severity="info", confidence="low",
                status="informational",
                impact="If the data is not intended to be public, this indicates weak "
                       "access control. Manual authorization review is required.",
                remediation="Verify authorization and rate limiting for every API "
                            "operation; return only the data the caller may see.",
                cwe="CWE-306", owasp="A01",
                detection_method="Single unauthenticated GET of endpoints discovered in "
                                 "client-side JavaScript (no data stored in evidence).",
                evidence=[{"status": response.status,
                           "content_type": response.content_type,
                           "response_bytes": len(response.body),
                           "top_level_keys": keys}],
                tags=["api", "unauthenticated-api"],
            ))

    return results
