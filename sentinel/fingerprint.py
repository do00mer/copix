"""Passive technology fingerprinting (evidence only — never proof of a vulnerability)."""
from __future__ import annotations

import re

from .http_client import FetchResponse

JQUERY_RE = re.compile(r"jquery[.-]?v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.min)?\.js", re.I)
GENERATOR_RE = re.compile(
    r"<meta[^>]*name=[\"']generator[\"'][^>]*content=[\"']([^\"']+)[\"']", re.I
)
GENERATOR_RE_REV = re.compile(
    r"<meta[^>]*content=[\"']([^\"']+)[\"'][^>]*name=[\"']generator[\"']", re.I
)
WORDPRESS_VER_RE = re.compile(r"wordpress\s*([0-9]+(?:\.[0-9]+){1,3})", re.I)
WP_PLUGIN_RE = re.compile(r"/wp-content/plugins/([a-z0-9][a-z0-9._-]{1,60})/", re.I)
WP_THEME_RE = re.compile(r"/wp-content/themes/([a-z0-9][a-z0-9._-]{1,60})/", re.I)
VER_QUERY_RE = re.compile(r"[?&]ver=([0-9]+(?:\.[0-9]+){1,3})", re.I)


def _add(found: dict[str, dict], name: str, category: str, evidence: str,
         version: str | None = None) -> None:
    key = name.lower()
    current = found.get(key)
    if not current:
        found[key] = {
            "name": name,
            "category": category,
            "version": version or "",
            "evidence": [evidence],
        }
        return
    if version and not current["version"]:
        current["version"] = version
    if evidence not in current["evidence"]:
        current["evidence"].append(evidence)


def detect_technologies(response: FetchResponse, body: str) -> list[dict]:
    found: dict[str, dict] = {}
    headers = {key.lower(): value for key, value in response.headers}

    server = headers.get("server")
    if server:
        _add(found, server.split("/")[0].strip() or "Unknown server", "server",
             f"Server: {server}", _server_version(server))
    powered = headers.get("x-powered-by")
    if powered:
        version = powered.split("/")[1].strip() if "/" in powered else None
        _add(found, powered.split("/")[0].strip(), "framework",
             f"X-Powered-By: {powered}", version)
    if headers.get("x-nextjs-cache") or headers.get("x-nextjs-cache-control"):
        _add(found, "Next.js", "framework", "Next.js response header")
    if headers.get("x-drupal-cache") or headers.get("x-generator", "").lower().startswith("drupal"):
        _add(found, "Drupal", "cms", "Drupal response header")
    if headers.get("x-laravel-session") or "laravel_session" in headers.get("set-cookie", "").lower():
        _add(found, "Laravel", "framework", "Laravel session cookie")

    cookies = "\n".join(value for key, value in response.headers if key.lower() == "set-cookie").lower()
    for marker, name, category in (
        ("phpsessid", "PHP", "language"),
        ("laravel_session", "Laravel", "framework"),
        ("csrftoken", "Django", "framework"),
        ("jsessionid", "Java", "language"),
        ("asp.net_sessionid", "ASP.NET", "framework"),
        ("wp-settings", "WordPress", "cms"),
        ("_shopify", "Shopify", "platform"),
        ("_rails", "Ruby on Rails", "framework"),
        ("connect.sid", "Express", "framework"),
    ):
        if marker in cookies:
            _add(found, name, category, f"Cookie marker: {marker}")

    generator = GENERATOR_RE.search(body) or GENERATOR_RE_REV.search(body)
    if generator:
        value = generator.group(1).strip()
        match = WORDPRESS_VER_RE.search(value)
        if "wordpress" in value.lower():
            _add(found, "WordPress", "cms", f"Generator meta: {value}",
                 match.group(1) if match else None)
        elif "drupal" in value.lower():
            _add(found, "Drupal", "cms", f"Generator meta: {value}")
        elif "joomla" in value.lower():
            _add(found, "Joomla", "cms", f"Generator meta: {value}")
        else:
            _add(found, value.split()[0] if value else "Generator", "framework",
                 f"Generator meta: {value}")

    lowered = body.lower()
    if "wp-content/" in lowered or "wp-includes/" in lowered or "/wp-json" in lowered:
        _add(found, "WordPress", "cms", "WordPress asset paths in HTML")
    if "/_next/" in lowered or "__next_data__" in lowered:
        _add(found, "Next.js", "framework", "Next.js asset paths in HTML")
    if "data-reactroot" in lowered or "__react" in lowered:
        _add(found, "React", "library", "React markup markers")
    if re.search(r"ng-version=[\"']([0-9.]+)", lowered):
        version = re.search(r"ng-version=[\"']([0-9.]+)", lowered).group(1)
        _add(found, "Angular", "framework", "Angular markup marker", version)
    if "data-v-" in lowered and "vue" in lowered:
        _add(found, "Vue.js", "framework", "Vue markup markers")
    if "csrfmiddlewaretoken" in lowered or "django" in lowered and "csrf" in lowered:
        _add(found, "Django", "framework", "Django CSRF form field")
    if "laravel" in lowered and ("csrf-token" in lowered or "laravel_session" in lowered):
        _add(found, "Laravel", "framework", "Laravel CSRF token marker")
    if "cdn.shopify.com" in lowered:
        _add(found, "Shopify", "platform", "Shopify CDN asset")

    jquery = JQUERY_RE.search(body)
    if jquery:
        _add(found, "jQuery", "library", "jQuery script reference", jquery.group(1))
    elif "jquery" in lowered:
        _add(found, "jQuery", "library", "jQuery reference in HTML")

    return sorted(found.values(), key=lambda item: (item["category"], item["name"]))


def _server_version(server: str) -> str | None:
    match = re.search(r"/([0-9]+(?:\.[0-9]+){0,3})", server)
    return match.group(1) if match else None


def wordpress_components(response: FetchResponse, body: str) -> list[dict]:
    """Return {component, type, version} found via public asset paths."""
    components: dict[tuple[str, str], dict] = {}
    for regex, kind in ((WP_PLUGIN_RE, "plugin"), (WP_THEME_RE, "theme")):
        for match in regex.finditer(body):
            name = match.group(1).lower()
            # Version strings normally sit at the end of the whole asset URL
            # (e.g. .../styles.css?ver=5.2), not immediately after the directory.
            tail = body[match.end(): match.end() + 300]
            token_end = len(tail)
            for stop in ('"', "'", ">", " ", "\n", "\r", "\t"):
                index = tail.find(stop)
                if index != -1:
                    token_end = min(token_end, index)
            version_match = VER_QUERY_RE.search(tail[:token_end])
            key = (kind, name)
            if key not in components:
                evidence = f"Public asset path /wp-content/{kind}s/{name}/"
                if version_match:
                    # Record how the version was observed: query strings are
                    # often cache-busting parameters, not the deployed version.
                    evidence += f" (?ver={version_match.group(1)})"
                components[key] = {
                    "component": name,
                    "type": kind,
                    "version": version_match.group(1) if version_match else "",
                    "evidence": evidence,
                }
            elif version_match and not components[key]["version"]:
                components[key]["version"] = version_match.group(1)
    return list(components.values())
