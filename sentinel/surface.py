"""Stage 2 — Attack Surface Mapping (bounded same-scope crawl + graph)."""
from __future__ import annotations

import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .context import ScanContext
from .scope import ScopeError, ScopeViolation, UnsafeTarget, assert_target, normalize_url
from .safety import BudgetExceeded

CSRF_FIELD_NAMES = {
    "csrf", "csrftoken", "csrf_token", "csrfmiddlewaretoken", "_csrf", "_token",
    "authenticity_token", "nonce", "wpnonce", "_wpnonce", "__requestverificationtoken",
}
SENSITIVE_PARAMS = {
    "password", "passwd", "pass", "secret", "token", "csrf", "csrf_token", "auth",
    "session", "apikey", "api_key", "key", "logout", "signout", "delete", "destroy",
    "remove", "reset", "unsubscribe", "upload", "checkout", "purchase", "pay",
}
STATE_CHANGING_HINTS = (
    "delete", "destroy", "remove", "logout", "signout", "unsubscribe", "reset",
    "upload", "checkout", "purchase", "buy", "pay", "transfer", "revoke",
)
ROUTE_RE = re.compile(
    r"[\"'](/(?:api|admin|auth|login|account|user|users|v1|v2|v3|graphql|files|upload|"
    r"dashboard|search|products?|orders?|settings|config|debug|internal|rest)/"
    r"[A-Za-z0-9_\-/{}.]{0,90})[\"']"
)
ASSET_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".woff",
    ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".pdf", ".zip", ".rar",
}


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.assets: list[str] = []
        self.forms: list[dict] = []
        self.generator: str | None = None
        self.title_parts: list[str] = []
        self.inline_script_parts: list[str] = []
        self._in_title = False
        self._in_script = False
        self._current_form: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): (value or "") for key, value in attrs}
        if tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "script":
            if values.get("src"):
                self.scripts.append(values["src"])
            else:
                self._in_script = True
                self.inline_script_parts = []
        elif tag in ("img", "source", "video", "audio", "link"):
            href = values.get("src") or values.get("href")
            if href:
                self.assets.append(href)
        elif tag == "title":
            self._in_title = True
        elif tag == "meta":
            if values.get("name", "").lower() == "generator":
                self.generator = values.get("content") or None
        elif tag == "form":
            self._current_form = {
                "action": values.get("action", ""),
                "method": (values.get("method") or "GET").upper(),
                "inputs": [],
                "id": values.get("id", ""),
                "has_password": False,
                "has_csrf": False,
            }
            self.forms.append(self._current_form)
        elif tag in ("input", "button", "select", "textarea") and self._current_form is not None:
            name = values.get("name", "")
            itype = values.get("type", "text").lower() or "text"
            if name:
                self._current_form["inputs"].append({"name": name, "type": itype})
                lowered = name.lower()
                if lowered in CSRF_FIELD_NAMES:
                    self._current_form["has_csrf"] = True
                if itype == "password":
                    self._current_form["has_password"] = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current_form = None
        elif tag == "title":
            self._in_title = False
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        if self._in_script and sum(len(x) for x in self.inline_script_parts) < 120_000:
            self.inline_script_parts.append(data)

    @property
    def title(self) -> str:
        return " ".join(" ".join(self.title_parts).split())[:180]

    @property
    def inline_script(self) -> str:
        return "".join(self.inline_script_parts)


def _safe_normalize(url: str) -> str | None:
    try:
        return normalize_url(url)
    except ScopeError:
        return None


def _in_scope(url: str, ctx: ScanContext) -> bool:
    try:
        assert_target(url, ctx.policy)
        return True
    except (ScopeError, ScopeViolation):
        return False


def _looks_like_page(url: str) -> bool:
    path = urlsplit(url).path.lower()
    return not any(path.endswith(ext) for ext in ASSET_EXT)


def _state_changing(path: str) -> bool:
    lowered = path.lower()
    return any(hint in lowered for hint in STATE_CHANGING_HINTS)


def run_surface(ctx: ScanContext) -> dict:
    ctx.stage("surface", "Stage 2/7 — Mapping the attack surface", 18)
    profile = ctx.profile
    base = ctx.base_url
    base_parts = urlsplit(base)

    pages: list[dict] = []
    forms: list[dict] = []
    params: dict[tuple[str, str], dict] = {}
    endpoints: list[dict] = []
    external: dict[str, int] = {}
    js_routes: list[dict] = []
    out_of_scope: list[str] = []
    robots_blocked: list[str] = list(ctx.recon.get("robots", {}).get("disallow", []))

    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    edge_keys: set[tuple[str, str, str]] = set()

    def add_node(node_id: str, kind: str, label: str, url: str = "", meta: dict | None = None) -> None:
        if node_id not in nodes and len(nodes) < 900:
            nodes[node_id] = {"id": node_id, "kind": kind, "label": label[:180],
                              "url": url, "meta": meta or {}}

    def add_edge(source: str, target: str, relation: str) -> None:
        key = (source, target, relation)
        if key not in edge_keys and len(edges) < 2500:
            edge_keys.add(key)
            edges.append({"source": source, "target": target, "relation": relation})

    add_node(f"page:{base}", "page", "Target root", base)

    visited: set[tuple[str, str]] = set()
    queue: deque[tuple[str, int]] = deque([(base, 0)])
    seen_routes: set[str] = set()
    seen_endpoint_urls: set[str] = set()
    js_text_cache: dict[str, str] = {}
    sitemap_urls = ctx.recon.get("sitemap", {}).get("urls", [])
    for candidate in sitemap_urls[:200]:
        normalized = _safe_normalize(candidate)
        if normalized and _in_scope(normalized, ctx):
            queue.append((normalized, 1))
    queue = deque(list(queue)[: max(profile.max_pages * 2, 10)])

    while queue and len(pages) < profile.max_pages:
        url, depth = queue.popleft()
        key = (urlsplit(url).hostname or "", urlsplit(url).path or "/")
        if key in visited:
            continue
        visited.add(key)
        if any(urlsplit(url).path.startswith(path) for path in robots_blocked if path not in ("", "/")):
            ctx.log(f"Skipping {url} (listed in robots.txt Disallow)", "info")
            continue

        ctx.check_cancel()
        try:
            response = ctx.get(url)
        except (ScopeViolation, ScopeError, UnsafeTarget) as exc:
            ctx.log(f"Surface crawl skipped {url}: {exc}", "info")
            continue
        except BudgetExceeded:
            ctx.log("Request budget exhausted during crawl; mapping what was collected.", "warning")
            break

        page_url = response.url
        in_html = "html" in response.content_type or not response.content_type
        page = {
            "url": page_url,
            "status": response.status,
            "title": "",
            "content_type": response.content_type,
            "bytes": len(response.body),
            "depth": depth,
            "error": response.error,
        }
        page_node = f"page:{page_url}"
        add_node(page_node, "page", page_url, page_url,
                 {"status": response.status, "depth": depth})
        if page_url != base:
            add_edge(f"page:{base}", page_node, "link_or_route")

        if 300 <= response.status < 400:
            location = response.header("Location")
            destination = urljoin(page_url, location) if location else ""
            if destination:
                verdict_url = _safe_normalize(destination)
                page["redirect_to"] = verdict_url or destination
                if verdict_url and _in_scope(verdict_url, ctx):
                    add_edge(page_node, f"page:{verdict_url}", "redirects_to")
                else:
                    add_node(f"external:{urlsplit(destination).hostname or destination}", "external",
                             urlsplit(destination).hostname or destination, destination)
                    add_edge(page_node, f"external:{urlsplit(destination).hostname or destination}",
                             "redirects_out_of_scope")

        if not in_html or response.error:
            pages.append(page)
            continue

        parser = PageParser()
        try:
            parser.feed(response.text[:400_000])
        except Exception as exc:  # noqa: BLE001 - malformed HTML must not abort a scan
            ctx.log(f"HTML parse warning for {page_url}: {type(exc).__name__}", "info")
        page["title"] = parser.title
        pages.append(page)

        document_base = page_url
        for href in parser.links[:300]:
            if href.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                continue
            absolute = _safe_normalize(urljoin(document_base, href))
            if not absolute:
                continue
            host = urlsplit(absolute).hostname or ""
            if not _in_scope(absolute, ctx):
                external[host] = external.get(host, 0) + 1
                if len(out_of_scope) < 20 and absolute not in out_of_scope:
                    out_of_scope.append(absolute)
                    ext_node = f"external:{host}"
                    add_node(ext_node, "external", host, f"{urlsplit(absolute).scheme}://{host}")
                    add_edge(page_node, ext_node, "links_out_of_scope")
                continue

            query = urlsplit(absolute).query
            if query:
                for name, value in parse_qsl(query, keep_blank_values=True)[:20]:
                    pkey = (f"{urlsplit(absolute).scheme}://{urlsplit(absolute).netloc}{urlsplit(absolute).path}", name)
                    if pkey not in params:
                        params[pkey] = {
                            "url": pkey[0], "name": name, "sample_value": value[:80],
                            "source": "link", "sensitive": name.lower() in SENSITIVE_PARAMS,
                        }
                    param_node = f"param:{pkey[0]}?{name}"
                    add_node(param_node, "parameter", name, absolute,
                             {"url": pkey[0], "sample_value": value[:80]})
                    add_edge(page_node, param_node, "has_parameter")

            if depth < profile.max_depth and _looks_like_page(absolute):
                queue.append((absolute, depth + 1))

        page_scripts: list[str] = []
        for script in parser.scripts[:25]:
            absolute = _safe_normalize(urljoin(document_base, script))
            if not absolute:
                continue
            if not _in_scope(absolute, ctx):
                host = urlsplit(absolute).hostname or ""
                external[host] = external.get(host, 0) + 1
                continue
            dep_node = f"asset:{absolute}"
            add_node(dep_node, "dependency", urlsplit(absolute).path, absolute)
            add_edge(page_node, dep_node, "loads_script")
            if "js" in urlsplit(absolute).path.lower() or not urlsplit(absolute).path:
                if absolute not in page_scripts:
                    page_scripts.append(absolute)

        routes_text = parser.inline_script + "\n"
        for dependency in page_scripts[:6]:
            if len(routes_text) > 300_000:
                break
            text = js_text_cache.get(dependency)
            if text is None:
                try:
                    js_response = ctx.get(dependency, cache=True)
                except (ScopeViolation, ScopeError, UnsafeTarget, BudgetExceeded):
                    continue
                text = "" if js_response.error or len(js_response.body) >= 400_000 else js_response.text
                js_text_cache[dependency] = text
            routes_text += "\n" + text

        for match in ROUTE_RE.finditer(routes_text):
            route = match.group(1)
            if len(seen_routes) >= profile.max_js_routes:
                break
            absolute = _safe_normalize(urljoin(f"{base_parts.scheme}://{base_parts.netloc}/", route))
            if not absolute or absolute in seen_endpoint_urls or not _in_scope(absolute, ctx):
                continue
            seen_routes.add(route)
            seen_endpoint_urls.add(absolute)
            endpoint_node = f"endpoint:{absolute}"
            add_node(endpoint_node, "endpoint", route, absolute, {"source": "javascript"})
            add_edge(page_node, endpoint_node, "references_endpoint")
            js_routes.append({"url": absolute, "source": "javascript"})
            endpoints.append({"url": absolute, "source": "javascript"})

        for form_index, form in enumerate(parser.forms[:30]):
            action = form["action"] or document_base
            absolute_action = _safe_normalize(urljoin(document_base, action)) or document_base
            in_scope = _in_scope(absolute_action, ctx)
            form_url = f"{document_base}#form-{form_index}"
            form_node = f"form:{form_url}"
            is_login = bool(form["has_password"]) or any(
                token in (form["id"] or "").lower() for token in ("login", "signin", "auth")
            )
            record = {
                "page": page_url,
                "action": absolute_action,
                "method": form["method"],
                "inputs": form["inputs"][:30],
                "has_password": form["has_password"],
                "has_csrf": form["has_csrf"],
                "is_login": is_login,
                "in_scope": in_scope,
                "id": form["id"],
            }
            forms.append(record)
            add_node(form_node, "form", f"{form['method']} {absolute_action}", absolute_action,
                     {"method": form["method"], "login": is_login, "csrf": form["has_csrf"]})
            add_edge(page_node, form_node, "has_form")
            for field in form["inputs"][:15]:
                param_node = f"param:{absolute_action}?{field['name']}"
                add_node(param_node, "parameter", field["name"], absolute_action,
                         {"type": field["type"], "via": "form"})
                add_edge(form_node, param_node, "has_input")

            if (
                in_scope
                and form["method"] == "GET"
                and profile.active_probes
                and not _state_changing(urlsplit(absolute_action).path)
            ):
                values = []
                for field in form["inputs"]:
                    if field["name"].lower() in SENSITIVE_PARAMS:
                        continue
                    values.append((field["name"], "sentinel"))
                if values:
                    probe_url = urlunsplit((
                        urlsplit(absolute_action).scheme,
                        urlsplit(absolute_action).netloc,
                        urlsplit(absolute_action).path,
                        urlencode(values), "",
                    ))
                    for name, _ in values:
                        pkey = (absolute_action.split("#")[0], name)
                        params.setdefault(pkey, {
                            "url": absolute_action.split("#")[0], "name": name,
                            "sample_value": "sentinel", "source": "form", "sensitive": False,
                        })
                    form["probe_url"] = probe_url

    for tech in ctx.recon.get("technologies", []):
        tech_node = f"tech:{tech['name'].lower()}"
        add_node(tech_node, "technology", tech["name"], "",
                 {"version": tech.get("version", ""), "category": tech.get("category", "")})
        add_edge(f"page:{base}", tech_node, "uses_technology")

    for url in ctx.recon.get("sitemap", {}).get("urls", [])[:profile.max_js_routes * 2]:
        normalized = _safe_normalize(url)
        if normalized and normalized not in seen_endpoint_urls and _in_scope(normalized, ctx):
            seen_endpoint_urls.add(normalized)
            endpoint_node = f"endpoint:{normalized}"
            add_node(endpoint_node, "endpoint", urlsplit(normalized).path, normalized,
                     {"source": "sitemap"})
            endpoints.append({"url": normalized, "source": "sitemap"})

    surface = {
        "pages": pages,
        "forms": forms,
        "params": list(params.values()),
        "endpoints": endpoints,
        "js_routes": js_routes,
        "external_dependencies": [{"host": host, "references": count}
                                  for host, count in sorted(external.items(),
                                                            key=lambda item: -item[1])][:40],
        "out_of_scope_links": out_of_scope,
        "robots": ctx.recon.get("robots", {}),
        "crawled_pages": len(pages),
        "limits": {
            "max_pages": profile.max_pages,
            "max_depth": profile.max_depth,
            "active_probes": profile.active_probes,
        },
        "graph": {"nodes": list(nodes.values()), "edges": edges},
    }
    ctx.surface = surface
    ctx.log(
        f"Attack surface mapped: {len(pages)} pages, {len(forms)} forms, "
        f"{len(params)} parameters, {len(endpoints)} endpoints, {len(external)} external hosts",
        "success",
        {"pages": len(pages), "forms": len(forms), "params": len(params)},
    )
    return surface
