"""Local, deliberately vulnerable HTTP lab used by the test suite.

Everything here runs on 127.0.0.1 and is only ever contacted through the
``localhost`` hostname with local-lab mode enabled. It exists solely to prove
that detection modules fire on known-positive signals and stay quiet on the
clean control server.
"""
from __future__ import annotations

import html
import json
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

SECURITY_HEADERS = [
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "geolocation=()"),
    ("X-Frame-Options", "DENY"),
]

VULN_ROOT = """<!doctype html>
<html><head>
<meta name="generator" content="WordPress 5.7">
<title>Vulnerable Lab</title>
<script src="/assets/jquery-1.12.4.min.js"></script>
<script src="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.2"></script>
</head><body>
<h1>Sentinel vulnerable lab</h1>
<a href="/ssti?name=hello">Template</a>
<a href="/reflect?q=hello">Reflect</a>
<a href="/search?id=1">Search</a>
<a href="/files/">Files</a>
<a href="/admin/">Admin</a>
<a href="/login">Login</a>
<a href="https://outside.invalid/landing">External</a>
<form id="login-form" action="/login" method="POST">
  <input name="username"><input type="password" name="password">
  <button type="submit">Sign in</button>
</form>
<script src="/app.js"></script>
</body></html>
"""


HOLDOUT_ROOT = """<!doctype html>
<html><head>
<meta name="generator" content="WordPress 5.7">
<title>Holdout Lab</title>
</head><body>
<h1>Sentinel holdout lab</h1>
<a href="/render?who=hello">Render</a>
<a href="/static?term=hello">Static</a>
<a href="/safe?term=hello">Safe</a>
<a href="/lookup?id=1">Lookup</a>
<a href="/assets/">Assets</a>
<script src="/app.js"></script>
</body></html>
"""


def _sql_value(value: str) -> tuple[int, str]:
    """Shared SQL-interpolation simulation: unbalanced quote -> error."""
    if value.count("'") % 2 == 1:
        return 500, ("<html><body>Database error: You have an error in your SQL syntax "
                     "near '''' at line 1</body></html>")
    if re.fullmatch(r"\d+(?:[+\-]\d+)+", value):
        value = str(sum(int(t) for t in re.findall(r"[+\-]?\d+", value)))
    return 200, "<html><body>1 result for id=%s</body></html>" % value


def _template_render(value: str) -> str:
    def _eval(match):
        return str(int(match.group(1)) * int(match.group(2)))

    rendered = re.sub(r"\{\{(\d{1,6})\*(\d{1,6})\}\}", _eval, value)
    return re.sub(r"\$\{(\d{1,6})\*(\d{1,6})\}", _eval, rendered)


class _BaseLabHandler(BaseHTTPRequestHandler):
    site = "vuln"

    def log_message(self, format, *args):  # noqa: A003 - silence test server
        pass

    def send_response(self, code, message=None):
        # Skip the automatic Server/Date headers so header assertions are stable.
        self.log_request(code)
        self.send_response_only(code, message)

    def _send(self, status: int, body: str | bytes, ctype: str = "text/html; charset=utf-8",
              headers: list[tuple[str, str]] | None = None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):  # noqa: N802 - never used by Sentinel, returns a marker
        self._send(405, "POST is not accepted by this lab", "text/plain; charset=utf-8")

    def do_GET(self):  # noqa: N802
        if self.site == "clean":
            return self._clean()
        if self.site == "holdout":
            return self._holdout()
        if self.site == "soft404":
            return self._soft404()
        return self._vulnerable()

    # -- vulnerable site ------------------------------------------------
    def _vulnerable(self) -> None:
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query, keep_blank_values=True)

        if path == "/":
            extra = [("Set-Cookie", "sessionid=lab-session-value; Path=/")]
            origin = self.headers.get("Origin")
            if origin:
                extra.append(("Access-Control-Allow-Origin", origin))
                extra.append(("Access-Control-Allow-Credentials", "true"))
            return self._send(200, VULN_ROOT, headers=extra)

        if path == "/reflect":
            value = (query.get("q") or [""])[0]
            return self._send(200, f"<html><body><p>You searched for: {value}</p></body></html>")

        if path == "/search":
            # Simulates string interpolation into SQL: an unbalanced quote breaks
            # the query, a balanced pair restores it, arithmetic is evaluated.
            value = (query.get("id") or [""])[0]
            status, body = _sql_value(value)
            return self._send(status, body)

        if path == "/ssti":
            # Simulates a template engine evaluating {{a*b}} and ${a*b} with any
            # integer operands; the raw expression is consumed by rendering.
            value = (query.get("name") or [""])[0]
            return self._send(200, f"<html><body>Hello {_template_render(value)}</body></html>")

        if path == "/reflect-inert":
            value = (query.get("q") or [""])[0]
            return self._send(
                200, f"<html><body><textarea>{value}</textarea></body></html>")

        if path == "/reflect-safe":
            value = html.escape((query.get("q") or [""])[0])
            return self._send(200, f"<html><body><p>{value}</p></body></html>")

        if path == "/cors-allowlist":
            headers = []
            if self.headers.get("Origin") == "https://allowed.invalid":
                headers.append(("Access-Control-Allow-Origin", "https://allowed.invalid"))
                headers.append(("Access-Control-Allow-Credentials", "true"))
            return self._send(200, "<html><body>allowlisted</body></html>", headers=headers)

        if path == "/cors-public":
            origin = self.headers.get("Origin")
            headers = [("Access-Control-Allow-Origin", origin)] if origin else []
            return self._send(200, "<html><body>public data</body></html>", headers=headers)

        if path == "/db-error":
            return self._send(
                500, "<html><body>PostgreSQL query failed near input</body></html>")

        if path == "/pgword":
            # Trap: a generic error page naming database technologies without any
            # specific SQL syntax-error signature. Must not fire the SQLi detector.
            value = (query.get("q") or [""])[0]
            if value == "hello":
                return self._send(200, f"<html><body>echo {value}</body></html>")
            return self._send(
                500,
                f"<html><body>Database layer: postgresql driver via jdbc, "
                f"sqlstate unknown for input {value}</body></html>")

        if path == "/quote-error":
            value = (query.get("id") or [""])[0]
            if "'" in value:
                return self._send(
                    500, "<html><body>You have an error in your SQL syntax</body></html>")
            return self._send(200, f"<html><body>ok {value}</body></html>")

        if path == "/files/":
            return self._send(
                200,
                "<html><head><title>Index of /files</title></head><body>"
                "<pre>Parent Directory\nreport.pdf\nnotes.txt</pre></body></html>",
            )

        if path == "/admin/":
            return self._send(
                200,
                "<html><body><h1>Admin Login</h1><form action='/admin/login' method='post'>"
                "<input name='user'><input type='password' name='password'></form></body></html>",
            )

        if path == "/login":
            return self._send(
                200,
                "<html><body><h1>Sign in</h1><form action='/login' method='post'>"
                "<input name='username'><input type='password' name='password'>"
                "</form></body></html>",
            )

        if path == "/app.js":
            return self._send(200, 'fetch("/api/users/").then(r => r.json());',
                              "application/javascript; charset=utf-8")

        if path == "/api/users/":
            return self._send(200, json.dumps({"users": [{"id": 1, "name": "lab"}]}),
                              "application/json; charset=utf-8")

        if path == "/openapi.json":
            return self._send(200, json.dumps({
                "openapi": "3.0.0",
                "info": {"title": "Sentinel Lab API"},
                "paths": {"/api/users/": {}, "/api/orders/": {}},
            }), "application/json; charset=utf-8")

        if path == "/.env":
            return self._send(
                200,
                "APP_NAME=SentinelLab\nSECRET_KEY=super-secret-value\n"
                "DB_PASSWORD=lab-password\n",
                "text/plain; charset=utf-8",
            )

        if path == "/.git/HEAD":
            return self._send(200, "ref: refs/heads/main\n", "text/plain; charset=utf-8")

        if path == "/assets/jquery-1.12.4.min.js":
            return self._send(200, "/* jquery 1.12.4 */", "application/javascript")

        if path.startswith("/wp-content/plugins/contact-form-7/"):
            return self._send(200, "/* contact form 7 */", "text/css")

        if path == "/redirect-out":
            return self._send(302, "", headers=[("Location", "http://outside.invalid/")])

        if path == "/redirect-in":
            return self._send(302, "", headers=[("Location", "/page2")])

        if path == "/page2":
            return self._send(200, "<html><body>Second page</body></html>")

        if path == "/echo":
            payload = {
                "method": self.command,
                "cookie": self.headers.get("Cookie"),
                "user_agent": self.headers.get("User-Agent"),
                "origin": self.headers.get("Origin"),
            }
            return self._send(200, json.dumps(payload), "application/json; charset=utf-8")

        return self._send(404, f"not found: {path}", "text/plain; charset=utf-8")

    # -- holdout site -----------------------------------------------------
    # Renamed endpoints plus deliberate false-positive traps. Not used to tune
    # detectors; it measures generalization of the verification pipeline.
    def _holdout(self) -> None:
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query, keep_blank_values=True)

        if path == "/":
            headers = []
            if self.headers.get("Origin") == "https://trusted.invalid":
                headers.append(("Access-Control-Allow-Origin", "https://trusted.invalid"))
                headers.append(("Access-Control-Allow-Credentials", "true"))
            return self._send(200, HOLDOUT_ROOT, headers=headers)

        if path == "/render":
            value = (query.get("who") or [""])[0]
            return self._send(200, f"<html><body><div>Greetings {_template_render(value)}</div></body></html>")

        if path == "/static":
            # Trap: the SSTI product is static content, present in every response.
            value = (query.get("term") or [""])[0]
            return self._send(200, f"<html><body>Order 23757 confirmed for {value}</body></html>")

        if path == "/safe":
            # Trap: reflection is HTML-encoded; must never be confirmed as XSS.
            value = html.escape((query.get("term") or [""])[0])
            return self._send(200, f"<html><body><p>You typed: {value}</p></body></html>")

        if path == "/lookup":
            value = (query.get("id") or [""])[0]
            status, body = _sql_value(value)
            return self._send(status, body)

        if path == "/assets/":
            return self._send(
                200,
                "<html><head><title>Index of /assets</title></head><body>"
                "<pre>Parent Directory\nlogo.png\nmanual.pdf</pre></body></html>",
            )

        if path == "/swagger.json":
            return self._send(200, json.dumps({
                "swagger": "2.0",
                "info": {"title": "Holdout API"},
                "paths": {"/api/items/": {}},
            }), "application/json; charset=utf-8")

        if path == "/api/items/":
            return self._send(200, json.dumps({"items": [{"id": 1}]}),
                              "application/json; charset=utf-8")

        if path == "/app.js":
            return self._send(200, 'fetch("/api/items/").then(r => r.json());',
                              "application/javascript; charset=utf-8")

        if path == "/.env":
            return self._send(
                200,
                "APP_NAME=HoldoutLab\nSECRET_KEY=holdout-secret\nDB_PASSWORD=holdout-pass\n",
                "text/plain; charset=utf-8",
            )

        return self._send(404, f"not found: {path}", "text/plain; charset=utf-8")

    # -- soft-404 control site ---------------------------------------------
    # Every path returns HTTP 200 with a JSON error body whose shape resembles a
    # package manifest ("name"/"require") but whose request_id varies per request.
    # Exposure detection must treat this as the site's error page, not a file.
    def _soft404(self) -> None:
        body = json.dumps({
            "error": "not found",
            "message": "The requested resource does not exist on this server. "
                       "This application returns a JSON error document with HTTP 200 "
                       "for every unknown path. Check the request URL and the API "
                       "documentation, then retry with a valid resource identifier. "
                       "Repeated requests for missing resources are rate limited.",
            "name": "sentinel-app",
            "require": "authentication",
            "request_id": uuid.uuid4().hex,
        })
        return self._send(200, body, "application/json; charset=utf-8")

    # -- clean control site ----------------------------------------------
    def _clean(self) -> None:
        path = urlsplit(self.path).path
        if path == "/":
            return self._send(
                200,
                "<!doctype html><html><head><title>Clean control</title></head>"
                "<body><h1>Nothing to see</h1></body></html>",
                headers=SECURITY_HEADERS,
            )
        return self._send(404, "not found", "text/plain; charset=utf-8")


def make_handler(site: str):
    class Handler(_BaseLabHandler):
        pass
    Handler.site = site
    return Handler


class LabServer:
    def __init__(self, site: str = "vuln"):
        self.site = site
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(site))
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def url(self) -> str:
        # Hostname (not IP literal) so scope/DNS validation is exercised normally.
        return f"http://localhost:{self.port}"

    def start(self) -> "LabServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
