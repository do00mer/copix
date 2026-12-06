import ipaddress
import socket
import requests
from urllib.parse import urljoin, urlsplit
from .scope import assert_in_scope

SECURITY_HEADERS = {
    "Content-Security-Policy": "Browser content policy; assess whether it meaningfully restricts script and resource sources.",
    "X-Content-Type-Options": "Helps prevent MIME-type sniffing.",
    "Referrer-Policy": "Controls referrer information sent to other origins.",
    "Permissions-Policy": "Controls access to selected browser features.",
    "Strict-Transport-Security": "Enforces HTTPS in supporting browsers; meaningful on HTTPS responses."
}

def _resolve_public(host: str) -> list[str]:
    addresses = sorted({item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    if not addresses:
        raise OSError("No DNS addresses returned.")
    for raw in addresses:
        ip = ipaddress.ip_address(raw)
        if not ip.is_global:
            raise PermissionError(f"Resolved address {raw} is not globally routable; scan blocked.")
    return addresses

def scan_url(url: str, allowed_hosts: set[str]) -> dict:
    host = assert_in_scope(url, allowed_hosts)
    result = {
        "url": url, "host": host, "dns": [], "http_status": None,
        "headers": {}, "findings": [], "errors": [], "redirect": None
    }

    try:
        result["dns"] = _resolve_public(host)
    except (OSError, PermissionError) as exc:
        result["errors"].append(f"DNS/safety check blocked request: {exc}")
        return result

    session = requests.Session()
    # Do not inherit proxy settings from the local shell; keep traffic direct and predictable.
    session.trust_env = False
    try:
        response = session.get(
            url, timeout=(4, 8), allow_redirects=False, stream=True,
            headers={"User-Agent": "SentinelAI-BugBounty/0.2 (authorized passive assessment)"},
            verify=True
        )
        try:
            result["http_status"] = response.status_code
            result["headers"] = dict(response.headers)

            for header, explanation in SECURITY_HEADERS.items():
                if header not in response.headers and (header != "Strict-Transport-Security" or urlsplit(url).scheme == "https"):
                    result["findings"].append({
                        "severity": "Info", "confidence": "Observation",
                        "title": f"Missing security header: {header}", "detail": explanation
                    })

            if "Server" in response.headers:
                result["findings"].append({
                    "severity": "Info", "confidence": "Observation",
                    "title": "Server banner disclosed",
                    "detail": "A Server header is present. This alone is not a vulnerability."
                })

            if 300 <= response.status_code < 400:
                location = response.headers.get("Location", "")
                absolute = urljoin(url, location) if location else ""
                redirect_host = urlsplit(absolute).hostname if absolute else None
                in_scope = bool(redirect_host and redirect_host.lower().rstrip(".") in allowed_hosts)
                result["redirect"] = {
                    "location": location,
                    "destination_host": redirect_host,
                    "destination_in_scope": in_scope
                }
                result["findings"].append({
                    "severity": "Info", "confidence": "Observation",
                    "title": "Redirect not followed",
                    "detail": f"Destination host: {redirect_host or 'not supplied'}; exact in-scope: {in_scope}. Sentinel never follows redirects."
                })

            if urlsplit(url).scheme == "http":
                result["findings"].append({
                    "severity": "Medium", "confidence": "Needs verification",
                    "title": "Target accessed over HTTP",
                    "detail": "Check the program's expected behavior and whether sensitive content is served without HTTPS."
                })

            set_cookie = response.headers.get("Set-Cookie", "")
            if set_cookie:
                lower = set_cookie.lower()
                missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in lower]
                if missing:
                    result["findings"].append({
                        "severity": "Info", "confidence": "Observation",
                        "title": "Cookie attributes may be incomplete",
                        "detail": "The first Set-Cookie header may be missing: " + ", ".join(missing) +
                                  ". Review each cookie separately; requirements depend on cookie purpose."
                    })
        finally:
            response.close()
    except requests.RequestException as exc:
        result["errors"].append(f"HTTP request failed: {type(exc).__name__}: {exc}")
    finally:
        session.close()
    return result
