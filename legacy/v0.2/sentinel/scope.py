import json
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

SCOPE_FILE = Path(__file__).resolve().parent.parent / "scope.json"
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$")

def load_scope(path=SCOPE_FILE):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    hosts = set()
    for raw in data.get("allowed_hosts", []):
        host = str(raw).strip().lower().rstrip(".")
        if not host or "*" in host or not HOST_RE.fullmatch(host):
            raise ValueError(f"Invalid scope host {raw!r}. Use exact DNS hostnames; wildcards are not supported.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            hosts.add(host)
        else:
            raise ValueError("IP literals are disabled in this version; use an explicitly authorized DNS hostname.")
    if not hosts:
        raise ValueError("scope.json must contain at least one exact allowed hostname.")
    return data, hosts

def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("Enter a URL.")
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")
    if not parts.hostname:
        raise ValueError("URL has no hostname.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Embedded URL credentials are not allowed.")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("Invalid port.") from exc
    if port not in (None, 80, 443):
        raise ValueError("Only standard HTTP/HTTPS ports are enabled.")
    host = parts.hostname.lower().rstrip(".")
    if not HOST_RE.fullmatch(host):
        raise ValueError("Invalid DNS hostname.")
    # Strip fragments: they are client-side and are not sent to the server.
    netloc = host
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))

def assert_in_scope(url: str, allowed_hosts: set[str]) -> str:
    host = urlsplit(normalize_url(url)).hostname.lower().rstrip(".")
    if host not in allowed_hosts:
        raise PermissionError(f"OUT OF SCOPE: {host!r} is not an exact hostname in scope.json.")
    return host
