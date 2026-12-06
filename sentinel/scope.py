"""Scope enforcement, URL normalization and DNS safety checks.

Every network request in Sentinel passes through this module. Rules:

* Only exact hostnames or explicitly configured ``*.sub.example.com`` wildcards.
* Only allowed schemes, ports and path prefixes; denied paths win over allowed.
* Hostnames must resolve; every resolved address must be authorized and must not
  be private/loopback unless the operator explicitly enabled the local-lab mode.
* Each request re-resolves DNS and pins the connection (DNS rebinding defence).
"""
from __future__ import annotations

import ipaddress
import json
import posixpath
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from .config import DEFAULT_USER_AGENT


class ScopeError(ValueError):
    """Invalid scope or URL input supplied by the operator."""


class ScopeViolation(PermissionError):
    """The request would leave the authorized scope."""


class UnsafeTarget(PermissionError):
    """DNS/network resolution produced an address we refuse to contact."""


# A DNS label is 1-63 chars, alphanumeric with inner hyphens; total <= 253.
HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
    r"(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$"
)

SCHEME_DEFAULT_PORT = {"http": 80, "https": 443}
ALLOWED_SCHEMES = ("http", "https")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _valid_hostname(host: str) -> bool:
    if not host or _is_ip(host):
        return False
    if not HOST_RE.fullmatch(host):
        return False
    # A bare single label is only valid for explicitly allowed local names.
    return True


def canonical_path(path: str) -> str:
    """Percent-decode, collapse traversal and duplicate slashes."""
    path = path or "/"
    if "\\" in path:
        raise ScopeError("Backslashes are not allowed in URL paths.")
    for _ in range(3):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    if any(ch in path for ch in ("\x00", "\n", "\r", "\t")):
        raise ScopeError("Control characters are not allowed in URL paths.")
    path = re.sub(r"/{2,}", "/", path)
    # Trailing slashes distinguish routes (/api/users/ vs /api/users); keep them.
    keep_trailing = len(path) > 1 and path.endswith("/")
    normalized = posixpath.normpath(path)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    if keep_trailing and normalized != "/" and not normalized.endswith("/"):
        normalized += "/"
    return normalized or "/"


def normalize_host_pattern(raw: str) -> str:
    host = str(raw).strip().lower().rstrip(".")
    wildcard = host.startswith("*.")
    candidate = host[2:] if wildcard else host
    if not candidate or "*" in candidate or "," in candidate or "/" in candidate:
        raise ScopeError(f"Invalid scope host {raw!r}.")
    if _is_ip(candidate):
        raise ScopeError(
            f"IP literal {candidate!r} cannot be a scope hostname; "
            "use allowed_ip_ranges for network restrictions."
        )
    if not _valid_hostname(candidate):
        raise ScopeError(f"Invalid scope host {raw!r}.")
    return "*." + candidate if wildcard else candidate


def host_in_scope(host: str, patterns: Iterable[str]) -> bool:
    host = host.lower().rstrip(".")
    for pattern in patterns:
        pattern = pattern.lower().rstrip(".")
        if pattern.startswith("*."):
            suffix = pattern[2:]
            if host != suffix and host.endswith("." + suffix):
                return True
        elif host == pattern:
            return True
    return False


def _path_matches(path: str, prefix: str) -> bool:
    if prefix == "/":
        return True
    return path == prefix or path.startswith(prefix + "/")


def path_in_scope(path: str, allowed: Iterable[str], denied: Iterable[str]) -> bool:
    path = canonical_path(path)
    if any(_path_matches(path, prefix) for prefix in denied):
        return False
    return any(_path_matches(path, prefix) for prefix in allowed)


@dataclass(frozen=True)
class ScopeTarget:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    query: str


@dataclass(frozen=True)
class ScopePolicy:
    allowed_hosts: tuple[str, ...]
    allowed_schemes: tuple[str, ...] = ("https", "http")
    allowed_ports: tuple[int, ...] = (443, 80)
    allowed_paths: tuple[str, ...] = ("/",)
    denied_paths: tuple[str, ...] = ()
    allowed_ip_ranges: tuple[str, ...] = ()
    allow_private_networks: bool = False
    requests_per_second: float = 2.0
    max_requests: int = 150
    timeout_seconds: float = 8.0
    user_agent: str = DEFAULT_USER_AGENT

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScopePolicy":
        if not isinstance(data, dict):
            raise ScopeError("Scope configuration must be an object.")
        raw_hosts = data.get("allowed_hosts") or []
        if not isinstance(raw_hosts, list):
            raise ScopeError("allowed_hosts must be a list.")
        hosts = tuple(dict.fromkeys(normalize_host_pattern(h) for h in raw_hosts))
        if not hosts:
            raise ScopeError("At least one allowed hostname is required.")

        schemes = tuple(
            str(s).strip().lower() for s in (data.get("allowed_schemes") or ["https", "http"])
        )
        if not schemes or any(s not in ALLOWED_SCHEMES for s in schemes):
            raise ScopeError("allowed_schemes may only contain http and/or https.")

        raw_ports = data.get("allowed_ports") or sorted(
            {SCHEME_DEFAULT_PORT[s] for s in schemes}
        )
        try:
            ports = tuple(sorted({int(p) for p in raw_ports}))
        except (TypeError, ValueError) as exc:
            raise ScopeError("allowed_ports must contain integer ports.") from exc
        if not ports or any(p < 1 or p > 65535 for p in ports):
            raise ScopeError("allowed_ports must be between 1 and 65535.")

        allowed_paths = tuple(
            dict.fromkeys(canonical_path(p) for p in (data.get("allowed_paths") or ["/"]))
        )
        denied_paths = tuple(
            dict.fromkeys(canonical_path(p) for p in (data.get("denied_paths") or []))
        )

        ranges_raw = data.get("allowed_ip_ranges") or []
        ranges: list[str] = []
        for raw in ranges_raw:
            try:
                ranges.append(str(ipaddress.ip_network(str(raw).strip(), strict=False)))
            except ValueError as exc:
                raise ScopeError(f"Invalid allowed_ip_ranges entry {raw!r}.") from exc

        try:
            rps = float(data.get("requests_per_second", 2.0))
            max_requests = int(data.get("max_requests", 150))
            timeout = float(data.get("timeout_seconds", 8.0))
        except (TypeError, ValueError) as exc:
            raise ScopeError("Rate, budget and timeout values must be numbers.") from exc
        if not 0.1 <= rps <= 50:
            raise ScopeError("requests_per_second must be between 0.1 and 50.")
        if not 1 <= max_requests <= 5000:
            raise ScopeError("max_requests must be between 1 and 5000.")
        if not 1 <= timeout <= 60:
            raise ScopeError("timeout_seconds must be between 1 and 60.")

        return cls(
            allowed_hosts=hosts,
            allowed_schemes=schemes,
            allowed_ports=ports,
            allowed_paths=allowed_paths,
            denied_paths=denied_paths,
            allowed_ip_ranges=tuple(ranges),
            allow_private_networks=bool(data.get("allow_private_networks", False)),
            requests_per_second=rps,
            max_requests=max_requests,
            timeout_seconds=timeout,
            user_agent=str(data.get("user_agent") or DEFAULT_USER_AGENT),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_hosts": list(self.allowed_hosts),
            "allowed_schemes": list(self.allowed_schemes),
            "allowed_ports": list(self.allowed_ports),
            "allowed_paths": list(self.allowed_paths),
            "denied_paths": list(self.denied_paths),
            "allowed_ip_ranges": list(self.allowed_ip_ranges),
            "allow_private_networks": self.allow_private_networks,
            "requests_per_second": self.requests_per_second,
            "max_requests": self.max_requests,
            "timeout_seconds": self.timeout_seconds,
            "user_agent": self.user_agent,
        }


def normalize_url(raw: str) -> str:
    """Return a canonical absolute URL or raise ScopeError."""
    if raw is None:
        raise ScopeError("Enter a URL.")
    raw = str(raw).strip()
    if not raw:
        raise ScopeError("Enter a URL.")
    if any(ord(ch) < 32 for ch in raw):
        raise ScopeError("Control characters are not allowed in URLs.")
    if "://" not in raw:
        raw = "https://" + raw

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ScopeError("Only HTTP and HTTPS URLs are supported.")
    if parts.username is not None or parts.password is not None:
        raise ScopeError("Embedded URL credentials are not allowed.")

    try:
        port = parts.port
    except ValueError as exc:
        raise ScopeError("Invalid port.") from exc
    if port is None:
        port = SCHEME_DEFAULT_PORT[scheme]

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise ScopeError("URL has no hostname.")
    if _is_ip(host):
        raise ScopeError(
            "IP-literal targets are not supported; use the authorized DNS hostname "
            "so DNS safety checks can be applied."
        )
    if not _valid_hostname(host):
        raise ScopeError("Invalid DNS hostname.")

    # Validate on the decoded form, transmit a consistently re-encoded path.
    path = quote(canonical_path(parts.path), safe="/:@!$&'()*+,;=-._~")
    netloc = host if port == SCHEME_DEFAULT_PORT[scheme] else f"{host}:{port}"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def parse_target(url: str) -> ScopeTarget:
    normalized = normalize_url(url)
    parts = urlsplit(normalized)
    scheme = parts.scheme.lower()
    port = parts.port or SCHEME_DEFAULT_PORT[scheme]
    return ScopeTarget(
        url=normalized,
        scheme=scheme,
        host=(parts.hostname or "").lower().rstrip("."),
        port=port,
        path=canonical_path(parts.path),
        query=parts.query,
    )


def assert_target(url: str, policy: ScopePolicy) -> ScopeTarget:
    """Normalize and validate a target against the policy (no network I/O)."""
    target = parse_target(url)
    if target.scheme not in policy.allowed_schemes:
        raise ScopeViolation(f"OUT OF SCOPE: scheme {target.scheme!r} is not allowed.")
    if target.port not in policy.allowed_ports:
        raise ScopeViolation(f"OUT OF SCOPE: port {target.port} is not allowed.")
    if not host_in_scope(target.host, policy.allowed_hosts):
        raise ScopeViolation(
            f"OUT OF SCOPE: host {target.host!r} is not listed in the authorized scope."
        )
    if not path_in_scope(target.path, policy.allowed_paths, policy.denied_paths):
        raise ScopeViolation(
            f"OUT OF SCOPE: path {target.path!r} is outside the authorized path scope."
        )
    return target


def redirect_verdict(url: str, policy: ScopePolicy) -> dict[str, Any]:
    """Describe whether a redirect destination is in scope, without raising."""
    try:
        target = assert_target(url, policy)
    except (ScopeError, ScopeViolation) as exc:
        try:
            host = (urlsplit(url).hostname or "").lower() or None
        except ValueError:
            host = None
        return {"url": url, "allowed": False, "host": host, "reason": str(exc)}
    return {"url": target.url, "allowed": True, "host": target.host, "reason": ""}


def _ip_authorized(ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
                   policy: ScopePolicy,
                   networks: list[ipaddress._BaseNetwork]) -> tuple[bool, str]:
    if ip.is_multicast or ip.is_link_local or ip.is_unspecified:
        return False, f"{ip} is a multicast/link-local/unspecified address."
    is_local = ip.is_private or ip.is_loopback
    # IPv6 loopback (::1) also falls inside the reserved ::/8 block; local
    # addresses are handled by the explicit lab-mode check below instead.
    if ip.is_reserved and not is_local:
        return False, f"{ip} is a reserved address."
    if networks and not any(ip in network for network in networks):
        return False, f"{ip} is outside allowed_ip_ranges."
    if is_local and not policy.allow_private_networks:
        return False, (
            f"{ip} is a private/loopback address; enable local-lab mode only for "
            "systems you own."
        )
    return True, ""


def resolve_target(host: str, policy: ScopePolicy) -> list[str]:
    """Resolve a hostname and require every returned address to be authorized."""
    if not host_in_scope(host, policy.allowed_hosts):
        raise ScopeViolation(f"OUT OF SCOPE: host {host!r} is not authorized.")
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTarget(f"DNS resolution failed for {host!r}: {exc}") from exc
    addresses = sorted({info[4][0] for info in infos})
    if not addresses:
        raise UnsafeTarget(f"DNS resolution returned no addresses for {host!r}.")

    networks = [ipaddress.ip_network(n, strict=False) for n in policy.allowed_ip_ranges]
    for raw in addresses:
        ip = ipaddress.ip_address(raw.split("%")[0])
        allowed, reason = _ip_authorized(ip, policy, networks)
        if not allowed:
            raise UnsafeTarget(f"Blocked resolved address for {host!r}: {reason}")
    return addresses


def load_scope_file(path: str | Path) -> dict[str, Any]:
    """Load and validate a scope template file (used by tests and the UI)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    policy = ScopePolicy.from_dict(data)
    result = dict(data)
    result["_policy"] = policy.to_dict()
    return result
