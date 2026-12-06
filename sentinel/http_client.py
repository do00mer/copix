"""Pinned, scope-checked HTTP client built on the standard library.

No cookies are ever sent, no request bodies are ever submitted, redirects are
followed only when the destination independently passes scope validation, and
every connection is pinned to the IP that passed the DNS safety checks.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from .scope import (
    ScopePolicy,
    ScopeViolation,
    UnsafeTarget,
    assert_target,
    redirect_verdict,
    resolve_target,
)
from .safety import BudgetExceeded, SafetyController, ScanCancelled

MAX_REDIRECTS = 3


class FetchError(RuntimeError):
    def __init__(self, message: str, kind: str = "error"):
        super().__init__(message)
        self.kind = kind


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self) -> None:  # noqa: D401 - stdlib override
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, ip: str,
                 context: ssl.SSLContext, timeout: float):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = ip

    def connect(self) -> None:  # noqa: D401 - stdlib override
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


@dataclass
class FetchResponse:
    url: str
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    ip: str
    elapsed_ms: int
    truncated: bool = False
    tls: dict | None = None
    redirect: dict | None = None
    error: str | None = None

    def header(self, name: str, default: str = "") -> str:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return default

    def header_all(self, name: str) -> list[str]:
        lowered = name.lower()
        return [value for key, value in self.headers if key.lower() == lowered]

    def header_map(self) -> dict[str, str]:
        first: dict[str, str] = {}
        for key, value in self.headers:
            first.setdefault(key, value)
        return first

    @property
    def content_type(self) -> str:
        return self.header("Content-Type").split(";")[0].strip().lower()

    @property
    def charset(self) -> str:
        ctype = self.header("Content-Type").lower()
        for part in ctype.split(";"):
            part = part.strip()
            if part.startswith("charset="):
                return part.split("=", 1)[1].strip().strip('"') or "utf-8"
        return "utf-8"

    @property
    def text(self) -> str:
        try:
            return self.body.decode(self.charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "status": self.status,
            "reason": self.reason,
            "headers": self.header_map(),
            "ip": self.ip,
            "elapsed_ms": self.elapsed_ms,
            "truncated": self.truncated,
            "tls": self.tls,
            "redirect": self.redirect,
            "error": self.error,
            "body_bytes": len(self.body),
        }


def _certificate_summary(cert: dict | None) -> dict:
    if not cert:
        return {}
    subject = {key: value for rdn in cert.get("subject", ()) for key, value in rdn}
    issuer = {key: value for rdn in cert.get("issuer", ()) for key, value in rdn}
    return {
        "subject": subject,
        "issuer": issuer,
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "serial": cert.get("serialNumber"),
        "san": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"],
    }


class SafeFetcher:
    """GET-only fetcher that enforces scope, DNS safety, budgets and cancellation."""

    def __init__(self, policy: ScopePolicy, safety: SafetyController,
                 max_body_bytes: int = 1_000_000):
        self.policy = policy
        self.safety = safety
        self.max_body_bytes = max_body_bytes
        self._ssl_context = ssl.create_default_context()

    def get(self, url: str, headers: dict[str, str] | None = None,
            follow_redirects: int = 0, max_bytes: int | None = None) -> FetchResponse:
        hops = 0
        current = url
        while True:
            response = self._once(current, headers, max_bytes or self.max_body_bytes)
            status = response.status
            if status in (301, 302, 303, 307, 308) and follow_redirects > hops:
                location = response.header("Location")
                if not location:
                    return response
                destination = urljoin(current, location)
                verdict = redirect_verdict(destination, self.policy)
                if not verdict["allowed"]:
                    response.redirect = {
                        "location": location,
                        "destination": destination,
                        "followed": False,
                        "reason": verdict["reason"],
                    }
                    return response
                hops += 1
                self.safety.log(
                    "redirect_followed",
                    f"{current} -> {destination} (hop {hops})",
                )
                current = verdict["url"]
                continue
            return response

    # ------------------------------------------------------------------
    def _once(self, url: str, headers: dict[str, str] | None,
              max_bytes: int) -> FetchResponse:
        try:
            target = assert_target(url, self.policy)
        except (ScopeViolation, ValueError) as exc:
            self.safety.block(f"{url}: {exc}")
            raise ScopeViolation(str(exc)) from exc

        try:
            addresses = resolve_target(target.host, self.policy)
        except UnsafeTarget as exc:
            self.safety.block(f"{url}: {exc}")
            raise

        self.safety.before_request(target.host, url)
        ip = addresses[0]

        parts = urlsplit(target.url)
        request_path = parts.path or "/"
        if parts.query:
            request_path += "?" + parts.query
        default_port = 443 if target.scheme == "https" else 80
        host_header = target.host if target.port == default_port else f"{target.host}:{target.port}"

        if target.scheme == "https":
            connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
                target.host, target.port, ip, self._ssl_context,
                self.policy.timeout_seconds,
            )
        else:
            connection = _PinnedHTTPConnection(
                target.host, target.port, ip, self.policy.timeout_seconds
            )

        started = time.monotonic()
        try:
            connection.putrequest("GET", request_path, skip_accept_encoding=True)
            connection.putheader("Host", host_header)
            connection.putheader("User-Agent", self.policy.user_agent)
            connection.putheader("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
            connection.putheader("Accept-Encoding", "identity")
            connection.putheader("Connection", "close")
            for key, value in (headers or {}).items():
                if key.lower() in {"host", "content-length", "transfer-encoding", "cookie"}:
                    continue
                connection.putheader(key, value)
            connection.endheaders()

            raw = connection.getresponse()
            tls_info = self._tls_info(connection, target.host) if target.scheme == "https" else None
            body = raw.read(max_bytes + 1)
            truncated = len(body) > max_bytes
            if truncated:
                body = body[:max_bytes]
            elapsed_ms = int((time.monotonic() - started) * 1000)

            response = FetchResponse(
                url=target.url,
                status=raw.status,
                reason=raw.reason or "",
                headers=raw.getheaders(),
                body=body,
                ip=ip,
                elapsed_ms=elapsed_ms,
                truncated=truncated,
                tls=tls_info,
            )
            self.safety.log(
                "http_request",
                f"GET {target.url} -> {raw.status} from {ip} in {elapsed_ms}ms",
            )
            return response
        except ssl.SSLCertVerificationError as exc:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            self.safety.log("http_tls_error", f"GET {url}: {exc.reason}", "warning")
            return FetchResponse(
                url=target.url, status=0, reason="TLS verification failed",
                headers=[], body=b"", ip=ip, elapsed_ms=elapsed_ms,
                error=f"TLS certificate verification failed: {exc.verify_message}",
            )
        except socket.timeout:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            self.safety.log("http_timeout", f"GET {url} timed out", "warning")
            return FetchResponse(
                url=target.url, status=0, reason="timeout", headers=[], body=b"",
                ip=ip, elapsed_ms=elapsed_ms,
                error=f"Request timed out after {self.policy.timeout_seconds}s",
            )
        except (http.client.HTTPException, OSError) as exc:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            self.safety.log("http_error", f"GET {url}: {type(exc).__name__}: {exc}", "warning")
            return FetchResponse(
                url=target.url, status=0, reason="connection failed", headers=[], body=b"",
                ip=ip, elapsed_ms=elapsed_ms,
                error=f"Connection failed: {type(exc).__name__}: {exc}",
            )
        finally:
            try:
                connection.close()
            except Exception:
                pass

    @staticmethod
    def _tls_info(connection: http.client.HTTPConnection, host: str) -> dict:
        sock = connection.sock
        if not isinstance(sock, ssl.SSLSocket):
            return {}
        try:
            cert = sock.getpeercert()
        except ValueError:
            cert = None
        cipher = sock.cipher()
        return {
            "host": host,
            "version": sock.version(),
            "cipher": cipher[0] if cipher else None,
            "cipher_bits": cipher[2] if cipher else None,
            "certificate": _certificate_summary(cert),
        }


__all__ = ["SafeFetcher", "FetchResponse", "FetchError", "ScanCancelled", "BudgetExceeded"]
