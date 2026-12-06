"""Runtime safety controls: cancellation, request budget, rate limiting, audit trail."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable

from .scope import ScopePolicy


class ScanCancelled(RuntimeError):
    """Raised when the operator cancels an assessment."""


class BudgetExceeded(RuntimeError):
    """Raised when the configured request budget is exhausted."""


@dataclass
class AuditRecord:
    action: str
    detail: str
    level: str = "info"
    ts: float = 0.0


class RateLimiter:
    """Per-key minimum interval limiter (thread-safe, blocking)."""

    def __init__(self, requests_per_second: float,
                 sleep: Callable[[float], None] = time.sleep):
        self._interval = 1.0 / max(requests_per_second, 0.1)
        self._lock = threading.Lock()
        self._next_allowed: dict[str, float] = {}
        self._sleep = sleep

    def acquire(self, key: str) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                ready_at = self._next_allowed.get(key, 0.0)
                if now >= ready_at:
                    self._next_allowed[key] = now + self._interval
                    return
                wait = ready_at - now
            self._sleep(wait)


class SafetyController:
    """Single gate for every outbound request plus operator controls."""

    def __init__(self, policy: ScopePolicy,
                 cancel_event: threading.Event | None = None,
                 audit: Callable[[str, str, str], None] | None = None,
                 rate_limiter: RateLimiter | None = None):
        self.policy = policy
        self._cancel = cancel_event or threading.Event()
        self._audit = audit
        self._limiter = rate_limiter or RateLimiter(policy.requests_per_second)
        self._lock = threading.Lock()
        self.request_count = 0
        self.blocked_count = 0
        self.records: list[AuditRecord] = []

    # -- cancellation -----------------------------------------------------
    def cancel(self) -> None:
        self._cancel.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def check_cancel(self) -> None:
        if self._cancel.is_set():
            raise ScanCancelled("Assessment cancelled by operator.")

    # -- request gate -----------------------------------------------------
    def before_request(self, host: str, url: str) -> None:
        self.check_cancel()
        with self._lock:
            if self.request_count >= self.policy.max_requests:
                raise BudgetExceeded(
                    f"Request budget exhausted ({self.policy.max_requests}); "
                    "reduce crawl depth or raise max_requests."
                )
            self.request_count += 1
        self._limiter.acquire(host)
        self.check_cancel()

    def block(self, reason: str) -> None:
        with self._lock:
            self.blocked_count += 1
        self.log("request_blocked", reason, "warning")

    def log(self, action: str, detail: str, level: str = "info") -> None:
        record = AuditRecord(action=action, detail=detail, level=level, ts=time.time())
        self.records.append(record)
        if len(self.records) > 5000:
            del self.records[:1000]
        if self._audit:
            try:
                self._audit(action, detail, level)
            except Exception:
                pass

    # -- reporting --------------------------------------------------------
    def stats(self) -> dict:
        return {
            "requests_sent": self.request_count,
            "requests_blocked": self.blocked_count,
            "budget": self.policy.max_requests,
            "rate_limit_rps": self.policy.requests_per_second,
            "cancelled": self.cancelled,
        }
