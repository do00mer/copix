"""Safe re-testing engine: bounded, append-only verification requests.

Every request goes through the same SafeFetcher/SafetyController gate as detection
(per-request DNS re-validation, scope, budget, per-host rate limit, cancellation).
A per-finding cap limits verification traffic on top of the global budget.
Observations are appended to evidence and never overwrite the original detection.
"""
from __future__ import annotations

from ..context import ScanContext
from ..http_client import FetchResponse
from ..safety import BudgetExceeded, ScanCancelled
from ..scope import ScopeError, ScopeViolation, UnsafeTarget

DEFAULT_PER_FINDING_CAP = 6


class SafeRetester:
    def __init__(self, ctx: ScanContext, cap: int = DEFAULT_PER_FINDING_CAP):
        self.ctx = ctx
        self.cap = cap
        self.used = 0
        self.exhausted = False
        self.block_reason = ""
        self.requests: list[dict] = []

    def fetch(self, url: str, headers: dict[str, str] | None = None,
              purpose: str = "verification") -> FetchResponse | None:
        if self.used >= self.cap:
            self.block_reason = f"Per-finding verification cap reached ({self.cap})."
            return None
        if self.exhausted:
            self.block_reason = "Global request budget exhausted."
            return None
        try:
            self.ctx.check_cancel()
            response = self.ctx.probe(url, headers=headers)
        except ScanCancelled:
            raise
        except (ScopeViolation, ScopeError, UnsafeTarget) as exc:
            self.block_reason = f"Verification request blocked by safety controls: {exc}"
            self.ctx.log(self.block_reason, "warning")
            return None
        except BudgetExceeded:
            self.exhausted = True
            self.block_reason = "Global request budget exhausted during verification."
            self.ctx.log(self.block_reason, "warning")
            return None
        self.used += 1
        self.requests.append({
            "purpose": purpose,
            "url": url,
            "status": response.status,
            "elapsed_ms": response.elapsed_ms,
            "error": response.error,
        })
        return response

    def stats(self) -> dict:
        return {
            "requests_sent": self.used,
            "cap": self.cap,
            "exhausted": self.exhausted,
            "block_reason": self.block_reason,
            "requests": list(self.requests),
        }