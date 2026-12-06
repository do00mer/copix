"""Rate limiting, budget, cancellation and audit tests."""
from __future__ import annotations

import pytest

from sentinel import safety as safety_module
from sentinel.safety import (
    BudgetExceeded,
    RateLimiter,
    SafetyController,
    ScanCancelled,
)
from sentinel.scope import ScopePolicy


def make_policy(**overrides) -> ScopePolicy:
    payload = {
        "allowed_hosts": ["example.com"],
        "allowed_ports": [443],
        "allowed_schemes": ["https"],
        "requests_per_second": 2.0,
        "max_requests": 2,
    }
    payload.update(overrides)
    return ScopePolicy.from_dict(payload)


def test_rate_limiter_waits_between_requests_per_key(monkeypatch):
    clock = {"t": 0.0}

    def fake_monotonic():
        return clock["t"]

    def fake_sleep(seconds):
        clock["t"] += seconds

    monkeypatch.setattr(safety_module.time, "monotonic", fake_monotonic)
    limiter = RateLimiter(2.0, sleep=fake_sleep)
    limiter.acquire("host-a")
    limiter.acquire("host-a")
    assert clock["t"] == pytest.approx(0.5)
    limiter.acquire("host-b")  # independent key must not wait
    assert clock["t"] == pytest.approx(0.5)


def test_rate_limiter_clamps_invalid_rate():
    limiter = RateLimiter(0.0, sleep=lambda seconds: None)
    assert limiter._interval == pytest.approx(10.0)


def test_budget_exhaustion():
    controller = SafetyController(make_policy(max_requests=2))
    controller.before_request("example.com", "https://example.com/1")
    controller.before_request("example.com", "https://example.com/2")
    with pytest.raises(BudgetExceeded):
        controller.before_request("example.com", "https://example.com/3")
    assert controller.stats()["requests_sent"] == 2


def test_cancellation_blocks_requests():
    controller = SafetyController(make_policy())
    controller.before_request("example.com", "https://example.com/")
    controller.cancel()
    assert controller.cancelled
    with pytest.raises(ScanCancelled):
        controller.before_request("example.com", "https://example.com/")
    with pytest.raises(ScanCancelled):
        controller.check_cancel()


def test_block_and_audit_callback():
    records: list[tuple[str, str, str]] = []
    controller = SafetyController(
        make_policy(), audit=lambda action, detail, level: records.append((action, detail, level))
    )
    controller.block("blocked reason")
    assert controller.stats()["requests_blocked"] == 1
    assert any(action == "request_blocked" and level == "warning" for action, _, level in records)


def test_stats_shape():
    controller = SafetyController(make_policy())
    stats = controller.stats()
    assert stats == {
        "requests_sent": 0,
        "requests_blocked": 0,
        "budget": 2,
        "rate_limit_rps": 2.0,
        "cancelled": False,
    }
