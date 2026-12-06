"""Safe re-tester: bounded traffic, same safety gate as detection, GET-only."""
from __future__ import annotations

import json

from sentinel.verification.retest import SafeRetester
from tests.helpers import build_context


def test_per_finding_cap_limits_requests(vuln_lab):
    ctx = build_context(vuln_lab.url)
    rt = SafeRetester(ctx, cap=2)
    assert rt.fetch(vuln_lab.url + "/", purpose="one") is not None
    assert rt.fetch(vuln_lab.url + "/page2", purpose="two") is not None
    assert rt.fetch(vuln_lab.url + "/page2", purpose="three") is None
    assert rt.used == 2
    assert "cap" in rt.block_reason.lower()


def test_global_budget_exhaustion_is_reported(vuln_lab):
    ctx = build_context(vuln_lab.url, max_requests=1)
    rt = SafeRetester(ctx)
    assert rt.fetch(vuln_lab.url + "/", purpose="first") is not None
    assert rt.fetch(vuln_lab.url + "/page2", purpose="second") is None
    assert rt.exhausted is True
    assert "budget" in rt.block_reason.lower()


def test_out_of_scope_request_is_blocked(vuln_lab):
    ctx = build_context(vuln_lab.url)
    rt = SafeRetester(ctx)
    assert rt.fetch("http://outside.invalid/", purpose="escape") is None
    assert rt.used == 0
    assert "safety" in rt.block_reason.lower()


def test_retest_requests_are_get_and_cookieless(vuln_lab):
    ctx = build_context(vuln_lab.url)
    rt = SafeRetester(ctx)
    response = rt.fetch(vuln_lab.url + "/echo", purpose="method-check")
    assert response is not None
    payload = json.loads(response.text)
    assert payload["method"] == "GET"
    assert payload["cookie"] is None


def test_stats_record_every_request(vuln_lab):
    ctx = build_context(vuln_lab.url)
    rt = SafeRetester(ctx, cap=3)
    rt.fetch(vuln_lab.url + "/", purpose="a")
    rt.fetch(vuln_lab.url + "/page2", purpose="b")
    stats = rt.stats()
    assert stats["requests_sent"] == 2
    assert stats["cap"] == 3
    assert [r["purpose"] for r in stats["requests"]] == ["a", "b"]