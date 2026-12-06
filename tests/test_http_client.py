"""HTTP client safety: no cookies, pinned DNS per request, redirect scope, limits."""
from __future__ import annotations

import pytest

from sentinel import http_client as http_client_module
from sentinel.http_client import SafeFetcher
from sentinel.safety import BudgetExceeded, SafetyController, ScanCancelled
from sentinel.scope import ScopePolicy, ScopeViolation
from tests.helpers import build_fetcher, build_policy


def test_get_returns_headers_and_body(vuln_lab):
    fetcher, _, _ = build_fetcher(vuln_lab.url)
    response = fetcher.get(vuln_lab.url + "/")
    assert response.status == 200
    assert "wordpress" in response.text.lower()
    assert response.header("Content-Type").startswith("text/html")
    assert response.ip == "127.0.0.1"
    assert response.error is None


def test_cookie_header_is_never_sent(vuln_lab):
    fetcher, _, _ = build_fetcher(vuln_lab.url)
    response = fetcher.get(vuln_lab.url + "/echo", headers={"Cookie": "session=stolen"})
    import json

    payload = json.loads(response.text)
    assert payload["cookie"] is None
    assert payload["method"] == "GET"


def test_redirect_is_recorded_but_not_followed_by_default(vuln_lab):
    fetcher, _, _ = build_fetcher(vuln_lab.url)
    response = fetcher.get(vuln_lab.url + "/redirect-out")
    assert response.status == 302
    assert response.redirect is None


def test_redirect_out_of_scope_is_not_followed(vuln_lab):
    fetcher, _, _ = build_fetcher(vuln_lab.url)
    response = fetcher.get(vuln_lab.url + "/redirect-out", follow_redirects=2)
    assert response.status == 302
    assert response.redirect["followed"] is False
    assert "OUT OF SCOPE" in response.redirect["reason"]


def test_redirect_in_scope_is_followed_when_allowed(vuln_lab):
    fetcher, _, _ = build_fetcher(vuln_lab.url)
    response = fetcher.get(vuln_lab.url + "/redirect-in", follow_redirects=2)
    assert response.status == 200
    assert response.url.endswith("/page2")


def test_path_scope_blocks_requests(vuln_lab):
    fetcher, _, _ = build_fetcher(vuln_lab.url, allowed_paths=["/reflect"])
    fetcher.get(vuln_lab.url + "/reflect?q=hello")
    with pytest.raises(ScopeViolation):
        fetcher.get(vuln_lab.url + "/search?id=1")


def test_denied_path_blocks_requests(vuln_lab):
    fetcher, _, _ = build_fetcher(vuln_lab.url, denied_paths=["/admin"])
    with pytest.raises(ScopeViolation):
        fetcher.get(vuln_lab.url + "/admin/")


def test_budget_is_enforced(vuln_lab):
    fetcher, _, _ = build_fetcher(vuln_lab.url, max_requests=1)
    fetcher.get(vuln_lab.url + "/")
    with pytest.raises(BudgetExceeded):
        fetcher.get(vuln_lab.url + "/page2")


def test_cancellation_blocks_requests(vuln_lab):
    fetcher, safety, _ = build_fetcher(vuln_lab.url)
    safety.cancel()
    with pytest.raises(ScanCancelled):
        fetcher.get(vuln_lab.url + "/")


def test_dns_is_revalidated_for_every_request(vuln_lab, monkeypatch):
    calls: list[str] = []
    original = http_client_module.resolve_target

    def counting(host, policy):
        calls.append(host)
        return original(host, policy)

    monkeypatch.setattr(http_client_module, "resolve_target", counting)
    fetcher, _, _ = build_fetcher(vuln_lab.url)
    fetcher.get(vuln_lab.url + "/")
    fetcher.get(vuln_lab.url + "/page2")
    assert calls == ["localhost", "localhost"]


def test_body_size_limit_truncates(vuln_lab):
    fetcher, _, _ = build_fetcher(vuln_lab.url)
    response = fetcher.get(vuln_lab.url + "/", max_bytes=40)
    assert response.truncated is True
    assert len(response.body) == 40


def test_tls_verification_stays_enabled():
    policy = ScopePolicy.from_dict({"allowed_hosts": ["example.com"]})
    fetcher = SafeFetcher(policy, SafetyController(policy))
    assert fetcher._ssl_context.verify_mode.name == "CERT_REQUIRED"
    assert fetcher._ssl_context.check_hostname is True
