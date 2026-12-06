"""Scope enforcement and URL normalization tests."""
from __future__ import annotations

import json

import pytest

from sentinel.scope import (
    ScopeError,
    ScopePolicy,
    ScopeViolation,
    assert_target,
    canonical_path,
    host_in_scope,
    load_scope_file,
    normalize_url,
    path_in_scope,
    redirect_verdict,
)


def policy(**overrides) -> ScopePolicy:
    payload = {
        "allowed_hosts": ["example.com", "*.apps.example.com"],
        "allowed_schemes": ["https", "http"],
        "allowed_ports": [80, 443],
        "allowed_paths": ["/"],
        "denied_paths": ["/admin"],
        "allowed_ip_ranges": [],
        "allow_private_networks": False,
    }
    payload.update(overrides)
    return ScopePolicy.from_dict(payload)


# -- normalization ---------------------------------------------------------
def test_normalize_adds_https_and_removes_fragment():
    assert normalize_url("example.com/path#frag") == "https://example.com/path"


def test_normalize_keeps_explicit_port():
    assert normalize_url("http://example.com:8080/app") == "http://example.com:8080/app"


def test_normalize_collapses_traversal_before_transmission():
    assert normalize_url("https://example.com/a/%2e%2e/b") == "https://example.com/b"
    assert normalize_url("https://example.com/./a//b") == "https://example.com/a/b"


def test_normalize_encodes_spaces_after_canonicalization():
    assert normalize_url("https://example.com/a b") == "https://example.com/a%20b"


def test_credentials_rejected():
    with pytest.raises(ScopeError):
        normalize_url("https://user:pass@example.com/")


def test_ip_literal_rejected():
    with pytest.raises(ScopeError):
        normalize_url("http://127.0.0.1/")


def test_non_http_scheme_rejected():
    with pytest.raises(ScopeError):
        normalize_url("ftp://example.com/")


def test_control_characters_rejected():
    with pytest.raises(ScopeError):
        normalize_url("https://example.com/\npath")


def test_backslash_path_rejected():
    with pytest.raises(ScopeError):
        normalize_url("https://example.com/a\\b")


def test_canonical_path_boundaries():
    assert canonical_path("") == "/"
    assert canonical_path("/a/../../etc") == "/etc"
    assert canonical_path("//a///b") == "/a/b"


# -- host matching ---------------------------------------------------------
def test_exact_host_allows_only_exact_name():
    assert host_in_scope("example.com", ["example.com"])
    assert not host_in_scope("www.example.com", ["example.com"])


def test_wildcard_allows_subdomains_but_not_apex():
    assert host_in_scope("api.apps.example.com", ["*.apps.example.com"])
    assert not host_in_scope("apps.example.com", ["*.apps.example.com"])
    assert not host_in_scope("evilapps.example.com", ["*.apps.example.com"])


def test_scope_does_not_allow_suffix_bypass():
    assert not host_in_scope("example.com.attacker.test", ["example.com"])
    assert not host_in_scope("example.com.evil", ["*.example.com"])


def test_wildcard_scope_is_supported_but_ip_hosts_are_not():
    allowed = policy(allowed_hosts=["*.example.com"])
    assert allowed.allowed_hosts == ("*.example.com",)
    with pytest.raises(ScopeError):
        ScopePolicy.from_dict({"allowed_hosts": ["10.0.0.1"]})
    with pytest.raises(ScopeError):
        ScopePolicy.from_dict({"allowed_hosts": ["*"]})


# -- paths -----------------------------------------------------------------
def test_denied_paths_win_over_allowed():
    allowed, denied = ["/"], ["/admin"]
    assert path_in_scope("/public", allowed, denied)
    assert not path_in_scope("/admin", allowed, denied)
    assert not path_in_scope("/admin/users", allowed, denied)


def test_path_prefix_requires_segment_boundary():
    assert not path_in_scope("/administrator", ["/admin"], [])
    assert path_in_scope("/admin/users", ["/admin"], [])


def test_denied_path_cannot_be_bypassed_with_encoding():
    assert not path_in_scope("/%61dmin/users", ["/"], ["/admin"])


# -- policy validation -----------------------------------------------------
@pytest.mark.parametrize("overrides", [
    {"allowed_schemes": ["gopher"]},
    {"allowed_ports": [0]},
    {"allowed_ports": [70000]},
    {"requests_per_second": 0.01},
    {"max_requests": 0},
    {"timeout_seconds": 0},
])
def test_invalid_policy_values_rejected(overrides):
    with pytest.raises(ScopeError):
        policy(**overrides)


def test_policy_requires_host():
    with pytest.raises(ScopeError):
        ScopePolicy.from_dict({"allowed_hosts": []})


# -- target validation -----------------------------------------------------
def test_assert_target_enforces_scheme_port_host_and_path():
    p = policy()
    target = assert_target("https://example.com/app", p)
    assert target.host == "example.com" and target.port == 443

    with pytest.raises(ScopeViolation):
        assert_target("https://example.com:8443/", p)
    with pytest.raises(ScopeViolation):
        assert_target("https://other.test/", p)
    with pytest.raises(ScopeViolation):
        assert_target("https://example.com/admin/users", p)


def test_assert_target_rejects_disallowed_scheme():
    p = policy(allowed_schemes=["https"])
    with pytest.raises(ScopeViolation):
        assert_target("http://example.com/", p)


# -- redirects -------------------------------------------------------------
def test_redirect_verdict_allows_in_scope():
    verdict = redirect_verdict("https://example.com/login", policy())
    assert verdict["allowed"] is True and verdict["host"] == "example.com"


@pytest.mark.parametrize("url", [
    "https://outside.invalid/",
    "https://example.com.attacker.test/",
    "https://example.com/admin",
    "http://example.com:8080/",
])
def test_redirect_verdict_blocks_out_of_scope(url):
    verdict = redirect_verdict(url, policy())
    assert verdict["allowed"] is False and verdict["reason"]


# -- scope file ------------------------------------------------------------
def test_load_scope_file_validates_and_adds_policy(tmp_path):
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({
        "program_name": "Lab",
        "allowed_hosts": ["example.com"],
        "policy_url": "https://example.com/policy",
    }))
    loaded = load_scope_file(path)
    assert loaded["program_name"] == "Lab"
    assert loaded["_policy"]["allowed_hosts"] == ["example.com"]
