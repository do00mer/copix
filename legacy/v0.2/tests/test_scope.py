import json
import pytest
from sentinel.scope import normalize_url, assert_in_scope, load_scope

def test_normalize_adds_https_and_removes_fragment():
    assert normalize_url("example.com/path#frag") == "https://example.com/path"

def test_exact_scope_allows_host():
    assert assert_in_scope("https://sub.example.com/", {"sub.example.com"}) == "sub.example.com"

def test_scope_does_not_allow_suffix_bypass():
    with pytest.raises(PermissionError):
        assert_in_scope("https://example.com.attacker.test/", {"example.com"})

def test_credentials_rejected():
    with pytest.raises(ValueError):
        normalize_url("https://user:pass@example.com/")

def test_wildcard_scope_rejected(tmp_path):
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({"allowed_hosts": ["*.example.com"]}))
    with pytest.raises(ValueError):
        load_scope(path)
