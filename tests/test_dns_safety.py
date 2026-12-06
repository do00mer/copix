"""DNS resolution safety: private networks, allowlists and rebinding-style answers."""
from __future__ import annotations

import socket

import pytest

from sentinel import scope as scope_module
from sentinel.scope import ScopePolicy, ScopeViolation, UnsafeTarget, resolve_target


def policy(**overrides) -> ScopePolicy:
    payload = {
        "allowed_hosts": ["example.com"],
        "allowed_schemes": ["https"],
        "allowed_ports": [443],
        "allowed_ip_ranges": [],
        "allow_private_networks": False,
    }
    payload.update(overrides)
    return ScopePolicy.from_dict(payload)


def fake_resolver(monkeypatch, addresses, record=None):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        if record is not None:
            record.append((host, port))
        rows = []
        for address in addresses:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            rows.append((family, socket.SOCK_STREAM, 6, "", (address, 0, 0, 0)
                         if family == socket.AF_INET6 else (address, 0)))
        return rows

    monkeypatch.setattr(scope_module.socket, "getaddrinfo", fake_getaddrinfo)


def test_public_address_allowed(monkeypatch):
    fake_resolver(monkeypatch, ["93.184.216.34"])
    assert resolve_target("example.com", policy()) == ["93.184.216.34"]


def test_private_address_blocked_by_default(monkeypatch):
    fake_resolver(monkeypatch, ["10.0.0.5"])
    with pytest.raises(UnsafeTarget) as exc:
        resolve_target("example.com", policy())
    assert "private" in str(exc.value).lower()


def test_loopback_blocked_by_default(monkeypatch):
    fake_resolver(monkeypatch, ["127.0.0.1"])
    with pytest.raises(UnsafeTarget):
        resolve_target("example.com", policy())


def test_local_lab_mode_permits_private(monkeypatch):
    fake_resolver(monkeypatch, ["127.0.0.1"])
    assert resolve_target("example.com", policy(allow_private_networks=True)) == ["127.0.0.1"]


def test_every_resolved_address_must_be_authorized(monkeypatch):
    # A rebinding-style answer that mixes a public and a private address must fail.
    fake_resolver(monkeypatch, ["93.184.216.34", "192.168.1.10"])
    with pytest.raises(UnsafeTarget):
        resolve_target("example.com", policy())


def test_allowed_ip_ranges_are_enforced(monkeypatch):
    fake_resolver(monkeypatch, ["93.184.216.34"])
    with pytest.raises(UnsafeTarget) as exc:
        resolve_target("example.com", policy(allowed_ip_ranges=["10.0.0.0/8"]))
    assert "allowed_ip_ranges" in str(exc.value)

    assert resolve_target(
        "example.com", policy(allowed_ip_ranges=["93.184.216.0/24"],
                              allow_private_networks=True)
    ) == ["93.184.216.34"]


@pytest.mark.parametrize("address", ["224.0.0.1", "169.254.169.254", "0.0.0.0"])
def test_multicast_link_local_and_unspecified_blocked(monkeypatch, address):
    fake_resolver(monkeypatch, [address])
    with pytest.raises(UnsafeTarget):
        resolve_target("example.com", policy(allow_private_networks=True))


def test_out_of_scope_host_never_resolves(monkeypatch):
    record: list[tuple] = []
    fake_resolver(monkeypatch, ["93.184.216.34"], record)
    with pytest.raises(ScopeViolation):
        resolve_target("attacker.test", policy())
    assert record == []


def test_dns_failure_is_reported(monkeypatch):
    def failing(host, port, *args, **kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(scope_module.socket, "getaddrinfo", failing)
    with pytest.raises(UnsafeTarget):
        resolve_target("example.com", policy())


def test_resolution_happens_on_every_request(monkeypatch):
    calls: list[tuple] = []
    fake_resolver(monkeypatch, ["93.184.216.34"], calls)
    p = policy()
    resolve_target("example.com", p)
    resolve_target("example.com", p)
    assert len(calls) == 2
