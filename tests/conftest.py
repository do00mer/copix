"""Shared pytest fixtures: local labs and temporary stores."""
from __future__ import annotations

import pytest

from sentinel.store import Store
from tests.lab.server import LabServer


@pytest.fixture(scope="session")
def vuln_lab():
    server = LabServer("vuln").start()
    yield server
    server.stop()


@pytest.fixture(scope="session")
def clean_lab():
    server = LabServer("clean").start()
    yield server
    server.stop()


@pytest.fixture(scope="session")
def holdout_lab():
    server = LabServer("holdout").start()
    yield server
    server.stop()


@pytest.fixture(scope="session")
def soft404_lab():
    server = LabServer("soft404").start()
    yield server
    server.stop()


@pytest.fixture(autouse=True)
def fast_lab_dns(monkeypatch):
    """Skip dnspython record lookups (unrelated to the local lab and slow)."""
    monkeypatch.setattr(
        "sentinel.recon._dns_records",
        lambda host: {"NS": [], "MX": [], "TXT": [], "CAA": [], "A": [], "AAAA": []},
    )


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "sentinel-test.db")
