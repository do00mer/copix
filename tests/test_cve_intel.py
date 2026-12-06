"""Curated CVE intelligence: version comparison and version-range matching."""
from __future__ import annotations

import re
from datetime import date

import pytest

from sentinel import cve_intel
from sentinel.cve_intel import (
    cmp_version,
    intel_status,
    intel_summary,
    load_intel,
    matches_for,
    nvd_lookup,
    severity_from_cvss,
    version_reliability,
    version_tuple,
)


@pytest.mark.parametrize("left,right,expected", [
    ("1.2.3", "1.2.3", 0),
    ("1.2", "1.2.0", 0),
    ("1.10", "1.9", 1),
    ("3.4.1", "3.5.0", -1),
    ("not-a-version", "1.0", None),
])
def test_cmp_version(left, right, expected):
    assert cmp_version(left, right) == expected


def test_version_tuple_extracts_numbers():
    assert version_tuple("jQuery v1.12.4") == (1, 12, 4)
    assert version_tuple("") is None


@pytest.mark.parametrize("product,version,expected", [
    ("jquery", "3.4.1", {"CVE-2020-11022", "CVE-2020-11023"}),
    ("jquery", "3.5.0", set()),
    ("jquery", "3.4.0", {"CVE-2020-11022", "CVE-2020-11023"}),
    ("jquery", "1.12.4", {"CVE-2020-11022", "CVE-2020-11023",
                          "CVE-2019-11358", "CVE-2015-9251"}),
    ("wordpress-core", "5.7", {"CVE-2022-21661"}),
    ("wordpress-core", "6.4", set()),
    ("contact-form-7", "5.2", {"CVE-2020-35489"}),
    ("contact-form-7", "5.3.2", set()),
    ("drupal-core", "7.57", {"CVE-2018-7600"}),
    ("drupal-core", "8.5.10", {"CVE-2019-6340"}),
    ("drupal-core", "8.5.11", set()),
    ("drupal-core", "8.6.9", {"CVE-2019-6340"}),
    ("drupal-core", "9.0", set()),
    ("joomla-core", "4.2.7", {"CVE-2023-23752"}),
    ("joomla-core", "4.2.8", set()),
    ("jquery-ui", "1.12.1", {"CVE-2022-31160", "CVE-2021-41184"}),
    ("unknown-product", "1.0", set()),
])
def test_matches_for_version_ranges(product, version, expected):
    assert {entry["cve"] for entry in matches_for(product, version)} == expected


def test_severity_from_cvss_thresholds():
    assert severity_from_cvss(9.8) == "critical"
    assert severity_from_cvss(7.5) == "high"
    assert severity_from_cvss(6.1) == "medium"
    assert severity_from_cvss(3.1) == "low"
    assert severity_from_cvss(None) == "info"


def test_intel_summary_shape():
    entry = matches_for("wordpress-core", "5.7")[0]
    summary = intel_summary(entry)
    assert summary["cve"] == "CVE-2022-21661"
    assert summary["fixed"] == "5.8.3"
    assert summary["url"].startswith("https://nvd.nist.gov/")


def test_offline_nvd_lookup_only_returns_known_entries(monkeypatch):
    from sentinel import config

    monkeypatch.setattr(config, "NVD_ONLINE", False)
    result = nvd_lookup("CVE-2020-35489")
    assert result and result["cve"] == "CVE-2020-35489"
    assert nvd_lookup("CVE-1999-0001") is None
    assert nvd_lookup("not-a-cve") is None


# -- Phase 8: multi-source database, KEV flags, staleness, reliability ---------
def test_database_is_well_formed_and_traceable():
    data = load_intel()
    assert data["schema"] == 2
    date.fromisoformat(data["updated"])
    sources = data["sources"]
    assert {"NVD", "CISA KEV", "GHSA"} <= set(sources)
    seen = set()
    for entry in data["entries"]:
        assert re.fullmatch(r"CVE-\d{4}-\d{4,7}", entry["cve"]), entry
        date.fromisoformat(entry["published"])
        assert entry["affected"], entry["cve"]
        assert isinstance(entry["kev"], bool)
        assert entry["url"].startswith("https://")
        assert entry["references"], entry["cve"]
        for reference in entry["references"]:
            assert reference["source"] in sources
            assert reference["url"].startswith("https://")
        key = (entry["product"], entry["cve"])
        assert key not in seen, f"duplicate entry {key}"
        seen.add(key)


def test_kev_flags_only_on_known_exploited_entries():
    drupal = matches_for("drupal-core", "7.57")[0]
    joomla = matches_for("joomla-core", "3.4.5")[0]
    assert drupal["kev"] is True
    assert joomla["kev"] is True
    assert any(ref["source"] == "CISA KEV" for ref in drupal["references"])
    for entry in matches_for("jquery", "1.12.4"):
        assert entry["kev"] is False


def test_intel_summary_carries_kev_ghsa_references():
    entry = matches_for("jquery", "1.12.4")
    summary = next(intel_summary(e) for e in entry if e["cve"] == "CVE-2020-11022")
    assert summary["kev"] is False
    assert summary["ghsa"] == "GHSA-gxr4-xjj5-5px2"
    assert any(ref["source"] == "GHSA" for ref in summary["references"])


def test_intel_status_fresh_and_stale(monkeypatch):
    status = intel_status()
    assert status["stale"] is False
    assert status["entry_count"] == len(load_intel()["entries"])
    assert status["kev_count"] >= 2
    assert {"NVD", "CISA KEV", "GHSA"} <= set(status["sources"])

    monkeypatch.setattr(cve_intel, "load_intel",
                        lambda: {"updated": "2020-01-01", "entries": []})
    assert intel_status()["stale"] is True
    monkeypatch.setattr(cve_intel, "load_intel", lambda: {"entries": []})
    assert intel_status()["stale"] is True  # unknown date must not imply freshness


@pytest.mark.parametrize("evidence,expected", [
    ("/wp-content/plugins/x/styles.css?ver=5.2", "low"),
    ("Generator meta / asset version", "high"),
    ("script path jquery-1.12.4.min.js", "medium"),
    ("", "medium"),
])
def test_version_reliability_classification(evidence, expected):
    assert version_reliability(evidence) == expected
