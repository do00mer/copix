"""Version-to-CVE matching against a curated offline intelligence subset.

Sources are NVD, CISA KEV and the GitHub Advisory Database (schema 2). A version
match is an *indicator*, never proof of exploitability. We only match components
whose version was observed with a reliable evidence trail (generator meta,
script version string, public asset path), and we record how reliable that
version observation is.
"""
from __future__ import annotations

import json
import re
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from . import config

INTEL_FILE = Path(__file__).resolve().parent / "intel" / "cve_db.json"

SEVERITY_FROM_CVSS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"))

# Rationale: curated entries are reviewed manually; after half a year the
# affected ranges and KEV flags are likely to lag published advisories, so the
# product must surface the age instead of implying the data is current.
STALE_AFTER_DAYS = 180


def severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "info"
    for threshold, label in SEVERITY_FROM_CVSS:
        if score >= threshold:
            return label
    return "info"


@lru_cache(maxsize=1)
def load_intel() -> dict:
    try:
        return json.loads(INTEL_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"entries": []}


def version_tuple(version: str) -> tuple[int, ...] | None:
    if not version:
        return None
    cleaned = re.sub(r"[^0-9.]", "", str(version).strip())
    if not cleaned:
        return None
    parts = [int(part) for part in cleaned.split(".") if part.isdigit()][:4]
    return tuple(parts) if parts else None


def cmp_version(left: str, right: str) -> int | None:
    a, b = version_tuple(left), version_tuple(right)
    if a is None or b is None:
        return None
    width = max(len(a), len(b))
    a += (0,) * (width - len(a))
    b += (0,) * (width - len(b))
    return (a > b) - (a < b)


def _range_matches(version: str, bounds: dict) -> bool:
    lower = bounds.get("gte")
    upper_lt = bounds.get("lt")
    upper_lte = bounds.get("lte")
    if lower:
        result = cmp_version(version, lower)
        if result is None or result < 0:
            return False
    if upper_lt:
        result = cmp_version(version, upper_lt)
        if result is None or result >= 0:
            return False
    if upper_lte:
        result = cmp_version(version, upper_lte)
        if result is None or result > 0:
            return False
    return True


def matches_for(product: str, version: str) -> list[dict]:
    """Return intel entries whose affected ranges include the observed version."""
    if not product or not version:
        return []
    found = []
    for entry in load_intel().get("entries", []):
        if entry.get("product", "").lower() != product.lower():
            continue
        if any(_range_matches(version, bounds) for bounds in entry.get("affected", [])):
            found.append(entry)
    return found


def intel_summary(entry: dict) -> dict:
    return {
        "cve": entry.get("cve", ""),
        "cvss": entry.get("cvss"),
        "cvss_vector": entry.get("cvss_vector", ""),
        "published": entry.get("published", ""),
        "source": entry.get("source", ""),
        "summary": entry.get("summary", ""),
        "fixed": entry.get("fixed", ""),
        "url": entry.get("url", ""),
        "name": entry.get("name", entry.get("product", "")),
        "kev": bool(entry.get("kev", False)),
        "ghsa": entry.get("ghsa", ""),
        "references": entry.get("references", []),
    }


def intel_status() -> dict:
    """Age and composition of the offline intelligence database."""
    data = load_intel()
    updated = str(data.get("updated", ""))
    age_days = None
    try:
        published = date.fromisoformat(updated)
        age_days = (datetime.now(timezone.utc).date() - published).days
    except ValueError:
        pass
    policy_days = int(data.get("staleness_policy_days", STALE_AFTER_DAYS))
    entries = data.get("entries", [])
    return {
        "updated": updated,
        "age_days": age_days,
        "stale": age_days is None or age_days > policy_days,
        "staleness_policy_days": policy_days,
        "entry_count": len(entries),
        "kev_count": sum(1 for entry in entries if entry.get("kev")),
        "sources": sorted(data.get("sources", {})),
    }


def version_reliability(evidence_text: str) -> str:
    """How much the version observation can be trusted.

    - ``ver=`` asset query strings are frequently cache-busting parameters and
      may not equal the deployed component version -> low.
    - Generator meta tags are emitted by the CMS itself -> high.
    - Version embedded in an asset filename -> medium (can be renamed).
    """
    lowered = (evidence_text or "").lower()
    if "ver=" in lowered:
        return "low"
    if "generator" in lowered:
        return "high"
    return "medium"


def nvd_lookup(cve_id: str, store=None) -> dict | None:
    """Optional live NVD lookup. Disabled unless SENTINEL_NVD_ONLINE=true.

    Only CVE metadata is fetched; the assessment target is never contacted.
    """
    cve_id = cve_id.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve_id):
        return None
    cache_key = f"nvd:{cve_id}"
    if store:
        cached = store.cache_get(cache_key)
        if cached:
            return cached[1]
    if not config.NVD_ONLINE:
        for entry in load_intel().get("entries", []):
            if entry.get("cve") == cve_id:
                return intel_summary(entry)
        return None

    import urllib.request

    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={quote(cve_id)}"
    headers = {"Accept": "application/json", "User-Agent": config.DEFAULT_USER_AGENT}
    if config.NVD_API_KEY:
        headers["apiKey"] = config.NVD_API_KEY
    try:
        request = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(request, timeout=15) as response:
            payload = json.loads(response.read(2_000_000).decode("utf-8", errors="replace"))
    except Exception:
        return None
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return None
    cve = vulns[0].get("cve", {})
    metrics = cve.get("metrics", {})
    score = None
    vector = ""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            data = metrics[key][0].get("cvssData", {})
            score = data.get("baseScore")
            vector = data.get("vectorString", "")
            break
    result = {
        "cve": cve_id,
        "cvss": score,
        "cvss_vector": vector,
        "published": (cve.get("published") or "")[:10],
        "source": "NVD",
        "summary": next(
            (desc.get("value", "") for desc in cve.get("descriptions", [])
             if desc.get("lang") == "en"), ""
        ),
        "fixed": "",
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        "name": cve_id,
    }
    if store:
        store.cache_set(cache_key, result)
    return result
