"""Rescan comparison: track findings across two assessments of the same host.

Matching is by finding fingerprint (module|title|path+query keys|param). Buckets:
  new, persistent, severity_changed, confidence_changed, resolved_verified,
  not_observed.

RESOLVED is a verification claim, not a disappearance claim: the new assessment
must have re-tested the affected endpoint with active probes and produced no
material finding of the same category there. Mere disappearance is
``not_observed`` (coverage-limited) and is never presented as proof of a fix.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from .models import SEVERITY_ORDER
from .store import Store

MATERIAL_STATES = {"confirmed", "suspected", "inconclusive", "unable_to_verify"}

BUCKETS = ("new", "persistent", "severity_changed", "confidence_changed",
           "resolved_verified", "not_observed")

STATEMENT = (
    "resolved_verified means the new assessment actively re-tested the affected "
    "endpoint and the category's negative criteria held. not_observed means the "
    "finding was absent but coverage does not prove a fix. Disappearance alone is "
    "never treated as proof of remediation."
)


def _path(url: str) -> str:
    return urlsplit(url or "").path or "/"


def _covered_paths(surface: dict) -> set[str]:
    """Paths re-tested in the new run, from the persisted surface graph."""
    paths: set[str] = set()
    for node in surface.get("nodes", []) or []:
        if node.get("kind") in ("page", "parameter", "endpoint", "form") and node.get("url"):
            paths.add(_path(node["url"]))
    return paths


def _active_probes(record: dict) -> bool:
    profile = ((record.get("summary") or {}).get("coverage") or {}).get("profile") \
        or record.get("profile")
    return profile in ("standard", "deep")


def _item(finding: dict, bucket: str, explanation: str,
          new_finding: dict | None = None, reason: str = "", **params) -> dict:
    item = {
        "finding_id": finding.get("id", ""),
        "title": finding.get("title", ""),
        "category": finding.get("category", ""),
        "url": finding.get("url", ""),
        "severity": finding.get("severity", "info"),
        "confidence": finding.get("confidence", "low"),
        "status": finding.get("status", ""),
        "bucket": bucket,
        "explanation": explanation,
        "reason": reason or bucket,
        "params": params,
    }
    if new_finding is not None:
        item["new_finding_id"] = new_finding.get("id", "")
        item["new_severity"] = new_finding.get("severity", "info")
        item["new_confidence"] = new_finding.get("confidence", "low")
        item["new_status"] = new_finding.get("status", "")
    return item


def compare(store: Store, base_id: str, new_id: str) -> dict:
    base = store.get_assessment(base_id)
    new = store.get_assessment(new_id)
    if base is None or new is None:
        raise KeyError("assessment not found")
    if base.get("host") != new.get("host"):
        raise ValueError("assessments target different hosts; comparison requires the same host")

    old_findings = [f for f in store.get_findings(base_id) if f.get("status") != "rejected"]
    new_findings = [f for f in store.get_findings(new_id) if f.get("status") != "rejected"]
    new_by_fp = {f["fingerprint"]: f for f in new_findings if f.get("fingerprint")}
    old_fps = {f.get("fingerprint") for f in old_findings}

    surface = store.get_surface(new_id)
    covered = _covered_paths(surface)
    active = _active_probes(new)
    new_material_at: dict[tuple[str, str], list[dict]] = {}
    for finding in new_findings:
        if finding.get("status") in MATERIAL_STATES:
            key = (_path(finding.get("url", "")), finding.get("category", ""))
            new_material_at.setdefault(key, []).append(finding)

    items: list[dict] = []
    for old in old_findings:
        fp = old.get("fingerprint")
        match = new_by_fp.get(fp) if fp else None
        if match is not None:
            if match.get("severity") != old.get("severity"):
                items.append(_item(
                    old, "severity_changed",
                    f"Same finding re-detected; severity moved {old.get('severity')} -> {match.get('severity')}.",
                    match, reason="severity_changed",
                    **{"from": old.get("severity"), "to": match.get("severity")}))
            elif match.get("confidence") != old.get("confidence"):
                items.append(_item(
                    old, "confidence_changed",
                    f"Same finding re-detected; confidence moved {old.get('confidence')} -> {match.get('confidence')}.",
                    match, reason="confidence_changed",
                    **{"from": old.get("confidence"), "to": match.get("confidence")}))
            else:
                items.append(_item(old, "persistent",
                                   "Same finding re-detected with unchanged severity and confidence.",
                                   match, reason="persistent"))
            continue

        if old.get("status") not in MATERIAL_STATES:
            # Informational observations are not remediation claims; absence is
            # recorded without any resolution semantics.
            items.append(_item(old, "not_observed",
                               "Informational observation not present in the new run; no fix claim is made.",
                               reason="info_absent"))
            continue

        path = _path(old.get("url", ""))
        related = new_material_at.get((path, old.get("category", "")), [])
        if related:
            items.append(_item(
                old, "not_observed",
                "This exact finding was not re-detected, but a material finding of the same "
                f"category is still present at {path} ({related[0].get('id')}); the issue is not resolved.",
                related[0], reason="related_material",
                path=path, related_id=related[0].get("id", "")))
        elif not active:
            items.append(_item(old, "not_observed",
                               "The new assessment used a passive profile (no active probes); "
                               "absence cannot verify a fix.",
                               reason="passive_profile"))
        elif path not in covered:
            items.append(_item(old, "not_observed",
                               f"The new assessment did not re-test {path} (outside crawled coverage); "
                               "absence cannot verify a fix.",
                               reason="uncovered_path", path=path))
        else:
            items.append(_item(
                old, "resolved_verified",
                f"The new assessment actively re-tested {path} and no material finding of category "
                f"'{old.get('category')}' remains there; the negative verification criteria held.",
                reason="resolved_verified", path=path, category=old.get("category", "")))

    for finding in new_findings:
        if finding.get("fingerprint") not in old_fps:
            items.append(_item(finding, "new",
                               "Not present in the baseline assessment (new finding or newly covered surface).",
                               finding, reason="new"))

    order = {bucket: index for index, bucket in enumerate(BUCKETS)}
    items.sort(key=lambda item: (order.get(item["bucket"], 9),
                                 SEVERITY_ORDER.get(item["severity"], 9),
                                 item["finding_id"]))
    counts = {bucket: 0 for bucket in BUCKETS}
    for item in items:
        counts[item["bucket"]] += 1

    return {
        "base_id": base_id,
        "new_id": new_id,
        "host": base.get("host"),
        "base_created_at": base.get("created_at"),
        "new_created_at": new.get("created_at"),
        "new_profile": new.get("profile"),
        "new_active_probes": active,
        "counts": counts,
        "items": items,
        "statement": STATEMENT,
    }