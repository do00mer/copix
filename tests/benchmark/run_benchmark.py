"""Permanent benchmark harness for Sentinel AI v3.

Measures detection/verification quality against ground-truth manifests:
  - per-module precision / recall / F1
  - confirmed precision (confirmed findings that are true positives)
  - clean-control false-positive rate (material findings per clean run)
  - reproducibility (expected items found with the expected state in EVERY run)
  - forbidden-rule violations (false-positive traps)

Targets are engineering goals, reported as measured pass/fail — never assumed.
Run standalone:  python -m tests.benchmark.run_benchmark --runs 3
"""
from __future__ import annotations

import argparse
import json
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
MANIFESTS = {"vuln": FIXTURES / "vulnerable" / "manifest.json",
             "clean": FIXTURES / "clean" / "manifest.json",
             "holdout": FIXTURES / "holdout" / "manifest.json"}

MATERIAL_STATES = {"confirmed", "suspected"}

TARGETS = {
    "confirmed_precision": 0.95,
    "clean_fp_rate_per_run": 0.02,
    "reproducibility": 0.95,
    "forbidden_violations": 0,
}


def load_manifest(site: str) -> dict:
    return json.loads(MANIFESTS[site].read_text(encoding="utf-8"))


def _path(url: str) -> str:
    return urlsplit(url).path or "/"


def matches(finding: dict, item: dict) -> bool:
    if finding["module"] != item["module"]:
        return False
    if _path(finding["url"]) != item["path"]:
        return False
    if "param" in item and finding.get("param") != item["param"]:
        return False
    if "tag" in item and item["tag"] not in finding.get("tags", []):
        return False
    if "cve" in item and finding.get("cve") != item["cve"]:
        return False
    return True


def violates(finding: dict, rule: dict) -> bool:
    if finding["status"] not in rule["states"]:
        return False
    if _path(finding["url"]) != rule["path"]:
        return False
    if "module" in rule and finding["module"] != rule["module"]:
        return False
    if "tag" in rule and rule["tag"] not in finding.get("tags", []):
        return False
    return True


def evaluate_run(manifest: dict, findings: list[dict]) -> dict:
    expected = manifest["expected"]
    matched: dict[str, dict] = {}
    state_mismatch: dict[str, str] = {}
    used: set[int] = set()
    for item in expected:
        candidates = [(i, f) for i, f in enumerate(findings)
                      if i not in used and matches(f, item)]
        correct = next(((i, f) for i, f in candidates
                        if f["status"] == item["state"]), None)
        if correct is not None:
            matched[item["id"]] = correct[1]
            used.add(correct[0])
        elif candidates:
            index, finding = candidates[0]
            state_mismatch[item["id"]] = finding["status"]
            used.add(index)  # a misclassified true finding is not a false positive
    fp = [f for i, f in enumerate(findings)
          if i not in used and f["status"] in MATERIAL_STATES]
    violations = [{"finding": f["title"], "url": f["url"], "status": f["status"],
                   "reason": rule["reason"]}
                  for rule in manifest.get("forbidden", [])
                  for f in findings if violates(f, rule)]
    return {
        "tp": sorted(matched),
        "fn": sorted(item["id"] for item in expected if item["id"] not in matched),
        "state_mismatch": state_mismatch,
        "fp": [{"module": f["module"], "title": f["title"], "url": f["url"],
                "status": f["status"]} for f in fp],
        "confirmed_total": sum(1 for f in findings if f["status"] == "confirmed"),
        "confirmed_tp": sum(1 for f in matched.values() if f["status"] == "confirmed"),
        "informational": sum(1 for f in findings if f["status"] == "informational"),
        "rejected": sum(1 for f in findings if f["status"] == "rejected"),
        "violations": violations,
        "finding_count": len(findings),
    }


def aggregate(site: str, manifest: dict, runs: list[dict]) -> dict:
    modules: dict[str, dict] = {}

    def module(name: str) -> dict:
        return modules.setdefault(name, {"tp": 0, "fp": 0, "fn": 0})

    for run in runs:
        for item_id in run["tp"]:
            item = next(i for i in manifest["expected"] if i["id"] == item_id)
            module(item["module"])["tp"] += 1
        for item_id in run["fn"]:
            item = next(i for i in manifest["expected"] if i["id"] == item_id)
            module(item["module"])["fn"] += 1
        for fp in run["fp"]:
            module(fp["module"])["fp"] += 1
    for stats in modules.values():
        tp, fp, fn = stats["tp"], stats["fp"], stats["fn"]
        stats["precision"] = tp / (tp + fp) if tp + fp else None
        stats["recall"] = tp / (tp + fn) if tp + fn else None
        p, r = stats["precision"], stats["recall"]
        stats["f1"] = (2 * p * r / (p + r)) if p and r else (0.0 if p == 0 or r == 0 else None)

    expected_ids = [item["id"] for item in manifest["expected"]]
    stable = [item_id for item_id in expected_ids
              if all(item_id in run["tp"] for run in runs)]
    confirmed_total = sum(run["confirmed_total"] for run in runs)
    confirmed_tp = sum(run["confirmed_tp"] for run in runs)
    return {
        "site": site,
        "runs": len(runs),
        "per_module": modules,
        "confirmed_precision": confirmed_tp / confirmed_total if confirmed_total else None,
        "material_fp_total": sum(len(run["fp"]) for run in runs),
        "reproducibility": len(stable) / len(expected_ids) if expected_ids else None,
        "unstable_items": sorted(set(expected_ids) - set(stable)),
        "forbidden_violations": sum(len(run["violations"]) for run in runs),
        "violation_details": [v for run in runs for v in run["violations"]],
        "per_run": runs,
    }


def run_site(site: str, runs: int, profile: str = "standard") -> dict:
    # Local lab only: skip real DNS record lookups, exactly like the pytest suite.
    import sentinel.recon as recon
    from sentinel.store import Store
    from tests.helpers import run_lab_assessment
    from tests.lab.server import LabServer

    recon._dns_records = lambda host: {"NS": [], "MX": [], "TXT": [],
                                       "CAA": [], "A": [], "AAAA": []}
    manifest = load_manifest(site)
    lab = LabServer(site).start()
    results = []
    try:
        for _ in range(runs):
            with tempfile.TemporaryDirectory() as tmp:
                store = Store(Path(tmp) / "benchmark.db")
                assessment_id = run_lab_assessment(store, lab.url, profile)
                record = store.get_assessment(assessment_id)
                if record["status"] != "completed":
                    raise RuntimeError(
                        f"Benchmark run did not complete: {record['status']} "
                        f"({record.get('error')})")
                results.append(evaluate_run(manifest, store.get_findings(assessment_id)))
    finally:
        lab.stop()
    return aggregate(site, manifest, results)


def check_targets(results: dict[str, dict]) -> dict:
    vulnerable = [r for s, r in results.items() if s != "clean"]
    confirmed_total = sum(run["confirmed_total"] for r in vulnerable for run in r["per_run"])
    confirmed_tp = sum(run["confirmed_tp"] for r in vulnerable for run in r["per_run"])
    precision = confirmed_tp / confirmed_total if confirmed_total else None
    clean = results.get("clean")
    clean_rate = (clean["material_fp_total"] / clean["runs"]) if clean else None
    reproducibility = min((r["reproducibility"] for r in vulnerable
                           if r["reproducibility"] is not None), default=None)
    violations = sum(r["forbidden_violations"] for r in results.values())
    measured = {
        "confirmed_precision": precision,
        "clean_fp_rate_per_run": clean_rate,
        "reproducibility": reproducibility,
        "forbidden_violations": violations,
    }
    checks = {
        "confirmed_precision": precision is not None and precision >= TARGETS["confirmed_precision"],
        "clean_fp_rate_per_run": clean_rate is not None and clean_rate <= TARGETS["clean_fp_rate_per_run"],
        "reproducibility": reproducibility is not None and reproducibility >= TARGETS["reproducibility"],
        "forbidden_violations": violations == 0,
    }
    return {"measured": measured, "targets": TARGETS, "passed": checks,
            "all_passed": all(checks.values())}


def format_report(results: dict[str, dict], targets: dict) -> str:
    lines = ["# Sentinel AI v3 - Benchmark results", ""]
    for site, data in results.items():
        lines.append(f"## Site: {site} ({data['runs']} runs)")
        lines.append("| module | TP | FP | FN | precision | recall | F1 |")
        lines.append("|---|---|---|---|---|---|---|")
        for name, stats in sorted(data["per_module"].items()):
            fmt = lambda v: "-" if v is None else f"{v:.3f}"  # noqa: E731
            lines.append(f"| {name} | {stats['tp']} | {stats['fp']} | {stats['fn']} | "
                         f"{fmt(stats['precision'])} | {fmt(stats['recall'])} | {fmt(stats['f1'])} |")
        lines.append(f"- confirmed precision: {data['confirmed_precision']}")
        lines.append(f"- reproducibility: {data['reproducibility']} "
                     f"(unstable: {data['unstable_items']})")
        lines.append(f"- material false positives: {data['material_fp_total']}")
        lines.append(f"- forbidden violations: {data['forbidden_violations']}")
        lines.append("")
    lines.append("## Targets (measured, not assumed)")
    for name, target in targets["targets"].items():
        value = targets["measured"][name]
        status = "PASS" if targets["passed"][name] else "FAIL"
        lines.append(f"- {name}: measured={value} target={target} -> {status}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--sites", nargs="+", default=["vuln", "clean", "holdout"],
                        choices=sorted(MANIFESTS))
    parser.add_argument("--profile", default="standard")
    parser.add_argument("--output", default=str(Path(__file__).parent / "results.json"))
    args = parser.parse_args()

    started = time.monotonic()
    results = {site: run_site(site, args.runs, args.profile) for site in args.sites}
    targets = check_targets(results)
    report = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "runs_per_site": args.runs, "profile": args.profile,
              "elapsed_seconds": round(time.monotonic() - started, 2),
              "sites": results, "targets": targets}
    Path(args.output).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(format_report(results, targets))
    print(f"\nFull results written to {args.output}")
    return 0 if targets["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())