"""Benchmark harness correctness + measured quality gates.

The integration tests run real assessments against the local labs and assert
the engineering targets. A failure here is a real quality regression, not a
flaky expectation — see docs/BENCHMARK_METHODOLOGY.md.
"""
from __future__ import annotations

import pytest

from tests.benchmark.run_benchmark import (
    TARGETS, aggregate, check_targets, evaluate_run, load_manifest, matches,
    run_site, violates,
)


def finding(module="injection", path="/x", status="confirmed", param="",
            tags=None, cve="", url=None):
    return {"module": module, "url": url or f"https://lab.invalid{path}",
            "status": status, "param": param, "tags": tags or [], "cve": cve,
            "title": f"{module} {path}"}


def item(id="T-1", module="injection", path="/x", state="confirmed", **kw):
    return {"id": id, "module": module, "path": path, "state": state, **kw}


# ------------------------------------------------------------------ matching
def test_match_requires_module_path_and_discriminators():
    f = finding(param="id", tags=["sqli-error"], cve="CVE-2020-11022")
    assert matches(f, item(param="id", tag="sqli-error", cve="CVE-2020-11022"))
    assert not matches(f, item(param="q"))
    assert not matches(f, item(tag="xss-reflect"))
    assert not matches(f, item(cve="CVE-2020-11023"))
    assert not matches(f, item(module="exposure"))
    assert not matches(f, item(path="/other"))


def test_root_path_normalization():
    assert matches(finding(url="https://lab.invalid"), item(path="/"))
    assert matches(finding(url="https://lab.invalid/"), item(path="/"))


def test_forbidden_rule_matching():
    rule = {"path": "/safe", "states": ["confirmed", "suspected"]}
    assert violates(finding(path="/safe", status="suspected"), rule)
    assert not violates(finding(path="/safe", status="rejected"), rule)
    assert not violates(finding(path="/other"), rule)
    tag_rule = {"path": "/static", "tag": "ssti", "states": ["confirmed"]}
    assert not violates(finding(path="/static", tags=["xss-reflect"]), tag_rule)
    assert violates(finding(path="/static", tags=["ssti"]), tag_rule)


# ------------------------------------------------------------------ metrics
def test_evaluate_run_counts_tp_fp_fn_and_state_mismatch():
    manifest = {"expected": [item("A"), item("B", path="/y"), item("C", path="/z")],
                "forbidden": []}
    findings = [
        finding(path="/x"),                                # TP for A
        finding(path="/y", status="suspected"),            # state mismatch for B
        finding(path="/extra", status="suspected"),        # FP
        finding(path="/info", status="informational"),     # not material
        finding(path="/rej", status="rejected"),           # not material
    ]
    run = evaluate_run(manifest, findings)
    assert run["tp"] == ["A"]
    assert sorted(run["fn"]) == ["B", "C"]
    assert run["state_mismatch"] == {"B": "suspected"}
    assert len(run["fp"]) == 1 and run["fp"][0]["url"].endswith("/extra")
    assert run["confirmed_total"] == 1 and run["confirmed_tp"] == 1


def test_aggregate_precision_recall_f1_and_reproducibility():
    manifest = {"expected": [item("A"), item("B", path="/y")], "forbidden": []}
    run1 = evaluate_run(manifest, [finding(path="/x"), finding(path="/y")])
    run2 = evaluate_run(manifest, [finding(path="/x")])  # B missing once
    agg = aggregate("vuln", manifest, [run1, run2])
    assert agg["per_module"]["injection"] == {
        "tp": 3, "fp": 0, "fn": 1, "precision": 1.0, "recall": 0.75,
        "f1": pytest.approx(2 * 1.0 * 0.75 / 1.75),
    }
    assert agg["reproducibility"] == 0.5
    assert agg["unstable_items"] == ["B"]
    assert agg["confirmed_precision"] == 1.0


def test_check_targets_reports_measured_pass_fail():
    manifest = {"expected": [item("A")], "forbidden": []}
    good = evaluate_run(manifest, [finding(path="/x")])
    results = {"vuln": aggregate("vuln", manifest, [good, good]),
               "clean": aggregate("clean", {"expected": [], "forbidden": []},
                                  [evaluate_run({"expected": [], "forbidden": []}, [])])}
    targets = check_targets(results)
    assert targets["all_passed"] is True
    assert targets["measured"]["confirmed_precision"] == 1.0
    assert targets["measured"]["clean_fp_rate_per_run"] == 0.0

    bad_fp = evaluate_run(manifest, [finding(path="/x"), finding(path="/bogus")])
    results["vuln"] = aggregate("vuln", manifest, [bad_fp])
    targets = check_targets(results)
    assert targets["passed"]["confirmed_precision"] is False
    assert targets["all_passed"] is False


def test_manifests_are_well_formed():
    for site in ("vuln", "clean", "holdout"):
        manifest = load_manifest(site)
        assert manifest["site"] == site
        ids = [i["id"] for i in manifest["expected"]]
        assert len(ids) == len(set(ids))
        for entry in manifest["expected"]:
            assert entry["state"] in {"confirmed", "suspected", "informational",
                                      "inconclusive", "unable_to_verify", "rejected"}


# ------------------------------------------------------------------ measured gates
@pytest.mark.parametrize("site", ["vuln", "clean", "holdout"])
def test_benchmark_targets_are_measured_and_met(site):
    result = run_site(site, runs=2)
    if site == "clean":
        assert result["material_fp_total"] / result["runs"] <= TARGETS["clean_fp_rate_per_run"]
        assert result["forbidden_violations"] == 0
        return
    assert result["forbidden_violations"] == 0, result["violation_details"]
    assert result["reproducibility"] >= TARGETS["reproducibility"], result["unstable_items"]
    assert result["confirmed_precision"] is not None
    assert result["confirmed_precision"] >= TARGETS["confirmed_precision"]
    for name, stats in result["per_module"].items():
        assert stats["fp"] == 0, f"false positives in {name}: {stats}"