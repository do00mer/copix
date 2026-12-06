"""Independent verification pipeline orchestrator (v3 stages 3-6).

For every candidate (suspected) finding:
  context analysis -> independent strategy -> state transition.

Transition rules (documented in docs/VERIFICATION_ENGINE.md):
  confirmed               -> CONFIRMED      (category criteria met, reproduced)
  contradicted            -> REJECTED       (evidence invalidates the candidate)
  downgrade_informational -> INFORMATIONAL  (real observation, not a vulnerability)
  inconclusive            -> INCONCLUSIVE   (mixed/unstable signals)
  not_reproduced          -> INCONCLUSIVE   (one failure never auto-suppresses)
  blocked                 -> UNABLE_TO_VERIFY (safety/budget/network prevented testing)
  not_confirmed           -> stays SUSPECTED (reproduced but criteria unmet)
  not_applicable          -> stays SUSPECTED (no safe dynamic test exists)

The orchestrator never upgrades a finding to CONFIRMED on its own; only a
strategy verdict backed by recorded evidence can do that. Original detection
evidence is never modified — verification appends observations and derived items.
"""
from __future__ import annotations

from .. import confidence, false_positive
from ..context import ScanContext
from ..evidence import add_derived, observation_ids
from ..models import Finding
from .context import analyze
from .retest import SafeRetester
from .strategies import VerificationResult, pick_strategy

EXPLOITABILITY_ON_CONFIRM = {
    "xss-context-parse": "potential",
    "sqli-comparison": "potential",
    "ssti-evaluation": "potential",
    "cors-second-origin": "potential",
    "exposure-recheck": "demonstrated_read_only",
    "tls-rehandshake": "configuration_weakness",
    "listing-recheck": "configuration_weakness",
    "api-docs-recheck": "configuration_weakness",
}


def _apply(finding: Finding, result: VerificationResult, rt: SafeRetester) -> str:
    verdict = result.verdict
    if verdict == "confirmed":
        finding.status = "confirmed"
        finding.confidence = "high"
        finding.exploitability = EXPLOITABILITY_ON_CONFIRM.get(
            result.method, finding.exploitability)
        finding.state_reason = result.explanation
    elif verdict == "contradicted":
        finding.status = "rejected"
        finding.confidence = "high"
        finding.state_reason = result.explanation
    elif verdict == "downgrade_informational":
        finding.status = "informational"
        finding.confidence = "medium"
        finding.state_reason = result.explanation
    elif verdict == "inconclusive":
        finding.status = "inconclusive"
        finding.confidence = "medium"
        finding.state_reason = result.explanation
    elif verdict == "not_reproduced":
        finding.status = "inconclusive"
        finding.confidence = "low"
        finding.state_reason = (
            result.explanation + " A single failed reproduction does not prove "
            "absence; the candidate is preserved for review or a later re-test."
        )
    elif verdict == "blocked":
        finding.status = "unable_to_verify"
        finding.confidence = "low"
        finding.state_reason = result.explanation
        finding.coverage_note = rt.block_reason or "Verification could not run."
    elif verdict == "not_confirmed":
        finding.confidence = "medium"
        finding.state_reason = result.explanation
    else:  # not_applicable
        finding.state_reason = result.explanation
        if not finding.coverage_note:
            finding.coverage_note = "No safe dynamic verification exists for this indicator."
    finding.validated_by = result.explanation
    return finding.status


def _fp_analysis(ctx: ScanContext, finding: Finding, verdict: str,
                 refs: list[str]) -> None:
    info = false_positive.analyze(ctx, finding, verdict)
    add_derived(finding, info["note"], stage="fp_analysis", module="verification",
                refs=refs, details=info)
    finding.record_verification("false_positive", "alternative-explanations",
                                "completed", info["note"])


def run(ctx: ScanContext, findings: list[Finding]) -> tuple[list[Finding], list[dict]]:
    outcomes: list[dict] = []
    for finding in findings:
        if finding.status == "informational":
            if not finding.coverage_note:
                finding.coverage_note = "Observation of sampled responses only."
            continue
        if finding.status != "suspected":
            continue

        ctx.check_cancel()
        rt = SafeRetester(ctx)

        context_info = analyze(ctx, finding)
        detection_refs = observation_ids(finding)
        context_summary = "Context analysis: " + (
            "; ".join(context_info["notes"]) if context_info["notes"]
            else "no environmental inconsistencies noted")
        context_ref = add_derived(finding, context_summary, stage="context",
                                  module="verification", refs=detection_refs,
                                  details=context_info)
        finding.record_verification(
            "context", "environment-analysis", "completed", context_summary,
            evidence_refs=[context_ref])

        strategy = pick_strategy(finding)
        if strategy is None:
            finding.state_reason = (
                "No independent verification strategy is defined for this category; "
                "the candidate is preserved as suspected rather than discarded."
            )
            finding.record_verification("verification", "none", "not_applicable",
                                        finding.state_reason)
            _fp_analysis(ctx, finding, "not_applicable", detection_refs)
            outcomes.append({"finding": finding.fingerprint, "result": finding.status,
                             "verdict": "not_applicable", "method": "none",
                             "reason": finding.state_reason, "requests": 0})
            continue

        result = strategy(ctx, finding, rt)
        final_status = _apply(finding, result, rt)
        finding.record_verification(
            "verification", result.method, result.verdict, result.explanation,
            evidence_refs=result.evidence_refs)
        add_derived(
            finding,
            f"Verification verdict '{result.verdict}' -> state '{final_status}': "
            + result.explanation,
            stage="verification", module="verification",
            refs=result.evidence_refs or detection_refs,
            details={"verdict": result.verdict, "method": result.method,
                     "independent": result.independent, "reproduced": result.reproduced,
                     "retest": rt.stats()},
        )
        _fp_analysis(ctx, finding, result.verdict,
                     result.evidence_refs or detection_refs)
        outcomes.append({
            "finding": finding.fingerprint, "result": final_status,
            "verdict": result.verdict, "method": result.method,
            "reason": result.explanation, "requests": rt.used,
        })

    confidence.run(ctx, findings)
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.status] = counts.get(finding.status, 0) + 1
    ctx.log(
        "Verification finished: " + ", ".join(
            f"{count} {state}" for state, count in sorted(counts.items())),
        "info",
    )
    return findings, outcomes


__all__ = ["run", "SafeRetester", "VerificationResult"]