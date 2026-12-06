"""False-positive analysis (v3).

For every verified candidate this stage enumerates plausible alternative
explanations and records which of them the collected evidence rules out.
It is an explanation layer, not a suppression layer:

- It NEVER changes a finding's state on its own.
- A single failed verification never suppresses a candidate (the verification
  engine maps that to INCONCLUSIVE, not REJECTED).
- Only a `contradicted` verdict from independent verification rejects a
  candidate, and that decision is made in the verification engine with
  evidence references.
"""
from __future__ import annotations

from .context import ScanContext
from .models import Finding


def analyze(ctx: ScanContext, finding: Finding, verdict: str) -> dict:
    tags = set(finding.tags)
    confirmed = verdict == "confirmed"
    contradicted = verdict == "contradicted"
    alternatives: list[dict] = []

    def add(explanation: str, ruled_out: bool) -> None:
        alternatives.append({"explanation": explanation, "ruled_out": ruled_out})

    if "xss-reflect" in tags:
        add("Reflection lands in an inert or HTML-encoded context, not an executable one",
            confirmed or contradicted)
        add("A Content-Security-Policy or browser mitigation may still block script execution",
            False)  # never ruled out without a browser; exploitability stays potential
    if "sqli-error" in tags:
        add("A generic error handler or input filter reacts to quote characters",
            confirmed or contradicted)
        add("The error signature is static page content or part of the reflected input",
            confirmed or contradicted)
    if "ssti" in tags:
        add("The matched number is static content or computed client-side",
            confirmed or contradicted)
        add("Input is reflected verbatim without server-side template evaluation",
            confirmed or contradicted)
    if "cors-reflect" in tags:
        add("The origin is matched against an allowlist rather than reflected arbitrarily",
            confirmed or contradicted)
        add("The endpoint serves only public data, so cross-origin reads expose nothing private",
            False)  # not demonstrated either way; no credentials are ever sent
    if "cve-match" in tags or "version-match" in tags:
        add("The fingerprinted version is spoofable or belongs to an unrelated asset", False)
        add("The vendor backported the fix without changing the visible version", False)
    if finding.module == "exposure":
        add("A custom error page returns HTTP 200 with lookalike content", confirmed)
    if finding.module in ("tls", "listing") or "api-docs" in tags:
        add("The observation is specific to the sampled endpoint or handshake", False)

    remaining = [a["explanation"] for a in alternatives if not a["ruled_out"]]
    if contradicted:
        note = ("Candidate invalidated by independent verification; the original "
                "observation is preserved in evidence for audit.")
    elif confirmed:
        note = ("Confirmation criteria addressed the listed alternatives; open items "
                "limit exploitability, not the existence of the weakness.")
    elif verdict == "not_confirmed":
        note = ("Behavior reproduced but confirmation criteria were unmet; alternative "
                "explanations remain plausible and the candidate stays suspected.")
    elif verdict in ("not_reproduced", "inconclusive"):
        note = ("Verification was unstable or did not reproduce; the candidate is "
                "preserved for review, not suppressed.")
    elif verdict == "blocked":
        note = "Verification could not run; no conclusion about false positives is possible."
    else:
        note = ("No safe dynamic verification exists; alternative explanations must be "
                "reviewed manually against the advisory or configuration.")
    return {"alternatives": alternatives, "remaining": remaining,
            "verdict": verdict, "note": note}


def run(ctx: ScanContext, findings: list[Finding]) -> list[dict]:
    """Analyze findings that already carry a verification verdict."""
    results = []
    for finding in findings:
        entry = next((e for e in reversed(finding.verification_history)
                      if e.get("stage") == "verification"), None)
        if entry is None:
            continue
        info = analyze(ctx, finding, entry["result"])
        results.append({"finding": finding.fingerprint, **info})
    return results


__all__ = ["analyze", "run"]