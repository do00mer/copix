"""Independent verification strategies per vulnerability category.

Independence means different logic and/or a different stimulus than the original
detector — never a replay. Every strategy documents what confirms, what is
insufficient, what is inconclusive and what invalidates a candidate. All stimuli
are harmless GET markers/comparisons inside the authorized scope.
"""
from __future__ import annotations

import random
import re
import string
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from ..context import ScanContext
from ..detection.base import is_html, snippet_around
from ..detection.injection import _with_param
from ..evidence import add_observation, first_observation
from ..models import Finding
from .reflection import classify_reflection, strongest_context
from .retest import SafeRetester


@dataclass
class VerificationResult:
    verdict: str
    method: str
    explanation: str
    independent: bool = True
    reproduced: bool = False
    evidence_refs: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)


def _rand(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _record(finding: Finding, response, purpose: str, extra: dict | None = None) -> str:
    data = {
        "purpose": purpose,
        "status": response.status,
        "content_type": response.content_type,
        "elapsed_ms": response.elapsed_ms,
        "body_bytes": len(response.body),
        "error": response.error,
        **(extra or {}),
    }
    return add_observation(finding, data, stage="retest", module="verification",
                           request_url=response.url)


def _blocked(retester: SafeRetester, method: str) -> VerificationResult:
    return VerificationResult(
        verdict="blocked", method=method, independent=False,
        explanation=retester.block_reason or "Verification request could not be completed.",
    )


# ---------------------------------------------------------------- XSS
def verify_xss(ctx: ScanContext, finding: Finding, rt: SafeRetester) -> VerificationResult:
    """Confirm only unescaped injection into an EXECUTABLE document context,
    reproduced with two fresh markers. Inert-context reflection is contradicted.
    Script execution itself is never attempted (no browser, no exploit payloads)."""
    evidence = first_observation(finding)
    url, param = evidence.get("request_url", ""), evidence.get("parameter", "")
    if not url or not param:
        return VerificationResult("not_applicable", "xss-context", 
                                  "No probe URL/parameter recorded; cannot re-verify.",
                                  independent=False)
    refs: list[str] = []
    outcomes: list[str] = []
    context_details: list[dict] = []
    for index in range(2):
        token = "sv" + _rand(8)
        marker_tag = f"sentinel{token}"
        payload = f'"{token}<{marker_tag}>'
        probe_url = _with_param(url, param, payload)
        response = rt.fetch(probe_url, purpose=f"xss-context-probe-{index + 1}")
        if response is None:
            return _blocked(rt, "xss-context")
        if response.error:
            return VerificationResult("blocked", "xss-context",
                                      f"Verification request failed: {response.error}",
                                      independent=False)
        contexts = classify_reflection(response.text, token, marker_tag) \
            if is_html(response) else []
        strongest = strongest_context(contexts)
        outcomes.append(strongest)
        context_details.extend(contexts)
        refs.append(_record(finding, response, f"xss-context-probe-{index + 1}", {
            "marker": f"<{marker_tag}>", "contexts": contexts, "strongest": strongest,
            "snippet": snippet_around(response.text, token) if token in response.text else "",
        }))
    if all(o == "executable" for o in outcomes):
        return VerificationResult(
            "confirmed", "xss-context-parse",
            "Fresh markers parsed as real HTML elements in an executable context on two "
            "independent requests (HTML injection demonstrated). Script execution was "
            "not attempted; exploitability remains potential, not demonstrated.",
            reproduced=True, evidence_refs=refs, details={"contexts": context_details})
    if any(o == "executable" for o in outcomes):
        return VerificationResult(
            "inconclusive", "xss-context-parse",
            "Executable-context injection reproduced on one request but not the other; "
            "the behavior is unstable or filtered intermittently.",
            reproduced=False, evidence_refs=refs, details={"outcomes": outcomes})
    if any(o in ("inert", "script") for o in outcomes):
        inert = [c for c in context_details if c["context"] != "executable"]
        return VerificationResult(
            "contradicted", "xss-context-parse",
            "Reflection lands only in non-executable contexts "
            f"({', '.join(sorted({c['context'] for c in inert}))}); this is not "
            "executable XSS. Script-data reflection without a demonstrated JS "
            "breakout is insufficient.",
            reproduced=True, evidence_refs=refs, details={"contexts": context_details})
    return VerificationResult(
        "not_reproduced", "xss-context-parse",
        "Fresh markers were not reflected structurally on verification requests.",
        evidence_refs=refs, details={"outcomes": outcomes})


# ---------------------------------------------------------------- SQLi
def verify_sqli(ctx: ScanContext, finding: Finding, rt: SafeRetester) -> VerificationResult:
    """Error signature alone is insufficient. Confirmation requires a reproduced
    signature PLUS a safe comparative signal: quote-balancing restores the baseline
    or arithmetic evaluation matches the baseline result."""
    evidence = first_observation(finding)
    url = evidence.get("request_url", "")
    param = evidence.get("parameter", "")
    payload = str(evidence.get("payload", ""))
    signature = str(evidence.get("signature", "")).lower()
    if not url or not param or not signature:
        return VerificationResult("not_applicable", "sqli-comparison",
                                  "Incomplete probe metadata; cannot re-verify.",
                                  independent=False)
    base_value = payload[:-1] if payload.endswith("'") else payload
    refs: list[str] = []

    baseline = rt.fetch(_with_param(url, param, base_value), purpose="sqli-baseline")
    if baseline is None:
        return _blocked(rt, "sqli-comparison")
    if baseline.error:
        return VerificationResult("blocked", "sqli-comparison",
                                  f"Baseline request failed: {baseline.error}",
                                  independent=False)
    refs.append(_record(finding, baseline, "sqli-baseline",
                        {"signature_present": signature in baseline.text.lower()}))
    if signature in baseline.text.lower():
        return VerificationResult(
            "contradicted", "sqli-comparison",
            "The error signature is present in the baseline response without any "
            "payload; it is not caused by the probe input.",
            evidence_refs=refs)
    if signature in base_value.lower():
        return VerificationResult(
            "contradicted", "sqli-comparison",
            "The signature word is part of the reflected input itself, not a "
            "database error.",
            evidence_refs=refs)

    single = rt.fetch(_with_param(url, param, base_value + "'"), purpose="sqli-single-quote")
    if single is None:
        return _blocked(rt, "sqli-comparison")
    sig_reproduced = not single.error and signature in single.text.lower()
    refs.append(_record(finding, single, "sqli-single-quote",
                        {"signature_present": sig_reproduced,
                         "snippet": snippet_around(single.text.lower(), signature)
                         if sig_reproduced else ""}))
    if not sig_reproduced:
        return VerificationResult(
            "not_reproduced", "sqli-comparison",
            "The database error signature did not reappear with a fresh quote probe.",
            evidence_refs=refs)

    double = rt.fetch(_with_param(url, param, base_value + "''"), purpose="sqli-double-quote")
    balanced = False
    if double is not None and not double.error:
        balanced = (signature not in double.text.lower()
                    and double.status == baseline.status)
        refs.append(_record(finding, double, "sqli-double-quote",
                            {"signature_present": signature in double.text.lower(),
                             "status_matches_baseline": double.status == baseline.status}))

    arithmetic_equal = False
    if base_value.isdigit() and rt.used < rt.cap:
        n = int(base_value)
        arith = rt.fetch(_with_param(url, param, f"{n + 1}-1"), purpose="sqli-arithmetic")
        if arith is not None and not arith.error:
            arithmetic_equal = (arith.status == baseline.status
                                and arith.body == baseline.body)
            refs.append(_record(finding, arith, "sqli-arithmetic",
                                {"body_matches_baseline": arithmetic_equal}))

    if balanced or arithmetic_equal:
        signals = []
        if balanced:
            signals.append("a balanced quote pair restores the baseline behavior")
        if arithmetic_equal:
            signals.append("arithmetic input evaluates to the baseline result")
        return VerificationResult(
            "confirmed", "sqli-comparison",
            "Error signature reproduced AND " + " AND ".join(signals) +
            ". Input demonstrably reaches SQL syntax. No data was read, extracted "
            "or modified.",
            reproduced=True, evidence_refs=refs,
            details={"balanced": balanced, "arithmetic_equal": arithmetic_equal})
    return VerificationResult(
        "not_confirmed", "sqli-comparison",
        "Error signature reproduced, but comparative checks (quote balancing / "
        "arithmetic) did not provide a second signal. A generic error handler or "
        "input filter remains a plausible alternative explanation.",
        reproduced=True, evidence_refs=refs)


# ---------------------------------------------------------------- SSTI
def verify_ssti(ctx: ScanContext, finding: Finding, rt: SafeRetester) -> VerificationResult:
    """Two fresh random-operand expressions in different syntaxes must be EVALUATED
    (product present, raw syntax consumed, product absent from baseline)."""
    evidence = first_observation(finding)
    url, param = evidence.get("request_url", ""), evidence.get("parameter", "")
    if not url or not param:
        return VerificationResult("not_applicable", "ssti-evaluation",
                                  "No probe URL/parameter recorded.", independent=False)
    refs: list[str] = []
    baseline = rt.fetch(_with_param(url, param, "sentinel"), purpose="ssti-baseline")
    if baseline is None:
        return _blocked(rt, "ssti-evaluation")
    if baseline.error:
        return VerificationResult("blocked", "ssti-evaluation",
                                  f"Baseline request failed: {baseline.error}",
                                  independent=False)
    refs.append(_record(finding, baseline, "ssti-baseline"))

    evaluated = 0
    static_echo = False
    for syntax in ("{{%d*%d}}", "${%d*%d}"):
        a, b = random.randint(1000, 9999), random.randint(1000, 9999)
        expression = syntax % (a, b)
        product = str(a * b)
        response = rt.fetch(_with_param(url, param, expression),
                            purpose=f"ssti-eval-{syntax[:2]}")
        if response is None:
            return _blocked(rt, "ssti-evaluation")
        if response.error:
            continue
        present = product in response.text
        consumed = expression not in response.text
        in_baseline = product in baseline.text
        if present and in_baseline:
            static_echo = True
        ok = present and consumed and not in_baseline
        evaluated += int(ok)
        refs.append(_record(finding, response, "ssti-evaluation", {
            "expression": expression, "expected_product": product,
            "product_present": present, "expression_consumed": consumed,
            "product_in_baseline": in_baseline, "evaluated": ok,
        }))
    if static_echo:
        return VerificationResult(
            "contradicted", "ssti-evaluation",
            "The expected product already appears in the baseline response; the "
            "match is static content, not server-side evaluation.",
            evidence_refs=refs)
    if evaluated == 2:
        return VerificationResult(
            "confirmed", "ssti-evaluation",
            "Two fresh random-operand expressions in different template syntaxes "
            "were evaluated server-side (products computed, raw syntax consumed, "
            "absent from baseline). No code execution was attempted.",
            reproduced=True, evidence_refs=refs)
    if evaluated == 1:
        return VerificationResult(
            "inconclusive", "ssti-evaluation",
            "One expression evaluated but the second did not; engine behavior is "
            "syntax-specific or unstable. Manual template review required.",
            evidence_refs=refs)
    return VerificationResult(
        "not_reproduced", "ssti-evaluation",
        "Neither fresh expression was evaluated; the original match may have been "
        "reflection or static content.",
        evidence_refs=refs)


# ---------------------------------------------------------------- CORS
def verify_cors(ctx: ScanContext, finding: Finding, rt: SafeRetester) -> VerificationResult:
    """A second, different random origin must also be reflected. With credentials
    enabled this confirms a dangerous policy; without credentials it is informational.
    Authenticated data exposure is NOT demonstrated (no credentials are sent)."""
    evidence = first_observation(finding)
    credentials = bool(evidence.get("access_control_allow_credentials"))
    origin = f"https://sv{_rand(6)}.invalid"
    target = finding.url or ctx.base_url
    response = rt.fetch(target, headers={"Origin": origin}, purpose="cors-second-origin")
    if response is None:
        return _blocked(rt, "cors-second-origin")
    if response.error:
        return VerificationResult("blocked", "cors-second-origin",
                                  f"CORS verification request failed: {response.error}",
                                  independent=False)
    acao = response.header("Access-Control-Allow-Origin").strip()
    acac = response.header("Access-Control-Allow-Credentials").strip().lower() == "true"
    ref = _record(finding, response, "cors-second-origin", {
        "request_origin": origin, "access_control_allow_origin": acao,
        "access_control_allow_credentials": acac, "vary": response.header("Vary"),
    })
    if acao != origin:
        return VerificationResult(
            "contradicted", "cors-second-origin",
            "A different arbitrary origin was NOT reflected; the policy appears to "
            "be an allowlist, not arbitrary-origin reflection.",
            evidence_refs=[ref])
    if credentials or acac:
        return VerificationResult(
            "confirmed", "cors-second-origin",
            "Two different arbitrary origins were reflected with "
            "Access-Control-Allow-Credentials: true. Any website could read "
            "credentialed responses from this endpoint. Whether the endpoint serves "
            "non-public authenticated data was not demonstrated (no credentials sent).",
            reproduced=True, evidence_refs=[ref],
            details={"exploitability": "potential"})
    return VerificationResult(
        "downgrade_informational", "cors-second-origin",
        "Arbitrary-origin reflection reproduced, but credentials are not enabled; "
        "only public, unauthenticated responses are cross-origin readable.",
        reproduced=True, evidence_refs=[ref])


# ---------------------------------------------------------------- exposure
def verify_exposure(ctx: ScanContext, finding: Finding, rt: SafeRetester) -> VerificationResult:
    from ..detection.exposure import EXPOSURES

    evidence = first_observation(finding)
    path = str(evidence.get("path", "")).lstrip("/")
    entry = next((e for e in EXPOSURES if e[0] == path), None)
    if entry is None:
        return VerificationResult("not_applicable", "exposure-recheck",
                                  "No signature matcher registered for this path.",
                                  independent=False)
    _, _, _, matcher, kind, _ = entry
    separator = "&" if "?" in finding.url else "?"
    url = f"{finding.url}{separator}svrecheck={_rand(6)}"
    response = rt.fetch(url, purpose="exposure-cachebusted-recheck")
    if response is None:
        return _blocked(rt, "exposure-recheck")
    if response.error:
        return VerificationResult("blocked", "exposure-recheck",
                                  f"Recheck request failed: {response.error}",
                                  independent=False)
    matched = False
    if response.status in (200, 206):
        try:
            matched = matcher(response.body) if kind == "bytes" \
                else matcher(response.text[:200_000])
        except Exception:  # noqa: BLE001
            matched = False
    ref = _record(finding, response, "exposure-cachebusted-recheck",
                  {"signature_matched": matched})
    if matched:
        return VerificationResult(
            "confirmed", "exposure-recheck",
            "The exposed resource signature reproduced on an independent, "
            "cache-busted request. The file is publicly reachable without "
            "authentication.",
            reproduced=True, evidence_refs=[ref])
    if response.status in (403, 429):
        return VerificationResult("blocked", "exposure-recheck",
                                  f"Recheck returned {response.status}; access may be "
                                  "filtered or rate-limited.", evidence_refs=[ref])
    return VerificationResult(
        "not_reproduced", "exposure-recheck",
        f"Recheck returned HTTP {response.status} without the file signature; the "
        "original observation did not reproduce.",
        evidence_refs=[ref])


# ---------------------------------------------------------------- TLS
def verify_tls(ctx: ScanContext, finding: Finding, rt: SafeRetester) -> VerificationResult:
    import ssl

    evidence = first_observation(finding)
    response = rt.fetch(finding.url, purpose="tls-rehandshake")
    if response is None:
        return _blocked(rt, "tls-rehandshake")
    if "error" in evidence:
        ref = _record(finding, response, "tls-rehandshake", {"error": response.error})
        if response.error and "TLS" in response.error:
            return VerificationResult(
                "confirmed", "tls-rehandshake",
                "Certificate verification failed again on an independent handshake.",
                reproduced=True, evidence_refs=[ref])
        return VerificationResult("not_reproduced", "tls-rehandshake",
                                  "The TLS failure did not reproduce.", evidence_refs=[ref])
    tls = response.tls or {}
    ref = _record(finding, response, "tls-rehandshake", {
        "negotiated_version": tls.get("version"), "cipher": tls.get("cipher"),
        "cipher_bits": tls.get("cipher_bits"),
    })
    if "negotiated_version" in evidence:
        if tls.get("version") == evidence["negotiated_version"]:
            return VerificationResult(
                "confirmed", "tls-rehandshake",
                "The deprecated protocol was negotiated again on an independent "
                "handshake.", reproduced=True, evidence_refs=[ref])
        return VerificationResult("not_reproduced", "tls-rehandshake",
                                  "The weak protocol was not negotiated again.",
                                  evidence_refs=[ref])
    if "bits" in evidence:
        bits = tls.get("cipher_bits")
        if isinstance(bits, int) and bits < 128:
            return VerificationResult(
                "confirmed", "tls-rehandshake",
                "A sub-128-bit cipher was negotiated again.", reproduced=True,
                evidence_refs=[ref])
        return VerificationResult("not_reproduced", "tls-rehandshake",
                                  "Cipher strength is adequate on re-handshake.",
                                  evidence_refs=[ref])
    if "not_after" in evidence:
        try:
            expires = datetime.fromtimestamp(
                ssl.cert_time_to_seconds(evidence["not_after"]), tz=timezone.utc)
            if expires < datetime.now(timezone.utc):
                return VerificationResult(
                    "confirmed", "tls-rehandshake",
                    "Certificate expiry re-confirmed from the fresh handshake.",
                    reproduced=True, evidence_refs=[ref])
        except (ValueError, TypeError, KeyError):
            pass
        return VerificationResult("not_reproduced", "tls-rehandshake",
                                  "Expiry could not be re-confirmed.", evidence_refs=[ref])
    return VerificationResult("not_applicable", "tls-rehandshake",
                              "No specific TLS weakness recorded to re-verify.",
                              independent=False)


# ---------------------------------------------------------------- listing / api docs
def verify_listing(ctx: ScanContext, finding: Finding, rt: SafeRetester) -> VerificationResult:
    response = rt.fetch(finding.url, purpose="listing-recheck")
    if response is None:
        return _blocked(rt, "listing-recheck")
    if response.error:
        return VerificationResult("blocked", "listing-recheck",
                                  f"Recheck failed: {response.error}", independent=False)
    text = response.text[:120_000]
    matched = bool(re.search(r"index of\s+/", text, re.I)) or \
        ("Parent Directory" in text and "<pre" in text.lower())
    ref = _record(finding, response, "listing-recheck", {"signature_matched": matched})
    if matched:
        return VerificationResult(
            "confirmed", "listing-recheck",
            "Directory-index structure reproduced on an independent request.",
            reproduced=True, evidence_refs=[ref])
    return VerificationResult("not_reproduced", "listing-recheck",
                              "Directory-index structure did not reproduce.",
                              evidence_refs=[ref])


def verify_api_docs(ctx: ScanContext, finding: Finding, rt: SafeRetester) -> VerificationResult:
    from ..detection.api_security import _spec_info

    response = rt.fetch(finding.url, purpose="api-docs-recheck")
    if response is None:
        return _blocked(rt, "api-docs-recheck")
    if response.error:
        return VerificationResult("blocked", "api-docs-recheck",
                                  f"Recheck failed: {response.error}", independent=False)
    spec = _spec_info(response.text)
    ui = "swagger-ui" in response.text[:20_000].lower()
    ref = _record(finding, response, "api-docs-recheck",
                  {"spec_parsed": bool(spec), "swagger_ui": ui})
    if response.status == 200 and (spec or ui):
        return VerificationResult(
            "confirmed", "api-docs-recheck",
            "Public API documentation reproduced on an independent request.",
            reproduced=True, evidence_refs=[ref])
    return VerificationResult("not_reproduced", "api-docs-recheck",
                              "API documentation did not reproduce.", evidence_refs=[ref])


# ---------------------------------------------------------------- CVE / version matches
def review_version_match(ctx: ScanContext, finding: Finding,
                         rt: SafeRetester) -> VerificationResult:
    """No exploitation is ever attempted. Review fingerprint reliability only."""
    evidence = first_observation(finding)
    version_evidence = str(evidence.get("version_evidence", ""))
    reliable = "generator" in version_evidence.lower() or \
        "header" in version_evidence.lower()
    reliability = "generator/header" if reliable else "asset-query-string"
    return VerificationResult(
        "not_applicable", "version-fingerprint-review",
        "Version/intel indicator: no safe dynamic confirmation exists without "
        "exploitation. Fingerprint source: " + reliability +
        (". Asset query versions may not reflect the deployed component."
         if not reliable else ".") +
        " Applicability must be reviewed against the advisory.",
        independent=False, details={"reliability": reliability})


def pick_strategy(finding: Finding):
    tags = set(finding.tags)
    if "xss-reflect" in tags:
        return verify_xss
    if "sqli-error" in tags:
        return verify_sqli
    if "ssti" in tags:
        return verify_ssti
    if "cors-reflect" in tags:
        return verify_cors
    if finding.module == "exposure":
        return verify_exposure
    if finding.module == "tls":
        return verify_tls
    if finding.module == "listing":
        return verify_listing
    if "api-docs" in tags:
        return verify_api_docs
    if "cve-match" in tags or "version-match" in tags:
        return review_version_match
    return None