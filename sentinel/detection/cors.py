"""CORS policy check using a single harmless Origin probe (no credentials sent)."""
from __future__ import annotations

from urllib.parse import urlsplit

from ..context import ScanContext
from ..models import Finding
from .base import finding

NAME = "cors"
TITLE = "CORS policy"

PROBE_ORIGIN = "https://sentinel-probe.invalid"


def run(ctx: ScanContext) -> list[Finding]:
    if not ctx.profile.active_probes:
        ctx.skip_module(NAME, "passive profile does not send probe requests")
        return []

    target_url = ctx.base_url if urlsplit(ctx.base_url).path else ctx.base_url + "/"
    response = ctx.probe(target_url, headers={"Origin": PROBE_ORIGIN})
    if response.error:
        ctx.log(f"CORS probe failed: {response.error}", "info")
        return []

    acao = response.header("Access-Control-Allow-Origin")
    acac = response.header("Access-Control-Allow-Credentials").strip().lower() == "true"
    vary = response.header("Vary").lower()
    if not acao:
        return []

    evidence = [{
        "request_origin": PROBE_ORIGIN,
        "access_control_allow_origin": acao,
        "access_control_allow_credentials": acac,
        "vary": response.header("Vary"),
        "status": response.status,
    }]

    if acao.strip() == PROBE_ORIGIN:
        severity = "high" if acac else "medium"
        return [finding(
            module=NAME, category="configuration",
            title="CORS policy reflects arbitrary origins",
            description="The server reflected an untrusted Origin value in "
                        "Access-Control-Allow-Origin"
                        + (" together with credentials enabled." if acac else "."),
            url=target_url, severity=severity, confidence="high",
            status="suspected",
            impact=("Any website could read authenticated responses from this endpoint."
                    if acac else
                    "Any website could read unauthenticated responses; impact depends on data."),
            remediation="Validate the Origin against a static allowlist and never reflect "
                        "arbitrary values. Avoid wildcard with credentials.",
            cwe="CWE-942", owasp="A05",
            detection_method=f"Single GET with Origin: {PROBE_ORIGIN} (no cookies sent).",
            evidence=evidence, tags=["cors", "cors-reflect"],
        )]

    if acao.strip() == "*":
        if acac:
            return [finding(
                module=NAME, category="configuration",
                title="CORS wildcard configured together with credentials",
                description="Access-Control-Allow-Origin is '*' while "
                            "Access-Control-Allow-Credentials is true. Browsers block this "
                            "combination, but it signals an unsafe policy.",
                url=target_url, severity="medium", confidence="high",
                status="informational",
                impact="Policy is ineffective or inconsistent; browsers may reject responses.",
                remediation="Use an explicit origin allowlist and only enable credentials "
                            "for trusted origins.",
                cwe="CWE-942", owasp="A05",
                detection_method="Origin probe inspection.",
                evidence=evidence, tags=["cors"],
            )]
        return [finding(
            module=NAME, category="configuration",
            title="CORS wildcard allows any origin",
            description="Access-Control-Allow-Origin is '*'. For public, "
                        "unauthenticated data this may be intentional.",
            url=target_url, severity="low", confidence="high", status="informational",
            impact="Any site can read responses that are publicly accessible without credentials.",
            remediation="Restrict origins where the data is not intended to be public.",
            cwe="CWE-942", owasp="A05",
            detection_method="Origin probe inspection.",
            evidence=evidence, tags=["cors"],
        )]

    if PROBE_ORIGIN in acao and acao != PROBE_ORIGIN and "vary" not in vary:
        return [finding(
            module=NAME, category="configuration",
            title="CORS response varies by origin without Vary: Origin",
            description="Access-Control-Allow-Origin contains the probe origin but the "
                        "response does not declare Vary: Origin, which can poison caches.",
            url=target_url, severity="low", confidence="medium", status="suspected",
            impact="Cached responses may be served with the wrong CORS headers.",
            remediation="Add `Vary: Origin` when CORS headers depend on the request origin.",
            cwe="CWE-942", owasp="A05",
            detection_method="Origin probe inspection.",
            evidence=evidence, tags=["cors"],
        )]

    return []
