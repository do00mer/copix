"""Stage: context analysis — evaluate a candidate finding against its environment."""
from __future__ import annotations

from ..context import ScanContext
from ..evidence import first_observation
from ..models import Finding


def analyze(ctx: ScanContext, finding: Finding) -> dict:
    technologies = [t.get("name", "") for t in ctx.recon.get("technologies", [])]
    lowered_techs = {t.lower() for t in technologies}
    evidence = first_observation(finding)
    content_type = str(evidence.get("content_type", ""))
    notes: list[str] = []
    consistent = True

    tags = set(finding.tags)
    if "ssti" in tags and not (lowered_techs & {
            "jinja2", "twig", "freemarker", "velocity", "smarty", "mako",
            "django", "flask", "rails", "ruby on rails", "laravel", "express"}):
        notes.append("No template-engine fingerprint observed; evaluation evidence "
                     "is required, reflection alone is insufficient.")
    if "sqli-error" in tags:
        signature = str(evidence.get("signature", ""))
        if signature in ("postgresql", "jdbc", "sqlstate") :
            notes.append(f"Signature '{signature}' is a generic term; it must be "
                         "absent from the baseline and not a reflection of the input.")
    if "xss-reflect" in tags and content_type and "html" not in content_type:
        notes.append("Reflection observed in a non-HTML content type; executability "
                     "depends on how browsers interpret the response.")
        consistent = False
    if "cve-match" in tags:
        version_evidence = str(evidence.get("version_evidence", ""))
        if "ver=" in version_evidence or "asset" in version_evidence.lower():
            notes.append("Version derived from an asset query string; asset versions "
                         "may not match the deployed component version.")
    if finding.url and ctx.surface.get("pages"):
        crawled = {p.get("url") for p in ctx.surface["pages"]}
        if finding.url not in crawled:
            notes.append("Affected URL was probed directly; it may not represent "
                         "other routes of the application.")

    return {
        "technologies": technologies,
        "content_type": content_type,
        "consistent": consistent,
        "notes": notes,
        "scope": "sampled endpoint",
    }