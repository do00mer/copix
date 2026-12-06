"""CMS/component inventory and version-to-CVE indicators (evidence-bound)."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..context import ScanContext
from ..cve_intel import intel_summary, matches_for, severity_from_cvss, version_reliability
from ..fingerprint import wordpress_components
from ..models import Finding
from ..scope import ScopeError, ScopeViolation
from ..safety import BudgetExceeded
from .base import finding

NAME = "cms"
TITLE = "CMS and component security"


def _cve_findings(component_name: str, product: str, version: str,
                  evidence_text: str, url: str) -> list[Finding]:
    results: list[Finding] = []
    reliability = version_reliability(evidence_text)
    for entry in matches_for(product, version):
        info = intel_summary(entry)
        severity = severity_from_cvss(info.get("cvss"))
        description = (
            f"Observed version {version} falls inside the published affected "
            f"range for {info['cve']}. {info['summary']} A version match alone "
            "does not prove that the vulnerable code path is reachable or "
            "exploitable on this target."
        )
        if info.get("kev"):
            description += (" This CVE is listed in the CISA Known Exploited "
                            "Vulnerabilities catalog, so it deserves priority review; "
                            "that flag does not prove exploitation of this target.")
        if reliability == "low":
            description += (" The version was read from an asset query string "
                            "(e.g. ?ver=), which is often a cache-busting parameter "
                            "rather than the deployed component version.")
        results.append(finding(
            module=NAME, category="cms",
            title=f"Potential {component_name} {version} match: {info['cve']}",
            description=description,
            url=url, severity=severity, confidence="medium", status="suspected",
            impact="The component may contain a known vulnerability; applicability must "
                   "be verified manually against the advisory.",
            remediation=(f"Update {component_name} to {info['fixed']} or later and verify "
                         "whether the vulnerable feature is enabled." if info.get("fixed")
                         else "Update the component to a supported version."),
            cwe="CWE-1104", owasp="A06",
            cve=info["cve"], cvss=info.get("cvss"), cvss_vector=info.get("cvss_vector", ""),
            detection_method="Version observed in public response, matched against a "
                             "curated NVD/CISA KEV/GHSA subset (no exploitation attempted).",
            evidence=[{
                "component": component_name,
                "product": product,
                "observed_version": version,
                "version_evidence": evidence_text,
                "version_reliability": reliability,
                "cve": info["cve"],
                "cvss": info.get("cvss"),
                "published": info.get("published"),
                "source": info.get("source"),
                "kev": info.get("kev", False),
                "ghsa": info.get("ghsa", ""),
                "advisory": info.get("url"),
                "references": info.get("references", []),
                "fixed_version": info.get("fixed"),
            }],
            tags=["cms", "cve-match", "version-match"],
        ))
    return results


def run(ctx: ScanContext) -> list[Finding]:
    root = ctx.root
    if not root:
        return []
    results: list[Finding] = []
    body = root.text
    lowered = body.lower()
    technologies = {t["name"].lower(): t for t in ctx.recon.get("technologies", [])}

    is_wordpress = (
        "wordpress" in technologies
        or "wp-content/" in lowered
        or "wp-includes/" in lowered
        or "/wp-json" in lowered
    )
    if is_wordpress:
        tech = technologies.get("wordpress", {})
        version = tech.get("version", "")
        results.append(finding(
            module=NAME, category="cms",
            title="WordPress detected" + (f" (version {version})" if version else ""),
            description="WordPress markers were observed in the public response. This is "
                        "an inventory observation.",
            url=root.url, severity="info", confidence="high", status="informational",
            impact="CMS installations require ongoing update and plugin hygiene.",
            remediation="Keep WordPress core, themes and plugins updated; reduce and "
                        "inventory plugins.",
            cwe="", owasp="A06",
            detection_method="Passive fingerprinting of public HTML and asset paths.",
            evidence=[{"technology": "WordPress", "version": version,
                       "markers": tech.get("evidence", [])}],
            tags=["cms", "wordpress"],
        ))

        if version:
            results.extend(_cve_findings(
                "WordPress core", "wordpress-core", version,
                "Generator meta / asset version", root.url,
            ))

        components = wordpress_components(root, body)[:8]
        for component in components:
            label = f"WordPress {component['type']} `{component['component']}`"
            results.append(finding(
                module=NAME, category="cms",
                title=f"Observed {component['type']}: {component['component']}"
                      + (f" {component['version']}" if component["version"] else ""),
                description="The component is referenced from publicly served WordPress "
                            "assets. It is inventory, not a vulnerability.",
                url=root.url, severity="info", confidence="medium",
                status="informational",
                impact="Unmaintained plugins/themes are a common source of vulnerabilities.",
                remediation="Remove unused components and keep the rest updated.",
                cwe="CWE-1104", owasp="A06",
                detection_method="Public asset path parsing.",
                evidence=[{"component": component["component"],
                           "type": component["type"],
                           "version": component["version"],
                           "evidence": component["evidence"]}],
                tags=["cms", "component"],
            ))
            if component["version"]:
                results.extend(_cve_findings(
                    f"{component['type']} {component['component']}",
                    component["component"], component["version"],
                    component["evidence"], root.url,
                ))

        try:
            parts = urlsplit(root.url)
            wp_json = ctx.get(f"{parts.scheme}://{parts.netloc}/wp-json/")
        except (ScopeViolation, ScopeError):
            wp_json = None
        except BudgetExceeded:
            wp_json = None
        if wp_json and wp_json.status == 200 and "json" in wp_json.content_type:
            results.append(finding(
                module=NAME, category="cms",
                title="WordPress REST API index exposed",
                description="The public REST API index responds without authentication. "
                            "This is default WordPress behaviour and not a vulnerability "
                            "by itself.",
                url=wp_json.url, severity="info", confidence="high",
                status="informational",
                impact="Reveals available REST namespaces; review user enumeration and "
                       "content exposure manually.",
                remediation="Restrict REST routes that expose sensitive data and review "
                            "user enumeration settings.",
                cwe="CWE-200", owasp="A05",
                detection_method="Read-only GET of /wp-json/.",
                evidence=[{"status": wp_json.status}],
                tags=["cms", "wordpress", "api"],
            ))

    jquery = technologies.get("jquery")
    if jquery and jquery.get("version"):
        results.extend(_cve_findings(
            "jQuery", "jquery", jquery["version"],
            "; ".join(jquery.get("evidence", [])), root.url,
        ))

    drupal = technologies.get("drupal")
    if drupal and drupal.get("version"):
        results.extend(_cve_findings("Drupal core", "drupal-core", drupal["version"],
                                     "Generator/header evidence", root.url))
    joomla = technologies.get("joomla")
    if joomla and joomla.get("version"):
        results.extend(_cve_findings("Joomla core", "joomla-core", joomla["version"],
                                     "Generator meta", root.url))

    return results
