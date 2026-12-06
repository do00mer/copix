"""Bounded, read-only checks for commonly exposed sensitive files.

Every request is a plain GET inside the authorized scope. No data is modified,
and evidence stores signatures/key names rather than secret values.
"""
from __future__ import annotations

import difflib
import re
from urllib.parse import urlsplit

from ..context import ScanContext
from ..models import Finding
from ..scope import ScopeError, ScopeViolation
from ..safety import BudgetExceeded
from .base import finding, redact_env, safe_excerpt

NAME = "exposure"
TITLE = "Exposed files and metadata"

ENV_LINE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,60}=", re.M)
SENSITIVE_KEY_RE = re.compile(
    r"(SECRET|KEY|TOKEN|PASSWORD|PASSWD|PRIVATE|DATABASE_URL|DB_|API_|AWS_)", re.I
)


def _is_env(text: str) -> bool:
    matches = ENV_LINE_RE.findall(text)
    return len(matches) >= 2 and bool(SENSITIVE_KEY_RE.search(text))


def _is_git_head(text: str) -> bool:
    head = text.strip()[:200]
    return head.startswith("ref: ") or bool(re.fullmatch(r"[0-9a-f]{40}", head))


def _is_git_config(text: str) -> bool:
    return "[core]" in text.lower() and "repositoryformatversion" in text.lower()


def _is_php(text: str) -> bool:
    return "<?php" in text[:400].lower()


def _is_web_config(text: str) -> bool:
    return "<configuration" in text[:1000].lower()


def _is_composer(text: str) -> bool:
    return '"require"' in text and '"name"' in text and "{" in text[:20]


def _is_package(text: str) -> bool:
    return '"name"' in text and '"version"' in text


def _is_ds_store(body: bytes) -> bool:
    return body.startswith(b"\x00\x00\x00\x01Bud1")


def _is_zip(body: bytes) -> bool:
    return body.startswith(b"PK\x03\x04")


def _is_server_status(text: str) -> bool:
    return "apache server status" in text[:5000].lower()


def _is_phpinfo(text: str) -> bool:
    lowered = text[:8000].lower()
    return "phpinfo()" in lowered and "php version" in lowered


def _is_actuator_env(text: str) -> bool:
    return "propertysources" in text[:5000].lower() or '"activeprofiles"' in text[:5000].lower()


def _is_debug_vars(text: str) -> bool:
    return text.strip().startswith("{") and '"memstats"' in text[:5000]


EXPOSURES = [
    # path, title, severity, matcher, kind, remediation
    (".env", "Environment file exposed", "critical", _is_env, "text",
     "Remove the file from the web root, rotate every exposed secret and block dotfiles."),
    ("config.php.bak", "PHP backup file exposed", "high", _is_php, "text",
     "Delete backup files from production and block backup extensions."),
    ("actuator/env", "Spring Boot Actuator environment endpoint exposed", "high",
     _is_actuator_env, "text",
     "Restrict or disable Actuator endpoints and require authentication."),
    ("backup.zip", "Backup archive exposed", "high", _is_zip, "bytes",
     "Move backups outside the web root and require authentication."),
    (".git/HEAD", "Git metadata exposed", "medium", _is_git_head, "text",
     "Block access to .git and remove it from the deployed artifact."),
    (".git/config", "Git configuration exposed", "medium", _is_git_config, "text",
     "Block access to .git and remove it from the deployed artifact."),
    ("server-status", "Web server status page exposed", "medium", _is_server_status, "text",
     "Restrict the status endpoint to localhost/administrators."),
    ("phpinfo.php", "phpinfo() page exposed", "medium", _is_phpinfo, "text",
     "Remove diagnostic pages from production."),
    ("web.config", "IIS configuration file exposed", "medium", _is_web_config, "text",
     "Deny access to configuration files at the web-server level."),
    ("debug/vars", "Go debug variables endpoint exposed", "medium", _is_debug_vars, "text",
     "Disable the debug handler in production."),
    (".svn/entries", "Subversion metadata exposed", "low",
     lambda text: "dir" in text[:200], "text",
     "Block access to .svn and remove it from the deployment."),
    (".DS_Store", "macOS metadata file exposed", "low", _is_ds_store, "bytes",
     "Exclude .DS_Store files from deployments."),
    ("composer.json", "Dependency manifest exposed", "low", _is_composer, "text",
     "Consider blocking package manifests in the web root."),
    ("package.json", "Node.js package manifest exposed", "low", _is_package, "text",
     "Consider blocking package manifests in the web root."),
    # Deep-profile additions
    (".env.local", "Local environment file exposed", "critical", _is_env, "text",
     "Remove the file from the web root and rotate exposed secrets."),
    ("docker-compose.yml", "Docker Compose file exposed", "medium",
     lambda text: "services:" in text[:2000], "text",
     "Remove deployment files from the web root."),
    ("actuator/mappings", "Spring Boot Actuator mappings exposed", "medium",
     lambda text: '"contexts"' in text[:5000] or '"mappings"' in text[:5000], "text",
     "Restrict Actuator endpoints."),
    (".git/logs/HEAD", "Git reflog exposed", "low",
     lambda text: bool(re.search(r"[0-9a-f]{40}", text[:1000])), "text",
     "Block access to .git."),
]


def _origin(base: str) -> str:
    parts = urlsplit(base)
    return f"{parts.scheme}://{parts.netloc}"


def run(ctx: ScanContext) -> list[Finding]:
    if not ctx.profile.active_probes:
        ctx.skip_module(NAME, "passive profile does not request extra paths")
        return []

    origin = _origin(ctx.base_url)
    results: list[Finding] = []
    baseline = None
    try:
        baseline = ctx.get(f"{origin}/sentinel-baseline-404-probe", cache=True)
    except (ScopeViolation, ScopeError):
        baseline = None
    except BudgetExceeded:
        raise

    checked = 0
    for path, title, severity, matcher, kind, remediation in EXPOSURES:
        if checked >= ctx.profile.max_exposure_paths:
            break
        ctx.check_cancel()
        url = f"{origin}/{path.lstrip('/')}"
        try:
            response = ctx.get(url, cache=True)
        except (ScopeViolation, ScopeError) as exc:
            ctx.log(f"Exposure check skipped {path}: {exc}", "info")
            continue
        except BudgetExceeded:
            ctx.log("Request budget exhausted during exposure checks.", "warning")
            break
        checked += 1

        if response.error or response.status not in (200, 206):
            continue
        if baseline is not None and baseline.status == 200:
            if response.body == baseline.body:
                continue
            # Soft-404 pages that vary per request (timestamps, request IDs) can
            # still look like a file signature; near-identical bodies are the
            # same error page, not an exposed resource.
            similarity = difflib.SequenceMatcher(
                None, baseline.text[:2000], response.text[:2000]).ratio()
            if similarity > 0.9:
                continue
        text = response.text[:200_000]
        try:
            matched = matcher(response.body) if kind == "bytes" else matcher(text)
        except Exception:  # noqa: BLE001 - a matcher must never abort a scan
            matched = False
        if not matched:
            continue

        evidence: dict = {
            "path": f"/{path}",
            "status": response.status,
            "content_type": response.content_type,
            "bytes": len(response.body),
        }
        if path.startswith(".env"):
            evidence["variable_names"] = redact_env(text)
        elif path in {".git/HEAD", ".git/config", "server-status"}:
            evidence["excerpt"] = safe_excerpt(text, 160)
        elif path in {"composer.json", "package.json"}:
            evidence["excerpt"] = safe_excerpt(text, 120)

        results.append(finding(
            module=NAME, category="information_disclosure",
            title=title, description=f"A read-only GET request to /{path} returned content "
            "matching this file type. The content is publicly reachable without authentication.",
            url=response.url, severity=severity, confidence="medium", status="suspected",
            impact="Sensitive configuration, credentials or source metadata may be "
                   "disclosed to any visitor.",
            remediation=remediation,
            cwe="CWE-538", owasp="A05",
            detection_method="Single read-only GET per candidate path with signature matching.",
            evidence=[evidence], tags=["exposure"],
        ))

    ctx.log(f"Exposure checks completed ({checked} paths probed)", "info")
    return results
