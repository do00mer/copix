"""Directory listing detection on already-crawled pages (no extra requests)."""
from __future__ import annotations

import re

from ..context import ScanContext
from ..models import Finding
from .base import finding

NAME = "listing"
TITLE = "Directory listing"

INDEX_TITLE_RE = re.compile(r"index of\s+/", re.I)


def run(ctx: ScanContext) -> list[Finding]:
    results: list[Finding] = []
    seen_paths: set[str] = set()

    for page in ctx.surface.get("pages", []):
        if len(results) >= 5:
            break
        if page.get("status") != 200 or page.get("error"):
            continue
        response = ctx.cache.get(page["url"])
        if response is None or "html" not in (response.content_type or "text/html"):
            continue
        text = response.text[:120_000]
        if not (INDEX_TITLE_RE.search(page.get("title", "")) or
                ("Parent Directory" in text and "<pre" in text.lower())):
            continue
        path = response.url
        if path in seen_paths:
            continue
        seen_paths.add(path)
        results.append(finding(
            module=NAME, category="information_disclosure",
            title="Directory listing appears enabled",
            description="The page looks like an automatically generated directory index, "
                        "which can reveal files not intended for browsing.",
            url=path, severity="low", confidence="medium", status="suspected",
            impact="File names and structure are disclosed; sensitive files may be downloadable.",
            remediation="Disable directory indexes (e.g. `Options -Indexes`) and review "
                        "the exposed directory.",
            cwe="CWE-548", owasp="A05",
            detection_method="HTML title/content inspection of crawled responses.",
            evidence=[{"page_title": page.get("title", ""),
                       "indicator": "'Index of' title or 'Parent Directory' markup"}],
            tags=["exposure"],
        ))
    return results
