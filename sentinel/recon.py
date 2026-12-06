"""Stage 1 — Reconnaissance: permitted, passive information gathering."""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from .context import ScanContext
from .fingerprint import detect_technologies
from .http_client import FetchResponse
from .scope import ScopeError, ScopeViolation, UnsafeTarget, resolve_target
from .safety import BudgetExceeded


def _record_lines(text: str, limit: int = 60) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()][:limit]


def _dns_records(host: str) -> dict:
    records: dict[str, list[str]] = {"NS": [], "MX": [], "TXT": [], "CAA": [], "A": [], "AAAA": []}
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver()
        resolver.timeout = 3
        resolver.lifetime = 4
        for rtype in ("NS", "MX", "TXT", "CAA", "A", "AAAA"):
            try:
                answers = resolver.resolve(host, rtype, raise_on_no_answer=False)
            except Exception:
                continue
            values = [str(answer.to_text().strip('"')) for answer in answers or []]
            records[rtype] = values[:20]
    except ImportError:
        records["_note"] = ["dnspython is not installed; only A/AAAA via the system resolver."]
    return records


def _fetch_optional(ctx: ScanContext, url: str, *, max_bytes: int = 200_000) -> FetchResponse | None:
    try:
        response = ctx.get(url, cache=False)
    except (ScopeViolation, ScopeError, UnsafeTarget, BudgetExceeded) as exc:
        ctx.log(f"Recon could not fetch {url}: {exc}", "info")
        return None
    if response.error or response.status >= 400:
        return None
    return response


def run_recon(ctx: ScanContext) -> dict:
    ctx.stage("recon", "Stage 1/7 — Passive reconnaissance started", 6)
    base = ctx.base_url
    root = ctx.get(base)
    if root.error or root.status == 0:
        raise RuntimeError(f"Target root request failed: {root.error or 'no response'}")

    parts = urlsplit(base)
    host = parts.hostname or ""
    origin = f"{parts.scheme}://{parts.netloc}"

    recon: dict = {
        "target": base,
        "host": host,
        "final_status": root.status,
        "ip": root.ip,
        "headers": root.header_map(),
        "tls": root.tls,
        "technologies": detect_technologies(root, root.text),
        "content_type": root.content_type,
        "body_bytes": len(root.body),
        "redirect": None,
        "robots": {},
        "sitemap": {},
        "security_txt": {},
        "dns": {},
        "http_https": {},
        "notes": [],
    }

    if 300 <= root.status < 400:
        recon["redirect"] = {
            "status": root.status,
            "location": root.header("Location"),
            "followed": False,
        }
        ctx.log(
            f"Root responded with redirect {root.status} -> {root.header('Location') or 'n/a'} "
            "(not followed automatically)",
            "info",
        )

    try:
        addresses = resolve_target(host, ctx.policy)
        recon["dns"]["addresses"] = addresses
        ctx.log(f"DNS resolved {host} to {', '.join(addresses)}", "info")
    except (UnsafeTarget, ScopeViolation) as exc:
        recon["dns"]["addresses"] = []
        recon["notes"].append(str(exc))

    recon["dns"].update(_dns_records(host))

    # robots.txt
    try:
        robots = _fetch_optional(ctx, urljoin(origin + "/", "robots.txt"))
        if robots:
            disallow = re.findall(r"(?im)^\s*Disallow:\s*(\S*)", robots.text)
            allow = re.findall(r"(?im)^\s*Allow:\s*(\S*)", robots.text)
            sitemaps = re.findall(r"(?im)^\s*Sitemap:\s*(\S+)", robots.text)
            recon["robots"] = {
                "url": robots.url,
                "status": robots.status,
                "disallow": [p for p in disallow if p][:30],
                "allow": allow[:20],
                "sitemaps": sitemaps[:10],
            }
            ctx.log(f"robots.txt found ({len(disallow)} Disallow rules)", "info")
    except BudgetExceeded:
        raise
    except Exception as exc:  # noqa: BLE001 - recon should degrade gracefully
        recon["notes"].append(f"robots.txt: {type(exc).__name__}")

    # sitemap.xml
    try:
        sitemap = _fetch_optional(ctx, urljoin(origin + "/", "sitemap.xml"), max_bytes=500_000)
        if sitemap:
            locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sitemap.text, re.I)
            recon["sitemap"] = {
                "url": sitemap.url,
                "status": sitemap.status,
                "urls": locs[:300],
            }
            ctx.log(f"sitemap.xml found with {len(locs)} URLs", "info")
    except BudgetExceeded:
        raise
    except Exception as exc:  # noqa: BLE001
        recon["notes"].append(f"sitemap.xml: {type(exc).__name__}")

    # security.txt
    try:
        security_txt = _fetch_optional(
            ctx, urljoin(origin + "/", "/.well-known/security.txt"), max_bytes=50_000
        )
        if security_txt:
            recon["security_txt"] = {
                "url": security_txt.url,
                "status": security_txt.status,
                "lines": _record_lines(security_txt.text, 30),
            }
    except BudgetExceeded:
        raise
    except Exception:  # noqa: BLE001
        pass

    # Scheme availability (only for default ports, no redirect following)
    try:
        if parts.port is None and "https" in ctx.policy.allowed_schemes:
            if parts.scheme == "http":
                alt = f"https://{host}/"
                alt_resp = ctx.get(alt, cache=False)
                recon["http_https"]["https"] = {
                    "status": alt_resp.status,
                    "error": alt_resp.error,
                    "redirect": alt_resp.header("Location") if 300 <= alt_resp.status < 400 else None,
                }
            else:
                if "http" in ctx.policy.allowed_schemes:
                    alt_resp = ctx.get(f"http://{host}/", cache=False)
                    recon["http_https"]["http"] = {
                        "status": alt_resp.status,
                        "error": alt_resp.error,
                        "redirect": alt_resp.header("Location") if 300 <= alt_resp.status < 400 else None,
                    }
    except (BudgetExceeded, UnsafeTarget, ScopeViolation):
        pass

    ctx.recon = recon
    tech_names = ", ".join(t["name"] for t in recon["technologies"]) or "no strong fingerprint"
    ctx.log(
        f"Reconnaissance complete: HTTP {root.status} from {root.ip}; technologies: {tech_names}",
        "success",
        {"headers": len(root.headers), "technologies": [t["name"] for t in recon["technologies"]]},
    )
    return recon
