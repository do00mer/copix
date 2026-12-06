"""Detection modules: positive signals on the vulnerable lab, negatives on clean input."""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

import pytest

from sentinel.detection import (
    api_security,
    auth,
    cms,
    cookies,
    cors,
    exposure,
    headers_config,
    injection,
    listing,
    tls_config,
)
from sentinel.fingerprint import detect_technologies
from sentinel.http_client import FetchResponse
from sentinel.recon import run_recon
from sentinel.surface import run_surface
from tests.helpers import build_context


def make_response(url="https://example.com/", status=200, headers=None,
                  body=b"<html><body>clean</body></html>", **kwargs) -> FetchResponse:
    return FetchResponse(
        url=url, status=status, reason="OK", headers=headers or [], body=body,
        ip="93.184.216.34", elapsed_ms=1, **kwargs,
    )


def secure_headers() -> list[tuple[str, str]]:
    return [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "geolocation=()"),
        ("X-Frame-Options", "DENY"),
        ("Strict-Transport-Security", "max-age=31536000"),
    ]


@pytest.fixture(scope="module")
def scanned_lab(vuln_lab):
    ctx = build_context(vuln_lab.url)
    run_recon(ctx)
    run_surface(ctx)
    return ctx


# -- headers ---------------------------------------------------------------
def test_headers_missing_on_vulnerable_lab(scanned_lab):
    findings = headers_config.run(scanned_lab)
    titles = [f.title for f in findings]
    assert any("Content-Security-Policy" in title for title in titles)
    assert any("Clickjacking" in title for title in titles)
    assert any("plain HTTP" in title for title in titles)
    assert all(f.status == "informational" for f in findings)
    assert all(f.severity in {"info", "low"} for f in findings)


def test_headers_none_when_all_present():
    ctx = build_context("http://localhost:1")
    ctx.root = make_response(headers=secure_headers())
    assert headers_config.run(ctx) == []


def test_headers_banner_disclosure_is_informational():
    ctx = build_context("http://localhost:1")
    ctx.root = make_response(headers=secure_headers() + [("Server", "nginx/1.2.3")])
    findings = headers_config.run(ctx)
    assert len(findings) == 1
    assert findings[0].severity == "info"
    assert "fingerprint" in findings[0].tags


# -- cookies ---------------------------------------------------------------
def test_cookie_attributes_observed_on_lab(scanned_lab):
    findings = cookies.run(scanned_lab)
    titles = " ".join(f.title for f in findings)
    assert "HttpOnly" in titles
    assert "SameSite" in titles
    assert all(f.status == "informational" for f in findings)


def test_secure_cookie_is_not_flagged():
    ctx = build_context("http://localhost:1")
    ctx.root = make_response(
        url="https://example.com/",
        headers=[("Set-Cookie", "sid=abc; Secure; HttpOnly; SameSite=Strict; Path=/")],
    )
    assert cookies.run(ctx) == []


def test_parse_set_cookie():
    name, attrs = cookies.parse_set_cookie("session=abc; Path=/; HttpOnly; SameSite=Lax")
    assert name == "session"
    assert attrs["path"] == "/"
    assert "httponly" in attrs
    assert attrs["samesite"] == "Lax"


# -- CORS ------------------------------------------------------------------
def test_cors_reflection_with_credentials(scanned_lab):
    findings = cors.run(scanned_lab)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "high"
    # v3: detectors emit candidates; confirmation happens in verification.
    assert finding.status == "suspected"
    assert "cors-reflect" in finding.tags
    assert finding.evidence[0]["access_control_allow_credentials"] is True
    # Canonical root URL so benchmark/report matching uses a stable path.
    assert urlsplit(finding.url).path == "/"


def test_cors_absent_on_clean_lab(clean_lab):
    ctx = build_context(clean_lab.url)
    ctx.get(clean_lab.url + "/")
    assert cors.run(ctx) == []


# -- directory listing -----------------------------------------------------
def test_directory_listing_detected():
    ctx = build_context("http://localhost:1")
    url = "http://localhost:1/files/"
    ctx.cache[url] = make_response(url=url, headers=[("Content-Type", "text/html")],
                                   body=b"<pre>Parent Directory</pre>")
    ctx.surface = {"pages": [{"url": url, "status": 200, "title": "Index of /files",
                              "error": None}]}
    findings = listing.run(ctx)
    assert len(findings) == 1 and findings[0].severity == "low"


def test_directory_listing_absent_on_normal_page():
    ctx = build_context("http://localhost:1")
    url = "http://localhost:1/dashboard"
    ctx.cache[url] = make_response(url=url, headers=[("Content-Type", "text/html")],
                                   body=b"<html><body>dashboard</body></html>")
    ctx.surface = {"pages": [{"url": url, "status": 200, "title": "Dashboard",
                              "error": None}]}
    assert listing.run(ctx) == []


# -- exposure --------------------------------------------------------------
def test_exposed_env_and_git_detected_with_redaction(scanned_lab):
    findings = exposure.run(scanned_lab)
    env = [f for f in findings if "Environment file" in f.title]
    assert env and env[0].severity == "critical" and env[0].status == "suspected"
    serialized = json.dumps(env[0].evidence)
    assert "SECRET_KEY=<redacted>" in serialized
    assert "super-secret-value" not in serialized
    assert any(".git" in f.title or "Git metadata" in f.title for f in findings)


def test_exposure_clean_lab(clean_lab):
    ctx = build_context(clean_lab.url)
    assert exposure.run(ctx) == []


# -- API -------------------------------------------------------------------
def test_public_openapi_spec_and_unauthenticated_endpoint(scanned_lab):
    findings = api_security.run(scanned_lab)
    docs = [f for f in findings if "api-docs" in f.tags]
    assert docs and docs[0].severity == "low"
    assert docs[0].evidence[0]["path_count"] == 2
    unauth = [f for f in findings if "unauthenticated-api" in f.tags]
    assert unauth and unauth[0].evidence[0]["top_level_keys"] == ["users"]
    assert "lab" not in json.dumps(unauth[0].evidence)


def test_api_clean_lab(clean_lab):
    ctx = build_context(clean_lab.url)
    assert api_security.run(ctx) == []


# -- auth ------------------------------------------------------------------
def test_login_form_and_admin_interface(scanned_lab):
    findings = auth.run(scanned_lab)
    tags = {tag for f in findings for tag in f.tags}
    assert "csrf" in tags
    assert "admin-interface" in tags
    assert "idor-indicator" in tags
    assert all(f.status == "informational" for f in findings)


def test_auth_clean_lab(clean_lab):
    ctx = build_context(clean_lab.url)
    assert auth.run(ctx) == []


# -- injection -------------------------------------------------------------
def test_active_injection_probes_are_suspected(scanned_lab):
    findings = injection.run(scanned_lab)
    xss = [f for f in findings if "xss-reflect" in f.tags]
    sqli = [f for f in findings if "sqli-error" in f.tags]
    ssti = [f for f in findings if "ssti" in f.tags]
    assert xss and all(f.status == "suspected" for f in xss)
    assert sqli and sqli[0].status == "suspected"
    assert ssti and ssti[0].status == "suspected"
    for finding in xss + sqli + ssti:
        assert finding.evidence[0]["request_url"].startswith("http://localhost:")


def test_passive_profile_skips_injection(vuln_lab):
    ctx = build_context(vuln_lab.url, profile="passive")
    run_recon(ctx)
    run_surface(ctx)
    findings = injection.run(ctx)
    assert findings == []
    assert any(item["module"] == "injection" for item in ctx.modules_skipped)


def test_injection_no_false_positive_on_clean(clean_lab):
    ctx = build_context(clean_lab.url)
    run_recon(ctx)
    run_surface(ctx)
    assert injection.run(ctx) == []


# -- TLS -------------------------------------------------------------------
def test_http_target_has_no_tls_findings(vuln_lab):
    ctx = build_context(vuln_lab.url)
    ctx.get(vuln_lab.url + "/")
    assert tls_config.run(ctx) == []


def test_weak_tls_protocol_and_expired_certificate():
    ctx = build_context("http://localhost:1")
    ctx.root = make_response(
        url="https://example.com/",
        tls={"version": "TLSv1", "cipher": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
             "cipher_bits": 112,
             "certificate": {"not_after": "Jan  1 00:00:00 2020 GMT"}},
    )
    findings = tls_config.run(ctx)
    titles = " ".join(f.title for f in findings)
    assert "Deprecated TLS" in titles
    assert "cipher strength" in titles
    assert "expired" in titles


# -- CMS -------------------------------------------------------------------
def test_wordpress_and_component_cves(scanned_lab):
    findings = cms.run(scanned_lab)
    cves = {f.cve for f in findings if f.cve}
    assert {"CVE-2022-21661", "CVE-2020-35489",
            "CVE-2020-11022", "CVE-2020-11023"} <= cves
    match = [f for f in findings if f.cve == "CVE-2020-35489"][0]
    assert match.severity == "critical"
    assert match.status == "suspected"
    assert match.evidence[0]["observed_version"] == "5.2"


def test_cms_clean(clean_lab):
    ctx = build_context(clean_lab.url)
    root = ctx.get(clean_lab.url + "/")
    ctx.recon = {"technologies": detect_technologies(root, root.text)}
    ctx.root = root
    assert cms.run(ctx) == []


def test_cve_findings_carry_kev_and_version_reliability(scanned_lab):
    findings = cms.run(scanned_lab)
    matches = [f for f in findings if "cve-match" in f.tags]
    assert matches
    for finding in matches:
        evidence = finding.evidence[0]
        assert isinstance(evidence["kev"], bool)
        assert evidence["version_reliability"] in {"low", "medium", "high"}
        assert evidence["references"]
    # Plugin version comes from ?ver= (cache-busting risk) -> low reliability.
    cf7 = [f for f in matches if f.cve == "CVE-2020-35489"][0]
    assert cf7.evidence[0]["version_reliability"] == "low"
    assert "cache-busting" in cf7.description
    # Core version comes from the generator meta tag -> high reliability.
    core = [f for f in matches if f.cve == "CVE-2022-21661"][0]
    assert core.evidence[0]["version_reliability"] == "high"


# -- Phase 7 regressions: one test per corrected false positive --------------
def test_generic_database_words_do_not_trigger_sqli(vuln_lab):
    # /pgword names postgresql/jdbc/sqlstate without a specific error signature.
    ctx = build_context(vuln_lab.url)
    candidates = [{"url": vuln_lab.url + "/pgword?q=hello", "name": "q",
                   "sample_value": "hello", "source": "link"}]
    findings = injection._sqli(ctx, candidates)
    assert not any("sqli-error" in f.tags for f in findings)
    # The weak 500-after-quote indicator is preserved as informational, not discarded.
    assert all(f.status == "informational" for f in findings)


def test_ssti_detection_uses_random_operands(vuln_lab):
    ctx = build_context(vuln_lab.url)
    candidates = [{"url": vuln_lab.url + "/ssti?name=hello", "name": "name",
                   "sample_value": "hello", "source": "link"}]
    first = injection._ssti(ctx, candidates)
    second = injection._ssti(ctx, candidates)
    assert first and second
    for finding in first + second:
        evidence = finding.evidence[0]
        match = re.search(r"\{\{(\d+)\*(\d+)\}\}", evidence["payload"])
        assert match, evidence["payload"]
        a, b = int(match.group(1)), int(match.group(2))
        assert 1000 <= a <= 9999 and 1000 <= b <= 9999
        assert evidence["expected_result"] == str(a * b)
        assert "7919" not in evidence["payload"]
        assert "23757" not in evidence["payload"]
    assert first[0].evidence[0]["payload"] != second[0].evidence[0]["payload"]


def test_ssti_static_product_trap_not_detected(holdout_lab):
    # /static always contains the fixed product 23757; random operands can never
    # match it, so no SSTI candidate may be raised.
    ctx = build_context(holdout_lab.url)
    candidates = [{"url": holdout_lab.url + "/static?term=hello", "name": "term",
                   "sample_value": "hello", "source": "link"}]
    assert injection._ssti(ctx, candidates) == []


def test_xss_encoded_reflection_not_detected(holdout_lab):
    # /safe HTML-escapes the marker; angle brackets never survive verbatim.
    ctx = build_context(holdout_lab.url)
    candidates = [{"url": holdout_lab.url + "/safe?term=hello", "name": "term",
                   "sample_value": "hello", "source": "link"}]
    assert injection._xss(ctx, candidates) == []


def test_exposure_ignores_soft404_pages(soft404_lab):
    ctx = build_context(soft404_lab.url)
    # The trap is real: the error body matches the composer.json signature.
    sample = ctx.get(soft404_lab.url + "/composer.json")
    assert sample.status == 200
    assert exposure._is_composer(sample.text)
    # But it is the site's varying error page, not an exposed manifest.
    assert exposure.run(ctx) == []
