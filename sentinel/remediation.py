"""Remediation guidance: explain root cause and safe fixes, never modify the target.

Guidance is advisory only. Sentinel never applies changes to the assessed site;
every entry tells the owner what to change, where, and how to verify the fix
themselves (or with a follow-up assessment).
"""
from __future__ import annotations

from typing import Any

from .models import SEVERITY_ORDER

MATERIAL_STATES = {"confirmed", "suspected", "inconclusive", "unable_to_verify"}

NOTE = (
    "Guidance only. Sentinel never modifies the target. Apply fixes in your own "
    "environment, then re-run an assessment to check the result."
)

# Per-category guidance. "plain_ar" is a short non-technical Arabic summary used
# by the simple view; the technical fields stay in English for precision.
CATALOG: dict[str, dict[str, Any]] = {
    "injection": {
        "title": "Injection flaws (XSS / SQLi / SSTI)",
        "plain_ar": "الموقع قد يعيد إدخال الزائر إلى الصفحة أو إلى قاعدة البيانات دون معالجة آمنة، ما قد يسمح بحقن أوامر أو سرقة جلسات.",
        "action_ar": "افصل إدخال الزائر عن الأوامر والاستعلامات: استخدم استعلامات مُعامَلة وترميزاً آمناً للمخرجات، ثم أعد الفحص للتأكد.",
        "root_cause": (
            "User-controlled input reaches an interpreter (HTML/JavaScript, SQL, or a "
            "template engine) without context-appropriate encoding or parameterisation."
        ),
        "fix": [
            "Encode output for the exact context it lands in (HTML body, attribute, JavaScript, URL).",
            "Use parameterised queries / prepared statements for every database access; never concatenate input into SQL.",
            "Never render user input as template source; use logic-less templates or a sandboxed environment.",
            "Deploy a strict Content-Security-Policy as defence in depth.",
        ],
        "config_example": (
            "# nginx: defence-in-depth CSP (tune to your app, test before enforcing)\n"
            "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\" always;"
        ),
        "references": [
            "https://owasp.org/www-community/attacks/xss/",
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.html",
        ],
        "verify": [
            "Re-run the assessment with the same profile and scope after the fix.",
            "The reflection/SQL-error/template findings should no longer reproduce; check the comparison tab for resolved_verified vs not_observed.",
        ],
    },
    "configuration": {
        "title": "Security configuration and headers",
        "plain_ar": "إعدادات الحماية في الخادم أو التطبيق ناقصة (مثل ترويسات الأمان)، ما يترك المتصفح بلا حماية إضافية.",
        "action_ar": "أضف ترويسات الأمان الناقصة وأغلق المسارات والملفات الحساسة في إعدادات الخادم، ثم أعد الفحص للتحقق.",
        "root_cause": (
            "Security-relevant response headers or server settings are missing or "
            "permissive. A missing header is hardening guidance, not proof of an "
            "exploitable vulnerability."
        ),
        "fix": [
            "Add the missing headers at the web server or application layer.",
            "Remove server version banners and default error pages that leak stack details.",
            "Disable directory listing and unused HTTP methods.",
        ],
        "config_example": (
            "# nginx example\n"
            "add_header X-Content-Type-Options \"nosniff\" always;\n"
            "add_header X-Frame-Options \"SAMEORIGIN\" always;\n"
            "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
            "server_tokens off;\n"
            "autoindex off;"
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers",
        ],
        "verify": [
            "Request the affected URL and inspect response headers (browser dev tools or curl -I).",
            "Re-run the assessment; header findings should disappear from the new run.",
        ],
    },
    "tls": {
        "title": "TLS / certificate configuration",
        "plain_ar": "إعدادات التشفير (HTTPS) ضعيفة أو الشهادة غير سليمة، ما قد يسمح بالتنصت على الاتصال.",
        "action_ar": "حدّث إعدادات TLS وأوقف البروتوكولات والخوارزميات القديمة وتأكد من سلامة الشهادة، ثم أعد الفحص.",
        "root_cause": (
            "The TLS endpoint accepts obsolete protocol versions/cipher suites, or the "
            "certificate chain/hostname/expiry is misconfigured."
        ),
        "fix": [
            "Enable TLS 1.2 and 1.3 only; disable SSLv3, TLS 1.0 and 1.1.",
            "Use a certificate from a trusted CA that matches the hostname and is not expired.",
            "Serve the full certificate chain and redirect HTTP to HTTPS.",
        ],
        "config_example": (
            "# nginx example\n"
            "ssl_protocols TLSv1.2 TLSv1.3;\n"
            "ssl_prefer_server_ciphers on;"
        ),
        "references": [
            "https://wiki.mozilla.org/Security/Server_Side_TLS",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
        "verify": [
            "Check the endpoint with a TLS checker (e.g. SSL Labs) or openssl s_client.",
            "Re-run the assessment; TLS findings are re-verified by a fresh handshake.",
        ],
    },
    "access_control": {
        "title": "Access control and exposed interfaces",
        "plain_ar": "صفحات أو ملفات إدارية أو حساسة متاحة بدون تسجيل دخول، ما قد يكشف بيانات أو وظائف داخلية.",
        "action_ar": "قيّد الوصول إلى الصفحات والملفات الإدارية بالمصادقة والصلاحيات المناسبة، ثم أعد الفحص.",
        "root_cause": (
            "Sensitive paths (admin panels, directory listings, backup/config files) "
            "are reachable without authentication or authorisation checks."
        ),
        "fix": [
            "Require authentication and role checks on every administrative route, server-side.",
            "Remove or move sensitive files (.env, .git, backups) out of the web root.",
            "Disable directory listing; return 403/404 for unauthorised paths.",
        ],
        "config_example": (
            "# nginx: block dotfiles and backups\n"
            "location ~ /\\.(git|env) { deny all; }\n"
            "location ~* \\.(bak|sql|old)$ { deny all; }"
        ),
        "references": [
            "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
        ],
        "verify": [
            "Open the affected URL in a private browser window without logging in; it must not return the sensitive content.",
            "Re-run the assessment and confirm the exposure finding no longer reproduces.",
        ],
    },
    "api": {
        "title": "API exposure and documentation",
        "plain_ar": "واجهات API أو وثائقها مكشوفة للعامة، ما يسهّل على المهاجم فهم النظام وتجربة نقاط ضعيفة.",
        "action_ar": "ضع مصادقة وصلاحيات على واجهات API وأوقف نشر الوثائق للعامة إن لم يكن مقصوداً، ثم أعد الفحص.",
        "root_cause": (
            "API documentation (OpenAPI/Swagger) or data endpoints are publicly "
            "reachable without authentication, revealing structure or data."
        ),
        "fix": [
            "Restrict API documentation to authenticated/internal users or disable it in production.",
            "Require authentication and per-object authorisation on data endpoints.",
            "Return only the fields each caller is allowed to see.",
        ],
        "config_example": None,
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0x11-t10/",
            "https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html",
        ],
        "verify": [
            "Request the documentation/data URL without credentials; it must be denied.",
            "Re-run the assessment; unauthenticated-API findings should stop reproducing.",
        ],
    },
    "authentication": {
        "title": "Authentication and session handling",
        "plain_ar": "إعدادات تسجيل الدخول أو الجلسات غير آمنة (مثل كوكيز بلا حماية)، ما قد يعرّض الحسابات للاختطاف.",
        "action_ar": "فعّل حماية الكوكيز (HttpOnly وSecure وSameSite) وأضف رموز منع CSRF لنماذج الدخول، ثم أعد الفحص.",
        "root_cause": (
            "Session cookies lack Secure/HttpOnly/SameSite attributes, or login "
            "flows expose weaknesses observable without attacking them."
        ),
        "fix": [
            "Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies.",
            "Enforce HTTPS on all authenticated pages.",
            "Add rate limiting and lockout on login endpoints (server-side).",
        ],
        "config_example": (
            "# Example Set-Cookie attribute set\n"
            "Set-Cookie: session=...; Path=/; Secure; HttpOnly; SameSite=Lax"
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
        ],
        "verify": [
            "Inspect Set-Cookie headers after login in browser dev tools.",
            "Re-run the assessment; cookie findings reflect the new headers.",
        ],
    },
    "cms": {
        "title": "CMS / component version exposure",
        "plain_ar": "مكوّنات الموقع (مثل إضافات ووردبريس أو مكتبات JavaScript) قديمة ومعروف عنها ثغرات؛ التحديث هو الحل الأساسي.",
        "action_ar": "حدّث المكوّنات والإضافات إلى أحدث إصدار آمن وأزل غير المستخدم منها، ثم أعد الفحص.",
        "root_cause": (
            "A detected component version falls inside a published CVE range. This is "
            "a version-based indicator; it does not prove the target is exploitable."
        ),
        "fix": [
            "Update the CMS core, plugins/themes and JavaScript libraries to the latest supported versions.",
            "Remove unused plugins/themes and components entirely.",
            "Hide version query strings and generator meta tags where possible (reduces fingerprinting, not a fix by itself).",
            "Prioritise entries flagged in the CISA KEV catalog — they are known to be exploited in the wild.",
        ],
        "config_example": None,
        "references": [
            "https://wordpress.org/documentation/article/updating-wordpress/",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "https://nvd.nist.gov/",
        ],
        "verify": [
            "Check the installed version in the CMS admin dashboard after updating.",
            "Re-run the assessment; the CVE match should disappear once the version is outside the affected range.",
        ],
    },
    "information_disclosure": {
        "title": "Information disclosure",
        "plain_ar": "الموقع يكشف تفاصيل داخلية (أخطاء تقنية، ملفات، مسارات) تساعد المهاجم على التخطيط لهجوم أدق.",
        "action_ar": "أزل الملفات والأخطاء المكشوفة من بيئة الإنتاج وأوقف عرض التفاصيل التقنية للزوار، ثم أعد الفحص.",
        "root_cause": (
            "Verbose errors, exposed files or metadata reveal internal details "
            "(stack traces, paths, configuration) to unauthenticated visitors."
        ),
        "fix": [
            "Return generic error pages in production; log details server-side only.",
            "Remove sensitive files from the web root and block access at the server.",
            "Strip internal paths/versions from responses and comments.",
        ],
        "config_example": (
            "# nginx: generic error pages\n"
            "error_page 500 502 503 504 /50x.html;\n"
            "location = /50x.html { root /usr/share/nginx/html; internal; }"
        ),
        "references": [
            "https://owasp.org/www-community/attacks/Information_exposure_through_query_strings_in_url",
            "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
        ],
        "verify": [
            "Trigger the same request and confirm the response no longer contains internal details.",
            "Re-run the assessment; disclosure findings should stop reproducing.",
        ],
    },
}

# Tag-specific refinements for injection findings.
TAG_REFINEMENT: dict[str, dict[str, str]] = {
    "xss": {
        "focus": "Cross-site scripting (reflected input observed; execution not assumed).",
        "first_step": "Encode the reflected parameter for its HTML context and add a strict CSP.",
    },
    "sqli": {
        "focus": "SQL injection indicators (database errors or behaviour differences).",
        "first_step": "Switch the affected query to parameterised statements; never concatenate input.",
    },
    "ssti": {
        "focus": "Server-side template injection indicators.",
        "first_step": "Stop passing user input into template source; use fixed templates with escaped variables.",
    },
    "cors": {
        "focus": "Cross-origin resource sharing policy.",
        "first_step": "Replace wildcard/reflected origins with an explicit allowlist; never combine ACAO:* with credentials.",
    },
}

_FALLBACK = {
    "title": "General security hardening",
    "plain_ar": "راجع النتيجة التقنية أدناه وطبّق الإصلاح المقترح في بيئتك، ثم أعد الفحص للتأكد.",
    "action_ar": "راجع النتيجة مع المطبّق وطبّق الإصلاح المقترح في بيئتك، ثم أعد الفحص للتأكد.",
    "root_cause": "See the finding description and evidence for the specific observation.",
    "fix": ["Review the finding's remediation field and evidence.", "Apply the fix in your own environment."],
    "config_example": None,
    "references": ["https://owasp.org/www-project-top-ten/"],
    "verify": ["Re-run the assessment and compare results."],
}


def guidance_for(finding: dict) -> dict:
    """Build guidance for one finding dict (as returned by Store.get_findings)."""
    entry = CATALOG.get(finding.get("category", ""), _FALLBACK)
    tags = finding.get("tags") or []
    refinement = next((TAG_REFINEMENT[t] for t in tags if t in TAG_REFINEMENT), None)
    result = {
        "finding_id": finding.get("id", ""),
        "category": finding.get("category", ""),
        "title": entry["title"],
        "plain_ar": entry["plain_ar"],
        "action_ar": entry["action_ar"],
        "root_cause": entry["root_cause"],
        "fix": list(entry["fix"]),
        "config_example": entry["config_example"],
        "references": list(entry["references"]),
        "verify": list(entry["verify"]),
        "note": NOTE,
    }
    if refinement:
        result["focus"] = refinement["focus"]
        result["first_step"] = refinement["first_step"]
    if finding.get("cve"):
        result["cve"] = finding["cve"]
        result["references"] = [f"https://nvd.nist.gov/vuln/detail/{finding['cve']}"] + result["references"]
    return result


def plan(findings: list[dict]) -> dict:
    """Grouped, prioritised remediation plan for material findings only."""
    groups: dict[str, list[dict]] = {}
    for finding in findings:
        if finding.get("status") not in MATERIAL_STATES:
            continue
        groups.setdefault(finding.get("category", "other"), []).append(finding)

    ordered = sorted(
        groups.items(),
        key=lambda item: min(SEVERITY_ORDER.get(f.get("severity", "info"), 9) for f in item[1]),
    )
    steps = []
    for category, items in ordered[:10]:
        items.sort(key=lambda f: (SEVERITY_ORDER.get(f.get("severity", "info"), 9), f.get("id", "")))
        entry = CATALOG.get(category, _FALLBACK)
        steps.append({
            "category": category,
            "title": entry["title"],
            "plain_ar": entry["plain_ar"],
            "priority": items[0].get("severity", "info"),
            "finding_ids": [f.get("id", "") for f in items],
            "guidance": guidance_for(items[0]),
            "finding_count": len(items),
        })
    return {
        "steps": steps,
        "material_findings": sum(len(items) for items in groups.values()),
        "note": NOTE,
    }