"""Professional report generation: standalone HTML, JSON, CSV and PDF."""
from __future__ import annotations

import csv
import html
import io
import json
import re
from datetime import datetime, timezone
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from xml.sax.saxutils import escape as xml_escape

from . import __version__, remediation
from .store import Store

SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#64748b",
}
STATUS_COLORS = {
    "confirmed": "#059669",
    "suspected": "#d97706",
    "informational": "#475569",
    "unable_to_verify": "#7c3aed",
    "false_positive": "#94a3b8",
    "rejected": "#94a3b8",
    "inconclusive": "#a78bfa",
}


def e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def _badge(text: Any, color: str) -> str:
    return (f'<span class="badge" style="background:{color}1f;color:{color};'
            f'border:1px solid {color}55">{e(text)}</span>')


def _md_to_html(text: str) -> str:
    """Small, safe Markdown subset renderer (escapes first, no raw HTML)."""
    if not text:
        return ""
    output: list[str] = []
    in_list = False
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        escaped = e(line)
        if re.match(r"^#{1,6}\s", line):
            level = len(line) - len(line.lstrip("#"))
            content = e(line.lstrip("#").strip())
            output.append(f"<h{level}>{content}</h{level}>")
            in_list = False
        elif re.match(r"^\s*[-*]\s+", line):
            content = e(re.sub(r"^\s*[-*]\s+", "", line))
            if not in_list:
                output.append("<ul>")
                in_list = True
            output.append(f"<li>{content}</li>")
        elif not line.strip():
            if in_list:
                output.append("</ul>")
                in_list = False
        else:
            if in_list:
                output.append("</ul>")
                in_list = False
            escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
            escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
            output.append(f"<p>{escaped}</p>")
    if in_list:
        output.append("</ul>")
    return "\n".join(output)


def _evidence_block(evidence: list[dict]) -> str:
    if not evidence:
        return "<p class='muted'>No evidence recorded.</p>"
    blocks = []
    for item in evidence:
        pretty = json.dumps(item, indent=2, ensure_ascii=False)
        blocks.append(f"<pre>{e(pretty[:4000])}</pre>")
    return "".join(blocks)


def _verification_block(finding: dict) -> str:
    history = finding.get("verification_history") or []
    parts = []
    if finding.get("state_reason"):
        parts.append(f"<p class='muted'>{e(finding['state_reason'])}</p>")
    if history:
        rows = "".join(
            f"<li><b>{e(item.get('stage', ''))}</b> · {e(item.get('method', ''))} → "
            f"{e(item.get('result', ''))}: {e(item.get('explanation', ''))}"
            f"{(' <code>' + e(', '.join(item.get('evidence_refs', []))) + '</code>') if item.get('evidence_refs') else ''}</li>"
            for item in history
        )
        parts.append(f"<ul class='muted'>{rows}</ul>")
    breakdown = finding.get("confidence_breakdown") or []
    if breakdown:
        rows = "".join(
            f"<li>{e(item.get('factor', ''))}: {e(item.get('awarded', 0))}/{e(item.get('weight', 0))} — {e(item.get('reason', ''))}</li>"
            for item in breakdown
        )
        parts.append(f"<p class='muted'>Confidence score: {e(finding.get('confidence_score', 0))}/100</p><ul class='muted'>{rows}</ul>")
    return "".join(parts)


def _finding_card(finding: dict) -> str:
    color = SEVERITY_COLORS.get(finding["severity"], "#64748b")
    status_color = STATUS_COLORS.get(finding["status"], "#475569")
    meta = [
        ("الفئة", finding.get("category", "")),
        ("الثقة", finding.get("confidence", "")),
        ("CVSS", finding.get("cvss") if finding.get("cvss") is not None else "—"),
        ("CWE", finding.get("cwe") or "—"),
        ("CVE", finding.get("cve") or "—"),
        ("OWASP", finding.get("owasp") or "—"),
        ("الطريقة", finding.get("method", "GET")),
    ]
    meta_html = "".join(
        f"<div class='meta-item'><span>{e(label)}</span><b>{e(value)}</b></div>"
        for label, value in meta
    )
    return f"""
    <article class="finding" id="{e(finding['id'])}">
      <header>
        <div>
          <div class="finding-id">{e(finding['id'])}</div>
          <h3>{e(finding['title'])}</h3>
        </div>
        <div class="badges">
          {_badge(finding['severity_label'], color)}
          {_badge(finding['status_label'], status_color)}
        </div>
      </header>
      <div class="meta">{meta_html}</div>
      <p class="url">{e(finding.get('url', ''))}</p>
      <h4>الوصف</h4><p>{e(finding.get('description', ''))}</p>
      <h4>التأثير المحتمل</h4><p>{e(finding.get('impact', ''))}</p>
      <h4>طريقة الكشف</h4><p>{e(finding.get('detection_method', ''))}</p>
      {f"<h4>التحقق</h4><p>{e(finding.get('validated_by'))}</p>" if finding.get("validated_by") else ""}
      {_verification_block(finding)}
      <h4>الدليل التقني</h4>
      {_evidence_block(finding.get('evidence', []))}
      <h4>التوصيات</h4><p>{e(finding.get('remediation', ''))}</p>
    </article>
    """


def _chain_card(chain: dict) -> str:
    steps = "".join(
        f"<li><code>{e(step['finding_id'])}</code> — {e(step['title'])} "
        f"({e(step['status'])} / {e(step['severity'])})</li>"
        for step in chain.get("steps", [])
    )
    return f"""
    <div class="chain">
      <h4>{e(chain['id'])} — {e(chain['title'])} {_badge(chain['status'], STATUS_COLORS.get(chain['status'], '#475569'))}</h4>
      <p>{e(chain.get('narrative', ''))}</p>
      <ol>{steps}</ol>
      <p class="muted">{e(chain.get('note', ''))}</p>
    </div>
    """


def _remediation_html(findings: list[dict]) -> str:
    plan = remediation.plan(findings)
    if not plan["steps"]:
        return ("<div class='card'><p class='muted'>لا توجد نتائج تستدعي خطة إصلاح. "
                "غياب النتائج لا يعني أن الهدف آمن.</p></div>")
    cards = []
    for step in plan["steps"]:
        guidance = step["guidance"]
        fixes = "".join(f"<li>{e(item)}</li>" for item in guidance["fix"])
        refs = "".join(
            f"<li><a href='{e(ref)}' rel='noopener noreferrer'>{e(ref)}</a></li>"
            for ref in guidance["references"][:4]
        )
        verify = "".join(f"<li>{e(item)}</li>" for item in guidance["verify"])
        example = (f"<h4>مثال إعداد آمن</h4><pre>{e(guidance['config_example'])}</pre>"
                   if guidance.get("config_example") else "")
        cards.append(f"""
    <div class="card">
      <h3>{e(step['title'])} {_badge(step['priority'], SEVERITY_COLORS.get(step['priority'], '#64748b'))}</h3>
      <p>{e(step['plain_ar'])}</p>
      <p class="muted">النتائج: {e(', '.join(step['finding_ids']))}</p>
      <h4>السبب الجذري</h4><p>{e(guidance['root_cause'])}</p>
      <h4>خطوات الإصلاح</h4><ol>{fixes}</ol>
      {example}
      <h4>كيف تتحقق بنفسك</h4><ul>{verify}</ul>
      <h4>مراجع رسمية</h4><ul class="muted">{refs}</ul>
    </div>""")
    return (f"<p class='muted'>{e(plan['note'])}</p>" + "".join(cards))


def build_html(record: dict, findings: list[dict], surface: dict | None = None) -> str:
    summary = record.get("summary") or {}
    ai = record.get("ai") or {}
    coverage = summary.get("coverage", {})
    chains = summary.get("chains", [])
    counts = summary.get("severity_counts", {})
    created = record.get("created_at", "")
    profile = record.get("profile", "")

    cards = "".join(
        f"<div class='stat'><span>{e(label)}</span><b style='color:{SEVERITY_COLORS[key]}'>{counts.get(key, 0)}</b></div>"
        for key, label in (("critical", "Critical"), ("high", "High"), ("medium", "Medium"),
                           ("low", "Low"), ("info", "Informational"))
    )

    dist_total = max(sum(counts.values()), 1)
    bars = "".join(
        f"<div class='bar-row'><span>{e(key)}</span>"
        f"<div class='bar'><i style='width:{counts.get(key, 0) / dist_total * 100:.1f}%;"
        f"background:{SEVERITY_COLORS[key]}'></i></div>"
        f"<b>{counts.get(key, 0)}</b></div>"
        for key in ("critical", "high", "medium", "low", "info")
    )

    findings_html = "".join(_finding_card(f) for f in findings) or (
        "<p class='muted'>لا توجد نتائج مسجلة. غياب النتائج لا يعني أن الهدف آمن.</p>"
    )
    chains_html = "".join(_chain_card(c) for c in chains) or (
        "<p class='muted'>لم يتم ربط أي سلسلة هجوم محتملة من النتائج الحالية.</p>"
    )
    limitations = "".join(f"<li>{e(item)}</li>" for item in summary.get("limitations", []))
    skipped = "".join(
        f"<li>{e(item.get('module'))}: {e(item.get('reason'))}</li>"
        for item in coverage.get("modules_skipped", [])
    ) or "<li>لا توجد وحدات متجاوزة.</li>"
    warnings = "".join(f"<li>{e(item)}</li>" for item in coverage.get("warnings", [])) or "<li>—</li>"

    ai_html = _md_to_html(ai.get("narrative", ""))
    hypotheses = "".join(
        f"<li><b>{e(h['id'])}</b> ({e(', '.join(h['basis']))}): {e(h['statement'])} "
        f"<span class='muted'>— {e(h.get('suggested_safe_validation', ''))}</span></li>"
        for h in ai.get("hypotheses", [])
    ) or "<li>لا توجد فرضيات غير محققة.</li>"
    fp_items = "".join(
        f"<li><code>{e(item['finding_id'])}</code>: {e(item['reason'])}</li>"
        for item in ai.get("false_positive_candidates", [])
    ) or "<li>لا توجد مرشحات ثابتة إيجابية محددة.</li>"

    target = e(record.get("target_url", ""))
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    return f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sentinel AI — تقرير أمني — {target}</title>
<style>
:root {{ color-scheme: light; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; font-family: "Segoe UI", Tahoma, Arial, sans-serif; background:#f1f5f9; color:#0f172a; line-height:1.65; }}
.page {{ max-width: 1000px; margin: 0 auto; padding: 32px 24px 64px; }}
header.cover {{ background: linear-gradient(135deg,#0b1220,#13233c); color:#e2e8f0; border-radius:18px; padding:30px 32px; }}
header.cover h1 {{ margin:0 0 6px; font-size:28px; letter-spacing:.5px; }}
header.cover .sub {{ color:#94a3b8; font-size:14px; }}
header.cover .target {{ margin-top:16px; font-size:20px; direction:ltr; text-align:left; color:#67e8f9; word-break:break-all; }}
.cover-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-top:20px; }}
.cover-grid div {{ background:#ffffff12; border:1px solid #ffffff1f; border-radius:10px; padding:10px 12px; }}
.cover-grid span {{ display:block; color:#94a3b8; font-size:12px; }}
.cover-grid b {{ font-size:14px; color:#e2e8f0; direction:ltr; display:block; text-align:left; }}
h2 {{ font-size:20px; margin:34px 0 14px; border-right:4px solid #0891b2; padding-right:10px; }}
h3 {{ margin:0; font-size:17px; }}
h4 {{ margin:16px 0 6px; font-size:13px; color:#475569; text-transform:uppercase; letter-spacing:.4px; }}
.card {{ background:#fff; border:1px solid #e2e8f0; border-radius:14px; padding:20px 22px; margin-bottom:16px; }}
.stats {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:12px; }}
.stat {{ background:#fff; border:1px solid #e2e8f0; border-radius:12px; padding:14px; text-align:center; }}
.stat span {{ display:block; color:#64748b; font-size:12px; }}
.stat b {{ font-size:26px; }}
.bar-row {{ display:grid; grid-template-columns:90px 1fr 34px; gap:10px; align-items:center; margin:6px 0; font-size:13px; }}
.bar {{ background:#e2e8f0; border-radius:99px; height:10px; overflow:hidden; }}
.bar i {{ display:block; height:100%; border-radius:99px; }}
.badge {{ display:inline-block; padding:2px 10px; border-radius:99px; font-size:11.5px; font-weight:600; margin-right:4px; }}
.finding {{ background:#fff; border:1px solid #e2e8f0; border-radius:14px; padding:20px; margin-bottom:18px; }}
.finding header {{ display:flex; justify-content:space-between; gap:16px; align-items:flex-start; flex-wrap:wrap; }}
.finding-id {{ color:#0891b2; font-size:12px; font-weight:700; letter-spacing:.6px; }}
.meta {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:8px; margin:14px 0; }}
.meta-item {{ background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:6px 10px; font-size:12px; }}
.meta-item span {{ color:#64748b; display:block; font-size:11px; }}
.meta-item b {{ direction:ltr; display:block; text-align:left; word-break:break-word; }}
.url {{ direction:ltr; text-align:left; background:#0f172a; color:#7dd3fc; padding:8px 12px; border-radius:8px; font-family:Consolas,monospace; font-size:12px; word-break:break-all; }}
pre {{ direction:ltr; text-align:left; background:#0f172a; color:#cbd5e1; padding:12px 14px; border-radius:10px; overflow:auto; font-size:11.5px; line-height:1.5; max-height:320px; }}
code {{ background:#e2e8f0; border-radius:5px; padding:1px 5px; font-size:12px; direction:ltr; unicode-bidi:embed; }}
.muted {{ color:#64748b; font-size:12.5px; }}
.chain {{ background:#fff; border:1px solid #e2e8f0; border-right:4px solid #f59e0b; border-radius:12px; padding:16px 18px; margin-bottom:12px; }}
.chain h4 {{ margin-top:0; }}
.two {{ display:grid; grid-template-columns:1fr 1fr; gap:16px; }}
@media (max-width: 760px) {{ .two {{ grid-template-columns:1fr; }} }}
footer {{ margin-top:40px; color:#64748b; font-size:12px; border-top:1px solid #cbd5e1; padding-top:14px; }}
@media print {{ body {{ background:#fff; }} .page {{ max-width:100%; padding:0; }} .card, .finding {{ break-inside:avoid; }} }}
</style>
</head>
<body>
<div class="page">
  <header class="cover">
    <h1>🛡️ Sentinel AI — تقرير تقييم أمني</h1>
    <div class="sub">Autonomous Security Research Platform · v{__version__} · Non-destructive assessment</div>
    <div class="target">{target}</div>
    <div class="cover-grid">
      <div><span>Assessment ID</span><b>{e(record['id'])}</b></div>
      <div><span>التاريخ</span><b>{e(created)}</b></div>
      <div><span>الملف</span><b>{e(profile)}</b></div>
      <div><span>التفويض</span><b>{e(record.get('authorized_by', ''))}</b></div>
      <div><span>درجة التقييم</span><b>{e(summary.get('risk_score', 0))} / 100</b></div>
      <div><span>الحالة</span><b>{e(record.get('status', ''))}</b></div>
    </div>
  </header>

  <h2>الملخص التنفيذي</h2>
  <div class="card">
    <p><b>{e(summary.get('rating', '—'))}</b></p>
    <div class="stats">{cards}</div>
    <div style="margin-top:18px">{bars}</div>
    <p class="muted">{e(summary.get('statement', ''))}</p>
  </div>

  <h2>النطاق والتغطية</h2>
  <div class="card two">
    <div>
      <h4>النطاق المصرح</h4>
      <p class="muted" style="direction:ltr;text-align:left">
        hosts: {e(', '.join(coverage.get('scope', {}).get('allowed_hosts', [])))}<br>
        paths: {e(', '.join(coverage.get('scope', {}).get('allowed_paths', [])))}<br>
        denied: {e(', '.join(coverage.get('scope', {}).get('denied_paths', [])) or '—')}<br>
        ports: {e(', '.join(str(p) for p in coverage.get('scope', {}).get('allowed_ports', [])))}
      </p>
      <h4>التغطية</h4>
      <p class="muted">
        صفحات: {e(coverage.get('pages_crawled', 0))} ·
        نماذج: {e(coverage.get('forms', 0))} ·
        معاملات: {e(coverage.get('parameters', 0))} ·
        نقاط نهاية: {e(coverage.get('endpoints', 0))}<br>
        طلبات: {e(coverage.get('requests_sent', 0))} / {e(coverage.get('request_budget', 0))} ·
        محجوبة: {e(coverage.get('blocked_requests', 0))} ·
        المدة: {e(coverage.get('elapsed_seconds', 0))}s
      </p>
    </div>
    <div>
      <h4>التقنيات المرصودة</h4>
      <p>{e(', '.join(coverage.get('technologies', [])) or '—')}</p>
      <h4>وحدات متجاوزة</h4>
      <ul class="muted">{skipped}</ul>
      <h4>تحذيرات</h4>
      <ul class="muted">{warnings}</ul>
    </div>
  </div>

  <h2>النتائج ({len(findings)})</h2>
  {findings_html}

  <h2>خطة الإصلاح المقترحة</h2>
  {_remediation_html(findings)}

  <h2>الترابط وسلاسل الهجوم المحتملة</h2>
  {chains_html or "<div class='card'><p class='muted'>لا توجد سلاسل.</p></div>"}

  <h2>تحليل الذكاء الاصطناعي</h2>
  <div class="card">
    <p class="muted">الوضع: {e(ai.get('mode', 'rule-based'))}</p>
    {ai_html or "<p class='muted'>لا يوجد تحليل.</p>"}
    <h4>فرضيات قابلة للاختبار</h4>
    <ul>{hypotheses}</ul>
    <h4>مرشحات النتائج الإيجابية الخاطئة</h4>
    <ul>{fp_items}</ul>
  </div>

  <h2>القيود</h2>
  <div class="card"><ul>{limitations}</ul></div>

  <footer>
    تم إنشاء هذا التقرير بواسطة Sentinel AI في {e(generated)}.
    هذا التقرير مخصص للاستخدام على الأهداف المصرح بها فقط. لا يُعد غياب النتائج دليلاً على أمان الهدف،
    ولا تُعد النتائج المؤكدة دليلاً على قابلية الاستغلال دون مراجعة يدوية.
  </footer>
</div>
</body>
</html>"""


def build_json(record: dict, findings: list[dict], surface: dict | None = None,
               audit: list[dict] | None = None) -> str:
    payload = {
        "platform": "Sentinel AI",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "assessment": {
            "id": record.get("id"),
            "target_url": record.get("target_url"),
            "host": record.get("host"),
            "profile": record.get("profile"),
            "status": record.get("status"),
            "created_at": record.get("created_at"),
            "updated_at": record.get("updated_at"),
            "authorized_by": record.get("authorized_by"),
            "program_name": record.get("program_name"),
            "policy_url": record.get("policy_url"),
            "scope": record.get("scope"),
            "summary": record.get("summary"),
            "ai": record.get("ai"),
            "error": record.get("error"),
        },
        "findings": findings,
        "remediation": remediation.plan(findings),
        "surface": surface or {},
        "audit": audit or [],
        "disclaimer": (
            "Authorized use only. Non-destructive assessment. Absence of findings does "
            "not mean the target is secure; severity scores are not a certification."
        ),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def build_csv(findings: list[dict]) -> str:
    output = io.StringIO()
    fieldnames = [
        "id", "title", "severity", "confidence", "confidence_score", "status",
        "exploitability", "category", "cvss", "cwe",
        "owasp", "cve", "url", "param", "detection_method", "validated_by",
        "state_reason", "description", "impact", "remediation", "evidence",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for finding in findings:
        row = dict(finding)
        row["evidence"] = json.dumps(finding.get("evidence", []), ensure_ascii=False)[:6000]
        writer.writerow(row)
    return output.getvalue()


def _pdf_styles():
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="Small", parent=styles["BodyText"], fontSize=8.5, leading=11,
        textColor=colors.HexColor("#475569"),
    ))
    styles.add(ParagraphStyle(
        name="Mono", parent=styles["BodyText"], fontName="Courier", fontSize=7.5,
        leading=9.5, backColor=colors.HexColor("#f1f5f9"), textColor=colors.HexColor("#0f172a"),
    ))
    styles.add(ParagraphStyle(
        name="H2Custom", parent=styles["Heading2"], fontSize=15, spaceBefore=12,
        spaceAfter=6, textColor=colors.HexColor("#0e7490"),
    ))
    styles.add(ParagraphStyle(
        name="TitleCustom", parent=styles["Title"], fontSize=24,
        textColor=colors.HexColor("#0f172a"), alignment=TA_LEFT,
    ))
    return styles


def build_pdf(record: dict, findings: list[dict]) -> bytes:
    buffer = io.BytesIO()
    styles = _pdf_styles()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm,
        topMargin=16 * mm, bottomMargin=16 * mm,
        title=f"Sentinel AI Assessment {record.get('id')}",
        author="Sentinel AI",
    )
    summary = record.get("summary") or {}
    ai = record.get("ai") or {}
    coverage = summary.get("coverage", {})
    story: list[Any] = []

    story.append(Paragraph("Sentinel AI — Security Assessment Report", styles["TitleCustom"]))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        xml_escape(record.get("target_url", "")),
        ParagraphStyle(name="Target", parent=styles["Heading3"], fontSize=13,
                       textColor=colors.HexColor("#0891b2")),
    ))
    story.append(Spacer(1, 10))
    cover_rows = [
        ["Assessment ID", record.get("id", "")],
        ["Created", record.get("created_at", "")],
        ["Profile", record.get("profile", "")],
        ["Authorized by", record.get("authorized_by", "")],
        ["Status", record.get("status", "")],
        ["Risk score", f"{summary.get('risk_score', 0)} / 100"],
        ["Rating", summary.get("rating", "")],
    ]
    cover = Table([[Paragraph(xml_escape(str(a)), styles["BodyText"]),
                    Paragraph(xml_escape(str(b)), styles["BodyText"])] for a, b in cover_rows],
                  colWidths=[45 * mm, 120 * mm])
    cover.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(cover)
    story.append(Spacer(1, 14))

    counts = summary.get("severity_counts", {})
    story.append(Paragraph("Executive summary", styles["H2Custom"]))
    story.append(Paragraph(xml_escape(summary.get("rating", "")), styles["BodyText"]))
    story.append(Spacer(1, 6))
    severity_table = Table(
        [["Critical", "High", "Medium", "Low", "Informational"],
         [counts.get("critical", 0), counts.get("high", 0), counts.get("medium", 0),
          counts.get("low", 0), counts.get("info", 0)]],
        colWidths=[33 * mm] * 5,
    )
    severity_table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
    ]))
    story.append(severity_table)
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        xml_escape("Coverage: "
                   f"{coverage.get('pages_crawled', 0)} pages, "
                   f"{coverage.get('forms', 0)} forms, "
                   f"{coverage.get('parameters', 0)} parameters, "
                   f"{coverage.get('requests_sent', 0)}/{coverage.get('request_budget', 0)} "
                   f"requests, {coverage.get('elapsed_seconds', 0)}s."),
        styles["Small"],
    ))
    story.append(Spacer(1, 6))
    story.append(Paragraph(xml_escape(summary.get("statement", "")), styles["Small"]))
    story.append(PageBreak())

    story.append(Paragraph("Findings", styles["H2Custom"]))
    if not findings:
        story.append(Paragraph("No findings were recorded for the collected evidence.", styles["BodyText"]))
    for finding in findings[:60]:
        color = SEVERITY_COLORS.get(finding["severity"], "#64748b")
        story.append(Paragraph(
            f"<font color='{color}'><b>{xml_escape(finding['severity_label'])}</b></font> · "
            f"{xml_escape(finding['id'])} · {xml_escape(finding['status_label'])} · "
            f"confidence {xml_escape(finding['confidence'])} "
            f"({finding.get('confidence_score', 0)}/100) · "
            f"exploitability {xml_escape(finding.get('exploitability', 'not_assessed'))}",
            styles["Small"],
        ))
        story.append(Paragraph(xml_escape(finding["title"]), styles["Heading3"]))
        story.append(Paragraph(
            f"<font color='#0891b2'>{xml_escape(finding.get('url', ''))}</font>",
            styles["Small"],
        ))
        story.append(Spacer(1, 3))
        story.append(Paragraph(xml_escape(finding.get("description", "")), styles["BodyText"]))
        story.append(Spacer(1, 3))
        mapping = (f"CVSS: {finding.get('cvss') if finding.get('cvss') is not None else '—'} · "
                   f"CWE: {finding.get('cwe') or '—'} · CVE: {finding.get('cve') or '—'} · "
                   f"OWASP: {finding.get('owasp') or '—'}")
        story.append(Paragraph(xml_escape(mapping), styles["Small"]))
        story.append(Spacer(1, 3))
        story.append(Paragraph("<b>Impact:</b> " + xml_escape(finding.get("impact", "")), styles["BodyText"]))
        story.append(Paragraph("<b>Detection:</b> " + xml_escape(finding.get("detection_method", "")),
                               styles["BodyText"]))
        if finding.get("validated_by"):
            story.append(Paragraph("<b>Validation:</b> " + xml_escape(finding["validated_by"]),
                                   styles["BodyText"]))
        evidence_text = json.dumps(finding.get("evidence", []), ensure_ascii=False, indent=1)[:900]
        story.append(Spacer(1, 3))
        story.append(Paragraph("<b>Evidence</b>", styles["Small"]))
        story.append(Paragraph(xml_escape(evidence_text).replace("\n", "<br/>"), styles["Mono"]))
        story.append(Paragraph("<b>Remediation:</b> " + xml_escape(finding.get("remediation", "")),
                               styles["BodyText"]))
        story.append(Spacer(1, 10))

    chains = summary.get("chains", [])
    if chains:
        story.append(PageBreak())
        story.append(Paragraph("Candidate attack chains", styles["H2Custom"]))
        for chain in chains:
            story.append(Paragraph(
                f"{xml_escape(chain['id'])} — {xml_escape(chain['title'])} "
                f"({xml_escape(chain['status'])})", styles["Heading3"]))
            story.append(Paragraph(xml_escape(chain.get("narrative", "")), styles["BodyText"]))
            for step in chain.get("steps", []):
                story.append(Paragraph(
                    f"• {xml_escape(step['finding_id'])} — {xml_escape(step['title'])} "
                    f"[{xml_escape(step['status'])}]", styles["Small"]))
            story.append(Paragraph(xml_escape(chain.get("note", "")), styles["Small"]))
            story.append(Spacer(1, 8))

    story.append(PageBreak())
    story.append(Paragraph("Remediation plan (guidance only)", styles["H2Custom"]))
    story.append(Paragraph(xml_escape(remediation.NOTE), styles["Small"]))
    story.append(Spacer(1, 6))
    plan = remediation.plan(findings)
    if not plan["steps"]:
        story.append(Paragraph("No material findings require a remediation plan. "
                               "Absence of findings is not proof of security.", styles["BodyText"]))
    for step in plan["steps"]:
        story.append(Paragraph(
            f"{xml_escape(step['title'])} — priority {xml_escape(step['priority'])} "
            f"({xml_escape(', '.join(step['finding_ids']))})", styles["Heading3"]))
        story.append(Paragraph(xml_escape(step["guidance"]["root_cause"]), styles["BodyText"]))
        for fix in step["guidance"]["fix"]:
            story.append(Paragraph(f"• {xml_escape(fix)}", styles["Small"]))
        story.append(Spacer(1, 8))

    story.append(PageBreak())
    story.append(Paragraph("Coverage and limitations", styles["H2Custom"]))
    for item in summary.get("limitations", []):
        story.append(Paragraph(f"• {xml_escape(item)}", styles["BodyText"]))
    skipped = coverage.get("modules_skipped", [])
    if skipped:
        story.append(Paragraph("Skipped modules", styles["Heading3"]))
        for item in skipped:
            story.append(Paragraph(
                f"• {xml_escape(item.get('module', ''))}: {xml_escape(item.get('reason', ''))}",
                styles["Small"]))
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "Generated by Sentinel AI. Authorized use only. This report summarises read-only "
        "evidence; it is not a security certification and must not be used as the sole "
        "basis for production decisions.", styles["Small"]))

    def _footer(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(16 * mm, 9 * mm, f"Sentinel AI · {record.get('id', '')} · authorized use only")
        canvas.drawRightString(A4[0] - 16 * mm, 9 * mm, f"Page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


REPORT_FORMATS = {
    "html": ("html", "text/html; charset=utf-8"),
    "json": ("json", "application/json; charset=utf-8"),
    "csv": ("csv", "text/csv; charset=utf-8"),
    "pdf": ("pdf", "application/pdf"),
}


def generate_report(store: Store, assessment_id: str, fmt: str) -> tuple[bytes, str, str]:
    record = store.get_assessment(assessment_id)
    if not record:
        raise LookupError("Assessment not found.")
    findings = store.get_findings(assessment_id)
    if fmt == "html":
        surface = store.get_surface(assessment_id)
        body = build_html(record, findings, surface).encode("utf-8")
    elif fmt == "json":
        surface = store.get_surface(assessment_id)
        audit = store.get_audit(assessment_id, 300)
        body = build_json(record, findings, surface, audit).encode("utf-8")
    elif fmt == "csv":
        body = ("\ufeff" + build_csv(findings)).encode("utf-8")
    elif fmt == "pdf":
        body = build_pdf(record, findings)
    else:
        raise ValueError(f"Unsupported report format: {fmt}")
    extension, mimetype = REPORT_FORMATS[fmt]
    filename = f"sentinel-{assessment_id}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M')}.{extension}"
    return body, filename, mimetype
