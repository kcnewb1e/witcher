"""Static Artifact & Malware Behavioral Flow Report generator (Markdown, HTML A4, and PDF)."""

from __future__ import annotations

import hashlib
import html
import io
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List
from urllib.parse import urlparse

# Formula-injection prefixes for CSV/spreadsheet exports (OWASP: CSV Injection)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
# Known URL shorteners / fetchers that must be defanged in reports
_URL_FETCHER_HOSTS = (
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy",
    "discord.com/api/webhooks", "api.telegram.org", "transfer.sh", "pastebin.com", "raw.githubusercontent.com",
)


def _h(val: Any) -> str:
    return html.escape(str(val or ""), quote=True)


def _sanitize_url_fetcher(url: str) -> str:
    """Detect and neutralize URL-fetcher / webhook links so reports cannot be auto-fetched by a viewer."""
    u = str(url or "").strip()
    if not u:
        return ""
    low = u.lower()
    if any(h in low for h in _URL_FETCHER_HOSTS):
        return f"[DEFANGED-FETCHER] {u}"
    return u


def _defang_text(text: str) -> str:
    """Defang URLs, IPs, and emails in report narrative fields to prevent accidental click-through."""
    s = str(text or "")
    if not s:
        return s
    # Email @ defang FIRST (before TLD defang breaks the domain)
    s = re.sub(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+)\b", r"\1[@]\2", s)
    # URL scheme defang
    s = re.sub(r"\bhttps?://", lambda m: m.group(0).replace("tt", "xx"), s)
    # IPv4 dotted defang
    s = re.sub(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b", r"\1[.]\2[.]\3[.]\4", s)
    # Domain defang (e.g. bit.ly, evil.xyz, evil.com) for known TLDs
    s = re.sub(
        r"\b([A-Za-z0-9-]+)\.(ly|xyz|top|ru|cn|su|link|click|shop|online|site|club|fun|icu|tk|ml|ga|cf|gq|pw|ws|buzz|cc|info|com|net|org|io|dev|app|co|me|gov|edu|biz|pro)\b",
        r"\1[.]\2",
        s,
    )
    # Email @ defang (second pass in case domain got defanged first)
    s = re.sub(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\[\.\][A-Za-z]{2,})\b", r"\1[@]\2", s)
    return s


def _neutralize_cell(val: Any) -> str:
    """Neutralize spreadsheet formula injection by prefixing a single quote for dangerous leading chars."""
    s = str(val or "")
    if s and s[0] in _FORMULA_PREFIXES:
        return "'" + s
    return s


def _compute_chain_of_custody(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Build a deterministic Chain of Custody block with report hash and artifact provenance."""
    case_id = str(rec.get("case_id") or "")
    sha256 = str(rec.get("sha256") or "")
    created_at = str(rec.get("created_at") or "")
    # Deterministic digest over the forensic evidence fields (not the full AI narrative)
    evidence = {
        "case_id": case_id,
        "sha256": sha256,
        "md5": str(rec.get("md5") or ""),
        "size_bytes": rec.get("size_bytes"),
        "filename": str(rec.get("filename") or ""),
        "created_at": created_at,
        "risk_score": rec.get("risk_score"),
        "verdict": str(rec.get("verdict") or ""),
        "embedded_urls": rec.get("embedded_urls") or [],
        "embedded_ips": rec.get("embedded_ips") or [],
        "yara_draft": str(rec.get("yara_draft") or ""),
    }
    evidence_digest = hashlib.sha256(
        json.dumps(evidence, sort_keys=True, ensure_ascii=True, default=str).encode("utf-8")
    ).hexdigest()
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "case_id": case_id,
        "artifact_sha256": sha256,
        "artifact_size_bytes": rec.get("size_bytes"),
        "artifact_filename": rec.get("filename"),
        "collected_at_utc": created_at,
        "report_generated_at_utc": generated_at,
        "evidence_digest_sha256": evidence_digest,
        "integrity_note": "Evidence digest covers case_id, hashes, filename, verdict, IOCs, and YARA rule; recompute to verify report tamper.",
    }


def generate_artifact_markdown(rec: Dict[str, Any]) -> str:
    lines: List[str] = [
        f"# Witcher Artifact Flow Report: {rec.get('filename', 'artifact')}",
        "",
        f"- **Case ID**: `{rec.get('case_id')}`",
        f"- **Verdict**: **{rec.get('verdict')}** (`{rec.get('risk_score')}/100`)",
        f"- **Ecosystem / Kind**: {rec.get('file_kind')} (`{rec.get('ecosystem')}`)",
        f"- **Magic**: `{rec.get('file_magic')}`",
        f"- **Architecture / Runtime**: {rec.get('arch') or '-'} / {rec.get('compiler_or_runtime') or '-'}",
        f"- **Entropy**: `{rec.get('overall_entropy')}` (Packed suspect: `{rec.get('packed_suspect')}`)",
        f"- **Size**: `{rec.get('size_bytes')}` bytes",
        f"- **SHA-256**: `{rec.get('sha256')}`",
        f"- **MD5**: `{rec.get('md5') or '-'}`",
        f"- **ImpHash**: `{rec.get('imphash') or '-'}`",
        f"- **AI Engine**: `{rec.get('ai_mode')}`",
        "",
    ]
    coc = _compute_chain_of_custody(rec)
    lines.extend([
        "## 0. Chain of Custody & Evidence Integrity",
        f"- **Case ID**: `{coc['case_id']}`",
        f"- **Artifact SHA-256**: `{coc['artifact_sha256']}`",
        f"- **Artifact Size**: `{coc['artifact_size_bytes']}` bytes",
        f"- **Collected (UTC)**: `{coc['collected_at_utc']}`",
        f"- **Report Generated (UTC)**: `{coc['report_generated_at_utc']}`",
        f"- **Evidence Digest (SHA-256)**: `{coc['evidence_digest_sha256']}`",
        f"- **Integrity Note**: {coc['integrity_note']}",
        "",
    ])
    lines.extend([
        "## 1. What Is This File?",
        _defang_text(str(rec.get("what_is_it") or rec.get("ai_summary") or "")),
        "",
        "## 2. What Does It Do? (Behavioral Flow)",
    ])
    for i, step in enumerate(rec.get("what_it_does") or [], start=1):
        lines.append(f"{i}. {_defang_text(str(step))}")

    graph = rec.get("flow_graph") or {}
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    if nodes:
        lines.extend(["", "## 3. Execution Flow Graph Steps", "| Step | Stage | Label | Detail | MITRE |", "|---:|---|---|---|---|"])
        for i, n in enumerate(nodes, start=1):
            mitre = ", ".join((n.get("ttp") or {}).get("mitre") or [])
            lines.append(f"| {i} | {_h(n.get('stage'))} | {n.get('label')} | {n.get('subtitle')} | {mitre or '-'} |")
    if edges:
        lines.extend(["", "**Edges**:"])
        by_id = {n["id"]: n.get("label", n["id"]) for n in nodes}
        for e in edges:
            lines.append(f"- `{by_id.get(e['source'], e['source'])}` --[{e.get('label')}]--> `{by_id.get(e['target'], e['target'])}`")

    dec = rec.get("decoded_layers") or []
    if dec:
        lines.extend(["", "## 4. Deobfuscated / Decoded Layers"])
        for d in dec:
            lines.append(f"### {d.get('layer')} ({d.get('source_ref') or d.get('encoding')})")
            lines.append("```text")
            lines.append(str(d.get("output") or "")[:700])
            lines.append("```")

    xor_hits = rec.get("xor_recovered") or []
    if xor_hits:
        lines.extend(["", "## 5. XOR Recovered Strings", "| Key | Offset | Recovered |", "|---|---|---|"])
        for x in xor_hits:
            lines.append(f"| `{x.get('xor_key')}` | `{x.get('offset')}` | `{str(x.get('recovered', '')).replace('|', ' ')}` |")

    secs = rec.get("sections") or []
    if secs:
        lines.extend(["", "## 6. Binary Sections", "| Name | Offset | Size | Entropy | Flags | Note |", "|---|---:|---:|---:|---|---|"])
        for s in secs[:20]:
            lines.append(f"| `{s.get('name')}` | `{hex(int(s.get('offset') or 0))}` | {s.get('size')} | {s.get('entropy')} | {''.join(s.get('flags') or [])} | {s.get('note') or '-'} |")

    caps = rec.get("capabilities") or []
    if caps:
        lines.extend(["", "## 7. Capabilities & MITRE ATT&CK", "| Indicator | Capability | Category | MITRE |", "|---|---|---|---|"])
        for c in caps[:30]:
            lines.append(f"| `{c.get('indicator')}` | {c.get('capability')} | {c.get('category')} | {c.get('mitre') or '-'} |")

    urls = rec.get("embedded_urls") or []
    ips = rec.get("embedded_ips") or []
    if urls or ips:
        lines.extend(["", "## 8. Extracted IOCs (Defanged)"])
        for u in urls:
            lines.append(f"- URL: `{_defang_text(_sanitize_url_fetcher(str(u)))}`")
        for ip in ips:
            lines.append(f"- IP: `{_defang_text(str(ip))}`")

    yara = rec.get("yara_draft") or ""
    if yara:
        lines.extend(["", "## 9. Auto-Generated YARA Rule Draft", "```yara", yara.strip(), "```"])

    return "\n".join(lines) + "\n"


def _logo_data_uri() -> str:
    """Return inline data URI for the Witcher logo (works in WeasyPrint and browsers)."""
    import base64
    from pathlib import Path

    candidates = [
        Path(__file__).resolve().parents[1] / "frontend" / "public" / "logo-light.png",
        Path(__file__).resolve().parents[1] / "frontend" / "public" / "logo.png",
    ]
    for p in candidates:
        try:
            if p.exists():
                b64 = base64.b64encode(p.read_bytes()).decode("ascii")
                mime = "image/png"
                return f"data:{mime};base64,{b64}"
        except Exception:
            continue
    return ""


def generate_artifact_html(rec: Dict[str, Any]) -> str:
    coc = _compute_chain_of_custody(rec)
    score = int(rec.get("risk_score") or 0)
    accent = "#b91c1c" if score >= 75 else ("#b45309" if score >= 45 else "#0f766e")
    badge_bg = "#fee2e2" if score >= 75 else ("#fef3c7" if score >= 45 else "#ccfbf1")
    verdict = str(rec.get("verdict") or "")
    verdict_short = "HIGH RISK" if score >= 75 else ("MEDIUM RISK" if score >= 45 else "LOW RISK")
    logo_uri = _logo_data_uri()

    steps_html = "".join(f"<li>{_h(_defang_text(s))}</li>" for s in (rec.get("what_it_does") or []))
    nodes = (rec.get("flow_graph") or {}).get("nodes") or []
    flow_rows = "".join(
        f"<tr><td class='num'>{i}</td><td>{_h(n.get('stage'))}</td><td><strong>{_h(n.get('label'))}</strong></td>"
        f"<td>{_h(n.get('subtitle') or '-')}</td><td>{_h(', '.join((n.get('ttp') or {}).get('mitre') or []) or '')}</td></tr>"
        for i, n in enumerate(nodes, start=1)
    )
    dec_html = "".join(
        f"<div class='card'><div class='card-h'><span class='card-t'>{_h(d.get('layer'))}</span>"
        f"<span class='card-m'>{_h(d.get('source_ref') or d.get('encoding'))}</span></div>"
        f"<pre>{_h(d.get('output'))}</pre></div>"
        for d in (rec.get("decoded_layers") or [])[:8]
    )
    sec_rows = "".join(
        f"<tr><td><code>{_h(s.get('name'))}</code></td><td><code>{hex(int(s.get('offset') or 0))}</code></td>"
        f"<td>{_h(s.get('size'))}</td><td>{_h(s.get('entropy'))}</td><td>{_h(''.join(s.get('flags') or []))}</td>"
        f"<td>{_h(s.get('note') or '-')}</td></tr>"
        for s in (rec.get("sections") or [])[:20]
    )
    cap_rows = "".join(
        f"<tr><td><code>{_h(c.get('indicator'))}</code></td><td>{_h(c.get('capability'))}</td>"
        f"<td>{_h(c.get('category'))}</td><td>{_h(c.get('mitre') or '-')}</td></tr>"
        for c in (rec.get("capabilities") or [])[:30]
    )
    ioc_items = "".join(
        f"<li><span class='tag tag-url'>URL</span> <code>{_h(_defang_text(_sanitize_url_fetcher(str(u))))}</code></li>"
        for u in (rec.get("embedded_urls") or [])
    )
    ioc_items += "".join(
        f"<li><span class='tag tag-ip'>IP</span> <code>{_h(_defang_text(str(ip)))}</code></li>"
        for ip in (rec.get("embedded_ips") or [])
    )
    yara_block = _h(rec.get("yara_draft") or "")
    logo_html = f"<img class='hero-logo' src='{logo_uri}' alt='Witcher'>" if logo_uri else ""

    footer_left = f"Witcher Artifact Flow - {_h(coc['case_id'])}"
    footer_right = "Zero-execution static analysis"
    pdf_page_footer = f"""
    @page {{
      @bottom-left {{ content: "{footer_left}"; font-size: 7pt; color: #64748b; font-family: DejaVu Sans, sans-serif; }}
      @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-size: 7pt; color: #64748b; font-family: DejaVu Sans, sans-serif; }}
    }}
    """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Witcher Artifact Flow - {_h(rec.get('filename'))}</title>
<style>
  @page {{ size: A4; margin: 14mm 14mm 17mm 14mm; }}
  {pdf_page_footer}
  * {{ box-sizing: border-box; }}
  body {{ font-family: DejaVu Sans, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; font-size: 9.5pt; color: #1e293b; line-height: 1.45; margin: 0; background: #ffffff; }}
  .hero {{ background: linear-gradient(135deg, #0b1220 0%, #162033 55%, #1f2937 100%); color: #f8fafc; padding: 16px 20px 14px 20px; border-radius: 10px; margin-bottom: 14px; border: 1px solid #243044; }}
  .hero-top {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 8px; }}
  .hero-left {{ display: flex; align-items: center; gap: 10px; min-width: 0; flex: 1; }}
  .hero-logo {{ width: 34px; height: 34px; object-fit: contain; background: #ffffff; border-radius: 8px; padding: 2px; }}
  .brand {{ font-size: 7pt; letter-spacing: 1.1px; text-transform: uppercase; color: #94a3b8; font-weight: 700; white-space: nowrap; }}
  .brand-sub {{ font-size: 7pt; color: #64748b; margin-top: 2px; }}
  .pill {{ background: {badge_bg}; color: {accent}; font-weight: 700; font-size: 7.8pt; padding: 4px 10px; border-radius: 999px; white-space: nowrap; border: 1px solid {accent}55; }}
  h1 {{ margin: 4px 0 8px 0; font-size: 15pt; word-break: break-all; line-height: 1.25; letter-spacing: -0.2px; }}
  .meta-grid {{ display: table; width: 100%; border-collapse: separate; border-spacing: 6px 5px; margin-top: 6px; font-size: 7.8pt; }}
  .meta-row {{ display: table-row; }}
  .meta-cell {{ display: table-cell; background: rgba(255,255,255,0.07); padding: 6px 8px; border-radius: 6px; word-break: break-all; border: 1px solid rgba(255,255,255,0.06); }}
  .meta-k {{ color: #94a3b8; font-size: 6.6pt; text-transform: uppercase; letter-spacing: 0.5px; display: block; margin-bottom: 2px; }}
  h2 {{ font-size: 9.8pt; color: #0f172a; margin: 15px 0 7px 0; padding-bottom: 4px; border-bottom: 1.5px solid #e2e8f0; text-transform: uppercase; letter-spacing: 0.6px; break-after: avoid; }}
  .summary-box {{ background: #f8fafc; border-left: 3.5px solid {accent}; padding: 10px 12px; border-radius: 0 7px 7px 0; margin-bottom: 9px; border-top: 1px solid #eef2f7; border-right: 1px solid #eef2f7; border-bottom: 1px solid #eef2f7; }}
  ol {{ margin: 4px 0 0 18px; padding: 0; }}
  li {{ margin-bottom: 3px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 7.8pt; margin-top: 4px; table-layout: fixed; }}
  th {{ background: #f1f5f9; color: #334155; text-align: left; padding: 5px 6px; font-size: 6.9pt; text-transform: uppercase; letter-spacing: 0.3px; border-bottom: 1px solid #cbd5e1; }}
  td {{ padding: 4px 6px; border-bottom: 1px solid #e2e8f0; vertical-align: top; word-break: break-word; }}
  tbody tr:nth-child(even) td {{ background: #fafcff; }}
  td.num {{ color: #64748b; font-size: 7.2pt; }}
  code {{ font-family: DejaVu Sans Mono, monospace; font-size: 7.2pt; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }}
  .card {{ border: 1px solid #d7dee8; border-radius: 7px; margin-bottom: 8px; overflow: hidden; break-inside: avoid; }}
  .card-h {{ background: #f1f5f9; padding: 5px 8px; font-size: 7.8pt; display: flex; justify-content: space-between; gap: 8px; }}
  .card-t {{ font-weight: 700; color: #0f172a; }}
  .card-m {{ color: #64748b; }}
  pre {{ margin: 0; padding: 8px 9px; font-family: DejaVu Sans Mono, monospace; font-size: 6.8pt; background: #0f172a; color: #e2e8f0; white-space: pre-wrap; word-break: break-word; line-height: 1.4; }}
  .ioc-list {{ list-style: none; padding: 0; margin: 4px 0 0 0; }}
  .ioc-list li {{ display: flex; align-items: center; gap: 6px; margin-bottom: 4px; break-inside: avoid; }}
  .tag {{ display: inline-block; font-family: DejaVu Sans Mono, monospace; font-size: 6.4pt; font-weight: 700; padding: 2px 6px; border-radius: 4px; text-transform: uppercase; }}
  .tag-url {{ background: #dbeafe; color: #1d4ed8; }}
  .tag-ip {{ background: #fef3c7; color: #92400e; }}
  .coc {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 7px; padding: 10px 12px; font-size: 7.8pt; }}
  .coc-row {{ margin-bottom: 4px; }}
  .coc-k {{ color: #64748b; font-size: 6.8pt; text-transform: uppercase; letter-spacing: 0.4px; display: inline-block; min-width: 110px; }}
  .yara-wrap {{ background: #0f172a; color: #e2e8f0; border-radius: 7px; padding: 9px 10px; font-family: DejaVu Sans Mono, monospace; font-size: 6.9pt; white-space: pre-wrap; word-break: break-word; }}
  .foot {{ margin-top: 14px; padding-top: 7px; border-top: 1px solid #e2e8f0; font-size: 7pt; color: #64748b; display: flex; justify-content: space-between; gap: 10px; }}
</style>
</head>
<body>
  <div class="hero">
    <div class="hero-top">
      <div class="hero-left">
        {logo_html}
        <div>
          <div class="brand">Witcher Artifact Flow - Static Analysis Report</div>
          <div class="brand-sub">Case {_h(rec.get('case_id'))} - generated {_h(coc['report_generated_at_utc'])}</div>
        </div>
      </div>
      <div class="pill">{_h(verdict_short)} | {score}/100</div>
    </div>
    <h1>{_h(rec.get('filename'))}</h1>
    <div class="meta-grid">
      <div class="meta-row">
        <div class="meta-cell"><span class="meta-k">Ecosystem / Kind</span>{_h(rec.get('file_kind'))}</div>
        <div class="meta-cell"><span class="meta-k">Arch / Runtime</span>{_h(rec.get('arch') or '-')} / {_h(rec.get('compiler_or_runtime') or '-')}</div>
        <div class="meta-cell"><span class="meta-k">Entropy / Size</span>{_h(rec.get('overall_entropy'))} ({_h(rec.get('size_bytes'))} B)</div>
      </div>
      <div class="meta-row">
        <div class="meta-cell" colspan="3"><span class="meta-k">SHA-256</span>{_h(rec.get('sha256'))}</div>
      </div>
    </div>
  </div>

  <h2>1. File Identity &amp; Behavioral Summary</h2>
  <div class="summary-box">{_h(_defang_text(str(rec.get('what_is_it') or rec.get('ai_summary') or '')))}</div>
  <ol>{steps_html}</ol>

  {"<h2>2. Execution &amp; Behavioral Flow</h2><table><thead><tr><th style='width:5%'>#</th><th style='width:18%'>Stage</th><th style='width:24%'>Node</th><th style='width:37%'>Detail</th><th style='width:16%'>MITRE</th></tr></thead><tbody>" + flow_rows + "</tbody></table>" if flow_rows else ""}

  {"<h2>3. Deobfuscated / Decoded Layers</h2>" + dec_html if dec_html else ""}

  <h2>3b. Chain of Custody</h2>
  <div class="coc">
    <div class="coc-row"><span class="coc-k">Case ID</span><code>{_h(coc['case_id'])}</code></div>
    <div class="coc-row"><span class="coc-k">Artifact SHA-256</span><code>{_h(coc['artifact_sha256'])}</code></div>
    <div class="coc-row"><span class="coc-k">Evidence Digest</span><code>{_h(coc['evidence_digest_sha256'])}</code></div>
    <div class="coc-row"><span class="coc-k">Collected (UTC)</span>{_h(coc['collected_at_utc'])}</div>
    <div class="coc-row"><span class="coc-k">Generated (UTC)</span>{_h(coc['report_generated_at_utc'])}</div>
    <div class="coc-row" style="color:#64748b;margin-top:5px;">{_h(coc['integrity_note'])}</div>
  </div>

  {"<h2>4. Binary Sections &amp; Entropy</h2><table><thead><tr><th style='width:16%'>Name</th><th style='width:12%'>Offset</th><th style='width:9%'>Size</th><th style='width:9%'>Entropy</th><th style='width:9%'>Flags</th><th style='width:45%'>Notes</th></tr></thead><tbody>" + sec_rows + "</tbody></table>" if sec_rows else ""}

  {"<h2>5. Capabilities &amp; MITRE ATT&amp;CK</h2><table><thead><tr><th style='width:26%'>Indicator</th><th style='width:42%'>Capability</th><th style='width:16%'>Category</th><th style='width:16%'>MITRE</th></tr></thead><tbody>" + cap_rows + "</tbody></table>" if cap_rows else ""}

  {"<h2>6. Extracted Network IOCs</h2><ul class='ioc-list'>" + ioc_items + "</ul>" if ioc_items else ""}

  {"<h2>7. Auto-Generated YARA Draft</h2><div class='yara-wrap'>" + yara_block + "</div>" if yara_block else ""}

  <div class="foot"><span>{_h(footer_left)}</span><span>Zero-execution static analysis - Engine: {_h(rec.get('ai_mode'))}</span></div>
</body>
</html>"""


def generate_artifact_pdf(rec: Dict[str, Any]) -> bytes:
    html_str = generate_artifact_html(rec)
    try:
        from weasyprint import HTML

        buf = io.BytesIO()
        HTML(string=html_str).write_pdf(buf)
        return buf.getvalue()
    except Exception:
        # Fallback minimal PDF via reportlab when Pango/WeasyPrint libs are missing locally
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas

        buf = io.BytesIO()
        c = canvas.Canvas(buf, pagesize=A4)
        c.setFont("Helvetica-Bold", 14)
        c.drawString(40, 800, f"Witcher Artifact Flow: {str(rec.get('filename', ''))[:60]}")
        c.setFont("Helvetica", 10)
        y = 776
        for ln in generate_artifact_markdown(rec).splitlines()[:48]:
            c.drawString(40, y, ln[:95])
            y -= 14
            if y < 50:
                c.showPage()
                c.setFont("Helvetica", 10)
                y = 800
        c.save()
        return buf.getvalue()
