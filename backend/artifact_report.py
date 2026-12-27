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


def _svg_bar_chart(sections: List[Dict[str, Any]], overall_entropy: float) -> str:
    """Render a crisp inline SVG rounded-bar chart for section entropy (0..8 scale)."""
    items = []
    for s in (sections or [])[:6]:
        name = str(s.get("name") or "sec")[:7]
        try:
            ent = float(s.get("entropy") or 0.0)
        except Exception:
            ent = 0.0
        items.append((name, max(0.0, min(8.0, ent))))
    if not items:
        items = [("overall", max(0.0, min(8.0, float(overall_entropy or 0.0))))]

    w, h = 270, 128
    pad_l, pad_r, pad_t, pad_b = 26, 8, 12, 26
    chart_w = w - pad_l - pad_r
    chart_h = h - pad_t - pad_b
    n = len(items)
    slot = chart_w / max(n, 1)
    bar_w = min(28.0, slot * 0.62)

    palette_hi = "#dc2626"   # Witcher crimson (>= 7.0 packed/encrypted)
    palette_mid = "#1e293b"  # Obsidian slate (5.0 - 6.99)
    palette_lo = "#94a3b8"   # Cool silver (< 5.0)

    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" style="display:block;width:100%;height:auto;">']
    # Y-axis gridlines & labels (0, 4, 8)
    for tick in (0, 4, 8):
        y = pad_t + chart_h - (tick / 8.0) * chart_h
        parts.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{w - pad_r}" y2="{y:.1f}" stroke="#e2e8f0" stroke-width="0.9" />')
        parts.append(f'<text x="{pad_l - 6}" y="{y + 3:.1f}" text-anchor="end" font-family="DejaVu Sans, sans-serif" font-size="7.5" fill="#64748b">{tick}</text>')

    # Bars
    for idx, (label, val) in enumerate(items):
        cx = pad_l + idx * slot + slot / 2.0
        bx = cx - bar_w / 2.0
        bh = max(3.0, (val / 8.0) * chart_h)
        by = pad_t + chart_h - bh
        color = palette_hi if val >= 7.0 else (palette_mid if val >= 5.0 else palette_lo)
        parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" rx="4" ry="4" fill="{color}" />')
        parts.append(f'<text x="{cx:.1f}" y="{by - 3:.1f}" text-anchor="middle" font-family="DejaVu Sans, sans-serif" font-size="6.8" font-weight="700" fill="#334155">{val:.1f}</text>')
        parts.append(f'<text x="{cx:.1f}" y="{h - 8}" text-anchor="middle" font-family="DejaVu Sans Mono, monospace" font-size="6.5" fill="#475569">{_h(label)}</text>')

    parts.append(f'<line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{pad_t + chart_h}" stroke="#94a3b8" stroke-width="0.9" />')
    parts.append(f'<line x1="{pad_l}" y1="{pad_t + chart_h}" x2="{w - pad_r}" y2="{pad_t + chart_h}" stroke="#94a3b8" stroke-width="0.9" />')
    parts.append("</svg>")
    return "".join(parts)


def _svg_pie_chart(rec: Dict[str, Any]) -> str:
    """Render a crisp inline SVG pie chart with legend showing capability/stage mix."""
    import math

    counts: Dict[str, int] = {}
    for c in (rec.get("capabilities") or []):
        cat = str(c.get("category") or "Other").strip().title()
        counts[cat] = counts.get(cat, 0) + 1
    if not counts:
        for n in ((rec.get("flow_graph") or {}).get("nodes") or []):
            st = str(n.get("stage") or "Analysis").strip().title()
            counts[st] = counts.get(st, 0) + 1
    if not counts:
        counts = {"Static Parse": 1}

    ordered = sorted(counts.items(), key=lambda kv: kv[1], reverse=True)
    if len(ordered) > 4:
        top3 = ordered[:3]
        rest = sum(v for _, v in ordered[3:])
        ordered = top3 + [("Other", rest)]

    colors = ["#dc2626", "#111827", "#64748b", "#e2e8f0"]
    total = float(sum(v for _, v in ordered)) or 1.0
    cx, cy, r = 56, 56, 50

    slices = []
    angle = -math.pi / 2.0
    if len(ordered) == 1:
        slices.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{colors[0]}" />')
    else:
        for idx, (_, val) in enumerate(ordered):
            frac = val / total
            next_angle = angle + frac * 2.0 * math.pi
            x1 = cx + r * math.cos(angle)
            y1 = cy + r * math.sin(angle)
            x2 = cx + r * math.cos(next_angle)
            y2 = cy + r * math.sin(next_angle)
            large = 1 if frac > 0.5 else 0
            fill = colors[idx % len(colors)]
            slices.append(
                f'<path d="M {cx} {cy} L {x1:.2f} {y1:.2f} A {r} {r} 0 {large} 1 {x2:.2f} {y2:.2f} Z" fill="{fill}" />'
            )
            angle = next_angle

    # Small crisp inner white dot for refined editorial donut feel
    slices.append(f'<circle cx="{cx}" cy="{cy}" r="18" fill="#ffffff" />')
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 112 112" width="104" height="104" style="display:block;flex-shrink:0;">'
        + "".join(slices)
        + "</svg>"
    )

    legend_rows = []
    for idx, (label, val) in enumerate(ordered):
        pct = int(round((val / total) * 100))
        color = colors[idx % len(colors)]
        border = "1px solid #cbd5e1" if color == "#e2e8f0" else "none"
        legend_rows.append(
            f"<div class='leg-row'><span class='leg-dot' style='background:{color};border:{border};'></span>"
            f"<span class='leg-lbl'>{_h(label[:18])}</span><span class='leg-val'>{pct}%</span></div>"
        )
    return (
        "<table class='pie-tbl'><tr>"
        f"<td class='pie-leg'>{''.join(legend_rows)}</td>"
        f"<td class='pie-svg'>{svg}</td>"
        "</tr></table>"
    )


def _svg_flow_dag(rec: Dict[str, Any]) -> str:
    """Render a crisp, proportional vector SVG DAG flow diagram on an obsidian grid.

    Never squishes aspect ratio: viewBox height scales dynamically with the number of rows.
    """
    graph = rec.get("flow_graph") or {}
    raw_nodes = list(graph.get("nodes") or [])
    raw_edges = list(graph.get("edges") or [])
    if not raw_nodes:
        return ""

    max_nodes = 12
    nodes = raw_nodes[:max_nodes]
    extra_count = max(0, len(raw_nodes) - max_nodes)
    idx_by_id = {str(n.get("id")): i for i, n in enumerate(nodes)}

    # 3 columns snake/grid layout keeps every node wide and legible on A4 portrait
    cols = 3
    node_w = 212
    node_h = 68
    gap_x = 34
    gap_y = 32
    pad_x = 24
    pad_t = 40
    pad_b = 26 if not extra_count else 38

    n_rows = (len(nodes) + cols - 1) // cols
    vb_w = pad_x * 2 + cols * node_w + (cols - 1) * gap_x
    vb_h = pad_t + n_rows * node_h + (n_rows - 1) * gap_y + pad_b

    def _stage_color(stage: str) -> str:
        s = (stage or "").lower()
        if "exfil" in s or "c2" in s or "impact" in s:
            return "#dc2626"  # Crimson
        if "persist" in s or "evasion" in s or "defense" in s:
            return "#d97706"  # Amber
        if "initial" in s or "entry" in s or "exec" in s:
            return "#38bdf8"  # Cyan
        if "lateral" in s or "priv" in s:
            return "#a78bfa"  # Violet
        return "#64748b"      # Slate

    positions: Dict[int, tuple[float, float]] = {}
    for i in range(len(nodes)):
        r = i // cols
        c = i % cols
        # Snake ordering on odd rows for natural left-to-right-to-down flow
        if r % 2 == 1:
            c = (cols - 1) - c
        x = pad_x + c * (node_w + gap_x)
        y = pad_t + r * (node_h + gap_y)
        positions[i] = (x, y)

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {vb_w} {vb_h}" '
        f'style="display:block;width:100%;height:auto;border-radius:6px;border:1px solid #1e293b;background:#090a0d;">',
        "<defs>",
        '<pattern id="dagGrid" width="24" height="24" patternUnits="userSpaceOnUse">'
        '<path d="M 24 0 L 0 0 0 24" fill="none" stroke="rgba(255,255,255,0.05)" stroke-width="0.8"/></pattern>',
        '<marker id="dagArr" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1.2 L 10 5 L 0 8.8 z" fill="#ef4444"/></marker>',
        "</defs>",
        f'<rect width="{vb_w}" height="{vb_h}" fill="#090a0d"/>',
        f'<rect width="{vb_w}" height="{vb_h}" fill="url(#dagGrid)"/>',
        # Header strip inside SVG
        f'<text x="{pad_x}" y="22" font-family="DejaVu Sans Mono, monospace" font-size="10.5" font-weight="700" fill="#f8fafc">BEHAVIORAL EXECUTION DAG</text>',
        f'<text x="{vb_w - pad_x}" y="22" text-anchor="end" font-family="DejaVu Sans, sans-serif" font-size="8.5" fill="#94a3b8">{len(nodes)} of {len(raw_nodes)} nodes shown</text>',
        f'<line x1="{pad_x}" y1="30" x2="{vb_w - pad_x}" y2="30" stroke="rgba(220,38,38,0.55)" stroke-width="1"/>',
    ]

    # Sequential backbone connectors (clean, guaranteed legible even if raw edges are dense)
    drawn_pairs = set()
    for i in range(len(nodes) - 1):
        x1, y1 = positions[i]
        x2, y2 = positions[i + 1]
        r1, r2 = i // cols, (i + 1) // cols
        if r1 == r2:
            if x2 > x1:
                sx, sy, tx, ty = x1 + node_w, y1 + node_h / 2, x2, y2 + node_h / 2
            else:
                sx, sy, tx, ty = x1, y1 + node_h / 2, x2 + node_w, y2 + node_h / 2
            parts.append(f'<line x1="{sx:.1f}" y1="{sy:.1f}" x2="{tx:.1f}" y2="{ty:.1f}" stroke="#ef4444" stroke-width="1.6" marker-end="url(#dagArr)"/>')
        else:
            sx, sy, tx, ty = x1 + node_w / 2, y1 + node_h, x2 + node_w / 2, y2
            parts.append(f'<line x1="{sx:.1f}" y1="{sy:.1f}" x2="{tx:.1f}" y2="{ty:.1f}" stroke="#ef4444" stroke-width="1.6" marker-end="url(#dagArr)"/>')
        drawn_pairs.add((i, i + 1))

    # Extra non-sequential high-signal edges (subtle dashed slate, capped to avoid spaghetti)
    extra_edges_drawn = 0
    for e in raw_edges:
        if extra_edges_drawn >= 4:
            break
        si = idx_by_id.get(str(e.get("source")))
        ti = idx_by_id.get(str(e.get("target")))
        if si is None or ti is None or si == ti or (si, ti) in drawn_pairs:
            continue
        x1, y1 = positions[si]
        x2, y2 = positions[ti]
        sx, sy = x1 + node_w / 2, y1 + node_h / 2
        tx, ty = x2 + node_w / 2, y2 + node_h / 2
        parts.append(
            f'<path d="M {sx:.1f} {sy:.1f} Q {(sx + tx) / 2:.1f} {min(sy, ty) - 18:.1f} {tx:.1f} {ty:.1f}" '
            f'fill="none" stroke="rgba(148,163,184,0.32)" stroke-width="1" stroke-dasharray="4 3"/>'
        )
        drawn_pairs.add((si, ti))
        extra_edges_drawn += 1

    # Nodes
    for i, n in enumerate(nodes):
        x, y = positions[i]
        stage = str(n.get("stage") or "Analysis")
        accent_c = _stage_color(stage)
        label = str(n.get("label") or f"Node {i + 1}").strip()
        if len(label) > 25:
            label = label[:23] + ".."
        sub = str(n.get("subtitle") or "").strip()
        if len(sub) > 31:
            sub = sub[:29] + ".."
        mitre_list = (n.get("ttp") or {}).get("mitre") or []
        mitre = str(mitre_list[0]) if mitre_list else ""

        parts.append(f'<g>')
        parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{node_w}" height="{node_h}" rx="7" fill="#121620" stroke="#263042" stroke-width="1.2"/>')
        parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="4.5" height="{node_h}" rx="2" fill="{accent_c}"/>')
        # Step number badge
        parts.append(f'<circle cx="{x + 20:.1f}" cy="{y + 17:.1f}" r="8" fill="{accent_c}"/>')
        parts.append(f'<text x="{x + 20:.1f}" y="{y + 20:.1f}" text-anchor="middle" font-family="DejaVu Sans, sans-serif" font-size="7.5" font-weight="700" fill="#ffffff">{i + 1}</text>')
        # Stage text
        parts.append(f'<text x="{x + 34:.1f}" y="{y + 20:.1f}" font-family="DejaVu Sans, sans-serif" font-size="7" font-weight="700" fill="{accent_c}">{_h(stage.upper()[:18])}</text>')
        # Optional MITRE chip right-aligned
        if mitre:
            mw = max(36, len(mitre) * 5.2 + 8)
            parts.append(f'<rect x="{x + node_w - mw - 7:.1f}" y="{y + 10:.1f}" width="{mw:.1f}" height="14" rx="3" fill="#1e293b"/>')
            parts.append(f'<text x="{x + node_w - mw / 2 - 7:.1f}" y="{y + 19.5:.1f}" text-anchor="middle" font-family="DejaVu Sans Mono, monospace" font-size="6.4" fill="#cbd5e1">{_h(mitre)}</text>')
        # Title & subtitle
        parts.append(f'<text x="{x + 13:.1f}" y="{y + 41:.1f}" font-family="DejaVu Sans, sans-serif" font-size="9.2" font-weight="700" fill="#f8fafc">{_h(label)}</text>')
        parts.append(f'<text x="{x + 13:.1f}" y="{y + 56:.1f}" font-family="DejaVu Sans, sans-serif" font-size="7.2" fill="#94a3b8">{_h(sub or "-")}</text>')
        parts.append("</g>")

    if extra_count > 0:
        parts.append(
            f'<text x="{vb_w / 2:.1f}" y="{vb_h - 12:.1f}" text-anchor="middle" '
            f'font-family="DejaVu Sans, sans-serif" font-size="8" fill="#94a3b8">'
            f'+ {extra_count} additional node(s) documented in Execution &amp; Behavioral Flow table below</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


def generate_artifact_html(rec: Dict[str, Any]) -> str:
    coc = _compute_chain_of_custody(rec)
    score = int(rec.get("risk_score") or 0)
    # Witcher palette: Crimson primary for high risk, Amber for medium, Emerald for low
    accent = "#dc2626" if score >= 75 else ("#d97706" if score >= 45 else "#059669")
    accent_dark = "#991b1b" if score >= 75 else ("#92400e" if score >= 45 else "#065f46")
    tint_bg = "#fdf2f2" if score >= 75 else ("#fffbeb" if score >= 45 else "#ecfdf5")
    tint_border = "#fecaca" if score >= 75 else ("#fde68a" if score >= 45 else "#a7f3d0")
    verdict_short = "HIGH RISK" if score >= 75 else ("MEDIUM RISK" if score >= 45 else "LOW RISK")
    logo_uri = _logo_data_uri()

    raw_steps = [str(s) for s in (rec.get("what_it_does") or [])]
    highlight_steps = raw_steps[:3] if raw_steps else ["Static parsing completed with zero sample execution."]
    highlights_html = "".join(
        f"<div class='hl-item'><span class='hl-cell-icon'><span class='hl-circle'>&#8594;</span></span>"
        f"<span class='hl-text'>{_h(_defang_text(s[:160]))}</span></div>"
        for s in highlight_steps
    )

    filename = str(rec.get("filename") or "artifact")
    short_name = filename if len(filename) <= 44 else (filename[:28] + "..." + filename[-12:])
    summary_text = _defang_text(str(rec.get("what_is_it") or rec.get("ai_summary") or ""))
    overall_ent = float(rec.get("overall_entropy") or 0.0)
    size_bytes = int(rec.get("size_bytes") or 0)
    size_kb = f"{size_bytes / 1024:.1f} KB" if size_bytes >= 1024 else f"{size_bytes} B"
    n_urls = len(rec.get("embedded_urls") or [])
    n_ips = len(rec.get("embedded_ips") or [])
    n_layers = len(rec.get("decoded_layers") or [])
    packed_flag = "Yes (high entropy / packer signals)" if rec.get("packed_suspect") else "No obvious packer overlay"

    analysis_1 = (
        f"Entropy measured at {overall_ent:.3f} across {size_kb} ({_h(rec.get('file_kind'))}). "
        f"Packed suspect: {packed_flag}. Decoded layers recovered: {n_layers}."
    )
    analysis_2 = (
        f"Static sweep identified {n_urls} defanged URL(s) and {n_ips} IP indicator(s). "
        f"Evidence digest is anchored in Chain of Custody to detect post-export tampering."
    )
    verdict_note = (
        f"Scored {score}/100 ({verdict_short}). Treat this sample as untrusted: isolate affected endpoints, "
        f"hunt for the defanged indicators below, and validate the draft YARA rule before deployment."
        if score >= 45 else
        f"Scored {score}/100 ({verdict_short}). Low static risk observed; still verify hash provenance "
        f"and runtime telemetry before approving execution in production."
    )

    bar_svg = _svg_bar_chart(rec.get("sections") or [], overall_ent)
    pie_html = _svg_pie_chart(rec)
    dag_svg = _svg_flow_dag(rec)

    nodes = (rec.get("flow_graph") or {}).get("nodes") or []
    flow_rows = "".join(
        f"<tr><td class='num'>{i}</td><td><span class='stage-pill'>{_h(n.get('stage'))}</span></td>"
        f"<td><strong>{_h(n.get('label'))}</strong></td>"
        f"<td>{_h(n.get('subtitle') or '-')}</td>"
        f"<td><code>{_h(', '.join((n.get('ttp') or {}).get('mitre') or []) or '-')}</code></td></tr>"
        for i, n in enumerate(nodes, start=1)
    )
    dec_html = "".join(
        f"<div class='card'><div class='card-h'><span class='card-t'>{_h(d.get('layer'))}</span>"
        f"<span class='card-m'>{_h(d.get('source_ref') or d.get('encoding'))}</span></div>"
        f"<pre>{_h(d.get('output'))}</pre></div>"
        for d in (rec.get("decoded_layers") or [])[:8]
    )
    sec_rows = []
    for s in (rec.get("sections") or [])[:20]:
        ent_v = float(s.get("entropy") or 0.0)
        bar_pct = max(2, min(100, int((ent_v / 8.0) * 100)))
        bar_c = "#dc2626" if ent_v >= 7.0 else ("#1e293b" if ent_v >= 5.0 else "#94a3b8")
        sec_rows.append(
            f"<tr><td><code>{_h(s.get('name'))}</code></td><td><code>{hex(int(s.get('offset') or 0))}</code></td>"
            f"<td>{_h(s.get('size'))}</td>"
            f"<td><div class='ent-wrap'><span class='ent-num'>{ent_v:.2f}</span>"
            f"<span class='ent-track'><span class='ent-fill' style='width:{bar_pct}%;background:{bar_c};'></span></span></div></td>"
            f"<td>{_h(''.join(s.get('flags') or []))}</td><td>{_h(s.get('note') or '-')}</td></tr>"
        )
    sec_rows_html = "".join(sec_rows)
    cap_rows = "".join(
        f"<tr><td><code>{_h(c.get('indicator'))}</code></td><td>{_h(c.get('capability'))}</td>"
        f"<td>{_h(c.get('category'))}</td><td><code>{_h(c.get('mitre') or '-')}</code></td></tr>"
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
    logo_html = f"<img class='banner-logo' src='{logo_uri}' alt='Witcher'>" if logo_uri else ""
    logo_sm = f"<img class='run-logo' src='{logo_uri}' alt='Witcher'>" if logo_uri else ""

    # Inline minimal crisp icons matching editorial style
    icon_shield = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#b91c1c" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z"/><path d="M9 12l2 2 4-4"/></svg>'
    icon_net = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#b91c1c" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>'
    icon_action = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>'

    footer_left = f"witcher-artifact-flow  |  {_h(coc['case_id'])}"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Witcher Artifact Flow - {_h(rec.get('filename'))}</title>
<style>
  @page {{
    size: A4;
    margin: 14mm 14mm 16mm 14mm;
    @bottom-left {{ content: "{footer_left}"; font-size: 7pt; color: #64748b; font-family: DejaVu Sans, sans-serif; }}
    @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-size: 7pt; color: #64748b; font-family: DejaVu Sans, sans-serif; }}
  }}
  @page :first {{
    margin: 0 0 14mm 0;
    @bottom-left {{ content: "witcher-artifact-flow  |  Zero-execution static analysis"; font-size: 7.2pt; color: #475569; font-family: DejaVu Sans, sans-serif; padding-left: 14mm; }}
    @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-size: 7.2pt; color: #475569; font-family: DejaVu Sans, sans-serif; padding-right: 14mm; }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: DejaVu Sans, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    font-size: 8.8pt;
    color: #1f2937;
    line-height: 1.5;
    margin: 0;
    background: #ffffff;
  }}

  /* === PAGE 1: OBSIDIAN GRID HEADER === */
  .banner {{
    display: table;
    width: 100%;
    background-color: #090a0d;
    background-image:
      linear-gradient(rgba(255,255,255,0.06) 1px, transparent 1px),
      linear-gradient(90deg, rgba(255,255,255,0.06) 1px, transparent 1px);
    background-size: 16mm 16mm;
    color: #f8fafc;
    padding: 15mm 14mm 19mm 14mm;
    border-bottom: 3px solid #dc2626;
  }}
  .banner-l {{
    display: table-cell;
    width: 60%;
    vertical-align: middle;
  }}
  .banner-r {{
    display: table-cell;
    width: 40%;
    vertical-align: middle;
    text-align: right;
  }}
  .banner-title {{
    font-family: DejaVu Sans Mono, monospace;
    font-size: 18.5pt;
    font-weight: 400;
    line-height: 1.28;
    color: #ffffff;
    letter-spacing: -0.3px;
    margin: 0;
    white-space: nowrap;
  }}
  .banner-accent {{
    color: #ef4444;
  }}
  .banner-brand {{
    display: inline-table;
    text-align: left;
  }}
  .banner-logo-cell {{
    display: table-cell;
    vertical-align: middle;
    padding-right: 10px;
  }}
  .banner-txt-cell {{
    display: table-cell;
    vertical-align: middle;
  }}
  .banner-logo {{
    display: block;
    width: 42px;
    height: 42px;
    object-fit: contain;
    background: #ffffff;
    border-radius: 10px;
    padding: 3px;
    border: 1.5px solid #dc2626;
  }}
  .brand-name {{
    font-size: 9.8pt;
    font-weight: 700;
    color: #f8fafc;
    letter-spacing: 0.2px;
    white-space: nowrap;
  }}
  .brand-tag {{
    font-size: 7.2pt;
    color: #94a3b8;
    margin-top: 2px;
    white-space: nowrap;
  }}

  /* === FLOATING META CALLOUT === */
  .cover-body {{
    padding: 0 14mm;
  }}
  .meta-float {{
    margin-top: -11mm;
    margin-bottom: 7mm;
    width: 58%;
    background: {tint_bg};
    border: 1px solid {tint_border};
    border-left: 4px solid {accent};
    padding: 9px 14px;
    border-radius: 2px 6px 6px 2px;
    font-size: 7.8pt;
    color: #1e293b;
  }}
  .meta-float-row {{
    margin-bottom: 2.5px;
    word-break: break-all;
  }}
  .meta-float-row strong {{
    color: #0f172a;
    font-weight: 700;
  }}
  .risk-pill {{
    display: inline-block;
    margin-top: 4px;
    background: {accent};
    color: #ffffff;
    font-size: 7pt;
    font-weight: 700;
    letter-spacing: 0.8px;
    padding: 2.5px 9px;
    border-radius: 999px;
    text-transform: uppercase;
  }}

  /* === 2-COLUMN EDITORIAL GRID === */
  .cols {{
    display: table;
    width: 100%;
    table-layout: fixed;
    border-collapse: separate;
    border-spacing: 0;
  }}
  .col-l {{
    display: table-cell;
    width: 49%;
    vertical-align: top;
    padding-right: 7mm;
  }}
  .col-r {{
    display: table-cell;
    width: 51%;
    vertical-align: top;
    padding-left: 3mm;
  }}
  .sec-h {{
    font-family: DejaVu Sans Mono, monospace;
    font-size: 10.5pt;
    font-weight: 700;
    color: #0f172a;
    margin: 0 0 7px 0;
    letter-spacing: -0.1px;
  }}
  .sec-h-gap {{
    margin-top: 16px;
  }}
  .prose {{
    font-size: 8.2pt;
    color: #334155;
    line-height: 1.56;
    margin: 0 0 8px 0;
  }}
  .id-strip {{
    background: #f8fafc;
    border: 1px solid #e2e8f0;
    border-radius: 5px;
    padding: 7px 9px;
    margin-top: 6px;
    font-size: 7pt;
    color: #475569;
    word-break: break-all;
  }}
  .id-strip strong {{ color: #0f172a; }}

  /* === KEY HIGHLIGHTS (CRIMSON ARROW CIRCLES) === */
  .hl-item {{
    display: table;
    width: 100%;
    padding: 8px 0;
    border-bottom: 1px solid #e2e8f0;
  }}
  .hl-item:last-child {{ border-bottom: none; }}
  .hl-cell-icon {{
    display: table-cell;
    width: 28px;
    vertical-align: middle;
  }}
  .hl-circle {{
    display: block;
    width: 24px;
    height: 24px;
    text-align: center;
    background: #dc2626;
    color: #ffffff;
    border-radius: 12px;
    font-size: 11pt;
    font-weight: 700;
    line-height: 24px;
  }}
  .hl-text {{
    display: table-cell;
    vertical-align: middle;
    padding-left: 8px;
    font-size: 8.1pt;
    color: #1f2937;
    line-height: 1.44;
  }}

  /* === ICON CALLOUT BLOCKS === */
  .icon-row {{
    display: table;
    width: 100%;
    margin: 9px 0 11px 0;
  }}
  .icon-cell {{
    display: table-cell;
    width: 48px;
    vertical-align: middle;
  }}
  .icon-badge {{
    display: block;
    width: 44px;
    height: 44px;
    border-radius: 22px;
    background: #fee2e2;
    text-align: center;
    line-height: 44px;
  }}
  .icon-badge-solid {{
    display: block;
    width: 44px;
    height: 44px;
    border-radius: 22px;
    background: #dc2626;
    text-align: center;
    line-height: 44px;
  }}
  .icon-badge svg, .icon-badge-solid svg {{
    vertical-align: middle;
    margin-top: -2px;
  }}
  .icon-copy {{
    display: table-cell;
    vertical-align: middle;
    padding-left: 11px;
    font-size: 8pt;
    color: #334155;
    line-height: 1.48;
  }}

  /* === PIE LEGEND === */
  table.pie-tbl {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 6px;
    table-layout: fixed;
  }}
  table.pie-tbl td {{
    border: none;
    padding: 0;
    background: transparent !important;
    vertical-align: middle;
  }}
  td.pie-leg {{ width: 55%; padding-right: 8px; }}
  td.pie-svg {{ width: 45%; text-align: right; }}
  .leg-row {{
    display: table;
    width: 100%;
    margin-bottom: 5px;
    font-size: 7.4pt;
    color: #334155;
  }}
  .leg-dot {{
    display: inline-block;
    width: 9px;
    height: 9px;
    border-radius: 2px;
    margin-right: 6px;
    vertical-align: middle;
  }}
  .leg-lbl {{ display: table-cell; vertical-align: middle; }}
  .leg-val {{ display: table-cell; text-align: right; vertical-align: middle; font-weight: 700; color: #0f172a; font-family: DejaVu Sans Mono, monospace; font-size: 7pt; width: 32px; }}

  /* === PAGE 2+ APPENDIX === */
  .appendix-start {{ page-break-before: always; }}
  .run-bar {{
    background-color: #090a0d;
    background-image:
      linear-gradient(rgba(255,255,255,0.05) 1px, transparent 1px),
      linear-gradient(90deg, rgba(255,255,255,0.05) 1px, transparent 1px);
    background-size: 10mm 10mm;
    color: #f8fafc;
    padding: 9px 13px;
    border-radius: 6px;
    border-left: 4px solid #dc2626;
    display: table;
    width: 100%;
    margin-bottom: 14px;
  }}
  .run-left {{ display: table-cell; vertical-align: middle; }}
  .run-logo {{ width: 20px; height: 20px; background: #fff; border-radius: 4px; padding: 1.5px; vertical-align: middle; margin-right: 8px; }}
  .run-title {{ font-family: DejaVu Sans Mono, monospace; font-size: 8.6pt; font-weight: 700; vertical-align: middle; white-space: nowrap; }}
  .run-meta {{ display: table-cell; text-align: right; vertical-align: middle; font-size: 7pt; color: #94a3b8; white-space: nowrap; }}

  h2 {{
    font-family: DejaVu Sans Mono, monospace;
    font-size: 9.6pt;
    color: #0f172a;
    margin: 15px 0 7px 0;
    padding-bottom: 4px;
    border-bottom: 1.5px solid #0f172a;
    text-transform: uppercase;
    letter-spacing: 0.4px;
    break-after: avoid;
  }}
  h2 span.sec-num {{ color: #dc2626; margin-right: 4px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 7.5pt; margin-top: 4px; table-layout: fixed; }}
  th {{ background: #0f172a; color: #f8fafc; text-align: left; padding: 5px 6px; font-size: 6.7pt; text-transform: uppercase; letter-spacing: 0.35px; }}
  td {{ padding: 4.5px 6px; border-bottom: 1px solid #e2e8f0; vertical-align: top; word-break: break-word; }}
  tbody tr:nth-child(even) td {{ background: #fafafa; }}
  td.num {{ color: #dc2626; font-weight: 700; font-size: 7.1pt; }}
  .stage-pill {{ display: inline-block; background: #fee2e2; color: #991b1b; font-size: 6.4pt; font-weight: 700; padding: 1.5px 6px; border-radius: 4px; }}
  code {{ font-family: DejaVu Sans Mono, monospace; font-size: 7pt; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; color: #0f172a; }}
  .card {{ border: 1px solid #e2e8f0; border-left: 3.5px solid #dc2626; border-radius: 4px; margin-bottom: 8px; overflow: hidden; break-inside: avoid; }}
  .card-h {{ background: #f8fafc; padding: 5px 9px; font-size: 7.6pt; display: flex; justify-content: space-between; gap: 8px; border-bottom: 1px solid #e2e8f0; }}
  .card-t {{ font-weight: 700; color: #0f172a; }}
  .card-m {{ color: #64748b; }}
  pre {{ margin: 0; padding: 8px 10px; font-family: DejaVu Sans Mono, monospace; font-size: 6.7pt; background: #090a0d; color: #e2e8f0; white-space: pre-wrap; word-break: break-word; line-height: 1.42; }}
  .ent-wrap {{ display: flex; align-items: center; gap: 5px; }}
  .ent-num {{ font-family: DejaVu Sans Mono, monospace; font-size: 6.8pt; min-width: 24px; }}
  .ent-track {{ display: inline-block; width: 34px; height: 5px; background: #e2e8f0; border-radius: 3px; overflow: hidden; }}
  .ent-fill {{ display: block; height: 5px; border-radius: 3px; }}
  .ioc-list {{ list-style: none; padding: 0; margin: 4px 0 0 0; }}
  .ioc-list li {{ display: flex; align-items: center; gap: 6px; margin-bottom: 4px; break-inside: avoid; }}
  .tag {{ display: inline-block; font-family: DejaVu Sans Mono, monospace; font-size: 6.3pt; font-weight: 700; padding: 2px 6px; border-radius: 4px; text-transform: uppercase; }}
  .tag-url {{ background: #fee2e2; color: #991b1b; }}
  .tag-ip {{ background: #0f172a; color: #f8fafc; }}
  .coc {{ background: #fdf2f2; border: 1px solid #fecaca; border-left: 4px solid #dc2626; border-radius: 4px; padding: 10px 12px; font-size: 7.5pt; break-inside: avoid; }}
  .coc-row {{ margin-bottom: 4px; word-break: break-all; }}
  .coc-k {{ color: #7f1d1d; font-size: 6.6pt; font-weight: 700; text-transform: uppercase; letter-spacing: 0.4px; display: inline-block; min-width: 112px; }}
  .dag-box {{ margin: 6px 0 14px 0; break-inside: avoid; }}
  .yara-wrap {{ background: #090a0d; color: #e2e8f0; border-left: 4px solid #dc2626; border-radius: 5px; padding: 10px 12px; font-family: DejaVu Sans Mono, monospace; font-size: 6.8pt; white-space: pre-wrap; word-break: break-word; break-inside: avoid; }}
</style>
</head>
<body>
  <!-- ================= PAGE 1: EXECUTIVE SUMMARY ================= -->
  <div class="banner">
    <div class="banner-l">
      <h1 class="banner-title">Artifact Forensic<br><span class="banner-accent">Analysis Report</span></h1>
    </div>
    <div class="banner-r">
      <div class="banner-brand">
        <div class="banner-logo-cell">{logo_html}</div>
        <div class="banner-txt-cell">
          <div class="brand-name">Witcher Artifact Flow</div>
          <div class="brand-tag">Static Threat Forensics</div>
        </div>
      </div>
    </div>
  </div>

  <div class="cover-body">
    <div class="meta-float">
      <div class="meta-float-row"><strong>Case ID:</strong> {_h(coc['case_id'])}</div>
      <div class="meta-float-row"><strong>Sample:</strong> {_h(short_name)}</div>
      <div class="meta-float-row"><strong>Date (UTC):</strong> {_h(coc['report_generated_at_utc'])}</div>
      <span class="risk-pill">{_h(verdict_short)} &middot; {score}/100</span>
    </div>

    <div class="cols">
      <!-- LEFT COLUMN -->
      <div class="col-l">
        <div class="sec-h">Executive Summary</div>
        <p class="prose">{_h(summary_text)}</p>
        <div class="id-strip">
          <strong>Ecosystem:</strong> {_h(rec.get('file_kind'))}<br>
          <strong>Arch / Runtime:</strong> {_h(rec.get('arch') or '-')} / {_h(rec.get('compiler_or_runtime') or '-')}<br>
          <strong>SHA-256:</strong> {_h(rec.get('sha256'))}
        </div>

        <div class="sec-h sec-h-gap">Section Entropy Breakdown</div>
        {bar_svg}

        <div class="sec-h sec-h-gap">Capability Mix</div>
        {pie_html}
      </div>

      <!-- RIGHT COLUMN -->
      <div class="col-r">
        <div class="sec-h">Key Highlights</div>
        <div class="hl-list">{highlights_html}</div>

        <div class="sec-h sec-h-gap">Behavioral Analysis</div>
        <div class="icon-row">
          <div class="icon-cell"><span class="icon-badge">{icon_shield}</span></div>
          <div class="icon-copy">{_h(analysis_1)}</div>
        </div>
        <div class="icon-row">
          <div class="icon-cell"><span class="icon-badge">{icon_net}</span></div>
          <div class="icon-copy">{_h(analysis_2)}</div>
        </div>

        <div class="sec-h sec-h-gap">Verdict &amp; Action</div>
        <p class="prose">{_h(verdict_note)}</p>
        <div class="icon-row">
          <div class="icon-cell"><span class="icon-badge-solid">{icon_action}</span></div>
          <div class="icon-copy"><strong>Engine:</strong> {_h(rec.get('ai_mode') or 'heuristic')} &middot; zero sample execution on host. Full evidence tables, decoded layers, IOCs, and YARA draft follow in the appendix.</div>
        </div>
      </div>
    </div>
  </div>

  <!-- ================= PAGE 2+: TECHNICAL APPENDIX ================= -->
  <div class="appendix-start">
    <div class="run-bar">
      <div class="run-left">
        {logo_sm}
        <span class="run-title">Technical Evidence Appendix</span>
      </div>
      <span class="run-meta">Case {_h(coc['case_id'])} &middot; {score}/100 ({_h(verdict_short)})</span>
    </div>

    {"<h2><span class='sec-num'>00.</span> Behavioral Flow Graph (DAG)</h2><div class='dag-box'>" + dag_svg + "</div>" if dag_svg else ""}

    {"<h2><span class='sec-num'>01.</span> Execution &amp; Behavioral Flow</h2><table><thead><tr><th style='width:5%'>#</th><th style='width:18%'>Stage</th><th style='width:24%'>Node</th><th style='width:37%'>Detail</th><th style='width:16%'>MITRE</th></tr></thead><tbody>" + flow_rows + "</tbody></table>" if flow_rows else ""}

    {"<h2><span class='sec-num'>02.</span> Deobfuscated / Decoded Layers</h2>" + dec_html if dec_html else ""}

    <h2><span class="sec-num">03.</span> Chain of Custody</h2>
    <div class="coc">
      <div class="coc-row"><span class="coc-k">Case ID</span><code>{_h(coc['case_id'])}</code></div>
      <div class="coc-row"><span class="coc-k">Artifact SHA-256</span><code>{_h(coc['artifact_sha256'])}</code></div>
      <div class="coc-row"><span class="coc-k">Evidence Digest</span><code>{_h(coc['evidence_digest_sha256'])}</code></div>
      <div class="coc-row"><span class="coc-k">Collected (UTC)</span>{_h(coc['collected_at_utc'])}</div>
      <div class="coc-row"><span class="coc-k">Generated (UTC)</span>{_h(coc['report_generated_at_utc'])}</div>
      <div class="coc-row" style="color:#7f1d1d;margin-top:4px;">{_h(coc['integrity_note'])}</div>
    </div>

    {"<h2><span class='sec-num'>04.</span> Binary Sections &amp; Entropy</h2><table><thead><tr><th style='width:15%'>Name</th><th style='width:11%'>Offset</th><th style='width:9%'>Size</th><th style='width:14%'>Entropy</th><th style='width:8%'>Flags</th><th style='width:43%'>Notes</th></tr></thead><tbody>" + sec_rows_html + "</tbody></table>" if sec_rows_html else ""}

    {"<h2><span class='sec-num'>05.</span> Capabilities &amp; MITRE ATT&amp;CK</h2><table><thead><tr><th style='width:26%'>Indicator</th><th style='width:42%'>Capability</th><th style='width:16%'>Category</th><th style='width:16%'>MITRE</th></tr></thead><tbody>" + cap_rows + "</tbody></table>" if cap_rows else ""}

    {"<h2><span class='sec-num'>06.</span> Extracted Network IOCs (Defanged)</h2><ul class='ioc-list'>" + ioc_items + "</ul>" if ioc_items else ""}

    {"<h2><span class='sec-num'>07.</span> Auto-Generated YARA Draft</h2><div class='yara-wrap'>" + yara_block + "</div>" if yara_block else ""}
  </div>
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
