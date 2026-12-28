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
    # URL scheme + full hostname defang (covers all TLDs including .st, .sh, .evil)
    s = re.sub(r"\bhttps?://", lambda m: m.group(0).replace("tt", "xx"), s)
    s = re.sub(
        r"\b((?:hxxps?|wxxss?)://)([^/\s:?#]+)",
        lambda m: m.group(1) + m.group(2).replace(".", "[.]"),
        s,
        flags=re.IGNORECASE,
    )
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
        "integrity_note": "Evidence digest covers case_id, hashes, filename, verdict, IOCs, and YARA rule; recompute to detect post-export tampering.",
    }


def _short_word_truncate(text: str, limit: int) -> str:
    """Truncate at a word boundary with an ellipsis instead of slicing mid-word."""
    s = str(text or "").strip()
    if len(s) <= limit:
        return s
    cut = s[:limit].rstrip()
    if " " in cut:
        cut = cut[: cut.rfind(" ")]
    else:
        cut = cut[:limit]
    return cut.rstrip(" ,;:-") + "..."


def _fmt_bytes(n: Any, decimals: int = 1) -> str:
    """Format a byte count into a compact human-readable value."""
    try:
        v = float(n or 0)
    except Exception:
        return "-"
    if v >= 1024 * 1024:
        return f"{v / (1024 * 1024):.{decimals}f} MB"
    if v >= 1024:
        return f"{v / 1024:.{decimals}f} KB"
    return f"{int(v)} B"


def _clean_prose_text(text: str) -> str:
    """Normalize legacy Indonesian merge phrases, ASCII arrows, and long hashes in report prose."""
    s = str(text or "")

    def _unpack_en(m: re.Match) -> str:
        method = (m.group(1) or "").strip().strip("()")
        rest = re.sub(r"\s{2,}", " ", m.group(2)).strip()
        return f"Unpacked ({method}) revealing {rest}" if rest else f"Unpacked ({method})"

    s = re.sub(r"Berhasil\s+di-unpack\s*\(([^)]*)\)\s*(?:mengungkap\s*)?(.*)", _unpack_en, s, flags=re.IGNORECASE)
    s = re.sub(r"teridentifikasi", "identified", s, flags=re.IGNORECASE)
    s = re.sub(r",?\s*bukan\s+malware\s+stage-2", " (known-good OSS, not stage-2 malware)", s, flags=re.IGNORECASE)
    s = re.sub(r"\s*->\s*", " \u2192 ", s)
    return re.sub(r"\b([0-9a-fA-F]{64})\b", lambda m: m.group(1)[:8] + "..." + m.group(1)[-8:], s)


def _defang_ip_ports(text: str) -> str:
    """Defang IPv4 addresses even when they carry a :port suffix."""
    return re.sub(
        r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::(\d{1,5}))?\b",
        lambda m: f"{m.group(1)}[.]{m.group(2)}[.]{m.group(3)}[.]{m.group(4)}" + (f":{m.group(5)}" if m.group(5) else ""),
        str(text or ""),
    )


def _format_cap_source(src_raw: str) -> str:
    """Render capability provenance as a clean pill plus untruncated detail."""
    s = str(src_raw or "").strip()
    if s.startswith("decoded:"):
        detail = s[len("decoded:"):].strip()
        inner = ""
        m = re.match(r"^(.*?)\s*\((import:[^)]+)\)\s*$", detail)
        if m:
            detail = m.group(1).strip()
            inner = m.group(2).strip()
        # Keep provenance labels untruncated: the Source column wraps cleanly via CSS
        sub = detail + (f" \u00b7 {inner}" if inner else "")
        body = f"<span class='src-pill src-decoded'>DECODED</span><div class='src-sub'>{_h(sub or 'decoded layer')}</div>"
        return body
    if s.startswith("import:"):
        detail = s[len("import:"):].strip()
        return f"<span class='src-pill src-import'>IMPORT</span><div class='src-sub'>{_h(detail or 'binary import')}</div>"
    detail = s.split(":", 1)[-1].strip() if s else "static"
    return f"<span class='src-pill src-static'>STATIC</span><div class='src-sub'>{_h(detail or 'static')}</div>"


def _render_mitre_pills(value: Any) -> str:
    """Render one or more ATT&CK IDs as non-breaking pills."""
    if isinstance(value, (list, tuple)):
        ids = [str(v).strip() for v in value if str(v).strip()]
    else:
        ids = [p.strip() for p in re.split(r"[,;/\s]+", str(value or "")) if p.strip()]
    if not ids:
        return "-"
    return "".join(f"<span class='mitre-pill'>{_h(mid)}</span>" for mid in ids)


def _highlight_yara(code: str) -> str:
    """HTML-escape YARA source and apply lightweight syntax highlighting.

    WeasyPrint does not support CSS generated text, so token spans are emitted directly.
    """
    import html as _html_mod

    out: List[str] = []
    pat = re.compile(
        r'(?P<comment>//[^\n]*)|'
        r'(?P<str>"(?:\\.|[^"\\])*"|/(?:\\.|[^/\\\n])+/[a-z]*)'
        r'|(?P<hex>\{[^}]*\})'
        r'|(?P<num>\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b)'
        r'|(?P<word>\b[A-Za-z_][A-Za-z0-9_]*\b)'
    )
    keywords = {
        "rule", "private", "global", "meta", "strings", "condition", "import",
        "and", "or", "not", "all", "any", "of", "them", "for", "in", "at", "filesize", "entrypoint",
    }
    pos = 0
    for m in pat.finditer(code):
        if m.start() > pos:
            out.append(_html_mod.escape(code[pos:m.start()]))
        txt = m.group(0)
        kind = m.lastgroup or ""
        if kind == "comment":
            cls = "yk-cmt"
        elif kind == "str":
            cls = "yk-str"
        elif kind == "hex":
            cls = "yk-hex"
        elif kind == "num":
            cls = "yk-num"
        else:
            if txt in keywords:
                cls = "yk-kw"
            elif txt.startswith("$"):
                cls = "yk-var"
            else:
                cls = ""
        out.append(f"<span class='{cls}'>{_html_mod.escape(txt)}</span>" if cls else _html_mod.escape(txt))
        pos = m.end()
    if pos < len(code):
        out.append(_html_mod.escape(code[pos:]))
    return "".join(out)


def _build_static_confidence_profile(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Compute an honest, deterministic Static Confidence & Analysis Limits summary (100% English)."""
    packer = rec.get("packer_report") if isinstance(rec.get("packer_report"), dict) else {}
    blind = rec.get("network_blind_spot") if isinstance(rec.get("network_blind_spot"), dict) else {}
    ks = rec.get("kill_switch_report") if isinstance(rec.get("kill_switch_report"), dict) else {}
    dyn = rec.get("dynamic_comparison") if isinstance(rec.get("dynamic_comparison"), dict) else {}
    has_dyn = bool(dyn)

    protector = str(packer.get("protector") or blind.get("protector") or "").strip()
    is_packer_blind = bool(packer.get("is_static_blind_spot"))
    bs_type = str(blind.get("blind_spot_type") or "")
    bs_resolved = (not blind.get("active")) and bs_type == "resolved_by_unpack"
    is_blind_active = bool(blind.get("active")) or (is_packer_blind and not bs_resolved)
    net_api_cnt = int(blind.get("network_api_count") or 0)
    enc_cnt = int(blind.get("encoded_strings_count") or 0)
    dec_cnt = int(blind.get("decoded_strings_count") or 0)
    wiped = [str(s) for s in (packer.get("wiped_sections") or []) if s]
    dom_sec = str(packer.get("dominant_section") or "")
    dom_ratio = float(packer.get("dominant_section_ratio") or 0.0)
    dom_ent = float(packer.get("dominant_entropy") or 0.0)
    has_urls = bool(rec.get("embedded_urls"))
    has_ips = bool(rec.get("embedded_ips"))
    packed_suspect = bool(rec.get("packed_suspect"))

    raw_findings = ks.get("findings") if isinstance(ks.get("findings"), list) else []
    guards: List[Dict[str, str]] = []
    for f in raw_findings[:10]:
        if not isinstance(f, dict):
            continue
        guards.append({
            "kind": str(f.get("kind") or "guard").replace("_", " "),
            "mitre": str(f.get("mitre") or "-"),
            "indicator": _defang_text(str(f.get("indicator") or "-"))[:90],
            "confidence": str(f.get("confidence") or "medium"),
            "summary": _defang_text(str(f.get("summary") or ""))[:180],
        })
    guard_count = int(ks.get("count") or len(guards)) if ks.get("detected") else 0

    is_partial_unpack = bs_type == "partial_unpack"
    residual_reasons = [str(r) for r in (blind.get("residual_reasons") or []) if r][:6]
    if is_partial_unpack:
        level = "moderate"
        label = "PARTIAL UNPACK (VERIFY DYNAMIC)"
        short_label = "Confidence: PARTIAL"
        accent = "#d97706"
        bg = "#fffbeb"
        border = "#fde68a"
        ink = "#92400e"
        reason = (
            str(blind.get("reason") or "Partial static unpack: some payload data was recovered, but encrypted or skipped residuals remain.")
            + (" Residuals: " + " | ".join(residual_reasons) if residual_reasons else "")
        )
    elif is_blind_active:
        level = "limited"
        label = "LIMITED (STATIC BLIND SPOT)"
        short_label = "Confidence: LIMITED"
        accent = "#dc2626"
        bg = "#fdf2f2"
        border = "#fecaca"
        ink = "#7f1d1d"
        if bs_type == "encrypted_packer" or is_packer_blind:
            detail_parts = [f"Protected by {protector or 'packer/virtualizer'}."]
            if wiped:
                detail_parts.append(f"Disk sections wiped: {', '.join(wiped)}.")
            if dom_sec and dom_ratio > 0:
                detail_parts.append(f"{dom_ratio * 100:.1f}% of the file resides in {dom_sec} (entropy {dom_ent:.3f}).")
            detail_parts.append("Static parsing cannot recover concealed runtime C2 indicators or payload logic before unpacking.")
            reason = " ".join(detail_parts)
        else:
            reason = (
                f"Detected {net_api_cnt} network API reference(s) with zero plaintext URLs or IPs"
                + (f" ({enc_cnt} unresolved encoded string(s), {dec_cnt} decoded)." if enc_cnt > 0 else ".")
                + " Hosts may be constructed dynamically at runtime or hidden inside encrypted config blobs."
            )
    elif bs_resolved:
        level = "moderate" if guard_count else ("corroborated" if has_dyn else "static")
        label = "UNPACKED (VERIFY RUNTIME)" if not has_dyn else "CORROBORATED (TRACE ATTACHED)"
        short_label = "Confidence: UNPACKED" if not has_dyn else "Confidence: CORROBORATED"
        accent = "#d97706" if not has_dyn else "#059669"
        bg = "#fffbeb" if not has_dyn else "#ecfdf5"
        border = "#fde68a" if not has_dyn else "#a7f3d0"
        ink = "#92400e" if not has_dyn else "#065f46"
        reason = (
            f"Initial static blind spot ({protector or 'packed layer'}) was resolved by static unpacking. "
            "Runtime behavior and live environment-gated branches remain unverified without dynamic telemetry."
            if not has_dyn
            else f"Static blind spot ({protector or 'packed layer'}) was resolved and corroborated with uploaded runtime trace."
        )
    elif guard_count > 0:
        level = "moderate"
        label = "MODERATE (ENV GUARDS DETECTED)"
        short_label = "Confidence: MODERATE"
        accent = "#d97706"
        bg = "#fffbeb"
        border = "#fde68a"
        ink = "#92400e"
        reason = (
            f"Detected {guard_count} static environment/execution guard indicator(s). "
            "Witcher never executes samples or spoofs live environment checks; gated branches may stay hidden statically."
        )
    elif packed_suspect and not (has_urls or has_ips):
        level = "limited"
        label = "LIMITED (PACKED / ZERO IOC)"
        short_label = "Confidence: LIMITED"
        accent = "#dc2626"
        bg = "#fdf2f2"
        border = "#fecaca"
        ink = "#7f1d1d"
        reason = (
            "High entropy or packing signals were observed with zero plaintext network IOCs. "
            "Do not interpret zero extracted IOCs as clean or benign."
        )
    elif has_dyn:
        level = "corroborated"
        label = "CORROBORATED (TRACE ATTACHED)"
        short_label = "Confidence: CORROBORATED"
        accent = "#059669"
        bg = "#ecfdf5"
        border = "#a7f3d0"
        ink = "#065f46"
        cov = dyn.get("coverage_pct")
        tname = str(dyn.get("trace_filename") or "runtime trace")
        reason = (
            f"Static findings cross-checked against uploaded runtime telemetry ({tname}"
            + (f", {cov}% static indicator overlap" if cov is not None else "")
            + ")."
        )
    else:
        level = "static"
        label = "STATIC-ONLY (NO RUNTIME TRACE)"
        short_label = "Static-Only"
        accent = "#334155"
        bg = "#f8fafc"
        border = "#cbd5e1"
        ink = "#1e293b"
        reason = (
            "No packer blind spot or environment-guard indicator triggered. "
            "All findings reflect zero-execution static parsing; runtime execution and network contact are not confirmed."
        )

    evidence_mode = (
        f"Static + Runtime Trace ({str(dyn.get('trace_filename') or 'trace')}, {dyn.get('coverage_pct', 0)}% overlap)"
        if has_dyn
        else "Static-only (zero execution on host)"
    )
    if is_partial_unpack:
        blind_status = f"Partial unpack ({len(residual_reasons)} residual)"
    elif bs_resolved:
        blind_status = "Resolved by static unpack"
    elif is_blind_active:
        if bs_type == "encrypted_packer" or is_packer_blind:
            blind_status = "Active (wiped / encrypted)" if wiped else "Active (packed / virtualized)"
        else:
            blind_status = f"Active ({net_api_cnt} net APIs, 0 IOCs)"
    elif packed_suspect and not (has_urls or has_ips):
        blind_status = "Suspected (packed, zero IOC)"
    else:
        blind_status = "None detected"

    next_steps: List[str] = []
    if is_partial_unpack:
        next_steps.append("Static unpacking was only partial: run the sample inside an isolated sandbox VM to expose remaining encrypted or gated stages.")
        next_steps.append("Capture a post-unpack memory dump or upload runtime logs (Zeek/HAR or Sysmon/Procmon) to Dynamic Trace Comparison.")
    elif is_blind_active or (packed_suspect and not (has_urls or has_ips)):
        next_steps.append("Run the sample only inside an isolated, network-segmented sandbox VM and capture a post-unpack memory dump.")
        next_steps.append("Re-upload the unpacked dump to Witcher for full static extraction of strings, imports, and IOCs.")
        if packer.get("is_commercial_virtualizer"):
            next_steps.append("For VMProtect-class virtualizers, try the optional air-gapped Wine/Unicorn sidecars (--network none) before full dynamic analysis.")
    if guard_count > 0:
        next_steps.append("Review the guard indicators below before assuming sandbox silence means benign behavior.")
    if not has_dyn and not is_partial_unpack and (is_blind_active or guard_count > 0 or packed_suspect):
        next_steps.append("Upload Zeek TSV, HAR JSON, or plain-text/CSV runtime logs (e.g., Sysmon/Procmon) to Dynamic Trace Comparison to corroborate static predictions.")

    return {
        "level": level,
        "label": label,
        "short_label": short_label,
        "accent": accent,
        "bg": bg,
        "border": border,
        "ink": ink,
        "reason": reason,
        "evidence_mode": evidence_mode,
        "blind_status": blind_status,
        "protector": protector or "None detected",
        "guard_count": guard_count,
        "guards": guards,
        "has_dyn": has_dyn,
        "next_steps": next_steps,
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
    conf = _build_static_confidence_profile(rec)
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
        "## Static Confidence & Analysis Limits",
        f"- **Confidence Status**: **{conf['label']}**",
        f"- **Evidence Mode**: {conf['evidence_mode']}",
        f"- **Static Blind Spot**: {conf['blind_status']}",
        f"- **Protector / Packer**: {conf['protector']}",
        f"- **Environment Guards**: `{conf['guard_count']}`",
        f"- **Assessment Note**: {conf['reason']}",
    ])
    if conf["guards"]:
        lines.extend([
            "",
            "| Guard Type | MITRE | Confidence | Indicator |",
            "|---|---|---|---|",
        ])
        for g in conf["guards"]:
            lines.append(f"| {g['kind']} | `{g['mitre']}` | {g['confidence']} | `{g['indicator'].replace('|', ' ')}` |")
    if conf["next_steps"]:
        lines.extend(["", "**Recommended Next Steps**:"])
        for i, step in enumerate(conf["next_steps"], start=1):
            lines.append(f"{i}. {step}")
    lines.append("")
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
        lines.extend(["", "## 7. Capabilities & MITRE ATT&CK", "| Indicator | Capability | Source | Category | MITRE |", "|---|---|---|---|---|"])
        for c in caps[:30]:
            src = str(c.get("source_ref") or "static").replace("|", " ")
            lines.append(f"| `{c.get('indicator')}` | {c.get('capability')} | `{src}` | {c.get('category')} | {c.get('mitre') or '-'} |")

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
    # Y-axis gridlines & labels (0..8 at 2-point intervals) plus a 7.0 unpack threshold line
    for tick in (0, 2, 4, 6, 8):
        y = pad_t + chart_h - (tick / 8.0) * chart_h
        parts.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{w - pad_r}" y2="{y:.1f}" stroke="#e2e8f0" stroke-width="0.9" />')
        parts.append(f'<text x="{pad_l - 6}" y="{y + 3:.1f}" text-anchor="end" font-family="DejaVu Sans, sans-serif" font-size="7.5" fill="#64748b">{tick}</text>')

    # Label the dashed high-entropy threshold (7.0) in the right gutter
    thr_y = pad_t + chart_h - (7.0 / 8.0) * chart_h
    parts.append(f'<line x1="{pad_l}" y1="{thr_y:.1f}" x2="{w - pad_r}" y2="{thr_y:.1f}" stroke="#dc2626" stroke-width="0.8" stroke-dasharray="3 2" stroke-opacity="0.65" />')
    parts.append(f'<text x="{w - pad_r}" y="{thr_y - 2.6:.1f}" text-anchor="end" font-family="DejaVu Sans, sans-serif" font-size="6" fill="#b91c1c">7.0</text>')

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

    colors = ["#dc2626", "#111827", "#64748b", "#cbd5e1"]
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
                f'<path d="M {cx} {cy} L {x1:.2f} {y1:.2f} A {r} {r} 0 {large} 1 {x2:.2f} {y2:.2f} Z" fill="{fill}" stroke="#ffffff" stroke-width="1.2" />'
            )
            angle = next_angle

    # Small crisp inner white dot for refined editorial donut feel
    slices.append(f'<circle cx="{cx}" cy="{cy}" r="18" fill="#ffffff" />')
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 112 112" width="102" height="102" style="display:block;margin-left:auto;flex-shrink:0;">'
        + "".join(slices)
        + "</svg>"
    )

    # Largest-remainder rounding so displayed percentages always sum to 100
    raw_pcts = [(val / total) * 100.0 for _, val in ordered]
    floors = [int(p) for p in raw_pcts]
    remainder = 100 - sum(floors)
    order = sorted(range(len(floors)), key=lambda i: (raw_pcts[i] - floors[i]), reverse=True)
    pcts = list(floors)
    for i in order[: max(0, remainder)]:
        pcts[i] += 1

    legend_rows = []
    for idx, (label, val) in enumerate(ordered):
        pct = pcts[idx]
        color = colors[idx % len(colors)]
        border = "1px solid #94a3b8" if color == "#cbd5e1" else "none"
        legend_rows.append(
            f"<div class='leg-row'><span class='leg-dot-cell'><span class='leg-dot' style='background:{color};border:{border};'></span></span>"
            f"<span class='leg-lbl'>{_h(label[:18])}</span><span class='leg-val'>{pct}%</span></div>"
        )
    return (
        "<table class='pie-tbl'><tr>"
        f"<td class='pie-leg'>{''.join(legend_rows)}</td>"
        f"<td class='pie-svg'>{svg}</td>"
        "</tr></table>"
    )


def _svg_flow_dag(rec: Dict[str, Any]) -> str:
    """Render a BloodHound-style tactical node-link DAG matching the Witcher UI canvas.

    Uses real flow_graph nodes/edges, topological left-to-right layering, distinct node shapes
    (circle / hexagon / diamond), dashed bezier arrows with pill labels, and exact aspect ratio.
    """
    import math
    from collections import deque

    graph = rec.get("flow_graph") or {}
    raw_nodes = list(graph.get("nodes") or [])
    raw_edges = list(graph.get("edges") or [])
    if not raw_nodes:
        return ""

    # Prioritize root + connected high-risk nodes (keep canvas crisp and uncrowded)
    max_nodes = 12
    if len(raw_nodes) > max_nodes:
        scored = sorted(
            enumerate(raw_nodes),
            key=lambda it: (
                0 if it[0] == 0 else 1,
                0 if it[1].get("is_choke_point") else 1,
                it[0],
            ),
        )
        keep_ids = {str(n.get("id")) for _, n in scored[:max_nodes]}
        nodes = [n for n in raw_nodes if str(n.get("id")) in keep_ids][:max_nodes]
    else:
        nodes = raw_nodes

    node_by_id = {str(n.get("id")): n for n in nodes}
    edges = [
        e for e in raw_edges
        if str(e.get("source")) in node_by_id and str(e.get("target")) in node_by_id
        and str(e.get("source")) != str(e.get("target"))
    ]

    # Compute in-degree / out-degree for topological layering
    adj: Dict[str, List[str]] = {nid: [] for nid in node_by_id}
    indeg: Dict[str, int] = {nid: 0 for nid in node_by_id}
    outdeg: Dict[str, int] = {nid: 0 for nid in node_by_id}
    for e in edges:
        s, t = str(e.get("source")), str(e.get("target"))
        adj[s].append(t)
        indeg[t] += 1
        outdeg[s] += 1

    # Assign column/layer (BFS from roots, fallback to stage bucket)
    def _stage_col(stage: str) -> int:
        s = (stage or "").lower()
        if "initial" in s or "entry" in s:
            return 0
        if "post" in s or "unpack" in s or "lib" in s:
            return 1
        if "lateral" in s or "exec" in s or "persist" in s or "evasion" in s:
            return 2
        if "exfil" in s or "c2" in s or "impact" in s:
            return 3
        return 1

    layer: Dict[str, int] = {}
    roots = [nid for nid, d in indeg.items() if d == 0]
    if not roots:
        roots = [str(nodes[0].get("id"))]
    q = deque()
    for r in roots:
        layer[r] = 0
        q.append(r)
    while q:
        u = q.popleft()
        for v in adj.get(u, []):
            cand = min(4, layer[u] + 1)
            if v not in layer or cand > layer[v]:
                # Prevent cycles from pushing forever
                if cand <= 4:
                    layer[v] = cand
                    if cand < 4:
                        q.append(v)

    for n in nodes:
        nid = str(n.get("id"))
        if nid not in layer:
            layer[nid] = _stage_col(str(n.get("stage") or ""))

    # Group into columns and compact empty columns
    cols_map: Dict[int, List[Dict[str, Any]]] = {}
    for n in nodes:
        c = layer[str(n.get("id"))]
        cols_map.setdefault(c, []).append(n)
    ordered_cols = [cols_map[k] for k in sorted(cols_map.keys())]
    n_cols = len(ordered_cols)
    max_in_col = max((len(col) for col in ordered_cols), default=1)

    # Dynamic wide horizontal canvas matching the Witcher UI workbench
    vb_w = max(960, 120 + n_cols * 220)
    vb_h = max(470, min(600, 100 + max_in_col * 86))
    pad_x = 86
    pad_y = 58
    usable_w = max(1, vb_w - pad_x * 2)
    usable_h = max(1, vb_h - pad_y * 2)

    pos: Dict[str, tuple[float, float]] = {}
    for ci, col in enumerate(ordered_cols):
        cx = pad_x + (usable_w * ci / max(1, n_cols - 1)) if n_cols > 1 else vb_w / 2.0
        m = len(col)
        for ri, n in enumerate(col):
            if m == 1:
                cy = vb_h / 2.0
            else:
                step = usable_h / (m - 1)
                cy = pad_y + ri * step
            pos[str(n.get("id"))] = (cx, cy)

    def _node_style(n: Dict[str, Any]) -> tuple[str, str, str, str]:
        """Return (shape, stroke_color, fill_tint, icon_kind)."""
        stage = str(n.get("stage") or "").lower()
        ntype = str(n.get("node_type") or "").lower()
        label = str(n.get("label") or "").lower()
        risk = int(n.get("risk_score") or 0)

        if "persist" in stage or "evasion" in label or "guard" in label or "kill-switch" in label:
            shape, icon = "diamond", "gear"
        elif "exfil" in stage or "http" in label or "ip" in ntype or "url" in ntype or any(c.isdigit() for c in label[:3]) and "." in label or ".com" in label or ".org" in label or ".to" in label:
            shape, icon = "hex", "cloud"
        elif "initial" in stage or "clr main" in label or "entry" in label:
            shape, icon = "circle", "lock"
        elif "unpacked" in label or "exec" in label or "process" in label:
            shape, icon = "circle", "term"
        elif "lib" in label or "dll" in label or "pe /" in label:
            shape, icon = "circle", "cube"
        elif "file" in label or "temp" in label:
            shape, icon = "circle", "doc"
        else:
            shape, icon = "circle", "bug"

        risk = int(n.get("risk_score") or 0)
        is_choke = bool(n.get("is_choke_point"))
        if risk >= 80 or is_choke and ("unpacked" in label or "guard" in label or "kill-switch" in label) or "persist" in stage or "evasion" in label or "guard" in label or "file" in label or "unpacked" in label:
            if "initial" in stage or "clr main" in label:
                stroke, tint = "#38bdf8", "#0d1f2d"
            elif "unpacked" in label or "persist" in stage or "evasion" in label or "guard" in label or "file" in label or risk >= 80:
                stroke, tint = "#ef4444", "#241016"
            else:
                stroke, tint = "#f59e0b", "#221a10"
        elif "initial" in stage or "clr main" in label or "entry" in label:
            stroke, tint = "#38bdf8", "#0d1f2d"
        elif "exfil" in stage or "lateral" in stage or "process" in label or "embedded pe" in label:
            if any(k in label for k in ("sqlite", "docs", "microsoft")):
                stroke, tint = "#64748b", "#141923"
            elif any(c.isdigit() for c in label[:3]) and ":" in label:
                stroke, tint = "#ef4444", "#241016"
            else:
                stroke, tint = "#f59e0b", "#221a10"
        else:
            stroke, tint = "#64748b", "#141923"
        return shape, stroke, tint, icon

    def _icon_svg(kind: str, cx: float, cy: float, color: str) -> str:
        """Pure line/rect/circle/polygon icons (zero SVG arc commands for WeasyPrint safety)."""
        x, y = cx - 9, cy - 9
        if kind == "lock":
            return (
                f'<rect x="{x+3}" y="{y+8}" width="12" height="8" rx="1.8" fill="none" stroke="{color}" stroke-width="1.5"/>'
                f'<polyline points="{x+6},{y+8} {x+6},{y+4.5} {x+12},{y+4.5} {x+12},{y+8}" fill="none" stroke="{color}" stroke-width="1.5"/>'
                f'<circle cx="{cx}" cy="{y+12}" r="1.1" fill="{color}"/>'
            )
        if kind == "cloud":
            return (
                f'<circle cx="{x+6.5}" cy="{y+11}" r="3.2" fill="none" stroke="{color}" stroke-width="1.35"/>'
                f'<circle cx="{x+10.2}" cy="{y+8.8}" r="3.6" fill="none" stroke="{color}" stroke-width="1.35"/>'
                f'<circle cx="{x+13.2}" cy="{y+11.2}" r="2.6" fill="none" stroke="{color}" stroke-width="1.35"/>'
                f'<rect x="{x+5.5}" y="{y+9.8}" width="8.5" height="4.2" fill="#090c11" stroke="none"/>'
                f'<line x1="{x+6}" y1="{y+14}" x2="{x+13.5}" y2="{y+14}" stroke="{color}" stroke-width="1.4" stroke-linecap="round"/>'
                f'<line x1="{cx}" y1="{y+12.8}" x2="{cx}" y2="{y+8.8}" stroke="{color}" stroke-width="1.3" stroke-linecap="round"/>'
                f'<polyline points="{cx-2},{y+10.5} {cx},{y+8.5} {cx+2},{y+10.5}" fill="none" stroke="{color}" stroke-width="1.3" stroke-linecap="round"/>'
            )
        if kind == "gear":
            return (
                f'<circle cx="{cx}" cy="{cy}" r="4.2" fill="none" stroke="{color}" stroke-width="1.5"/>'
                f'<circle cx="{cx}" cy="{cy}" r="1.5" fill="{color}"/>'
                f'<line x1="{cx}" y1="{cy-6.8}" x2="{cx}" y2="{cy-4.6}" stroke="{color}" stroke-width="1.5" stroke-linecap="round"/>'
                f'<line x1="{cx}" y1="{cy+4.6}" x2="{cx}" y2="{cy+6.8}" stroke="{color}" stroke-width="1.5" stroke-linecap="round"/>'
                f'<line x1="{cx-6.8}" y1="{cy}" x2="{cx-4.6}" y2="{cy}" stroke="{color}" stroke-width="1.5" stroke-linecap="round"/>'
                f'<line x1="{cx+4.6}" y1="{cy}" x2="{cx+6.8}" y2="{cy}" stroke="{color}" stroke-width="1.5" stroke-linecap="round"/>'
            )
        if kind == "term":
            return (
                f'<rect x="{x+2}" y="{y+3}" width="14" height="12" rx="2" fill="none" stroke="{color}" stroke-width="1.45"/>'
                f'<polyline points="{x+5.5},{y+7.5} {x+8},{y+9.5} {x+5.5},{y+11.5}" fill="none" stroke="{color}" stroke-width="1.4" stroke-linecap="round"/>'
                f'<line x1="{x+9.5}" y1="{y+11.5}" x2="{x+12.5}" y2="{y+11.5}" stroke="{color}" stroke-width="1.4" stroke-linecap="round"/>'
            )
        if kind == "cube":
            return (
                f'<polygon points="{cx},{y+2} {x+16},{y+6} {x+16},{y+13} {cx},{y+16.5} {x+2},{y+13} {x+2},{y+6}" fill="none" stroke="{color}" stroke-width="1.4"/>'
                f'<polyline points="{x+2},{y+6} {cx},{y+9.5} {x+16},{y+6}" fill="none" stroke="{color}" stroke-width="1.2"/>'
                f'<line x1="{cx}" y1="{y+9.5}" x2="{cx}" y2="{y+16.5}" stroke="{color}" stroke-width="1.2"/>'
            )
        return (
            f'<rect x="{x+3}" y="{y+2}" width="12" height="14" rx="1.8" fill="none" stroke="{color}" stroke-width="1.45"/>'
            f'<line x1="{x+6}" y1="{y+7}" x2="{x+12}" y2="{y+7}" stroke="{color}" stroke-width="1.35" stroke-linecap="round"/>'
            f'<line x1="{x+6}" y1="{y+10.5}" x2="{x+10}" y2="{y+10.5}" stroke="{color}" stroke-width="1.35" stroke-linecap="round"/>'
        )

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {vb_w} {vb_h}" '
        f'style="display:block;width:100%;height:auto;border-radius:7px;border:1px solid #1f2937;background:#090c11;">',
        "<defs>",
        '<pattern id="dagDots" width="22" height="22" patternUnits="userSpaceOnUse">'
        '<circle cx="11" cy="11" r="0.85" fill="rgba(148,163,184,0.22)"/></pattern>',
        "</defs>",
        f'<rect width="{vb_w}" height="{vb_h}" fill="#090c11"/>',
        f'<rect width="{vb_w}" height="{vb_h}" fill="url(#dagDots)"/>',
    ]

    def _arrowhead(tx: float, ty: float, dx: float, dy: float, color: str) -> str:
        """Explicit polygon arrowhead (avoids WeasyPrint <marker> origin bug)."""
        ln = math.hypot(dx, dy) or 1.0
        ux, uy = dx / ln, dy / ln
        px, py = -uy, ux
        size = 7.5
        w = 4.2
        bx, by = tx - ux * size, ty - uy * size
        p1 = f"{tx:.1f},{ty:.1f}"
        p2 = f"{bx + px * w:.1f},{by + py * w:.1f}"
        p3 = f"{bx - px * w:.1f},{by - py * w:.1f}"
        return f'<polygon points="{p1} {p2} {p3}" fill="{color}"/>'

    # Edges FIRST (dashed curved Beziers with explicit arrowheads + pill labels)
    r_node = 26
    for e in edges[:24]:
        s_id, t_id = str(e.get("source")), str(e.get("target"))
        x1, y1 = pos[s_id]
        x2, y2 = pos[t_id]
        dx = x2 - x1
        dy = y2 - y1
        dist = math.hypot(dx, dy) or 1.0
        sx = x1 + (dx / dist) * (r_node + 2)
        sy = y1 + (dy / dist) * (r_node + 2)
        tx = x2 - (dx / dist) * (r_node + 4)
        ty = y2 - (dy / dist) * (r_node + 4)

        lbl = str(e.get("label") or "").strip().upper()
        is_evade = any(k in lbl for k in ("PERSIST", "EVAD", "GUARD"))
        ecolor = "#a78bfa" if is_evade else "#38bdf8"

        if abs(dx) >= abs(dy) * 0.6:
            cx1 = sx + (tx - sx) * 0.45
            cy1 = sy
            cx2 = sx + (tx - sx) * 0.55
            cy2 = ty
            dpath = f"M {sx:.1f} {sy:.1f} C {cx1:.1f} {cy1:.1f}, {cx2:.1f} {cy2:.1f}, {tx:.1f} {ty:.1f}"
            tdx, tdy = tx - cx2, ty - cy2
            mx, my = (sx + tx) / 2.0, (sy + ty) / 2.0
        else:
            mx, my = (sx + tx) / 2.0, (sy + ty) / 2.0
            dpath = f"M {sx:.1f} {sy:.1f} Q {mx + 12:.1f} {my:.1f} {tx:.1f} {ty:.1f}"
            tdx, tdy = tx - (mx + 12), ty - my

        parts.append(
            f'<path d="{dpath}" fill="none" stroke="{ecolor}" stroke-opacity="0.82" '
            f'stroke-width="1.55" stroke-dasharray="5 4"/>'
        )
        parts.append(_arrowhead(tx, ty, tdx, tdy, ecolor))
        if lbl:
            short_lbl = _defang_ip_ports(lbl)[:16]
            lw = max(38, len(short_lbl) * 4.5 + 10)
            parts.append(
                f'<rect x="{mx - lw/2:.1f}" y="{my - 7.5:.1f}" width="{lw:.1f}" height="14" rx="7" '
                f'fill="#0f172a" stroke="{ecolor}" stroke-opacity="0.55" stroke-width="0.9"/>'
                f'<text x="{mx:.1f}" y="{my + 2.2:.1f}" text-anchor="middle" '
                f'font-family="DejaVu Sans Mono, monospace" font-size="6.1" font-weight="700" fill="#cbd5e1">{_h(short_lbl)}</text>'
            )

    # Nodes ON TOP
    for n in nodes:
        nid = str(n.get("id"))
        cx, cy = pos[nid]
        shape, stroke, tint, icon_kind = _node_style(n)
        risk = int(n.get("risk_score") or 0)
        is_choke = bool(n.get("is_choke_point")) or (indeg.get(nid, 0) + outdeg.get(nid, 0) >= 3)
        label = _defang_ip_ports(str(n.get("label") or nid).strip())
        if len(label) > 22:
            label = label[:20] + ".."

        # Outer subtle halo
        if shape == "hex":
            pts_o = " ".join(f"{cx + 30*math.cos(math.radians(60*k - 30)):.1f},{cy + 30*math.sin(math.radians(60*k - 30)):.1f}" for k in range(6))
            pts_i = " ".join(f"{cx + 25*math.cos(math.radians(60*k - 30)):.1f},{cy + 25*math.sin(math.radians(60*k - 30)):.1f}" for k in range(6))
            parts.append(f'<polygon points="{pts_o}" fill="{stroke}" fill-opacity="0.14"/>')
            parts.append(f'<polygon points="{pts_i}" fill="{tint}" stroke="{stroke}" stroke-width="2.1"/>')
        elif shape == "diamond":
            d_o = f"{cx},{cy-31} {cx+31},{cy} {cx},{cy+31} {cx-31},{cy}"
            d_i = f"{cx},{cy-25} {cx+25},{cy} {cx},{cy+25} {cx-25},{cy}"
            parts.append(f'<polygon points="{d_o}" fill="{stroke}" fill-opacity="0.14"/>')
            parts.append(f'<polygon points="{d_i}" fill="{tint}" stroke="{stroke}" stroke-width="2.1"/>')
        else:
            parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="29" fill="{stroke}" fill-opacity="0.14"/>')
            parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="24" fill="{tint}" stroke="{stroke}" stroke-width="2.1"/>')

        # Inner vector icon
        parts.append(_icon_svg(icon_kind, cx, cy, "#f8fafc" if stroke != "#f59e0b" else "#fde68a"))

        # Top-left CHOKE PT pill (lifted clear of the node halo)
        if is_choke:
            parts.append(
                f'<rect x="{cx - 42:.1f}" y="{cy - 48:.1f}" width="44" height="13" rx="4" fill="#c2410c" stroke="#fb923c" stroke-width="0.7"/>'
                f'<text x="{cx - 20:.1f}" y="{cy - 39.2:.1f}" text-anchor="middle" '
                f'font-family="DejaVu Sans, sans-serif" font-size="6.1" font-weight="700" fill="#ffffff">CHOKE PT</text>'
            )

        # Top-right % badge (lifted clear of the node halo)
        if risk > 0:
            parts.append(
                f'<rect x="{cx + 12:.1f}" y="{cy - 47:.1f}" width="26" height="13" rx="6.5" fill="#0f172a" stroke="{stroke}" stroke-width="1"/>'
                f'<text x="{cx + 25:.1f}" y="{cy - 38.2:.1f}" text-anchor="middle" '
                f'font-family="DejaVu Sans Mono, monospace" font-size="6.1" font-weight="700" fill="#f8fafc">{risk}%</text>'
            )

        # Centered label underneath node
        parts.append(
            f'<text x="{cx:.1f}" y="{cy + 46:.1f}" text-anchor="middle" '
            f'font-family="DejaVu Sans, sans-serif" font-size="8.4" font-weight="700" fill="#f1f5f9">{_h(label)}</text>'
        )

    # Compact shape legend along the bottom edge of the canvas
    parts.append(
        f'<text x="{pad_x / 2:.1f}" y="{vb_h - 12:.1f}" font-family="DejaVu Sans, sans-serif" font-size="7" fill="#94a3b8">'
        '&#9679; Process/Entry &nbsp;&nbsp; &#9670; Persistence/Guard &nbsp;&nbsp; &#11047; Network &nbsp;&nbsp; | &nbsp;&nbsp; Dashed edge = behavioral transition'
        '</text>'
    )
    parts.append("</svg>")
    return "".join(parts)


def generate_artifact_html(rec: Dict[str, Any]) -> str:
    coc = _compute_chain_of_custody(rec)
    conf = _build_static_confidence_profile(rec)
    score = int(rec.get("risk_score") or 0)
    # Witcher palette: Crimson primary for high risk, Amber for medium, Emerald for low
    accent = "#dc2626" if score >= 75 else ("#d97706" if score >= 45 else "#059669")
    accent_dark = "#991b1b" if score >= 75 else ("#92400e" if score >= 45 else "#065f46")
    tint_bg = "#fdf2f2" if score >= 75 else ("#fffbeb" if score >= 45 else "#ecfdf5")
    tint_border = "#fecaca" if score >= 75 else ("#fde68a" if score >= 45 else "#a7f3d0")
    verdict_short = "HIGH RISK" if score >= 75 else ("MEDIUM RISK" if score >= 45 else "LOW RISK")
    logo_uri = _logo_data_uri()

    def _clean_highlight(s: str) -> str:
        t = _clean_prose_text(s)
        t = t.replace("Dynamic DLL loading (Unicode), Dynamic DLL loading", "Dynamic DLL loading (A/W)")
        t = re.sub(r",?\s*Dynamic DLL loading\s*\.?$", "", t)
        t = _defang_ip_ports(t)
        return t

    raw_steps = [str(s) for s in (rec.get("what_it_does") or [])]
    highlight_steps = raw_steps[:3] if raw_steps else ["Static parsing completed with zero sample execution."]
    highlights_html = "".join(
        f"<div class='hl-item'><span class='hl-cell-icon'><span class='hl-circle'>&#8594;</span></span>"
        f"<span class='hl-text'>{_h(_short_word_truncate(_clean_highlight(s), 145))}</span></div>"
        for s in highlight_steps
    )

    filename = str(rec.get("filename") or "artifact")
    short_name = filename if len(filename) <= 44 else (filename[:24] + "..." + filename[-12:])
    summary_text = _clean_prose_text(str(rec.get("what_is_it") or rec.get("ai_summary") or ""))
    summary_text = summary_text.replace("(0 URL, ", "(").replace(", 0 URL", "")
    summary_text = re.sub(r"\b1 embedded payload/container\(s\)", "1 embedded payload", summary_text)
    summary_text = summary_text.replace("PE EXE (Executable)", "PE32+ executable")
    # Defang after prose cleanup so URLs/emails/IPs in the Executive Summary stay neuted
    summary_text = _defang_text(summary_text)
    overall_ent = float(rec.get("overall_entropy") or 0.0)
    size_bytes = int(rec.get("size_bytes") or 0)
    size_kb = _fmt_bytes(size_bytes)
    n_urls = len(rec.get("embedded_urls") or [])
    n_ips = len(rec.get("embedded_ips") or [])
    n_layers = len(rec.get("decoded_layers") or [])
    n_unpacked = len(rec.get("unpacked_children") or [])
    n_caps = len(rec.get("capabilities") or [])
    n_mitre = len({
        m for c in (rec.get("capabilities") or [])
        for m in re.split(r"[,;/\s]+", str(c.get("mitre") or "")) if m
    })
    packed_flag = "Yes (high entropy / packer signals)" if rec.get("packed_suspect") else "No obvious packer overlay"

    if n_unpacked > 0:
        unpack_line = f"Unpacked stage(s): {n_unpacked}; decoded layer(s): {n_layers}."
    else:
        unpack_line = f"Decoded layers recovered: {n_layers}."
    analysis_1 = (
        f"Entropy measured at {overall_ent:.3f} across {size_kb} ({rec.get('file_kind') or 'unknown'}). "
        f"Packed suspect: {packed_flag}. {unpack_line}"
    )

    url_lbl = f"{n_urls} defanged URL{'s' if n_urls != 1 else ''}"
    ip_lbl = f"{n_ips} IP indicator{'s' if n_ips != 1 else ''}"
    if n_urls and n_ips:
        ioc_phrase = f"{url_lbl} and {ip_lbl}"
    elif n_ips:
        ioc_phrase = ip_lbl
    elif n_urls:
        ioc_phrase = url_lbl
    else:
        ioc_phrase = "no network indicators"
    analysis_2 = (
        f"Static sweep identified {ioc_phrase}. "
        "Evidence digest is anchored in Chain of Custody to detect post-export tampering."
    )
    if conf["level"] == "limited":
        verdict_note = (
            f"Scored {score}/100 ({verdict_short}). Static analysis reached a limit (see Appendix 01); "
            f"do not treat zero extracted IOCs as clean. Isolate and obtain an unpacked dump or runtime trace."
        )
    elif score >= 45:
        verdict_note = (
            f"Scored {score}/100 ({verdict_short}). Treat this sample as untrusted: isolate affected endpoints, "
            f"hunt for the defanged indicators in the IOC section, and validate the draft YARA rule before deployment."
        )
    else:
        verdict_note = (
            f"Scored {score}/100 ({verdict_short}). Low static risk observed; still verify hash provenance "
            f"and runtime telemetry before approving execution in production."
        )

    bar_svg = _svg_bar_chart(rec.get("sections") or [], overall_ent)
    pie_html = _svg_pie_chart(rec)
    dag_svg = _svg_flow_dag(rec)

    nodes = (rec.get("flow_graph") or {}).get("nodes") or []
    flow_rows = "".join(
        f"<tr><td class='num'>{i}</td><td><span class='stage-pill'>{_h(n.get('stage'))}</span></td>"
        f"<td><strong>{_h(_defang_ip_ports(n.get('label')))}</strong></td>"
        f"<td>{_h(_defang_ip_ports(_clean_prose_text(n.get('subtitle') or '-')))}</td>"
        f"<td>{_render_mitre_pills((n.get('ttp') or {}).get('mitre'))}</td></tr>"
        for i, n in enumerate(nodes, start=1)
    )
    dec_html = "".join(
        f"<div class='card'><div class='card-h'><span class='card-t'>{_h(d.get('layer'))}</span>"
        f"<span class='card-m'>{_h(d.get('source_ref') or d.get('encoding'))}</span></div>"
        f"<pre>{_h(_defang_ip_ports(str(d.get('output') or '')))}</pre></div>"
        for d in (rec.get("decoded_layers") or [])[:8]
    )
    sec_rows = []
    sections_list = (rec.get("sections") or [])[:20]
    has_sec_notes = any(str(s.get("note") or "").strip() for s in sections_list)
    for s in sections_list:
        ent_v = float(s.get("entropy") or 0.0)
        bar_pct = max(2, min(100, int((ent_v / 8.0) * 100)))
        bar_c = "#dc2626" if ent_v >= 7.0 else ("#1e293b" if ent_v >= 5.0 else "#94a3b8")
        note_td = f"<td>{_h(s.get('note') or '-')}</td>" if has_sec_notes else ""
        sec_rows.append(
            f"<tr><td><code>{_h(s.get('name'))}</code></td><td><code>{hex(int(s.get('offset') or 0))}</code></td>"
            f"<td class='num-r'>{_h(_fmt_bytes(s.get('size')))}</td>"
            f"<td><div class='ent-wrap'><span class='ent-num'>{ent_v:.2f}</span>"
            f"<span class='ent-track'><span class='ent-fill' style='width:{bar_pct}%;background:{bar_c};'></span></span></div></td>"
            f"<td>{_h(''.join(s.get('flags') or []))}</td>{note_td}</tr>"
        )
    sec_rows_html = "".join(sec_rows)
    sec_notes_th = "<th style='width:24%'>Notes</th>" if has_sec_notes else ""
    sec_thead = (
        "<th style='width:15%'>Name</th><th style='width:11%'>Offset</th><th style='width:11%'>Size</th>"
        "<th style='width:19%'>Entropy</th><th style='width:8%'>Flags</th>" + sec_notes_th
    )

    def _cap_src_pill(src_raw: str) -> str:
        return _format_cap_source(src_raw)

    cap_rows = "".join(
        f"<tr><td><code>{_h(_defang_ip_ports(c.get('indicator')))}</code></td><td>{_h(_defang_ip_ports(_clean_prose_text(c.get('capability'))))}</td>"
        f"<td>{_cap_src_pill(str(c.get('source_ref') or ''))}</td>"
        f"<td><span class='cat-lbl'>{_h(str(c.get('category') or '').replace('_', ' ').title())}</span></td>"
        f"<td>{_render_mitre_pills(c.get('mitre'))}</td></tr>"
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
    yara_raw = str(rec.get("yara_draft") or "")
    yara_display = re.sub(
        r'(description\s*=\s*)"Auto-generated detection draft for [^"]*"',
        lambda m: f'{m.group(1)}"Auto-generated detection draft for {coc["case_id"]} ({short_name})"',
        yara_raw,
    )
    # Defang IPv4 addresses inside YARA comments too so no live IOC leaks into the PDF/HTML
    yara_display = re.sub(
        r"(//[^\n]*)",
        lambda m: _defang_ip_ports(m.group(1)),
        yara_display,
    )
    yara_block = _highlight_yara(yara_display)
    guard_rows_html = "".join(
        f"<tr><td><span class='guard-pill'>{_h(g['kind'])}</span></td>"
        f"<td><code>{_h(g['mitre'])}</code></td>"
        f"<td>{_h(g['confidence'].upper())}</td>"
        f"<td><code>{_h(g['indicator'])}</code></td></tr>"
        for g in conf["guards"]
    )
    conf_steps_html = "".join(f"<li>{_h(s)}</li>" for s in conf["next_steps"])
    conf_guards_block = (
        "<table class='conf-tbl'><thead><tr><th style='width:22%'>Guard Type</th><th style='width:14%'>MITRE</th>"
        "<th style='width:14%'>Confidence</th><th style='width:50%'>Indicator</th></tr></thead>"
        f"<tbody>{guard_rows_html}</tbody></table>"
        if guard_rows_html
        else ""
    )
    conf_steps_block = (
        f"<div class='conf-steps-h'>Recommended Next Steps</div><ol class='conf-steps'>{conf_steps_html}</ol>"
        if conf_steps_html
        else ""
    )
    conf_card_html = (
        f"<div class='conf-card' style='background:{conf['bg']};border-color:{conf['border']};border-left-color:{conf['accent']};'>"
        f"<div class='conf-head'>"
        f"<span class='conf-badge' style='background:{conf['accent']};color:#ffffff;'>{_h(conf['label'])}</span>"
        f"<span class='conf-mode'>{_h(conf['evidence_mode'])}</span>"
        f"</div>"
        f"<p class='conf-note' style='color:{conf['ink']};'>{_h(conf['reason'])}</p>"
        f"<table class='conf-kv'><tbody><tr>"
        f"<td><span class='conf-k'>Blind Spot Status</span><div class='conf-v'>{_h(conf['blind_status'])}</div></td>"
        f"<td><span class='conf-k'>Protector / Packer</span><div class='conf-v'>{_h(conf['protector'])}</div></td>"
        f"<td><span class='conf-k'>Env Guards Flagged</span><div class='conf-v'>{conf['guard_count']}</div></td>"
        f"</tr></tbody></table>"
        f"{conf_guards_block}{conf_steps_block}"
        f"</div>"
    )
    logo_html = f"<img class='banner-logo' src='{logo_uri}' alt='Witcher'>" if logo_uri else ""
    logo_sm = f"<img class='run-logo' src='{logo_uri}' alt='Witcher'>" if logo_uri else ""

    # Inline minimal crisp icons matching editorial style
    icon_chip = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#b91c1c" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="7" y="7" width="10" height="10" rx="2"/><path d="M9 3v4M15 3v4M9 17v4M15 17v4M3 9h4M3 15h4M17 9h4M17 15h4"/></svg>'
    icon_net = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#b91c1c" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>'
    if score >= 45:
        icon_action = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3L2.5 20h19L12 3z"/><path d="M12 9.5v5"/><circle cx="12" cy="17.2" r="0.9" fill="#ffffff" stroke="none"/></svg>'
    else:
        icon_action = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>'

    footer_left = f"witcher-artifact-flow  |  {_h(coc['case_id'])}"

    # Dynamically numbered appendix sections so no number is skipped when a section is empty
    sec_idx = {"i": 0}

    def _next_num() -> str:
        sec_idx["i"] += 1
        return f"{sec_idx['i']:02d}."

    appendix_parts: List[str] = []
    if dag_svg:
        appendix_parts.append(
            f"<h2><span class='sec-num'>{_next_num()}</span> Behavioral Flow Graph (DAG)</h2>"
            f"<div class='dag-box'>{dag_svg}</div>"
        )
    appendix_parts.append(
        f"<h2><span class='sec-num'>{_next_num()}</span> Static Confidence &amp; Analysis Limits</h2>"
        f"{conf_card_html}"
    )
    if flow_rows:
        appendix_parts.append(
            f"<h2><span class='sec-num'>{_next_num()}</span> Execution &amp; Behavioral Flow</h2>"
            "<table><thead><tr><th style='width:5%'>#</th><th style='width:18%'>Stage</th>"
            "<th style='width:24%'>Node</th><th style='width:37%'>Detail</th><th style='width:16%'>MITRE</th>"
            f"</tr></thead><tbody>{flow_rows}</tbody></table>"
        )
    if dec_html:
        appendix_parts.append(
            f"<h2><span class='sec-num'>{_next_num()}</span> Deobfuscated / Decoded Layers</h2>{dec_html}"
        )
    appendix_parts.append(
        f"<h2><span class='sec-num'>{_next_num()}</span> Chain of Custody</h2>"
        "<div class='coc'><table class='coc-tbl'><tbody>"
        f"<tr><td class='coc-k'>Case ID</td><td class='coc-v'>{_h(coc['case_id'])}</td></tr>"
        f"<tr><td class='coc-k'>Artifact SHA-256</td><td class='coc-v'>{_h(coc['artifact_sha256'])}</td></tr>"
        f"<tr><td class='coc-k'>Evidence Digest</td><td class='coc-v'>{_h(coc['evidence_digest_sha256'])}</td></tr>"
        f"<tr><td class='coc-k'>Collected (UTC)</td><td class='coc-v'>{_h(coc['collected_at_utc'])}</td></tr>"
        f"<tr><td class='coc-k'>Generated (UTC)</td><td class='coc-v'>{_h(coc['report_generated_at_utc'])}</td></tr>"
        "</tbody></table>"
        f"<div class='coc-note'>{_h(coc['integrity_note'])}</div>"
        "</div>"
    )
    if sec_rows_html:
        appendix_parts.append(
            f"<h2><span class='sec-num'>{_next_num()}</span> Binary Sections &amp; Entropy</h2>"
            f"<table><thead><tr>{sec_thead}</tr></thead><tbody>{sec_rows_html}</tbody></table>"
        )
    if cap_rows:
        appendix_parts.append(
            f"<h2><span class='sec-num'>{_next_num()}</span> Capabilities &amp; MITRE ATT&amp;CK</h2>"
            "<table><thead><tr><th style='width:22%'>Indicator</th><th style='width:31%'>Capability</th>"
            "<th style='width:22%'>Source</th><th style='width:11%'>Category</th><th style='width:14%'>MITRE</th>"
            f"</tr></thead><tbody>{cap_rows}</tbody></table>"
        )
    if ioc_items:
        appendix_parts.append(
            f"<h2><span class='sec-num'>{_next_num()}</span> Extracted Network IOCs (Defanged)</h2>"
            f"<ul class='ioc-list'>{ioc_items}</ul>"
        )
    if yara_block:
        appendix_parts.append(
            f"<h2><span class='sec-num'>{_next_num()}</span> Auto-Generated YARA Draft</h2>"
            "<div class='yara-card'>"
            "<div class='yara-head'><span class='yara-head-l'>DETECTION DRAFT</span>"
            "<span class='yara-head-r'>TLP:AMBER &middot; VALIDATE BEFORE DEPLOYMENT</span></div>"
            f"<pre class='yara-pre'>{yara_block}</pre></div>"
        )
    appendix_body_html = "\n".join(appendix_parts)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Witcher Artifact Flow - {_h(rec.get('filename'))}</title>
<style>
  @page {{
    size: A4;
    margin: 20mm 14mm 16mm 14mm;
    @top-center {{ content: element(runbar); width: 100%; vertical-align: bottom; }}
    @bottom-left {{ content: "{footer_left}"; font-size: 7pt; color: #64748b; font-family: DejaVu Sans, sans-serif; }}
    @bottom-center {{ content: "TLP:AMBER"; font-size: 7pt; color: #b45309; font-family: DejaVu Sans Mono, monospace; font-weight: 700; letter-spacing: 0.4px; }}
    @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-size: 7pt; color: #64748b; font-family: DejaVu Sans, sans-serif; }}
  }}
  @page :first {{
    margin: 0 0 14mm 0;
    @top-center {{ content: none; }}
    @bottom-left {{ content: "witcher-artifact-flow  |  Zero-execution static analysis"; font-size: 7pt; color: #64748b; font-family: DejaVu Sans, sans-serif; padding-left: 14mm; }}
    @bottom-center {{ content: "TLP:AMBER"; font-size: 7pt; color: #b45309; font-family: DejaVu Sans Mono, monospace; font-weight: 700; letter-spacing: 0.4px; }}
    @bottom-right {{ content: "Page " counter(page) " of " counter(pages); font-size: 7pt; color: #64748b; font-family: DejaVu Sans, sans-serif; padding-right: 14mm; }}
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
    margin-bottom: 6mm;
    width: 100%;
    display: table;
    table-layout: fixed;
    background: {tint_bg};
    border: 1px solid {tint_border};
    border-left: 4px solid {accent};
    padding: 8px 14px;
    border-radius: 2px 6px 6px 2px;
    font-size: 7.8pt;
    color: #1e293b;
  }}
  .meta-float-l {{
    display: table-cell;
    width: 62%;
    vertical-align: middle;
    padding-right: 10px;
  }}
  .meta-float-r {{
    display: table-cell;
    width: 38%;
    vertical-align: middle;
    text-align: right;
  }}
  .meta-float-row {{
    margin-bottom: 2.5px;
    word-break: break-all;
    overflow-wrap: anywhere;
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
    font-family: DejaVu Sans Mono, monospace;
    font-size: 6.7pt;
    font-weight: 700;
    letter-spacing: 0.45px;
    line-height: 1.1;
    padding: 4px 10px;
    border-radius: 999px;
    text-transform: uppercase;
    vertical-align: middle;
    white-space: nowrap;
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
    overflow-wrap: anywhere;
    word-break: break-word;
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
    overflow-wrap: anywhere;
    word-break: break-word;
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
    overflow-wrap: anywhere;
    word-break: break-word;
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
  .leg-dot-cell {{
    display: table-cell;
    width: 15px;
    vertical-align: middle;
  }}
  .leg-dot {{
    display: inline-block;
    width: 9px;
    height: 9px;
    border-radius: 2px;
    vertical-align: middle;
  }}
  .leg-lbl {{ display: table-cell; vertical-align: middle; padding-left: 2px; }}
  .leg-val {{ display: table-cell; text-align: right; vertical-align: middle; font-weight: 700; color: #0f172a; font-family: DejaVu Sans Mono, monospace; font-size: 7pt; width: 32px; }}

  /* === PAGE 1 BOTTOM KPI STRIP === */
  .kpi-strip {{
    display: table;
    width: 100%;
    table-layout: fixed;
    margin-top: 24px;
    border-top: 2px solid #0f172a;
    padding-top: 11px;
    border-spacing: 0;
  }}
  .kpi-cell {{
    display: table-cell;
    width: 25%;
    vertical-align: top;
    padding: 0 10px 0 0;
  }}
  .kpi-cell + .kpi-cell {{ border-left: 1px solid #e2e8f0; padding-left: 10px; }}
  .kpi-k {{
    font-family: DejaVu Sans Mono, monospace;
    font-size: 6.3pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.4px;
    color: #64748b;
  }}
  .kpi-v {{
    font-family: DejaVu Sans Mono, monospace;
    font-size: 12.5pt;
    font-weight: 700;
    color: #0f172a;
    margin-top: 2px;
    font-variant-numeric: tabular-nums;
  }}
  .kpi-sub {{ font-size: 6.8pt; color: #64748b; margin-top: 1px; }}

  /* === PAGE 2+ APPENDIX === */
  .appendix-start {{ page-break-before: always; }}
  .run-bar {{
    position: running(runbar);
    background-color: #090a0d;
    background-image:
      linear-gradient(rgba(255,255,255,0.05) 1px, transparent 1px),
      linear-gradient(90deg, rgba(255,255,255,0.05) 1px, transparent 1px);
    background-size: 10mm 10mm;
    color: #f8fafc;
    padding: 7px 12px;
    border-radius: 0 6px 6px 0;
    border-left: 4px solid #dc2626;
    display: table;
    width: 100%;
  }}
  .run-left {{ display: table-cell; vertical-align: middle; }}
  .run-logo {{ width: 18px; height: 18px; background: #fff; border-radius: 4px; padding: 1.5px; vertical-align: middle; margin-right: 8px; }}
  .run-title {{ font-family: DejaVu Sans Mono, monospace; font-size: 8.4pt; font-weight: 700; vertical-align: middle; white-space: nowrap; }}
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
  thead {{ display: table-header-group; }}
  tr {{ break-inside: avoid; page-break-inside: avoid; }}
  th {{ background: #0f172a; color: #f8fafc; text-align: left; padding: 5px 6px; font-size: 6.7pt; text-transform: uppercase; letter-spacing: 0.35px; }}
  td {{ padding: 4.5px 6px; border-bottom: 1px solid #e2e8f0; vertical-align: top; word-break: break-word; overflow-wrap: anywhere; }}
  td code {{ word-break: break-all; overflow-wrap: anywhere; }}
  td.num-r {{ text-align: right; font-family: DejaVu Sans Mono, monospace; font-size: 6.9pt; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  tbody tr:nth-child(even) td {{ background: #fafafa; }}
  td.num {{ color: #dc2626; font-weight: 700; font-size: 7.1pt; }}
  .stage-pill {{ display: inline-block; background: #fee2e2; color: #991b1b; font-size: 6.4pt; font-weight: 700; padding: 1.5px 6px; border-radius: 4px; }}
  .mitre-pill {{ display: inline-block; white-space: nowrap; font-family: DejaVu Sans Mono, monospace; font-size: 6.1pt; font-weight: 700; color: #0f172a; background: #f1f5f9; border: 1px solid #e2e8f0; padding: 1px 4px; border-radius: 3px; margin: 1px 2px 1px 0; }}
  .cat-lbl {{ font-size: 6.8pt; font-weight: 700; color: #334155; }}
  code {{ font-family: DejaVu Sans Mono, monospace; font-size: 7pt; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; color: #0f172a; }}
  .card {{ border: 1px solid #e2e8f0; border-left: 3.5px solid #dc2626; border-radius: 4px; margin-bottom: 8px; overflow: hidden; break-inside: avoid; }}
  .card-h {{ background: #f8fafc; padding: 5px 9px; font-size: 7.6pt; display: flex; justify-content: space-between; gap: 8px; border-bottom: 1px solid #e2e8f0; }}
  .card-t {{ font-weight: 700; color: #0f172a; }}
  .card-m {{ color: #64748b; }}
  pre {{ margin: 0; padding: 8px 10px; font-family: DejaVu Sans Mono, monospace; font-size: 6.7pt; background: #090a0d; color: #e2e8f0; white-space: pre-wrap; word-break: break-word; line-height: 1.42; }}
  .ent-wrap {{ display: flex; align-items: center; gap: 8px; }}
  .ent-num {{ font-family: DejaVu Sans Mono, monospace; font-size: 6.8pt; min-width: 24px; font-variant-numeric: tabular-nums; }}
  .ent-track {{ display: inline-block; width: 84px; height: 5px; background: #e2e8f0; border-radius: 3px; overflow: hidden; }}
  .ent-fill {{ display: block; height: 5px; border-radius: 3px; }}
  .ioc-list {{ list-style: none; padding: 0; margin: 9px 0 0 0; }}
  .ioc-list li {{ display: flex; align-items: center; gap: 6px; margin-bottom: 4px; break-inside: avoid; }}
  .tag {{ display: inline-block; font-family: DejaVu Sans Mono, monospace; font-size: 6.3pt; font-weight: 700; padding: 2px 6px; border-radius: 4px; text-transform: uppercase; }}
  .tag-url {{ background: #fee2e2; color: #991b1b; }}
  .tag-ip {{ background: #0f172a; color: #f8fafc; }}
  .coc {{ background: #fdf2f2; border: 1px solid #fecaca; border-left: 4px solid #dc2626; border-radius: 0 4px 4px 0; padding: 8px 12px; font-size: 7.5pt; break-inside: avoid; }}
  table.coc-tbl {{ width: 100%; border-collapse: collapse; table-layout: fixed; font-size: 7.3pt; margin: 0; }}
  table.coc-tbl td {{ border: none; padding: 3px 0; background: transparent !important; vertical-align: top; }}
  table.coc-tbl td.coc-k {{ width: 23%; color: #7f1d1d; font-size: 6.6pt; font-weight: 700; text-transform: uppercase; letter-spacing: 0.4px; padding-right: 8px; }}
  .coc-v {{ font-family: DejaVu Sans Mono, monospace; font-size: 7pt; color: #0f172a; word-break: break-all; overflow-wrap: anywhere; }}
  .coc-note {{ color: #7f1d1d; font-size: 7pt; margin-top: 5px; padding-top: 5px; border-top: 1px solid #fecaca; }}
  .dag-box {{ margin: 6px 0 14px 0; break-inside: avoid; }}
  .conf-pill-cover {{
    display: inline-block;
    margin-top: 4px;
    padding: 4px 10px;
    border-radius: 999px;
    font-family: DejaVu Sans Mono, monospace;
    font-size: 6.7pt;
    font-weight: 700;
    letter-spacing: 0.45px;
    line-height: 1.1;
    text-transform: uppercase;
    vertical-align: middle;
    white-space: nowrap;
  }}
  .conf-card {{
    border: 1px solid #cbd5e1;
    border-left: 4px solid #334155;
    border-radius: 5px;
    padding: 11px 13px;
    margin: 6px 0 10px 0;
    break-inside: avoid;
  }}
  .conf-head {{
    display: table;
    width: 100%;
    margin-bottom: 7px;
  }}
  .conf-badge {{
    display: inline-block;
    padding: 2.5px 8px;
    border-radius: 4px;
    font-family: DejaVu Sans Mono, monospace;
    font-size: 6.8pt;
    font-weight: 700;
    letter-spacing: 0.4px;
    text-transform: uppercase;
  }}
  .conf-mode {{
    display: table-cell;
    text-align: right;
    vertical-align: middle;
    font-family: DejaVu Sans Mono, monospace;
    font-size: 6.9pt;
    color: #475569;
  }}
  .conf-note {{
    margin: 0 0 8px 0;
    font-size: 7.7pt;
    line-height: 1.48;
  }}
  table.conf-kv {{
    width: 100%;
    border-collapse: collapse;
    margin: 0 0 4px 0;
    table-layout: fixed;
  }}
  table.conf-kv td {{
    border: 1px solid rgba(15, 23, 42, 0.08);
    background: rgba(255, 255, 255, 0.72) !important;
    padding: 5px 8px;
    vertical-align: top;
  }}
  .conf-k {{
    display: block;
    font-family: DejaVu Sans Mono, monospace;
    font-size: 6.4pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.45px;
    color: #64748b;
    margin-bottom: 2px;
  }}
  .conf-v {{
    font-size: 7.4pt;
    font-weight: 700;
    color: #0f172a;
    word-break: break-word;
  }}
  table.conf-tbl {{
    margin-top: 8px;
    font-size: 7.2pt;
  }}
  .conf-card table.conf-tbl th {{
    background: rgba(15, 23, 42, 0.08);
    color: #0f172a;
    border-bottom: 1px solid rgba(15, 23, 42, 0.16);
  }}
  table.conf-tbl code {{ word-break: break-all; }}
  .guard-pill {{
    display: inline-block;
    background: #0f172a;
    color: #f8fafc;
    font-family: DejaVu Sans Mono, monospace;
    font-size: 6.1pt;
    font-weight: 700;
    padding: 1.5px 6px;
    border-radius: 3px;
    text-transform: uppercase;
  }}
  .src-pill {{
    display: inline-block;
    font-family: DejaVu Sans Mono, monospace;
    font-size: 5.8pt;
    font-weight: 700;
    padding: 1px 5px;
    border-radius: 3px;
    text-transform: uppercase;
  }}
  .src-decoded {{ background: #d1fae5; color: #065f46; }}
  .src-import {{ background: #e2e8f0; color: #334155; }}
  .src-static {{ background: #fef3c7; color: #92400e; }}
  .src-sub {{ font-family: DejaVu Sans Mono, monospace; font-size: 5.6pt; color: #64748b; margin-top: 1px; word-break: break-all; line-height: 1.35; }}
  .conf-steps-h {{
    margin-top: 10px;
    padding-top: 7px;
    border-top: 1px solid rgba(15, 23, 42, 0.08);
    font-family: DejaVu Sans Mono, monospace;
    font-size: 6.6pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.45px;
    color: #0f172a;
  }}
  .conf-steps {{
    margin: 3px 0 0 16px;
    padding: 0;
    font-size: 7.3pt;
    line-height: 1.44;
    color: #334155;
  }}
  .conf-steps li {{ margin-bottom: 2px; }}
  .yara-card {{ background: #090a0d; color: #e2e8f0; border-left: 4px solid #dc2626; border-radius: 0 5px 5px 0; overflow: hidden; break-inside: avoid; }}
  .yara-head {{ display: table; width: 100%; background: #14171f; padding: 5px 10px; border-bottom: 1px solid #1f2937; }}
  .yara-head-l {{ display: table-cell; font-family: DejaVu Sans Mono, monospace; font-size: 6.6pt; font-weight: 700; color: #f8fafc; letter-spacing: 0.3px; }}
  .yara-head-r {{ display: table-cell; text-align: right; font-family: DejaVu Sans Mono, monospace; font-size: 6.4pt; font-weight: 700; color: #f59e0b; letter-spacing: 0.4px; }}
  .yara-pre {{ margin: 0; padding: 9px 12px 10px 12px; font-family: DejaVu Sans Mono, monospace; font-size: 6.8pt; color: #e2e8f0; white-space: pre-wrap; word-break: break-word; line-height: 1.46; tab-size: 4; }}
  .yk-kw {{ color: #f87171; font-weight: 700; }}
  .yk-str {{ color: #fbbf24; }}
  .yk-cmt {{ color: #94a3b8; }}
  .yk-hex {{ color: #7dd3fc; }}
  .yk-num {{ color: #c4b5fd; }}
  .yk-var {{ color: #e2e8f0; }}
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
      <div class="meta-float-l">
        <div class="meta-float-row"><strong>Case ID:</strong> {_h(coc['case_id'])}</div>
        <div class="meta-float-row"><strong>Sample:</strong> {_h(short_name)}</div>
        <div class="meta-float-row"><strong>Date (UTC):</strong> {_h(coc['report_generated_at_utc'])}</div>
      </div>
      <div class="meta-float-r">
        <span class="risk-pill">{_h(verdict_short)} &middot; {score}/100</span><br>
        <span class="conf-pill-cover" style="background:{conf['bg']};border:1px solid {conf['border']};color:{conf['ink']};">{_h(conf['short_label'])}</span>
      </div>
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
          <div class="icon-cell"><span class="icon-badge">{icon_chip}</span></div>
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

    <div class="kpi-strip">
      <div class="kpi-cell">
        <div class="kpi-k">Overall Entropy</div>
        <div class="kpi-v">{overall_ent:.2f}</div>
        <div class="kpi-sub">{_h(size_kb)} &middot; {_h(rec.get('file_kind') or 'unknown')}</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-k">Unpacked &amp; Decoded</div>
        <div class="kpi-v">{n_unpacked} / {n_layers}</div>
        <div class="kpi-sub">unpacked stage(s) / decoded layer(s)</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-k">Network IOCs</div>
        <div class="kpi-v">{n_ips} IP &middot; {n_urls} URL</div>
        <div class="kpi-sub">all defanged in Appendix</div>
      </div>
      <div class="kpi-cell">
        <div class="kpi-k">Capabilities &amp; TTPs</div>
        <div class="kpi-v">{n_caps} / {n_mitre}</div>
        <div class="kpi-sub">capabilities / distinct ATT&amp;CK IDs</div>
      </div>
    </div>
  </div>

  <!-- ================= PAGE 2+: TECHNICAL APPENDIX ================= -->
  <div class="appendix-start">
    {appendix_body_html}
  </div>
</body>
</html>"""


def _safe_pdf_url_fetcher(url: str):
    """Block external HTTP/HTTPS/file fetches during PDF rendering (defense-in-depth)."""
    if url and url.startswith("data:image/"):
        from weasyprint import default_url_fetcher

        return default_url_fetcher(url)
    raise ValueError(f"Blocked external resource fetch in PDF renderer: {url[:80]}")


def generate_artifact_pdf(rec: Dict[str, Any]) -> bytes:
    html_str = generate_artifact_html(rec)
    try:
        from weasyprint import HTML

        buf = io.BytesIO()
        HTML(string=html_str, url_fetcher=_safe_pdf_url_fetcher).write_pdf(buf)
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
