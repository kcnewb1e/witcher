"""Normalize Zeek logs (conn/http/ssl TSV & JSONL) and HAR files for dynamic trace comparison."""

from __future__ import annotations

import json
from typing import List, Set


def normalize_runtime_trace(raw_text: str, filename: str = "") -> str:
    """Extract clean URLs, hosts, TLS SNIs, and destination IPs from Zeek/HAR into plain text lines.

    Falls back to returning raw_text unchanged for plain Sysmon/Procmon/text summaries.
    """
    txt = (raw_text or "").strip()
    if not txt:
        return ""
    lower_name = (filename or "").lower()

    # 1. HAR (HTTP Archive JSON)
    if lower_name.endswith(".har") or ('"log"' in txt[:400] and '"entries"' in txt[:1200]):
        try:
            obj = json.loads(txt)
            entries = (obj.get("log") or {}).get("entries") or []
            lines: List[str] = []
            seen: Set[str] = set()
            for ent in entries[:500]:
                req = ent.get("request") or {}
                url = str(req.get("url") or "").strip()
                ip = str(ent.get("serverIPAddress") or "").strip()
                if url and url not in seen:
                    seen.add(url)
                    lines.append(f"HAR {req.get('method', 'GET')} {url}" + (f" dst={ip}" if ip else ""))
            if lines:
                return "\n".join(lines) + "\n" + txt[:4000]
        except Exception:
            pass

    # 2. Zeek TSV (#fields header)
    if "#fields" in txt[:1024]:
        fields: List[str] = []
        lines = []
        for raw_line in txt.splitlines():
            if raw_line.startswith("#fields"):
                fields = raw_line.split("\t")[1:]
                continue
            if raw_line.startswith("#") or not fields:
                continue
            cols = raw_line.split("\t")
            row = dict(zip(fields, cols))
            parts: List[str] = []
            for k in ("id.resp_h", "id.resp_p", "host", "uri", "server_name", "query"):
                v = (row.get(k) or "").strip()
                if v and v != "-":
                    parts.append(f"{k}={v}")
            if parts:
                lines.append("ZEEK " + " ".join(parts))
        if lines:
            return "\n".join(lines[:500])

    # 3. Zeek JSONL (one JSON object per line with id.resp_h / server_name / host)
    json_lines: List[str] = []
    for raw_line in txt.splitlines()[:500]:
        s = raw_line.strip()
        if not s.startswith("{"):
            continue
        try:
            row = json.loads(s)
        except Exception:
            continue
        if any(k in row for k in ("id.resp_h", "server_name", "host", "uri", "query")):
            parts = []
            for k in ("id.resp_h", "id.resp_p", "host", "uri", "server_name", "query"):
                v = str(row.get(k) or "").strip()
                if v and v != "-":
                    parts.append(f"{k}={v}")
            if parts:
                json_lines.append("ZEEK_JSON " + " ".join(parts))
    if json_lines:
        return "\n".join(json_lines)

    return txt
