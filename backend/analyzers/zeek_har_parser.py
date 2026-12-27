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

    # 1. HAR (HTTP Archive JSON) - parse JSON directly instead of short prefix slice
    if lower_name.endswith(".har") or txt.startswith("{"):
        try:
            obj = json.loads(txt)
            entries = (obj.get("log") or {}).get("entries") or [] if isinstance(obj, dict) else []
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
                return "\n".join(lines)
        except Exception:
            pass

    # 2. Zeek TSV (#fields header)
    if "#fields" in txt[:2048]:
        fields: List[str] = []
        lines = []
        for raw_line in txt.splitlines():
            clean_line = raw_line.rstrip("\r")
            if clean_line.startswith("#fields"):
                fields = clean_line.split("\t")[1:]
                continue
            if clean_line.startswith("#") or not fields:
                continue
            cols = clean_line.split("\t")
            row = dict(zip(fields, cols))
            parts: List[str] = []
            ip = (row.get("id.resp_h") or "").strip()
            port = (row.get("id.resp_p") or "").strip()
            if ip and ip != "-":
                parts.append(f"dst={ip}:{port}" if port and port != "-" else f"dst={ip}")
            host = (row.get("host") or "").strip()
            uri = (row.get("uri") or "").strip()
            if host and host != "-":
                parts.append(f"http://{host}{uri if uri and uri != '-' else ''}")
            for k in ("server_name", "query"):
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
        if isinstance(row, dict) and any(k in row for k in ("id.resp_h", "server_name", "host", "uri", "query")):
            parts = []
            ip = str(row.get("id.resp_h") or "").strip()
            port = str(row.get("id.resp_p") or "").strip()
            if ip and ip != "-":
                parts.append(f"dst={ip}:{port}" if port and port != "-" else f"dst={ip}")
            host = str(row.get("host") or "").strip()
            uri = str(row.get("uri") or "").strip()
            if host and host != "-":
                parts.append(f"http://{host}{uri if uri and uri != '-' else ''}")
            for k in ("server_name", "query"):
                v = str(row.get(k) or "").strip()
                if v and v != "-":
                    parts.append(f"{k}={v}")
            if parts:
                json_lines.append("ZEEK_JSON " + " ".join(parts))
    if json_lines:
        return "\n".join(json_lines)

    return txt
