"""Content-based log format, encoding, record-boundary, and timezone detection."""

from __future__ import annotations

import codecs
import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

_RFC5424_RE = re.compile(r"^<\d{1,3}>\d+\s+\d{4}-\d{2}-\d{2}T")
_RFC3164_RE = re.compile(r"^(?:<\d{1,3}>)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+")
_NGINX_APACHE_ACCESS_RE = re.compile(
    r'^\S+\s+\S+\s+\S+\s+\[\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s+[+-]\d{4}\]\s+"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+\S+'
)
_NGINX_ERROR_RE = re.compile(r"^\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\s+\[(?:emerg|alert|crit|error|warn|notice|info|debug)\]")
_APACHE_ERROR_RE = re.compile(r"^\[[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d{4}\]\s+\[")
_AUDITD_RE = re.compile(r"type=\w+\s+msg=audit\(\d+(?:\.\d+)?:\d+\):")
_UFW_IPT_RE = re.compile(r"\[UFW\s+(?:BLOCK|ALLOW|AUDIT)\]|(?:^|\s)IN=\S*\s+OUT=\S*\s+.*SRC=\S+\s+DST=\S+")
_MODSEC_ERR_RE = re.compile(r"ModSecurity:\s+.*\[id\s+\"")
_KV_PAIR_RE = re.compile(r"""(?:^|\s)[A-Za-z0-9_.-]+=(?:"[^"]*"|'[^']*'|\S+)""")
_STACKTRACE_CONT_RE = re.compile(r'^(?:\s+at\s+|\s+File\s+"|\s+\.\.\.\s+\d+\s+more|Caused by:|Traceback \(most recent call last\):|\s+in\s+/\S+\.php)')
_TZ_OFFSET_RE = re.compile(r"([+-]\d{2}:?\d{2}|Z)$")


def detect_encoding(raw_bytes: bytes) -> str:
    """Detect text encoding from BOM or byte patterns without trusting file extensions."""
    if not raw_bytes:
        return "utf-8"
    if raw_bytes.startswith(codecs.BOM_UTF8):
        return "utf-8-sig"
    if raw_bytes.startswith(codecs.BOM_UTF16_LE):
        return "utf-16-le"
    if raw_bytes.startswith(codecs.BOM_UTF16_BE):
        return "utf-16-be"
    sample = raw_bytes[:2048]
    if b"\x00" in sample:
        even_nulls = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
        odd_nulls = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
        if odd_nulls > even_nulls * 3 and odd_nulls > 4:
            return "utf-16-le"
        if even_nulls > odd_nulls * 3 and even_nulls > 4:
            return "utf-16-be"
    try:
        raw_bytes[:65536].decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        return "cp1252"


def decode_bytes_safely(raw_bytes: bytes) -> Tuple[str, str]:
    """Decode raw bytes using detected encoding, returning (text, encoding_name)."""
    enc = detect_encoding(raw_bytes)
    text = raw_bytes.decode(enc, errors="replace")
    if text.startswith("\ufeff"):
        text = text.lstrip("\ufeff")
    return text, enc


def detect_binary_container(raw_bytes: bytes, filename: str = "") -> Optional[str]:
    """Identify binary formats (EVTX, ZIP, GZIP, ELF, PE) from magic bytes."""
    if raw_bytes.startswith(b"ElfFile\x00"):
        return "evtx_binary"
    if raw_bytes.startswith(b"PK\x03\x04"):
        return "zip_archive"
    if raw_bytes.startswith(b"\x1f\x8b"):
        return "gzip_archive"
    if raw_bytes.startswith(b"\x7fELF"):
        return "elf_binary"
    if raw_bytes.startswith(b"MZ"):
        return "pe_binary"
    return None


def parse_timestamp_aware(raw_ts: Any) -> Tuple[str, str, str, bool]:
    """Parse timestamp preserving original timezone; never invent UTC for naive timestamps.

    Returns (normalized_iso_or_raw, original_ts, original_timezone, is_ambiguous).
    """
    s = str(raw_ts or "").strip()
    if not s:
        return "", "", "unknown", True

    if re.fullmatch(r"\d{10}", s):
        dt = datetime.fromtimestamp(int(s), tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), s, "UTC", False
    if re.fullmatch(r"\d{13}", s):
        dt = datetime.fromtimestamp(int(s) / 1000.0, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), s, "UTC", False

    # ISO-8601 with explicit offset or Z
    iso_cand = s.replace(" ", "T", 1) if len(s) >= 19 and s[10] == " " else s
    if _TZ_OFFSET_RE.search(iso_cand):
        try:
            dt = datetime.fromisoformat(iso_cand.replace("Z", "+00:00"))
            tz_label = "UTC" if dt.utcoffset().total_seconds() == 0 else dt.tzname() or _TZ_OFFSET_RE.search(iso_cand).group(1)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), s, str(tz_label), False
        except ValueError:
            pass

    # Nginx/Apache CLF with explicit offset
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d %H:%M:%S %z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            dt = datetime.strptime(s, fmt)
            tz_label = "UTC" if dt.utcoffset().total_seconds() == 0 else dt.strftime("%z")
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), s, tz_label, False
        except ValueError:
            continue

    # Naive timestamps without explicit timezone -> mark timezone as unknown, do NOT assume UTC
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(s[:19], fmt)
            return dt.strftime("%Y-%m-%dT%H:%M:%S"), s, "unknown", True
        except ValueError:
            continue

    if _RFC3164_RE.match(s) or re.match(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}$", s):
        return s, s, "unknown", True

    return s, s, "unknown", True


def split_logical_records(text: str, detected_format: str) -> List[Tuple[int, int, str]]:
    """Split text into logical records (line_start, line_end, record_text), handling JSON arrays, multiline JSON, XML, and stack traces."""
    stripped = text.strip()
    if not stripped:
        return []

    if detected_format == "json_array":
        try:
            arr = json.loads(stripped)
            if isinstance(arr, list):
                return [(i + 1, i + 1, json.dumps(item, ensure_ascii=False)) for i, item in enumerate(arr)]
        except Exception:
            pass

    if detected_format in ("json_object", "json_multiline"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                lines_cnt = len(text.splitlines()) or 1
                return [(1, lines_cnt, json.dumps(obj, ensure_ascii=False))]
        except Exception:
            pass

    if detected_format == "xml":
        try:
            root = ET.fromstring(stripped)
            children = list(root)
            if children:
                return [(i + 1, i + 1, ET.tostring(ch, encoding="unicode")) for i, ch in enumerate(children)]
            return [(1, len(text.splitlines()) or 1, stripped)]
        except Exception:
            pass

    raw_lines = text.splitlines()
    records: List[Tuple[int, int, str]] = []
    cur_lines: List[str] = []
    cur_start = 1

    for idx, ln in enumerate(raw_lines, start=1):
        s = ln.strip()
        if not s:
            if cur_lines:
                records.append((cur_start, idx - 1, "\n".join(cur_lines)))
                cur_lines = []
            continue
        if cur_lines and _STACKTRACE_CONT_RE.match(ln):
            cur_lines.append(ln)
            continue
        if cur_lines:
            records.append((cur_start, idx - 1, "\n".join(cur_lines)))
        cur_lines = [ln]
        cur_start = idx
    if cur_lines:
        records.append((cur_start, len(raw_lines), "\n".join(cur_lines)))
    return records


def detect_format(text: str, filename: str = "") -> Tuple[str, float, Dict[str, Any]]:
    """Detect actual log format strictly from content (never trusting extension alone)."""
    stripped = text.lstrip()
    if not stripped:
        return "empty", 1.0, {}

    # 1. Whole-document structured formats (JSON array, single/pretty JSON object, XML)
    if stripped.startswith("["):
        try:
            arr = json.loads(stripped)
            if isinstance(arr, list):
                return "json_array", 0.99, {"count": len(arr)}
        except Exception:
            pass

    if stripped.startswith("<"):
        if stripped.startswith("<Events") or "<Event " in stripped[:400]:
            return "xml", 0.96, {"subtype": "windows_event_xml"}
        try:
            ET.fromstring(stripped)
            return "xml", 0.95, {}
        except Exception:
            pass

    non_empty = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not non_empty:
        return "comment_only", 0.8, {}

    sample = non_empty[:40]
    n = len(sample)

    # Check single/pretty-printed multiline JSON object before line-by-line JSONL
    if stripped.startswith("{") and len(sample) > 1 and not sample[0].strip().endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                return "json_multiline", 0.98, {}
        except Exception:
            pass

    json_hits = 0
    malformed_json_hits = 0
    for ln in sample:
        ls = ln.strip()
        if ls.startswith("{"):
            try:
                if isinstance(json.loads(ls), dict):
                    json_hits += 1
                else:
                    malformed_json_hits += 1
            except Exception:
                malformed_json_hits += 1

    if json_hits == 1 and n == 1:
        return "json_object", 0.98, {}
    if json_hits >= max(1, int(n * 0.5)) or (json_hits > 0 and malformed_json_hits > 0 and (json_hits + malformed_json_hits) >= int(n * 0.7)):
        return "json_lines", 0.97 if malformed_json_hits == 0 else 0.85, {"valid_json": json_hits, "malformed_json": malformed_json_hits}

    # 2. Line-oriented formats
    cef_hits = sum(1 for ln in sample if ln.lstrip().startswith("CEF:"))
    if cef_hits >= max(1, int(n * 0.5)):
        return "cef", 0.98, {}

    leef_hits = sum(1 for ln in sample if ln.lstrip().startswith("LEEF:"))
    if leef_hits >= max(1, int(n * 0.5)):
        return "leef", 0.98, {}

    if any(_AUDITD_RE.search(ln) for ln in sample):
        return "auditd", 0.96, {}

    if any(_MODSEC_ERR_RE.search(ln) for ln in sample):
        return "modsecurity_error", 0.95, {}

    if sum(1 for ln in sample if _UFW_IPT_RE.search(ln)) >= max(1, int(n * 0.4)):
        return "ufw_iptables", 0.94, {}

    if sum(1 for ln in sample if _NGINX_APACHE_ACCESS_RE.match(ln)) >= max(1, int(n * 0.5)):
        return "web_access_clf", 0.95, {}

    if sum(1 for ln in sample if _NGINX_ERROR_RE.match(ln)) >= max(1, int(n * 0.4)):
        return "nginx_error", 0.93, {}

    if sum(1 for ln in sample if _APACHE_ERROR_RE.match(ln)) >= max(1, int(n * 0.4)):
        return "apache_error", 0.93, {}

    if sum(1 for ln in sample if _RFC5424_RE.match(ln)) >= max(1, int(n * 0.5)):
        return "syslog_rfc5424", 0.95, {}

    if sum(1 for ln in sample if _RFC3164_RE.match(ln)) >= max(1, int(n * 0.5)):
        if any(k in "\n".join(sample).lower() for k in ("sshd", "sudo", "su:", "pkexec", "pam_unix")):
            return "linux_auth_syslog", 0.94, {}
        return "syslog_rfc3164", 0.91, {}

    # 3. CSV / TSV detection using csv.Sniffer + consistent column count
    if n >= 2:
        for delim, fmt_name in (("\t", "tsv"), (",", "csv")):
            try:
                rows = list(csv.reader(io.StringIO("\n".join(sample[:15])), delimiter=delim))
                widths = [len(r) for r in rows if r]
                if widths and widths[0] >= 3 and len(set(widths)) == 1:
                    return fmt_name, 0.92, {"columns": rows[0], "delimiter": delim}
            except Exception:
                pass

    # 4. Key-value logs
    kv_hits = sum(1 for ln in sample if len(_KV_PAIR_RE.findall(ln)) >= 3)
    if kv_hits >= max(1, int(n * 0.5)):
        return "kv_log", 0.89, {}

    # 5. Multiline stack traces
    if any(_STACKTRACE_CONT_RE.match(ln) for ln in sample):
        return "multiline_stacktrace", 0.88, {}

    # 6. Mixed format check
    formats_seen = set()
    for ln in sample:
        if ln.strip().startswith("{"):
            formats_seen.add("json")
        elif _NGINX_APACHE_ACCESS_RE.match(ln):
            formats_seen.add("clf")
        elif _RFC3164_RE.match(ln):
            formats_seen.add("syslog")
        elif len(_KV_PAIR_RE.findall(ln)) >= 3:
            formats_seen.add("kv")
    if len(formats_seen) >= 2:
        return "mixed", 0.80, {"subformats": sorted(formats_seen)}

    return "unknown", 0.25, {}
