"""Generic, sample-agnostic Android APK deobfuscation & steganography helpers.

All helpers are read-only and never execute untrusted code. Designed to work across
unknown Android dropper families without hardcoding per-sample keys or class names.
"""

from __future__ import annotations

import pathlib
import re
import zipfile
from typing import Any, Dict, List, Tuple

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_IEND_MARKER = b"IEND"

# Matches StringFog-style two-array repeating XOR calls:
#   pkg.cls.method(new byte[]{1, -2, ...}, new byte[]{3, 4, ...})
_STRINGFOG_CALL_RE = re.compile(
    r"(?:[A-Za-z0-9_]+\.)*[A-Za-z0-9_]+\s*\(\s*new\s+byte\[\]\s*\{([^}]{3,1600})\}\s*,\s*new\s+byte\[\]\s*\{([^}]{1,400})\}\s*\)"
)

# Matches hex-prefixed 1-byte XOR string constants (e.g. private static final String HA = "4b787e...")
_HEX_CONST_RE = re.compile(r'=\s*"([0-9a-fA-F]{10,256})"')

_URL_SIGNAL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,180}", re.IGNORECASE)
_IP_SIGNAL_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")

_HIGH_VALUE_KW_RE = re.compile(
    r"(?:api\.telegram\.org|discord\.com/api/webhooks|firebaseio\.com|firebasedatabase\.app|"
    r"READ_SMS|SEND_SMS|READ_CALL_LOG|CALL_PHONE|HandleUpload|ServerSay|"
    r"Proxy server started|Alipay|VivoPinkey|miui_mixed_password|passwordEntry|"
    r"checkip\.amazonaws\.com|api\.ipify\.org|icanhazip\.com|ifconfig\.me)",
    re.IGNORECASE,
)

_SKIP_URL_SUBSTRS = (
    "schemas.android.com",
    "w3.org",
    "xml.org",
    "apache.org",
    "kotlinlang.org",
    "developer.android.com",
    "play.google.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "youtube.com",
    "facebook.com",
    "twitter.com",
    "github.com/google",
    "github.com/firebase",
    "github.com/square",
    "github.com/kotlin",
    "issuetracker.google.com",
    "android.googlesource.com",
    "developers.google.com",
    "support.google.com",
    "firebase.google.com",
    "app-measurement.com",
)


def _parse_java_byte_array(raw_list: str) -> List[int]:
    out: List[int] = []
    for tok in raw_list.split(","):
        t = tok.strip()
        if not t:
            continue
        # Strip optional (byte) cast
        t = re.sub(r"^\(\s*byte\s*\)\s*", "", t)
        try:
            out.append(int(t, 0) & 0xFF)
        except Exception:
            return []
    return out


def carve_png_trailers(
    zf: zipfile.ZipFile,
    min_trailer_bytes: int = 1024,
    max_file_bytes: int = 25 * 1024 * 1024,
    max_results: int = 8,
) -> List[Dict[str, Any]]:
    """Detect bytes appended after PNG IEND marker (uses rfind to survive malformed chunks)."""
    hits: List[Dict[str, Any]] = []
    for info in zf.infolist():
        if len(hits) >= max_results:
            break
        name = info.filename
        if not name.lower().endswith(".png"):
            continue
        if info.file_size <= min_trailer_bytes or info.file_size > max_file_bytes:
            continue
        try:
            data = zf.read(name)
        except Exception:
            continue
        if len(data) < 24 or data[:8] != _PNG_MAGIC:
            continue
        idx = data.rfind(_IEND_MARKER)
        if idx == -1:
            continue
        end_pos = idx + 8  # "IEND" (4) + CRC32 (4)
        trailer_len = len(data) - end_pos
        if trailer_len < min_trailer_bytes:
            continue
        trailer = data[end_pos:]
        hits.append({
            "entry": name,
            "png_size": len(data),
            "iend_offset": idx,
            "trailer_offset": end_pos,
            "trailer_size": trailer_len,
            "trailer_magic": trailer[:16].hex(),
            "header_offset": info.header_offset,
        })
    return hits


def decode_hex_xor_constants(java_text: str) -> List[Tuple[str, str]]:
    """Decode hex-prefixed 1-byte XOR string literals common in Android dropper stubs.

    Format: first byte is XOR key, remaining bytes XORed with key yield printable ASCII.
    """
    results: List[Tuple[str, str]] = []
    seen = set()
    for m in _HEX_CONST_RE.finditer(java_text):
        hx = m.group(1)
        if len(hx) % 2 != 0 or hx in seen:
            continue
        try:
            raw = bytes.fromhex(hx)
        except Exception:
            continue
        if len(raw) < 4:
            continue
        k = raw[0]
        dec = bytes(b ^ k for b in raw[1:])
        if all(32 <= b < 127 for b in dec):
            txt = dec.decode("ascii", errors="ignore")
            if any(c.isalpha() for c in txt) and len(txt) >= 4:
                seen.add(hx)
                results.append((hx[:16] + ("..." if len(hx) > 16 else ""), txt))
        if len(results) >= 30:
            break
    return results


def decode_stringfog_calls(java_dir: pathlib.Path, max_files: int = 160) -> Dict[str, Any]:
    """Mass-decode two-array repeating XOR calls (StringFog pattern) across jadx Java output."""
    decoded_set = set()
    urls: List[str] = []
    ips: List[str] = []
    high_value: List[str] = []
    seen_urls = set()
    seen_ips = set()
    seen_hv = set()
    scanned_files = 0
    matched_calls = 0

    for jf in sorted(java_dir.rglob("*.java")):
        if scanned_files >= max_files:
            break
        rel = str(jf.relative_to(java_dir))
        if rel.startswith(("androidx/", "android/", "kotlin/", "kotlinx/", "com/google/", "okhttp3/", "okio/", "org/")):
            continue
        scanned_files += 1
        try:
            txt = jf.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        if "new byte[]" not in txt:
            continue
        for m in _STRINGFOG_CALL_RE.finditer(txt):
            data_b = _parse_java_byte_array(m.group(1))
            key_b = _parse_java_byte_array(m.group(2))
            if not data_b or not key_b:
                continue
            try:
                s = bytes(data_b[i] ^ key_b[i % len(key_b)] for i in range(len(data_b))).decode("utf-8", errors="replace")
            except Exception:
                continue
            if not s or sum(1 for ch in s if ch.isprintable()) < max(1, int(len(s) * 0.75)):
                continue
            matched_calls += 1
            decoded_set.add(s)

            # Extract URLs / WebSockets and IPv4s independently
            for u in _URL_SIGNAL_RE.findall(s):
                low = u.lower()
                clean_u = u.rstrip(".,);\"'<")
                if len(clean_u) >= 8 and not any(sk in low for sk in _SKIP_URL_SUBSTRS):
                    if clean_u not in seen_urls:
                        seen_urls.add(clean_u)
                        urls.append(clean_u)
            for nm in _IP_SIGNAL_RE.findall(s):
                base_ip = nm.split(":")[0]
                if base_ip in ("0.0.0.0", "127.0.0.1") or base_ip.startswith(("10.", "192.168.", "255.")):
                    continue
                octets = base_ip.split(".")
                if all(0 <= int(o) <= 255 for o in octets) and nm not in seen_ips:
                    seen_ips.add(nm)
                    ips.append(nm)

            if _HIGH_VALUE_KW_RE.search(s) and len(s) <= 180 and s not in seen_hv:
                seen_hv.add(s)
                high_value.append(s)

    return {
        "scanned_files": scanned_files,
        "matched_calls": matched_calls,
        "unique_strings": len(decoded_set),
        "urls": urls[:40],
        "ips": ips[:30],
        "high_value": high_value[:40],
    }
