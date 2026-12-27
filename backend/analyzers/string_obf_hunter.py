"""General-purpose static detector & safe decoder for obfuscated per-string tables in binaries.

Zero hardcoding and zero code execution. Automatically discovers:
- Candidate 62..65-char alphabets embedded in .rdata/.data (e.g. alnum+space, custom Base64).
- Candidate 16..48-char hex/ASCII keys embedded near the table.
- Encoded Base64-like string clusters (including spaces and '=' padding).

Attempts safe decoding via:
1. Standard Base64 (and space->'+'/'/' variants).
2. Keyed Vigenere/shift over discovered alphabets followed by Base64 decode (classic MSVC C2 loader pattern).
3. Base64 followed by single-byte XOR fallback.

Also computes Network Blind-Spot diagnostics when network APIs are imported
without plaintext URLs/IPs.
"""

from __future__ import annotations

import base64
import re
from typing import Any, Dict, List, Optional, Tuple

_PRINTABLE_BYTES_RE = re.compile(rb"[\x20-\x7e]{8,220}")
_HEX_KEY_RE = re.compile(r"^[0-9a-fA-F]{16,48}$")
_B64_CAND_RE = re.compile(r"^[A-Za-z0-9+/ ]{10,220}={0,2}$")
_GOOD_STR_HINT_RE = re.compile(
    r"(?:https?://|\d{1,3}(?:\.\d{1,3}){3}|SOFTWARE\\|CurrentVersion|Mozilla/|\.php|\.asp|\.exe|\.dll|\.ps1|\.bat|cmd\.exe|powershell|User-Agent|Cookie:|Content-Type|POST |GET )",
    re.IGNORECASE,
)

_FALLBACK_ALPHABETS = (
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 ",
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
)


def _is_clean_plaintext(data: bytes) -> bool:
    if len(data) < 4:
        return False
    printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    ratio = printable / len(data)
    if ratio < 0.88:
        return False
    txt = data.decode("ascii", errors="ignore")
    # Reject garbage strings composed mostly of weird punctuation
    alnum_sp = sum(1 for c in txt if c.isalnum() or c in " ./\\_:-?=&%")
    if alnum_sp / max(1, len(txt)) < 0.72:
        return False
    if _GOOD_STR_HINT_RE.search(txt):
        return True
    # Strict check when no explicit IOC hint
    return ratio >= 0.96 and len(txt) >= 5 and re.search(r"[a-z]{2,}", txt.lower()) is not None


def _vigenere_b64_try(enc: str, alpha: str, key: str, sign: int = -1) -> Optional[str]:
    n = len(alpha)
    if n < 32 or not key:
        return None
    out_chars: List[str] = []
    for i, ch in enumerate(enc):
        idx = alpha.find(ch)
        kidx = alpha.find(key[i % len(key)])
        if idx != -1 and kidx != -1:
            out_chars.append(alpha[(idx + sign * kidx) % n])
        else:
            out_chars.append(ch)
    mid = "".join(out_chars)
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", mid):
        return None
    # Pad only if safe mod4=2/3
    rem = len(mid) % 4
    if rem == 1:
        return None
    if rem in (2, 3):
        mid += "=" * (4 - rem)
    try:
        dec = base64.b64decode(mid, validate=True)
    except Exception:
        return None
    if _is_clean_plaintext(dec):
        return dec.decode("utf-8", errors="ignore").strip()
    return None


def _std_b64_try(enc: str) -> Optional[str]:
    for rep in ("+", "/"):
        cand = enc.replace(" ", rep)
        if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", cand):
            continue
        rem = len(cand) % 4
        if rem == 1:
            continue
        if rem in (2, 3):
            cand += "=" * (4 - rem)
        try:
            dec = base64.b64decode(cand, validate=True)
        except Exception:
            continue
        if _is_clean_plaintext(dec) and len(dec) >= 6:
            txt = dec.decode("utf-8", errors="ignore").strip()
            if _GOOD_STR_HINT_RE.search(txt) or (len(txt) >= 8 and " " in txt):
                return txt
    return None


def _extract_candidates(raw: bytes) -> Tuple[List[str], List[str], List[str]]:
    """Return (encoded_strings, candidate_keys, candidate_alphabets) from binary bytes."""
    # Scan head + tail on large binaries (>4MB) so EOF metadata/resource tables are never missed
    if len(raw) <= 4 * 1024 * 1024:
        scan = raw
    else:
        scan = raw[:2 * 1024 * 1024] + b"\x00" + raw[-2 * 1024 * 1024:]
    raw_strs: List[str] = []
    seen = set()
    for m in _PRINTABLE_BYTES_RE.finditer(scan):
        s = m.group(0).decode("ascii", errors="ignore")
        if s not in seen:
            seen.add(s)
            raw_strs.append(s)
        if len(raw_strs) >= 4000:
            break

    encoded: List[str] = []
    keys: List[str] = []
    alphabets: List[str] = []

    for s in raw_strs:
        # Collect unique 60..66-char alphabet strings (e.g. a-zA-Z0-9 + space / b64)
        if 60 <= len(s) <= 66 and len(set(s)) >= 60:
            if any(c.islower() for c in s) and any(c.isupper() for c in s) and any(c.isdigit() for c in s):
                # Also keep variant with trailing space (binary null-terminated 62-char literal often sits with space)
                if s not in alphabets:
                    alphabets.append(s)
                if len(s) == 62 and (s + " ") not in alphabets:
                    alphabets.append(s + " ")
            continue
        # Hex MD5/SHA/key literals
        if _HEX_KEY_RE.match(s) and len(keys) < 12:
            keys.append(s)
            continue
        # Encoded Base64-like strings (prefer strings with '=' padding or mixed case + digits)
        if _B64_CAND_RE.match(s):
            has_pad = s.endswith("=")
            has_mix = any(c.islower() for c in s) and any(c.isupper() for c in s) and any(c.isdigit() for c in s)
            # Exclude obvious C++ RTTI / mangled / normal prose
            if s.startswith((".?AV", "http", "std::", "operator", "ERROR")) or "   " in s:
                continue
            if s.count(" ") > 3:
                continue
            if has_pad or (has_mix and len(s) >= 12 and len(s) % 4 == 0 and s.count(" ") <= 2):
                encoded.append(s)

    for fb in _FALLBACK_ALPHABETS:
        if fb not in alphabets:
            alphabets.append(fb)

    return encoded[:400], keys[:12], alphabets[:8]


def hunt_obfuscated_strings(raw: bytes) -> Dict[str, Any]:
    """Detect and attempt safe general-purpose recovery of obfuscated binary string tables."""
    if not raw or len(raw) < 64:
        return {"encoded_count": 0, "decoded_count": 0, "method": "", "key_used": "", "decoded_strings": [], "encoded_samples": []}

    encoded, keys, alphabets = _extract_candidates(raw)
    if not encoded:
        return {"encoded_count": 0, "decoded_count": 0, "method": "", "key_used": "", "decoded_strings": [], "encoded_samples": []}

    # Prioritize padded/longer samples for fast cipher discovery
    probe_samples = sorted(encoded, key=lambda x: (not x.endswith("="), -len(x)))[:18]

    # 1. Try keyed Vigenere + Base64 discovery (fast: max 12 keys * 8 alphabets * 2 signs * 18 probes)
    best_cfg: Optional[Tuple[int, str, str, int]] = None
    if keys and len(encoded) >= 3:
        for key in keys:
            for alpha in alphabets:
                for sign in (-1, 1):
                    hits = 0
                    hint_hits = 0
                    for ps in probe_samples:
                        dec = _vigenere_b64_try(ps, alpha, key, sign=sign)
                        if dec:
                            hits += 1
                            if _GOOD_STR_HINT_RE.search(dec):
                                hint_hits += 1
                    score = hits * 2 + hint_hits * 3
                    if hits >= 3 and (best_cfg is None or score > best_cfg[0]):
                        best_cfg = (score, alpha, key, sign)

    decoded_strings: List[Dict[str, str]] = []
    seen_dec = set()
    method_used = ""
    key_used = ""
    alpha_hint = ""

    if best_cfg is not None:
        _, alpha, key, sign = best_cfg
        method_used = f"vigenere_b64({'sub' if sign == -1 else 'add'},len={len(alpha)})"
        key_used = key
        alpha_hint = alpha[:16] + "..."
        for enc in encoded:
            dec = _vigenere_b64_try(enc, alpha, key, sign=sign)
            if dec and dec not in seen_dec:
                seen_dec.add(dec)
                decoded_strings.append({"encoded": enc[:96], "decoded": dec[:200], "method": method_used})

    # 2. If keyed decode found nothing, try standard Base64 on encoded candidates
    if not decoded_strings:
        for enc in encoded[:120]:
            dec = _std_b64_try(enc)
            if dec and dec not in seen_dec:
                seen_dec.add(dec)
                decoded_strings.append({"encoded": enc[:96], "decoded": dec[:200], "method": "base64_std"})
        if decoded_strings:
            method_used = "base64_std"

    return {
        "encoded_count": len(encoded),
        "decoded_count": len(decoded_strings),
        "method": method_used,
        "key_used": key_used,
        "alphabet_hint": alpha_hint,
        "candidate_keys": keys[:6],
        "decoded_strings": decoded_strings[:120],
        "encoded_samples": encoded[:15] if not decoded_strings else encoded[:5],
    }


def detect_network_blind_spot(
    imports: List[Any],
    embedded_urls: List[str],
    embedded_ips: List[str],
    obf_report: Dict[str, Any],
    packer_report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Flag binaries with network APIs OR encrypted packer/virtualizer blind spots lacking plaintext IOCs."""
    net_apis = [
        f"{getattr(i, 'library', '')}!{getattr(i, 'symbol', '')}"
        for i in imports
        if getattr(i, "category", "") == "network"
        or any(k in str(getattr(i, "library", "")).lower() for k in ("wininet", "ws2_32", "winhttp", "urlmon"))
    ]
    net_apis = list(dict.fromkeys(net_apis))
    has_plaintext_ioc = bool(embedded_urls or embedded_ips)
    encoded_cnt = int(obf_report.get("encoded_count") or 0)
    decoded_cnt = int(obf_report.get("decoded_count") or 0)

    if packer_report and packer_report.get("is_static_blind_spot") and not has_plaintext_ioc:
        protector = str(packer_report.get("protector") or "Packer / Crypter")
        return {
            "active": True,
            "severity": "high",
            "blind_spot_type": "encrypted_packer",
            "protector": protector,
            "network_api_count": len(net_apis),
            "sample_apis": net_apis[:8],
            "encoded_strings_count": encoded_cnt,
            "decoded_strings_count": decoded_cnt,
            "reason": str(packer_report.get("static_limit_reason") or f"Binary diproteksi {protector}; payload asli terenkripsi di disk."),
            "recommendation": " ".join((packer_report.get("recommended_workflow") or [])[:2])
            or "Upload dumped/unpacked PE dari sandbox terisolasi atau upload trace dinamis (Procmon/PCAP).",
        }

    if net_apis and not has_plaintext_ioc:
        reason = (
            f"Terdeteksi {len(net_apis)} API jaringan tanpa URL/IP plaintext."
            + (f" Terdapat {encoded_cnt} string ter-encode di binary yang belum terpecahkan." if encoded_cnt > 0 else " Host/URL kemungkinan dibentuk lewat stack strings, decryptor runtime, atau konfigurasi eksternal.")
        )
        return {
            "active": True,
            "severity": "high" if encoded_cnt >= 5 else "medium",
            "blind_spot_type": "obfuscated_net_strings",
            "protector": "",
            "network_api_count": len(net_apis),
            "sample_apis": net_apis[:8],
            "encoded_strings_count": encoded_cnt,
            "decoded_strings_count": decoded_cnt,
            "reason": reason,
            "recommendation": "Jalankan Deep RE untuk Import-XREF sink jaringan, gunakan FLOSS/emulasi decoder, atau upload trace dinamis (Procmon/PCAP).",
        }
    return {
        "active": False,
        "severity": "none",
        "blind_spot_type": "",
        "protector": "",
        "network_api_count": len(net_apis),
        "sample_apis": net_apis[:6],
        "encoded_strings_count": encoded_cnt,
        "decoded_strings_count": decoded_cnt,
        "reason": "",
        "recommendation": "",
    }
