"""General-purpose static Kill-Switch & Execution-Guard Hunter (zero execution, zero hardcode).

Identifies 5 classic malware kill-switch / safety-guard patterns across PE, ELF, .NET, and scripts:
1. network_canary: Unreachable/DGA/high-entropy HTTP or DNS check paired with network APIs (e.g. WannaCry pattern).
2. mutex_guard: Named Global\\/Local\\ mutex paired with OpenMutex/CreateMutex preventing duplicate execution.
3. geo_locale_guard: Keyboard layout / UI language / LCID checks used for geofencing.
4. time_bomb_guard: System/local time checks indicating date-gated execution or expiration.
5. anti_analysis_guard: VM, sandbox, debugger, or RE tool checks paired with exit/abort APIs.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional

_MUTEX_NAME_RE = re.compile(r"\b((?:Global|Local)\\[A-Za-z0-9_.\-]{4,64})", re.IGNORECASE)
_ANTI_ANALYSIS_TOKENS = (
    "wireshark",
    "fiddler",
    "procmon",
    "procexp",
    "x64dbg",
    "ollydbg",
    "idaq",
    "ghidra",
    "vboxservice",
    "vmware",
    "qemu",
    "sandboxie",
    "sbiedll",
    "cuckoo",
    "wine_get_unix_file_name",
)
_GEO_APIS = {"getkeyboardlayout", "getuserdefaultuilanguage", "getsystemdefaultlcid", "getlocaleinfoa", "getlocaleinfow", "getuserdefaultlcid"}
_TIME_APIS = {"getsystemtime", "getlocaltime", "getsystemtimeasfiletime"}
_NET_CHECK_APIS = {"internetopenurla", "internetopenurlw", "internetopena", "internetopenw", "internetconnecta", "getaddrinfo", "gethostbyname", "dnsquery_a", "winhttpopen"}
_MUTEX_APIS = {"openmutexa", "openmutexw", "createmutexa", "createmutexw"}
_DEBUG_APIS = {"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess"}
_VOWELS = set("aeiou")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _is_dga_or_killswitch_domain(domain: str) -> bool:
    d = (domain or "").lower().strip().lstrip("www.")
    if not d or "." not in d:
        return False
    label = d.split(".", 1)[0]
    if len(label) < 16 or not label.isalnum():
        return False
    ent = _shannon_entropy(label)
    vowel_ratio = sum(1 for ch in label if ch in _VOWELS) / max(1, len(label))
    # Classic DGA / WannaCry-style kill-switch domain: long, high-entropy, low vowel ratio
    return ent >= 3.55 or (len(label) >= 24 and vowel_ratio <= 0.34)


def hunt_kill_switches(
    raw: bytes,
    urls: List[str],
    domains: List[str],
    imports: List[Any],
    strings_list: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Scan binary/strings/imports for potential kill-switch & execution guard mechanisms."""
    findings: List[Dict[str, Any]] = []
    seen = set()

    imp_syms = {str(getattr(i, "symbol", "") or "").lower() for i in (imports or [])}
    str_blob = "\n".join(strings_list or [])
    raw_ascii_slice = ""
    if raw and not strings_list:
        raw_ascii_slice = "\n".join(m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{5,120}", raw[:4 * 1024 * 1024]))
    corpus = (str_blob or raw_ascii_slice)
    corpus_low = corpus.lower()

    # Also catch raw strings in binary even when strings_list was capped
    raw_mutexes: List[str] = []
    if raw:
        for m in re.finditer(rb"(?:Global|Local)\\[A-Za-z0-9_.\-]{4,64}", raw[:8 * 1024 * 1024], re.IGNORECASE):
            val = m.group(0).decode("ascii", errors="ignore")
            if val not in raw_mutexes:
                raw_mutexes.append(val)
    for m in _MUTEX_NAME_RE.findall(corpus):
        if m not in raw_mutexes:
            raw_mutexes.append(m)

    # 1. Network / HTTP / DNS Kill-Switch Canary Domain
    raw_urls_extra: List[str] = []
    if raw:
        for m in re.finditer(rb"https?://[A-Za-z0-9.\-]{16,90}\.[A-Za-z]{2,8}(?:/[A-Za-z0-9_\-./]{0,40})?", raw[:8 * 1024 * 1024], re.IGNORECASE):
            u = m.group(0).decode("ascii", errors="ignore")
            if u not in raw_urls_extra:
                raw_urls_extra.append(u)

    cand_doms = list(dict.fromkeys(list(domains or [])))
    for u in list(urls or []) + raw_urls_extra:
        try:
            hp = u.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
            if hp and hp not in cand_doms:
                cand_doms.append(hp)
        except Exception:
            continue

    has_net_check_api = bool(imp_syms & _NET_CHECK_APIS) or any(k in corpus_low for k in ("internetopenurla", "internetopenurlw", "getaddrinfo"))
    for dom in cand_doms:
        if any(n in dom for n in ("digicert", "thawte", "symantec", "microsoft", "verisign", "globalsign", "cloudflare", "workers.dev", "yandex")):
            continue
        if _is_dga_or_killswitch_domain(dom):
            key = ("network_canary", dom)
            if key not in seen:
                seen.add(key)
                conf = "high" if has_net_check_api else "medium"
                findings.append({
                    "kind": "network_canary",
                    "indicator": dom,
                    "confidence": conf,
                    "mitre": "T1480",
                    "summary": (
                        f"Potensi HTTP/DNS kill-switch domain berentropi tinggi ({dom})"
                        + (" disertai API cek koneksi (InternetOpenUrl/getaddrinfo)." if has_net_check_api else " (verifikasi cabang if pada kode pemanggil).")
                    ),
                })

    # 2. Named Mutex Execution Guard (prevents re-execution / acts as local kill-switch)
    has_mutex_api = bool(imp_syms & _MUTEX_APIS) or any(k in corpus_low for k in ("openmutexa", "openmutexw", "createmutexa", "createmutexw"))
    for mtx in raw_mutexes[:6]:
        key = ("mutex_guard", mtx.lower())
        if key not in seen:
            seen.add(key)
            findings.append({
                "kind": "mutex_guard",
                "indicator": mtx,
                "confidence": "high" if has_mutex_api else "medium",
                "mitre": "T1480.002",
                "summary": f"Mutex guard '{mtx}' dapat bertindak sebagai kill-switch lokal (mencegah eksekusi ulang jika mutex sudah ada).",
            })

    # 3. Geo / Locale / Keyboard Geofence Kill-Switch
    matched_geo = sorted(imp_syms & _GEO_APIS)
    if matched_geo:
        findings.append({
            "kind": "geo_locale_guard",
            "indicator": ", ".join(matched_geo[:4]),
            "confidence": "medium",
            "mitre": "T1614",
            "summary": f"Pemeriksaan locale/keyboard ({', '.join(matched_geo[:3])}) berpotensi dipakai sebagai geofence kill-switch.",
        })

    # 4. Time-Bomb / Date Guard
    matched_time = sorted(imp_syms & _TIME_APIS)
    if matched_time and len(matched_time) >= 1 and not any(k in matched_time for k in ("getsystemtimeasfiletime",)):
        findings.append({
            "kind": "time_bomb_guard",
            "indicator": ", ".join(matched_time[:3]),
            "confidence": "low",
            "mitre": "T1497.003",
            "summary": f"Pengambilan waktu sistem ({', '.join(matched_time[:3])}); periksa apakah ada perbandingan tanggal cutoff / delay.",
        })

    # 5. Anti-Analysis / Sandbox / Debugger Guard
    matched_dbg = sorted(imp_syms & _DEBUG_APIS)
    matched_tools = [t for t in _ANTI_ANALYSIS_TOKENS if t in corpus_low]
    if matched_dbg or len(matched_tools) >= 2:
        ind = ", ".join((matched_dbg + matched_tools)[:5])
        findings.append({
            "kind": "anti_analysis_guard",
            "indicator": ind,
            "confidence": "high" if (matched_dbg and matched_tools) else "medium",
            "mitre": "T1497.001",
            "summary": f"Terdeteksi guard anti-debug/anti-sandbox ({ind}) yang dapat memicu terminasi diri saat dianalisis.",
        })

    return {
        "detected": bool(findings),
        "count": len(findings),
        "findings": findings[:12],
    }
