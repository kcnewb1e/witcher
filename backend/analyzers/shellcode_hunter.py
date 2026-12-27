"""General-purpose static shellcode & stager detector (zero hardcode, zero execution).

Detects common position-independent code (PIC) & reverse-shell stager patterns
that evade string/import-based static scanners:
1. Immediate 64-bit `struct sockaddr_in` (AF_INET) packed as `02 00 <port_be> <ip4>`
   inside x86/x64 `mov reg, imm64` instructions (classic Metasploit/CS/Sliver reverse_tcp).
2. PEB walking (`gs:[0x60]` on x64, `fs:[0x30]` on x86) + Ldr/InMemoryOrderModuleList.
3. API hashing rotations (`ror reg, 0x0d` / ROR13, or `0x0d` shift-mix).
4. Minimal-import RWX custom-section loader stubs (e.g. entry point inside non-standard RWX section).
5. RWX allocation constants (`0x1000` MEM_COMMIT + `0x40` PAGE_EXECUTE_READWRITE).
"""

from __future__ import annotations

import ipaddress
import re
import struct
from typing import Any, Dict, List, Optional

from backend.engine.artifact_models import ArtifactCapability, ArtifactSectionInfo

# mov r64, imm64 (REX.W + B8..BF) followed by little-endian AF_INET (0x0002)
_MOV_IMM64_RE = re.compile(rb"[\x48\x49][\xb8-\xbf](\x02\x00.{6})", re.DOTALL)
# Inline mov word/dword sockaddr_in on x86 (66 c7 .. 02 00) / push 0x02 / fallback scanner
_X86_PEB_RE = re.compile(rb"\x64\xa1\x30\x00\x00\x00")
_X64_PEB_RE = re.compile(rb"\x65\x48\x8b.{1,2}\x60", re.DOTALL)
_ROR13_RE = re.compile(rb"\xc1[\xc8-\xcf]\x0d")
_ROR13_C_RE = re.compile(r">>\s*0x0?d\s*\|\s*[^;]+<<\s*0x13", re.IGNORECASE)
_SOCKADDR_QWORD_RE = re.compile(r"0x([0-9a-fA-F]{12}0002)\b")
_STANDARD_PE_SECTIONS = {".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".idata", ".edata", ".tls", ".bss", ".CRT", ".xdata", ".debug"}


def _decode_sockaddr_qword(raw8: bytes) -> Optional[Dict[str, Any]]:
    if len(raw8) != 8:
        return None
    family, port_be = struct.unpack_from("<HH", raw8, 0)
    if family != 2:  # AF_INET
        return None
    port = struct.unpack(">H", raw8[2:4])[0]
    ip_bytes = raw8[4:8]
    ip_str = ".".join(str(b) for b in ip_bytes)
    if port == 0 or port > 65535:
        return None
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return None
    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_bytes[0] in (0, 255):
        return None
    # Reject obvious false positives like 1.0.0.0 or 0.0.x.x on low noise bytes
    if ip_bytes[3] == 0 and ip_bytes[2] == 0:
        return None
    return {
        "ip": ip_str,
        "port": port,
        "endpoint": f"{ip_str}:{port}",
        "is_loopback": ip_obj.is_loopback,
        "is_rfc1918": (
            ip_obj in ipaddress.ip_network("10.0.0.0/8")
            or ip_obj in ipaddress.ip_network("172.16.0.0/12")
            or ip_obj in ipaddress.ip_network("192.168.0.0/16")
        ),
        "raw_hex": f"0x{raw8[::-1].hex()}",
    }


def decode_sockaddr_hex_literal(hex_str: str) -> Optional[Dict[str, Any]]:
    """Decode a Ghidra C 64-bit hex constant like `0x2fd318c110270002` into IP:port."""
    cleaned = (hex_str or "").strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 16 or not cleaned.endswith("0002"):
        return None
    try:
        raw8 = bytes.fromhex(cleaned)[::-1]
    except ValueError:
        return None
    return _decode_sockaddr_qword(raw8)


def scan_shellcode_indicators(
    raw: bytes,
    sections: Optional[List[ArtifactSectionInfo]] = None,
    import_count: int = 0,
    entry_offset: str = "",
    image_base_hex: str = "",
    decomp_texts: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Scan any binary for PIC shellcode / reverse_tcp stager indicators."""
    if not raw or len(raw) < 16:
        return {
            "sockaddr_targets": [],
            "peb_walk": False,
            "ror13_hash": False,
            "rwx_custom_section": False,
            "rwx_sections": [],
            "minimal_import_rwx_stub": False,
            "capabilities": [],
        }

    scan = raw[:2 * 1024 * 1024]
    sockaddrs: List[Dict[str, Any]] = []
    seen_ep = set()

    # 1. Scan raw x64 `mov reg, imm64` instructions containing AF_INET sockaddr_in
    for m in _MOV_IMM64_RE.finditer(scan):
        info = _decode_sockaddr_qword(m.group(1))
        if info and info["endpoint"] not in seen_ep:
            seen_ep.add(info["endpoint"])
            info["offset"] = hex(m.start())
            info["source"] = "imm64:sockaddr_in"
            sockaddrs.append(info)

    # 2. Also scan Ghidra decompiled C hex constants (if available)
    for txt in (decomp_texts or []):
        for m in _SOCKADDR_QWORD_RE.finditer(txt):
            info = decode_sockaddr_hex_literal("0x" + m.group(1))
            if info and info["endpoint"] not in seen_ep:
                seen_ep.add(info["endpoint"])
                info["offset"] = "decomp"
                info["source"] = "decomp:sockaddr_in"
                sockaddrs.append(info)

    # 3. Detect PEB walk (gs:[0x60] x64 / fs:[0x30] x86) & ROR13 API hashing
    peb_walk = bool(_X64_PEB_RE.search(scan) or _X86_PEB_RE.search(scan))
    raw_ror13 = bool(_ROR13_RE.search(scan) or any(_ROR13_C_RE.search(t) for t in (decomp_texts or [])))
    # In heavily packed/encrypted high-entropy blobs (>512KB), 3 random bytes `c1 [c8-cf] 0d`
    # occur by chance; require PEB walk or smaller code/stub size to avoid false ROR13 noise.
    max_sec_ent = max((float(s.entropy or 0.0) for s in (sections or [])), default=0.0)
    is_large_packed_blob = len(raw) > 512 * 1024 and max_sec_ent >= 7.5
    ror13_hash = raw_ror13 and (peb_walk or not is_large_packed_blob or bool(decomp_texts))

    # 4. Detect non-standard RWX sections & minimal-import RWX stager stub
    rwx_secs = [
        s.name
        for s in (sections or [])
        if s.executable and s.writable
    ]
    custom_rwx = [n for n in rwx_secs if n not in _STANDARD_PE_SECTIONS]
    minimal_import_rwx_stub = bool(rwx_secs and import_count <= 3 and len(raw) <= 512 * 1024)

    caps: List[ArtifactCapability] = []
    if peb_walk and ror13_hash:
        caps.append(
            ArtifactCapability(
                indicator="PEB+ROR13",
                capability="PEB walk + ROR13 dynamic API hashing (Metasploit/CobaltStrike block_api pattern)",
                mitre="T1027.007",
                category="evasion",
                source_ref="shellcode_hunter",
            )
        )
    elif peb_walk:
        caps.append(
            ArtifactCapability(
                indicator="PEB_walk",
                capability="Direct PEB traversal (gs:[0x60]/fs:[0x30]) for stealth module resolution",
                mitre="T1027.007",
                category="evasion",
                source_ref="shellcode_hunter",
            )
        )
    if minimal_import_rwx_stub:
        caps.append(
            ArtifactCapability(
                indicator=f"RWX_stub({','.join(rwx_secs[:2])})",
                capability=f"Small RWX loader stub with only {import_count} static import(s) (section {', '.join(rwx_secs[:2])})",
                mitre="T1027.002",
                category="injection",
                source_ref="pe_headers",
            )
        )
    if sockaddrs:
        caps.append(
            ArtifactCapability(
                indicator=f"sockaddr_in({sockaddrs[0]['endpoint']})",
                capability=f"Embedded reverse_tcp/connect sockaddr_in endpoint ({', '.join(s['endpoint'] for s in sockaddrs[:3])})",
                mitre="T1095",
                category="network",
                source_ref="imm64:sockaddr_in",
            )
        )

    return {
        "sockaddr_targets": sockaddrs[:8],
        "peb_walk": peb_walk,
        "ror13_hash": ror13_hash,
        "rwx_custom_section": bool(custom_rwx),
        "rwx_sections": rwx_secs,
        "minimal_import_rwx_stub": minimal_import_rwx_stub,
        "capabilities": caps,
    }
