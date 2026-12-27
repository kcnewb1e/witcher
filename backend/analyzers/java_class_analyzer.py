"""Pure-Python JVM .class bytecode constant-pool parser (zero external tools).

Safely parses 0xCAFEBABE class files to extract:
- Java version metadata (major/minor -> JDK release label)
- CONSTANT_Utf8 string literals & CONSTANT_String entries
- Embedded URLs, shell execution commands, and class references
"""

from __future__ import annotations

import re
import struct
from typing import Any, Dict, List, Optional

_URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9.\-_/:?=&%+#@]{4,180}")
_CMD_MARKERS = (
    "curl ",
    "wget ",
    "/bin/sh",
    "/bin/bash",
    "setsid ",
    "cmd.exe",
    "powershell",
    "|sh",
    "|bash",
    "busybox ",
    ".sh",
    "ProcessBuilder",
)

_MAJOR_TO_JDK = {
    49: "JDK 5",
    50: "JDK 6",
    51: "JDK 7",
    52: "JDK 8",
    55: "JDK 11",
    61: "JDK 17",
    65: "JDK 21",
    69: "JDK 25",
}


def is_java_class_bytes(raw: bytes) -> bool:
    if len(raw) < 10 or raw[:4] != b"\xca\xfe\xba\xbe":
        return False
    minor = struct.unpack_from(">H", raw, 4)[0]
    major = struct.unpack_from(">H", raw, 6)[0]
    return minor == 0 and 45 <= major <= 72


def analyze_java_class_bytes(raw: bytes) -> Optional[Dict[str, Any]]:
    """Parse constant pool of a JVM .class file safely without executing anything."""
    if not is_java_class_bytes(raw):
        return None
    minor, major, cp_count = struct.unpack_from(">HHH", raw, 4)
    if cp_count < 1 or cp_count > 65535:
        return None

    pos = 10
    utf8_entries: Dict[int, str] = {}
    string_indices: List[int] = []
    class_indices: List[int] = []

    i = 1
    while i < cp_count and pos < len(raw):
        tag = raw[pos]
        pos += 1
        try:
            if tag == 1:  # CONSTANT_Utf8
                if pos + 2 > len(raw):
                    break
                slen = struct.unpack_from(">H", raw, pos)[0]
                pos += 2
                if pos + slen > len(raw):
                    break
                txt = raw[pos : pos + slen].decode("utf-8", errors="replace")
                pos += slen
                utf8_entries[i] = txt
            elif tag in (3, 4, 9, 10, 11, 12, 17, 18):  # 4-byte payload
                pos += 4
            elif tag in (5, 6):  # Long / Double (8-byte, occupies 2 slots)
                pos += 8
                i += 1
            elif tag == 7:  # CONSTANT_Class
                idx = struct.unpack_from(">H", raw, pos)[0]
                pos += 2
                class_indices.append(idx)
            elif tag == 8:  # CONSTANT_String
                idx = struct.unpack_from(">H", raw, pos)[0]
                pos += 2
                string_indices.append(idx)
            elif tag == 15:  # CONSTANT_MethodHandle
                pos += 3
            elif tag in (16, 19, 20):  # MethodType / Module / Package
                pos += 2
            else:
                break
        except struct.error:
            break
        i += 1

    string_literals: List[str] = []
    seen_s = set()
    for idx in string_indices:
        val = (utf8_entries.get(idx) or "").strip()
        if val and val not in seen_s:
            seen_s.add(val)
            string_literals.append(val)

    all_utf8 = list(dict.fromkeys(v.strip() for v in utf8_entries.values() if v.strip()))
    class_refs = list(dict.fromkeys(utf8_entries[idx] for idx in class_indices if idx in utf8_entries))

    urls: List[str] = []
    commands: List[str] = []
    seen_u = set()
    seen_c = set()
    for s in all_utf8:
        for m in _URL_RE.findall(s):
            if m not in seen_u:
                seen_u.add(m)
                urls.append(m)
        if any(k in s for k in _CMD_MARKERS) and len(s) >= 4 and s not in seen_c:
            seen_c.add(s)
            commands.append(s[:220])

    # Format clean summary layer for Strings & Decode tab
    lines: List[str] = [
        f"JVM Class Format: v{major}.{minor} ({_MAJOR_TO_JDK.get(major, f'major {major}')})",
    ]
    if urls:
        lines.append("URLs:")
        lines.extend(f"  - {u}" for u in urls[:12])
    if commands:
        lines.append("Execution / Shell Strings:")
        lines.extend(f"  - {c}" for c in commands[:15])
    if string_literals:
        lines.append("String Literals:")
        lines.extend(f"  - {s[:180]}" for s in string_literals[:25])

    return {
        "major_version": major,
        "minor_version": minor,
        "jdk_release": _MAJOR_TO_JDK.get(major, f"major {major}"),
        "constant_pool_count": cp_count,
        "string_literals": string_literals[:60],
        "class_refs": class_refs[:40],
        "urls": urls[:20],
        "commands": commands[:25],
        "top_strings": list(dict.fromkeys(urls + commands + string_literals))[:60],
        "formatted_layer": "\n".join(lines)[:3800],
    }
