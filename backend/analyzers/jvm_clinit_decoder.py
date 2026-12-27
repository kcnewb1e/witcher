"""Generic pure-Python JVM .class bytecode <clinit> byte[] XOR string-table decoder.

Zero external tools (no javap required). Parses JVM class file fields/methods directly,
extracts static byte[] arrays initialized inside <clinit>, discovers XOR/MUL/MOD constants
from helper ([B)[B methods, and recovers obfuscated C2/reflection string tables.
"""

from __future__ import annotations

import re
import struct
from typing import Any, Dict, List, Optional, Tuple

_URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9.\-_/:?=&%+#@]{4,220}")
_REFLECT_TOKENS = (
    "processbuilder",
    "runtime",
    "url",
    "httpurlconnection",
    "httpclient",
    "fileoutputstream",
    "openstream",
    "exec",
    "defineclass",
    "urlclassloader",
    "ntfy.sh",
    "discord",
    "telegram",
    "pastebin",
    ".exe",
    ".dll",
    ".ps1",
    ".bat",
    ".sh",
    "tmpdir",
    "appdata",
    "localappdata",
)


def _skip_cp(raw: bytes) -> Tuple[int, Dict[int, str], Dict[int, int]]:
    """Parse constant pool; return (offset_after_cp, utf8_map, int_const_map)."""
    cp_count = struct.unpack_from(">H", raw, 8)[0]
    pos = 10
    utf8: Dict[int, str] = {}
    ints: Dict[int, int] = {}
    i = 1
    while i < cp_count and pos < len(raw):
        tag = raw[pos]
        pos += 1
        try:
            if tag == 1:  # Utf8
                slen = struct.unpack_from(">H", raw, pos)[0]
                pos += 2
                utf8[i] = raw[pos : pos + slen].decode("utf-8", errors="replace")
                pos += slen
            elif tag == 3:  # Integer
                ints[i] = struct.unpack_from(">i", raw, pos)[0]
                pos += 4
            elif tag in (4, 9, 10, 11, 12, 17, 18):
                pos += 4
            elif tag in (5, 6):
                pos += 8
                i += 1
            elif tag in (7, 8, 16, 19, 20):
                pos += 2
            elif tag == 15:
                pos += 3
            else:
                return len(raw), utf8, ints
        except struct.error:
            return len(raw), utf8, ints
        i += 1
    return pos, utf8, ints


def _read_method_codes(raw: bytes) -> List[Tuple[str, str, bytes]]:
    """Return list of (method_name, descriptor, bytecode_bytes) from a JVM .class file."""
    if len(raw) < 24 or raw[:4] != b"\xca\xfe\xba\xbe":
        return []
    pos, utf8, _ = _skip_cp(raw)
    if pos + 8 > len(raw):
        return []
    pos += 6  # access_flags, this_class, super_class
    if_count = struct.unpack_from(">H", raw, pos)[0]
    pos += 2 + if_count * 2
    if pos + 2 > len(raw):
        return []
    f_count = struct.unpack_from(">H", raw, pos)[0]
    pos += 2
    for _ in range(f_count):
        if pos + 8 > len(raw):
            return []
        attr_count = struct.unpack_from(">H", raw, pos + 6)[0]
        pos += 8
        for _ in range(attr_count):
            if pos + 6 > len(raw):
                return []
            alen = struct.unpack_from(">I", raw, pos + 2)[0]
            pos += 6 + alen
    if pos + 2 > len(raw):
        return []
    m_count = struct.unpack_from(">H", raw, pos)[0]
    pos += 2
    methods: List[Tuple[str, str, bytes]] = []
    for _ in range(m_count):
        if pos + 8 > len(raw):
            break
        name_idx, desc_idx, attr_count = struct.unpack_from(">HHH", raw, pos + 2)
        pos += 8
        mname = utf8.get(name_idx, "")
        mdesc = utf8.get(desc_idx, "")
        code_bytes = b""
        for _ in range(attr_count):
            if pos + 6 > len(raw):
                return methods
            aname_idx, alen = struct.unpack_from(">HI", raw, pos)
            pos += 6
            attr_data = raw[pos : pos + alen]
            pos += alen
            if utf8.get(aname_idx) == "Code" and len(attr_data) >= 8:
                clen = struct.unpack_from(">I", attr_data, 4)[0]
                if 8 + clen <= len(attr_data):
                    code_bytes = attr_data[8 : 8 + clen]
        if code_bytes:
            methods.append((mname, mdesc, code_bytes))
    return methods


def _parse_clinit_byte_arrays(code: bytes) -> List[bytes]:
    """Minimal JVM bytecode interpreter extracting static byte[] array initializers in <clinit>."""
    arrays: List[bytes] = []
    cur_arr: Optional[Dict[int, int]] = None
    cur_len = 0
    stack: List[int] = []
    pc = 0
    n = len(code)
    # Opcode step sizes for common instructions in <clinit>
    while pc < n:
        op = code[pc]
        pc += 1
        if op == 0x59:  # dup
            continue
        if 0x02 <= op <= 0x08:  # iconst_m1 .. iconst_5
            stack.append(op - 3)
        elif op == 0x10 and pc < n:  # bipush
            val = struct.unpack_from(">b", code, pc)[0]
            pc += 1
            stack.append(val)
        elif op == 0x11 and pc + 2 <= n:  # sipush
            val = struct.unpack_from(">h", code, pc)[0]
            pc += 2
            stack.append(val)
        elif op == 0xBC and pc < n:  # newarray
            atype = code[pc]
            pc += 1
            length = stack.pop() if stack else 0
            if atype == 8 and 1 <= length <= 65536:  # T_BYTE
                cur_arr = {}
                cur_len = length
            else:
                cur_arr = None
                cur_len = 0
            stack.clear()
        elif op == 0x54:  # bastore
            if cur_arr is not None and len(stack) >= 2:
                val = stack.pop() & 0xFF
                idx = stack.pop()
                if 0 <= idx < cur_len:
                    cur_arr[idx] = val
            stack.clear()
        elif op == 0xB3 and pc + 2 <= n:  # putstatic
            pc += 2
            if cur_arr is not None and cur_arr:
                arrays.append(bytes(cur_arr.get(i, 0) for i in range(cur_len)))
            cur_arr = None
            cur_len = 0
            stack.clear()
        elif op in (0x12, 0x36, 0x3A, 0x15, 0x19):  # 1-byte operand
            pc += 1
            stack.clear()
        elif op in (0x13, 0x14, 0xB2, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xBB, 0xBD, 0xC0, 0xC1):  # 2-byte operand
            pc += 2
            stack.clear()
        elif op in (0x99, 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0xA7):  # branch
            pc += 2
        elif op in (0xB9, 0xBA):  # invokeinterface / invokedynamic
            pc += 4
            stack.clear()
        elif op == 0xB1:  # return
            break
    if cur_arr is not None and cur_arr:
        arrays.append(bytes(cur_arr.get(i, 0) for i in range(cur_len)))
    return arrays


def _extract_xor_muls(methods: List[Tuple[str, str, bytes]], ints: Dict[int, int]) -> List[int]:
    """Find integer multipliers (imul) used inside ([B)[B decoder helpers."""
    muls: List[int] = [0]  # 0 = pure repeating XOR without index multiplier
    for _, desc, code in methods:
        if desc != "([B)[B" or b"\x82" not in code:  # 0x82 = ixor
            continue
        pc = 0
        last_int: Optional[int] = None
        while pc < len(code):
            op = code[pc]
            pc += 1
            if 0x02 <= op <= 0x08:
                last_int = op - 3
            elif op == 0x10 and pc < len(code):
                last_int = struct.unpack_from(">b", code, pc)[0]
                pc += 1
            elif op == 0x11 and pc + 2 <= len(code):
                last_int = struct.unpack_from(">h", code, pc)[0]
                pc += 2
            elif op == 0x12 and pc < len(code):
                last_int = ints.get(code[pc])
                pc += 1
            elif op == 0x68 and last_int is not None and 1 <= abs(last_int) <= 65535:  # imul
                if last_int not in muls:
                    muls.append(last_int)
    return muls


def _reconstruct_obfuscated_strings(raw_table: str) -> Dict[str, List[str]]:
    """Reassemble split URLs/paths/classes from pipe-delimited & fragmented string tables."""
    raw_lines = [ln.strip() for ln in raw_table.splitlines()]
    clean_lines = [ln.replace("|", "") for ln in raw_lines if ln]
    urls: List[str] = []
    # 1. Direct URLs in cleaned lines
    for ln in clean_lines:
        for u in _URL_RE.findall(ln):
            if u not in urls:
                urls.append(u)
    # 2. Reassemble consecutive fragment runs (e.g. ["https", "://vo", "idrat", ".st", "/path"])
    joined_all = "".join(clean_lines)
    for u in _URL_RE.findall(joined_all):
        # Stop URL cleanly if next entry looks like a Java package or .exe filename glued directly
        trimmed = re.split(r"(?:java\.|Microsoft|AUTO|FIX|\s)", u)[0]
        if len(trimmed) >= 12 and trimmed not in urls:
            urls.append(trimmed)
    # 3. Also reconstruct pairwise/windowed combos like "https://" + "ntfy.sh/" + "..."
    for i in range(len(clean_lines) - 1):
        pair = "".join(clean_lines[i : i + 3])
        for u in _URL_RE.findall(pair):
            if len(u) >= 12 and u not in urls:
                urls.append(u)
    # Trim accidental duplicate tail like "...exeMicrosoftEdge..."
    normalized_urls: List[str] = []
    for u in urls:
        u2 = re.sub(r"(\.(?:exe|dll|ps1|sh|bat|jar|zip|json)).*$", r"\1", u, flags=re.IGNORECASE)
        u2 = re.sub(r"(https?://ntfy\.sh/).*", r"\1", u2, flags=re.IGNORECASE) if u2.lower().endswith("ntfy.sh/") else u2
        # Skip incomplete fragment URLs lacking a real dot in the host (e.g. "https://voidrat")
        host_part = u2.split("://", 1)[1].split("/", 1)[0] if "://" in u2 else ""
        if "." not in host_part:
            continue
        if u2 and u2 not in normalized_urls:
            normalized_urls.append(u2)
    return {"lines": clean_lines[:60], "urls": normalized_urls[:20]}


def extract_clinit_xor_string_tables(raw: bytes) -> List[Dict[str, Any]]:
    """Generic decoder for JVM classes storing XOR-obfuscated string tables in <clinit> byte[]."""
    if len(raw) < 32 or raw[:4] != b"\xca\xfe\xba\xbe":
        return []
    _, _, ints = _skip_cp(raw)
    methods = _read_method_codes(raw)
    if not methods:
        return []
    clinit_codes = [c for name, _, c in methods if name == "<clinit>"]
    if not clinit_codes:
        return []
    arrays: List[bytes] = []
    for code in clinit_codes:
        arrays.extend(_parse_clinit_byte_arrays(code))
    if len(arrays) < 2:
        return []

    keys = [a for a in arrays if 1 <= len(a) <= 32]
    blobs = [a for a in arrays if len(a) >= 24]
    if not keys or not blobs:
        return []
    muls = _extract_xor_muls(methods, ints)

    decoded_tables: List[Dict[str, Any]] = []
    seen_txt = set()
    for blob in blobs[:4]:
        for key in keys[:4]:
            if key is blob:
                continue
            klen = len(key)
            for mul in muls:
                dec = bytes((blob[i] ^ key[i % klen] ^ (i * mul)) & 0xFF for i in range(len(blob)))
                printable = sum(1 for b in dec if 32 <= b <= 126 or b in (9, 10, 13)) / len(dec)
                if printable < 0.85:
                    continue
                txt = dec.decode("utf-8", errors="replace").strip()
                if txt in seen_txt:
                    continue
                low = txt.lower()
                if not any(tok in low for tok in _REFLECT_TOKENS) and "://" not in low:
                    continue
                seen_txt.add(txt)
                reconstructed = _reconstruct_obfuscated_strings(txt)
                decoded_tables.append({
                    "key_hex": key.hex(),
                    "mul": mul,
                    "blob_len": len(blob),
                    "raw_text": txt[:3600],
                    "lines": reconstructed["lines"],
                    "urls": reconstructed["urls"],
                })
                break
    return decoded_tables
