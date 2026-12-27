"""Pure-Python safe .NET / CLR (BSJB) metadata parser (#~, #Strings, #US, ImplMap P/Invoke, AssemblyRef, TypeRef).

Zero code execution. Parses PE COM/CLR Directory (BSJB) anywhere in the binary
to recover real referenced .NET assemblies, TypeRefs, MemberRefs, P/Invoke Win32
DLL -> API mappings from ImplMap, UTF-16LE user strings, URLs, IPs/ports, and
validated OS file targets.
"""

from __future__ import annotations

import re
import struct
from typing import Any, Dict, List, Optional, Tuple

from backend.analyzers.ioc_classifier import (
    is_noise_xml_url,
    is_pseudo_version_ip,
    is_sensitive_path,
)
from backend.engine.artifact_models import (
    ArtifactCapability,
    ArtifactImportItem,
)

_URL_CLEAN_RE = re.compile(r"https?://[A-Za-z0-9._:/?=&%#-]{6,180}", re.IGNORECASE)
_IP_PORT_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?\b")
_FILE_TARGET_RE = re.compile(
    r"(?<![A-Za-z0-9/%])([A-Za-z0-9_\\-][A-Za-z0-9_./\\-]{1,64}\.(?:exe|dll|ps1|bat|cmd|vbs|msi|zip|7z|rar|tmp|sys|disabled))\b",
    re.IGNORECASE,
)

# Token -> (category, description, MITRE)
# Deliberately conservative: benign launcher/IPC/file APIs are NOT tagged T1055/T1070.004/T1005.
_DOTNET_CAP_RULES: List[Tuple[str, str, str, str]] = [
    ("System.Net.Http", "network", ".NET HttpClient network communication", ""),
    ("HttpClient", "network", ".NET HTTP client request / download", ""),
    ("WebClient", "network", ".NET WebClient download / upload", "T1105"),
    ("System.Net.Sockets", "network", ".NET raw TCP/UDP sockets", ""),
    ("TcpClient", "network", ".NET TCP client connection", ""),
    ("ProcessStartInfo", "execution", ".NET process launch configuration", "T1106"),
    ("System.Diagnostics.Process", "execution", ".NET OS process management / spawn", "T1106"),
    ("Microsoft.Win32.Registry", "config", ".NET Windows Registry access (verify key path)", ""),
    ("MemoryMappedFile", "ipc", ".NET memory-mapped file / IPC (common in launchers)", ""),
    ("FileStream", "file", ".NET file read/write stream", ""),
    ("DeleteFiles", "file", "File deletion / temp cleanup routine", ""),
    ("ExtractLayer", "archive", "Archive / layer extraction routine", ""),
    ("GZipStream", "compression", ".NET GZip decompression stream", ""),
    ("DeflateStream", "compression", ".NET Deflate decompression stream", ""),
    ("liblzma", "compression", "LZMA decompression library reference", ""),
    ("AesCryptoServiceProvider", "crypto", ".NET AES encryption/decryption", "T1027"),
    ("RijndaelManaged", "crypto", ".NET Rijndael encryption/decryption", "T1027"),
    ("Assembly.Load", "injection", "Reflective in-memory .NET assembly load", "T1620"),
    ("VirtualAllocEx", "injection", "P/Invoke remote process memory allocation", "T1055"),
    ("WriteProcessMemory", "injection", "P/Invoke remote process memory write", "T1055"),
    ("CreateRemoteThread", "injection", "P/Invoke remote thread injection", "T1055"),
    ("NtUnmapViewOfSection", "injection", "P/Invoke process hollowing API", "T1055.012"),
    ("QueueUserAPC", "injection", "P/Invoke APC code injection", "T1055.004"),
    ("AmsiScanBuffer", "evasion", "AMSI buffer reference (verify bypass intent)", "T1562.001"),
    ("wininet.dll", "network", "Win32 WinInet HTTP P/Invoke", ""),
    ("ws2_32.dll", "network", "Win32 Winsock P/Invoke", ""),
    ("wofutil.dll", "compression", "Windows Overlay Filter compression API (wofutil)", ""),
]

_RUN_KEY_HINT_RE = re.compile(r"(?:currentversion\\run|runonce|winlogon\\shell|winlogon\\userinit|services\\)", re.IGNORECASE)


def is_benign_xml_url(url: str) -> bool:
    """Backward-compatible wrapper for noise XML/schema URL detection."""
    return is_noise_xml_url(url)


def _read_compressed_int(buf: bytes, pos: int) -> Tuple[int, int]:
    if pos >= len(buf):
        return 0, pos + 1
    b0 = buf[pos]
    if b0 & 0x80 == 0:
        return b0, pos + 1
    if b0 & 0xC0 == 0x80 and pos + 1 < len(buf):
        return ((b0 & 0x3F) << 8) | buf[pos + 1], pos + 2
    if pos + 3 < len(buf):
        return ((b0 & 0x1F) << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3], pos + 4
    return 0, pos + 1


def _get_heap_str(str_heap: bytes, idx: int) -> str:
    if idx <= 0 or idx >= len(str_heap):
        return ""
    end = str_heap.find(b"\x00", idx, min(len(str_heap), idx + 192))
    if end == -1:
        return ""
    try:
        return str_heap[idx:end].decode("utf-8", errors="ignore")
    except Exception:
        return ""


def _parse_us_stream(udata: bytes) -> List[str]:
    out: List[str] = []
    seen = set()
    p = 1
    while p < len(udata) - 2 and len(out) < 1200:
        ln, p = _read_compressed_int(udata, p)
        if ln <= 1 or p + ln > len(udata):
            p += max(1, ln) if ln > 0 else 1
            continue
        raw_str = udata[p : p + ln - 1]
        p += ln
        try:
            txt = raw_str.decode("utf-16-le", errors="ignore").strip()
        except Exception:
            continue
        if len(txt) < 4:
            continue
        printable = sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t")
        if printable / len(txt) >= 0.72 and txt not in seen:
            seen.add(txt)
            out.append(txt[:200])
    return out


def _coded_index_size(counts: Dict[int, int], tables: Tuple[int, ...], tag_bits: int) -> int:
    max_rows = max((counts.get(t, 0) for t in tables), default=0)
    return 2 if max_rows < (1 << (16 - tag_bits)) else 4


def _simple_index_size(counts: Dict[int, int], table_id: int) -> int:
    return 2 if counts.get(table_id, 0) < 0x10000 else 4


def _read_idx(buf: bytes, pos: int, size: int) -> int:
    if pos + size > len(buf):
        return 0
    return struct.unpack_from("<H" if size == 2 else "<I", buf, pos)[0]


def _parse_tilde_tables(tdata: bytes, str_heap: bytes) -> Dict[str, Any]:
    """Pure-Python ECMA-335 #~ metadata table parser extracting real refs & ImplMap P/Invoke."""
    result: Dict[str, Any] = {
        "parsed": False,
        "assembly_refs": [],
        "module_refs": [],
        "type_refs": [],
        "member_refs": [],
        "pinvoke_map": [],
        "manifest_resources": [],
        "table_counts": {},
    }
    if len(tdata) < 24:
        return result
    try:
        _, major, minor, heap_sizes, _, valid_mask, _ = struct.unpack_from("<IBBBBQQ", tdata, 0)
        pos = 24
        counts: Dict[int, int] = {}
        for tid in range(64):
            if (valid_mask >> tid) & 1:
                if pos + 4 > len(tdata):
                    return result
                counts[tid] = struct.unpack_from("<I", tdata, pos)[0]
                pos += 4

        result["table_counts"] = {str(k): v for k, v in counts.items() if v > 0}
        str_sz = 4 if (heap_sizes & 0x01) else 2
        guid_sz = 4 if (heap_sizes & 0x02) else 2
        blob_sz = 4 if (heap_sizes & 0x04) else 2

        # Coded index widths per ECMA-335 II.24.2.6
        res_scope_sz = _coded_index_size(counts, (0x00, 0x1A, 0x23, 0x01), 2)
        type_def_ref_sz = _coded_index_size(counts, (0x02, 0x01, 0x1B), 2)
        has_const_sz = _coded_index_size(counts, (0x04, 0x08, 0x17), 2)
        has_ca_sz = _coded_index_size(counts, (0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B), 5)
        ca_type_sz = _coded_index_size(counts, (0x06, 0x0A), 3)
        has_fm_sz = _coded_index_size(counts, (0x04, 0x08), 1)
        has_ds_sz = _coded_index_size(counts, (0x02, 0x06, 0x20), 2)
        mr_parent_sz = _coded_index_size(counts, (0x02, 0x01, 0x1A, 0x06, 0x1B), 3)
        has_sem_sz = _coded_index_size(counts, (0x14, 0x17), 1)
        method_dr_sz = _coded_index_size(counts, (0x06, 0x0A), 1)
        member_fwd_sz = _coded_index_size(counts, (0x04, 0x06), 1)
        impl_sz = _coded_index_size(counts, (0x26, 0x23, 0x27), 2)

        def row_size(tid: int) -> int:
            s = {
                0x00: 2 + str_sz + guid_sz * 3,  # Module
                0x01: res_scope_sz + str_sz * 2,  # TypeRef
                0x02: 4 + str_sz * 2 + type_def_ref_sz + _simple_index_size(counts, 0x04) + _simple_index_size(counts, 0x06),  # TypeDef
                0x03: _simple_index_size(counts, 0x04),
                0x04: 2 + str_sz + blob_sz,  # Field
                0x05: _simple_index_size(counts, 0x06),
                0x06: 4 + 2 + 2 + str_sz + blob_sz + _simple_index_size(counts, 0x08),  # MethodDef
                0x07: _simple_index_size(counts, 0x08),
                0x08: 2 + 2 + str_sz,  # Param
                0x09: _simple_index_size(counts, 0x02) + type_def_ref_sz,  # InterfaceImpl
                0x0A: mr_parent_sz + str_sz + blob_sz,  # MemberRef
                0x0B: 2 + has_const_sz + blob_sz,  # Constant
                0x0C: has_ca_sz + ca_type_sz + blob_sz,  # CustomAttribute
                0x0D: has_fm_sz + blob_sz,  # FieldMarshal
                0x0E: 2 + has_ds_sz + blob_sz,  # DeclSecurity
                0x0F: 2 + 4 + _simple_index_size(counts, 0x02),  # ClassLayout
                0x10: 4 + _simple_index_size(counts, 0x04),  # FieldLayout
                0x11: blob_sz,  # StandAloneSig
                0x12: _simple_index_size(counts, 0x02) + _simple_index_size(counts, 0x14),  # EventMap
                0x13: _simple_index_size(counts, 0x14),
                0x14: 2 + str_sz + type_def_ref_sz,  # Event
                0x15: _simple_index_size(counts, 0x02) + _simple_index_size(counts, 0x17),  # PropertyMap
                0x16: _simple_index_size(counts, 0x17),
                0x17: 2 + str_sz + blob_sz,  # Property
                0x18: 2 + _simple_index_size(counts, 0x06) + has_sem_sz,  # MethodSemantics
                0x19: _simple_index_size(counts, 0x02) + method_dr_sz * 2,  # MethodImpl
                0x1A: str_sz,  # ModuleRef
                0x1B: blob_sz,  # TypeSpec
                0x1C: 2 + member_fwd_sz + str_sz + _simple_index_size(counts, 0x1A),  # ImplMap
                0x1D: 4 + _simple_index_size(counts, 0x04),  # FieldRVA
                0x1E: 4 + 4,  # ENCLog
                0x1F: 4,  # ENCMap
                0x20: 4 + 8 + 4 + blob_sz + str_sz * 2,  # Assembly
                0x21: 4,
                0x22: 4 + 4 + 4,
                0x23: 8 + 4 + blob_sz + str_sz * 2 + blob_sz,  # AssemblyRef
                0x24: 4 + _simple_index_size(counts, 0x23),
                0x25: 4 + 4 + 4 + _simple_index_size(counts, 0x23),
                0x26: 4 + str_sz + blob_sz,  # File
                0x27: 4 + 4 + str_sz * 2 + impl_sz,  # ExportedType
                0x28: 4 + 4 + str_sz + impl_sz,  # ManifestResource
                0x29: _simple_index_size(counts, 0x02) * 2,  # NestedClass
            }
            return s.get(tid, 0)

        table_offsets: Dict[int, Tuple[int, int, int]] = {}
        cur = pos
        for tid in range(64):
            nrows = counts.get(tid, 0)
            if not nrows:
                continue
            rsz = row_size(tid)
            if rsz == 0:
                break
            if cur + nrows * rsz > len(tdata):
                break
            table_offsets[tid] = (cur, nrows, rsz)
            cur += nrows * rsz

        # 0x06 MethodDef names (needed to resolve ImplMap managed method name)
        method_names: List[str] = [""]
        if 0x06 in table_offsets:
            off, nrows, rsz = table_offsets[0x06]
            for i in range(min(nrows, 4000)):
                p = off + i * rsz + 8
                nm_idx = _read_idx(tdata, p, str_sz)
                method_names.append(_get_heap_str(str_heap, nm_idx))

        # 0x01 TypeRef
        if 0x01 in table_offsets:
            off, nrows, rsz = table_offsets[0x01]
            trefs = []
            seen = set()
            for i in range(min(nrows, 600)):
                p = off + i * rsz + res_scope_sz
                nm = _get_heap_str(str_heap, _read_idx(tdata, p, str_sz))
                ns = _get_heap_str(str_heap, _read_idx(tdata, p + str_sz, str_sz))
                full = f"{ns}.{nm}" if ns else nm
                if full and full not in seen:
                    seen.add(full)
                    trefs.append(full)
            result["type_refs"] = trefs[:80]

        # 0x0A MemberRef
        if 0x0A in table_offsets:
            off, nrows, rsz = table_offsets[0x0A]
            mrefs = []
            seen = set()
            for i in range(min(nrows, 800)):
                p = off + i * rsz + mr_parent_sz
                nm = _get_heap_str(str_heap, _read_idx(tdata, p, str_sz))
                if nm and nm not in (".ctor", ".cctor") and nm not in seen:
                    seen.add(nm)
                    mrefs.append(nm)
            result["member_refs"] = mrefs[:80]

        # 0x1A ModuleRef (unmanaged DLLs)
        mod_names: List[str] = [""]
        if 0x1A in table_offsets:
            off, nrows, rsz = table_offsets[0x1A]
            for i in range(min(nrows, 128)):
                nm = _get_heap_str(str_heap, _read_idx(tdata, off + i * rsz, str_sz))
                mod_names.append(nm)
            result["module_refs"] = [m for m in mod_names[1:] if m]

        # 0x1C ImplMap (exact P/Invoke DLL -> native API mapping!)
        if 0x1C in table_offsets:
            off, nrows, rsz = table_offsets[0x1C]
            mf_sz = member_fwd_sz
            mref_idx_sz = _simple_index_size(counts, 0x1A)
            pinvokes = []
            for i in range(min(nrows, 200)):
                p = off + i * rsz + 2
                mf_val = _read_idx(tdata, p, mf_sz)
                p += mf_sz
                imp_name = _get_heap_str(str_heap, _read_idx(tdata, p, str_sz))
                p += str_sz
                scope_idx = _read_idx(tdata, p, mref_idx_sz)
                dll_name = mod_names[scope_idx] if 0 < scope_idx < len(mod_names) else ""
                managed_name = ""
                if (mf_val & 1) == 1:
                    mrow = mf_val >> 1
                    if 0 < mrow < len(method_names):
                        managed_name = method_names[mrow]
                if dll_name or imp_name:
                    pinvokes.append({
                        "dll": dll_name,
                        "import_name": imp_name or managed_name,
                        "managed_name": managed_name,
                    })
            result["pinvoke_map"] = pinvokes[:120]

        # 0x23 AssemblyRef
        if 0x23 in table_offsets:
            off, nrows, rsz = table_offsets[0x23]
            arefs = []
            seen = set()
            for i in range(min(nrows, 120)):
                p = off + i * rsz + 8 + 4 + blob_sz
                nm = _get_heap_str(str_heap, _read_idx(tdata, p, str_sz))
                if nm and nm not in seen:
                    seen.add(nm)
                    arefs.append(nm)
            result["assembly_refs"] = arefs[:80]

        # 0x28 ManifestResource
        if 0x28 in table_offsets:
            off, nrows, rsz = table_offsets[0x28]
            mres = []
            for i in range(min(nrows, 40)):
                p = off + i * rsz + 8
                nm = _get_heap_str(str_heap, _read_idx(tdata, p, str_sz))
                if nm:
                    mres.append(nm)
            result["manifest_resources"] = mres

        result["parsed"] = bool(result["assembly_refs"] or result["type_refs"] or result["pinvoke_map"])
    except Exception:
        pass
    return result


def analyze_dotnet_bytes(raw: bytes) -> Optional[Dict[str, Any]]:
    """Parse .NET / CLR BSJB metadata root and return real assemblies, P/Invoke ImplMap, TypeRefs, user strings, URLs, and paths."""
    bsjb = raw.find(b"BSJB")
    if bsjb == -1 or bsjb + 20 > len(raw):
        return None
    try:
        sig, _, _, _, vlen = struct.unpack_from("<IHHII", raw, bsjb)
        if sig != 0x424A5342 or vlen > 256:
            return None
        clr_version = raw[bsjb + 16 : bsjb + 16 + vlen].rstrip(b"\x00").decode("ascii", errors="ignore")
        pos = (bsjb + 16 + vlen + 3) & ~3
        if pos + 4 > len(raw):
            return None
        _, nstreams = struct.unpack_from("<HH", raw, pos)
        pos += 4
        if nstreams <= 0 or nstreams > 32:
            return None

        streams: Dict[str, Tuple[int, int]] = {}
        for _ in range(nstreams):
            if pos + 8 > len(raw):
                break
            soff, ssz = struct.unpack_from("<II", raw, pos)
            pos += 8
            end = raw.find(b"\x00", pos, min(len(raw), pos + 32))
            if end == -1:
                break
            sname = raw[pos:end].decode("ascii", errors="ignore")
            pos = (end + 4) & ~3
            abs_off = bsjb + soff
            if 0 < abs_off < len(raw) and ssz > 0:
                streams[sname] = (abs_off, min(ssz, len(raw) - abs_off))
    except Exception:
        return None

    str_heap = b""
    strings_tokens: List[str] = []
    if "#Strings" in streams:
        off, sz = streams["#Strings"]
        str_heap = raw[off : off + sz]
        for tok in str_heap.split(b"\x00"):
            if 3 <= len(tok) <= 128:
                try:
                    s = tok.decode("ascii")
                    if s.isprintable():
                        strings_tokens.append(s)
                except UnicodeDecodeError:
                    continue

    tilde_info: Dict[str, Any] = {"parsed": False, "assembly_refs": [], "module_refs": [], "type_refs": [], "member_refs": [], "pinvoke_map": [], "manifest_resources": [], "table_counts": {}}
    if "#~" in streams:
        off, sz = streams["#~"]
        tilde_info = _parse_tilde_tables(raw[off : off + sz], str_heap)
    elif "#-" in streams:
        off, sz = streams["#-"]
        tilde_info = _parse_tilde_tables(raw[off : off + sz], str_heap)

    us_strings: List[str] = []
    if "#US" in streams:
        off, sz = streams["#US"]
        us_strings = _parse_us_stream(raw[off : off + sz])

    dll_refs = sorted(
        set(
            [m for m in tilde_info["module_refs"] if m]
            + [f"{a}.dll" if not a.lower().endswith(".dll") else a for a in tilde_info["assembly_refs"][:20]]
            + [t for t in strings_tokens if t.lower().endswith((".dll",)) and len(t) <= 64 and not t.lower().startswith("20")]
        )
    )[:45]

    dotnet_namespaces = sorted(
        {
            t
            for t in (tilde_info["assembly_refs"] + tilde_info["type_refs"] + strings_tokens)
            if t.startswith(("System.", "Microsoft.", "Newtonsoft.")) and 6 <= len(t) <= 64
        }
    )[:45]

    # Collect real API symbols (distinct from #Strings guesswork!)
    pinvokes: List[Dict[str, str]] = tilde_info["pinvoke_map"]
    key_methods = [
        t
        for t in strings_tokens
        if any(
            k in t
            for k in (
                "Download",
                "Extract",
                "Process",
                "Registry",
                "Socket",
                "Http",
                "Encrypt",
                "Decrypt",
                "Launch",
                "Install",
                "Update",
            )
        )
        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{3,42}", t)
    ]
    key_methods = list(dict.fromkeys(key_methods))[:30]

    imports: List[ArtifactImportItem] = []
    seen_imp = set()

    def _add_imp(lib: str, sym: str, cat: str, cap: str = "", mitre: str = "") -> None:
        key = (lib.lower(), sym.lower())
        if key not in seen_imp:
            seen_imp.add(key)
            imports.append(ArtifactImportItem(library=lib, symbol=sym, category=cat, capability=cap, mitre=mitre))

    # 1. Real P/Invoke entries from ECMA-335 ImplMap (highest fidelity!)
    for pv in pinvokes[:50]:
        dll = pv.get("dll") or "unmanaged"
        sym = pv.get("import_name") or pv.get("managed_name") or "pinvoke"
        _add_imp(dll, sym, "pinvoke", f"P/Invoke -> {dll}!{sym}")

    # 2. Real AssemblyRefs from #~ table
    for aref in tilde_info["assembly_refs"][:25]:
        _add_imp(aref, "(AssemblyRef)", "dotnet")

    # 3. Real unmanaged ModuleRefs
    for mref in tilde_info["module_refs"][:20]:
        _add_imp(mref, "(ModuleRef)", "library")

    # 4. Referenced namespaces / DLLs fallback if #~ lacked them
    if not tilde_info["parsed"]:
        for dll in dll_refs[:20]:
            _add_imp(dll, "(string ref)", "library")
        for ns in dotnet_namespaces[:20]:
            _add_imp(ns, ".NET Namespace", "dotnet")

    capabilities: List[ArtifactCapability] = []
    seen_caps = set()
    # Evaluate capabilities primarily against real #~ refs + #US strings (not noisy arbitrary tokens)
    cap_corpus_parts = (
        tilde_info["assembly_refs"]
        + tilde_info["module_refs"]
        + tilde_info["type_refs"]
        + tilde_info["member_refs"]
        + [f"{p['dll']}!{p['import_name']}" for p in pinvokes]
        + us_strings
        + ([] if tilde_info["parsed"] else strings_tokens)
    )
    low_meta = "\n".join(cap_corpus_parts).lower()
    us_joined = "\n".join(us_strings)
    has_run_key = bool(_RUN_KEY_HINT_RE.search(us_joined))

    for token, cat, desc, mitre in _DOTNET_CAP_RULES:
        if token.lower() in low_meta and token not in seen_caps:
            seen_caps.add(token)
            eff_cat, eff_desc, eff_mitre = cat, desc, mitre
            if token == "Microsoft.Win32.Registry" and has_run_key:
                eff_cat = "persistence"
                eff_desc = ".NET Registry persistence key access (Run/RunOnce/Services)"
                eff_mitre = "T1547.001"
            capabilities.append(
                ArtifactCapability(
                    indicator=token,
                    capability=eff_desc,
                    mitre=eff_mitre,
                    category=eff_cat,
                    source_ref="dotnet:#~" if tilde_info["parsed"] else "dotnet:BSJB",
                )
            )
            _add_imp("CLR/.NET", token, eff_cat, eff_desc, eff_mitre)

    # Extract URLs from #US user strings (filtering XML schema noise)
    urls: List[str] = []
    seen_u = set()
    for s in us_strings:
        for u in _URL_CLEAN_RE.findall(s):
            uc = u.rstrip(".,;'\")")
            if uc not in seen_u and not is_noise_xml_url(uc):
                seen_u.add(uc)
                urls.append(uc)

    # Extract real IPs/ports (rejecting version-string pseudo-IPs like 1.47.0.0)
    ips: List[str] = []
    seen_ip = set()
    for s in us_strings:
        for m in _IP_PORT_RE.findall(s):
            has_port = bool(m[1])
            if is_pseudo_version_ip(m[0], has_port=has_port):
                continue
            ip_val = f"{m[0]}:{m[1]}" if has_port else m[0]
            if ip_val not in seen_ip:
                seen_ip.add(ip_val)
                ips.append(ip_val)

    # Extract ONLY genuinely sensitive OS/persistence file targets (not launcher.json / fr_feed.json / 20client.exe)
    file_targets: List[str] = []
    seen_ft = set()
    for s in us_strings:
        if "://" in s:
            continue
        for ft in _FILE_TARGET_RE.findall(s):
            ftc = ft.strip()
            if ftc.lower() not in seen_ft and is_sensitive_path(ftc):
                seen_ft.add(ftc.lower())
                file_targets.append(ftc)

    high_us = [
        s
        for s in us_strings
        if any(
            k in s.lower()
            for k in (
                "http",
                "t.me",
                "discord",
                "github",
                ".exe",
                ".dll",
                ".cmd",
                ".bat",
                ".ps1",
                "127.0.0.1",
                "token",
                "password",
                "update",
                "manifest",
                "disabled",
                "proxy",
                "runonce",
            )
        )
    ][:60]

    return {
        "is_dotnet": True,
        "bsjb_offset": hex(bsjb),
        "clr_version": clr_version,
        "streams": list(streams.keys()),
        "tilde_parsed": tilde_info["parsed"],
        "table_counts": tilde_info["table_counts"],
        "assembly_refs": tilde_info["assembly_refs"],
        "module_refs": tilde_info["module_refs"],
        "type_refs": tilde_info["type_refs"],
        "member_refs": tilde_info["member_refs"],
        "pinvoke_map": pinvokes,
        "manifest_resources": tilde_info["manifest_resources"],
        "strings_count": len(strings_tokens),
        "us_count": len(us_strings),
        "dll_refs": dll_refs,
        "namespaces": dotnet_namespaces,
        "key_methods": key_methods,
        "imports": imports,
        "capabilities": capabilities,
        "urls": urls[:30],
        "ips": ips[:15],
        "file_targets": file_targets[:30],
        "high_signal_us": high_us,
    }
