"""Pure-Python safe ELF (.elf/.so/.ko/.bin) static analyzer using pyelftools."""

from __future__ import annotations

import io
import math
import re
import struct
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from backend.engine.artifact_models import (
    ArtifactCapability,
    ArtifactExportItem,
    ArtifactImportItem,
    ArtifactSectionInfo,
)

_ELF_API_RULES: Dict[str, Tuple[str, str, str]] = {
    "socket": ("network", "Create raw network socket", "T1041"),
    "connect": ("network", "Outbound TCP/UDP connection", "T1041"),
    "bind": ("network", "Bind listening socket (backdoor/server)", "T1571"),
    "accept": ("network", "Accept incoming network connection", "T1571"),
    "send": ("network", "Send network bytes (C2/exfil)", "T1041"),
    "sendto": ("network", "Send UDP/raw packet", "T1041"),
    "execve": ("execution", "Execute process image (execve)", "T1059"),
    "execvp": ("execution", "Execute command via PATH (execvp)", "T1059.004"),
    "execveat": ("execution", "Execute from file descriptor / memfd", "T1620"),
    "system": ("execution", "Spawn shell command (system)", "T1059.004"),
    "popen": ("execution", "Pipe shell execution (popen)", "T1059.004"),
    "fork": ("execution", "Fork child / daemonize", "T1059"),
    "ptrace": ("evasion", "Process injection / anti-debug (ptrace)", "T1055"),
    "mprotect": ("injection", "Change memory page protection (RWX)", "T1055"),
    "mmap": ("injection", "Map memory region (potential shellcode)", "T1055"),
    "memfd_create": ("evasion", "Fileless in-memory ELF (memfd_create)", "T1620"),
    "dlopen": ("execution", "Dynamic shared library load (dlopen)", "T1574.006"),
    "dlsym": ("evasion", "Dynamic symbol lookup (stealth API)", "T1027.007"),
    "open": ("file", "Open local file", "T1005"),
    "openat": ("file", "Open local file (openat)", "T1005"),
    "unlink": ("evasion", "Delete file (cleanup/self-remove)", "T1070.004"),
    "chmod": ("evasion", "Change file permissions", "T1222.002"),
    "setuid": ("persistence", "Set process UID (privilege escalation)", "T1548.001"),
    "init_module": ("persistence", "Load Linux kernel module", "T1547.006"),
}

_X86_64_SYSCALLS: Dict[int, str] = {
    10: "mprotect (RWX memory)",
    41: "socket (raw network)",
    42: "connect (C2 / outbound)",
    43: "accept (bind shell listen)",
    57: "fork (daemonize)",
    59: "execve (spawn payload)",
    101: "ptrace (inject / anti-debug)",
    257: "openat (filesystem access)",
    319: "memfd_create (fileless ELF)",
    322: "execveat (fd/memfd exec)",
}

_GO_VER_RE = re.compile(rb"go1\.\d+(?:\.\d+)?")
_GO_SYM_RE = re.compile(rb"\b((?:main|os/exec|net/http|net|crypto/aes|crypto/rc4|syscall|runtime)\.[A-Za-z0-9_*().]{2,64})\b")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def _scan_inline_syscalls_x86_64(buf: bytes, sections: List[ArtifactSectionInfo]) -> List[Dict[str, Any]]:
    slices: List[bytes] = []
    for sec in sections:
        if sec.executable and sec.size > 0 and 0 <= sec.offset < len(buf):
            slices.append(buf[sec.offset : min(len(buf), sec.offset + min(sec.size, 512 * 1024))])
    if not slices and not sections:
        slices = [buf[:524288]]

    found: Dict[int, int] = {}
    for slice_buf in slices:
        idx = 0
        while True:
            pos = slice_buf.find(b"\x0f\x05", idx)
            if pos == -1:
                break
            idx = pos + 2
            window = slice_buf[max(0, pos - 12) : pos]
            sys_no: Optional[int] = None
            for back in range(len(window) - 5, -1, -1):
                if window[back] == 0xB8 and back + 5 <= len(window):
                    sys_no = struct.unpack("<I", window[back + 1 : back + 5])[0]
                    break
            if sys_no is None:
                for back in range(len(window) - 7, -1, -1):
                    if window[back : back + 3] == b"\x48\xc7\xc0" and back + 7 <= len(window):
                        sys_no = struct.unpack("<I", window[back + 3 : back + 7])[0]
                        break
            if sys_no in _X86_64_SYSCALLS:
                found[sys_no] = found.get(sys_no, 0) + 1
    return [{"syscall_nr": nr, "name": _X86_64_SYSCALLS[nr], "count": cnt} for nr, cnt in sorted(found.items())]


def extract_go_metadata(raw: bytes, section_names: Optional[set[str]] = None) -> Optional[Dict[str, Any]]:
    sec_names = section_names or set()
    has_go_marker = (
        ".gopclntab" in sec_names
        or ".note.go.buildid" in sec_names
        or b"Go build ID:" in raw[:262144]
        or b"Go buildinf:" in raw[:262144]
        or b"runtime.gopanic" in raw
    )
    if not has_go_marker:
        return None
    ver_m = _GO_VER_RE.search(raw[:2 * 1024 * 1024])
    go_ver = ver_m.group(0).decode("ascii", errors="ignore") if ver_m else "unknown"
    syms: List[str] = []
    seen: set[str] = set()
    for m in _GO_SYM_RE.finditer(raw[:3 * 1024 * 1024]):
        sym = m.group(1).decode("ascii", errors="ignore")
        if sym.startswith("runtime.") and len(syms) > 5:
            continue
        if sym not in seen:
            seen.add(sym)
            syms.append(sym)
            if len(syms) >= 35:
                break
    return {
        "is_go": True,
        "go_version": go_ver,
        "has_gopclntab": ".gopclntab" in sec_names or b"runtime.gopanic" in raw,
        "symbols": syms,
    }


def analyze_elf_bytes(raw: bytes, filename: str = "") -> Optional[Dict[str, Any]]:
    """Safely parse ELF32/ELF64 headers, sections, .init_array constructors, DT_NEEDED, .dynsym, Go, and syscalls."""
    if len(raw) < 52 or raw[:4] != b"\x7fELF":
        return None

    sections: List[ArtifactSectionInfo] = []
    imports: List[ArtifactImportItem] = []
    exports: List[ArtifactExportItem] = []
    capabilities: List[ArtifactCapability] = []
    needed_libs: List[str] = []
    init_array_ptrs: List[str] = []
    has_relro = False
    has_nx = False
    has_canary = False
    is_shared = False
    e_type_label = "ELF"
    arch_label = "unknown"
    elf_class = "ELF64" if raw[4] == 2 else "ELF32"
    entry_point = "0x0"

    try:
        ef = ELFFile(io.BytesIO(raw))
        elf_class = f"ELF{ef.elfclass}"
        arch_label = ef.get_machine_arch()
        etype = ef["e_type"]
        if etype == "ET_DYN":
            is_shared = True
            e_type_label = "DYN (Shared Object .so / PIE)"
        elif etype == "ET_EXEC":
            e_type_label = "EXEC (Executable)"
        elif etype == "ET_REL":
            e_type_label = "REL (Object / Kernel Module)"
        else:
            e_type_label = str(etype)
        entry_point = hex(int(ef["e_entry"] or 0))

        for seg in ef.iter_segments():
            if seg["p_type"] == "PT_GNU_STACK":
                has_nx = not bool(seg["p_flags"] & 0x1)
            elif seg["p_type"] == "PT_GNU_RELRO":
                has_relro = True

        sec_names = set()
        for sec in ef.iter_sections():
            sname = sec.name or "unnamed"
            sec_names.add(sname)
            sh_flags = int(sec["sh_flags"] or 0)
            sh_type = str(sec["sh_type"])
            is_exec = bool(sh_flags & 0x4)
            is_write = bool(sh_flags & 0x1)
            flags: List[str] = []
            if sh_flags & 0x2:
                flags.append("A")
            if is_write:
                flags.append("W")
            if is_exec:
                flags.append("X")
            sdata = b""
            if sh_type != "SHT_NOBITS":
                try:
                    sdata = sec.data()[:512 * 1024]
                except Exception:
                    sdata = b""
            sent = _entropy(sdata) if sdata else 0.0
            notes: List[str] = []
            susp = False
            if is_exec and is_write:
                notes.append("RWX section")
                susp = True
            if sent >= 7.1 and len(sdata) >= 256:
                notes.append("high entropy (packed/encrypted)")
                susp = True
            if sname in (".init_array", ".ctors") and len(sdata) >= 4:
                notes.append("constructor hook (.so / LD_PRELOAD entry)")
                susp = True
                ptr_sz = 8 if ef.elfclass == 64 else 4
                fmt = "<Q" if ptr_sz == 8 else "<I"
                for off in range(0, min(len(sdata), 64), ptr_sz):
                    if off + ptr_sz <= len(sdata):
                        val = struct.unpack(fmt, sdata[off : off + ptr_sz])[0]
                        if val:
                            init_array_ptrs.append(hex(val))
                            exports.append(ArtifactExportItem(name=f"init_ctor_{off // ptr_sz}", offset=hex(val), kind="constructor", note="Runs automatically when binary/.so loads"))

            sections.append(
                ArtifactSectionInfo(
                    name=sname,
                    offset=int(sec["sh_offset"] or 0),
                    size=int(sec["sh_size"] or 0),
                    entropy=sent,
                    flags=flags,
                    executable=is_exec,
                    writable=is_write,
                    suspicious=susp,
                    note="; ".join(notes),
                )
            )

            if isinstance(sec, DynamicSection):
                for tag in sec.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        needed_libs.append(str(tag.needed))

            if isinstance(sec, SymbolTableSection):
                seen_sym_cap = set()
                for sym in list(sec.iter_symbols())[:300]:
                    sym_name = sym.name or ""
                    if not sym_name:
                        continue
                    if sym_name == "__stack_chk_fail":
                        has_canary = True
                    bind = sym["st_info"]["bind"]
                    shndx = sym["st_shndx"]
                    if shndx == "SHN_UNDEF":
                        rule = _ELF_API_RULES.get(sym_name)
                        cat = rule[0] if rule else "general"
                        cap_desc = rule[1] if rule else ""
                        mitre = rule[2] if rule else ""
                        imports.append(ArtifactImportItem(library=(needed_libs[0] if needed_libs else "libc"), symbol=sym_name, category=cat, capability=cap_desc, mitre=mitre))
                        if rule and sym_name not in seen_sym_cap:
                            seen_sym_cap.add(sym_name)
                            capabilities.append(
                                ArtifactCapability(
                                    indicator=sym_name,
                                    capability=cap_desc,
                                    mitre=mitre,
                                    category=cat,
                                    source_ref=f"sym:{sym_name}",
                                )
                            )
                    elif bind in ("STB_GLOBAL", "STB_WEAK") and sec.name == ".dynsym" and sym["st_value"] != 0:
                        if not sym_name.startswith("_"):
                            exports.append(ArtifactExportItem(name=sym_name, offset=hex(int(sym["st_value"])), kind="export", note="Exported shared symbol"))

        stripped = ".symtab" not in sec_names and ".debug_info" not in sec_names
        has_upx = b"UPX!" in raw[:4096] or b"UPX0" in raw or any("upx" in s.name.lower() for s in sections)
        go_meta = extract_go_metadata(raw, sec_names)
        inline_syscalls = _scan_inline_syscalls_x86_64(raw, sections) if "64" in arch_label or "AMD" in arch_label or "x64" in arch_label else []

        return {
            "class": elf_class,
            "arch": arch_label,
            "type": e_type_label,
            "is_shared": is_shared or filename.lower().endswith(".so"),
            "entry_point": entry_point,
            "stripped": stripped,
            "upx_packed": has_upx,
            "nx": has_nx,
            "relro": has_relro,
            "canary": has_canary,
            "needed_libs": needed_libs[:20],
            "init_array": init_array_ptrs[:12],
            "sections": sections[:32],
            "imports": imports[:120],
            "exports": exports[:80],
            "capabilities": capabilities,
            "go_info": go_meta,
            "inline_syscalls": inline_syscalls,
        }
    except Exception:
        return None
