#!/usr/bin/env python3
"""Isolated Unicorn-based PE32/PE32+ emulation unpacker & inside-out API tracer.

Designed to run inside an air-gapped Docker container (--network none --read-only
--cap-drop ALL). Never executes sample bytes on the host OS kernel.

Implements:
- Manual PE32/PE32+ section mapping + synthetic TEB/PEB/LDR (BeingDebugged=0)
- Stub IAT table & hooks for VMProtect 3.x anti-analysis and memory APIs:
  VirtualAlloc, VirtualProtect, VirtualFree, VirtualQuery, LocalAlloc, LocalFree,
  GetProcessWindowStation, GetUserObjectInformationW ("WinSta0"/"Default"),
  GetProcessAffinityMask, SetProcessAffinityMask, SetThreadAffinityMask,
  WTSSendMessageW, Sleep, GetLastError, SetLastError, GetModuleFileNameW,
  LoadLibraryA/W, GetModuleHandleA/W, GetProcAddress, ExitProcess
- Coogan-style inside-out sink recording (URL/IP/path/API args)
- Section-write tracking, entropy drop detection, and OEP dump heuristic
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import re
import struct
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pefile

try:
    import unicorn as uc
    from unicorn import x86_const as uc_x86
except Exception:
    uc = None  # type: ignore
    uc_x86 = None  # type: ignore

PAGE = 0x1000
STUB_BASE = 0x70000000
HEAP_BASE = 0x50000000
HEAP_SIZE = 0x04000000  # 64 MB cap
STACK_BASE = 0x00100000
STACK_SIZE = 0x00100000  # 1 MB
TEB_BASE = 0x7FFDF000
PEB_BASE = 0x7FFDE000

_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,180}", re.I)
_IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,160}")


def _align_up(val: int, align: int = PAGE) -> int:
    return (val + align - 1) & ~(align - 1)


def _align_down(val: int, align: int = PAGE) -> int:
    return val & ~(align - 1)


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = collections.Counter(data)
    n = len(data)
    return round(-sum((v / n) * math.log2(v / n) for v in c.values()), 3)


def _extract_iocs_from_bytes(chunks: List[bytes]) -> Tuple[List[str], List[str], List[str]]:
    strings: List[str] = []
    seen_s = set()
    urls: List[str] = []
    seen_u = set()
    ips: List[str] = []
    seen_i = set()
    for buf in chunks:
        for m in _PRINTABLE_RE.finditer(buf[:2 * 1024 * 1024]):
            s = m.group(0).decode("ascii", errors="ignore")
            if s not in seen_s and len(strings) < 120:
                seen_s.add(s)
                strings.append(s)
            for um in _URL_RE.findall(s):
                if um not in seen_u and len(urls) < 40:
                    seen_u.add(um)
                    urls.append(um)
            for im in _IP_RE.findall(s):
                if im not in seen_i and not im.startswith(("0.", "127.", "255.")) and len(ips) < 30:
                    seen_i.add(im)
                    ips.append(im)
    return strings, urls, ips


def _read_cstr(mu: Any, addr: int, max_len: int = 260) -> str:
    if addr <= 0:
        return ""
    try:
        raw = bytes(mu.mem_read(addr, max_len))
        nul = raw.find(b"\x00")
        if nul >= 0:
            raw = raw[:nul]
        return raw.decode("latin-1", errors="ignore")
    except Exception:
        return ""


def _read_wstr(mu: Any, addr: int, max_chars: int = 200) -> str:
    if addr <= 0:
        return ""
    try:
        raw = bytes(mu.mem_read(addr, max_chars * 2))
        out = bytearray()
        for i in range(0, len(raw) - 1, 2):
            if raw[i] == 0 and raw[i + 1] == 0:
                break
            out.extend(raw[i : i + 2])
        return out.decode("utf-16-le", errors="ignore")
    except Exception:
        return ""


def _build_reconstructed_pe(pe: pefile.PE, mem_image: bytes, oep_rva: int) -> bytes:
    """Write memory-dumped section bytes back into a raw-aligned PE image at OEP."""
    out = bytearray(mem_image)
    e_lfanew = struct.unpack_from("<I", out, 0x3C)[0]
    # Update AddressOfEntryPoint
    opt_off = e_lfanew + 24
    struct.pack_into("<I", out, opt_off + 16, oep_rva)
    # Set PointerToRawData = VirtualAddress and SizeOfRawData = VirtualSize (dump layout)
    num_sec = struct.unpack_from("<H", out, e_lfanew + 6)[0]
    opt_sz = struct.unpack_from("<H", out, e_lfanew + 20)[0]
    sec_off = opt_off + opt_sz
    for i in range(num_sec):
        s_off = sec_off + i * 40
        vsize = struct.unpack_from("<I", out, s_off + 8)[0]
        vaddr = struct.unpack_from("<I", out, s_off + 12)[0]
        if vsize > 0 and vaddr + vsize <= len(out):
            aligned_sz = _align_up(vsize, 0x200)
            struct.pack_into("<I", out, s_off + 16, min(aligned_sz, len(out) - vaddr))
            struct.pack_into("<I", out, s_off + 20, vaddr)
    return bytes(out)


def emulate_pe(
    input_path: Path,
    out_dir: Path,
    max_insns: int = 500_000_000,
    timeout_sec: int = 45,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "status": "error",
        "detail": "",
        "oep_va": "",
        "insns_executed": 0,
        "elapsed_sec": 0.0,
        "resolved_apis": [],
        "api_trace": [],
        "recovered_strings": [],
        "recovered_urls": [],
        "recovered_ips": [],
        "memory_regions_written": [],
        "unpacked_pe_path": "",
    }
    if uc is None:
        result["detail"] = "Unicorn Engine not installed in runtime environment."
        return result

    raw = input_path.read_bytes()
    pe = pefile.PE(data=raw, fast_load=False)
    is_64 = int(pe.FILE_HEADER.Machine or 0) == 0x8664
    ib = int(pe.OPTIONAL_HEADER.ImageBase or 0x400000)
    size_of_image = _align_up(int(pe.OPTIONAL_HEADER.SizeOfImage or len(raw)), PAGE)
    ep_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint or 0)
    ep_va = ib + ep_rva

    if size_of_image > 128 * 1024 * 1024:
        result["detail"] = f"Image size {size_of_image} exceeds 128 MB emulation limit."
        return result

    mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64 if is_64 else uc.UC_MODE_32)
    mu.mem_map(ib, size_of_image)
    mu.mem_map(STACK_BASE, STACK_SIZE)
    mu.mem_map(HEAP_BASE, HEAP_SIZE)
    mu.mem_map(STUB_BASE, 0x00100000)
    mu.mem_map(PEB_BASE, PAGE)
    mu.mem_map(TEB_BASE, PAGE)

    # Copy headers & sections
    hdr_sz = min(int(pe.OPTIONAL_HEADER.SizeOfHeaders or PAGE), len(raw), size_of_image)
    mu.mem_write(ib, raw[:hdr_sz])
    orig_wiped: Dict[str, Tuple[int, int]] = {}
    packer_ranges: List[Tuple[int, int]] = []
    for sec in pe.sections:
        sname = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
        va = ib + int(sec.VirtualAddress or 0)
        vsz = max(int(sec.Misc_VirtualSize or 0), int(sec.SizeOfRawData or 0))
        sdata = sec.get_data()
        if sdata and va + len(sdata) <= ib + size_of_image:
            mu.mem_write(va, sdata)
        low_n = sname.lower()
        if any(k in low_n for k in (".vmp", ".themida", ".enigma", ".aspack", ".mpress", "upx")):
            packer_ranges.append((va, va + vsz))
        if low_n in (".text", ".itext", ".rdata", ".data", ".code") and int(sec.SizeOfRawData or 0) == 0 and vsz >= 512:
            orig_wiped[sname] = (va, va + vsz)

    # Initialize clean GDT + segment descriptor (required on Unicorn 2.x for 32-bit fs:[0]/fs:[0x30]!)
    # and clean TEB/PEB + PEB_LDR_DATA (BeingDebugged=0, NtGlobalFlag=0)
    GDT_BASE = 0x00090000
    LDR_BASE = 0x7FFDD000
    mu.mem_map(GDT_BASE, PAGE)
    mu.mem_map(LDR_BASE, PAGE)

    def _gdt_entry(base: int, limit: int, access: int, flags: int) -> bytes:
        b_lo = base & 0xFFFF
        b_mid = (base >> 16) & 0xFF
        b_hi = (base >> 24) & 0xFF
        l_lo = limit & 0xFFFF
        l_hi = (limit >> 16) & 0xF
        return struct.pack("<HHBBBB", l_lo, b_lo, b_mid, access, ((flags & 0xF) << 4) | l_hi, b_hi)

    if is_64:
        mu.mem_write(PEB_BASE + 0x10, struct.pack("<Q", ib))
        mu.mem_write(PEB_BASE + 0x18, struct.pack("<Q", LDR_BASE))
        mu.mem_write(TEB_BASE + 0x30, struct.pack("<Q", TEB_BASE))
        mu.mem_write(TEB_BASE + 0x60, struct.pack("<Q", PEB_BASE))
        mu.reg_write(uc_x86.UC_X86_REG_GS_BASE, TEB_BASE)
    else:
        # GDT: 0=null, 1=cs(0x08), 2=ds(0x10), 3=fs(0x18->TEB_BASE)
        gdt = (
            b"\x00" * 8
            + _gdt_entry(0, 0xFFFFF, 0x9A, 0xC)  # CS ring0 32-bit flat
            + _gdt_entry(0, 0xFFFFF, 0x92, 0xC)  # DS/ES/SS ring0 32-bit flat
            + _gdt_entry(TEB_BASE, 0xFFF, 0x92, 0x4)  # FS -> TEB_BASE (4KB)
        )
        mu.mem_write(GDT_BASE, gdt)
        mu.reg_write(uc_x86.UC_X86_REG_GDTR, (0, GDT_BASE, len(gdt) - 1, 0))
        mu.reg_write(uc_x86.UC_X86_REG_CS, 0x08)
        mu.reg_write(uc_x86.UC_X86_REG_DS, 0x10)
        mu.reg_write(uc_x86.UC_X86_REG_ES, 0x10)
        mu.reg_write(uc_x86.UC_X86_REG_SS, 0x10)
        mu.reg_write(uc_x86.UC_X86_REG_FS, 0x18)

        # Synthetic TEB & PEB
        mu.mem_write(TEB_BASE + 0x00, struct.pack("<I", 0xFFFFFFFF))  # SEH chain end
        mu.mem_write(TEB_BASE + 0x04, struct.pack("<I", STACK_BASE + STACK_SIZE))
        mu.mem_write(TEB_BASE + 0x08, struct.pack("<I", STACK_BASE))
        mu.mem_write(TEB_BASE + 0x18, struct.pack("<I", TEB_BASE))
        mu.mem_write(TEB_BASE + 0x30, struct.pack("<I", PEB_BASE))
        mu.mem_write(PEB_BASE + 0x08, struct.pack("<I", ib))
        mu.mem_write(PEB_BASE + 0x0C, struct.pack("<I", LDR_BASE))
        # Populate realistic Windows 10 22H2 version fields in PEB (x86: +0xA4/+0xA8/+0xAC)
        mu.mem_write(PEB_BASE + 0xA4, struct.pack("<IIH", 10, 0, 19045))

        # Empty circular doubly-linked LDR_DATA lists (prevents null-deref in PEB walks)
        for off in (0x0C, 0x14, 0x1C):  # InLoad, InMem, InInit
            head = LDR_BASE + off
            mu.mem_write(head, struct.pack("<II", head, head))

    # Build stub IAT table (1 slot = 16 bytes starting at STUB_BASE)
    stub_map: Dict[int, Tuple[str, str]] = {}
    api_to_stub: Dict[Tuple[str, str], int] = {}
    next_stub = STUB_BASE

    def alloc_stub(dll: str, sym: str) -> int:
        nonlocal next_stub
        key = (dll.lower(), sym)
        if key in api_to_stub:
            return api_to_stub[key]
        addr = next_stub
        next_stub += 16
        # Write RET stub; hook fires before execution
        mu.mem_write(addr, b"\xC3")
        stub_map[addr] = (dll, sym)
        api_to_stub[key] = addr
        return addr

    ptr_sz = 8 if is_64 else 4
    ptr_fmt = "<Q" if is_64 else "<I"
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_n = (entry.dll or b"").decode("ascii", errors="replace")
            for imp in entry.imports:
                sym_n = (imp.name or b"").decode("ascii", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                saddr = alloc_stub(dll_n, sym_n)
                try:
                    mu.mem_write(int(imp.address), struct.pack(ptr_fmt, saddr))
                except Exception:
                    pass

    # State tracking
    heap_cursor = HEAP_BASE + 0x1000
    last_error = 0
    tick_counter = 0x12345678
    insns = 0
    t0 = time.monotonic()
    resolved_apis: List[Dict[str, str]] = []
    api_trace: List[Dict[str, Any]] = []
    written_pages: set[int] = set()
    oep_found = 0
    stop_reason = ""
    fake_mod_handles: Dict[str, int] = {
        "kernel32.dll": 0x76000000,
        "ntdll.dll": 0x77000000,
        "user32.dll": 0x75000000,
        "ws2_32.dll": 0x74000000,
        "wininet.dll": 0x73000000,
    }
    next_mod_handle = 0x72000000

    # Minimal real Windows 10 x86/x64 NT syscall numbers (SSNs) + arg stack sizes (x86 stdcall pop bytes)
    # Using authentic `mov eax, <SSN>` prologues satisfies VMProtect 3.x anti-hook checks!
    _NT_SYSCALLS: Dict[str, Tuple[int, int]] = {
        "NtOpenFile": (0x33, 24),
        "ZwOpenFile": (0x33, 24),
        "NtCreateFile": (0x55, 44),
        "ZwCreateFile": (0x55, 44),
        "NtCreateSection": (0x4A, 28),
        "ZwCreateSection": (0x4A, 28),
        "NtMapViewOfSection": (0x28, 40),
        "ZwMapViewOfSection": (0x28, 40),
        "NtUnmapViewOfSection": (0x2A, 8),
        "ZwUnmapViewOfSection": (0x2A, 8),
        "NtAllocateVirtualMemory": (0x18, 24),
        "ZwAllocateVirtualMemory": (0x18, 24),
        "NtProtectVirtualMemory": (0x50, 20),
        "ZwProtectVirtualMemory": (0x50, 20),
        "NtFreeVirtualMemory": (0x1E, 16),
        "ZwFreeVirtualMemory": (0x1E, 16),
        "NtQueryVirtualMemory": (0x23, 24),
        "ZwQueryVirtualMemory": (0x23, 24),
        "NtQueryInformationProcess": (0x19, 20),
        "ZwQueryInformationProcess": (0x19, 20),
        "NtSetInformationThread": (0x0D, 16),
        "ZwSetInformationThread": (0x0D, 16),
        "NtQuerySystemInformation": (0x36, 16),
        "ZwQuerySystemInformation": (0x36, 16),
        "NtQueryPerformanceCounter": (0x31, 8),
        "NtClose": (0x0F, 4),
        "ZwClose": (0x0F, 4),
        "NtOpenSection": (0x37, 12),
        "NtReadVirtualMemory": (0x3F, 20),
        "NtReadFile": (0x06, 36),
        "NtQueryInformationFile": (0x11, 20),
        "NtQueryAttributesFile": (0x3D, 8),
        "NtFlushInstructionCache": (0x62, 12),
        "NtDelayExecution": (0x34, 8),
    }
    _SSN_TO_NAME: Dict[int, str] = {ssn: name for name, (ssn, _) in _NT_SYSCALLS.items() if name.startswith("Nt")}
    # Track fake file & section handles for self-mapping CRC checks
    next_handle = 0x200
    file_handles: Dict[int, str] = {}
    section_handles: Dict[int, Tuple[str, int]] = {}
    mapped_views: Dict[int, int] = {}
    mapped_cursor = 0x60000000
    MAPPED_LIMIT = 0x6E000000

    # Dedicated stub address for Wow64 / syscall gate
    syscall_gate_addr = STUB_BASE + 0xF0000
    mu.mem_write(syscall_gate_addr, b"\xC3")

    # Map minimal valid synthetic PE32/PE32+ images with real IMAGE_EXPORT_DIRECTORY
    # so VMProtect/Themida manual export-table walkers resolve APIs straight into our stub hooks!
    _FAKE_DLL_EXPORTS: Dict[str, List[str]] = {
        "ntdll.dll": [
            *list(_NT_SYSCALLS.keys()),
            "LdrLoadDll",
            "LdrGetProcedureAddress",
            "RtlInitUnicodeString",
            "RtlZeroMemory",
            "RtlMoveMemory",
        ],
        "kernel32.dll": [
            "VirtualAlloc",
            "VirtualProtect",
            "VirtualFree",
            "VirtualQuery",
            "LocalAlloc",
            "LocalFree",
            "HeapAlloc",
            "HeapFree",
            "GetProcessHeap",
            "GetModuleHandleA",
            "GetModuleHandleW",
            "GetProcAddress",
            "LoadLibraryA",
            "LoadLibraryW",
            "FreeLibrary",
            "GetLastError",
            "SetLastError",
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "GetCurrentProcess",
            "GetCurrentThread",
            "GetCurrentProcessId",
            "GetCurrentThreadId",
            "GetSystemInfo",
            "GetNativeSystemInfo",
            "GetSystemDirectoryW",
            "GetSystemWindowsDirectoryW",
            "GetTickCount",
            "QueryPerformanceCounter",
            "QueryPerformanceFrequency",
            "ExitProcess",
            "Sleep",
            "CreateFileW",
            "CreateFileA",
            "CloseHandle",
            "GetModuleFileNameW",
            "GetProcessAffinityMask",
            "SetProcessAffinityMask",
            "SetThreadAffinityMask",
            "GetCommandLineA",
            "GetCommandLineW",
            "GetVersion",
            "EncodePointer",
            "DecodePointer",
            "GetStdHandle",
            "IsProcessorFeaturePresent",
        ],
        "user32.dll": ["GetProcessWindowStation", "GetUserObjectInformationW", "GetUserObjectInformationA", "MessageBoxA", "MessageBoxW"],
        "ws2_32.dll": ["WSAStartup", "socket", "connect", "send", "recv", "closesocket", "getaddrinfo"],
        "wininet.dll": ["InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "InternetConnectA", "HttpOpenRequestA", "HttpSendRequestA", "InternetReadFile"],
    }

    def _map_fake_pe_dll(dll_name: str, base_addr: int, exports: List[str]) -> None:
        # Windows PE spec requires AddressOfNames to be strictly sorted for binary search!
        exports = sorted(dict.fromkeys(exports))
        buf = bytearray(0x4000)
        # DOS header
        buf[0:2] = b"MZ"
        e_lfanew = 0x80
        struct.pack_into("<I", buf, 0x3C, e_lfanew)
        # PE signature + COFF header
        buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
        machine = 0x8664 if is_64 else 0x014C
        opt_sz = 0xF0 if is_64 else 0xE0
        struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, machine, 1, 0, 0, 0, opt_sz, 0x2102)
        opt = e_lfanew + 24
        if is_64:
            struct.pack_into("<H", buf, opt, 0x020B)
            struct.pack_into("<Q", buf, opt + 24, base_addr)
            struct.pack_into("<I", buf, opt + 56, 0x4000)  # SizeOfImage
            struct.pack_into("<I", buf, opt + 60, 0x200)   # SizeOfHeaders
            struct.pack_into("<I", buf, opt + 108, 16)     # NumberOfRvaAndSizes
            dd_off = opt + 112
        else:
            struct.pack_into("<H", buf, opt, 0x010B)
            struct.pack_into("<I", buf, opt + 28, base_addr)
            struct.pack_into("<I", buf, opt + 56, 0x4000)
            struct.pack_into("<I", buf, opt + 60, 0x200)
            struct.pack_into("<I", buf, opt + 92, 16)
            dd_off = opt + 96
        # Export directory at RVA 0x1000
        exp_rva = 0x1000
        exp_sz = 0x2E00
        struct.pack_into("<II", buf, dd_off, exp_rva, exp_sz)
        # Single section header (.edata) covering 0x1000..0x4000
        sec_hdr = opt + opt_sz
        buf[sec_hdr : sec_hdr + 6] = b".edata"
        struct.pack_into("<IIIIIIHHI", buf, sec_hdr + 8, 0x3000, 0x1000, 0x3000, 0x1000, 0, 0, 0, 0, 0x60000020)

        # Populate IMAGE_EXPORT_DIRECTORY at 0x1000
        n = len(exports)
        funcs_rva = 0x1040
        names_rva = funcs_rva + n * 4
        ords_rva = names_rva + n * 4
        str_cur = ords_rva + n * 2
        dll_bytes = dll_name.encode("ascii") + b"\x00"
        dll_name_rva = str_cur
        buf[str_cur : str_cur + len(dll_bytes)] = dll_bytes
        str_cur += len(dll_bytes)
        stub_rva = 0x2000
        struct.pack_into("<IIHHIIIIIII", buf, exp_rva, 0, 0, 0, 0, dll_name_rva, 1, n, n, funcs_rva, names_rva, ords_rva)
        for idx, ename in enumerate(exports):
            saddr = alloc_stub(dll_name, ename)
            tr_rva = stub_rva + idx * 16
            nt_info = _NT_SYSCALLS.get(ename) if dll_name.lower() == "ntdll.dll" else None
            if is_64 and nt_info:
                # Authentic Win10 x64 syscall prologue: mov r10, rcx; mov eax, SSN; syscall; ret
                ssn, _ = nt_info
                buf[tr_rva : tr_rva + 11] = b"\x4c\x8b\xd1\xb8" + struct.pack("<I", ssn) + b"\x0f\x05\xc3"
            elif (not is_64) and nt_info:
                # Authentic Win10 Wow64 x86 syscall prologue: mov eax, SSN; mov edx, gate; call edx; ret N
                ssn, pop_b = nt_info
                buf[tr_rva : tr_rva + 15] = (
                    b"\xb8"
                    + struct.pack("<I", ssn)
                    + b"\xba"
                    + struct.pack("<I", syscall_gate_addr)
                    + b"\xff\xd2\xc2"
                    + struct.pack("<H", pop_b)
                )
            elif is_64:
                buf[tr_rva : tr_rva + 12] = b"\x48\xb8" + struct.pack("<Q", saddr) + b"\xff\xe0"
            else:
                buf[tr_rva : tr_rva + 6] = b"\x68" + struct.pack("<I", saddr) + b"\xc3"
            struct.pack_into("<I", buf, funcs_rva + idx * 4, tr_rva)
            struct.pack_into("<I", buf, names_rva + idx * 4, str_cur)
            struct.pack_into("<H", buf, ords_rva + idx * 2, idx)
            eb = ename.encode("ascii") + b"\x00"
            buf[str_cur : str_cur + len(eb)] = eb
            str_cur += len(eb)
        mu.mem_map(base_addr, 0x4000)
        mu.mem_write(base_addr, bytes(buf))

    for _dname, _daddr in fake_mod_handles.items():
        _map_fake_pe_dll(_dname, _daddr, _FAKE_DLL_EXPORTS.get(_dname, ["Dummy"]))

    def pop_ret_and_args(n: int) -> Tuple[int, List[int]]:
        if is_64:
            sp = mu.reg_read(uc_x86.UC_X86_REG_RSP)
            ret = struct.unpack("<Q", mu.mem_read(sp, 8))[0]
            regs = [uc_x86.UC_X86_REG_RCX, uc_x86.UC_X86_REG_RDX, uc_x86.UC_X86_REG_R8, uc_x86.UC_X86_REG_R9]
            args = [mu.reg_read(r) for r in regs[: min(n, 4)]]
            for i in range(4, n):
                args.append(struct.unpack("<Q", mu.mem_read(sp + 8 + i * 8, 8))[0])
            mu.reg_write(uc_x86.UC_X86_REG_RSP, sp + 8)
            return ret, args
        sp = mu.reg_read(uc_x86.UC_X86_REG_ESP)
        ret = struct.unpack("<I", mu.mem_read(sp, 4))[0]
        args = [struct.unpack("<I", mu.mem_read(sp + 4 + i * 4, 4))[0] for i in range(n)]
        mu.reg_write(uc_x86.UC_X86_REG_ESP, sp + 4 + n * 4)
        return ret, args

    def set_ret(val: int, next_ip: int) -> None:
        if is_64:
            mu.reg_write(uc_x86.UC_X86_REG_RAX, val & 0xFFFFFFFFFFFFFFFF)
            mu.reg_write(uc_x86.UC_X86_REG_RIP, next_ip)
        else:
            mu.reg_write(uc_x86.UC_X86_REG_EAX, val & 0xFFFFFFFF)
            mu.reg_write(uc_x86.UC_X86_REG_EIP, next_ip)

    def handle_api(dll: str, sym: str) -> None:
        nonlocal heap_cursor, last_error, next_mod_handle, stop_reason, next_handle, mapped_cursor
        low = sym.lower()
        if len(api_trace) < 300:
            api_trace.append({"dll": dll, "api": sym, "insn": insns})

        if low in ("virtualalloc", "localalloc"):
            nargs = 4 if low == "virtualalloc" else 2
            ret, args = pop_ret_and_args(nargs)
            sz = max(PAGE, _align_up(args[1] if low == "virtualalloc" else args[1], PAGE))
            addr = heap_cursor
            if heap_cursor + sz > HEAP_BASE + HEAP_SIZE:
                set_ret(0, ret)
                return
            heap_cursor += sz
            set_ret(addr, ret)
        elif low in ("virtualfree", "localfree"):
            ret, _ = pop_ret_and_args(3 if low == "virtualfree" else 1)
            set_ret(1 if low == "virtualfree" else 0, ret)
        elif low == "virtualprotect":
            ret, args = pop_ret_and_args(4)
            if args[3]:
                try:
                    mu.mem_write(args[3], struct.pack("<I", 0x40))
                except Exception:
                    pass
            set_ret(1, ret)
        elif low == "virtualquery":
            ret, args = pop_ret_and_args(3)
            mbi_addr = args[1]
            qaddr = _align_down(args[0])
            if mbi_addr:
                if is_64:
                    mbi = struct.pack("<QQIIQQII", qaddr, ib, 0x40, 0, PAGE * 16, 0x1000, 0x40, 0x1000000)
                else:
                    mbi = struct.pack("<IIIIIII", qaddr, ib, 0x40, PAGE * 16, 0x1000, 0x40, 0x1000000)
                try:
                    mu.mem_write(mbi_addr, mbi)
                except Exception:
                    pass
            set_ret(len(mbi) if mbi_addr else 0, ret)
        elif low in ("getprocesswindowstation",):
            ret, _ = pop_ret_and_args(0)
            set_ret(0x100, ret)
        elif low in ("getuserobjectinformationw", "getuserobjectinformationa"):
            ret, args = pop_ret_and_args(5)
            n_index, buf, blen, needed = args[1], args[2], args[3], args[4]
            if n_index == 1:  # UOI_FLAGS -> USEROBJECTFLAGS { fInherit=0, fReserved=0, dwFlags=WSF_VISIBLE(1) }
                val = struct.pack("<III", 0, 0, 1)
            else:  # UOI_NAME / fallback -> "WinSta0"
                val = "WinSta0\x00".encode("utf-16-le" if low.endswith("w") else "ascii")
            api_trace[-1]["arg"] = f"nIndex={n_index}"
            if needed:
                try:
                    mu.mem_write(needed, struct.pack("<I", len(val)))
                except Exception:
                    pass
            if buf and blen >= len(val):
                try:
                    mu.mem_write(buf, val)
                except Exception:
                    pass
                set_ret(1, ret)
            else:
                set_ret(0, ret)
        elif low == "getprocessaffinitymask":
            ret, args = pop_ret_and_args(3)
            for p in (args[1], args[2]):
                if p:
                    try:
                        mu.mem_write(p, struct.pack(ptr_fmt, 1))
                    except Exception:
                        pass
            set_ret(1, ret)
        elif low in ("setprocessaffinitymask", "setthreadaffinitymask"):
            ret, _ = pop_ret_and_args(2)
            set_ret(1, ret)
        elif low == "wtssendmessagew":
            ret, args = pop_ret_and_args(10)
            title = _read_wstr(mu, args[3])
            msg = _read_wstr(mu, args[5])
            if title or msg:
                api_trace[-1]["arg"] = f"{title}: {msg}"[:160]
            set_ret(1, ret)
        elif low in ("messageboxa", "messageboxw"):
            ret, args = pop_ret_and_args(4)
            msg = _read_wstr(mu, args[1]) if low.endswith("w") else _read_cstr(mu, args[1])
            title = _read_wstr(mu, args[2]) if low.endswith("w") else _read_cstr(mu, args[2])
            if title or msg:
                api_trace[-1]["arg"] = f"{title}: {msg}"[:160]
            set_ret(1, ret)
        elif low in ("loadlibrarya", "loadlibraryw", "getmodulehandlea", "getmodulehandlew"):
            ret, args = pop_ret_and_args(1)
            name = (_read_wstr(mu, args[0]) if low.endswith("w") else _read_cstr(mu, args[0])) if args[0] else ""
            if name:
                api_trace[-1]["arg"] = name[:120]
            if not name:
                set_ret(ib, ret)
                return
            lname = name.lower()
            if not lname.endswith(".dll"):
                lname_dll = lname + ".dll"
                if lname_dll in fake_mod_handles:
                    lname = lname_dll
            if lname not in fake_mod_handles:
                fake_mod_handles[lname] = next_mod_handle
                _map_fake_pe_dll(lname, next_mod_handle, _FAKE_DLL_EXPORTS.get(lname, ["Dummy"]))
                next_mod_handle += 0x01000000
                resolved_apis.append({"dll": name, "api": "(module)"})
            set_ret(fake_mod_handles[lname], ret)
        elif low == "getprocaddress":
            ret, args = pop_ret_and_args(2)
            mod_name = next((k for k, v in fake_mod_handles.items() if v == args[0]), "dynamic.dll")
            api_name = _read_cstr(mu, args[1]) if args[1] > 0xFFFF else f"ord_{args[1]}"
            api_trace[-1]["arg"] = f"{mod_name}!{api_name}"
            resolved_apis.append({"dll": mod_name, "api": api_name})
            set_ret(alloc_stub(mod_name, api_name), ret)
        elif low in ("ntopenfile", "zwopenfile"):
            # (FileHandle*, DesiredAccess, ObjectAttributes*, IoStatusBlock*, ShareAccess, OpenOptions)
            ret, args = pop_ret_and_args(6)
            obj_name = ""
            if args[2]:
                try:
                    # OBJECT_ATTRIBUTES.ObjectName at +8 (x86) or +16 (x64)
                    uname_ptr = struct.unpack(ptr_fmt, mu.mem_read(args[2] + (16 if is_64 else 8), ptr_sz))[0]
                    if uname_ptr:
                        ulen = struct.unpack("<H", mu.mem_read(uname_ptr, 2))[0]
                        ubuf = struct.unpack(ptr_fmt, mu.mem_read(uname_ptr + (8 if is_64 else 4), ptr_sz))[0]
                        if ubuf and ulen:
                            obj_name = bytes(mu.mem_read(ubuf, min(ulen, 260))).decode("utf-16-le", errors="ignore")
                except Exception:
                    pass
            api_trace[-1]["arg"] = obj_name[:120]
            h = next_handle
            next_handle += 4
            file_handles[h] = obj_name or "target.exe"
            if args[0]:
                mu.mem_write(args[0], struct.pack(ptr_fmt, h))
            if args[3]:
                mu.mem_write(args[3], struct.pack("<II", 0, 1))
            set_ret(0, ret)
        elif low in ("ntcreatesection", "zwcreatesection"):
            # (SectionHandle*, DesiredAccess, ObjectAttributes*, MaximumSize*, PageProt, AllocAttrs, FileHandle)
            ret, args = pop_ret_and_args(7)
            fh = args[6]
            alloc_attrs = args[5]
            h = next_handle
            next_handle += 4
            section_handles[h] = (file_handles.get(fh, "target.exe"), alloc_attrs)
            if args[0]:
                mu.mem_write(args[0], struct.pack(ptr_fmt, h))
            api_trace[-1]["arg"] = f"fh={hex(fh)} attrs={hex(alloc_attrs)}"
            set_ret(0, ret)
        elif low in ("ntmapviewofsection", "zwmapviewofsection"):
            # (SectionHandle, ProcessHandle, *BaseAddress, ZeroBits, CommitSize, *SectionOffset, *ViewSize, InheritDisp, AllocType, Protect)
            ret, args = pop_ret_and_args(10)
            base_ptr, sz_ptr = args[2], args[6]
            sh_info = section_handles.get(args[0], ("target.exe", 0))
            is_sec_image = bool(sh_info[1] & 0x01000000)
            if is_sec_image:
                # Map full PE image layout so VMProtect sees exact section alignment
                view_sz = size_of_image
                view_bytes = bytearray(view_sz)
                view_bytes[:hdr_sz] = raw[:hdr_sz]
                for sec in pe.sections:
                    sdata = sec.get_data()
                    sva = int(sec.VirtualAddress or 0)
                    if sdata and sva + len(sdata) <= view_sz:
                        view_bytes[sva : sva + len(sdata)] = sdata
            else:
                view_sz = _align_up(len(raw), PAGE)
                view_bytes = bytearray(view_sz)
                view_bytes[: len(raw)] = raw
            vaddr = mapped_cursor
            if vaddr + view_sz > MAPPED_LIMIT:
                set_ret(0xC0000017, ret)
                return
            mu.mem_map(vaddr, view_sz)
            mu.mem_write(vaddr, bytes(view_bytes))
            mapped_views[vaddr] = view_sz
            mapped_cursor += _align_up(view_sz, 0x10000)
            if base_ptr:
                mu.mem_write(base_ptr, struct.pack(ptr_fmt, vaddr))
            if sz_ptr:
                mu.mem_write(sz_ptr, struct.pack(ptr_fmt, view_sz))
            api_trace[-1]["arg"] = f"base={hex(vaddr)} sz={hex(view_sz)} img={is_sec_image}"
            set_ret(0, ret)
        elif low in ("ntunmapviewofsection", "zwunmapviewofsection"):
            ret, args = pop_ret_and_args(2)
            set_ret(0, ret)
        elif low in ("ntqueryattributesfile", "zwqueryattributesfile", "ntqueryinformationfile", "zwqueryinformationfile"):
            ret, args = pop_ret_and_args(5 if "info" in low else 2)
            if "info" in low and args[2] and args[3] >= 16:
                # FILE_STANDARD_INFORMATION: AllocationSize, EndOfFile, NumberOfLinks, DeletePending, Directory
                mu.mem_write(args[2], struct.pack("<QQIBB", _align_up(len(raw), 0x200), len(raw), 1, 0, 0)[: min(args[3], 22)])
            set_ret(0, ret)
        elif low in ("ntreadfile", "zwreadfile"):
            ret, args = pop_ret_and_args(9)
            buf_addr, buf_len = args[5], args[6]
            off = 0
            if args[7]:
                try:
                    off = struct.unpack("<Q", mu.mem_read(args[7], 8))[0]
                except Exception:
                    off = 0
            chunk = raw[off : off + buf_len]
            if buf_addr and chunk:
                mu.mem_write(buf_addr, chunk)
            if args[4]:
                mu.mem_write(args[4], struct.pack("<II", 0, len(chunk)))
            set_ret(0, ret)
        elif low in ("ntflushinstructioncache", "zwflushinstructioncache", "ntdelayexecution", "zwdelayexecution"):
            ret, _ = pop_ret_and_args(3 if "flush" in low else 2)
            set_ret(0, ret)
        elif low in ("ntallocatevirtualmemory", "zwallocatevirtualmemory"):
            # (ProcessHandle, *BaseAddress, ZeroBits, *RegionSize, AllocationType, Protect)
            ret, args = pop_ret_and_args(6)
            base_ptr, sz_ptr = args[1], args[3]
            req_sz = struct.unpack(ptr_fmt, mu.mem_read(sz_ptr, ptr_sz))[0] if sz_ptr else PAGE
            sz = max(PAGE, _align_up(min(req_sz or PAGE, 16 * 1024 * 1024), PAGE))
            addr = heap_cursor
            if heap_cursor + sz > HEAP_BASE + HEAP_SIZE:
                set_ret(0xC0000017, ret)  # STATUS_NO_MEMORY
                return
            heap_cursor += sz
            if base_ptr:
                mu.mem_write(base_ptr, struct.pack(ptr_fmt, addr))
            if sz_ptr:
                mu.mem_write(sz_ptr, struct.pack(ptr_fmt, sz))
            api_trace[-1]["arg"] = f"addr={hex(addr)} sz={hex(sz)}"
            set_ret(0, ret)  # STATUS_SUCCESS
        elif low in ("ntprotectvirtualmemory", "zwprotectvirtualmemory"):
            # (ProcessHandle, *BaseAddress, *RegionSize, NewProtect, *OldProtect)
            ret, args = pop_ret_and_args(5)
            old_ptr = args[4]
            if old_ptr:
                try:
                    mu.mem_write(old_ptr, struct.pack("<I", 0x40))
                except Exception:
                    pass
            set_ret(0, ret)
        elif low in ("ntfreevirtualmemory", "zwfreevirtualmemory", "ntclose", "zwclose", "ntsetinformationthread", "zwsetinformationthread"):
            nargs = 1 if "close" in low else 4
            ret, _ = pop_ret_and_args(nargs)
            set_ret(0, ret)
        elif low in ("ntqueryvirtualmemory", "zwqueryvirtualmemory"):
            ret, args = pop_ret_and_args(6)
            mbi_addr = args[3]
            qaddr = _align_down(args[1])
            if mbi_addr:
                mbi = (
                    struct.pack("<QQIIQQII", qaddr, ib, 0x40, 0, PAGE * 16, 0x1000, 0x40, 0x1000000)
                    if is_64
                    else struct.pack("<IIIIIII", qaddr, ib, 0x40, PAGE * 16, 0x1000, 0x40, 0x1000000)
                )
                try:
                    mu.mem_write(mbi_addr, mbi)
                except Exception:
                    pass
            if args[5]:
                try:
                    mu.mem_write(args[5], struct.pack(ptr_fmt, len(mbi) if mbi_addr else 0))
                except Exception:
                    pass
            set_ret(0, ret)
        elif low in ("ntqueryinformationprocess", "zwqueryinformationprocess"):
            ret, args = pop_ret_and_args(5)
            info_cls, out_buf, out_len = args[1], args[2], args[3]
            if out_buf and out_len >= 4:
                try:
                    mu.mem_write(out_buf, b"\x00" * min(out_len, 64))
                except Exception:
                    pass
            # ProcessDebugPort (7) -> 0 (not debugged); ProcessDebugObjectHandle (30) -> STATUS_PORT_NOT_SET
            if info_cls == 30:
                set_ret(0xC0000353, ret)
            else:
                set_ret(0, ret)
        elif low in ("ntquerysysteminformation", "zwquerysysteminformation"):
            ret, args = pop_ret_and_args(4)
            if args[1] and args[2]:
                try:
                    mu.mem_write(args[1], b"\x00" * min(args[2], 64))
                except Exception:
                    pass
            set_ret(0, ret)
        elif low == "isdebuggerpresent":
            ret, _ = pop_ret_and_args(0)
            set_ret(0, ret)
        elif low == "getcurrentprocess":
            ret, _ = pop_ret_and_args(0)
            set_ret(0xFFFFFFFFFFFFFFFF if is_64 else 0xFFFFFFFF, ret)
        elif low == "getcurrentthread":
            ret, _ = pop_ret_and_args(0)
            set_ret(0xFFFFFFFFFFFFFFFE if is_64 else 0xFFFFFFFE, ret)
        elif low == "getcurrentprocessid":
            ret, _ = pop_ret_and_args(0)
            set_ret(4242, ret)
        elif low == "getcurrentthreadid":
            ret, _ = pop_ret_and_args(0)
            set_ret(4244, ret)
        elif low == "getprocessheap":
            ret, _ = pop_ret_and_args(0)
            set_ret(HEAP_BASE, ret)
        elif low in ("heapalloc",):
            ret, args = pop_ret_and_args(3)
            sz = max(PAGE, _align_up(args[2], PAGE))
            addr = heap_cursor
            if heap_cursor + sz > HEAP_BASE + HEAP_SIZE:
                set_ret(0, ret)
                return
            heap_cursor += sz
            set_ret(addr, ret)
        elif low in ("heapfree",):
            ret, _ = pop_ret_and_args(3)
            set_ret(1, ret)
        elif low in ("getsystemdirectoryw", "getsystemwindowsdirectoryw"):
            ret, args = pop_ret_and_args(2)
            p_str = "C:\\Windows\\System32\x00" if "systemdirectory" in low else "C:\\Windows\x00"
            enc = p_str.encode("utf-16-le")
            if args[0] and args[1] >= len(p_str):
                try:
                    mu.mem_write(args[0], enc)
                except Exception:
                    pass
            set_ret(len(p_str) - 1, ret)
        elif low == "isprocessorfeaturepresent":
            ret, _ = pop_ret_and_args(1)
            set_ret(0, ret)
        elif low in ("gettickcount",):
            ret, _ = pop_ret_and_args(0)
            set_ret(0x10000, ret)
        elif low in ("ntcreatefile", "zwcreatefile"):
            ret, args = pop_ret_and_args(11)
            h = next_handle
            next_handle += 4
            file_handles[h] = "target.exe"
            if args[0]:
                mu.mem_write(args[0], struct.pack(ptr_fmt, h))
            if args[3]:
                mu.mem_write(args[3], struct.pack("<II", 0, 1))
            set_ret(0, ret)
        elif low in ("getmodulefilenamew", "getmodulefilenamea"):
            ret, args = pop_ret_and_args(3)
            path_s = "C:\\sample\\target.exe\x00"
            enc = path_s.encode("utf-16-le" if low.endswith("w") else "ascii")
            if args[1] and args[2] >= len(path_s):
                try:
                    mu.mem_write(args[1], enc)
                except Exception:
                    pass
            set_ret(len(path_s) - 1, ret)
        elif low == "sleep":
            ret, _ = pop_ret_and_args(1)
            set_ret(0, ret)
        elif low == "getlasterror":
            ret, _ = pop_ret_and_args(0)
            set_ret(last_error, ret)
        elif low == "setlasterror":
            ret, args = pop_ret_and_args(1)
            last_error = args[0]
            set_ret(0, ret)
        elif low == "exitprocess":
            _, eargs = pop_ret_and_args(1)
            ecode = eargs[0] if eargs else 0
            api_trace[-1]["arg"] = hex(ecode)
            stop_reason = f"exit_process({hex(ecode)})"
            mu.emu_stop()
        elif low in ("freelibrary",):
            ret, _ = pop_ret_and_args(1)
            set_ret(1, ret)
        else:
            # Generic safe return for unhandled stubs so trace continues cleanly
            n_guess = 1 if low in ("internetopenurla", "internetopenurlw") else 2
            ret, args = pop_ret_and_args(n_guess)
            if "url" in low or "internet" in low or "connect" in low:
                s = _read_cstr(mu, args[1] if len(args) > 1 else args[0])
                if s:
                    api_trace[-1]["arg"] = s[:120]
            set_ret(0, ret)

    def hook_code(engine: Any, addr: int, size: int, _ud: Any) -> None:
        nonlocal insns, tick_counter, oep_found, stop_reason
        insns += 1
        if insns > max_insns:
            stop_reason = "max_insns"
            engine.emu_stop()
            return
        if (insns & 0x3FFF) == 0 and (time.monotonic() - t0) > timeout_sec:
            stop_reason = "timeout"
            engine.emu_stop()
            return
        if addr == syscall_gate_addr:
            # Wow64 gate invoked by `call edx` from our ntdll stub OR directly via syscall SSN
            ssn = mu.reg_read(uc_x86.UC_X86_REG_EAX)
            nt_name = _SSN_TO_NAME.get(ssn, f"NtUnknown_{hex(ssn)}")
            # Pop gate return address so stack matches normal stdcall frame of caller
            g_sp = mu.reg_read(uc_x86.UC_X86_REG_ESP)
            g_ret = struct.unpack("<I", mu.mem_read(g_sp, 4))[0]
            mu.reg_write(uc_x86.UC_X86_REG_ESP, g_sp + 4)
            # Note: handle_api will pop caller's ret + stdcall args from stub_trampoline;
            # adjust directly by pushing fake ret if returning through stub `ret N`.
            handle_api("ntdll.dll", nt_name)
            return
        if addr in stub_map:
            dll, sym = stub_map[addr]
            handle_api(dll, sym)
            return
        # Deterministic RDTSC spoofing for VMProtect timing anti-debug
        if size == 2:
            try:
                b = bytes(engine.mem_read(addr, 2))
                if b == b"\x0f\x31":  # rdtsc
                    tick_counter += 250
                    engine.reg_write(uc_x86.UC_X86_REG_EAX, tick_counter & 0xFFFFFFFF)
                    engine.reg_write(uc_x86.UC_X86_REG_EDX, (tick_counter >> 32) & 0xFFFFFFFF)
                    ip_reg = uc_x86.UC_X86_REG_RIP if is_64 else uc_x86.UC_X86_REG_EIP
                    engine.reg_write(ip_reg, addr + 2)
                    return
            except Exception:
                pass
        # OEP detection: jump from packer section into previously wiped .text
        if orig_wiped and written_pages:
            in_packer = any(lo <= addr < hi for lo, hi in packer_ranges)
            if not in_packer:
                for sname, (lo, hi) in orig_wiped.items():
                    if lo <= addr < hi and sname.lower() == ".text":
                        oep_found = addr
                        stop_reason = "oep_reached"
                        engine.emu_stop()
                        return

    def hook_mem_write(engine: Any, _access: int, addr: int, _size: int, _val: int, _ud: Any) -> None:
        if ib <= addr < ib + size_of_image:
            written_pages.add(_align_down(addr))

    def hook_mem_invalid(engine: Any, _access: int, addr: int, _size: int, _val: int, _ud: Any) -> bool:
        nonlocal stop_reason
        stop_reason = f"mem_fault@{hex(addr)}"
        return False

    mu.hook_add(uc.UC_HOOK_CODE, hook_code, begin=STUB_BASE, end=STUB_BASE + 0x00100000)
    # Hook execute strictly on wiped .text range so OEP is trapped with zero overhead on .vmp1
    def _hook_oep(engine: Any, addr: int, _size: int, _ud: Any) -> None:
        nonlocal oep_found, stop_reason
        if written_pages:
            oep_found = addr
            stop_reason = "oep_reached"
            engine.emu_stop()
    for _sn, (_lo, _hi) in orig_wiped.items():
        if _sn.lower() == ".text":
            mu.hook_add(uc.UC_HOOK_CODE, _hook_oep, begin=_lo, end=_hi)
    # Only hook writes on wiped code/data sections for ~100x faster C-speed Unicorn emulation
    if orig_wiped:
        w_lo = min(lo for lo, _ in orig_wiped.values())
        w_hi = max(hi for _, hi in orig_wiped.values())
        mu.hook_add(uc.UC_HOOK_MEM_WRITE, hook_mem_write, begin=w_lo, end=w_hi)
    else:
        mu.hook_add(uc.UC_HOOK_MEM_WRITE, hook_mem_write, begin=ib, end=ib + size_of_image)
    def hook_intr(_engine: Any, intno: int, _ud: Any) -> None:
        if intno == 0x2E:  # direct Windows NT int 0x2e syscall
            ssn = mu.reg_read(uc_x86.UC_X86_REG_EAX)
            nt_name = _SSN_TO_NAME.get(ssn, f"NtUnknown_{hex(ssn)}")
            handle_api("ntdll.dll", nt_name)

    mu.hook_add(uc.UC_HOOK_INTR, hook_intr)
    mu.hook_add(uc.UC_HOOK_MEM_INVALID, hook_mem_invalid)

    # Set up initial stack with sentinel return address -> ExitProcess stub
    exit_stub = alloc_stub("kernel32.dll", "ExitProcess")
    sp_init = STACK_BASE + STACK_SIZE - 0x1000
    mu.mem_write(sp_init, struct.pack(ptr_fmt, exit_stub))
    if is_64:
        mu.reg_write(uc_x86.UC_X86_REG_RSP, sp_init)
    else:
        mu.reg_write(uc_x86.UC_X86_REG_ESP, sp_init)

    try:
        mu.emu_start(ep_va, 0, timeout=timeout_sec * 1000000, count=max_insns)
    except Exception as exc:
        if not stop_reason:
            stop_reason = f"emu_exc:{type(exc).__name__}"

    # Inspect decrypted sections and allocated heap memory
    mem_chunks: List[bytes] = []
    regions_info: List[Dict[str, Any]] = []
    for sname, (lo, hi) in orig_wiped.items():
        data = bytes(mu.mem_read(lo, min(hi - lo, 4 * 1024 * 1024)))
        nonzero = sum(1 for b in data[:65536] if b != 0)
        if nonzero > 128:
            ent = _entropy(data[:65536])
            regions_info.append({"section": sname, "va": hex(lo), "size": hi - lo, "entropy_sample": ent})
            mem_chunks.append(data)

    if heap_cursor > HEAP_BASE + 0x1000:
        hsz = min(heap_cursor - (HEAP_BASE + 0x1000), 8 * 1024 * 1024)
        mem_chunks.append(bytes(mu.mem_read(HEAP_BASE + 0x1000, hsz)))

    rec_strs, rec_urls, rec_ips = _extract_iocs_from_bytes(mem_chunks)

    unpacked_path = ""
    if oep_found or regions_info:
        mem_img = bytes(mu.mem_read(ib, size_of_image))
        rebuilt = _build_reconstructed_pe(pe, mem_img, (oep_found - ib) if oep_found else ep_rva)
        out_pe = out_dir / "unpacked_dump.exe"
        out_pe.write_bytes(rebuilt)
        unpacked_path = str(out_pe)

    if oep_found:
        status = "unpacked_oep"
    elif regions_info or rec_urls or rec_ips:
        status = "partial_decrypted"
    elif resolved_apis or api_trace:
        status = "trace_only"
    elif stop_reason == "timeout":
        status = "timeout"
    else:
        status = "aborted_anti_emu"

    result.update({
        "status": status,
        "detail": stop_reason or "completed",
        "oep_va": hex(oep_found) if oep_found else "",
        "insns_executed": insns,
        "elapsed_sec": round(time.monotonic() - t0, 2),
        "resolved_apis": resolved_apis[:120],
        "api_trace": api_trace[:150],
        "recovered_strings": rec_strs[:80],
        "recovered_urls": rec_urls[:40],
        "recovered_ips": rec_ips[:30],
        "memory_regions_written": regions_info,
        "unpacked_pe_path": unpacked_path,
    })
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--max-insns", type=int, default=500_000_000)
    ap.add_argument("--timeout", type=int, default=45)
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    res = emulate_pe(Path(args.input), out_dir, max_insns=args.max_insns, timeout_sec=args.timeout)
    (out_dir / "result.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
