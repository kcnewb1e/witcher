"""Tier 1 zero-execution static virtualizer & VMProtect deep triage (pure Python + Capstone).

Performs safe structural and disassembly inspection without executing sample bytes:
1. Confirms VMENTER stub pattern at EntryPoint (push imm; call rel32 -> pushfd/pushfq).
2. Scans executable packer sections (.vmp*, .themida, .enigma*) for VMENTER stub density
   to distinguish packing-only vs heavily virtualized binaries.
3. Fingerprints anti-analysis & sandbox-evasion API profile (WinSta0, WTS, Affinity/RDTSC,
   VirtualQuery, dynamic resolver).
4. Checks whether EXPORT, IAT, or BASERELOC data directories are shifted into packer sections.
5. Generates a tailored Markdown Companion Capture Kit (x64dbg / Scylla / pe-sieve / Frida)
   anchored to the binary's exact ImageBase, EP_VA, section bounds, and observed APIs.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

import pefile

try:
    from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
except Exception:
    Cs = None  # type: ignore

# Classic VMProtect / commercial virtualizer stub API fingerprinting
_ANTI_ANALYSIS_RULES: List[Dict[str, Any]] = [
    {
        "id": "window_station_sandbox_check",
        "label": "Desktop / WindowStation Sandbox Check",
        "apis": {"getprocesswindowstation", "getuserobjectinformationw", "getuserobjectinformationa"},
        "mitre": "T1497.001",
        "note": "Memeriksa apakah proses berjalan di 'WinSta0' / 'Default' interaktif (anti-sandbox/Session 0).",
    },
    {
        "id": "wts_session_check",
        "label": "Terminal Services / RDP Session Check",
        "apis": {"wtssendmessagew", "wtssendmessagea", "wtsquerysessioninformationw", "wtsquerysessioninformationa"},
        "mitre": "T1497.001",
        "note": "Mendeteksi sesi RDP, headless VM, atau lingkungan analisis tanpa sesi desktop normal.",
    },
    {
        "id": "affinity_rdtsc_pinning",
        "label": "CPU Affinity Pinning (RDTSC Determinism)",
        "apis": {"getprocessaffinitymask", "setprocessaffinitymask", "setthreadaffinitymask"},
        "mitre": "T1497.003",
        "note": "Mengunci eksekusi ke satu core CPU agar pengecekan timing RDTSC konsisten mendeteksi debugger/VM.",
    },
    {
        "id": "memory_introspection",
        "label": "Memory Layout / Hook Introspection",
        "apis": {"virtualquery", "virtualqueryex", "ntqueryvirtualmemory", "zwqueryvirtualmemory"},
        "mitre": "T1622",
        "note": "Memindai status halaman memori (MEM_IMAGE/MEM_COMMIT/RWX) untuk mendeteksi debugger atau hook.",
    },
    {
        "id": "dynamic_api_resolver",
        "label": "Dynamic API Resolver (Hidden IAT)",
        "apis": {"loadlibrarya", "loadlibraryw", "getmodulehandlea", "getmodulehandlew", "getprocaddress"},
        "mitre": "T1027.007",
        "note": "Menyelesaikan API sistem (termasuk VirtualAlloc/VirtualProtect/network) secara dinamis saat runtime.",
    },
    {
        "id": "anti_debug_classic",
        "label": "Debugger Presence Checks",
        "apis": {"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess"},
        "mitre": "T1622",
        "note": "Pemeriksaan langsung keberadaan user-mode debugger.",
    },
]

# x86 VMENTER bytecode: push imm32 (68 xx xx xx xx) + call rel32 (e8 xx xx xx xx)
_VMENTER_X86_RE = re.compile(rb"\x68.{4}\xe8.{4}", re.DOTALL)
# x64 VMENTER bytecode: push imm32 (68 xx xx xx xx) + call rel32 OR jmp rel32
_PUSHFD_BYTES = (0x9C,)


def _safe_disasm(data: bytes, va: int, is_64: bool, max_insns: int = 10) -> List[Dict[str, str]]:
    if Cs is None or not data:
        return []
    md = Cs(CS_ARCH_X86, CS_MODE_64 if is_64 else CS_MODE_32)
    out: List[Dict[str, str]] = []
    for ins in md.disasm(data, va):
        out.append({"addr": hex(ins.address), "mnemonic": ins.mnemonic, "op_str": ins.op_str})
        if len(out) >= max_insns:
            break
    return out


def _find_sec_for_rva(pe: pefile.PE, rva: int) -> str:
    if rva <= 0:
        return ""
    for sec in pe.sections:
        start = int(sec.VirtualAddress or 0)
        span = max(int(sec.Misc_VirtualSize or 0), int(sec.SizeOfRawData or 0))
        if start <= rva < start + span:
            return sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
    return ""


def _build_capture_kit_md(
    filename: str,
    sha256: str,
    protector: str,
    arch: str,
    image_base: str,
    ep_va: str,
    ep_rva: str,
    ep_section: str,
    wiped_sections: List[str],
    vmenter_confirmed: bool,
    vmenter_count: int,
    anti_profile: List[Dict[str, Any]],
    shifted_dirs: List[Dict[str, str]],
) -> str:
    anti_lines = "\n".join(
        f"- **{a['label']}** (`{a['mitre']}`): {', '.join(a['matched_apis'])} - {a['note']}"
        for a in anti_profile
    ) or "- Tidak ada API anti-VM klasik yang terlihat di import stub statis."

    shift_lines = "\n".join(
        f"- `{sd['directory']}` RVA `{sd['rva']}` -> section `{sd['section']}`"
        for sd in shifted_dirs
    ) or "- Tidak ada data directory yang bergeser ke section packer."

    wiped_txt = ", ".join(f"`{s}`" for s in wiped_sections) if wiped_sections else "`(none)`"
    is_x64 = "64" in arch
    dbg_name = "x64dbg" if is_x64 else "x32dbg"
    bp_apis = ["VirtualProtect", "VirtualAlloc", "NtProtectVirtualMemory"]
    if any(a["id"] == "window_station_sandbox_check" for a in anti_profile):
        bp_apis.append("GetUserObjectInformationW")
    if any(a["id"] == "affinity_rdtsc_pinning" for a in anti_profile):
        bp_apis.append("SetProcessAffinityMask")

    frida_snippet = (
        "// Jalankan HANYA di Windows VM terisolasi (tanpa internet/LAN produksi)\n"
        "// frida -f sample.exe -l spoof_vmp.js --no-pause\n"
        "const mod = Process.getModuleByName('kernel32.dll');\n"
        "['SetProcessAffinityMask', 'SetThreadAffinityMask'].forEach(fn => {\n"
        "  const p = mod.findExportByName(fn);\n"
        "  if (p) Interceptor.replace(p, new NativeCallback(() => 1, 'int', ['pointer', 'size_t']));\n"
        "});\n"
        "const vp = mod.findExportByName('VirtualProtect');\n"
        "if (vp) Interceptor.attach(vp, {\n"
        "  onEnter(args) {\n"
        "    const prot = args[2].toInt32();\n"
        "    if (prot & 0x70) console.log('[VP-EXEC]', args[0], 'sz=' + args[1], 'prot=0x' + prot.toString(16));\n"
        "  }\n"
        "});\n"
    )

    return f"""# Witcher Companion Capture Kit: {filename}

> **PERINGATAN KEAMANAN**: Lakukan seluruh langkah dinamis **HANYA** di Windows VM/sandbox terisolasi (snapshot bersih, tanpa akses LAN/produksi, DNS/HTTP diarahkan ke FakeNet-NG/INetSim).

## 1. Profil Statis Terverifikasi
- **SHA-256**: `{sha256}`
- **Protector**: `{protector or 'Commercial Virtualizer / Packer'}`
- **Arsitektur**: `{arch}`
- **ImageBase (preferred)**: `{image_base}`
- **EntryPoint**: VA `{ep_va}` (RVA `{ep_rva}`, section `{ep_section or '?'}`)
- **Wiped Sections (0 B di disk)**: {wiped_txt}
- **VMENTER Stub Confirmed**: `{'YES' if vmenter_confirmed else 'NO'}` (estimasi kandidat di section packer: `{vmenter_count}`)

## 2. Profil Anti-Analysis / Sandbox Evasion
{anti_lines}

## 3. Data Directories yang Digeser ke Packer
{shift_lines}

## 4. Langkah Dumping Cepat ({dbg_name} + Scylla / pe-sieve)
1. Buka sampel di **`{dbg_name}`** dengan plugin **ScyllaHide** (profil `VMProtect` / `Obsidium`).
2. Pasang breakpoint pada: {', '.join(f'`{b}`' for b in bp_apis)}.
3. Pantau kapan `VirtualProtect`/`VirtualAlloc` selesai menulis kode ke region `.text` (entropi turun dari `~7.9` menjadi `~5.8-6.6`).
4. Pasang **Execute** hardware/memory breakpoint pada region `.text` untuk menangkap **OEP** (lompatan keluar dari `{ep_section or '.vmp1'}`).
5. Alternatif otomatis saat proses aktif di VM:
   ```cmd
   pe-sieve.exe /pid <PID> /imp 3 /dmode 2 /dir C:\\dumps
   ```
   atau gunakan **Scylla** (`IAT Autosearch` -> `Get Imports` -> `Dump` -> `Fix Dump`).
6. Rekam juga aktivitas runtime: **Procmon CSV** dan/atau **PCAP** selama 30-60 detik.

## 5. Contoh Hook Frida Ringan (Tracing Only)
```javascript
{frida_snippet}```

## 6. Kembalikan Hasil ke Witcher
1. Unggah file dump PE (`*_dump.exe`) ke **Witcher Artifact Flow** -> seluruh pipeline (`string_obf_hunter`, `shellcode_hunter`, `kill_switch_hunter`, `r2_import_xref`, Ghidra, YARA) akan berjalan otomatis pada kode asli yang sudah pulih.
2. Jika ada fungsi yang tetap di-virtualize (hanya muncul sebagai `VMENTER`), unggah CSV Procmon / Sysmon / PCAP ke tab **IOCs -> Dynamic Trace Comparison** pada case ini.
"""


def run_vmp_static_triage(
    raw: bytes,
    filename: str,
    sha256: str,
    imports: List[Any],
    packer_report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Perform safe Tier 1 VMProtect/virtualizer static triage on PE32/PE32+ bytes."""
    base_res: Dict[str, Any] = {
        "analyzed": False,
        "arch": "",
        "is_64": False,
        "image_base": "",
        "ep_rva": "",
        "ep_va": "",
        "ep_section": "",
        "ep_disasm": [],
        "vmenter_target_va": "",
        "vmenter_target_disasm": [],
        "vmenter_confirmed": False,
        "vmenter_stub_count_est": 0,
        "anti_analysis_profile": [],
        "shifted_directories": [],
        "vmp_gen_hint": "unknown",
        "capture_kit_md": "",
    }
    if not raw or len(raw) < 64 or raw[:2] != b"MZ":
        return base_res

    pe = None
    try:
        pe = pefile.PE(data=raw, fast_load=False)
        machine = int(pe.FILE_HEADER.Machine or 0)
        is_64 = machine == 0x8664
        arch = "x86_64 (64-bit)" if is_64 else ("x86 (32-bit)" if machine == 0x014C else hex(machine))
        ib = int(pe.OPTIONAL_HEADER.ImageBase or 0)
        ep_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint or 0)
        ep_va = ib + ep_rva
        ep_sec = _find_sec_for_rva(pe, ep_rva)

        ep_disasm: List[Dict[str, str]] = []
        vmenter_target_va = 0
        vmenter_target_disasm: List[Dict[str, str]] = []
        vmenter_confirmed = False

        try:
            ep_off = int(pe.get_offset_from_rva(ep_rva))
            ep_bytes = raw[ep_off : ep_off + 64]
            ep_disasm = _safe_disasm(ep_bytes, ep_va, is_64, max_insns=10)
            # Detect classic VMENTER: push imm32; call rel32 (or jmp rel32)
            if len(ep_disasm) >= 2 and ep_disasm[0]["mnemonic"] == "push" and ep_disasm[1]["mnemonic"] in ("call", "jmp"):
                if ep_bytes[0] == 0x68 and ep_bytes[5] in (0xE8, 0xE9) and len(ep_bytes) >= 10:
                    rel = int.from_bytes(ep_bytes[6:10], "little", signed=True)
                    tgt_rva = ep_rva + 10 + rel
                    vmenter_target_va = ib + tgt_rva
                    try:
                        t_off = int(pe.get_offset_from_rva(tgt_rva))
                        t_bytes = raw[t_off : t_off + 48]
                        vmenter_target_disasm = _safe_disasm(t_bytes, vmenter_target_va, is_64, max_insns=8)
                        if t_bytes and (
                            t_bytes[0] in _PUSHFD_BYTES
                            or any(ins["mnemonic"] in ("pushfd", "pushfq", "pushad") for ins in vmenter_target_disasm[:4])
                        ):
                            vmenter_confirmed = True
                    except Exception:
                        pass
        except Exception:
            pass

        # Estimate VMENTER call-site density in packer/executable sections
        vmenter_est = 0
        pk_sec_names = {s.lower() for s in ((packer_report or {}).get("packer_sections") or [])}
        for sec in pe.sections:
            sname = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace").lower()
            is_exec = bool(int(sec.Characteristics or 0) & 0x20000000)
            if is_exec and (sname in pk_sec_names or any(k in sname for k in (".vmp", ".themida", ".enigma"))):
                sdata = sec.get_data()
                # Cap scan at 4 MB per section
                scan = sdata[:4 * 1024 * 1024]
                hits = 0
                for m in _VMENTER_X86_RE.finditer(scan):
                    rel = int.from_bytes(m.group(0)[6:10], "little", signed=True)
                    # Reasonable intra-section relative target check to filter random encrypted bytes
                    dest = m.start() + 10 + rel
                    if 0 <= dest < len(scan) and scan[dest] in _PUSHFD_BYTES:
                        hits += 1
                    if hits >= 250:
                        break
                vmenter_est += hits

        # Anti-analysis API profile from stub imports
        imp_syms_by_low: Dict[str, str] = {}
        for imp in imports:
            sym = str(getattr(imp, "symbol", "") or "").strip()
            if sym and not sym.startswith("("):
                imp_syms_by_low[sym.lower()] = sym

        anti_profile: List[Dict[str, Any]] = []
        for rule in _ANTI_ANALYSIS_RULES:
            matched = [imp_syms_by_low[k] for k in sorted(rule["apis"]) if k in imp_syms_by_low]
            if matched:
                anti_profile.append({
                    "id": rule["id"],
                    "label": rule["label"],
                    "mitre": rule["mitre"],
                    "matched_apis": matched,
                    "note": rule["note"],
                })

        # Check shifted data directories (EXPORT/IMPORT/BASERELOC/IAT pointing into packer section)
        shifted_dirs: List[Dict[str, str]] = []
        for idx, dname in (
            (0, "EXPORT"),
            (1, "IMPORT"),
            (5, "BASERELOC"),
            (12, "IAT"),
        ):
            if idx < len(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
                dd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[idx]
                if dd.VirtualAddress and dd.Size:
                    sec_n = _find_sec_for_rva(pe, int(dd.VirtualAddress))
                    if sec_n and (sec_n.lower() in pk_sec_names or any(k in sec_n.lower() for k in (".vmp", ".themida", ".enigma"))):
                        shifted_dirs.append({
                            "directory": dname,
                            "rva": hex(int(dd.VirtualAddress)),
                            "size": hex(int(dd.Size)),
                            "section": sec_n,
                        })

        # VMP generation hint (honest heuristic)
        prot = str((packer_report or {}).get("protector") or "")
        has_win_sta = any(a["id"] == "window_station_sandbox_check" for a in anti_profile)
        has_wts = any(a["id"] == "wts_session_check" for a in anti_profile)
        has_aff = any(a["id"] == "affinity_rdtsc_pinning" for a in anti_profile)
        if "VMProtect" in prot:
            if vmenter_confirmed and (has_win_sta or has_wts or has_aff):
                vmp_gen_hint = f"VMProtect 3.x ({'x64' if is_64 else 'x86-32'}, packed + virtualized stub)"
            elif vmenter_confirmed:
                vmp_gen_hint = f"VMProtect 2.x/3.x ({'x64' if is_64 else 'x86-32'}, VMENTER confirmed)"
            else:
                vmp_gen_hint = f"VMProtect ({'x64' if is_64 else 'x86-32'}, section marker)"
        elif prot:
            vmp_gen_hint = f"{prot} ({'x64' if is_64 else 'x86-32'})"

        kit_md = _build_capture_kit_md(
            filename=filename,
            sha256=sha256,
            protector=prot,
            arch=arch,
            image_base=hex(ib),
            ep_va=hex(ep_va),
            ep_rva=hex(ep_rva),
            ep_section=ep_sec,
            wiped_sections=list((packer_report or {}).get("wiped_sections") or []),
            vmenter_confirmed=vmenter_confirmed,
            vmenter_count=vmenter_est,
            anti_profile=anti_profile,
            shifted_dirs=shifted_dirs,
        )

        return {
            "analyzed": True,
            "arch": arch,
            "is_64": is_64,
            "image_base": hex(ib),
            "ep_rva": hex(ep_rva),
            "ep_va": hex(ep_va),
            "ep_section": ep_sec,
            "ep_disasm": ep_disasm,
            "vmenter_target_va": hex(vmenter_target_va) if vmenter_target_va else "",
            "vmenter_target_disasm": vmenter_target_disasm,
            "vmenter_confirmed": vmenter_confirmed,
            "vmenter_stub_count_est": vmenter_est,
            "anti_analysis_profile": anti_profile,
            "shifted_directories": shifted_dirs,
            "vmp_gen_hint": vmp_gen_hint,
            "capture_kit_md": kit_md,
        }
    except Exception:
        return base_res
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass
