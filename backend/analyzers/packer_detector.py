"""Universal commercial packer, virtualizer, crypter & installer detector (zero hardcode, zero execution).

Identifies major protectors across PE, ELF, and .NET artifacts using:
1. Section names & virtual/raw size wipe ratios (e.g. .text/.rdata/.data SizeOfRawData == 0).
2. Dominant encrypted/compressed section ratio (>= 85% of raw file bytes at high entropy).
3. Known protector/bundler byte markers (VMProtect, Themida, Enigma, UPX, MPRESS, ASPack,
   Petite, Obsidium, ConfuserEx, PyInstaller, AutoIt, NSIS, InnoSetup).
4. Generic unsigned masquerading hint (T1036.005) when filename mimics known signed software.

Provides honest static-analysis blind-spot diagnostics and recommended dynamic workflows.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from backend.engine.artifact_models import ArtifactSectionInfo

_STANDARD_CODE_DATA_SECS = {".text", ".itext", ".rdata", ".data", ".code", ".rodata"}

_PROTECTOR_SECTION_RULES: List[Dict[str, Any]] = [
    {"tokens": (".vmp0", ".vmp1", ".vmp2", ".vmp"), "name": "VMProtect", "kind": "virtualizer"},
    {"tokens": (".themida", ".winlice", ".boot"), "name": "Themida / WinLicense", "kind": "virtualizer"},
    {"tokens": (".enigma1", ".enigma2", ".enigma"), "name": "Enigma Protector", "kind": "virtualizer"},
    {"tokens": (".obsidiu", "obsidium"), "name": "Obsidium", "kind": "virtualizer"},
    {"tokens": (".aspack", ".adata"), "name": "ASPack", "kind": "packer"},
    {"tokens": (".mpress1", ".mpress2", ".mpress"), "name": "MPRESS", "kind": "packer"},
    {"tokens": ("upx0", "upx1", "upx2"), "name": "UPX", "kind": "packer"},
    {"tokens": (".petite",), "name": "Petite", "kind": "packer"},
    {"tokens": (".nsp0", ".nsp1", ".nsp2"), "name": "NsPack", "kind": "packer"},
    {"tokens": (".pecompac", "pec2to", "pec2mo"), "name": "PECompact", "kind": "packer"},
    {"tokens": (".fsg",), "name": "FSG", "kind": "packer"},
    {"tokens": (".mew",), "name": "MEW", "kind": "packer"},
]

_BYTE_MARKER_RULES: List[Dict[str, Any]] = [
    {"marker": b"UPX!", "name": "UPX", "kind": "packer"},
    {"marker": b"ConfuserEx", "name": "ConfuserEx (.NET)", "kind": "virtualizer"},
    {"marker": b"DotNetReactor", "name": ".NET Reactor", "kind": "virtualizer"},
    {"marker": b"Agile.NET", "name": "Agile.NET", "kind": "virtualizer"},
    {"marker": b"MEI\x0c\x0b\x0a\x0b\x0e", "name": "PyInstaller", "kind": "bundle"},
    {"marker": b"AU3!EA06", "name": "AutoIt Compiled", "kind": "bundle"},
    {"marker": b"AU3!EA05", "name": "AutoIt Compiled", "kind": "bundle"},
    {"marker": b"NullsoftInst", "name": "NSIS Installer", "kind": "installer"},
    {"marker": b"Inno Setup Setup Data", "name": "Inno Setup Installer", "kind": "installer"},
    {"marker": b"Oreans", "name": "Themida / WinLicense", "kind": "virtualizer"},
]

_KNOWN_SIGNED_NAMES: List[tuple[re.Pattern[str], str]] = [
    (re.compile(r"easy[\s_-]*anti[\s_-]*cheat", re.I), "EasyAntiCheat / Epic Games"),
    (re.compile(r"battleye|beservice", re.I), "BattlEye Innovations"),
    (re.compile(r"vgc\.exe|vgk\.sys|vanguard", re.I), "Riot Games Vanguard"),
    (re.compile(r"^(svchost|lsass|csrss|winlogon|services|smss|explorer)\.exe$", re.I), "Microsoft Windows OS"),
    (re.compile(r"^(msmpeng|windefend|defender)", re.I), "Microsoft Defender"),
    (re.compile(r"^(chrome|googleupdate)\.exe$", re.I), "Google LLC"),
    (re.compile(r"^discord(\.exe|setup)", re.I), "Discord Inc."),
    (re.compile(r"^steam(\.exe|service)", re.I), "Valve Corp."),
    (re.compile(r"^onedrive(\.exe|setup)", re.I), "Microsoft OneDrive"),
    (re.compile(r"^ms-?teams|teams\.exe$", re.I), "Microsoft Teams"),
]


def _detect_masquerade_hint(filename: str, signature_info: Optional[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    if signature_info and signature_info.get("present"):
        return None
    base = (filename or "").rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    for pat, expected_vendor in _KNOWN_SIGNED_NAMES:
        if pat.search(base):
            return {
                "filename": base,
                "expected_vendor": expected_vendor,
                "mitre": "T1036.005",
                "reason": (
                    f"Nama file '{base}' menyerupai software resmi ({expected_vendor}), "
                    "tetapi tidak memiliki Authenticode signature."
                ),
            }
    return None


def detect_packer_and_blind_spots(
    raw: bytes,
    filename: str,
    sections: Optional[List[ArtifactSectionInfo]],
    overall_entropy: float,
    ecosystem: str,
    signature_info: Optional[Dict[str, Any]] = None,
    import_count: int = 0,
) -> Dict[str, Any]:
    """Classify packer/virtualizer/crypter markers and report honest static blind spots."""
    secs = sections or []
    total_size = max(1, len(raw))

    protector = ""
    kind = "none"
    confidence = "none"
    packer_sections: List[str] = []

    # 1. Section-name signatures
    for sec in secs:
        low_n = (sec.name or "").strip().lower()
        for rule in _PROTECTOR_SECTION_RULES:
            if any(tok in low_n for tok in rule["tokens"]):
                packer_sections.append(sec.name)
                if not protector:
                    protector = rule["name"]
                    kind = rule["kind"]
                    confidence = "high"

    # 2. Byte markers (head + tail scan for speed on large installers/bundles)
    if not protector and raw:
        probe = raw if len(raw) <= 2 * 1024 * 1024 else (raw[:1024 * 1024] + b"\x00" + raw[-1024 * 1024:])
        for rule in _BYTE_MARKER_RULES:
            if rule["marker"] in probe:
                protector = rule["name"]
                kind = rule["kind"]
                confidence = "high" if rule["kind"] in ("virtualizer", "packer") else "medium"
                break

    # 3. Structural code/data wipe heuristic (classic commercial packer/virtualizer signature)
    wiped_sections: List[str] = []
    for sec in secs:
        low_n = (sec.name or "").strip().lower()
        if low_n in _STANDARD_CODE_DATA_SECS and sec.size == 0 and sec.virtual_size >= 512:
            wiped_sections.append(sec.name)

    raw_text_wiped = bool(
        any(s.lower() in (".text", ".code") for s in wiped_sections)
        and len(wiped_sections) >= 2
    )

    dominant_section = ""
    dominant_ratio = 0.0
    dominant_entropy = 0.0
    if secs:
        biggest = max(secs, key=lambda s: int(s.size or 0))
        dominant_section = biggest.name
        dominant_ratio = round(int(biggest.size or 0) / total_size, 3)
        dominant_entropy = float(biggest.entropy or 0.0)

    # Generic fallback when no known protector name matched
    if not protector and raw_text_wiped and dominant_entropy >= 7.2 and dominant_ratio >= 0.70:
        protector = "Unknown Packer / Crypter"
        kind = "packer"
        confidence = "high"
    elif not protector and ecosystem in ("pe", "elf") and overall_entropy >= 7.5 and import_count <= 25 and dominant_ratio >= 0.85:
        protector = "High-Entropy Packed / Encrypted Binary"
        kind = "packer"
        confidence = "medium"

    detected = bool(protector)
    is_virtualizer = kind == "virtualizer"
    is_blind = bool(
        detected
        and kind in ("virtualizer", "packer")
        and (raw_text_wiped or (dominant_entropy >= 7.4 and dominant_ratio >= 0.75))
    )

    static_limit_reason = ""
    recommended_workflow: List[str] = []
    if is_blind:
        wiped_txt = ", ".join(wiped_sections) if wiped_sections else "original code/data"
        static_limit_reason = (
            f"Binary diproteksi {protector}: section {wiped_txt} bernilai 0 byte di disk "
            f"dan {dominant_ratio * 100:.1f}% isi file terenkripsi/tervirtualisasi di {dominant_section or 'payload'} "
            f"(entropy {dominant_entropy:.3f}). Analisis statis (string, YARA string, Ghidra/r2, kill-switch) "
            "tidak dapat membaca C2/IP/domain asli sebelum di-unpack saat runtime."
        )
        recommended_workflow = [
            "Jalankan sampel HANYA di Windows VM/sandbox terisolasi (tanpa akses LAN/internet produksi).",
            "Ambil memory dump setelah stub selesai decrypt (x64dbg + Scylla / pe-sieve / Process Hacker), lalu upload dump PE tersebut ke Witcher untuk analisis penuh.",
            "Rekam aktivitas runtime (Procmon CSV / Sysmon EVTX / PCAP / FakeNet-NG), lalu unggah ke bagian Dynamic Trace Comparison di tab IOC.",
            "Periksa apakah tersedia signature resmi atau reputasi hash eksternal (VirusTotal / triage sandbox) bila sampel menyerupai software vendor.",
        ]
    elif detected and kind in ("bundle", "installer"):
        static_limit_reason = (
            f"Artefak terdeteksi sebagai {protector} ({kind}). Payload internal mungkin terkompresi di overlay/resource."
        )
        recommended_workflow = [
            "Gunakan tombol 'Unpack + AI' atau ekstrak isi installer/bundle secara statis (7z / pyinstxtractor / innoextract).",
        ]

    masquerade_hint = _detect_masquerade_hint(filename, signature_info)

    return {
        "detected": detected,
        "protector": protector,
        "kind": kind,
        "confidence": confidence,
        "is_commercial_virtualizer": is_virtualizer,
        "is_static_blind_spot": is_blind,
        "raw_text_wiped": raw_text_wiped,
        "wiped_sections": wiped_sections,
        "dominant_section": dominant_section,
        "dominant_section_ratio": dominant_ratio,
        "dominant_entropy": dominant_entropy,
        "packer_sections": list(dict.fromkeys(packer_sections)),
        "static_limit_reason": static_limit_reason,
        "recommended_workflow": recommended_workflow,
        "masquerade_hint": masquerade_hint,
    }
