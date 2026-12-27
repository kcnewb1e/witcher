"""Pure-Python safe PE (.exe/.dll/.sys/.scr) static analyzer powered by pefile."""

from __future__ import annotations

import datetime as dt
import hashlib
import math
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

import pefile

from backend.engine.artifact_models import (
    ArtifactCapability,
    ArtifactExportItem,
    ArtifactImportItem,
    ArtifactSectionInfo,
)

# API symbol -> (category, capability description, MITRE ATT&CK)
_PE_API_RULES: Dict[str, Tuple[str, str, str]] = {
    "VirtualAlloc": ("injection", "Allocate RWX/executable memory (VirtualAlloc)", "T1055"),
    "VirtualAllocEx": ("injection", "Remote process memory allocation (VirtualAllocEx)", "T1055"),
    "VirtualProtect": ("evasion", "Change memory page protection (VirtualProtect)", "T1055"),
    "WriteProcessMemory": ("injection", "Write payload into remote process", "T1055"),
    "CreateRemoteThread": ("injection", "Spawn thread in remote process", "T1055"),
    "QueueUserAPC": ("injection", "APC queue code injection", "T1055.004"),
    "NtCreateThreadEx": ("injection", "Direct NT thread creation in target process", "T1055"),
    "NtUnmapViewOfSection": ("injection", "Process hollowing (unmap section)", "T1055.012"),
    "LoadLibraryA": ("execution", "Dynamic DLL loading", "T1129"),
    "LoadLibraryW": ("execution", "Dynamic DLL loading (Unicode)", "T1129"),
    "GetProcAddress": ("evasion", "Dynamic API resolution (stealth imports)", "T1027.007"),
    "CreateProcessA": ("execution", "Spawn child process (CreateProcessA)", "T1106"),
    "CreateProcessW": ("execution", "Spawn child process (CreateProcessW)", "T1106"),
    "WinExec": ("execution", "Execute shell command (WinExec)", "T1106"),
    "ShellExecuteA": ("execution", "Shell execute file/URL", "T1059"),
    "ShellExecuteW": ("execution", "Shell execute file/URL (Unicode)", "T1059"),
    "InternetOpenA": ("network", "Initialize WinInet HTTP session", "T1071.001"),
    "InternetOpenW": ("network", "Initialize WinInet HTTP session", "T1071.001"),
    "InternetOpenUrlA": ("network", "Fetch remote URL over HTTP/S", "T1105"),
    "InternetConnectA": ("network", "Connect to remote HTTP/FTP host", "T1071.001"),
    "HttpSendRequestA": ("network", "Send outbound HTTP request (C2/exfil)", "T1071.001"),
    "WinHttpOpen": ("network", "Initialize WinHTTP client", "T1071.001"),
    "WinHttpSendRequest": ("network", "Send WinHTTP outbound request", "T1071.001"),
    "URLDownloadToFileA": ("network", "Download remote payload to disk", "T1105"),
    "URLDownloadToFileW": ("network", "Download remote payload to disk", "T1105"),
    "WSAStartup": ("network", "Initialize Windows sockets", "T1041"),
    "connect": ("network", "Outbound TCP/UDP socket connect", "T1041"),
    "send": ("network", "Send raw socket data", "T1041"),
    "recv": ("network", "Receive socket data (C2 commands)", "T1095"),
    "RegSetValueExA": ("persistence", "Modify Windows Registry value", "T1547.001"),
    "RegSetValueExW": ("persistence", "Modify Windows Registry value", "T1547.001"),
    "RegCreateKeyExA": ("persistence", "Create Registry key (persistence/config)", "T1547.001"),
    "RegCreateKeyExW": ("persistence", "Create Registry key (persistence/config)", "T1547.001"),
    "CreateServiceA": ("persistence", "Install Windows service", "T1543.003"),
    "CreateServiceW": ("persistence", "Install Windows service", "T1543.003"),
    "StartServiceA": ("persistence", "Start Windows service", "T1543.003"),
    "IsDebuggerPresent": ("evasion", "Anti-debug check (IsDebuggerPresent)", "T1622"),
    "CheckRemoteDebuggerPresent": ("evasion", "Remote debugger detection", "T1622"),
    "NtQueryInformationProcess": ("evasion", "Process/anti-debug introspection", "T1622"),
    "CryptEncrypt": ("crypto", "Windows CryptoAPI encryption (ransom/C2)", "T1486"),
    "CryptDecrypt": ("crypto", "Windows CryptoAPI decryption (config/stage2)", "T1140"),
    "BCryptEncrypt": ("crypto", "CNG encryption (BCrypt)", "T1486"),
    "SetWindowsHookExA": ("collection", "Install keyboard/message hook (keylogger)", "T1056.001"),
    "GetAsyncKeyState": ("collection", "Keystroke state polling (keylogger)", "T1056.001"),
    "BitBlt": ("collection", "Screen capture (BitBlt)", "T1113"),
    "CreateFileW": ("file", "Create/open local file", "T1005"),
    "WriteFile": ("file", "Write bytes to file/pipe", "T1105"),
    "DeleteFileW": ("evasion", "Delete file (self-delete/cleanup)", "T1070.004"),
}

_MACHINE_NAMES = {
    0x014C: "x86 (32-bit)",
    0x8664: "x86_64 (64-bit)",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
}

_SUBSYSTEM_NAMES = {
    1: "Native / Driver",
    2: "Windows GUI",
    3: "Windows Console (CUI)",
    9: "Windows CE GUI",
}


def _der_read_tlv(buf: bytes, off: int) -> Tuple[int, int, int]:
    """Read one DER TLV at offset; return (tag, content_start, content_end). Raises ValueError on malformed."""
    if off + 2 > len(buf):
        raise ValueError("DER truncated")
    tag = buf[off]
    lbyte = buf[off + 1]
    hdr = 2
    if lbyte & 0x80:
        nlen = lbyte & 0x7F
        if nlen == 0 or nlen > 4 or off + 2 + nlen > len(buf):
            raise ValueError("DER bad length")
        length = int.from_bytes(buf[off + 2 : off + 2 + nlen], "big")
        hdr = 2 + nlen
    else:
        length = lbyte
    cstart = off + hdr
    cend = cstart + length
    if cend > len(buf):
        raise ValueError("DER content overflow")
    return tag, cstart, cend


def _extract_spc_indirect_digest(pkcs7_blob: bytes) -> Tuple[Optional[str], Optional[bytes]]:
    """Walk PKCS#7 SignedData DER to find encapContentInfo eContent (SpcIndirectDataContent)
    and extract the messageDigest OCTET STRING + digest algorithm OID.

    Returns (hash_algo_name, digest_bytes) or (None, None).
    Works for both SHA-1 (OID 1.3.14.3.2.26) and SHA-256 (OID 2.16.840.1.101.3.4.2.1).
    """
    try:
        # ContentInfo ::= SEQUENCE { contentType OID, [0] EXPLICIT SignedData }
        tag, cs, ce = _der_read_tlv(pkcs7_blob, 0)
        if tag != 0x30:
            return None, None
        # Inside ContentInfo: OID (contentType), then [0] EXPLICIT SignedData
        pos = cs
        tag_oid, os_, oe = _der_read_tlv(pkcs7_blob, pos)
        pos = oe
        tag0, s0, e0 = _der_read_tlv(pkcs7_blob, pos)
        if tag0 != 0xA0:
            return None, None
        # Inside [0]: SignedData SEQUENCE
        tag_sd, sds, sde = _der_read_tlv(pkcs7_blob, s0)
        if tag_sd != 0x30:
            return None, None
        # SignedData ::= SEQUENCE { version INT, digestAlgorithms SET, encapContentInfo SEQUENCE, ... }
        pos = sds
        _, _, oe = _der_read_tlv(pkcs7_blob, pos); pos = oe  # version
        _, _, oe = _der_read_tlv(pkcs7_blob, pos); pos = oe  # digestAlgorithms
        tag_ec, ecs, ece = _der_read_tlv(pkcs7_blob, pos)
        if tag_ec != 0x30:
            return None, None
        # encapContentInfo ::= SEQUENCE { eContentType OID, [0] EXPLICIT OCTET STRING }
        p2 = ecs
        _, _, oe = _der_read_tlv(pkcs7_blob, p2); p2 = oe  # eContentType OID
        tag_e0, e0s, e0e = _der_read_tlv(pkcs7_blob, p2)
        if tag_e0 != 0xA0:
            return None, None
        # Inside [0]: OCTET STRING wrapping SpcIndirectDataContent DER
        tag_oct, octs, octe = _der_read_tlv(pkcs7_blob, e0s)
        if tag_oct != 0x04:
            return None, None
        spc_der = pkcs7_blob[octs:octe]
        # SpcIndirectDataContent ::= SEQUENCE { data SEQUENCE, messageDigest DigestInfo }
        tag_spc, spcs, spce = _der_read_tlv(spc_der, 0)
        if tag_spc != 0x30:
            return None, None
        p3 = spcs
        # data (SpcAttributeTypeAndOptionalValue) SEQUENCE
        _, _, oe = _der_read_tlv(spc_der, p3); p3 = oe
        # messageDigest DigestInfo ::= SEQUENCE { digestAlgorithm SEQUENCE, digest OCTET STRING }
        tag_di, dis, die = _der_read_tlv(spc_der, p3)
        if tag_di != 0x30:
            return None, None
        # DigestInfo content starts at `dis`: digestAlgorithm SEQUENCE then digest OCTET STRING
        p4 = dis
        tag_alg, algs, alge = _der_read_tlv(spc_der, p4)
        p4 = alge
        # `algs` is the content-start of the digestAlgorithm SEQUENCE (OID TLV starts here)
        tag_aoid, aos, aoe = _der_read_tlv(spc_der, algs)
        if tag_aoid != 0x06:
            return None, None
        oid_bytes = spc_der[aos:aoe]
        algo_name = "sha1" if oid_bytes == bytes([0x2b, 0x0e, 0x03, 0x02, 0x1a]) else ("sha256" if oid_bytes == bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]) else None)
        if not algo_name:
            return None, None
        # Digest OCTET STRING follows the digestAlgorithm SEQUENCE inside DigestInfo
        tag_dig, dgs, dge = _der_read_tlv(spc_der, p4)
        if tag_dig != 0x04:
            return None, None
        return algo_name, spc_der[dgs:dge]
    except Exception:
        return None, None


def _authenticode_pe_digest(raw: bytes, pe: Any, sec_offset: int, sec_size: int, algo: str) -> Optional[bytes]:
    """Compute PE Authenticode digest per spec: exclude CheckSum (4B), Certificate Table dir entry (8B),
    and the WIN_CERTIFICATE table itself."""
    try:
        oh = pe.OPTIONAL_HEADER
        opt_off = int(oh.get_file_offset())
        checksum_off = opt_off + 64
        cert_dir_off = int(oh.DATA_DIRECTORY[4].get_file_offset())
        cert_start = sec_offset
        cert_end = min(len(raw), sec_offset + sec_size)
        h = hashlib.sha256() if algo == "sha256" else hashlib.sha1()
        cursor = 0
        for a, b in sorted([
            (0, checksum_off),
            (checksum_off + 4, cert_dir_off),
            (cert_dir_off + 8, cert_start),
            (cert_end, len(raw)),
        ]):
            if b > a and a >= cursor:
                h.update(raw[a:b])
                cursor = b
        return h.digest()
    except Exception:
        return None


def _cms_signature_verified(pkcs7_blob: bytes, cert_pem: bytes, openssl_bin: str) -> Tuple[bool, str]:
    """Verify PKCS#7 SignedData signature cryptographically (no trust chain check) using openssl cms."""
    # LibreSSL's pkcs7 lacks -verify; openssl cms -verify works with -noverify and signer cert.
    # Use S/MIME format: openssl smime -verify -inform DER -noverify -certfile <signer.pem> -content <blob>
    # but Authenticode SignedData has no MIME headers; use `openssl cms -verify -inform DER -binary`.
    try:
        with tempfile.TemporaryDirectory(prefix="w-authsig-") as td:
            cert_path = os.path.join(td, "signer.pem")
            blob_path = os.path.join(td, "sig.der")
            with open(cert_path, "wb") as f:
                f.write(cert_pem)
            with open(blob_path, "wb") as f:
                f.write(pkcs7_blob)
            # OpenSSL 3.x supports cms -verify -nointern -noverify -certfile <pem> -inform DER -in <der> -out /dev/null
            # LibreSSL cms supports the same flags for S/MIME; Authenticode PKCS#7 is detached-less (encap content inside).
            proc = subprocess.run(
                [openssl_bin, "cms", "-verify", "-inform", "DER", "-in", blob_path, "-nointern", "-noverify",
                 "-certfile", cert_path, "-out", os.devnull],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=6,
                check=False,
            )
            out = (proc.stdout + proc.stderr).decode("utf-8", errors="replace")
            if proc.returncode == 0 and "Verification successful" in out:
                return True, "CMS signature verified"
            # OpenSSL 3.x alternative: pkcs7 -verify
            proc2 = subprocess.run(
                [openssl_bin, "pkcs7", "-inform", "DER", "-in", blob_path, "-verify", "-nointern", "-noverify",
                 "-certfile", cert_path, "-out", os.devnull],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=6,
                check=False,
            )
            out2 = (proc2.stdout + proc2.stderr).decode("utf-8", errors="replace")
            if proc2.returncode == 0 and "Verification successful" in out2:
                return True, "PKCS7 signature verified"
            return False, (out.strip().splitlines()[-1] if out.strip() else "CMS verification failed")[:140]
    except Exception as exc:
        return False, f"CMS verification error: {type(exc).__name__}"


def _inspect_authenticode(raw: bytes, sec_offset: int, sec_size: int) -> Dict[str, Any]:
    """Read-only inspection + cryptographic verification of PE Authenticode WIN_CERTIFICATE PKCS#7 blob."""
    info: Dict[str, Any] = {
        "present": True,
        "signer_cn": "",
        "issuer_cn": "",
        "subject": "",
        "not_before": "",
        "not_after": "",
        "digest_algo": "",
        "digest_verified": False,
        "signature_verified": False,
        "status": "present_unverified",
        "verified_note": "Certificate table present (PKCS#7 parse failed or openssl missing)",
    }
    if sec_offset <= 0 or sec_size < 16 or sec_offset + sec_size > len(raw):
        info["status"] = "invalid_table"
        info["verified_note"] = "SECURITY directory present but table bounds invalid"
        return info
    # WIN_CERTIFICATE: dwLength(4), wRevision(2), wCertificateType(2), bCertificate[...]
    pkcs7_blob = raw[sec_offset + 8 : sec_offset + sec_size]
    openssl_bin = shutil.which("openssl")
    if not openssl_bin or len(pkcs7_blob) < 32:
        info["status"] = "openssl_unavailable"
        info["verified_note"] = "openssl not available for Authenticode verification"
        return info
    try:
        # 1. Extract signer certificate PEM + human details (LibreSSL-compatible: no -verify on pkcs7)
        proc = subprocess.run(
            [openssl_bin, "pkcs7", "-inform", "DER", "-print_certs", "-noout"],
            input=pkcs7_blob,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
        )
        cert_pem = proc.stdout
        cert_txt = cert_pem.decode("utf-8", errors="replace")
        # Some builds need -text to emit subject; parse both streams
        proc_txt = subprocess.run(
            [openssl_bin, "pkcs7", "-inform", "DER", "-print_certs", "-text", "-noout"],
            input=pkcs7_blob,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
        )
        out = proc_txt.stdout.decode("utf-8", errors="replace") or cert_txt
        if out.strip():
            tm = re.search(r"subject\s*=\s*(.+)", out)
            if tm:
                subj = tm.group(1).strip()
                info["subject"] = subj[:180]
                cn_m = re.search(r"CN\s*=\s*([^,/\n]+)", subj)
                if cn_m:
                    info["signer_cn"] = cn_m.group(1).strip()[:100]
            im = re.search(r"issuer\s*=\s*(.+)", out)
            if im:
                cn_iss = re.search(r"CN\s*=\s*([^,/\n]+)", im.group(1))
                if cn_iss:
                    info["issuer_cn"] = cn_iss.group(1).strip()[:100]
            nb_m = re.search(r"Not Before\s*:\s*(.+)", out)
            na_m = re.search(r"Not After\s*:\s*(.+)", out)
            if nb_m:
                info["not_before"] = nb_m.group(1).strip()[:64]
            if na_m:
                info["not_after"] = na_m.group(1).strip()[:64]
        else:
            # CMS fallback for LibreSSL when pkcs7 -print_certs fails on Authenticode SignedData
            cms_proc = subprocess.run(
                [openssl_bin, "cms", "-cmsout", "-inform", "DER", "-print"],
                input=pkcs7_blob,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
                check=False,
            )
            cms_txt = (cms_proc.stdout + cms_proc.stderr).decode("utf-8", errors="replace")
            cm = re.search(r"commonName\s*=\s*([^,\n]+)", cms_txt)
            if cm:
                info["signer_cn"] = cm.group(1).strip()[:100]

        # 2. Cryptographic signature verification
        sig_ok, sig_note = _cms_signature_verified(pkcs7_blob, cert_pem if b"BEGIN CERTIFICATE" in cert_pem else b"", openssl_bin) if b"BEGIN CERTIFICATE" in cert_pem else (False, "no signer cert in PKCS#7")
        info["signature_verified"] = bool(sig_ok)

        # 3. Extract embedded SpcIndirectData digest + algorithm from PKCS#7 DER
        algo, embedded_digest = _extract_spc_indirect_digest(pkcs7_blob)
        info["digest_algo"] = algo or ""

        # 4. Compute PE Authenticode digest and compare
        digest_ok = False
        if algo and embedded_digest:
            try:
                pe_obj = pefile.PE(data=raw, fast_load=True)
                computed = _authenticode_pe_digest(raw, pe_obj, sec_offset, sec_size, algo)
                pe_obj.close()
                digest_ok = computed is not None and computed == embedded_digest
            except Exception:
                digest_ok = False
        info["digest_verified"] = bool(digest_ok)

        if sig_ok and digest_ok:
            info["status"] = "signature_valid"
            info["verified_note"] = f"Authenticode signature and PE {algo} digest cryptographically verified (trust chain not checked offline)"
        elif sig_ok and not digest_ok:
            info["status"] = "digest_mismatch"
            info["verified_note"] = "Authenticode PKCS#7 signature valid but PE digest mismatch (file modified after signing)"
        elif not sig_ok and digest_ok:
            info["status"] = "signature_invalid"
            info["verified_note"] = "PE digest matched embedded digest but PKCS#7 signature verification failed"
        else:
            info["status"] = "signature_invalid"
            info["verified_note"] = f"Authenticode verification failed: {sig_note}"
            if info["signer_cn"]:
                info["verified_note"] = f"Signed by {info['signer_cn']} (UNVERIFIED: {sig_note})"
    except Exception as exc:
        info["status"] = "verification_error"
        info["verified_note"] = f"Authenticode verification error: {type(exc).__name__}"
    return info


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def analyze_pe_bytes(raw: bytes) -> Optional[Dict[str, Any]]:
    """Safely parse PE headers, sections, imports, exports, overlay, and packer hints."""
    if len(raw) < 64 or raw[:2] != b"MZ":
        return None
    pe = None
    try:
        pe = pefile.PE(data=raw, fast_load=False)
        machine = _MACHINE_NAMES.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
        is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        is_sys = pe.OPTIONAL_HEADER.Subsystem == 1
        kind_tag = "DLL (Dynamic Library)" if is_dll else ("SYS (Kernel Driver)" if is_sys else "EXE (Executable)")
        subsystem = _SUBSYSTEM_NAMES.get(pe.OPTIONAL_HEADER.Subsystem, str(pe.OPTIONAL_HEADER.Subsystem))
        ts_val = int(pe.FILE_HEADER.TimeDateStamp or 0)
        compile_ts = ""
        if 946684800 <= ts_val <= 2208988800:
            compile_ts = dt.datetime.fromtimestamp(ts_val, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        entry_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint or 0)
        image_base = int(pe.OPTIONAL_HEADER.ImageBase or 0)
        imphash = ""
        try:
            imphash = pe.get_imphash() or ""
        except Exception:
            pass

        sections: List[ArtifactSectionInfo] = []
        packer_hints: List[str] = []
        for sec in pe.sections[:32]:
            sname = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace") or "unnamed"
            full_sdata = sec.get_data()
            if len(full_sdata) <= 1024 * 1024:
                sample_sdata = full_sdata
            else:
                win = 256 * 1024
                mid = len(full_sdata) // 2
                sample_sdata = (
                    full_sdata[:win]
                    + full_sdata[max(0, mid - win // 2) : mid + win // 2]
                    + full_sdata[-win:]
                )
            sent = _entropy(sample_sdata)
            sdata = sample_sdata
            chars = int(sec.Characteristics or 0)
            is_exec = bool(chars & 0x20000000)
            is_write = bool(chars & 0x80000000)
            flags: List[str] = []
            if chars & 0x40000000:
                flags.append("R")
            if is_write:
                flags.append("W")
            if is_exec:
                flags.append("X")
            notes: List[str] = []
            susp = False
            if is_exec and is_write:
                notes.append("RWX section")
                susp = True
            if sent >= 7.1 and len(sdata) >= 256:
                notes.append("high entropy (packed/encrypted)")
                susp = True
            low_n = sname.lower()
            for pk in ("upx", ".vmp", "themida", ".aspack", ".mpress", ".petite"):
                if pk in low_n:
                    packer_hints.append(pk.upper().lstrip("."))
                    notes.append(f"packer marker ({sname})")
                    susp = True
            sections.append(
                ArtifactSectionInfo(
                    name=sname,
                    offset=int(sec.PointerToRawData or 0),
                    size=int(sec.SizeOfRawData or 0),
                    virtual_size=int(sec.Misc_VirtualSize or 0),
                    entropy=sent,
                    flags=flags,
                    executable=is_exec,
                    writable=is_write,
                    suspicious=susp,
                    note="; ".join(notes),
                )
            )

        imports: List[ArtifactImportItem] = []
        capabilities: List[ArtifactCapability] = []
        seen_caps = set()
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT[:40]:
                dll_name = (entry.dll or b"").decode("ascii", errors="replace")
                for imp in entry.imports[:150]:
                    sym = (imp.name or b"").decode("ascii", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                    rule = _PE_API_RULES.get(sym)
                    cat = rule[0] if rule else "general"
                    cap_desc = rule[1] if rule else ""
                    mitre = rule[2] if rule else ""
                    imports.append(ArtifactImportItem(library=dll_name, symbol=sym, category=cat, capability=cap_desc, mitre=mitre))
                    if rule and sym not in seen_caps:
                        seen_caps.add(sym)
                        capabilities.append(
                            ArtifactCapability(
                                indicator=f"{dll_name}!{sym}",
                                capability=cap_desc,
                                mitre=mitre,
                                category=cat,
                                source_ref=f"import:{dll_name}!{sym}",
                            )
                        )

        exports: List[ArtifactExportItem] = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:80]:
                ename = (exp.name or b"").decode("ascii", errors="replace") if exp.name else f"ord_{exp.ordinal}"
                addr = hex(image_base + int(exp.address or 0))
                note = "DLL sideload / proxy target" if is_dll and ename.lower() in ("dllmain", "dllregisterserver", "dllgetclassobject") else ""
                exports.append(ArtifactExportItem(name=ename, offset=addr, kind="export", note=note))

        resources: List[Dict[str, Any]] = []
        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            def _walk_res(res_dir: Any, path_parts: List[str]) -> None:
                if len(resources) >= 40:
                    return
                for entry in res_dir.entries[:32]:
                    part = str(entry.name) if entry.name is not None else str(entry.id)
                    if hasattr(entry, "directory") and entry.directory:
                        _walk_res(entry.directory, path_parts + [part])
                    elif hasattr(entry, "data") and entry.data and hasattr(entry.data, "struct"):
                        rva = int(entry.data.struct.OffsetToData or 0)
                        rsz = int(entry.data.struct.Size or 0)
                        try:
                            roff = int(pe.get_offset_from_rva(rva))
                            rdata = pe.get_data(rva, min(rsz, 512 * 1024))
                            rent = _entropy(rdata)
                        except Exception:
                            roff, rent = 0, 0.0
                        resources.append({
                            "name": "/".join(path_parts + [part]),
                            "offset": roff,
                            "offset_hex": hex(roff),
                            "rva": hex(rva),
                            "size": rsz,
                            "entropy": rent,
                            "suspicious": bool(rsz >= 256 and rent >= 6.9),
                        })
            _walk_res(pe.DIRECTORY_ENTRY_RESOURCE, [])

        imported_sym_set = {imp.symbol for imp in imports}
        real_injection_combo = bool(
            imported_sym_set.intersection({"WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "NtUnmapViewOfSection", "QueueUserAPC"})
        )
        is_mingw_crt = (
            any(imp.library.lower() == "msvcrt.dll" for imp in imports)
            and (b"__mingw" in raw[:512 * 1024].lower() or b"libgcc" in raw[:512 * 1024].lower() or b"mingw" in raw[:512 * 1024].lower() or b"tukaani" in raw.lower())
        )
        # Downgrade benign CRT/MinGW boilerplate (GetProcAddress/VirtualProtect alone without injection combo)
        if is_mingw_crt and not real_injection_combo:
            cleaned_caps: List[ArtifactCapability] = []
            for cap in capabilities:
                if cap.indicator.endswith(("!GetProcAddress", "!VirtualProtect")):
                    continue
                cleaned_caps.append(cap)
            capabilities = cleaned_caps
            for imp in imports:
                if imp.symbol in ("GetProcAddress", "VirtualProtect"):
                    imp.category = "general"
                    imp.capability = f"{imp.symbol} (standard MinGW/CRT loader import)"
                    imp.mitre = ""

        expected_eof = max(
            (int(s.PointerToRawData) + int(s.SizeOfRawData) for s in pe.sections if int(s.SizeOfRawData) > 0),
            default=0,
        )
        is_truncated = bool(expected_eof > len(raw) and (expected_eof - len(raw)) >= 1024)
        missing_bytes = max(0, expected_eof - len(raw)) if is_truncated else 0
        missing_pct = round((missing_bytes / expected_eof) * 100.0, 1) if is_truncated and expected_eof > 0 else 0.0
        truncated_sections = [
            s.Name.rstrip(b"\x00").decode("ascii", errors="ignore") or "(unnamed)"
            for s in pe.sections
            if int(s.SizeOfRawData) > 0 and (int(s.PointerToRawData) >= len(raw) or int(s.PointerToRawData) + int(s.SizeOfRawData) > len(raw))
        ] if is_truncated else []
        if is_truncated:
            capabilities.append(
                ArtifactCapability(
                    indicator="truncated_pe",
                    capability=(
                        f"Truncated / incomplete PE ({len(raw):,} of {expected_eof:,} B, "
                        f"{missing_pct}% missing; cut sections: {', '.join(truncated_sections[:6])})"
                    ),
                    category="evasion",
                    mitre="T1027",
                )
            )
            overlay_off = 0
            overlay_size = 0
        else:
            overlay_off = pe.get_overlay_data_start_offset()
            overlay_size = max(0, len(raw) - overlay_off) if overlay_off else 0
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        has_sig = bool(sec_dir.VirtualAddress and sec_dir.Size)
        signature_info: Dict[str, Any] = {
            "present": has_sig,
            "signer_cn": "",
            "issuer_cn": "",
            "subject": "",
            "not_before": "",
            "not_after": "",
            "digest_algo": "",
            "digest_verified": False,
            "signature_verified": False,
            "status": "unsigned" if not has_sig else "present_unverified",
            "verified_note": "Unsigned (no Authenticode SECURITY directory)",
        }
        if has_sig:
            signature_info = _inspect_authenticode(raw, int(sec_dir.VirtualAddress), int(sec_dir.Size))

        return {
            "kind_tag": kind_tag,
            "is_dll": is_dll,
            "is_driver": is_sys,
            "arch": machine,
            "subsystem": subsystem,
            "entry_point": hex(image_base + entry_rva) if entry_rva else "0x0",
            "image_base": hex(image_base),
            "compile_timestamp": compile_ts,
            "imphash": imphash,
            "is_mingw_crt": is_mingw_crt,
            "signed_table_present": has_sig,
            "signature_info": signature_info,
            "overlay_offset": overlay_off or 0,
            "overlay_size": overlay_size,
            "is_truncated": is_truncated,
            "expected_size_bytes": expected_eof,
            "missing_bytes": missing_bytes,
            "missing_pct": missing_pct,
            "truncated_sections": truncated_sections,
            "packer_hints": sorted(set(packer_hints)),
            "resources": resources,
            "sections": sections,
            "imports": imports,
            "exports": exports,
            "capabilities": capabilities,
        }
    except pefile.PEFormatError:
        return None
    except Exception:
        return None
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass
