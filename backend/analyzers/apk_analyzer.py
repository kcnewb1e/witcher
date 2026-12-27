"""Pure-Python read-only Android APK / DEX / AXML static analyzer.

Zero sample execution: uses Python zipfile (read-only) + optional openssl pkcs7
for certificate metadata extraction. Never invokes apktool, jadx, or aapt on host.
"""

from __future__ import annotations

import collections
import io
import math
import pathlib
import re
import subprocess
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from backend.engine.artifact_models import (
    ArtifactCapability,
    ArtifactDecodedLayer,
    ArtifactImportItem,
    ArtifactSectionInfo,
)

_MAX_ZIP_ENTRIES = 5000
_MAX_DEX_SCAN_BYTES = 12 * 1024 * 1024
_MAX_ASSET_ENTROPY_SAMPLE = 256 * 1024

_DANGEROUS_PERMISSIONS: Tuple[Tuple[str, str, str], ...] = (
    ("BIND_ACCESSIBILITY_SERVICE", "Accessibility service abuse (UI hijack / keylogging)", "T1453"),
    ("REQUEST_INSTALL_PACKAGES", "Can request installation of second-stage APKs", "T1407"),
    ("INSTALL_PACKAGES", "Silent package installation permission", "T1407"),
    ("BIND_VPN_SERVICE", "Local VPN service (traffic interception / filtering)", "T1516"),
    ("RECEIVE_SMS", "Intercepts incoming SMS / OTP messages", "T1412"),
    ("READ_SMS", "Reads stored SMS / OTP messages", "T1412"),
    ("SEND_SMS", "Sends SMS messages (toll fraud / worm)", "T1412"),
    ("SYSTEM_ALERT_WINDOW", "Draws overlay windows (phishing / tapjacking)", "T1411"),
    ("READ_CONTACTS", "Reads device contacts", "T1636.003"),
    ("READ_CALL_LOG", "Reads device call logs", "T1636.002"),
    ("QUERY_ALL_PACKAGES", "Enumerates all installed apps", "T1418"),
    ("RECEIVE_BOOT_COMPLETED", "Starts automatically on device boot", "T1624.001"),
    ("FOREGROUND_SERVICE", "Runs persistent foreground service", "T1624"),
    ("WRITE_EXTERNAL_STORAGE", "Writes files to shared storage", "T1409"),
    ("READ_EXTERNAL_STORAGE", "Reads files from shared storage", "T1409"),
    ("WAKE_LOCK", "Keeps CPU awake for background activity", "T1624"),
)

_DEX_API_SIGNATURES: Tuple[Tuple[bytes, str, str, str, str], ...] = (
    (b"InMemoryDexClassLoader", "InMemoryDexClassLoader", "Dynamic in-memory DEX payload loader", "evasion", "T1407"),
    (b"DexClassLoader", "DexClassLoader", "Dynamic secondary DEX code loader", "evasion", "T1407"),
    (b"PathClassLoader", "PathClassLoader", "Dynamic class loader", "evasion", "T1407"),
    (b"javax/crypto/Cipher", "javax.crypto.Cipher", "Runtime cryptographic decrypt/encrypt API", "crypto", "T1406"),
    (b"SecretKeySpec", "SecretKeySpec", "Symmetric key material construction (AES/RC4/DES)", "crypto", "T1406"),
    (b"PackageInstaller$Session", "PackageInstaller$Session", "Session-based APK installer (stage-2 dropper)", "dropper", "T1407"),
    (b"android/net/VpnService", "VpnService", "Local VPN tunnel / traffic routing API", "network", "T1516"),
    (b"AccessibilityService", "AccessibilityService", "Android Accessibility automation / hijack API", "persistence", "T1453"),
    (b"android/app/job/JobService", "JobService", "Scheduled background persistence service", "persistence", "T1624"),
    (b"MY_PACKAGE_REPLACED", "MY_PACKAGE_REPLACED", "Re-triggers payload after package update/replace", "persistence", "T1624.001"),
    (b"BOOT_COMPLETED", "BOOT_COMPLETED", "BroadcastReceiver boot persistence", "persistence", "T1624.001"),
    (b"java/lang/reflect/", "java.lang.reflect", "Heavy Java reflection (API hiding / obfuscation)", "evasion", "T1406"),
    (b"SmsManager", "SmsManager", "Programmatic SMS transmission API", "exfil", "T1412"),
    (b"getRuntime", "Runtime.exec", "Potential OS shell command execution", "execution", "T1609"),
    (b"ProcessBuilder", "ProcessBuilder", "OS subprocess execution builder", "execution", "T1609"),
    (b"Socket", "java.net.Socket", "Raw TCP socket communication", "network", "T1437"),
    (b"HttpURLConnection", "HttpURLConnection", "HTTP/HTTPS client connection", "network", "T1437"),
    (b"okhttp3", "OkHttp3", "HTTP/HTTPS networking library", "network", "T1437"),
)

_PACKER_SIGNATURES: Tuple[Tuple[bytes, str], ...] = (
    (b"libjiagu", "Qihoo 360 Jiagu"),
    (b"jiagu", "Qihoo 360 Jiagu"),
    (b"libDexHelper", "Bangcle / SecNeo"),
    (b"libsecexe", "Bangcle / SecNeo"),
    (b"libexec.so", "Ijiami"),
    (b"libshell", "Tencent Legu"),
    (b"dexguard", "Guardsquare DexGuard"),
    (b"ARSCLib", "REAndroid ARSCLib (APK repackager/builder)"),
)

_KNOWN_BRAND_CERT_HINTS = (
    "icici", "sbi", "hdfc", "axis", "bca", "bri", "mandiri", "bni", "cimb",
    "paypal", "google", "meta", "whatsapp", "telegram", "bank", "gov", "tax",
)

_BYPASS_METHOD_SIGNATURES: Tuple[Tuple[str, str], ...] = (
    ("applyInstallerUidSpoof", "Installer UID spoofing"),
    ("applyPlayOriginSpoof", "Play Store origin spoofing"),
    ("applySilentInstall", "Silent background APK install"),
    ("nukeVerifierCache", "Play Protect / verifier cache wipe"),
    ("askVpnAndInstall", "Local VPN tunnel during install (bypass check)"),
)

_ANTI_EMU_SIGNATURES: Tuple[str, ...] = (
    "/dev/socket/qemud",
    "com.bluestacks.home",
    "/system/bin/nox-prop",
    "/system/bin/qemu-props",
    "libc_malloc_debug_qemu.so",
    "com.topjohnwu.magisk",
    "com.koushikdutta.superuser",
    "isNativeDebuggerPresent",
    "NativeGuard",
)

_PLAY_LURE_SIGNATURES: Tuple[str, ...] = (
    "buildPlayStoreLayout",
    "Update Available",
    "download the latest version",
    "Ratings and reviews are verified",
)

_DECRYPT_ROUTINE_SIGNATURES: Tuple[str, ...] = (
    "getDecryptionCipher",
    "javaDecrypt",
    "BUILD_SALT",
    "pKey",
)

_IP_LIT_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_KEY_CAND_RE = re.compile(r"^[A-Za-z0-9+/=_-]{24,48}$")

_URL_RE = re.compile(rb"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,140}")
_IP_SCAN_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
_PKG_RE = re.compile(rb"L([a-z][a-z0-9_]*(?:/[a-z][a-z0-9_]*){2,6})/")
_BENIGN_URL_HOSTS = (
    "schemas.android.com",
    "www.w3.org",
    "xml.org",
    "apache.org",
    "play.google.com/store/apps/details?id=",
    "kotlinlang.org",
    "developer.android.com",
    "firebase.google.com",
    "firebaseremoteconfig.googleapis.com",
    "app-measurement.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "pagead2.googlesyndication.com",
    "googleadservices.com",
    "goo.gl/",
    "goo.gle/",
    "youtrack.jetbrains.com",
    "plus.google.com",
    "www.google.com",
    "google.com/search",
)


def _try_auto_decrypt_asset(enc: bytes, key_candidates: List[str]) -> Optional[Tuple[bytes, str]]:
    """Attempt generic AES-256 (SHA-256 derived key) decryption on an encrypted APK asset.

    Uses only salts/keys dynamically extracted from the sample's own DEX string table.
    """
    if len(enc) < 32 or not key_candidates:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        import hashlib
    except Exception:
        return None

    head = enc[:32]
    for cand in key_candidates[:16]:
        # Strip optional "classes.dex:" prefix
        raw_salt = cand.split(":", 1)[1] if ":" in cand else cand
        if not (16 <= len(raw_salt) <= 64):
            continue
        salt_b = raw_salt.encode("utf-8", errors="ignore")
        key = hashlib.sha256(salt_b).digest()
        iv = key[:16]
        for mode_name, mode_obj in (
            ("AES-256-CTR(iv=sha256[:16])", modes.CTR(iv)),
            ("AES-256-CBC(iv=sha256[:16])", modes.CBC(iv)),
            ("AES-256-ECB", modes.ECB()),
        ):
            try:
                test = Cipher(algorithms.AES(key), mode_obj).decryptor().update(head)
                if test[:4] in (b"PK\x03\x04", b"dex\n"):
                    full = Cipher(algorithms.AES(key), mode_obj).decryptor().update(enc)
                    return full, f"{mode_name} with SHA-256('{raw_salt[:12]}...')"
            except Exception:
                continue
    return None


def _summarize_decrypted_stage2(stage2_raw: bytes, method_desc: str, source_entry: str) -> Dict[str, Any]:
    """Extract high-signal IOCs, config, native libs, and phishing lures from a decrypted stage-2 APK."""
    out: Dict[str, Any] = {
        "urls": [],
        "ips": [],
        "native_libs": [],
        "config_json": "",
        "phishing_assets": [],
        "dex_count": 0,
        "entry_count": 0,
        "cert_subject": "",
        "summary_text": "",
    }
    if stage2_raw[:4] != b"PK\x03\x04":
        return out
    try:
        with zipfile.ZipFile(io.BytesIO(stage2_raw), "r") as z2:
            infos = z2.infolist()[:_MAX_ZIP_ENTRIES]
            out["entry_count"] = len(infos)
            dex_infos = [i for i in infos if i.filename.endswith(".dex")]
            out["dex_count"] = len(dex_infos)
            out["native_libs"] = [i.filename for i in infos if i.filename.endswith(".so")][:15]
            out["phishing_assets"] = [
                i.filename for i in infos
                if i.filename.startswith("assets/") and any(k in i.filename.lower() for k in ("card", "upi", "pay", "gpay", "paytm", "phonepe", "bank", "login", "kyc", "otp"))
            ][:20]
            if any(i.filename == "assets/config.json" for i in infos):
                try:
                    out["config_json"] = z2.read("assets/config.json").decode("utf-8", errors="replace")[:1500]
                except Exception:
                    pass
            certs = [i.filename for i in infos if i.filename.upper().startswith("META-INF/") and i.filename.upper().endswith((".RSA", ".DSA", ".EC"))]
            if certs:
                try:
                    ci = _parse_pkcs7_cert(z2.read(certs[0]), certs[0])
                    out["cert_subject"] = str(ci.get("subject") or "")
                except Exception:
                    pass

            seen_u = set()
            seen_ip = set()
            for di in dex_infos[:6]:
                if di.file_size > 16 * 1024 * 1024:
                    continue
                try:
                    d_raw = z2.read(di.filename)
                except Exception:
                    continue
                for um in _URL_RE.findall(d_raw):
                    u = um.decode("ascii", errors="ignore").rstrip(".,);\"'")
                    if "%s" in u:
                        continue
                    if u not in seen_u and not any(b in u.lower() for b in _BENIGN_URL_HOSTS):
                        seen_u.add(u)
                        out["urls"].append(u)
                for im in _IP_SCAN_RE.findall(d_raw):
                    ip = im.decode("ascii", errors="ignore")
                    if ip.startswith(("0.", "127.", "10.", "192.168.", "255.", "1.0.", "2.0.", "3.0.", "4.0.", "5.0.", "1.1.", "8.8.")):
                        continue
                    if ip not in seen_ip:
                        seen_ip.add(ip)
                        out["ips"].append(ip)
    except Exception:
        return out

    lines = [
        f"Source Asset: {source_entry} ({len(stage2_raw):,} B)",
        f"Decrypt Method: {method_desc}",
        f"Stage-2 APK: {out['entry_count']} entries, {out['dex_count']} DEX files",
    ]
    if out["cert_subject"]:
        lines.append(f"Signing Cert: {out['cert_subject']}")
    if out["native_libs"]:
        lines.append("Native Libs: " + ", ".join(out["native_libs"]))
    if out["urls"]:
        lines.append("Stage-2 C2 / URLs:\n  - " + "\n  - ".join(out["urls"][:15]))
    if out["ips"]:
        lines.append("Stage-2 IPs:\n  - " + "\n  - ".join(out["ips"][:15]))
    if out["phishing_assets"]:
        lines.append("Phishing / Payment Assets: " + ", ".join(out["phishing_assets"][:12]))
    if out["config_json"]:
        lines.append("\nassets/config.json:\n" + out["config_json"][:900])
    out["summary_text"] = "\n".join(lines)
    return out


def _bytes_entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = collections.Counter(buf)
    n = float(len(buf))
    val = -sum((v / n) * math.log2(v / n) for v in counts.values())
    return round(val + 0.0, 4)


def _parse_dex_strings(data: bytes, max_strings: int = 4000) -> List[str]:
    """Parse exact DEX string_ids table (ULEB128-prefixed MUTF-8 strings)."""
    if len(data) < 112 or data[:4] != b"dex\n":
        return []
    import struct

    try:
        string_ids_size, string_ids_off = struct.unpack_from("<II", data, 56)
    except Exception:
        return []
    if string_ids_size <= 0 or string_ids_off + min(string_ids_size, max_strings) * 4 > len(data):
        return []
    out: List[str] = []
    limit = min(string_ids_size, max_strings)
    for i in range(limit):
        try:
            off = struct.unpack_from("<I", data, string_ids_off + i * 4)[0]
            if off >= len(data):
                continue
            pos = off
            # Skip ULEB128 utf16_size (bounded)
            steps = 0
            while pos < len(data) and (data[pos] & 0x80) and steps < 5:
                pos += 1
                steps += 1
            pos += 1
            if pos >= len(data):
                continue
            end = data.find(b"\x00", pos, min(len(data), pos + 512))
            if end != -1:
                out.append(data[pos:end].decode("utf-8", errors="replace"))
        except Exception:
            continue
    return out


def is_apk_bytes(raw: bytes) -> bool:
    """Return True if raw bytes are a valid ZIP containing AndroidManifest.xml or classes*.dex."""
    if len(raw) < 4 or raw[:4] != b"PK\x03\x04":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            names = zf.namelist()[:_MAX_ZIP_ENTRIES]
            if "AndroidManifest.xml" in names:
                return True
            return any(n.endswith(".dex") and "/" not in n for n in names)
    except Exception:
        return False


def _parse_pkcs7_cert(cert_bytes: bytes, entry_name: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "present": True,
        "cert_entry": entry_name,
        "subject": "",
        "issuer": "",
        "self_signed": False,
        "masquerade_hint": "",
    }
    try:
        proc = subprocess.run(
            ["openssl", "pkcs7", "-inform", "DER", "-print_certs", "-noout"],
            input=cert_bytes,
            capture_output=True,
            timeout=5,
        )
        out = proc.stdout.decode("utf-8", errors="ignore")
        for line in out.splitlines():
            ls = line.strip()
            if ls.startswith("subject="):
                info["subject"] = ls[len("subject="):].strip()
            elif ls.startswith("issuer="):
                info["issuer"] = ls[len("issuer="):].strip()
        if info["subject"] and info["subject"] == info["issuer"]:
            info["self_signed"] = True
    except Exception:
        pass

    stem = pathlib.PurePosixPath(entry_name).stem.lower()
    subj_low = (info.get("subject") or "").lower()
    if any(b in stem for b in _KNOWN_BRAND_CERT_HINTS) and info.get("self_signed"):
        if stem not in subj_low:
            info["masquerade_hint"] = (
                f"Cert filename '{entry_name}' mimics brand '{stem.upper()}' "
                f"but is self-signed as '{info['subject']}'"
            )
    return info


def _extract_manifest_strings(manifest_bytes: bytes) -> Tuple[List[str], List[str]]:
    """Extract ASCII & UTF-16LE strings and dangerous Android permissions from binary AXML."""
    text_hits: List[str] = []
    seen = set()
    for pat in (rb"[A-Za-z0-9._$]{6,96}", rb"(?:[A-Za-z0-9._$]\x00){6,96}"):
        for m in re.finditer(pat, manifest_bytes):
            raw_m = m.group(0)
            s = raw_m.decode("utf-16-le", errors="ignore") if b"\x00" in raw_m else raw_m.decode("ascii", errors="ignore")
            if s and s not in seen:
                seen.add(s)
                text_hits.append(s)
    perms_found: List[str] = []
    joined = " ".join(text_hits)
    for perm, _, _ in _DANGEROUS_PERMISSIONS:
        if perm in joined:
            perms_found.append(perm)
    return text_hits[:400], perms_found


def analyze_apk_bytes(raw: bytes, filename: str = "") -> Optional[Dict[str, Any]]:
    """Perform read-only static forensic analysis on an Android APK payload."""
    if not is_apk_bytes(raw):
        return None

    total_size = max(1, len(raw))
    sections: List[ArtifactSectionInfo] = []
    imports: List[ArtifactImportItem] = []
    capabilities: List[ArtifactCapability] = []
    decoded_layers: List[ArtifactDecodedLayer] = []
    dex_strings: List[str] = []
    urls_found: List[str] = []
    packer_hints: List[str] = []
    blind_spots: List[Dict[str, Any]] = []
    signature_info: Dict[str, Any] = {"present": False}
    package_candidates: Dict[str, int] = collections.Counter()

    dex_entries: List[zipfile.ZipInfo] = []
    so_entries: List[zipfile.ZipInfo] = []
    asset_entries: List[zipfile.ZipInfo] = []
    cert_entries: List[zipfile.ZipInfo] = []
    enc_flag_entries: List[str] = []
    spoofed_path_entries: List[str] = []
    has_manifest = False
    has_arsc = False
    manifest_perms: List[str] = []

    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        infos = zf.infolist()[:_MAX_ZIP_ENTRIES]
        for info in infos:
            name = info.filename
            if info.flag_bits & 1:
                enc_flag_entries.append(name)
            if name.endswith(".class") and ("res/" in name or "classes" in name or "/00" in name):
                spoofed_path_entries.append(name)
            elif name.endswith(".xml/ .png") or name.endswith(" .png"):
                spoofed_path_entries.append(name)

            if name == "AndroidManifest.xml":
                has_manifest = True
            elif name == "resources.arsc":
                has_arsc = True
            elif name.endswith(".dex") and "/" not in name:
                dex_entries.append(info)
            elif name.startswith("lib/") and name.endswith(".so"):
                so_entries.append(info)
            elif name.startswith("assets/") and not name.endswith("/"):
                asset_entries.append(info)
            elif name.upper().startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC")):
                cert_entries.append(info)

        # 1. Signing certificate
        if cert_entries:
            try:
                cert_raw = zf.read(cert_entries[0].filename)
                signature_info = _parse_pkcs7_cert(cert_raw, cert_entries[0].filename)
                sections.append(
                    ArtifactSectionInfo(
                        name=cert_entries[0].filename[:24],
                        offset=cert_entries[0].header_offset,
                        size=cert_entries[0].file_size,
                        entropy=_bytes_entropy(cert_raw[:8192]),
                        flags=["CERT", "SELF"] if signature_info.get("self_signed") else ["CERT"],
                        suspicious=bool(signature_info.get("masquerade_hint")),
                        note=signature_info.get("masquerade_hint") or signature_info.get("subject") or "APK signing certificate",
                    )
                )
                if signature_info.get("masquerade_hint"):
                    capabilities.append(
                        ArtifactCapability(
                            indicator=cert_entries[0].filename,
                            capability=signature_info["masquerade_hint"],
                            category="masquerade",
                            mitre="T1036.005",
                        )
                    )
            except Exception:
                pass

        # 2. AndroidManifest.xml (binary AXML string & permission extraction)
        if has_manifest:
            try:
                m_raw = zf.read("AndroidManifest.xml")
                _, manifest_perms = _extract_manifest_strings(m_raw)
                sections.append(
                    ArtifactSectionInfo(
                        name="AndroidManifest.xml",
                        offset=0,
                        size=len(m_raw),
                        entropy=_bytes_entropy(m_raw[:65536]),
                        flags=["AXML"],
                        suspicious=False,
                        note=f"Parsed {len(manifest_perms)} dangerous permission(s)",
                    )
                )
                for perm in manifest_perms:
                    for p_name, desc, mitre in _DANGEROUS_PERMISSIONS:
                        if perm == p_name:
                            imports.append(ArtifactImportItem(library="AndroidManifest", symbol=p_name, category="permission"))
                            capabilities.append(
                                ArtifactCapability(indicator=p_name, capability=desc, category="permission", mitre=mitre)
                            )
                            break
            except Exception:
                pass

        # 3. Decompressed DEX bytecode triage
        seen_caps = {c.indicator for c in capabilities}
        seen_urls = set()
        asset_refs_in_dex: List[str] = []
        asset_names_low = {pathlib.PurePosixPath(a.filename).name.lower(): a.filename for a in asset_entries}
        dex_key_candidates: List[str] = []
        dex_decrypt_routines: List[str] = []
        dex_bypass_hits: List[str] = []
        dex_anti_emu_hits: List[str] = []
        dex_lure_hits: List[str] = []
        dex_internal_ips: List[str] = []

        dex_bytes_scanned = 0
        for d_info in sorted(dex_entries, key=lambda x: x.filename):
            try:
                d_raw = zf.read(d_info.filename)
            except Exception:
                continue
            if dex_bytes_scanned + len(d_raw) > _MAX_DEX_SCAN_BYTES:
                continue
            dex_bytes_scanned += len(d_raw)
            d_ent = _bytes_entropy(d_raw[:131072])
            magic_ok = d_raw[:4] == b"dex\n"
            sections.append(
                ArtifactSectionInfo(
                    name=d_info.filename,
                    offset=d_info.header_offset,
                    size=len(d_raw),
                    entropy=d_ent,
                    flags=["DEX"] if magic_ok else ["DEX?"],
                    suspicious=(len(d_raw) < 150_000 and d_info.filename == "classes.dex" and bool(asset_entries)),
                    note=f"Magic={d_raw[:8].decode('ascii', errors='ignore').strip()}" if magic_ok else "Invalid DEX header",
                )
            )

            # Exact DEX string table forensic extraction
            d_strings = _parse_dex_strings(d_raw) if magic_ok else []
            for s in d_strings:
                for sig, desc in _BYPASS_METHOD_SIGNATURES:
                    if sig in s and f"{sig} ({desc})" not in dex_bypass_hits:
                        dex_bypass_hits.append(f"{sig} ({desc})")
                for sig in _ANTI_EMU_SIGNATURES:
                    if sig in s and sig not in dex_anti_emu_hits:
                        dex_anti_emu_hits.append(sig)
                for sig in _PLAY_LURE_SIGNATURES:
                    if sig.lower() in s.lower() and sig not in dex_lure_hits:
                        dex_lure_hits.append(sig)
                for sig in _DECRYPT_ROUTINE_SIGNATURES:
                    if s == sig and sig not in dex_decrypt_routines:
                        dex_decrypt_routines.append(sig)
                if _IP_LIT_RE.match(s) and s not in ("0.0.0.0", "127.0.0.1") and s not in dex_internal_ips:
                    dex_internal_ips.append(s)
                if (
                    _KEY_CAND_RE.match(s)
                    and not s.startswith(("L", "com_", "android_", "androidx_", "ACCESS_", "BIND_", "SYSTEM_", "REQUEST_", "RECEIVE_", "READ_", "WRITE_", "INSTALL_", "TARGET_", "ACTION_", "KEY_"))
                    and any(ch.islower() for ch in s)
                    and any(ch.isupper() for ch in s)
                    and any(ch.isdigit() for ch in s)
                    and f"{d_info.filename}:{s}" not in dex_key_candidates
                ):
                    dex_key_candidates.append(f"{d_info.filename}:{s}")

            # Package candidates (skip standard android/kotlin/java namespaces)
            for pm in _PKG_RE.findall(d_raw):
                p_str = pm.decode("ascii", errors="ignore").replace("/", ".")
                if not p_str.startswith(("java.", "javax.", "kotlin.", "kotlinx.", "android.", "androidx.", "com.google.android", "org.jetbrains")):
                    package_candidates[p_str] += 1

            # Dropper / malware APIs
            for needle, ind, desc, cat, mitre in _DEX_API_SIGNATURES:
                if needle in d_raw and ind not in seen_caps:
                    seen_caps.add(ind)
                    imports.append(ArtifactImportItem(library=d_info.filename, symbol=ind, category=cat))
                    capabilities.append(ArtifactCapability(indicator=ind, capability=desc, category=cat, mitre=mitre))

            # Packers / repackagers
            d_low = d_raw.lower()
            for needle, pname in _PACKER_SIGNATURES:
                if needle.lower() in d_low and pname not in packer_hints:
                    packer_hints.append(pname)

            # Asset references inside DEX
            for base_name, full_asset in asset_names_low.items():
                if len(base_name) >= 4 and base_name.encode("ascii", errors="ignore") in d_low:
                    if full_asset not in asset_refs_in_dex:
                        asset_refs_in_dex.append(full_asset)

            # URL extraction (filter benign schemas)
            for um in _URL_RE.findall(d_raw):
                u = um.decode("ascii", errors="ignore").rstrip(".,);\"'")
                if u not in seen_urls and not any(b in u.lower() for b in _BENIGN_URL_HOSTS):
                    seen_urls.add(u)
                    urls_found.append(u)
                    dex_strings.append(u)

        # 4. Assets & encrypted stage-2 payload blind-spot detection
        small_dat_bytes: Optional[Tuple[str, bytes]] = None
        for a_info in sorted(asset_entries, key=lambda x: x.file_size, reverse=True):
            if a_info.file_size == 1:
                try:
                    small_dat_bytes = (a_info.filename, zf.read(a_info.filename))
                except Exception:
                    pass

        for a_info in sorted(asset_entries, key=lambda x: x.file_size, reverse=True)[:12]:
            try:
                with zf.open(a_info.filename, "r") as af:
                    sample = af.read(_MAX_ASSET_ENTROPY_SAMPLE)
            except Exception:
                continue
            ent = _bytes_entropy(sample)
            pct = (a_info.file_size / total_size) * 100.0
            is_enc_payload = pct >= 20.0 and ent >= 7.5 and a_info.file_size >= 64 * 1024
            magic_hex = sample[:16].hex()
            sections.append(
                ArtifactSectionInfo(
                    name=a_info.filename[:24],
                    offset=a_info.header_offset,
                    size=a_info.file_size,
                    entropy=ent,
                    flags=["ASSET", "ENC"] if is_enc_payload else ["ASSET"],
                    suspicious=is_enc_payload,
                    note=(
                        f"{pct:.1f}% of APK, high entropy ({ent:.3f}), magic={magic_hex[:16]}"
                        if is_enc_payload else f"{pct:.1f}% of APK, magic={magic_hex[:16]}"
                    ),
                )
            )
            if is_enc_payload:
                xor_note = "no 1-byte key asset found"
                if small_dat_bytes:
                    k_name, k_raw = small_dat_bytes
                    kb = k_raw[0]
                    x_head = bytes(b ^ kb for b in sample[:8])
                    if x_head[:4] in (b"PK\x03\x04", b"dex\n"):
                        xor_note = f"1-byte XOR 0x{kb:02x} ({k_name}) reveals {x_head[:4]!r}"
                    else:
                        xor_note = (
                            f"1-byte XOR 0x{kb:02x} ({k_name}) yields {x_head[:4].hex()} "
                            "(not valid ZIP/DEX; likely multi-byte AES/RC4 cipher)"
                        )
                # Try generic AES-256 decryption using sample's own DEX key/salt candidates
                decrypted_summary: Optional[Dict[str, Any]] = None
                decrypted_method = ""
                if dex_key_candidates and a_info.file_size <= 25 * 1024 * 1024:
                    try:
                        full_enc = zf.read(a_info.filename)
                        dec_res = _try_auto_decrypt_asset(full_enc, dex_key_candidates)
                        if dec_res:
                            stage2_raw, decrypted_method = dec_res
                            decrypted_summary = _summarize_decrypted_stage2(stage2_raw, decrypted_method, a_info.filename)
                            for u in decrypted_summary["urls"]:
                                if u not in seen_urls:
                                    seen_urls.add(u)
                                    urls_found.append(u)
                                    dex_strings.append(u)
                            for ip in decrypted_summary["ips"]:
                                if ip not in dex_strings:
                                    dex_strings.append(ip)
                            for nlib in decrypted_summary["native_libs"]:
                                if "socks5" in nlib.lower():
                                    capabilities.append(
                                        ArtifactCapability(
                                            indicator=nlib,
                                            capability="Embedded SOCKS5 proxy server inside decrypted stage-2 APK",
                                            category="network",
                                            mitre="T1090",
                                        )
                                    )
                            if decrypted_summary["phishing_assets"]:
                                capabilities.append(
                                    ArtifactCapability(
                                        indicator="stage2_phishing_assets",
                                        capability=f"Stage-2 banking/UPI phishing assets ({len(decrypted_summary['phishing_assets'])} files)",
                                        category="exfil",
                                        mitre="T1660",
                                    )
                                )
                            if decrypted_summary["urls"] or decrypted_summary["ips"]:
                                capabilities.append(
                                    ArtifactCapability(
                                        indicator="stage2_c2_endpoints",
                                        capability=f"Decrypted stage-2 C2 endpoints ({len(decrypted_summary['urls'])} URLs, {len(decrypted_summary['ips'])} IPs)",
                                        category="network",
                                        mitre="T1437",
                                    )
                                )
                    except Exception:
                        pass

                blind_spots.append({
                    "entry": a_info.filename,
                    "size_bytes": a_info.file_size,
                    "pct_of_apk": round(pct, 1),
                    "entropy": ent,
                    "magic_hex": magic_hex,
                    "referenced_in_dex": a_info.filename in asset_refs_in_dex,
                    "xor_probe": xor_note,
                    "decrypted": bool(decrypted_summary),
                    "decrypt_method": decrypted_method,
                    "stage2_summary": decrypted_summary,
                })
                capabilities.append(
                    ArtifactCapability(
                        indicator=a_info.filename,
                        capability=(
                            f"Decrypted stage-2 APK asset ({pct:.1f}% of APK) via {decrypted_method}"
                            if decrypted_summary
                            else f"Encrypted stage-2 payload asset ({pct:.1f}% of APK, entropy {ent:.3f})"
                        ),
                        category="dropper",
                        mitre="T1406",
                    )
                )

    # 5. Anti-unzip fake encryption / decoy entry detection
    if enc_flag_entries or spoofed_path_entries:
        capabilities.append(
            ArtifactCapability(
                indicator=f"{len(enc_flag_entries)} encrypted-flag entries",
                capability=(
                    f"Anti-unzip / anti-RE decoy obfuscation: {len(enc_flag_entries)} ZIP entries set "
                    f"encryption flag_bits&1 ({len(spoofed_path_entries)} spoofed paths)"
                ),
                category="evasion",
                mitre="T1406",
            )
        )
        decoded_layers.append(
            ArtifactDecodedLayer(
                layer="APK Anti-Unzip Decoys",
                encoding="ZIP flag_bits & 1",
                source_ref=f"{len(enc_flag_entries)} entries",
                output="\n".join(enc_flag_entries[:16]) + (
                    f"\n... (+{len(enc_flag_entries) - 16} more)" if len(enc_flag_entries) > 16 else ""
                ),
            )
        )

    # 6. Signing cert decoded layer
    if signature_info.get("present"):
        decoded_layers.append(
            ArtifactDecodedLayer(
                layer="APK Signing Certificate",
                encoding="PKCS#7 / X.509",
                source_ref=str(signature_info.get("cert_entry") or "META-INF"),
                output=(
                    f"Subject: {signature_info.get('subject')}\n"
                    f"Issuer: {signature_info.get('issuer')}\n"
                    f"Self-Signed: {signature_info.get('self_signed')}\n"
                    f"Masquerade: {signature_info.get('masquerade_hint') or 'none'}"
                ),
            )
        )

    # 7. Encrypted stage-2 asset triage OR full static decryption summary
    if blind_spots:
        decrypted_any = [bs for bs in blind_spots if bs.get("decrypted") and bs.get("stage2_summary")]
        if decrypted_any:
            for bs in decrypted_any:
                decoded_layers.append(
                    ArtifactDecodedLayer(
                        layer="Decrypted Stage-2 APK (Static)",
                        encoding=str(bs.get("decrypt_method") or "AES-256"),
                        source_ref=bs["entry"],
                        output=str(bs["stage2_summary"]["summary_text"]),
                    )
                )
        else:
            lines = []
            for bs in blind_spots:
                lines.append(
                    f"Entry: {bs['entry']} ({bs['size_bytes']:,} B, {bs['pct_of_apk']}% of APK)\n"
                    f"Entropy: {bs['entropy']} | Magic: {bs['magic_hex']}\n"
                    f"Referenced in DEX: {bs['referenced_in_dex']}\n"
                    f"Static XOR Probe: {bs['xor_probe']}"
                )
            lines.append(
                "\nNext step (isolated Android sandbox only):\n"
                "Hook javax.crypto.Cipher.doFinal or dalvik.system.InMemoryDexClassLoader "
                "to dump decrypted stage-2 DEX/APK, then re-upload the dump into Witcher."
            )
            decoded_layers.append(
                ArtifactDecodedLayer(
                    layer="Stage-2 Encrypted Asset Triage",
                    encoding="High-Entropy Blob (Static Blind Spot)",
                    source_ref=blind_spots[0]["entry"],
                    output="\n".join(lines),
                )
            )

    # 8. DEX string table forensic intel (salts/keys, Play Protect bypass, lure, anti-emulator, local VPN IPs)
    intel_lines: List[str] = []
    if dex_decrypt_routines:
        intel_lines.append("Decrypt routines: " + ", ".join(dex_decrypt_routines))
    if dex_key_candidates:
        intel_lines.append("Key / salt candidates:\n  - " + "\n  - ".join(dex_key_candidates[:10]))
    if dex_bypass_hits:
        intel_lines.append("Play Protect / Installer bypass:\n  - " + "\n  - ".join(dex_bypass_hits))
        capabilities.append(
            ArtifactCapability(
                indicator="installer_playprotect_bypass",
                capability=f"Installer / Play Protect bypass methods ({len(dex_bypass_hits)}): {', '.join(h.split(' (')[0] for h in dex_bypass_hits[:5])}",
                category="evasion",
                mitre="T1516",
            )
        )
    if dex_lure_hits:
        intel_lines.append("Fake Play Store / Update lure:\n  - " + "\n  - ".join(dex_lure_hits))
        capabilities.append(
            ArtifactCapability(
                indicator="fake_play_store_lure",
                capability=f"Fake Google Play Store update lure ({', '.join(dex_lure_hits[:4])})",
                category="evasion",
                mitre="T1660",
            )
        )
    if dex_anti_emu_hits:
        intel_lines.append("Anti-emulator / Anti-root checks:\n  - " + "\n  - ".join(dex_anti_emu_hits))
        capabilities.append(
            ArtifactCapability(
                indicator="android_anti_emu_root",
                capability=f"Anti-emulator / anti-root checks ({len(dex_anti_emu_hits)}): {', '.join(dex_anti_emu_hits[:5])}",
                category="evasion",
                mitre="T1633",
            )
        )
    if dex_internal_ips:
        intel_lines.append("Internal / VPN tunnel IPs (non-C2): " + ", ".join(dex_internal_ips))
    if intel_lines:
        decoded_layers.append(
            ArtifactDecodedLayer(
                layer="DEX Forensic Strings & Evasion Intel",
                encoding="DEX string_ids Table (MUTF-8)",
                source_ref="classes*.dex",
                output="\n".join(intel_lines),
            )
        )

    # Primary package guess
    top_pkg = package_candidates.most_common(1)[0][0] if package_candidates else ""

    return {
        "file_kind": "Android APK Package (DEX Dropper Stub)" if (blind_spots and any(c.indicator == "InMemoryDexClassLoader" for c in capabilities)) else "Android APK Package",
        "ecosystem": "android-apk",
        "file_magic": f"APK/ZIP ({len(dex_entries)} DEX, {len(asset_entries)} assets, {len(so_entries)} native .so)",
        "arch": "Dalvik/ART" + (f" + {len(so_entries)} native .so" if so_entries else ""),
        "compiler_or_runtime": f"Android DEX ({top_pkg})" if top_pkg else "Android DEX",
        "entry_label": f"classes.dex ({top_pkg})" if top_pkg else "classes.dex Entry",
        "entry_offset": dex_entries[0].filename if dex_entries else "AndroidManifest.xml",
        "sections": sections,
        "imports": imports,
        "capabilities": capabilities,
        "decoded_layers": decoded_layers,
        "dex_strings": dex_strings,
        "urls_found": urls_found,
        "signature_info": signature_info,
        "packer_hints": packer_hints,
        "blind_spots": blind_spots,
        "header_meta": {
            "apk": {
                "package_guess": top_pkg,
                "has_manifest": has_manifest,
                "has_arsc": has_arsc,
                "dex_count": len(dex_entries),
                "dex_files": [{"name": d.filename, "size": d.file_size} for d in dex_entries[:10]],
                "native_so_count": len(so_entries),
                "native_so_files": [s.filename for s in so_entries[:15]],
                "asset_count": len(asset_entries),
                "asset_refs_in_dex": asset_refs_in_dex,
                "encrypted_flag_count": len(enc_flag_entries),
                "spoofed_path_count": len(spoofed_path_entries),
                "manifest_permissions": manifest_perms,
                "packer_hints": packer_hints,
                "blind_spots": blind_spots,
            }
        },
    }
