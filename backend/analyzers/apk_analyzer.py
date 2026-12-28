"""Read-only Android APK / DEX / AXML static analyzer.

Zero sample execution: uses Python zipfile (read-only) + optional openssl pkcs7
for certificate metadata extraction, plus optional static decompilation fallbacks
(jadx --no-res / dexdump -d) when installed on the host.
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

from backend.analyzers.apk_deobf import (
    carve_png_trailers,
    decode_hex_xor_constants,
    decode_stringfog_calls,
)
from backend.analyzers.dalvik_unpacker import run_dalvik_asset_unpack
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


def _extract_vault_key_from_manifest_stream(zf: zipfile.ZipFile) -> List[bytes]:
    """Stream-scan AndroidManifest.xml (handles anti-RE 50MB+ padded manifests) for vault_payload_key."""
    import base64

    keys: List[bytes] = []
    seen = set()
    needle_u16 = "vault_payload_key".encode("utf-16-le")
    needle_asc = b"vault_payload_key"
    max_scan = 80 * 1024 * 1024
    try:
        with zf.open("AndroidManifest.xml", "r") as mf:
            tail = b""
            total = 0
            while total < max_scan:
                chunk = mf.read(2 * 1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                buf = tail + chunk
                for is_u16, ndl in ((True, needle_u16), (False, needle_asc)):
                    idx = buf.find(ndl)
                    if idx != -1:
                        window = buf[max(0, idx - 256): idx + 2048]
                        txt = window.decode("utf-16-le", "ignore") if is_u16 else window.decode("ascii", "ignore")
                        for m in re.findall(r"[A-Za-z0-9+/=_-]{12,128}", txt):
                            if "vault" in m.lower() or m.startswith("android"):
                                continue
                            try:
                                kb = base64.b64decode(m, validate=False)
                            except Exception:
                                continue
                            if len(kb) >= 8 and kb not in seen:
                                seen.add(kb)
                                keys.append(kb)
                if keys:
                    break
                tail = buf[-4096:]
    except Exception:
        pass
    return keys


def _try_decrypt_crlx_svlt(enc: bytes, zf: zipfile.ZipFile) -> Optional[Tuple[bytes, str]]:
    """Decrypt double-layer CRLX v1 -> SVLT v2 repeating-XOR vault containers using manifest vault_payload_key."""
    import hashlib

    if len(enc) < 16 or enc[:4] not in (b"CRLX", b"SVLT"):
        return None
    keys = _extract_vault_key_from_manifest_stream(zf)
    if not keys:
        return None

    def _apply(buf: bytes, key: bytes) -> Optional[bytes]:
        if buf[:4] == b"CRLX":
            if len(buf) < 8 or buf[4] != 1:
                return None
            iv1_len = buf[5]
            if not (8 <= iv1_len < 65) or 6 + iv1_len >= len(buf):
                return None
            iv1 = buf[6:6 + iv1_len]
            k1 = hashlib.sha256(key + b"|crlx-v1").digest()
            rest = buf[6 + iv1_len:]
            s1 = bytes(rest[i] ^ k1[i % len(k1)] ^ iv1[i % len(iv1)] for i in range(len(rest)))
        else:
            s1 = buf
        if len(s1) < 8 or s1[:4] != b"SVLT" or s1[4] != 2:
            return None
        iv2_len = s1[5]
        if not (8 <= iv2_len < 65) or 6 + iv2_len >= len(s1):
            return None
        iv2 = s1[6:6 + iv2_len]
        rest2 = s1[6 + iv2_len:]
        return bytes(rest2[i] ^ key[i % len(key)] ^ iv2[i % len(iv2)] for i in range(len(rest2)))

    head = enc[:256]
    for kb in keys:
        test = _apply(head, kb)
        if test and test[:4] == b"PK\x03\x04":
            full = _apply(enc, kb)
            if full:
                return full, "CRLX v1 -> SVLT v2 XOR vault (manifest vault_payload_key)"
    return None


def _find_dexdump() -> Optional[str]:
    import shutil

    found = shutil.which("dexdump")
    if found:
        return found
    sdk_root = pathlib.Path.home() / "Library" / "Android" / "sdk" / "build-tools"
    if sdk_root.exists():
        for cand in sorted(sdk_root.glob("*/dexdump"), reverse=True):
            if cand.exists():
                return str(cand)
    return None


def _extract_dexdump_fallback_intel(zf: zipfile.ZipFile, dex_entries: List[zipfile.ZipInfo]) -> Optional[Dict[str, Any]]:
    """Fallback to Android SDK dexdump -d when jadx fails on anti-decompiler skip-offset tricks."""
    import tempfile

    dd = _find_dexdump()
    small_dex = [d for d in sorted(dex_entries, key=lambda x: x.file_size) if 0 < d.file_size <= 2 * 1024 * 1024][:1]
    if not small_dex:
        return None

    try:
        dex_bytes = zf.read(small_dex[0].filename)
        if dd:
            with tempfile.TemporaryDirectory(prefix="witcher_dd_") as tmpdir:
                dex_path = pathlib.Path(tmpdir) / pathlib.PurePosixPath(small_dex[0].filename).name
                dex_path.write_bytes(dex_bytes)
                proc = subprocess.run([dd, "-d", str(dex_path)], capture_output=True, timeout=15)
                out = proc.stdout.decode("utf-8", errors="ignore")
        else:
            from backend.analyzers.sandbox_tools import sandbox_dexdump

            out = sandbox_dexdump(dex_bytes) or ""
        if not out:
            return None
        if True:

            short_strings: List[str] = []
            ops: List[str] = []
            priority_ops: List[str] = []
            in_m = ""
            for ln in out.splitlines():
                mm = re.search(r"name\s+:\s+'([^']+)'", ln)
                if mm and not re.match(r"^[A-Za-z0-9]{20,}$", mm.group(1)):
                    in_m = mm.group(1)
                is_prio = in_m in ("attachBaseContext", "onCreate") or "AssetManager;.open" in ln
                if "const-string" in ln:
                    sm = re.search(r'const-string [^,]+, "([^"]{1,90})"', ln)
                    if sm:
                        val = sm.group(1)
                        if not re.match(r"^[A-Za-z0-9]{28,}$", val) and val not in short_strings:
                            entry = f"[{in_m}] {val}" if in_m else val
                            if is_prio:
                                short_strings.insert(0, entry)
                            else:
                                short_strings.append(entry)
                elif any(k in ln for k in ("xor-int/lit", "add-int/lit", "rsub-int", "GZIPInputStream", "Inflater", "InMemoryDexClassLoader", "DexClassLoader", "AssetManager;.open", "skipBytes", "readInt", "Cipher;.getInstance", "SecretKeySpec")):
                    if "|" in ln:
                        op = ln.strip().split("|", 1)[1].strip()
                        entry = f"[{in_m}] {op}" if in_m else op
                        if is_prio and len(priority_ops) < 20:
                            priority_ops.append(entry)
                        elif len(ops) < 28:
                            ops.append(entry)

            merged_ops = priority_ops + [o for o in ops if o not in priority_ops]
            if not merged_ops and not short_strings:
                return None
            return {
                "java_count": 0,
                "decrypt_classes": [f"dexdump:{small_dex[0].filename}"],
                "techniques": ["dexdump fallback (anti-jadx bypass)"],
                "best_file": small_dex[0].filename,
                "excerpt": (
                    "Key strings:\n" + "\n".join(f"  {s}" for s in short_strings[:16])
                    + "\n\nDecrypt/loader bytecode ops:\n" + "\n".join(f"  {o}" for o in merged_ops[:22])
                )[:2000],
                "hex_decoded": [],
                "stringfog": {"matched_calls": 0, "unique_strings": 0, "urls": [], "ips": [], "high_value": []},
            }
    except Exception:
        return None


def _extract_jadx_stub_intel(zf: zipfile.ZipFile, dex_entries: List[zipfile.ZipInfo]) -> Optional[Dict[str, Any]]:
    """Run read-only jadx --no-res on small stub DEX files (<=2 MB) to uncover custom decryptors generically.

    Works on ANY unknown Android dropper regardless of cipher/wrapper format.
    """
    import shutil
    import tempfile

    has_local_jadx = bool(shutil.which("jadx"))
    small_dex = [d for d in sorted(dex_entries, key=lambda x: x.file_size) if 0 < d.file_size <= 2 * 1024 * 1024][:2]
    if not small_dex:
        return None
    if not has_local_jadx:
        from backend.analyzers.sandbox_tools import sandbox_base_url

        if not sandbox_base_url():
            return _extract_dexdump_fallback_intel(zf, dex_entries)

    sig_patterns: Tuple[Tuple[str, str], ...] = (
        (r"getAssets\(\)\.open|assetManagerOpen", "Asset stream reader"),
        (r"AES/GCM|GCMParameterSpec|modes\.GCM", "AES-GCM"),
        (r"AES/CTR|IvParameterSpec", "AES-CTR/CBC"),
        (r"HmacSHA|hmac\(|hkdf\(", "HKDF / HMAC-SHA256"),
        (r"MessageDigest\.getInstance\(\"SHA-256\"", "SHA-256 KDF"),
        (r"lcgUnpermute|1103515245", "LCG permutation"),
        (r"nibbleSwap|\>\>\s*4\)\s*\|\s*\(.*\<\<\s*4", "Nibble swap"),
        (r"Inflater|ZipInputStream|GZIPInputStream", "zlib / ZIP inflate"),
        (r"InMemoryDexClassLoader|DexClassLoader|T_IM|T_DC", "Dynamic DEX loader"),
        (r"cipherInit|getDecryptionCipher|javaDecrypt|pullKind|uncloak|unshell", "Custom decryptor routine"),
        (r"CRLX|SVLT", "CRLX/SVLT vault container"),
        (r"\^", "XOR transform"),
    )

    try:
        with tempfile.TemporaryDirectory(prefix="witcher_jadx_") as tmpdir:
            tmp_path = pathlib.Path(tmpdir)
            dex_paths: List[str] = []
            for d in small_dex:
                out_p = tmp_path / pathlib.PurePosixPath(d.filename).name
                out_p.write_bytes(zf.read(d.filename))
                dex_paths.append(str(out_p))
            src_dir = tmp_path / "src"
            if has_local_jadx:
                subprocess.run(
                    ["jadx", "--no-res", "-d", str(src_dir), *dex_paths],
                    capture_output=True,
                    timeout=20,
                )
            else:
                from backend.analyzers.sandbox_tools import sandbox_jadx

                sources_root = src_dir / "sources"
                for d_path in dex_paths:
                    remote_files = sandbox_jadx(pathlib.Path(d_path).read_bytes())
                    if not remote_files:
                        continue
                    for rf in remote_files:
                        rel_p = pathlib.PurePosixPath(rf["path"])
                        if rel_p.is_absolute() or ".." in rel_p.parts:
                            continue
                        target_p = sources_root.joinpath(*rel_p.parts)
                        target_p.parent.mkdir(parents=True, exist_ok=True)
                        target_p.write_text(rf["content"], encoding="utf-8", errors="ignore")
            java_files = sorted((src_dir / "sources").rglob("*.java")) if (src_dir / "sources").exists() else []
            if not java_files:
                return _extract_dexdump_fallback_intel(zf, dex_entries)

            best_score = -1
            best_file = ""
            best_excerpt = ""
            techniques: List[str] = []
            decrypt_classes: List[str] = []
            hex_decoded: List[Tuple[str, str]] = []
            for jf in java_files[:80]:
                try:
                    txt = jf.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                for hx_pair in decode_hex_xor_constants(txt):
                    if hx_pair not in hex_decoded and len(hex_decoded) < 20:
                        hex_decoded.append(hx_pair)
                score = 0
                for pat, label in sig_patterns:
                    if re.search(pat, txt):
                        score += 1
                        if label not in techniques:
                            techniques.append(label)
                if score >= 3:
                    rel = str(jf.relative_to(src_dir / "sources"))
                    decrypt_classes.append(rel)
                    if score > best_score:
                        best_score = score
                        best_file = rel
                        # Keep compact excerpt of key lines (no huge dump)
                        lines = [ln for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith(("import ", "/*"))][:32]
                        best_excerpt = "\n".join(lines)[:1400]

            sf_res = decode_stringfog_calls(src_dir / "sources")
            if not techniques and not decrypt_classes and sf_res["matched_calls"] == 0 and not hex_decoded:
                return _extract_dexdump_fallback_intel(zf, dex_entries)
            return {
                "java_count": len(java_files),
                "decrypt_classes": decrypt_classes[:10],
                "techniques": techniques,
                "best_file": best_file,
                "excerpt": best_excerpt,
                "hex_decoded": hex_decoded,
                "stringfog": sf_res,
            }
    except Exception:
        return _extract_dexdump_fallback_intel(zf, dex_entries)


def _summarize_decrypted_stage2(stage2_raw: bytes, method_desc: str, source_entry: str) -> Dict[str, Any]:
    """Extract high-signal IOCs, config, native libs, and phishing lures from a decrypted stage-2 APK or Vault ZIP."""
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
            # If this is a Vault ZIP wrapping payload/*.apk, inspect the nested APK too
            nested_apks = [i for i in infos if i.filename.lower().endswith(".apk") and i.file_size <= 50 * 1024 * 1024]
            extra_cfg_parts: List[str] = []
            for cfg_name in ("vault-config.json", "assets/config.json"):
                if any(i.filename == cfg_name for i in infos):
                    try:
                        extra_cfg_parts.append(f"[{cfg_name}]\n" + z2.read(cfg_name).decode("utf-8", errors="replace")[:1000])
                    except Exception:
                        pass
            if extra_cfg_parts:
                out["config_json"] = "\n".join(extra_cfg_parts)[:1600]
            out["phishing_assets"] = [
                i.filename for i in infos
                if any(k in i.filename.lower() for k in ("card", "upi", "pay", "gpay", "paytm", "phonepe", "bank", "login", "kyc", "otp", "google_play", "upgrade-template"))
            ][:20]

            target_zips: List[Tuple[str, zipfile.ZipFile]] = [("vault", z2)]
            nested_handles: List[zipfile.ZipFile] = []
            for na in nested_apks[:1]:
                try:
                    with z2.open(na.filename) as nfh:
                        nbytes = nfh.read(50 * 1024 * 1024 + 1)
                    if len(nbytes) > 50 * 1024 * 1024:
                        continue
                    nz = zipfile.ZipFile(io.BytesIO(nbytes), "r")
                    nested_handles.append(nz)
                    target_zips.append((na.filename, nz))
                    if not out["config_json"]:
                        if any(i.filename == "assets/config.json" for i in nz.infolist()):
                            out["config_json"] = nz.read("assets/config.json").decode("utf-8", errors="replace")[:1500]
                except Exception:
                    pass

            seen_u = set()
            seen_ip = set()
            try:
                for label, zcur in target_zips:
                    zinfos = zcur.infolist()[:_MAX_ZIP_ENTRIES]
                    dex_infos = [i for i in zinfos if i.filename.endswith(".dex")]
                    out["dex_count"] += len(dex_infos)
                    for i in zinfos:
                        if i.filename.endswith(".so") and i.filename not in out["native_libs"]:
                            out["native_libs"].append(i.filename)
                    if not out["cert_subject"]:
                        certs = [i.filename for i in zinfos if i.filename.upper().startswith("META-INF/") and i.filename.upper().endswith((".RSA", ".DSA", ".EC"))]
                        if certs:
                            try:
                                with zcur.open(certs[0]) as cfh:
                                    c_raw = cfh.read(1024 * 1024 + 1)
                                if len(c_raw) <= 1024 * 1024:
                                    ci = _parse_pkcs7_cert(c_raw, certs[0])
                                    out["cert_subject"] = str(ci.get("subject") or "")
                            except Exception:
                                pass
                    for di in dex_infos[:6]:
                        if di.file_size > 16 * 1024 * 1024:
                            continue
                        try:
                            d_raw = zcur.read(di.filename)
                        except Exception:
                            continue
                        for um in _URL_RE.findall(d_raw):
                            u = um.decode("ascii", errors="ignore").rstrip(".,);\"'")
                            if "%s" in u or u.startswith("http://localhost"):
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
            finally:
                for nh in nested_handles:
                    try:
                        nh.close()
                    except Exception:
                        pass
    except Exception:
        return out

    lines = [
        f"Source Asset: {source_entry} ({len(stage2_raw):,} B)",
        f"Decrypt Method: {method_desc}",
        f"Stage-2 Archive/APK: {out['entry_count']} entries, {out['dex_count']} DEX files",
    ]
    if out["cert_subject"]:
        lines.append(f"Signing Cert: {out['cert_subject']}")
    if out["native_libs"]:
        lines.append("Native Libs: " + ", ".join(out["native_libs"][:10]))
    if out["urls"]:
        lines.append("Stage-2 C2 / URLs:\n  - " + "\n  - ".join(out["urls"][:15]))
    if out["ips"]:
        lines.append("Stage-2 IPs:\n  - " + "\n  - ".join(out["ips"][:15]))
    if out["phishing_assets"]:
        lines.append("Phishing / Lure Assets: " + ", ".join(out["phishing_assets"][:12]))
    if out["config_json"]:
        lines.append("\nConfig:\n" + out["config_json"][:1100])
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
                with zf.open(cert_entries[0].filename) as cfh:
                    cert_raw = cfh.read(1024 * 1024 + 1)
                if len(cert_raw) > 1024 * 1024:
                    raise ValueError("Certificate entry exceeds 1 MB safety cap")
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

        # 2. AndroidManifest.xml (binary AXML string & permission extraction, bomb-guarded to 1MB)
        if has_manifest:
            try:
                m_info = zf.getinfo("AndroidManifest.xml")
                with zf.open("AndroidManifest.xml", "r") as mf:
                    m_raw = mf.read(1024 * 1024)
                _, manifest_perms = _extract_manifest_strings(m_raw)
                sections.append(
                    ArtifactSectionInfo(
                        name="AndroidManifest.xml",
                        offset=m_info.header_offset,
                        size=m_info.file_size,
                        entropy=_bytes_entropy(m_raw[:65536]),
                        flags=["AXML", "BOMB"] if m_info.file_size > 10 * 1024 * 1024 else ["AXML"],
                        suspicious=(m_info.file_size > 10 * 1024 * 1024),
                        note=(
                            f"Anti-RE padded AXML ({m_info.file_size:,} B), {len(manifest_perms)} dangerous permission(s)"
                            if m_info.file_size > 10 * 1024 * 1024
                            else f"Parsed {len(manifest_perms)} dangerous permission(s)"
                        ),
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
                # Try generic AES-256 OR CRLX/SVLT vault decryption
                decrypted_summary: Optional[Dict[str, Any]] = None
                decrypted_method = ""
                if a_info.file_size <= 50 * 1024 * 1024:
                    try:
                        full_enc = zf.read(a_info.filename)
                        dec_res = None
                        if full_enc[:4] in (b"CRLX", b"SVLT"):
                            dec_res = _try_decrypt_crlx_svlt(full_enc, zf)
                        if dec_res is None and dex_key_candidates:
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

        # 4b. PNG-after-IEND steganography trailer scan (catches hidden Stage-3/4 payloads inside res/drawable/*.png)
        png_trailers = carve_png_trailers(zf)
        for pt in png_trailers:
            sections.append(
                ArtifactSectionInfo(
                    name=pt["entry"][:24],
                    offset=pt["trailer_offset"],
                    size=pt["trailer_size"],
                    entropy=7.95,
                    flags=["PNG_TRAIL", "ENC"],
                    suspicious=True,
                    note=f"Hidden payload after PNG IEND ({pt['trailer_size']:,} B, magic={pt['trailer_magic'][:16]})",
                )
            )
            capabilities.append(
                ArtifactCapability(
                    indicator=pt["entry"],
                    capability=f"PNG steganography trailer after IEND ({pt['trailer_size']:,} B hidden payload)",
                    category="evasion",
                    mitre="T1406",
                )
            )
            decoded_layers.append(
                ArtifactDecodedLayer(
                    layer="PNG Steganography Trailer (After IEND)",
                    encoding="PNG IEND + Trailing Blob",
                    source_ref=pt["entry"],
                    output=(
                        f"Entry: {pt['entry']}\n"
                        f"Total PNG Size: {pt['png_size']:,} B\n"
                        f"IEND Offset: {pt['iend_offset']} | Trailer Offset: {pt['trailer_offset']}\n"
                        f"Hidden Trailer Size: {pt['trailer_size']:,} B\n"
                        f"Trailer Magic: {pt['trailer_magic']}"
                    ),
                )
            )

        # 4c. Generic Dalvik byte-transform interpreter (runs dexdump-parsed xor/add/gzip recipes automatically)
        dalvik_unpacked = run_dalvik_asset_unpack(zf, dex_entries)
        for du in dalvik_unpacked:
            for u in du.get("urls") or []:
                if u not in seen_urls:
                    seen_urls.add(u)
                    urls_found.append(u)
                    dex_strings.append(u)
            for ip in du.get("ips") or []:
                if ip not in dex_strings:
                    dex_strings.append(ip)
            for b in du.get("bots") or []:
                if b not in dex_strings:
                    dex_strings.append(b)
            # Mark matching blind_spot as decrypted
            for bs in blind_spots:
                if bs.get("entry") == du["asset"]:
                    bs["decrypted"] = True
                    bs["decrypt_method"] = f"Dalvik interpreter: {du['decrypt_desc']}"
            capabilities.append(
                ArtifactCapability(
                    indicator=du["asset"],
                    capability=(
                        f"Auto-decrypted Stage-2 payload via Dalvik bytecode interpreter "
                        f"({du['decrypt_desc']}, {du['decrypted_size']:,} B, "
                        f"{len(du.get('urls') or [])} URLs, {len(du.get('ips') or [])} IPs)"
                    ),
                    category="dropper",
                    mitre="T1406",
                )
            )
            d_lines = [
                f"Asset: {du['asset']} ({du['raw_size']:,} B -> {du['decrypted_size']:,} B)",
                f"Loader Method: {du['method']}",
                f"Transform Chain: {du['decrypt_desc']}",
                f"Output Magic: {du['magic_hex']} ({'DEX' if du['is_dex'] else ('ZIP/APK' if du['is_zip'] else 'BIN')})",
            ]
            if du.get("urls"):
                d_lines.append("Recovered C2 / URLs:\n  - " + "\n  - ".join(du["urls"][:15]))
            if du.get("ips"):
                d_lines.append("Recovered IPs:\n  - " + "\n  - ".join(du["ips"][:15]))
            if du.get("bots"):
                d_lines.append("Recovered Bots/Hooks:\n  - " + "\n  - ".join(du["bots"][:10]))
            decoded_layers.append(
                ArtifactDecodedLayer(
                    layer="Decrypted Stage-2 DEX (Dalvik Interpreter)",
                    encoding=du["decrypt_desc"],
                    source_ref=du["asset"],
                    output="\n".join(d_lines),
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
    # Suppress anti-jadx random field-name spam (>12 mixed-case 24-48 char tokens in one APK)
    if dex_key_candidates and len(dex_key_candidates) <= 12:
        intel_lines.append("Key / salt candidates:\n  - " + "\n  - ".join(dex_key_candidates[:10]))
    elif len(dex_key_candidates) > 12:
        intel_lines.append(f"Suppressed {len(dex_key_candidates)} random identifier field names (anti-jadx junk spam)")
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

    # 9. Generic JADX stub decryptor analysis (works on ANY unknown APK format)
    jadx_intel: Optional[Dict[str, Any]] = None
    if blind_spots and not any(bs.get("decrypted") for bs in blind_spots):
        try:
            with zipfile.ZipFile(io.BytesIO(raw), "r") as zf_j:
                jadx_intel = _extract_jadx_stub_intel(zf_j, dex_entries)
        except Exception:
            jadx_intel = None
    if jadx_intel:
        j_lines = [
            f"Decompiled Java classes: {jadx_intel['java_count']}",
            "Detected crypto/loader chain: " + ", ".join(jadx_intel["techniques"]),
        ]
        if jadx_intel["decrypt_classes"]:
            j_lines.append("Candidate stub classes: " + ", ".join(jadx_intel["decrypt_classes"]))
        if jadx_intel.get("hex_decoded"):
            j_lines.append("Decoded hex-XOR constants:\n  - " + "\n  - ".join(f"{h} -> {v}" for h, v in jadx_intel["hex_decoded"][:12]))
        sf_info = jadx_intel.get("stringfog") or {}
        if sf_info.get("matched_calls"):
            j_lines.append(f"StringFog XOR calls decoded: {sf_info['matched_calls']} ({sf_info.get('unique_strings', 0)} unique)")
            for u in sf_info.get("urls") or []:
                if u not in urls_found:
                    urls_found.append(u)
                    dex_strings.append(u)
            for ip in sf_info.get("ips") or []:
                if ip not in dex_strings:
                    dex_strings.append(ip)
            if sf_info.get("urls"):
                j_lines.append("StringFog URLs/WS:\n  - " + "\n  - ".join(sf_info["urls"][:12]))
            if sf_info.get("ips"):
                j_lines.append("StringFog IPs:\n  - " + "\n  - ".join(sf_info["ips"][:12]))
            if sf_info.get("high_value"):
                j_lines.append("StringFog High-Value Strings:\n  - " + "\n  - ".join(sf_info["high_value"][:12]))
        if jadx_intel["best_file"] and jadx_intel["excerpt"]:
            j_lines.append(f"\nExcerpt ({jadx_intel['best_file']}):\n{jadx_intel['excerpt']}")
        decoded_layers.append(
            ArtifactDecodedLayer(
                layer="JADX Stub Decryptor Analysis (Generic)",
                encoding="jadx --no-res (read-only)",
                source_ref=jadx_intel["best_file"] or "classes*.dex",
                output="\n".join(j_lines),
            )
        )
        capabilities.append(
            ArtifactCapability(
                indicator="custom_dex_decryptor_stub",
                capability=f"Custom multi-layer DEX decryptor stub ({', '.join(jadx_intel['techniques'][:6])})",
                category="evasion",
                mitre="T1406",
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
