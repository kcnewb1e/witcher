"""Generic Dalvik bytecode byte-transform interpreter (read-only via dexdump -d).

Automatically recovers Stage-2 DEX/APK assets hidden behind simple per-byte Dalvik
loader loops (skipBytes + optional readInt + xor/add/rsub loop + GZIP/Inflater)
without executing untrusted code and without hardcoding sample keys or asset names.
"""

from __future__ import annotations

import gzip
import io
import pathlib
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib
from typing import Any, Dict, List, Optional, Tuple

_URL_RE = re.compile(rb"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,160}")
_IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
_BOT_RE = re.compile(
    rb"(?:api\.telegram\.org/bot|discord\.com/api/webhooks|firebaseio\.com|firebasedatabase\.app|"
    rb"bot[0-9]{8,12}:[A-Za-z0-9_-]{20,})[^\x00\"'\s]{0,80}"
)
_SKIP_URL_SUBSTRS = (
    "schemas.android.com",
    "w3.org",
    "xml.org",
    "apache.org",
    "kotlinlang.org",
    "developer.android.com",
    "play.google.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "www.googleapis.com",
    "github.com/google",
    "github.com/firebase",
    "github.com/square",
    "github.com/kotlin",
    "issuetracker.google.com",
    "source.android.com",
    "android.googlesource.com",
    "developers.google.com",
    "support.google.com",
    "firebase.google.com",
    "app-measurement.com",
    "pagead2.googlesyndication.com",
    "googleadservices.com",
    "goo.gl/",
    "goo.gle/",
    "plus.google.com",
    "www.google.com",
    "google.com/search",
    "youtrack.jetbrains.com",
    "opensource.org",
    "creativecommons.org",
    "mozilla.org",
    "iana.org",
    "accounts.google.com",
    "googleapis.com/auth",
    "www.recaptcha.net",
    "www.firebase.com",
)


def find_dexdump() -> Optional[str]:
    found = shutil.which("dexdump")
    if found:
        return found
    sdk_root = pathlib.Path.home() / "Library" / "Android" / "sdk" / "build-tools"
    if sdk_root.exists():
        for cand in sorted(sdk_root.glob("*/dexdump"), reverse=True):
            if cand.exists():
                return str(cand)
    return None


def parse_dalvik_asset_recipes(dexdump_text: str) -> List[Dict[str, Any]]:
    """Extract asset decryption recipes from dexdump -d text across all methods."""
    recipes: List[Dict[str, Any]] = []
    # Split cleanly by method header lines containing |[offset]
    blocks = re.split(r"\n(?=[0-9a-f]{6}:\s+\|\[\w+\]\s+)", dexdump_text)
    for blk in blocks:
        if "AssetManager;.open" not in blk:
            continue
        lines = blk.splitlines()
        method_sig = lines[0].strip() if lines else ""

        # Extract candidate asset names referenced near AssetManager.open
        asset_names: List[str] = []
        last_str = ""
        skip_bytes = 0
        has_read_int = False
        uses_gzip = "GZIPInputStream" in blk
        uses_inflate = "InflaterInputStream" in blk or "Ljava/util/zip/Inflater;" in blk
        ops: List[Tuple[str, int]] = []
        last_const_int: Optional[int] = None

        for ln in lines:
            sm = re.search(r'const-string\s+[^,]+,\s*"([^"]{1,80})"', ln)
            if sm:
                last_str = sm.group(1)
            cm = re.search(r"const(?:/4|/16)?\s+[^,]+,\s*#int\s+(-?\d+)", ln)
            if cm:
                try:
                    last_const_int = int(cm.group(1))
                except Exception:
                    last_const_int = None
            if "AssetManager;.open" in ln and last_str:
                if last_str not in asset_names:
                    asset_names.append(last_str)
            if "DataInputStream;.skipBytes" in ln and last_const_int is not None and 0 <= last_const_int <= 4096:
                skip_bytes = last_const_int
            if "DataInputStream;.readInt" in ln:
                has_read_int = True

            # Capture per-byte arithmetic/bitwise ops inside the decode loop (skip loop counter add-int/lit8 vX, vX, #1)
            op_m = re.search(r"\b(xor-int/lit8|xor-int/lit16|add-int/lit8|add-int/lit16|rsub-int(?:/lit8)?|and-int/lit8)\s+(v\d+),\s*(v\d+),\s*#int\s+(-?\d+)", ln)
            if op_m:
                op_name, dst, src, imm_s = op_m.group(1), op_m.group(2), op_m.group(3), op_m.group(4)
                imm = int(imm_s)
                if op_name.startswith("add-int") and imm == 1 and dst == src:
                    # Skip common loop index increment `i++`
                    continue
                if op_name.startswith("and-int") and (imm & 0xFF) == 0xFF:
                    continue
                ops.append((op_name, imm))

        for asset_name in asset_names:
            recipes.append({
                "method": method_sig[:140],
                "asset": asset_name,
                "skip_bytes": skip_bytes,
                "has_read_int": has_read_int,
                "ops": ops[:8],
                "uses_gzip": uses_gzip,
                "uses_inflate": uses_inflate,
            })
    return recipes


def apply_byte_ops(data: bytes, ops: List[Tuple[str, int]]) -> bytes:
    """Apply extracted 1-byte Dalvik ops via fast 256-byte lookup table."""
    if not ops:
        return data
    lut = bytearray(256)
    for b in range(256):
        v = b if b < 128 else b - 256  # Java signed byte semantics
        for op_name, imm in ops:
            if op_name.startswith("xor-int"):
                v = (v ^ imm) & 0xFF
            elif op_name.startswith("add-int"):
                v = (v + imm) & 0xFF
            elif op_name.startswith("rsub-int"):
                v = (imm - v) & 0xFF
            elif op_name.startswith("and-int"):
                v = (v & imm) & 0xFF
        lut[b] = v & 0xFF
    return data.translate(bytes(lut))


def execute_recipe(raw_asset: bytes, recipe: Dict[str, Any]) -> Optional[Tuple[bytes, str]]:
    """Run one parsed Dalvik byte-transform recipe on raw asset bytes and verify valid magic."""
    skip = int(recipe.get("skip_bytes") or 0)
    if skip >= len(raw_asset):
        return None
    body = raw_asset[skip:]
    desc_parts: List[str] = []
    if skip:
        desc_parts.append(f"skip({skip})")
    if recipe.get("has_read_int") and len(body) >= 4:
        # Java DataInputStream.readInt() is big-endian
        ln_be = struct.unpack_from(">I", body, 0)[0]
        if 16 <= ln_be <= len(body) - 4:
            body = body[4:4 + ln_be]
            desc_parts.append(f"readIntBE({ln_be})")
        else:
            body = body[4:]

    ops = list(recipe.get("ops") or [])
    if ops:
        body = apply_byte_ops(body, ops)
        desc_parts.append("->".join(f"{op.split('-')[0]}({imm})" for op, imm in ops))

    out = body
    if recipe.get("uses_gzip") or out[:2] == b"\x1f\x8b":
        try:
            out = gzip.decompress(out)
            desc_parts.append("gzip")
        except Exception:
            if recipe.get("uses_gzip"):
                return None
    elif recipe.get("uses_inflate"):
        try:
            out = zlib.decompress(out)
            desc_parts.append("zlib")
        except Exception:
            try:
                out = zlib.decompress(out, -15)
                desc_parts.append("raw-deflate")
            except Exception:
                return None

    if out[:4] in (b"dex\n", b"PK\x03\x04") or out[:2] == b"MZ" or out[:4] == b"\x7fELF":
        return out, " + ".join(desc_parts) if desc_parts else "direct"
    return None


def _extract_iocs_from_payload(payload: bytes) -> Dict[str, List[str]]:
    urls: List[str] = []
    ips: List[str] = []
    bots: List[str] = []
    seen_u, seen_ip, seen_b = set(), set(), set()

    blobs: List[bytes] = [payload]
    if payload[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(payload), "r") as z2:
                blobs = []
                for info in z2.infolist():
                    if info.filename.endswith((".dex", ".json", ".cfg", ".txt")) and info.file_size <= 20 * 1024 * 1024:
                        try:
                            blobs.append(z2.read(info.filename))
                        except Exception:
                            pass
        except Exception:
            blobs = [payload]

    for b in blobs:
        for u in _URL_RE.findall(b):
            s = u.decode("ascii", "ignore").rstrip(".,);\"'<")
            if "%s" in s or s.startswith("http://localhost"):
                continue
            if not any(sk in s.lower() for sk in _SKIP_URL_SUBSTRS) and s not in seen_u:
                seen_u.add(s)
                urls.append(s)
        for m in _BOT_RE.findall(b):
            s = m.decode("ascii", "ignore")
            if s not in seen_b:
                seen_b.add(s)
                bots.append(s)
        for ip in _IP_RE.findall(b):
            s = ip.decode("ascii", "ignore")
            base = s.split(":")[0]
            if base.startswith(("0.", "127.", "10.", "192.168.", "255.", "1.0.", "2.0.", "3.0.", "4.0.", "5.0.", "1.1.", "8.8.")):
                continue
            if all(0 <= int(o) <= 255 for o in base.split(".")) and s not in seen_ip:
                seen_ip.add(s)
                ips.append(s)
    return {"urls": urls[:40], "ips": ips[:30], "bots": bots[:20]}


def run_dalvik_asset_unpack(
    zf: zipfile.ZipFile,
    dex_entries: List[zipfile.ZipInfo],
    max_asset_bytes: int = 50 * 1024 * 1024,
) -> List[Dict[str, Any]]:
    """Run dexdump-guided Dalvik byte-transform interpreter on small stub DEX files."""
    dd = find_dexdump()
    if not dex_entries:
        return []
    if not dd:
        from backend.analyzers.sandbox_tools import sandbox_base_url

        if not sandbox_base_url():
            return []
    small_dex = [d for d in sorted(dex_entries, key=lambda x: x.file_size) if 0 < d.file_size <= 2 * 1024 * 1024][:2]
    if not small_dex:
        return []

    asset_map = {}
    for info in zf.infolist():
        if info.filename.startswith("assets/") and not info.endswith("/") if hasattr(info, "endswith") else (info.filename.startswith("assets/") and not info.filename.endswith("/")):
            asset_map[info.filename] = info
            asset_map[pathlib.PurePosixPath(info.filename).name] = info

    results: List[Dict[str, Any]] = []
    seen_assets = set()
    try:
        with tempfile.TemporaryDirectory(prefix="witcher_ddi_") as tmpdir:
            for d_info in small_dex:
                dex_bytes = zf.read(d_info.filename)
                if dd:
                    d_path = pathlib.Path(tmpdir) / pathlib.PurePosixPath(d_info.filename).name
                    d_path.write_bytes(dex_bytes)
                    proc = subprocess.run([dd, "-d", str(d_path)], capture_output=True, timeout=18)
                    out_txt = proc.stdout.decode("utf-8", errors="ignore")
                else:
                    from backend.analyzers.sandbox_tools import sandbox_dexdump

                    out_txt = sandbox_dexdump(dex_bytes) or ""
                if not out_txt:
                    continue
                for recipe in parse_dalvik_asset_recipes(out_txt):
                    target_name = recipe["asset"]
                    if target_name in seen_assets:
                        continue
                    zinfo = asset_map.get(target_name) or asset_map.get(f"assets/{target_name}")
                    if zinfo is None or zinfo.file_size <= 0 or zinfo.file_size > max_asset_bytes:
                        continue
                    try:
                        raw_asset = zf.read(zinfo.filename)
                    except Exception:
                        continue
                    dec = execute_recipe(raw_asset, recipe)
                    if not dec:
                        continue
                    payload, method_desc = dec
                    seen_assets.add(target_name)
                    iocs = _extract_iocs_from_payload(payload)
                    results.append({
                        "asset": zinfo.filename,
                        "method": recipe["method"],
                        "decrypt_desc": method_desc,
                        "raw_size": len(raw_asset),
                        "decrypted_size": len(payload),
                        "magic_hex": payload[:8].hex(),
                        "is_dex": payload[:4] == b"dex\n",
                        "is_zip": payload[:4] == b"PK\x03\x04",
                        "urls": iocs["urls"],
                        "ips": iocs["ips"],
                        "bots": iocs["bots"],
                    })
    except Exception:
        return results
    return results
