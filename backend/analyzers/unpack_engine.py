"""Safe zero-execution static unpacker, decompressor, and decryptor engine.

Never executes sample bytes. Supports:
- Multi-region zlib, gzip, bzip2, and xz/lzma stream carving (bomb-guarded)
- Safe ZIP/JAR/APK/OOXML entry extraction
- PE .rsrc resource & overlay inspection and extraction
- Single-byte XOR, repeating known-plaintext XOR (2/4/8-byte keys), and ADD/SUB byte shift
- Declarative AI/analyst recipes (xor_hex, xor_utf8, rc4_hex, rc4_utf8, add_byte, base64_offset,
  zlib_offset, gzip_offset, slice_raw, extract_resource, upx_decompress)
"""

from __future__ import annotations

import base64
import binascii
import bz2
import io
import lzma
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
import zlib
from typing import Any, Dict, List, Optional, Tuple

from backend.engine.artifact_models import ArtifactUnpackAttempt
from .blob_analyzer import bytes_entropy

MAX_UNPACK_OUT = 12 * 1024 * 1024
MAX_UPX_OUT = 64 * 1024 * 1024
MAX_UNPACK_RESULTS = 6
# Hard decompression-bomb ceilings: cap per-member expansion, total archive expansion,
# max member count, and compression ratio so a crafted 1 MB zip/zlib/xz cannot OOM the host.
MAX_ZIP_MEMBERS = 40
MAX_ZIP_TOTAL_UNCOMPRESSED = 48 * 1024 * 1024
MAX_DECOMPRESS_RATIO = 120
MAX_DECOMPRESS_INPUT = 4 * 1024 * 1024
MAX_CARVE_INPUT = 2 * 1024 * 1024
MAX_DECLARATIVE_INPUT = 12 * 1024 * 1024


def _bounded_decompress(decomp: Any, buf: bytes, limit: int, *, size_hint: int = 0) -> bytes:
    """Decompress a single stream with strict output and compression-ratio caps.

    Returns b"" if the stream would exceed MAX_UNPACK_OUT or MAX_DECOMPRESS_RATIO
    or if the declared size hint already exceeds the hard limit (bomb guard).
    """
    hard_limit = min(int(limit), MAX_UNPACK_OUT)
    if size_hint and size_hint > hard_limit:
        return b""
    max_input = min(len(buf), MAX_DECOMPRESS_INPUT)
    in_chunk = buf[:max_input]
    if not in_chunk:
        return b""
    out = decomp.decompress(in_chunk, hard_limit)
    # Reject suspicious expansion ratio (classic zip/zlib bomb: tiny input -> huge output)
    if out and len(out) > max(256 * 1024, len(in_chunk) * MAX_DECOMPRESS_RATIO):
        return b""
    return out


def _try_bzip2_bounded(buf: bytes, limit: int) -> bytes:
    try:
        d = bz2.BZ2Decompressor()
        return _bounded_decompress(d, buf, limit)
    except Exception:
        return b""

_KP_PATTERNS = (
    b"This program cannot be run",
    b"http://",
    b"https://",
    b"#!/bin/sh",
    b"#!/bin/bash",
    b"<?php",
    b"powershell",
    b"VirtualAlloc",
)


def _rc4_crypt(data: bytes, key: bytes) -> bytes:
    if not key:
        return b""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = 0
    j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _xor_repeating(data: bytes, key: bytes) -> bytes:
    if not key:
        return b""
    klen = len(key)
    return bytes(b ^ key[i % klen] for i, b in enumerate(data))


def _add_shift(data: bytes, delta: int) -> bytes:
    d = delta & 0xFF
    return bytes((b + d) & 0xFF for b in data)


def _find_upx_binary() -> Optional[str]:
    """Locate the static `upx` binary across PATH and common macOS/Linux prefixes."""
    found = shutil.which("upx")
    if found:
        return found
    for candidate in ("/opt/homebrew/bin/upx", "/usr/local/bin/upx", "/usr/bin/upx"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _classify_unpacked_bytes(data: bytes) -> Optional[str]:
    """Return human label if bytes represent a real executable, archive, script, or readable payload."""
    if not data or len(data) < 32:
        return None
    if len(data) >= 64 and data[:2] == b"MZ":
        pe_off = int.from_bytes(data[60:64], "little")
        if 64 <= pe_off <= 4096 and pe_off + 4 <= len(data) and data[pe_off : pe_off + 4] == b"PE\x00\x00":
            return "PE Executable/DLL"
    if data[:4] == b"\x7fELF":
        return "ELF Binary"
    if data[:4] == b"PK\x03\x04":
        return "ZIP Archive"
    if data[:4] == b"\xca\xfe\xba\xbe":
        return "Java Class Bytecode"
    if data[:5] == b"%PDF-":
        return "PDF Document"
    sample = data[:4096]
    printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    ratio = printable / len(sample)
    if ratio >= 0.85:
        low = sample.decode("ascii", errors="ignore").lower()
        if any(k in low for k in ("<?php", "powershell", "invoke-expression", "frombase64string", "http://", "https://", "function ", "import ", "require(", "#!/bin/", "cmd.exe", "wscript", "select ", "virtualalloc")):
            return "Readable Script / Payload"
        if ratio >= 0.94 and len(data) >= 64:
            return "Readable Text / Config"
    return None


def _try_zlib_at(buf: bytes, off: int) -> Optional[bytes]:
    try:
        dec = zlib.decompressobj()
        out = _bounded_decompress(dec, buf[off : off + MAX_DECOMPRESS_INPUT], MAX_UNPACK_OUT)
        if out and len(out) >= 48 and _classify_unpacked_bytes(out):
            return out
    except Exception:
        pass
    return None


def _try_gzip_at(buf: bytes, off: int) -> Optional[bytes]:
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = _bounded_decompress(dec, buf[off : off + MAX_DECOMPRESS_INPUT], MAX_UNPACK_OUT)
        if out and len(out) >= 48 and _classify_unpacked_bytes(out):
            return out
    except Exception:
        pass
    return None


def _try_bzip2_at(buf: bytes, off: int) -> Optional[bytes]:
    try:
        dec = bz2.BZ2Decompressor()
        out = _bounded_decompress(dec, buf[off : off + MAX_CARVE_INPUT], MAX_UNPACK_OUT)
        if out and len(out) >= 48 and _classify_unpacked_bytes(out):
            return out
    except Exception:
        pass
    return None


def _try_lzma_at(buf: bytes, off: int) -> Optional[bytes]:
    try:
        dec = lzma.LZMADecompressor()
        out = _bounded_decompress(dec, buf[off : off + MAX_CARVE_INPUT], MAX_UNPACK_OUT)
        if out and len(out) >= 48 and _classify_unpacked_bytes(out):
            return out
    except Exception:
        pass
    return None


def _resolve_target_slice(raw: bytes, target: str, sections: List[Dict[str, Any]], resources: List[Dict[str, Any]], overlay_off: int) -> Tuple[bytes, int]:
    t = (target or "full").strip()
    if t == "overlay" and overlay_off > 0 and overlay_off < len(raw):
        return raw[overlay_off:], overlay_off
    for s in sections:
        if s.get("name", "").lower() == t.lower():
            off = int(s.get("offset") or 0)
            sz = int(s.get("size") or 0)
            if 0 <= off < len(raw) and sz > 0:
                return raw[off : min(len(raw), off + sz)], off
    for r in resources:
        if r.get("name", "").lower() == t.lower():
            off = int(r.get("offset") or 0)
            sz = int(r.get("size") or 0)
            if 0 <= off < len(raw) and sz > 0:
                return raw[off : min(len(raw), off + sz)], off
    return raw, 0


def _try_transform_slice(blob: bytes, label: str, base_off: int) -> List[Tuple[str, bytes, str, str]]:
    """Inspect a bounded target blob for nested PE/ELF, compression, Base64, 1-byte XOR, or ADD/SUB shift."""
    found: List[Tuple[str, bytes, str, str]] = []
    if not blob or len(blob) < 32:
        return found

    direct_kind = _classify_unpacked_bytes(blob)
    if direct_kind:
        found.append((f"extract:{label}", blob, hex(base_off), ""))
        return found

    # Check Base64 inside resource/overlay
    b64_m = re.search(rb"[A-Za-z0-9+/]{48,}={0,2}", blob[:262144])
    if b64_m:
        try:
            decoded = base64.b64decode(b64_m.group(0), validate=True)
            if _classify_unpacked_bytes(decoded):
                found.append((f"base64:{label}", decoded, hex(base_off + b64_m.start()), "base64"))
                return found
        except Exception:
            pass

    # Check zlib/gzip at head
    for magic, fn, name in ((b"\x78\x9c", _try_zlib_at, "zlib"), (b"\x78\xda", _try_zlib_at, "zlib"), (b"\x1f\x8b\x08", _try_gzip_at, "gzip")):
        if blob[:len(magic)] == magic:
            out = fn(blob, 0)
            if out:
                found.append((f"{name}:{label}", out, hex(base_off), name))
                return found

    # Bounded 1-byte XOR & known-plaintext repeating XOR on small/medium blobs (<= 256 KB)
    scan = blob[:262144]
    # Fast MZ check across all 1-byte XOR keys
    for key in range(1, 256):
        if len(scan) >= 64 and (scan[0] ^ key) == ord("M") and (scan[1] ^ key) == ord("Z"):
            cand = bytes(b ^ key for b in blob[:4 * 1024 * 1024])
            if _classify_unpacked_bytes(cand) == "PE Executable/DLL":
                found.append((f"xor_1byte:{label}", cand, hex(base_off), f"0x{key:02x}"))
                return found
        if (scan[0] ^ key) == 0x7F and (scan[1] ^ key) == ord("E") and (scan[2] ^ key) == ord("L") and (scan[3] ^ key) == ord("F"):
            cand = bytes(b ^ key for b in blob[:4 * 1024 * 1024])
            if _classify_unpacked_bytes(cand) == "ELF Binary":
                found.append((f"xor_1byte:{label}", cand, hex(base_off), f"0x{key:02x}"))
                return found

    # Check ADD/SUB shift for hidden MZ/ELF
    for delta in range(1, 256):
        if ((scan[0] + delta) & 0xFF) == ord("M") and ((scan[1] + delta) & 0xFF) == ord("Z"):
            cand = _add_shift(blob[:4 * 1024 * 1024], delta)
            if _classify_unpacked_bytes(cand) == "PE Executable/DLL":
                found.append((f"add_shift:{label}", cand, hex(base_off), f"+0x{delta:02x}"))
                return found

    return found


def run_auto_unpack(
    raw: bytes,
    sections: List[Dict[str, Any]],
    resources: List[Dict[str, Any]],
    overlay_off: int,
    overlay_size: int,
    upx_hint: bool = False,
) -> Tuple[List[Tuple[str, str, bytes, str, str, float, float]], List[ArtifactUnpackAttempt]]:
    """Run all safe zero-execution unpackers & decryptors across the full file.

    Returns (recovered_items[(method, target, bytes, offset_hex, key, ent_before, ent_after)], attempts).
    """
    overall_ent = bytes_entropy(raw[:1024 * 1024])
    recovered: List[Tuple[str, str, bytes, str, str, float, float]] = []
    attempts: List[ArtifactUnpackAttempt] = []
    seen_sha = set()
    import hashlib

    def _record_success(method: str, target: str, data: bytes, offset_hex: str, key: str, ent_before: float, suggested_by: str = "auto") -> bool:
        if len(recovered) >= MAX_UNPACK_RESULTS:
            return False
        kind = _classify_unpacked_bytes(data)
        if not kind:
            return False
        sha = hashlib.sha256(data).hexdigest()
        if sha in seen_sha:
            return False
        seen_sha.add(sha)
        ent_after = bytes_entropy(data[:512 * 1024])
        recovered.append((method, target, data, offset_hex, key, ent_before, ent_after))
        attempts.append(
            ArtifactUnpackAttempt(
                strategy=method,
                target=target,
                status="success",
                offset=offset_hex,
                key=key,
                entropy_before=ent_before,
                entropy_after=ent_after,
                output_size=len(data),
                detected_kind=kind,
                detail=f"Recovered {kind} ({len(data):,} B, entropy {ent_before} -> {ent_after})",
                suggested_by=suggested_by,
            )
        )
        return True

    # 1. UPX decompress (only if binary `upx` is installed and marker is present)
    upx_bin = _find_upx_binary() if upx_hint else None
    if upx_hint and upx_bin:
        with tempfile.NamedTemporaryFile(prefix="witcher_upx_", delete=False) as tf:
            tf.write(raw)
            src_p = tf.name
        out_p = src_p + ".unpacked"
        try:
            proc = subprocess.run([upx_bin, "-d", "-o", out_p, src_p], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, check=False)
            if proc.returncode == 0 and os.path.exists(out_p):
                out_size = os.path.getsize(out_p)
                if out_size > MAX_UPX_OUT:
                    attempts.append(ArtifactUnpackAttempt(strategy="upx_decompress", target="full", status="skipped", entropy_before=overall_ent, detail=f"UPX output {out_size:,} B exceeds {MAX_UPX_OUT:,} B safety cap"))
                else:
                    with open(out_p, "rb") as uf:
                        unp = uf.read(MAX_UPX_OUT)
                    _record_success("upx_decompress", "full", unp, "0x0", "", overall_ent)
            else:
                stderr_snip = (proc.stderr or b"").decode("utf-8", errors="ignore").strip()[:120]
                attempts.append(ArtifactUnpackAttempt(strategy="upx_decompress", target="full", status="no_payload", entropy_before=overall_ent, detail=f"UPX decompress failed (rc={proc.returncode}): {stderr_snip or 'non-zero exit'}"))
        except Exception as exc:
            attempts.append(ArtifactUnpackAttempt(strategy="upx_decompress", target="full", status="error", entropy_before=overall_ent, detail=str(exc)[:120]))
        finally:
            for p in (src_p, out_p):
                if os.path.exists(p):
                    try:
                        os.unlink(p)
                    except OSError:
                        pass
    elif upx_hint:
        from backend.analyzers.sandbox_tools import sandbox_base_url, sandbox_upx_decompress

        if sandbox_base_url():
            unp, status_msg = sandbox_upx_decompress(raw, max_out=MAX_UPX_OUT)
            if unp:
                _record_success("upx_decompress", "full", unp, "0x0", "", overall_ent, suggested_by="re-sandbox")
            else:
                attempts.append(
                    ArtifactUnpackAttempt(
                        strategy="upx_decompress",
                        target="full",
                        status="no_payload" if "http_422" in status_msg else "skipped",
                        entropy_before=overall_ent,
                        detail=f"re-sandbox UPX decompress unavailable/failed: {status_msg[:120]}",
                    )
                )
        else:
            attempts.append(
                ArtifactUnpackAttempt(
                    strategy="upx_decompress",
                    target="full",
                    status="skipped",
                    entropy_before=overall_ent,
                    detail="UPX binary not installed on host (enable re-sandbox container)",
                )
            )

    # 2. PE Overlay extraction
    if overlay_size >= 64 and overlay_off > 0:
        ov_bytes = raw[overlay_off : overlay_off + min(overlay_size, MAX_UNPACK_OUT)]
        ov_ent = bytes_entropy(ov_bytes[:262144])
        hits = _try_transform_slice(ov_bytes, "overlay", overlay_off)
        if hits:
            for m, d, o, k in hits:
                _record_success(m, "overlay", d, o, k, ov_ent)
        else:
            attempts.append(ArtifactUnpackAttempt(strategy="pe_overlay_scan", target="overlay", status="no_payload", offset=hex(overlay_off), entropy_before=ov_ent, detail=f"Checked {overlay_size:,} B overlay"))

    # 3. PE .rsrc individual resource extraction & transform scan (skip benign manifest/icon/version types)
    _BENIGN_RSRC_PREFIXES = ("1/", "2/", "3/", "6/", "12/", "14/", "16/", "24/")
    rsrc_checked = 0
    for r in resources[:30]:
        rname = str(r.get("name") or "")
        if rname.startswith(_BENIGN_RSRC_PREFIXES):
            continue
        rsz = int(r.get("size") or 0)
        roff = int(r.get("offset") or 0)
        if rsz < 128 or roff <= 0 or roff >= len(raw):
            continue
        rsrc_checked += 1
        rdata = raw[roff : min(len(raw), roff + min(rsz, MAX_UNPACK_OUT))]
        rent = float(r.get("entropy") or bytes_entropy(rdata[:131072]))
        for m, d, o, k in _try_transform_slice(rdata, f"rsrc:{rname}", roff):
            _record_success(m, f"rsrc:{rname}", d, o, k, rent)
    if resources:
        attempts.append(ArtifactUnpackAttempt(strategy="pe_rsrc_scan", target=".rsrc", status="no_payload" if not any(a.target.startswith("rsrc:") for a in attempts) else "success", entropy_before=overall_ent, detail=f"Scanned {rsrc_checked} non-manifest PE resource(s)"))

    # 3b. Real embedded PE carving (bounded to actual inner PE section end size)
    pe_idx = 1
    pe_carved = 0
    scan_limit_pe = min(len(raw), 16 * 1024 * 1024)
    while pe_carved < 3 and len(recovered) < MAX_UNPACK_RESULTS:
        pos = raw.find(b"MZ", pe_idx, scan_limit_pe)
        if pos == -1:
            break
        pe_idx = pos + 4
        if pos + 64 > len(raw):
            continue
        pe_off = int.from_bytes(raw[pos + 60 : pos + 64], "little")
        if not (64 <= pe_off <= 4096 and pos + pe_off + 4 <= len(raw) and raw[pos + pe_off : pos + pe_off + 4] == b"PE\x00\x00"):
            continue
        try:
            import pefile
            ipe = pefile.PE(data=raw[pos : min(len(raw), pos + MAX_UNPACK_OUT)], fast_load=True)
            end_sz = max((int(s.PointerToRawData or 0) + int(s.SizeOfRawData or 0) for s in ipe.sections), default=0)
            ipe.close()
            if 512 <= end_sz <= MAX_UNPACK_OUT:
                carved_pe = raw[pos : min(len(raw), pos + end_sz)]
                if _record_success("carve_embedded_pe", "embedded_pe", carved_pe, hex(pos), "", overall_ent):
                    pe_carved += 1
                    pe_idx = pos + end_sz
        except Exception:
            continue

    # 4. Safe ZIP / JAR / APK / OOXML extraction (bomb-guarded: member count, total size, compression ratio)
    if raw[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                extracted_any = False
                total_uncompressed = 0
                members_seen = 0
                members_skipped_bomb = 0
                for info in zf.infolist()[:MAX_ZIP_MEMBERS]:
                    members_seen += 1
                    if info.is_dir() or info.file_size < 32:
                        continue
                    # Compression-ratio check BEFORE reading any bytes (zlib bomb guard)
                    if info.compress_size > 0 and info.file_size / info.compress_size > MAX_DECOMPRESS_RATIO:
                        members_skipped_bomb += 1
                        continue
                    if info.file_size > MAX_UNPACK_OUT or total_uncompressed + info.file_size > MAX_ZIP_TOTAL_UNCOMPRESSED:
                        members_skipped_bomb += 1
                        continue
                    try:
                        with zf.open(info) as fh:
                            member_bytes = fh.read(min(MAX_UNPACK_OUT, MAX_ZIP_TOTAL_UNCOMPRESSED - total_uncompressed))
                        if len(member_bytes) != info.file_size:
                            # Stream expanded beyond declared header size (zipped bomb mismatch)
                            members_skipped_bomb += 1
                            continue
                        total_uncompressed += len(member_bytes)
                        if _record_success("zip_extract", info.filename, member_bytes, hex(info.header_offset), "", overall_ent):
                            extracted_any = True
                    except Exception:
                        continue
                if not extracted_any:
                    detail = "Archive entries encrypted or non-executable"
                    if members_skipped_bomb:
                        detail = f"Blocked {members_skipped_bomb} bomb-like member(s) (ratio>{MAX_DECOMPRESS_RATIO}x or size>{MAX_UNPACK_OUT} B)"
                    attempts.append(ArtifactUnpackAttempt(strategy="zip_extract", target="full", status="no_payload", entropy_before=overall_ent, detail=detail))
        except Exception as exc:
            attempts.append(ArtifactUnpackAttempt(strategy="zip_extract", target="full", status="error", entropy_before=overall_ent, detail=str(exc)[:120]))

    # 4b. Embedded Base64 ZIP/JAR carving (e.g. Go binaries embedding Flink/Java exploit JARs as UEsDB...)
    b64_zip_idx = 0
    b64_zip_hits = 0
    b64_zip_scan_limit = min(len(raw), 52 * 1024 * 1024)
    while b64_zip_hits < 3 and len(recovered) < MAX_UNPACK_RESULTS:
        pos = raw.find(b"UEsDB", b64_zip_idx, b64_zip_scan_limit)
        if pos == -1:
            break
        b64_zip_idx = pos + 5
        m_b64 = re.match(rb"[A-Za-z0-9+/=]{64,}", raw[pos : min(len(raw), pos + 4 * 1024 * 1024)])
        if not m_b64:
            continue
        blob_b64 = m_b64.group(0)
        pad = (-len(blob_b64)) % 4
        try:
            decoded_zip = base64.b64decode(blob_b64 + (b"=" * pad))
            if decoded_zip[:4] != b"PK\x03\x04":
                continue
            with zipfile.ZipFile(io.BytesIO(decoded_zip)) as zf:
                entries = [i for i in zf.infolist()[:MAX_ZIP_MEMBERS] if not i.is_dir() and i.file_size >= 32]
                if not entries:
                    continue
                if _record_success("base64_zip_carve", "embedded_jar", decoded_zip, hex(pos), "base64", overall_ent):
                    b64_zip_hits += 1
                    # Also extract small high-value executable/bytecode members (e.g. .class) directly
                    for info in entries[:3]:
                        if info.compress_size > 0 and info.file_size / info.compress_size > MAX_DECOMPRESS_RATIO:
                            continue
                        if info.file_size > MAX_UNPACK_OUT:
                            continue
                        try:
                            with zf.open(info) as fh:
                                member_bytes = fh.read(MAX_UNPACK_OUT + 1)
                            if len(member_bytes) > MAX_UNPACK_OUT:
                                continue
                            if _classify_unpacked_bytes(member_bytes):
                                _record_success("base64_zip_member", info.filename, member_bytes, hex(pos), "base64+zip", overall_ent)
                        except Exception:
                            continue
        except Exception:
            continue

    # 5. Full-file compressed stream carving (zlib / gzip / bzip2 / xz)
    scan_limit = min(len(raw), 15 * 1024 * 1024)
    comp_hits = 0
    for magic, fn, sname in (
        (b"\x78\x9c", _try_zlib_at, "zlib_carve"),
        (b"\x78\xda", _try_zlib_at, "zlib_carve"),
        (b"\x1f\x8b\x08", _try_gzip_at, "gzip_carve"),
        (b"BZh", _try_bzip2_at, "bzip2_carve"),
        (b"\xfd7zXZ\x00", _try_lzma_at, "lzma_carve"),
    ):
        idx = 1
        checked_at_magic = 0
        while checked_at_magic < 40 and len(recovered) < MAX_UNPACK_RESULTS:
            pos = raw.find(magic, idx, scan_limit)
            if pos == -1:
                break
            idx = pos + 4
            checked_at_magic += 1
            out = fn(raw, pos)
            if out:
                if _record_success(sname, "full", out, hex(pos), sname.split("_")[0], overall_ent):
                    comp_hits += 1
                    break
    if comp_hits == 0:
        attempts.append(ArtifactUnpackAttempt(strategy="compressed_stream_carve", target="full", status="no_payload", entropy_before=overall_ent, detail=f"Scanned {scan_limit:,} B for zlib/gzip/bzip2/lzma streams"))

    # 6. Repeating known-plaintext XOR key check (2/4/8 byte keys) inside suspicious head/resource slices
    kp_hit = False
    for sec in sections[:6]:
        if not sec.get("suspicious") and sec.get("name", "") not in (".rsrc", ".data"):
            continue
        blob, boff = _resolve_target_slice(raw, sec.get("name", ""), sections, resources, overlay_off)
        sub = blob[:131072]
        if len(sub) < 64:
            continue
        for pat in _KP_PATTERNS:
            for klen in (2, 4):
                # Sliding window check only at aligned boundaries (fast & deterministic)
                if len(pat) < klen * 2:
                    continue
                for pos in range(0, min(len(sub) - len(pat), 4096), 4):
                    key = bytes(sub[pos + i] ^ pat[i] for i in range(klen))
                    if key == b"\x00" * klen or len(set(key)) == 1:
                        continue
                    test_blk = _xor_repeating(sub[pos : pos + len(pat)], key)
                    if test_blk == pat:
                        dec_full = _xor_repeating(blob[:2 * 1024 * 1024], key)
                        if _record_success("xor_repeating_kp", sec.get("name", ""), dec_full, hex(boff + pos), key.hex(), bytes_entropy(sub)):
                            kp_hit = True
                            break
                if kp_hit:
                    break
            if kp_hit:
                break
        if kp_hit:
            break
    if not kp_hit:
        attempts.append(ArtifactUnpackAttempt(strategy="xor_repeating_kp", target="high_entropy", status="no_payload", entropy_before=overall_ent, detail="No 2/4-byte repeating XOR match against PE/URL/script cribs"))

    return recovered, attempts


def run_declarative_recipe(
    raw: bytes,
    recipe: Dict[str, Any],
    sections: List[Dict[str, Any]],
    resources: List[Dict[str, Any]],
    overlay_off: int,
) -> Tuple[Optional[bytes], ArtifactUnpackAttempt]:
    """Execute one strictly allowlisted declarative unpack/decrypt recipe (zero eval/exec)."""
    strategy = str(recipe.get("strategy") or "").strip().lower()
    target = str(recipe.get("target") or "full").strip()
    key_str = str(recipe.get("key") or recipe.get("key_hex") or recipe.get("key_utf8") or "").strip()
    suggested_by = str(recipe.get("suggested_by") or "manual")
    off_raw = recipe.get("offset")
    try:
        offset = int(str(off_raw), 0) if off_raw not in (None, "") else 0
    except ValueError:
        offset = 0
    length_raw = recipe.get("length")
    try:
        length = int(str(length_raw), 0) if length_raw not in (None, "") else 0
    except ValueError:
        length = 0

    blob, base_off = _resolve_target_slice(raw, target, sections, resources, overlay_off)
    if offset > 0 and offset < len(blob):
        blob = blob[offset:]
        base_off += offset
    if length > 0:
        blob = blob[: min(length, MAX_UNPACK_OUT)]
    else:
        blob = blob[:MAX_UNPACK_OUT]

    ent_before = bytes_entropy(blob[:262144])
    out: Optional[bytes] = None
    try:
        if strategy in ("xor_hex", "xor_repeating"):
            kb = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", key_str))
            out = _xor_repeating(blob[:MAX_DECLARATIVE_INPUT], kb)
        elif strategy == "xor_utf8":
            out = _xor_repeating(blob[:MAX_DECLARATIVE_INPUT], key_str.encode("utf-8"))
        elif strategy == "rc4_hex":
            kb = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", key_str))
            out = _rc4_crypt(blob[:MAX_DECLARATIVE_INPUT], kb)
        elif strategy == "rc4_utf8":
            out = _rc4_crypt(blob[:MAX_DECLARATIVE_INPUT], key_str.encode("utf-8"))
        elif strategy == "add_byte":
            delta = int(str(recipe.get("delta") or key_str or "0"), 0)
            out = _add_shift(blob[:MAX_DECLARATIVE_INPUT], delta)
        elif strategy == "zlib_offset":
            out = _try_zlib_at(blob, 0)
            if not out:
                try:
                    out = _bounded_decompress(zlib.decompressobj(-zlib.MAX_WBITS), blob[:MAX_DECOMPRESS_INPUT], MAX_UNPACK_OUT)
                except Exception:
                    out = None
        elif strategy == "gzip_offset":
            out = _try_gzip_at(blob, 0)
        elif strategy == "base64_offset":
            m = re.search(rb"[A-Za-z0-9+/=\s]{16,}", blob)
            if m:
                cleaned_b64 = re.sub(rb"\s+", b"", m.group(0))
                # Cap decoded size <= MAX_UNPACK_OUT before decoding (prevents huge-allocation blowup)
                max_b64_chars = (MAX_UNPACK_OUT * 4) // 3
                cleaned_b64 = cleaned_b64[:max_b64_chars]
                out = base64.b64decode(cleaned_b64, validate=False)[:MAX_UNPACK_OUT]
        elif strategy == "slice_raw":
            out = blob
        elif strategy == "extract_resource":
            out = blob
        else:
            return None, ArtifactUnpackAttempt(strategy=strategy, target=target, status="skipped", offset=hex(base_off), entropy_before=ent_before, detail=f"Unsupported strategy '{strategy}'", suggested_by=suggested_by)
    except Exception as exc:
        return None, ArtifactUnpackAttempt(strategy=strategy, target=target, status="error", offset=hex(base_off), key=key_str[:24], entropy_before=ent_before, detail=str(exc)[:140], suggested_by=suggested_by)

    if not out:
        return None, ArtifactUnpackAttempt(strategy=strategy, target=target, status="no_payload", offset=hex(base_off), key=key_str[:24], entropy_before=ent_before, detail="Empty output", suggested_by=suggested_by)

    ent_after = bytes_entropy(out[:262144])
    kind = _classify_unpacked_bytes(out)
    status = "success" if (kind or ent_after < ent_before - 0.8) else "no_payload"
    return (out if status == "success" else None), ArtifactUnpackAttempt(
        strategy=strategy,
        target=target,
        status=status,
        offset=hex(base_off),
        key=key_str[:24],
        entropy_before=ent_before,
        entropy_after=ent_after,
        output_size=len(out),
        detected_kind=kind or ("lower_entropy_blob" if status == "success" else ""),
        detail=f"{kind or 'entropy drop'} ({len(out):,} B, {ent_before} -> {ent_after})" if status == "success" else f"Output entropy {ent_after} did not reveal structured payload",
        suggested_by=suggested_by,
    )
