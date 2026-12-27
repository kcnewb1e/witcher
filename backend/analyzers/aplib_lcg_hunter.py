"""General-purpose zero-execution aPLib & 64-bit LCG stream-cipher blob hunter.

Detects and safely decrypts common multi-stage ransomware/loader packing patterns
without executing sample bytes:
1. Pure-Python bomb-guarded `aplib_depack()` (matching standard aPLib 1.x assembly depack).
2. Generic `lea esi, [va]; ... lodsb; xor al, imm; stosb` decryptor stubs that unwrap
   an embedded aPLib-compressed cipher stub containing a 64-bit Knuth/PCG LCG
   (`state = state * 0x5851f42d4c957f2d + 0x14057b7ef767814f`).
3. Extracts the 64-bit seed dynamically from the binary's own decryptor function
   (`lea eax, [seed_va] ... call <cipher_thunk>`), never hardcoding case addresses.
4. Walks length-prefixed encrypted blobs `(uint32 len, ciphertext[len])` in `.data`/`.rdata`
   and recovers plaintext UTF-16LE, ASCII, XML, commands, URLs (incl. .onion), and
   aPLib-compressed embedded PE executables.
"""

from __future__ import annotations

import re
import struct
from typing import Any, Dict, List, Optional, Tuple

import pefile

from backend.engine.artifact_models import ArtifactCapability

# Standard 64-bit MMIX/Knuth LCG constants (used widely across legitimate & malicious PRNGs)
_LCG_MULT_BYTES = struct.pack("<Q", 0x5851F42D4C957F2D)
_LCG_ADD_BYTES = struct.pack("<Q", 0x14057B7EF767814F)
_LCG_MULT_LO_BYTES = struct.pack("<I", 0x4C957F2D)
_LCG_MULT_HI_BYTES = struct.pack("<I", 0x5851F42D)
_LCG_ADD_LO_BYTES = struct.pack("<I", 0xF767814F)
_LCG_ADD_HI_BYTES = struct.pack("<I", 0x14057B7E)

_LCG_MASK = (1 << 64) - 1
_LCG_MULT = 0x5851F42D4C957F2D
_LCG_ADD = 0x14057B7EF767814F

_MIN_BLOB_LEN = 8
_MAX_BLOB_LEN = 128 * 1024
_MAX_APLIB_OUT = 512 * 1024

_XOR_STUB_RE = re.compile(rb"\x8d\x35(.{4})", re.DOTALL)
_LODSB_XOR_RE = re.compile(rb"\xac\x34(.)\xaa", re.DOTALL)
_DECRYPT_SEED_RE = re.compile(rb"\x8d\x05(.{4}).{0,32}\xe8", re.DOTALL)


def aplib_depack(src: bytes, max_out: int = _MAX_APLIB_OUT) -> bytes:
    """Safe pure-Python aPLib decompression with strict output size cap."""
    if not src or len(src) < 2:
        return b""
    out = bytearray()
    si = 0
    tag = 0
    bit = 0
    last_off = 0

    def getbit() -> int:
        nonlocal tag, bit, si
        if bit == 0:
            if si >= len(src):
                raise ValueError("eof")
            tag = src[si]
            si += 1
            bit = 8
        bit -= 1
        return (tag >> bit) & 1

    def getgamma() -> int:
        res = 1
        for _ in range(32):
            res = (res << 1) | getbit()
            if not getbit():
                return res
        raise ValueError("gamma_overflow")

    out.append(src[si])
    si += 1
    lwm = 0
    while si < len(src) and len(out) < max_out:
        if getbit():
            if getbit():
                if getbit():
                    off = 0
                    for _ in range(4):
                        off = (off << 1) | getbit()
                    if off == 0:
                        out.append(0)
                    elif off <= len(out):
                        out.append(out[-off])
                    else:
                        raise ValueError("bad_4bit_off")
                    lwm = 0
                else:
                    if si >= len(src):
                        break
                    b = src[si]
                    si += 1
                    length = 2 + (b & 1)
                    off = b >> 1
                    if off == 0:
                        break
                    if off > len(out):
                        raise ValueError("bad_short_off")
                    for _ in range(length):
                        if len(out) >= max_out:
                            break
                        out.append(out[-off])
                    last_off = off
                    lwm = 1
            else:
                off = getgamma()
                if lwm == 0 and off == 2:
                    length = getgamma()
                    if last_off <= 0 or last_off > len(out):
                        raise ValueError("bad_repeat_off")
                    for _ in range(length):
                        if len(out) >= max_out:
                            break
                        out.append(out[-last_off])
                else:
                    off -= 2 if lwm else 3
                    if off < 0 or si >= len(src):
                        break
                    off = (off << 8) + src[si]
                    si += 1
                    length = getgamma()
                    if off >= 32000:
                        length += 1
                    if off >= 1280:
                        length += 1
                    if off < 128:
                        length += 2
                    if off <= 0 or off > len(out):
                        raise ValueError("bad_long_off")
                    for _ in range(length):
                        if len(out) >= max_out:
                            break
                        out.append(out[-off])
                    last_off = off
                lwm = 1
        else:
            out.append(src[si])
            si += 1
            lwm = 0
    return bytes(out)


def decrypt_lcg_interleaved(blob: bytes, seed_u64: int, key2_u64: Optional[int] = None) -> bytes:
    """Decrypt bytes XORed with the interleaved 64-bit Knuth/PCG LCG keystream."""
    k2 = seed_u64 if key2_u64 is None else key2_u64
    out = bytearray(blob)
    st = seed_u64 & _LCG_MASK
    i = 0
    n = len(out)
    while i < n:
        st = (st * _LCG_MULT + _LCG_ADD) & _LCG_MASK
        w = (st * k2) & _LCG_MASK
        eax = w & 0xFFFFFFFF
        edx = (w >> 32) & 0xFFFFFFFF
        ks = (
            eax & 0xFF,
            (edx >> 8) & 0xFF,
            (eax >> 8) & 0xFF,
            edx & 0xFF,
            (eax >> 16) & 0xFF,
            (edx >> 24) & 0xFF,
            (eax >> 24) & 0xFF,
            (edx >> 16) & 0xFF,
        )
        for kb in ks:
            if i >= n:
                break
            out[i] ^= kb
            i += 1
    return bytes(out)


def _has_lcg_constants(buf: bytes) -> bool:
    return (
        (_LCG_MULT_LO_BYTES in buf and _LCG_ADD_LO_BYTES in buf and _LCG_ADD_HI_BYTES in buf)
        or (_LCG_MULT_BYTES in buf and _LCG_ADD_BYTES in buf)
    )


def _is_readable_text(pt: bytes) -> Tuple[str, str]:
    """Return ('u16'|'ascii'|'', clean_text)."""
    if not pt:
        return "", ""
    if len(pt) >= 6 and len(pt) % 2 == 0:
        u16 = pt.decode("utf-16-le", errors="ignore").rstrip("\x00")
        if len(u16) >= 4:
            good = sum(1 for c in u16 if 32 <= ord(c) <= 126 or c in "\r\n\t")
            if good / len(u16) >= 0.85 and sum(1 for c in u16 if c.isalnum()) >= 3:
                return "u16", u16
    if len(pt) >= 6:
        asc = pt.decode("ascii", errors="ignore").rstrip("\x00")
        if len(asc) >= 6:
            good = sum(1 for c in asc if 32 <= ord(c) <= 126 or c in "\r\n\t")
            if good / len(asc) >= 0.88 and sum(1 for c in asc if c.isalnum()) >= 4:
                return "ascii", asc
    return "", ""


def _find_seed_candidates(pe: pefile.PE, raw: bytes, text_raw: bytes, text_va: int) -> List[Tuple[str, int]]:
    ib = int(pe.OPTIONAL_HEADER.ImageBase or 0)
    cands: List[Tuple[str, int]] = []
    seen = set()
    # Look for `lea eax, [seed_va] ... call` patterns referencing data/end-of-data
    for m in _DECRYPT_SEED_RE.finditer(text_raw):
        sva = struct.unpack("<I", m.group(1))[0]
        if ib <= sva < ib + int(pe.OPTIONAL_HEADER.SizeOfImage or len(raw)):
            try:
                soff = int(pe.get_offset_from_rva(sva - ib))
                if 0 <= soff <= len(raw) - 8:
                    seed = struct.unpack_from("<Q", raw, soff)[0]
                    if seed not in (0, _LCG_MASK) and seed not in seen:
                        # Prefer seeds followed by non-trivial bytes / end-of-.data
                        seen.add(seed)
                        cands.append((hex(sva), seed))
            except Exception:
                continue
        if len(cands) >= 24:
            break
    return cands


def _derive_capabilities(texts: List[str], embedded_pes: List[Dict[str, Any]]) -> List[ArtifactCapability]:
    joined = "\n".join(texts).lower()
    caps: List[ArtifactCapability] = []
    if any(k in joined for k in ("ransom", "encrypted!", "pay the ransom", "files are stolen", "decryption id:")):
        caps.append(
            ArtifactCapability(
                indicator="lcg_aplib:ransom_note",
                capability="Embedded ransomware note / extortion instructions recovered from encrypted .data",
                mitre="T1486",
                category="crypto",
                source_ref="aplib_lcg_hunter",
            )
        )
    if any(k in joined for k in ("safeboot network", "bcdedit /set", "bootcfg /raw")):
        caps.append(
            ArtifactCapability(
                indicator="lcg_aplib:safeboot",
                capability="Modifies boot configuration to reboot into Safe Mode with Networking (evades AV/EDR)",
                mitre="T1490",
                category="evasion",
                source_ref="aplib_lcg_hunter",
            )
        )
    if "get-adcomputer" in joined or "invoke-gpupdate" in joined or "grouppolicyrefreshtime" in joined:
        caps.append(
            ArtifactCapability(
                indicator="lcg_aplib:gpo_spread",
                capability="Active Directory / Group Policy mass propagation (Get-ADComputer / Invoke-GPUpdate / GPO XML)",
                mitre="T1484.001",
                category="execution",
                source_ref="aplib_lcg_hunter",
            )
        )
    if "autoadminlogon" in joined or "defaultpassword" in joined or "currentversion\\runonce" in joined:
        caps.append(
            ArtifactCapability(
                indicator="lcg_aplib:autologon_runonce",
                capability="Winlogon AutoAdminLogon / DefaultPassword / RunOnce post-reboot persistence",
                mitre="T1547.001",
                category="persistence",
                source_ref="aplib_lcg_hunter",
            )
        )
    if embedded_pes:
        caps.append(
            ArtifactCapability(
                indicator=f"lcg_aplib:embedded_pe({len(embedded_pes)})",
                capability=f"{len(embedded_pes)} embedded Windows PE stage-2 payload(s) recovered via LCG+aPLib",
                mitre="T1027.002",
                category="injection",
                source_ref="aplib_lcg_hunter",
            )
        )
    return caps


def hunt_aplib_lcg_blobs(raw: bytes) -> Dict[str, Any]:
    """Scan a PE32 binary for XOR+aPLib LCG cipher stubs and decrypt length-prefixed .data blobs."""
    empty: Dict[str, Any] = {
        "detected": False,
        "seed_va": "",
        "seed_hex": "",
        "blob_count": 0,
        "decoded_count": 0,
        "embedded_pe_count": 0,
        "decoded_strings": [],
        "embedded_pes": [],
        "capabilities": [],
    }
    if not raw or len(raw) < 1024 or raw[:2] != b"MZ":
        return empty

    pe = None
    try:
        pe = pefile.PE(data=raw, fast_load=True)
        if int(pe.FILE_HEADER.Machine or 0) != 0x014C:
            return empty
        ib = int(pe.OPTIONAL_HEADER.ImageBase or 0x400000)
        text_sec = None
        data_sec = None
        for sec in pe.sections:
            nm = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace").lower()
            if nm == ".text" and text_sec is None:
                text_sec = sec
            elif nm == ".data" and data_sec is None:
                data_sec = sec
        if not text_sec or not data_sec:
            return empty
        t_off = int(text_sec.PointerToRawData or 0)
        t_sz = int(text_sec.SizeOfRawData or 0)
        d_off = int(data_sec.PointerToRawData or 0)
        d_sz = int(data_sec.SizeOfRawData or 0)
        if t_sz < 64 or d_sz < 64 or t_off + t_sz > len(raw) or d_off + d_sz > len(raw):
            return empty

        text_raw = raw[t_off : t_off + min(t_sz, 512 * 1024)]
        data_end = min(len(raw), d_off + d_sz)

        # Step 1: Confirm presence of 64-bit LCG constants directly OR inside XOR+aPLib cipher stub
        lcg_confirmed = _has_lcg_constants(text_raw)
        if not lcg_confirmed:
            for m in _XOR_STUB_RE.finditer(text_raw):
                va = struct.unpack("<I", m.group(1))[0]
                if not (ib <= va < ib + int(pe.OPTIONAL_HEADER.SizeOfImage or len(raw))):
                    continue
                win = text_raw[m.end() : m.end() + 48]
                mx = _LODSB_XOR_RE.search(win)
                if not mx:
                    continue
                key = mx.group(1)[0]
                try:
                    soff = int(pe.get_offset_from_rva(va - ib))
                    if soff < 4 or soff >= len(raw):
                        continue
                    ln = struct.unpack_from("<I", raw, soff - 4)[0]
                    if 64 <= ln <= 4096 and soff + ln <= len(raw):
                        xdec = bytes(b ^ key for b in raw[soff : soff + ln])
                        unp = aplib_depack(xdec, max_out=32768)
                        if _has_lcg_constants(unp):
                            lcg_confirmed = True
                            break
                except Exception:
                    continue
        if not lcg_confirmed:
            return empty

        # Step 2: Walk length-prefixed blobs starting at .data
        blobs: List[Tuple[int, bytes]] = []
        cur = d_off
        while cur + 4 <= data_end and len(blobs) < 120:
            ln = struct.unpack_from("<I", raw, cur)[0]
            if ln < _MIN_BLOB_LEN or ln > _MAX_BLOB_LEN or cur + 4 + ln > data_end:
                break
            blobs.append((ib + int(data_sec.VirtualAddress or 0) + (cur - d_off) + 4, raw[cur + 4 : cur + 4 + ln]))
            cur += 4 + ln
        if len(blobs) < 3:
            return empty

        # Step 3: Find & validate the 64-bit seed dynamically against the first few blobs
        seed_cands = _find_seed_candidates(pe, raw, text_raw, ib + int(text_sec.VirtualAddress or 0))
        # Also include the word right at .data end (common linker placement)
        if data_end + 8 <= len(raw):
            end_seed = struct.unpack_from("<Q", raw, data_end)[0]
            if end_seed not in (0, _LCG_MASK):
                seed_cands.insert(0, (hex(ib + int(data_sec.VirtualAddress or 0) + d_sz), end_seed))

        chosen_va = ""
        chosen_seed: Optional[int] = None
        best_hits = 0
        probe_blobs = blobs[: min(10, len(blobs))]
        for sva, seed in seed_cands:
            hits = 0
            for _, bdata in probe_blobs:
                pt = decrypt_lcg_interleaved(bdata, seed)
                kind, _ = _is_readable_text(pt)
                if kind:
                    hits += 1
            if hits >= 2 and hits > best_hits:
                best_hits = hits
                chosen_va = sva
                chosen_seed = seed
        if chosen_seed is None:
            return empty

        # Step 4: Decrypt ALL blobs + try aPLib depack on non-plaintext blobs
        decoded_strings: List[Dict[str, str]] = []
        embedded_pes: List[Dict[str, Any]] = []
        all_texts: List[str] = []
        for bva, bdata in blobs:
            pt = decrypt_lcg_interleaved(bdata, chosen_seed)
            # Always try aPLib decompression first when ciphertext holds control bytes
            # (aPLib-compressed ASCII like ransom notes/XML can otherwise look ~88% printable!).
            has_ctrl = any((b < 32 and b not in (9, 10, 13, 0)) for b in pt)
            if has_ctrl:
                try:
                    unp = aplib_depack(pt)
                    if len(unp) >= 32 and unp[:2] == b"MZ":
                        embedded_pes.append({
                            "va": hex(bva),
                            "compressed_size": len(bdata),
                            "unpacked_size": len(unp),
                            "kind": "PE Executable/DLL (aPLib)",
                        })
                        continue
                    if len(unp) > len(pt) * 1.1:
                        ak, atxt = _is_readable_text(unp)
                        if not ak:
                            asc_parts = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e\r\n]{12,}", unp)]
                            u16_parts = [m.group(0).decode("utf-16-le", errors="ignore") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){10,}", unp)]
                            joined_p = "\n".join(asc_parts + u16_parts).strip()
                            if len(joined_p) >= 16:
                                ak, atxt = "aplib_text", joined_p
                        if ak and atxt:
                            decoded_strings.append({"va": hex(bva), "method": f"lcg64_aplib_{ak}", "decoded": atxt[:1000]})
                            all_texts.append(atxt)
                            continue
                except Exception:
                    pass
            kind, txt = _is_readable_text(pt)
            if kind and txt:
                decoded_strings.append({"va": hex(bva), "method": f"lcg64_{kind}", "decoded": txt[:800]})
                all_texts.append(txt)
                continue

        if not decoded_strings and not embedded_pes:
            return empty

        caps = _derive_capabilities(all_texts, embedded_pes)
        return {
            "detected": True,
            "seed_va": chosen_va,
            "seed_hex": hex(chosen_seed),
            "blob_count": len(blobs),
            "decoded_count": len(decoded_strings),
            "embedded_pe_count": len(embedded_pes),
            "decoded_strings": decoded_strings[:80],
            "embedded_pes": embedded_pes[:10],
            "capabilities": caps,
        }
    except Exception:
        return empty
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass
