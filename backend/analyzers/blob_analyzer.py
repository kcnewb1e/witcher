"""Raw binary / unknown blob analyzer: entropy heatmap, XOR string hunter, and embedded magic carver."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, List

from backend.engine.artifact_models import ArtifactEmbeddedCarve, ArtifactEntropyBin

_CARVE_MAGICS = [
    (b"MZ", "PE / DOS Executable", "Embedded Windows EXE/DLL signature"),
    (b"\x7fELF", "ELF Binary", "Embedded Linux ELF/shared object signature"),
    (b"PK\x03\x04", "ZIP / APK / JAR / OOXML", "Embedded ZIP container archive"),
    (b"%PDF-", "PDF Document", "Embedded PDF file"),
    (b"\x1f\x8b\x08", "Gzip Stream", "Embedded Gzip compressed payload"),
    (b"Rar!\x1a\x07", "RAR Archive", "Embedded RAR archive"),
    (b"<?php", "PHP Script", "Embedded PHP script tag"),
    (b"#!/bin/sh", "POSIX Shell Script", "Embedded shell script shebang"),
    (b"#!/bin/bash", "Bash Script", "Embedded bash script shebang"),
]

_XOR_MARKERS = (
    b"http://",
    b"https://",
    b"/bin/sh",
    b"/bin/bash",
    b"/etc/passwd",
    b"/dev/shm/",
    b"powershell",
    b"cmd.exe",
)


def bytes_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def compute_entropy_profile(raw: bytes, num_bins: int = 48) -> List[ArtifactEntropyBin]:
    """Divide file into uniform bins for visual packed/encrypted region heatmap."""
    total = len(raw)
    if total == 0:
        return []
    bins_cnt = min(num_bins, max(1, (total + 63) // 64))
    chunk = max(1, total // bins_cnt)
    out: List[ArtifactEntropyBin] = []
    for i in range(bins_cnt):
        start = i * chunk
        end = total if i == bins_cnt - 1 else min(total, start + chunk)
        seg = raw[start:end]
        out.append(ArtifactEntropyBin(offset=start, size=len(seg), entropy=bytes_entropy(seg)))
    return out


def carve_embedded_magics(raw: bytes, max_hits: int = 12) -> List[ArtifactEmbeddedCarve]:
    """Detect embedded executables, archives, documents, or scripts hidden inside raw blobs/overlays."""
    hits: List[ArtifactEmbeddedCarve] = []
    scan_buf = raw[:16 * 1024 * 1024]
    for magic, mtype, desc in _CARVE_MAGICS:
        idx = 1  # Skip offset 0 (outer file itself)
        while len(hits) < max_hits:
            pos = scan_buf.find(magic, idx)
            if pos == -1:
                break
            idx = pos + max(4, len(magic))
            # Filter noisy 2-byte 'MZ' false positives unless DOS header 'This program' or valid PE offset exists
            if magic == b"MZ":
                if pos + 64 > len(scan_buf):
                    continue
                pe_off = int.from_bytes(scan_buf[pos + 60 : pos + 64], "little")
                if not (64 <= pe_off <= 4096 and pos + pe_off + 4 <= len(scan_buf) and scan_buf[pos + pe_off : pos + pe_off + 4] == b"PE\x00\x00"):
                    continue
            preview_bytes = scan_buf[pos : min(len(scan_buf), pos + 48)]
            ascii_prev = "".join(chr(b) if 32 <= b <= 126 else "." for b in preview_bytes)
            hits.append(
                ArtifactEmbeddedCarve(
                    offset=pos,
                    offset_hex=hex(pos),
                    magic_type=mtype,
                    description=desc,
                    sample_ascii=ascii_prev,
                )
            )
            break
    hits.sort(key=lambda h: h.offset)
    return hits


def hunt_xor_strings(buf: bytes) -> List[Dict[str, str]]:
    """Scan bounded binary slice with single-byte XOR keys (0x01..0xff) for concealed C2/shell strings."""
    slice_buf = buf[:262144]
    if not slice_buf:
        return []
    hits: List[Dict[str, str]] = []
    seen = set()
    for key in range(1, 256):
        xored = bytes(b ^ key for b in slice_buf)
        for marker in _XOR_MARKERS:
            pos = xored.find(marker)
            if pos == -1:
                continue
            start = max(0, pos - 4)
            end = min(len(xored), pos + 96)
            m = re.search(rb"[\x20-\x7e]{7,96}", xored[start:end])
            if m:
                txt = m.group(0).decode("ascii", errors="ignore").strip()
                if txt and txt not in seen:
                    seen.add(txt)
                    hits.append({"xor_key": f"0x{key:02x}", "offset": hex(pos), "recovered": txt[:160]})
            if len(hits) >= 8:
                return hits
    return hits
