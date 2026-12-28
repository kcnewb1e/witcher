"""Shared client helpers for delegating static RE tools to the isolated re-sandbox sidecar.

Used automatically when host CLI binaries (upx, dexdump, jadx) are absent and
WITCHER_RE_SANDBOX_URL is configured (e.g. inside Docker Compose).
"""

from __future__ import annotations

import os
import pathlib
from typing import Dict, List, Optional, Tuple

import httpx


def sandbox_base_url() -> str:
    return os.getenv("WITCHER_RE_SANDBOX_URL", "").strip().rstrip("/")


def sandbox_upx_decompress(raw: bytes, max_out: int = 64 * 1024 * 1024) -> Tuple[Optional[bytes], str]:
    """Ask re-sandbox to statically decompress a UPX-packed binary."""
    base = sandbox_base_url()
    if not base:
        return None, "no_sandbox"
    try:
        with httpx.Client(timeout=35.0) as client:
            with client.stream(
                "POST",
                f"{base}/unpack/upx",
                content=raw,
                headers={"Content-Type": "application/octet-stream"},
            ) as resp:
                if resp.status_code != 200:
                    body = resp.read().decode("utf-8", errors="ignore")[:140]
                    return None, f"http_{resp.status_code}: {body}"
                chunks: List[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > max_out:
                        return None, f"exceeds_{max_out}"
                    chunks.append(chunk)
                return b"".join(chunks), "ok"
    except Exception as exc:
        return None, str(exc)[:120]


def sandbox_dexdump(dex_bytes: bytes) -> Optional[str]:
    """Ask re-sandbox to run dexdump -d on a small DEX buffer."""
    base = sandbox_base_url()
    if not base or not dex_bytes or len(dex_bytes) > 4 * 1024 * 1024:
        return None
    try:
        resp = httpx.post(
            f"{base}/dexdump",
            content=dex_bytes,
            headers={"Content-Type": "application/octet-stream"},
            timeout=22.0,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        out = data.get("stdout") if isinstance(data, dict) else None
        return str(out) if out else None
    except Exception:
        return None


def sandbox_jadx(dex_bytes: bytes) -> Optional[List[Dict[str, str]]]:
    """Ask re-sandbox to decompile a small DEX buffer via jadx --no-res."""
    base = sandbox_base_url()
    if not base or not dex_bytes or len(dex_bytes) > 4 * 1024 * 1024:
        return None
    try:
        resp = httpx.post(
            f"{base}/jadx",
            content=dex_bytes,
            headers={"Content-Type": "application/octet-stream"},
            timeout=30.0,
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        files = data.get("files") if isinstance(data, dict) else None
        if not isinstance(files, list) or not files:
            return None
        safe_files: List[Dict[str, str]] = []
        for item in files[:80]:
            if not isinstance(item, dict):
                continue
            rel = str(item.get("path") or "").strip()
            content = item.get("content")
            if not rel or rel.startswith("/") or ".." in pathlib.PurePosixPath(rel).parts or not isinstance(content, str):
                continue
            safe_files.append({"path": rel, "content": content})
        return safe_files or None
    except Exception:
        return None
