"""Air-gapped linux/amd64 Wine + Xvfb + /proc/<pid>/mem unpacker client.

Security invariants:
- Never executes sample bytes on the macOS host OS.
- Runs exclusively in an ephemeral (--rm), air-gapped (--network none), capped container.
- Never mounts workspace secrets or data/ai_config.json into the container.
- Uses ONLY SYS_PTRACE inside the disposable container so wine_unpack.py can read
  /proc/<pid>/mem of its own Wine child process.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_WINE_IMAGE = os.environ.get("WITCHER_VMP_WINE_IMAGE", "witcher-vmp-wine:latest")
MAX_WINE_INPUT_BYTES = 25 * 1024 * 1024
DEFAULT_WINE_TIMEOUT_SEC = 25

# Concurrency guard: prevent multiple heavy Wine (3g RAM, 2 CPU, SYS_PTRACE) containers at once.
def _max_concurrency() -> int:
    try:
        return max(1, min(8, int(os.environ.get("WITCHER_VMP_MAX_CONCURRENCY", "1"))))
    except Exception:
        return 1


_WINE_SEMAPHORE: Optional[asyncio.Semaphore] = None
_WINE_SEMAPHORE_LOOP: Any = None


def _get_wine_semaphore() -> asyncio.Semaphore:
    global _WINE_SEMAPHORE, _WINE_SEMAPHORE_LOOP
    loop = asyncio.get_running_loop()
    if _WINE_SEMAPHORE is None or _WINE_SEMAPHORE_LOOP is not loop:
        _WINE_SEMAPHORE = asyncio.Semaphore(_max_concurrency())
        _WINE_SEMAPHORE_LOOP = loop
    return _WINE_SEMAPHORE


def build_wine_docker_cmd(
    image: str,
    in_dir: str,
    out_dir: str,
    input_name: str,
    timeout_sec: int = DEFAULT_WINE_TIMEOUT_SEC,
    container_name: str = "",
) -> List[str]:
    """Build hardened air-gapped Wine docker run argv."""
    cmd = [
        "docker",
        "run",
        "--rm",
    ]
    if container_name:
        cmd.extend(["--name", container_name])
    cmd.extend([
        "--platform",
        "linux/amd64",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "SYS_PTRACE",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "192",
        "--memory",
        "3g",
        "--cpus",
        "2",
        "--tmpfs",
        "/tmp:size=1280m,exec,mode=1777",
        "-v",
        f"{in_dir}:/in:ro",
        "-v",
        f"{out_dir}:/out:rw",
        image,
        "--input",
        f"/in/{input_name}",
        "--out-dir",
        "/out",
        "--timeout",
        str(int(timeout_sec)),
    ])
    return cmd


def _kill_container(container_name: str) -> None:
    if not container_name:
        return
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return
    try:
        subprocess.run([docker_bin, "rm", "-f", container_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
    except Exception:
        pass


def check_vmp_wine_availability(image: str = DEFAULT_WINE_IMAGE) -> Dict[str, Any]:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {"available": False, "mode": "none", "reason": "Docker CLI tidak ditemukan.", "setup_hint": ""}
    try:
        info = subprocess.run([docker_bin, "info", "--format", "{{.ServerVersion}}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, check=False)
        if info.returncode != 0:
            return {"available": False, "mode": "docker_stopped", "reason": "Docker daemon belum aktif.", "setup_hint": "Jalankan Docker Desktop."}
        ins = subprocess.run([docker_bin, "image", "inspect", image], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3, check=False)
        if ins.returncode != 0:
            return {
                "available": False,
                "mode": "image_missing",
                "reason": f"Image Wine unpacker '{image}' belum di-build.",
                "setup_hint": f"docker build --platform linux/amd64 -t {image} sidecars/vmp_wine",
            }
        return {"available": True, "mode": "docker_wine", "image": image, "reason": "", "setup_hint": ""}
    except Exception as exc:
        return {"available": False, "mode": "error", "reason": type(exc).__name__, "setup_hint": ""}


def _run_wine_sync(
    raw: bytes,
    timeout_sec: int = DEFAULT_WINE_TIMEOUT_SEC,
    image: str = DEFAULT_WINE_IMAGE,
) -> Tuple[Dict[str, Any], Optional[bytes]]:
    if len(raw) > MAX_WINE_INPUT_BYTES:
        return {"engine": "wine_amd64", "status": "error", "detail": "Artifact exceeds 25 MB limit."}, None
    avail = check_vmp_wine_availability(image)
    if not avail["available"]:
        return {"engine": "wine_amd64", "status": "unavailable", "detail": avail.get("reason", ""), "setup_hint": avail.get("setup_hint", "")}, None

    with tempfile.TemporaryDirectory(prefix="witcher_wine_") as tmp:
        in_dir = Path(tmp) / "in"
        out_dir = Path(tmp) / "out"
        in_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        out_dir.chmod(0o700)
        (in_dir / "sample.bin").write_bytes(raw)
        cname = f"witcher-wine-{os.getpid()}-{int(time.time() * 1000) % 1000000}"
        cmd = build_wine_docker_cmd(image, str(in_dir), str(out_dir), "sample.bin", timeout_sec=timeout_sec, container_name=cname)
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout_sec + 25, check=False)
        except subprocess.TimeoutExpired:
            _kill_container(cname)
            return {"engine": "wine_amd64", "status": "timeout", "detail": f"Wine container timed out after {timeout_sec + 25}s."}, None
        except Exception as exc:
            _kill_container(cname)
            return {"engine": "wine_amd64", "status": "error", "detail": type(exc).__name__}, None

        res_file = out_dir / "result.json"
        if not res_file.exists() or res_file.is_symlink():
            err_tail = proc.stderr.decode("utf-8", errors="ignore")[-260:]
            return {"engine": "wine_amd64", "status": "error", "detail": f"No safe result.json (exit={proc.returncode}): {err_tail}"}, None
        if res_file.stat().st_size > 8 * 1024 * 1024:
            return {"engine": "wine_amd64", "status": "error", "detail": "result.json exceeds 8 MB limit."}, None

        data = json.loads(res_file.read_text(encoding="utf-8"))
        unpacked_bytes: Optional[bytes] = None
        dump_file = out_dir / "unpacked_dump.exe"
        if (not dump_file.is_symlink()) and dump_file.exists() and 64 < dump_file.stat().st_size <= 64 * 1024 * 1024:
            unpacked_bytes = dump_file.read_bytes()
        data["unpacked_pe_path"] = ""
        return data, unpacked_bytes


async def run_vmp_wine_unpack(
    raw: bytes,
    timeout_sec: int = DEFAULT_WINE_TIMEOUT_SEC,
    image: str = DEFAULT_WINE_IMAGE,
) -> Tuple[Dict[str, Any], Optional[bytes]]:
    sem = _get_wine_semaphore()
    try:
        await asyncio.wait_for(sem.acquire(), timeout=min(30, max(5, int(timeout_sec))))
    except asyncio.TimeoutError:
        return {
            "engine": "wine_amd64",
            "status": "busy",
            "detail": "Wine unpacker sedang penuh (concurrency limit). Coba lagi beberapa saat.",
        }, None
    try:
        return await asyncio.to_thread(_run_wine_sync, raw, timeout_sec, image)
    finally:
        sem.release()
