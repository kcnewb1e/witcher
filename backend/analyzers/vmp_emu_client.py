"""Isolated Docker client wrapper for Tier 2 VMProtect/Packer Unicorn emulation unpacker.

Security invariants:
- Never executes sample bytes on the host OS kernel.
- Runs exclusively in an air-gapped container (--network none --read-only --cap-drop ALL
  --security-opt no-new-privileges --pids-limit 64 --memory 1g --cpus 1 --tmpfs /tmp:size=128m).
- Never mounts workspace secrets or data/ai_config.json into the container.
- Reports honest availability diagnostics when Docker daemon or image is absent.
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

DEFAULT_IMAGE = os.environ.get("WITCHER_VMP_EMU_IMAGE", "witcher-vmp-emu:latest")
MAX_EMU_INPUT_BYTES = 25 * 1024 * 1024
DEFAULT_TIMEOUT_SEC = 45
DEFAULT_MAX_INSNS = 500_000_000

# Concurrency guard: prevent multiple heavy Unicorn emulation containers at once.
def _max_concurrency() -> int:
    try:
        return max(1, min(8, int(os.environ.get("WITCHER_VMP_MAX_CONCURRENCY", "1"))))
    except Exception:
        return 1


_EMU_SEMAPHORE: Optional[asyncio.Semaphore] = None
_EMU_SEMAPHORE_LOOP: Any = None


def _get_emu_semaphore() -> asyncio.Semaphore:
    global _EMU_SEMAPHORE, _EMU_SEMAPHORE_LOOP
    loop = asyncio.get_running_loop()
    if _EMU_SEMAPHORE is None or _EMU_SEMAPHORE_LOOP is not loop:
        _EMU_SEMAPHORE = asyncio.Semaphore(_max_concurrency())
        _EMU_SEMAPHORE_LOOP = loop
    return _EMU_SEMAPHORE


def build_docker_run_cmd(
    image: str,
    in_dir: str,
    out_dir: str,
    input_name: str,
    max_insns: int = DEFAULT_MAX_INSNS,
    timeout_sec: int = DEFAULT_TIMEOUT_SEC,
    container_name: str = "",
) -> List[str]:
    """Build hardened air-gapped docker run argv (exposed for security unit tests)."""
    cmd = [
        "docker",
        "run",
        "--rm",
    ]
    if container_name:
        cmd.extend(["--name", container_name])
    cmd.extend([
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "64",
        "--memory",
        "1g",
        "--cpus",
        "1",
        "--tmpfs",
        "/tmp:size=128m,noexec,nosuid,nodev",
        "-v",
        f"{in_dir}:/in:ro",
        "-v",
        f"{out_dir}:/out:rw",
        image,
        "--input",
        f"/in/{input_name}",
        "--out-dir",
        "/out",
        "--max-insns",
        str(int(max_insns)),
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


def check_vmp_emu_availability(image: str = DEFAULT_IMAGE) -> Dict[str, Any]:
    """Check whether Docker daemon and sidecar image are ready without hanging."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {
            "available": False,
            "mode": "none",
            "reason": "Docker CLI tidak ditemukan di host.",
            "setup_hint": "Instal Docker Desktop lalu jalankan: docker build -t witcher-vmp-emu:latest sidecars/vmp_emu",
        }
    try:
        info = subprocess.run(
            [docker_bin, "info", "--format", "{{.ServerVersion}}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=3,
            check=False,
        )
        if info.returncode != 0:
            return {
                "available": False,
                "mode": "docker_stopped",
                "reason": "Docker daemon belum aktif.",
                "setup_hint": "Jalankan Docker Desktop, lalu build image: docker build -t witcher-vmp-emu:latest sidecars/vmp_emu",
            }
        inspect = subprocess.run(
            [docker_bin, "image", "inspect", image],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=False,
        )
        if inspect.returncode != 0:
            return {
                "available": False,
                "mode": "image_missing",
                "reason": f"Image sidecar '{image}' belum di-build.",
                "setup_hint": f"Build sekali: docker build -t {image} sidecars/vmp_emu",
            }
        return {"available": True, "mode": "docker", "image": image, "reason": "", "setup_hint": ""}
    except Exception as exc:
        return {
            "available": False,
            "mode": "error",
            "reason": f"Gagal memeriksa Docker: {type(exc).__name__}",
            "setup_hint": f"Pastikan Docker aktif lalu build: docker build -t {image} sidecars/vmp_emu",
        }


def _run_emulation_sync(
    raw: bytes,
    timeout_sec: int = DEFAULT_TIMEOUT_SEC,
    max_insns: int = DEFAULT_MAX_INSNS,
    image: str = DEFAULT_IMAGE,
) -> Tuple[Dict[str, Any], Optional[bytes]]:
    if len(raw) > MAX_EMU_INPUT_BYTES:
        return {
            "status": "error",
            "detail": f"Artifact melebihi batas emulasi {MAX_EMU_INPUT_BYTES // (1024 * 1024)} MB.",
        }, None

    avail = check_vmp_emu_availability(image)
    if not avail["available"]:
        return {
            "status": "unavailable",
            "mode": avail.get("mode", "unavailable"),
            "detail": avail.get("reason", "Emulation sidecar tidak tersedia."),
            "setup_hint": avail.get("setup_hint", ""),
        }, None

    with tempfile.TemporaryDirectory(prefix="witcher_vmp_") as tmp:
        in_dir = Path(tmp) / "in"
        out_dir = Path(tmp) / "out"
        in_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        sample_path = in_dir / "sample.bin"
        sample_path.write_bytes(raw)
        cname = f"witcher-emu-{os.getpid()}-{int(time.time() * 1000) % 1000000}"
        cmd = build_docker_run_cmd(
            image=image,
            in_dir=str(in_dir),
            out_dir=str(out_dir),
            input_name="sample.bin",
            max_insns=max_insns,
            timeout_sec=timeout_sec,
            container_name=cname,
        )
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_sec + 15,
                check=False,
            )
        except subprocess.TimeoutExpired:
            _kill_container(cname)
            return {"status": "timeout", "detail": f"Container melewati batas waktu {timeout_sec + 15}s."}, None
        except Exception as exc:
            _kill_container(cname)
            return {"status": "error", "detail": f"Gagal menjalankan container: {type(exc).__name__}"}, None

        res_file = out_dir / "result.json"
        if not res_file.exists() or res_file.is_symlink():
            err_tail = proc.stderr.decode("utf-8", errors="ignore")[-240:]
            return {
                "status": "error",
                "detail": f"Sidecar selesai tanpa result.json aman (exit={proc.returncode}): {err_tail}",
            }, None
        if res_file.stat().st_size > 8 * 1024 * 1024:
            return {"status": "error", "detail": "result.json exceeds 8 MB limit."}, None

        data = json.loads(res_file.read_text(encoding="utf-8"))
        unpacked_bytes: Optional[bytes] = None
        dump_file = out_dir / "unpacked_dump.exe"
        if (not dump_file.is_symlink()) and dump_file.exists() and 64 < dump_file.stat().st_size <= 64 * 1024 * 1024:
            unpacked_bytes = dump_file.read_bytes()
        data["unpacked_pe_path"] = ""
        return data, unpacked_bytes


async def run_vmp_emulation(
    raw: bytes,
    timeout_sec: int = DEFAULT_TIMEOUT_SEC,
    max_insns: int = DEFAULT_MAX_INSNS,
    image: str = DEFAULT_IMAGE,
) -> Tuple[Dict[str, Any], Optional[bytes]]:
    sem = _get_emu_semaphore()
    try:
        await asyncio.wait_for(sem.acquire(), timeout=min(30, max(5, int(timeout_sec))))
    except asyncio.TimeoutError:
        return {
            "status": "busy",
            "mode": "busy",
            "detail": "Emulation sidecar sedang penuh (concurrency limit). Coba lagi beberapa saat.",
        }, None
    try:
        return await asyncio.to_thread(_run_emulation_sync, raw, timeout_sec, max_insns, image)
    finally:
        sem.release()
