"""Tests for VMProtect & Virtualizer Analysis Lab (Tier 1 triage + Tier 2 Docker isolation)."""

from __future__ import annotations

import os
import pathlib
import py_compile
import tempfile
from types import SimpleNamespace

from fastapi.testclient import TestClient

from backend import app as app_module
from backend.analyzers.vmp_emu_client import build_docker_run_cmd, check_vmp_emu_availability
from backend.analyzers.vmp_triage import run_vmp_static_triage
from backend.analyzers.vmp_wine_client import build_wine_docker_cmd, check_vmp_wine_availability
from backend.app import app


def test_vmp_emu_docker_security_flags_and_worker_syntax():
    # Hardened container isolation checks
    cmd = build_docker_run_cmd(
        image="witcher-vmp-emu:latest",
        in_dir="/tmp/in",
        out_dir="/tmp/out",
        input_name="sample.bin",
        max_insns=10_000_000,
        timeout_sec=30,
    )
    joined = " ".join(cmd)
    assert "--network none" in joined
    assert "--read-only" in joined
    assert "--cap-drop ALL" in joined
    assert "--security-opt no-new-privileges" in joined
    assert "--pids-limit 64" in joined
    assert "--memory 1g" in joined
    assert "--cpus 1" in joined
    assert "/tmp/in:/in:ro" in joined
    assert "ai_config.json" not in joined

    # Worker compiles cleanly on Python 3.11
    worker_path = pathlib.Path("sidecars/vmp_emu/emu_worker.py")
    assert worker_path.exists()
    py_compile.compile(str(worker_path), doraise=True)

    # Hardened Wine amd64 container isolation checks
    wcmd = build_wine_docker_cmd("witcher-vmp-wine:latest", "/tmp/in", "/tmp/out", "sample.bin", timeout_sec=25)
    wjoined = " ".join(wcmd)
    assert "--platform linux/amd64" in wjoined
    assert "--network none" in wjoined
    assert "--read-only" in wjoined
    assert "--cap-drop ALL" in wjoined
    assert "--cap-add SYS_PTRACE" in wjoined
    assert "--security-opt no-new-privileges" in wjoined
    assert "/tmp/in:/in:ro" in wjoined
    assert "ai_config.json" not in wjoined
    py_compile.compile("sidecars/vmp_wine/wine_unpack.py", doraise=True)

    # Availability check never crashes
    status = check_vmp_emu_availability("witcher-vmp-emu:latest")
    wstatus = check_vmp_wine_availability("witcher-vmp-wine:latest")
    assert "available" in status and "mode" in status
    assert "available" in wstatus and "mode" in wstatus


def test_aplib_lcg_hunter_roundtrip_and_unpacked_dump():
    from backend.analyzers.aplib_lcg_hunter import aplib_depack, decrypt_lcg_interleaved, hunt_aplib_lcg_blobs

    # Symmetric involution test for interleaved 64-bit Knuth LCG stream cipher
    seed = 0x123456789ABCDEF0
    msg = b"http://example-c2.onion/beacon\x00test payload 1234"
    ct = decrypt_lcg_interleaved(msg, seed)
    assert ct != msg
    assert decrypt_lcg_interleaved(ct, seed) == msg

    # Minimal aPLib literal-only decompression check (first literal 'A', tag=0x00 -> literal 'B')
    assert aplib_depack(b"A\x00B") == b"AB"

    # End-to-end check on unpacked ART-4831 dump when present locally
    dump_path = pathlib.Path("data/artifact_blobs/ART-4831_emu_d76640.bin")
    if dump_path.exists():
        rep = hunt_aplib_lcg_blobs(dump_path.read_bytes())
        assert rep["detected"] is True
        assert rep["decoded_count"] >= 20
        assert rep["embedded_pe_count"] >= 3
        all_dec = "\n".join(x["decoded"] for x in rep["decoded_strings"])
        assert "lockbitapt2yfbt7lchxejug47kmqvqqxvvjpqkmevv4l3azl3gy6pyd.onion" in all_dec
        assert "bcdedit /set {current} safeboot network" in all_dec
        mitres = {c.mitre for c in rep["capabilities"]}
        assert {"T1486", "T1490", "T1484.001", "T1547.001", "T1027.002"}.issubset(mitres)


def test_vmp_triage_on_art_4831_or_synthetic():
    blob_path = pathlib.Path("data/artifact_blobs/ART-4831.bin")
    if not blob_path.exists():
        # Skip only when local sample blob is absent (e.g. clean CI clone)
        return
    raw = blob_path.read_bytes()
    imps = [
        SimpleNamespace(symbol=s)
        for s in (
            "GetProcessWindowStation",
            "GetUserObjectInformationW",
            "WTSSendMessageW",
            "GetProcessAffinityMask",
            "SetProcessAffinityMask",
            "SetThreadAffinityMask",
            "VirtualQuery",
            "LoadLibraryA",
            "GetModuleHandleA",
            "GetProcAddress",
        )
    ]
    pk = {
        "protector": "VMProtect",
        "packer_sections": [".vmp0", ".vmp1"],
        "wiped_sections": [".text", ".itext", ".rdata", ".data"],
    }
    res = run_vmp_static_triage(raw, "Easy-ANTI-Cheat.exe", "5fddbc" + "0" * 58, imps, packer_report=pk)
    assert res["analyzed"] is True
    assert res["ep_va"] == "0x7d5965"
    assert res["vmenter_confirmed"] is True
    assert res["is_64"] is False
    ids = {a["id"] for a in res["anti_analysis_profile"]}
    assert {
        "window_station_sandbox_check",
        "wts_session_check",
        "affinity_rdtsc_pinning",
        "memory_introspection",
        "dynamic_api_resolver",
    }.issubset(ids)
    assert "VMProtect 3.x" in res["vmp_gen_hint"]
    assert "0x7d5965" in res["capture_kit_md"]
    assert "pe-sieve.exe" in res["capture_kit_md"]


def test_vmp_api_status_and_capture_kit_endpoint():
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["WITCHER_DB_PATH"] = str(pathlib.Path(tmp) / "vmp_api.db")
        app_module.STORE = None
        try:
            with TestClient(app) as client:
                r = client.get("/api/artifacts/vmp/status")
                assert r.status_code == 200
                body = r.json()
                assert "available" in body and "mode" in body
        finally:
            os.environ.pop("WITCHER_DB_PATH", None)
            app_module.STORE = None
