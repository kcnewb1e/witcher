"""Unit and integration tests for read-only Android APK / DEX analyzer."""

from __future__ import annotations

import asyncio
import io
import os
import zipfile

from backend.analyzers.apk_analyzer import analyze_apk_bytes, is_apk_bytes
from backend.engine.artifact_analyzer import analyze_artifact_flow


def _build_synthetic_dropper_apk() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        # Fake binary AXML containing dangerous permissions
        manifest = b"\x03\x00\x08\x00" + b"android.permission.REQUEST_INSTALL_PACKAGES\x00android.permission.BIND_VPN_SERVICE\x00"
        zf.writestr("AndroidManifest.xml", manifest)
        # Stub DEX containing dropper APIs and reference to encrypted asset
        dex = (
            b"dex\n038\x00"
            + b"Lcom/evil/dropper/MainActivity;\x00"
            + b"Ldalvik/system/InMemoryDexClassLoader;\x00"
            + b"Ljavax/crypto/Cipher;\x00"
            + b"Ljavax/crypto/spec/SecretKeySpec;\x00"
            + b"Landroid/content/pm/PackageInstaller$Session;\x00"
            + b"Landroid/net/VpnService;\x00"
            + b"analytics.cache\x00"
            + b"https://c2-test.example.invalid/gate\x00"
        )
        zf.writestr("classes.dex", dex)
        # High-entropy stage-2 encrypted payload (>20% of APK, >=64KB)
        zf.writestr("assets/analytics.cache", os.urandom(128 * 1024))
        zf.writestr("assets/res.dat", b"k")
        # Spoofed decoy entry path
        zf.writestr("res/layout/000/c.class", b"\xca\xfe\xba\xbe")
    return buf.getvalue()


def test_is_apk_bytes_detection() -> None:
    apk = _build_synthetic_dropper_apk()
    assert is_apk_bytes(apk) is True

    plain_zip = io.BytesIO()
    with zipfile.ZipFile(plain_zip, "w") as zf:
        zf.writestr("readme.txt", b"hello")
    assert is_apk_bytes(plain_zip.getvalue()) is False
    assert is_apk_bytes(b"not a zip") is False


def test_analyze_apk_bytes_extracts_dropper_signals() -> None:
    apk = _build_synthetic_dropper_apk()
    res = analyze_apk_bytes(apk, "dropper.apk")
    assert res is not None
    assert res["ecosystem"] == "android-apk"
    assert "Dropper Stub" in res["file_kind"]

    cap_inds = {c.indicator for c in res["capabilities"]}
    assert "InMemoryDexClassLoader" in cap_inds
    assert "PackageInstaller$Session" in cap_inds
    assert "VpnService" in cap_inds
    assert "REQUEST_INSTALL_PACKAGES" in cap_inds
    assert "assets/analytics.cache" in cap_inds
    assert len(res["blind_spots"]) == 1
    assert res["blind_spots"][0]["referenced_in_dex"] is True
    assert "c2-test.example.invalid" in " ".join(res["urls_found"])
    assert res["header_meta"]["apk"]["spoofed_path_count"] == 1


def test_artifact_flow_runs_apk_pipeline_without_peb_false_positive() -> None:
    apk = _build_synthetic_dropper_apk()
    rec = asyncio.run(analyze_artifact_flow(apk, "dropper.apk", store=None))
    assert rec.ecosystem == "android-apk"
    assert rec.risk_score >= 60

    cap_inds = {c.indicator for c in rec.capabilities}
    assert "zero_imports+high_entropy" not in cap_inds
    assert "InMemoryDexClassLoader" in cap_inds

    stages = {s["stage"]: s for s in (rec.header_meta.get("pipeline_stages") or [])}
    assert "apk_dex" in stages
    assert stages["apk_dex"]["status"] == "alert"
