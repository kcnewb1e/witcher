"""Tests for static UPX auto-unpack helpers and Base64 ZIP/JAR carving."""

from __future__ import annotations

import base64
import io
import zipfile

from backend.analyzers.unpack_engine import (
    _classify_unpacked_bytes,
    _find_upx_binary,
    run_auto_unpack,
)


def test_classify_java_class_bytecode() -> None:
    fake_class = b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + b"A" * 64
    assert _classify_unpacked_bytes(fake_class) == "Java Class Bytecode"


def test_find_upx_binary_returns_str_or_none() -> None:
    res = _find_upx_binary()
    assert res is None or (isinstance(res, str) and res.endswith("upx"))


def test_run_auto_unpack_carves_embedded_base64_jar() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n")
        zf.writestr(
            "FlinkAgentJob.class",
            b"\xca\xfe\xba\xbe\x00\x00\x00\x3dhttps://example.invalid/stage.sh" + b"\x00" * 64,
        )
    b64_jar = base64.b64encode(buf.getvalue())
    host_blob = b"\x7fELF" + b"\x00" * 128 + b64_jar + b"\nfunction beacon(e){}"

    recovered, attempts = run_auto_unpack(
        raw=host_blob,
        sections=[],
        resources=[],
        overlay_off=0,
        overlay_size=0,
        upx_hint=False,
    )
    strategies = [r[0] for r in recovered]
    assert "base64_zip_carve" in strategies
    assert "base64_zip_member" in strategies
    assert any(a.strategy == "base64_zip_carve" and a.status == "success" for a in attempts)


def test_scan_embedded_templates_and_obf_detects_key_modules() -> None:
    from backend.engine.artifact_analyzer import _scan_embedded_templates_and_obf

    synthetic = (
        b"\xff Go buildinf:\x08\x02\x07unknown\x00"
        b' {"randomx":{},"donate-level":0,"pools":[]} '
        b"HSQLMetadataStorage_-SchemaMismatchException "
        b"ec2DescribeInstancesResponse "
        b'function beacon(e){"/b.gif?e="} copyText( '
        b"__BASE__ __FALLBACK__ child_process "
        b'json:"msg_id" json:"encrypt_public_key"'
        + b"\x00" * 1024
    )
    caps = []
    layers = []
    hm = {}
    _scan_embedded_templates_and_obf(synthetic, caps, layers, hm)
    inds = {c.indicator for c in caps}
    assert {
        "garble_obfuscation",
        "xmrig_config_template",
        "teamcity_xstream_rce",
        "aws_ec2_recon",
        "clickfix_lure",
        "nodejs_dropper_template",
        "c2_json_protocol",
    }.issubset(inds)
    assert hm.get("go_garble_suspected") is True
    assert len(layers) == 1

