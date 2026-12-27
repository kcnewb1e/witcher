"""Unit tests for generic Android APK deobfuscation & steganography helpers."""

from __future__ import annotations

import asyncio
import io
import pathlib
import tempfile
import zipfile

from backend.analyzers.apk_deobf import (
    carve_png_trailers,
    decode_hex_xor_constants,
    decode_stringfog_calls,
)
from backend.engine.artifact_analyzer import _URL_RE, analyze_artifact_flow


def test_carve_png_trailers_survives_malformed_chunks() -> None:
    # Minimal PNG header + malformed chunk + IEND + CRC + 2048-byte encrypted trailer
    png_head = b"\x89PNG\r\n\x1a\n" + b"\xff\xff\xff\xffFAKE" + b"IEND" + b"\xae\x42\x60\x82"
    trailer = b"\xde\xad\xbe\xef" * 512
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("res/drawable/stego.png", png_head + trailer)
        zf.writestr("res/drawable/clean.png", png_head)

    with zipfile.ZipFile(io.BytesIO(buf.getvalue()), "r") as zf:
        hits = carve_png_trailers(zf, min_trailer_bytes=1024)
    assert len(hits) == 1
    assert hits[0]["entry"] == "res/drawable/stego.png"
    assert hits[0]["trailer_size"] == 2048
    assert hits[0]["trailer_magic"].startswith("deadbeef")


def test_decode_stringfog_calls_extracts_ws_and_ip() -> None:
    key = [0x5A, 0x33, 0x71, 0x12]
    ws_url = "ws://198.51.100.10:8080/gate"
    enc_signed = [((ord(c) ^ key[i % len(key)]) + 128) % 256 - 128 for i, c in enumerate(ws_url)]
    java_code = (
        "package com.test.rat;\n"
        "public class C2 {\n"
        f"  String u = x.y.d(new byte[]{{{', '.join(map(str, enc_signed))}}}, new byte[]{{{', '.join(map(str, key))}}});\n"
        "}\n"
    )
    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td) / "com" / "test" / "rat" / "C2.java"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(java_code, encoding="utf-8")
        res = decode_stringfog_calls(pathlib.Path(td))
    assert res["matched_calls"] == 1
    assert "ws://198.51.100.10:8080/gate" in res["urls"]
    assert "198.51.100.10:8080" in res["ips"]


def test_decode_hex_xor_constants() -> None:
    # "assets.dat" XORed with 0x42
    plain = b"assets.dat"
    hx = (bytes([0x42]) + bytes(b ^ 0x42 for b in plain)).hex()
    java = f'private static final String HA = "{hx}";'
    hits = decode_hex_xor_constants(java)
    assert any(val == "assets.dat" for _, val in hits)


def test_url_regex_captures_websocket_urls() -> None:
    sample = "connect to ws://198.51.100.10:8080/ and wss://c2.example.invalid/ws/tunnel"
    found = _URL_RE.findall(sample)
    assert "ws://198.51.100.10:8080/" in found
    assert "wss://c2.example.invalid/ws/tunnel" in found


def test_apk_encrypted_blind_spot_sets_network_blind_spot() -> None:
    import os

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00android.permission.INTERNET\x00")
        zf.writestr("classes.dex", b"dex\n038\x00Ldalvik/system/InMemoryDexClassLoader;\x00")
        zf.writestr("assets/secret.bin", os.urandom(128 * 1024))
    rec = asyncio.run(analyze_artifact_flow(buf.getvalue(), "locked.apk", store=None))
    assert rec.network_blind_spot.get("active") is True
    assert rec.network_blind_spot.get("blind_spot_type") == "encrypted_apk_asset"
