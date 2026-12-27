"""Unit tests for generic Dalvik byte-transform asset unpacker."""

from __future__ import annotations

import gzip
import struct

from backend.analyzers.dalvik_unpacker import apply_byte_ops, execute_recipe, parse_dalvik_asset_recipes


def test_parse_and_execute_generic_dalvik_recipe() -> None:
    # Build synthetic dexdump block with arbitrary asset name and op order:
    # skipBytes(12) + readInt() + xor(0x55) + add(17) + GZIP
    fake_dexdump = """
001000: |[001000] com.example.stub.Loader.attachBaseContext:(Landroid/content/Context;)V
001010: const-string v1, "mystery_blob.dat" // string@0001
001014: invoke-virtual {v0, v1}, Landroid/content/res/AssetManager;.open:(Ljava/lang/String;)Ljava/io/InputStream;
001018: const/16 v0, #int 12 // #0c
00101c: invoke-virtual {v1, v0}, Ljava/io/DataInputStream;.skipBytes:(I)I
001020: invoke-virtual {v1}, Ljava/io/DataInputStream;.readInt:()I
001024: xor-int/lit8 v5, v5, #int 85 // #55
001028: add-int/lit8 v5, v5, #int 17 // #11
00102c: add-int/lit8 v4, v4, #int 1 // #01
001030: new-instance v1, Ljava/util/zip/GZIPInputStream;
"""
    recipes = parse_dalvik_asset_recipes(fake_dexdump)
    assert len(recipes) == 1
    r = recipes[0]
    assert r["asset"] == "mystery_blob.dat"
    assert r["skip_bytes"] == 12
    assert r["has_read_int"] is True
    assert r["uses_gzip"] is True
    assert r["ops"] == [("xor-int/lit8", 85), ("add-int/lit8", 17)]

    # Encrypt a synthetic DEX with the INVERSE transform: sub(17) then xor(0x55)
    plain_dex = b"dex\n038\x00" + b"https://beacon.example.invalid/stat?id=1" + b"\x00" * 64
    gz = gzip.compress(plain_dex)
    inv_lut = bytes((((b - 17) & 0xFF) ^ 0x55) & 0xFF for b in range(256))
    enc_body = gz.translate(inv_lut)
    raw_asset = b"\xaa" * 12 + struct.pack(">I", len(enc_body)) + enc_body

    res = execute_recipe(raw_asset, r)
    assert res is not None
    out, desc = res
    assert out == plain_dex
    assert "skip(12)" in desc
    assert "gzip" in desc


def test_apply_byte_ops_signed_three_step() -> None:
    # Verify Java signed-byte semantics: xor(0x33) -> add(-123) -> xor(0x91)
    ops = [("xor-int/lit8", 0x33), ("add-int/lit8", -123), ("xor-int/lit16", 0x91)]
    plain = b"\x1f\x8b\x08\x00hello"
    # Invert
    inv = bytes(((((b ^ 0x91) + 123) & 0xFF) ^ 0x33) & 0xFF for b in plain)
    assert apply_byte_ops(inv, ops) == plain
