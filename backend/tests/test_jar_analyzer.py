"""Unit tests for pure-Python JAR analyzer & OS-seeded Java Random XOR config recovery."""

from __future__ import annotations

import io
import json
import struct
import zipfile

from backend.analyzers.jar_analyzer import (
    _extract_wildcard_ips,
    _java_random_xor,
    analyze_jar_bytes,
)


def _minimal_class(utf8_vals: list[str], class_names: list[str] | None = None) -> bytes:
    """Build minimal valid JVM class v65 with Utf8/String/Class constant-pool entries."""
    class_names = class_names or []
    cp_count = 1 + len(utf8_vals) * 2 + len(class_names) * 2
    out = bytearray(b"\xca\xfe\xba\xbe")
    out.extend(struct.pack(">HH", 0, 65))
    out.extend(struct.pack(">H", cp_count))
    idx = 1
    for s in utf8_vals:
        b = s.encode("utf-8")
        out.append(1)
        out.extend(struct.pack(">H", len(b)))
        out.extend(b)
        u_idx = idx
        idx += 1
        out.append(8)
        out.extend(struct.pack(">H", u_idx))
        idx += 1
    for cn in class_names:
        b = cn.encode("utf-8")
        out.append(1)
        out.extend(struct.pack(">H", len(b)))
        out.extend(b)
        u_idx = idx
        idx += 1
        out.append(7)
        out.extend(struct.pack(">H", u_idx))
        idx += 1
    out.extend(b"\x00" * 16)
    return bytes(out)


def test_extract_wildcard_ips_sslip_nip() -> None:
    assert _extract_wildcard_ips("http://45-156-87-88.sslip.io:6767/api") == ["45.156.87.88:6767"]
    assert _extract_wildcard_ips("https://195.160.221.203.nip.io/") == ["195.160.221.203"]


def test_jar_analyzer_decrypts_java_random_xor_dat_config() -> None:
    plaintext = b"AUTO|http://45-156-87-88.sslip.io:6767|deadbeef12345678|~1.21.11"
    enc_dat = _java_random_xor(plaintext, "Windows;\\\r\n")
    loader_cls = _minimal_class(
        ["/api/mod/runtime-auto?auto_key=", "SecurityHealthHost", "nextInt", "hashCode", "exec"],
        ["java/util/Random", "java/lang/Runtime"],
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\n")
        zf.writestr("fabric.mod.json", json.dumps({"name": "FakeMod", "version": "1.0.0", "authors": ["Test"], "entrypoints": {"client": ["com.test.Loader"]}}))
        zf.writestr("com/test/Loader.class", loader_cls)
        zf.writestr("assets/fakemod/client.dat", enc_dat)

    res = analyze_jar_bytes(buf.getvalue(), "fakemod.jar")
    assert res is not None
    assert "http://45-156-87-88.sslip.io:6767" in res["urls"]
    assert any("runtime-auto?auto_key=deadbeef12345678" in u for u in res["urls"])
    assert "45.156.87.88:6767" in res["ips"]
    inds = {c.indicator for c in res["capabilities"]}
    assert "encrypted_jar_c2_config" in inds
    assert "java_random_xor_evasion" in inds
    assert "java_runtime_exec" in inds
    assert any("Java Random XOR Config" in l.layer for l in res["decoded_layers"])


def test_jvm_clinit_decoder_recovers_xor_mul_string_table() -> None:
    from backend.analyzers.jvm_clinit_decoder import _reconstruct_obfuscated_strings, extract_clinit_xor_string_tables

    rec = _reconstruct_obfuscated_strings(
        "https\n://vo\nidrat\n.st\n/static/pn/x.exe\n\nMicrosoftEdgeUpdate.exe\nhttps://|\nntfy.sh/|\njava.lang.|ProcessBuilder"
    )
    assert "https://voidrat.st/static/pn/x.exe" in rec["urls"]
    assert "https://voidrat" not in rec["urls"]
    assert any("ntfy.sh" in u for u in rec["urls"])

    # Build a synthetic .class with <clinit> byte[] K, B and ([B)[B decoder using mul=157
    key = b"\xcf\x13\x50\x58"
    plain = b"https\n://evil\n.example\n/stage.exe\njava.lang.|ProcessBuilder"
    enc = bytes((plain[i] ^ key[i & 3] ^ (i * 157)) & 0xFF for i in range(len(plain)))

    def emit_byte_array(data: bytes) -> bytes:
        b = bytearray([0x11]) + struct.pack(">h", len(data)) + bytearray([0xBC, 8])  # sipush len; newarray byte
        for idx, val in enumerate(data):
            sval = val - 256 if val >= 128 else val
            b.extend([0x59, 0x11])
            b.extend(struct.pack(">h", idx))
            b.extend([0x10, sval & 0xFF, 0x54])  # dup; sipush idx; bipush val; bastore
        b.extend([0xB3, 0x00, 0x01])  # putstatic #1
        return bytes(b)

    clinit_code = emit_byte_array(key) + emit_byte_array(enc) + b"\xb1"
    dec_code = bytes([0x11, 0x00, 157, 0x68, 0x82, 0xB0])  # sipush 157; imul; ixor; areturn

    # Constant pool: Utf8 entries for <clinit>, ()V, Code, dec, ([B)[B
    cp_strs = ["<clinit>", "()V", "Code", "dec", "([B)[B"]
    cls = bytearray(b"\xca\xfe\xba\xbe\x00\x00\x00\x41")
    cls.extend(struct.pack(">H", len(cp_strs) + 1))
    for s in cp_strs:
        sb = s.encode("utf-8")
        cls.append(1)
        cls.extend(struct.pack(">H", len(sb)))
        cls.extend(sb)
    # access, this, super, if_count=0, f_count=0, m_count=2
    cls.extend(struct.pack(">HHHHHH", 0x0021, 0, 0, 0, 0, 2))
    for n_idx, d_idx, cbytes in ((1, 2, clinit_code), (4, 5, dec_code)):
        attr_body = struct.pack(">HHI", 0, 0, len(cbytes)) + cbytes + struct.pack(">HH", 0, 0)
        cls.extend(struct.pack(">HHHH", 0x0008, n_idx, d_idx, 1))
        cls.extend(struct.pack(">HI", 3, len(attr_body)) + attr_body)

    tables = extract_clinit_xor_string_tables(bytes(cls))
    assert len(tables) == 1
    assert tables[0]["mul"] == 157
    assert "https://evil.example/stage.exe" in tables[0]["urls"]

