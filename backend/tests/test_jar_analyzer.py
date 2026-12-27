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
