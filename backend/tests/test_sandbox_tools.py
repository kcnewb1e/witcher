"""Unit tests for re-sandbox tool endpoints and backend fallback delegation."""

from __future__ import annotations

import io
import zipfile
from unittest.mock import MagicMock, patch

from backend.analyzers import apk_analyzer, sandbox_tools, unpack_engine


def test_sandbox_tools_unset_url_returns_cleanly(monkeypatch):
    monkeypatch.delenv("WITCHER_RE_SANDBOX_URL", raising=False)
    data, msg = sandbox_tools.sandbox_upx_decompress(b"UPX!test")
    assert data is None and msg == "no_sandbox"
    assert sandbox_tools.sandbox_dexdump(b"dex\n035\x00") is None
    assert sandbox_tools.sandbox_jadx(b"dex\n035\x00") is None


def test_sandbox_jadx_filters_path_traversal(monkeypatch):
    monkeypatch.setenv("WITCHER_RE_SANDBOX_URL", "http://re-sandbox:9090")
    fake_resp = MagicMock()
    fake_resp.status_code = 200
    fake_resp.json.return_value = {
        "files": [
            {"path": "../escape.java", "content": "bad"},
            {"path": "/abs/escape.java", "content": "bad"},
            {"path": "com/example/Loader.java", "content": "class Loader {}"},
        ]
    }
    with patch("backend.analyzers.sandbox_tools.httpx.post", return_value=fake_resp):
        files = sandbox_tools.sandbox_jadx(b"dex\n035\x00" + b"\x00" * 32)
    assert files == [{"path": "com/example/Loader.java", "content": "class Loader {}"}]


def test_sandbox_upx_decompress_enforces_max_out(monkeypatch):
    monkeypatch.setenv("WITCHER_RE_SANDBOX_URL", "http://re-sandbox:9090")
    stream_resp = MagicMock()
    stream_resp.status_code = 200
    stream_resp.iter_bytes.return_value = [b"A" * 600, b"B" * 600]
    stream_ctx = MagicMock()
    stream_ctx.__enter__.return_value = stream_resp
    stream_ctx.__exit__.return_value = False
    client_obj = MagicMock()
    client_obj.stream.return_value = stream_ctx
    client_ctx = MagicMock()
    client_ctx.__enter__.return_value = client_obj
    client_ctx.__exit__.return_value = False

    with patch("backend.analyzers.sandbox_tools.httpx.Client", return_value=client_ctx):
        data, msg = sandbox_tools.sandbox_upx_decompress(b"UPX!", max_out=1000)
    assert data is None and msg == "exceeds_1000"


def test_unpack_engine_delegates_upx_to_sandbox(monkeypatch):
    monkeypatch.setenv("WITCHER_RE_SANDBOX_URL", "http://re-sandbox:9090")
    fake_elf = b"\x7fELF" + b"\x00" * 2048
    with patch("backend.analyzers.unpack_engine._find_upx_binary", return_value=None), patch(
        "backend.analyzers.sandbox_tools.sandbox_upx_decompress", return_value=(fake_elf, "ok")
    ):
        recovered, attempts = unpack_engine.run_auto_unpack(
            raw=b"UPX!" + b"\x00" * 512,
            sections=[],
            resources=[],
            overlay_off=0,
            overlay_size=0,
            upx_hint=True,
        )
    assert any(a.strategy == "upx_decompress" and a.status == "success" and a.suggested_by == "re-sandbox" for a in attempts)
    assert any(item[2] == fake_elf for item in recovered)


def test_apk_analyzer_uses_sandbox_jadx_when_local_missing(monkeypatch):
    monkeypatch.setenv("WITCHER_RE_SANDBOX_URL", "http://re-sandbox:9090")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
    buf.seek(0)
    fake_java = (
        "package com.test;\n"
        "class Crypt {\n"
        "  void f() { getAssets().open(\"a\"); Cipher.getInstance(\"AES/GCM\"); new InMemoryDexClassLoader(null, null); int x = 1 ^ 2; }\n"
        "}\n"
    )
    with zipfile.ZipFile(buf, "r") as zf, patch("shutil.which", return_value=None), patch(
        "backend.analyzers.sandbox_tools.sandbox_jadx",
        return_value=[{"path": "com/test/Crypt.java", "content": fake_java}],
    ):
        dex_entries = [info for info in zf.infolist() if info.filename.endswith(".dex")]
        intel = apk_analyzer._extract_jadx_stub_intel(zf, dex_entries)
    assert intel is not None
    assert intel["java_count"] == 1
    assert "com/test/Crypt.java" in intel["decrypt_classes"]


def test_sandbox_server_jadx_and_upx_compile_and_guard():
    import importlib.util
    import pathlib

    spec = importlib.util.spec_from_file_location("sandbox_server", pathlib.Path("sandbox/server.py"))
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)

    with patch("shutil.which", return_value=None):
        assert mod._unpack_upx_bytes(b"UPX!")["code"] == 503
        assert mod._dexdump_bytes(b"dex\n")["code"] == 503
        assert mod._jadx_bytes(b"dex\n")["code"] == 503
