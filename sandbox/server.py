"""Network-isolated static reverse engineering sidecar (Tier 2).

Strictly non-executing: uses rabin2/r2/upx/file/dexdump/jadx inside a closed container
with read-only rootfs analysis over temporary files deleted immediately after parsing.
"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import pathlib
import re
import shutil
import socketserver
import subprocess
import tempfile
from typing import Any, Dict, List

MAX_BYTES = 15 * 1024 * 1024
MAX_UPX_IN = 25 * 1024 * 1024
MAX_UPX_OUT = 64 * 1024 * 1024
MAX_DEX_BYTES = 4 * 1024 * 1024
MAX_DEXDUMP_OUT = 512 * 1024
MAX_JADX_FILES = 80
MAX_JADX_FILE_BYTES = 64 * 1024
MAX_JADX_TOTAL_BYTES = 1536 * 1024
PORT = int(os.environ.get("PORT", "9090"))


def _run_cmd(cmd: List[str], timeout: int = 18) -> str:
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    return proc.stdout.decode("utf-8", errors="replace")


def _analyze_file(path: str, filename: str) -> Dict[str, Any]:
    info_raw = _run_cmd(["rabin2", "-Ij", path], timeout=12)
    sections_raw = _run_cmd(["rabin2", "-Sj", path], timeout=12)
    imports_raw = _run_cmd(["rabin2", "-ij", path], timeout=12)
    strings_raw = _run_cmd(["rabin2", "-zj", path], timeout=12)
    r2_funcs_raw = _run_cmd(["r2", "-e", "bin.relocs.apply=false", "-qq", "-c", "aa; aflj", path], timeout=20)
    upx_test = _run_cmd(["upx", "-t", path], timeout=8)
    file_desc = _run_cmd(["file", "-b", path], timeout=5).strip()

    def _safe_json(raw: str) -> Any:
        try:
            return json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            return {}

    info = _safe_json(info_raw).get("info", {})
    sections = _safe_json(sections_raw).get("sections", [])
    imports = _safe_json(imports_raw).get("imports", [])
    strings_obj = _safe_json(strings_raw).get("strings", [])
    funcs = _safe_json(r2_funcs_raw)
    if not isinstance(funcs, list):
        funcs = []

    top_funcs = []
    for f in funcs[:35]:
        if not isinstance(f, dict):
            continue
        foff = int(f.get("offset", 0))
        fcalls: List[str] = []
        for c in (f.get("callrefs") or [])[:12]:
            if isinstance(c, dict) and c.get("addr"):
                fcalls.append(hex(int(c["addr"])))
        top_funcs.append({
            "name": str(f.get("name", ""))[:80],
            "offset": hex(foff),
            "size": int(f.get("size", 0)),
            "cc": int(f.get("cc", 0)),
            "calls": fcalls,
        })

    # Limited disassembly preview of entry0 for immediate context in Inspector Drawer
    entry_disasm = _run_cmd(["r2", "-e", "bin.relocs.apply=false", "-qq", "-c", "s entry0; pd 14", path], timeout=10).strip()[:1600]
    # String-to-function xrefs for high-signal strings (URLs, /bin, cmd, http)
    xrefs_preview: List[Dict[str, str]] = []
    for s in strings_obj[:80]:
        if not isinstance(s, dict):
            continue
        sval = str(s.get("string", ""))
        vaddr = s.get("vaddr")
        if vaddr and any(k in sval.lower() for k in ("http://", "https://", "/bin/", "cmd.exe", "powershell", "/etc/cron")):
            xr_raw = _run_cmd(["r2", "-e", "bin.relocs.apply=false", "-qq", "-c", f"axtj @ {int(vaddr)}", path], timeout=6)
            xr_list = _safe_json(xr_raw)
            if isinstance(xr_list, list) and xr_list:
                for xr in xr_list[:2]:
                    xrefs_preview.append({
                        "string": sval[:120],
                        "from_func": str(xr.get("fcn_name") or hex(int(xr.get("from", 0))))[:60],
                    })
        if len(xrefs_preview) >= 12:
            break

    interesting_strings = [
        str(s.get("string", ""))[:180]
        for s in strings_obj[:120]
        if isinstance(s, dict) and len(str(s.get("string", ""))) >= 6
    ]

    return {
        "sandbox_engine": "radare2+rabin2+upx",
        "filename": filename,
        "file_magic": file_desc,
        "upx_packed_check": "OK" in upx_test or bool(re.search(r"packed|upx", upx_test, re.IGNORECASE)),
        "binary_info": {
            "arch": info.get("arch"),
            "bits": info.get("bits"),
            "os": info.get("os"),
            "stripped": bool(info.get("stripped")),
            "canary": bool(info.get("canary")),
            "nx": bool(info.get("nx")),
            "pic": bool(info.get("pic")),
            "static": bool(info.get("static")),
        },
        "section_count": len(sections),
        "import_count": len(imports),
        "imports_preview": [str(imp.get("name", "")) for imp in imports[:30] if isinstance(imp, dict)],
        "function_count": len(funcs),
        "functions_preview": top_funcs,
        "entry_disasm": entry_disasm,
        "string_xrefs": xrefs_preview,
        "strings_preview": interesting_strings[:30],
    }


def _unpack_upx_bytes(raw: bytes) -> Dict[str, Any]:
    if not shutil.which("upx"):
        return {"ok": False, "code": 503, "error": "upx not installed in sandbox"}
    with tempfile.TemporaryDirectory(prefix="witcher_upx_") as tmpdir:
        src_p = os.path.join(tmpdir, "in.bin")
        out_p = os.path.join(tmpdir, "out.bin")
        with open(src_p, "wb") as sf:
            sf.write(raw)
        os.chmod(src_p, 0o400)
        proc = subprocess.run(
            ["upx", "-d", "-o", out_p, src_p],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0 or not os.path.exists(out_p):
            err = (proc.stderr or b"").decode("utf-8", errors="ignore").strip()[:160]
            return {"ok": False, "code": 422, "error": f"upx failed (rc={proc.returncode}): {err or 'non-zero exit'}"}
        out_size = os.path.getsize(out_p)
        if out_size > MAX_UPX_OUT:
            return {"ok": False, "code": 413, "error": f"UPX output {out_size} exceeds {MAX_UPX_OUT} byte cap"}
        with open(out_p, "rb") as uf:
            return {"ok": True, "data": uf.read(MAX_UPX_OUT)}


def _dexdump_bytes(raw: bytes) -> Dict[str, Any]:
    if not shutil.which("dexdump"):
        return {"ok": False, "code": 503, "error": "dexdump not installed in sandbox"}
    with tempfile.TemporaryDirectory(prefix="witcher_dd_") as tmpdir:
        dex_p = os.path.join(tmpdir, "classes.dex")
        with open(dex_p, "wb") as df:
            df.write(raw)
        os.chmod(dex_p, 0o400)
        proc = subprocess.run(
            ["dexdump", "-d", dex_p],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=18,
            check=False,
        )
        out = (proc.stdout or b"").decode("utf-8", errors="ignore")[:MAX_DEXDUMP_OUT]
        return {"ok": True, "stdout": out, "rc": proc.returncode}


def _jadx_bytes(raw: bytes) -> Dict[str, Any]:
    if not shutil.which("jadx"):
        return {"ok": False, "code": 503, "error": "jadx not installed in sandbox"}
    with tempfile.TemporaryDirectory(prefix="witcher_jadx_") as tmpdir:
        dex_p = os.path.join(tmpdir, "classes.dex")
        src_dir = pathlib.Path(tmpdir) / "src"
        with open(dex_p, "wb") as df:
            df.write(raw)
        os.chmod(dex_p, 0o400)
        env = dict(os.environ)
        env.setdefault("HOME", "/tmp")
        env.setdefault("XDG_CACHE_HOME", "/tmp/.cache")
        env.setdefault("XDG_CONFIG_HOME", "/tmp/.config")
        subprocess.run(
            ["jadx", "--no-res", "-d", str(src_dir), dex_p],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=25,
            check=False,
            env=env,
        )
        sources_root = src_dir / "sources"
        java_files = sorted(sources_root.rglob("*.java")) if sources_root.exists() else []
        files_out: List[Dict[str, str]] = []
        total_bytes = 0
        for jf in java_files[:MAX_JADX_FILES]:
            try:
                rel = jf.relative_to(sources_root).as_posix()
                if rel.startswith("/") or ".." in pathlib.PurePosixPath(rel).parts:
                    continue
                txt = jf.read_text(encoding="utf-8", errors="ignore")[:MAX_JADX_FILE_BYTES]
            except OSError:
                continue
            enc_len = len(txt.encode("utf-8", errors="ignore"))
            if total_bytes + enc_len > MAX_JADX_TOTAL_BYTES:
                break
            total_bytes += enc_len
            files_out.append({"path": rel, "content": txt})
        return {"ok": True, "files": files_out, "total_java_files": len(java_files)}


class SandboxHandler(http.server.BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self, max_bytes: int) -> bytes | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self._send_json(400, {"error": "invalid Content-Length"})
            return None
        if length <= 0 or length > max_bytes:
            self._send_json(413, {"error": f"payload must be 1..{max_bytes} bytes"})
            return None
        return self.rfile.read(length)

    def do_GET(self) -> None:
        if self.path == "/health":
            tools = {
                name: bool(shutil.which(name))
                for name in ("radare2", "rabin2", "upx", "file", "dexdump", "jadx")
            }
            self._send_json(200, {"status": "ok", "engine": "radare2", "tools": tools})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        try:
            if self.path == "/unpack/upx":
                raw = self._read_body(MAX_UPX_IN)
                if raw is None:
                    return
                res = _unpack_upx_bytes(raw)
                if not res.get("ok"):
                    self._send_json(int(res.get("code", 500)), {"error": str(res.get("error", "upx error"))})
                    return
                data = res["data"]
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            if self.path == "/dexdump":
                raw = self._read_body(MAX_DEX_BYTES)
                if raw is None:
                    return
                res = _dexdump_bytes(raw)
                if not res.get("ok"):
                    self._send_json(int(res.get("code", 500)), {"error": str(res.get("error", "dexdump error"))})
                    return
                self._send_json(200, {"stdout": res["stdout"], "rc": res["rc"]})
                return

            if self.path == "/jadx":
                raw = self._read_body(MAX_DEX_BYTES)
                if raw is None:
                    return
                res = _jadx_bytes(raw)
                if not res.get("ok"):
                    self._send_json(int(res.get("code", 500)), {"error": str(res.get("error", "jadx error"))})
                    return
                self._send_json(200, {"files": res["files"], "total_java_files": res["total_java_files"]})
                return

            if self.path != "/analyze":
                self._send_json(404, {"error": "not found"})
                return

            raw = self._read_body(MAX_BYTES)
            if raw is None:
                return
            filename = os.path.basename(self.headers.get("X-Filename", "artifact.bin")) or "artifact.bin"
            tmp_path = ""
            try:
                with tempfile.NamedTemporaryFile(prefix="witcher_re_", delete=False) as tf:
                    tf.write(raw)
                    tmp_path = tf.name
                os.chmod(tmp_path, 0o400)
                result = _analyze_file(tmp_path, filename)
                result["sha256"] = hashlib.sha256(raw).hexdigest()
                self._send_json(200, result)
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
        except subprocess.TimeoutExpired:
            self._send_json(504, {"error": "sandbox tool timed out"})
        except Exception as exc:
            self._send_json(500, {"error": str(exc)[:200]})

    def log_message(self, format: str, *args: Any) -> None:
        return


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    server = ThreadedHTTPServer(("0.0.0.0", PORT), SandboxHandler)
    server.serve_forever()
