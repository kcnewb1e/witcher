"""Deep Static Reverse Engineering Engine: radare2/rabin2 (local or sandbox) + Ghidra 12.1 Headless.

Strictly non-executing. Writes sample to temporary read-only (0400) file and unlinks immediately.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

_GHIDRA_CANDIDATES = (
    "/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless",
    "/usr/local/opt/ghidra/libexec/support/analyzeHeadless",
    "/opt/ghidra/support/analyzeHeadless",
)

_GHIDRA_JAVA_SCRIPT = r"""// DumpWitcherRE.java - Read-only Ghidra headless JSON exporter (no sample execution)
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.*;
import java.io.*;
import java.util.*;

public class DumpWitcherRE extends GhidraScript {
    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", " ").replace("\t", " ");
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) return;
        File outFile = new File(args[0]);
        FunctionManager fm = currentProgram.getFunctionManager();
        ExternalManager em = currentProgram.getExternalManager();
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        StringBuilder sb = new StringBuilder();
        sb.append("{\"program\":\"").append(esc(currentProgram.getName())).append("\",");
        sb.append("\"lang\":\"").append(esc(currentProgram.getLanguageID().toString())).append("\",");

        // External libraries
        sb.append("\"libraries\":[");
        boolean first = true;
        for (String lib : em.getExternalLibraryNames()) {
            if (!first) sb.append(",");
            first = false;
            sb.append("\"").append(esc(lib)).append("\"");
        }
        sb.append("],\"functions\":[");

        int fCount = 0;
        int decompCount = 0;
        String[] interestingKw = new String[] {
            "virtualalloc", "writeprocess", "createremote", "createprocess", "shellexecute",
            "winexec", "regsetvalue", "regcreatekey", "internetopen", "httpsend", "winhttp",
            "urldownload", "wsastartup", "connect", "send", "recv", "bitblt", "isdebugger",
            "loadlibrary", "getprocaddress", "crypt", "createfile", "writefile", "deletefile",
            "main", "entry", "winmain", "dllmain"
        };
        List<Function> allFuncs = new ArrayList<>();
        for (Function f : fm.getFunctions(true)) {
            if (!f.isThunk() && !f.isExternal()) allFuncs.add(f);
        }
        // Score & prioritize functions that call interesting Win32/security APIs or entry/main
        Map<Function, Integer> fScore = new HashMap<>();
        for (Function f : allFuncs) {
            int sc = 0;
            String fl = f.getName().toLowerCase();
            if (fl.contains("main") || fl.contains("entry")) sc += 20;
            if (f.getBody().getNumAddresses() > 60) sc += 4;
            for (Function callee : f.getCalledFunctions(monitor)) {
                String cl = callee.getName().toLowerCase();
                for (String kw : interestingKw) {
                    if (cl.contains(kw)) { sc += 10; break; }
                }
            }
            fScore.put(f, sc);
        }
        allFuncs.sort((a, b) -> Integer.compare(fScore.getOrDefault(b, 0), fScore.getOrDefault(a, 0)));

        first = true;
        for (Function f : allFuncs) {
            if (fCount++ >= 40) break;
            if (!first) sb.append(",");
            first = false;
            sb.append("{\"name\":\"").append(esc(f.getName())).append("\",");
            sb.append("\"offset\":\"").append(f.getEntryPoint().toString()).append("\",");
            sb.append("\"size\":").append(f.getBody().getNumAddresses()).append(",");
            sb.append("\"calls\":[");
            boolean cf = true;
            List<String> apiCalls = new ArrayList<>();
            for (Function callee : f.getCalledFunctions(monitor)) {
                if (!cf) sb.append(",");
                cf = false;
                sb.append("\"").append(esc(callee.getName())).append("\"");
                if (callee.isExternal() || callee.isThunk()) {
                    apiCalls.add(callee.getName());
                }
            }
            sb.append("],\"api_calls\":[");
            for (int ai = 0; ai < Math.min(apiCalls.size(), 16); ai++) {
                if (ai > 0) sb.append(",");
                sb.append("\"").append(esc(apiCalls.get(ai))).append("\"");
            }
            sb.append("],\"refs_strings\":[");
            List<String> refStrs = new ArrayList<>();
            try {
                ReferenceManager rm = currentProgram.getReferenceManager();
                Listing lst = currentProgram.getListing();
                AddressIterator addrs = f.getBody().getAddresses(true);
                int inspected = 0;
                while (addrs.hasNext() && refStrs.size() < 12 && inspected < 400) {
                    Address a = addrs.next();
                    inspected++;
                    for (Reference r : rm.getReferencesFrom(a)) {
                        Data d = lst.getDefinedDataAt(r.getToAddress());
                        if (d != null && d.hasStringValue()) {
                            String sv = String.valueOf(d.getValue());
                            if (sv != null && sv.length() >= 4 && sv.length() <= 140 && !refStrs.contains(sv)) {
                                refStrs.add(sv);
                            }
                        }
                    }
                }
            } catch (Exception e) {}
            for (int si = 0; si < refStrs.size(); si++) {
                if (si > 0) sb.append(",");
                sb.append("\"").append(esc(refStrs.get(si))).append("\"");
            }
            sb.append("],\"decomp\":\"");
            if (decompCount < 8 && (fScore.getOrDefault(f, 0) > 0 || f.getBody().getNumAddresses() > 40)) {
                try {
                    DecompileResults res = decomp.decompileFunction(f, 10, monitor);
                    if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        String code = res.getDecompiledFunction().getC();
                        if (code.length() > 4000) code = code.substring(0, 4000);
                        sb.append(esc(code));
                        decompCount++;
                    }
                } catch (Exception e) {}
            }
            sb.append("\"}");
        }
        sb.append("]}");
        decomp.dispose();

        try (FileWriter fw = new FileWriter(outFile)) {
            fw.write(sb.toString());
        }
    }
}
"""


def find_r2_tools() -> Dict[str, Optional[str]]:
    r2 = shutil.which("r2") or ("/opt/homebrew/bin/r2" if os.path.exists("/opt/homebrew/bin/r2") else None)
    rabin2 = shutil.which("rabin2") or ("/opt/homebrew/bin/rabin2" if os.path.exists("/opt/homebrew/bin/rabin2") else None)
    return {"r2": r2, "rabin2": rabin2}


def find_ghidra_headless() -> Optional[str]:
    on_path = shutil.which("analyzeHeadless")
    if on_path:
        return on_path
    for cand in _GHIDRA_CANDIDATES:
        if os.path.exists(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def _run_cmd_safe(cmd: List[str], timeout: int = 18) -> str:
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)
        return proc.stdout.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _safe_json(raw: str) -> Any:
    try:
        return json.loads(raw) if raw.strip() else {}
    except Exception:
        return {}


def _is_real_function(f: Dict[str, Any]) -> bool:
    name = str(f.get("name") or "").strip()
    if not name:
        return False
    low = name.lower()
    if low.startswith(("section.", "loc.", "reloc.", "sym.imp.", "dbg.", "segment.")):
        return False
    size = int(f.get("size") or 0)
    return size > 0


_SINK_API_TOKENS: Dict[str, str] = {
    "InternetOpenUrlA": "network",
    "InternetOpenUrlW": "network",
    "InternetConnectA": "network",
    "InternetConnectW": "network",
    "HttpOpenRequestA": "network",
    "HttpSendRequestA": "network",
    "URLDownloadToFileA": "network",
    "URLDownloadToFileW": "network",
    "getaddrinfo": "network",
    "inet_pton": "network",
    "connect": "network",
    "send": "network",
    "recv": "network",
    "VirtualAllocEx": "injection",
    "WriteProcessMemory": "injection",
    "CreateRemoteThread": "injection",
    "CreateProcessA": "execution",
    "CreateProcessW": "execution",
    "ShellExecuteA": "execution",
    "ShellExecuteW": "execution",
    "RegSetValueExA": "persistence",
    "RegSetValueExW": "persistence",
    "BitBlt": "collection",
    "IsDebuggerPresent": "evasion",
}


def find_import_xrefs_r2(raw: bytes, filename: str = "artifact.bin") -> Dict[str, Any]:
    """Use read-only radare2 XREFs to locate real call-sites into network/injection/persistence APIs
    and high-fan-in decoder candidates (e.g. string decryptor called 30+ times)."""
    tools = find_r2_tools()
    r2 = tools["r2"]
    if not r2 or len(raw) > 6 * 1024 * 1024:
        return {"import_sinks": [], "decoder_candidates": []}

    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(prefix="witcher_xref_", delete=False) as tf:
            tf.write(raw)
            tmp_path = tf.name
        os.chmod(tmp_path, 0o400)

        imps_obj = _safe_json(_run_cmd_safe([tools["rabin2"] or "rabin2", "-ij", tmp_path], timeout=10)).get("imports", [])
        target_imps: List[tuple[str, str, str]] = []
        for imp in (imps_obj or []):
            if not isinstance(imp, dict):
                continue
            name = str(imp.get("name") or "")
            lib = str(imp.get("libname") or "")
            if name in _SINK_API_TOKENS and re.fullmatch(r"[A-Za-z0-9._-]+", name):
                safe_lib = lib if re.fullmatch(r"[A-Za-z0-9._-]+", lib) else ""
                sym = f"sym.imp.{safe_lib}_{name}" if safe_lib else f"sym.imp.{name}"
                target_imps.append((name, _SINK_API_TOKENS[name], sym))

        cmds = ["aaa"]
        for _, _, sym in target_imps[:18]:
            cmds.append(f"?e __SINK__:{sym}; axt @ {sym}")
        cmds.append("?e __DECODERS__; aflj")
        out = _run_cmd_safe([r2, "-N", "-e", "cfg.sandbox=true", "-e", "bin.relocs.apply=false", "-qq", "-c", "; ".join(cmds), tmp_path], timeout=35)

        sinks: List[Dict[str, str]] = []
        decoders: List[Dict[str, Any]] = []
        cur_sym = ""
        in_dec = False
        sym_to_meta = {sym: (api, cat) for api, cat, sym in target_imps}
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("__SINK__:"):
                cur_sym = line.split(":", 1)[1].strip()
                in_dec = False
                continue
            if line == "__DECODERS__":
                in_dec = True
                cur_sym = ""
                continue
            if in_dec:
                if line.startswith("["):
                    funcs = _safe_json(line)
                    if isinstance(funcs, list):
                        # High fan-in functions (called >= 20 times) are classic string decryptors
                        ranked = sorted(
                            [f for f in funcs if isinstance(f, dict) and _is_real_function(f)],
                            key=lambda x: len(x.get("codexrefs") or []) if isinstance(x.get("codexrefs"), list) else int(x.get("nbbs") or 0),
                            reverse=True,
                        )
                        for f in ranked[:20]:
                            cx = f.get("codexrefs") or []
                            # Count unique incoming references via calls / indegree if available
                            indeg = len(cx) if isinstance(cx, list) else 0
                            if indeg >= 8 or int(f.get("indegree") or 0) >= 8:
                                addr_val = f.get("offset") or f.get("addr") or 0
                                try:
                                    addr_hex = hex(int(addr_val))
                                except (TypeError, ValueError):
                                    addr_hex = "0x0"
                                decoders.append({
                                    "name": str(f.get("name") or "")[:64],
                                    "offset": addr_hex,
                                    "xref_count": max(indeg, int(f.get("indegree") or 0)),
                                    "size": int(f.get("size") or 0),
                                })
                continue
            if cur_sym and "[CALL" in line:
                parts = line.split()
                if len(parts) >= 2:
                    caller, site = parts[0], parts[1]
                    api, cat = sym_to_meta.get(cur_sym, (cur_sym, "general"))
                    sinks.append({"api": api, "category": cat, "caller": caller, "call_site": site})

        # Deduplicate sinks cleanly
        seen_s = set()
        dedup_sinks = []
        for s in sinks:
            k = (s["api"], s["caller"], s["call_site"])
            if k not in seen_s:
                seen_s.add(k)
                dedup_sinks.append(s)
        return {"import_sinks": dedup_sinks[:40], "decoder_candidates": decoders[:8]}
    except Exception:
        return {"import_sinks": [], "decoder_candidates": []}
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.chmod(tmp_path, 0o600)
                os.unlink(tmp_path)
            except OSError:
                pass


def run_radare2_local(raw: bytes, filename: str = "artifact.bin", deep_funcs: bool = False) -> Optional[Dict[str, Any]]:
    """Run local read-only radare2/rabin2 analysis over a temp 0400 file."""
    tools = find_r2_tools()
    rabin2, r2 = tools["rabin2"], tools["r2"]
    if not rabin2:
        return None

    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(prefix="witcher_r2_", delete=False) as tf:
            tf.write(raw)
            tmp_path = tf.name
        os.chmod(tmp_path, 0o400)

        info_obj = _safe_json(_run_cmd_safe([rabin2, "-Ij", tmp_path], timeout=12)).get("info", {})
        libs_obj = _safe_json(_run_cmd_safe([rabin2, "-lj", tmp_path], timeout=10)).get("libs", [])
        imps_obj = _safe_json(_run_cmd_safe([rabin2, "-ij", tmp_path], timeout=12)).get("imports", [])
        exps_obj = _safe_json(_run_cmd_safe([rabin2, "-Ej", tmp_path], timeout=12)).get("exports", [])
        secs_obj = _safe_json(_run_cmd_safe([rabin2, "-Sj", tmp_path], timeout=12)).get("sections", [])

        top_funcs: List[Dict[str, Any]] = []
        entry_disasm = ""
        if r2 and (deep_funcs or len(raw) <= 2 * 1024 * 1024):
            r2_cmd = "aa; aflj" if len(raw) <= 4 * 1024 * 1024 else "a; aflj"
            funcs_raw = _safe_json(_run_cmd_safe([r2, "-N", "-e", "cfg.sandbox=true", "-e", "bin.relocs.apply=false", "-qq", "-c", r2_cmd, tmp_path], timeout=25))
            if isinstance(funcs_raw, list):
                addr_to_name: Dict[int, str] = {}
                for f in funcs_raw:
                    if isinstance(f, dict):
                        addr_val = f.get("offset") or f.get("addr") or 0
                        try:
                            addr_int = int(addr_val)
                        except (TypeError, ValueError):
                            addr_int = 0
                        if addr_int and f.get("name"):
                            addr_to_name[addr_int] = str(f["name"])[:80]

                real_funcs = [f for f in funcs_raw if isinstance(f, dict) and _is_real_function(f)]
                for f in real_funcs[:40]:
                    addr_val = f.get("offset") or f.get("addr") or 0
                    try:
                        addr_int = int(addr_val)
                    except (TypeError, ValueError):
                        addr_int = 0
                    calls: List[str] = []
                    for c in (f.get("callrefs") or [])[:12]:
                        if not isinstance(c, dict):
                            continue
                        caddr = c.get("addr") or c.get("offset") or 0
                        try:
                            caddr_int = int(caddr)
                        except (TypeError, ValueError):
                            continue
                        if caddr_int:
                            calls.append(addr_to_name.get(caddr_int, hex(caddr_int)))
                    top_funcs.append({
                        "name": str(f.get("name", ""))[:80],
                        "offset": hex(addr_int) if addr_int else "0x0",
                        "size": int(f.get("size", 0)),
                        "cc": int(f.get("cc", 0)),
                        "calls": list(dict.fromkeys(calls)),
                    })
            entry_disasm = _run_cmd_safe([r2, "-N", "-e", "cfg.sandbox=true", "-e", "bin.relocs.apply=false", "-qq", "-c", "s entry0; pd 16", tmp_path], timeout=10).strip()[:1600]

        return {
            "available": True,
            "engine": "local-radare2+rabin2",
            "filename": filename,
            "binary_info": {
                "arch": info_obj.get("arch"),
                "bits": info_obj.get("bits"),
                "os": info_obj.get("os"),
                "lang": info_obj.get("lang"),
                "subsys": info_obj.get("subsys"),
                "compiled": info_obj.get("compiled"),
                "stripped": bool(info_obj.get("stripped")),
                "canary": bool(info_obj.get("canary")),
                "nx": bool(info_obj.get("nx")),
                "pic": bool(info_obj.get("pic")),
                "signed": bool(info_obj.get("signed")),
            },
            "libraries": [str(x) for x in (libs_obj or [])[:40]],
            "section_count": len(secs_obj) if isinstance(secs_obj, list) else 0,
            "import_count": len(imps_obj) if isinstance(imps_obj, list) else 0,
            "imports_preview": [f"{i.get('libname', '')}!{i.get('name', '')}".lstrip("!") for i in (imps_obj or [])[:60] if isinstance(i, dict)],
            "export_count": len(exps_obj) if isinstance(exps_obj, list) else 0,
            "exports_preview": [str(e.get("name", "")) for e in (exps_obj or [])[:60] if isinstance(e, dict)],
            "function_count": len(top_funcs),
            "functions_preview": top_funcs,
            "entry_disasm": entry_disasm,
        }
    except Exception:
        return None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.chmod(tmp_path, 0o600)
                os.unlink(tmp_path)
            except OSError:
                pass


def run_ghidra_headless(raw: bytes, filename: str = "artifact.bin", timeout: int = 90) -> Optional[Dict[str, Any]]:
    """Run read-only Ghidra analyzeHeadless inside a disposable temp directory and return JSON call graph + decomp."""
    ghidra_bin = find_ghidra_headless()
    if not ghidra_bin:
        return None

    with tempfile.TemporaryDirectory(prefix="witcher_ghidra_") as tmpdir:
        sample_path = Path(tmpdir) / (os.path.basename(filename) or "sample.bin")
        script_dir = Path(tmpdir) / "scripts"
        script_dir.mkdir(exist_ok=True)
        script_path = script_dir / "DumpWitcherRE.java"
        out_json = Path(tmpdir) / "ghidra_out.json"
        sample_path.write_bytes(raw)
        os.chmod(sample_path, 0o400)
        script_path.write_text(_GHIDRA_JAVA_SCRIPT, encoding="utf-8")

        cmd = [
            ghidra_bin,
            tmpdir,
            "witcher_proj",
            "-import",
            str(sample_path),
            "-readOnly",
            "-scriptPath",
            str(script_dir),
            "-postScript",
            "DumpWitcherRE.java",
            str(out_json),
            "-deleteProject",
        ]
        try:
            subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)
            if out_json.exists():
                data = json.loads(out_json.read_text(encoding="utf-8", errors="replace"))
                data["available"] = True
                data["engine"] = "ghidra-headless"
                return data
        except Exception as exc:
            return {"available": False, "engine": "ghidra-headless", "error": type(exc).__name__}
    return None
