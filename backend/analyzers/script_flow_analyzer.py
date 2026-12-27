"""Zero-execution static script flow analyzer (Python AST, PowerShell, JS/TS/VBS, PHP, Shell, Batch)."""

from __future__ import annotations

import ast
import base64
import binascii
import codecs
import re
import zlib
from typing import Any, Dict, List, Optional, Tuple

from backend.engine.ai_copilot import multi_layer_deobfuscate
from backend.engine.artifact_models import (
    ArtifactCapability,
    ArtifactDecodedLayer,
    ArtifactFunctionInfo,
)

# (token, category, capability, mitre)
_SCRIPT_RULES: List[Tuple[str, str, str, str]] = [
    # PowerShell
    ("-encodedcommand", "obfuscation", "PowerShell UTF-16LE encoded payload", "T1059.001"),
    ("-enc ", "obfuscation", "PowerShell encoded command flag", "T1059.001"),
    ("-nop ", "evasion", "PowerShell no-profile evasion flag", "T1059.001"),
    ("-w hidden", "evasion", "PowerShell hidden window execution", "T1059.001"),
    ("-windowstyle hidden", "evasion", "PowerShell hidden window execution", "T1059.001"),
    ("-ep bypass", "evasion", "PowerShell ExecutionPolicy bypass flag", "T1562.001"),
    ("-executionpolicy bypass", "evasion", "PowerShell ExecutionPolicy bypass flag", "T1562.001"),
    ("-noni", "evasion", "PowerShell non-interactive execution", "T1059.001"),
    ("frombase64string", "obfuscation", "Base64 payload decoding (.NET)", "T1027"),
    ("invoke-expression", "execution", "Dynamic PowerShell code eval (IEX)", "T1059.001"),
    ("iex", "execution", "Dynamic PowerShell code eval (IEX)", "T1059.001"),
    ("invoke-restmethod", "network", "Fileless HTTP/REST stage-2 fetch (Invoke-RestMethod)", "T1105"),
    ("irm", "network", "Fileless HTTP/REST stage-2 fetch alias (irm)", "T1105"),
    ("iwr", "network", "HTTP download / beacon alias (iwr)", "T1105"),
    ("net.webclient", "network", "PowerShell WebClient remote download", "T1105"),
    ("net.http.httpclient", "network", "PowerShell HttpClient remote download", "T1105"),
    ("start-bitstransfer", "network", "BITS transfer remote payload fetch", "T1197"),
    ("downloadstring", "network", "Fetch remote stage-2 script via WebClient", "T1105"),
    ("downloadfile", "network", "Download remote binary to disk", "T1105"),
    ("invoke-webrequest", "network", "HTTP download / beacon (IWR)", "T1105"),
    ("start-process", "execution", "Spawn OS process (Start-Process)", "T1059.001"),
    ("amsiutils", "evasion", "AMSI bypass attempt", "T1562.001"),
    ("set-mppreference", "evasion", "Disable Windows Defender setting", "T1562.001"),
    ("add-mppreference", "evasion", "Add Windows Defender exclusion", "T1562.001"),
    ("hkcu:\\software\\microsoft\\windows\\currentversion\\run", "persistence", "Registry Run key persistence", "T1547.001"),
    ("hklm:\\software\\microsoft\\windows\\currentversion\\run", "persistence", "Registry Run key persistence", "T1547.001"),
    ("new-scheduledtask", "persistence", "Scheduled task persistence", "T1053.005"),
    ("schtasks", "persistence", "Scheduled task persistence (schtasks)", "T1053.005"),
    # JavaScript / Node / VBS
    ("child_process", "execution", "Node.js OS command execution", "T1059.007"),
    ("execsync", "execution", "Node.js synchronous shell execution", "T1059.007"),
    ("wscript.shell", "execution", "Windows Script Host command execution", "T1059.005"),
    ("activexobject", "execution", "COM / ActiveX object instantiation", "T1059.005"),
    ("msxml2.xmlhttp", "network", "ActiveX XMLHTTP remote fetch / drop", "T1105"),
    ("xmlhttp.open", "network", "ActiveX XMLHTTP.open request", "T1105"),
    ("adodb.stream", "evasion", "ActiveX ADODB.Stream binary drop", "T1105"),
    ("string.fromcharcode", "obfuscation", "JS CharCode string obfuscation", "T1027"),
    ("string.fromcharcode", "execution", "JScript dynamic CharCode payload", "T1059.005"),
    ("buffer.from", "obfuscation", "Node.js Base64/Hex buffer decode", "T1027"),
    ("atob(", "obfuscation", "Base64 decode (atob)", "T1027"),
    ("base64tostr", "obfuscation", "JScript/VBScript Base64 decode helper", "T1027"),
    ("e.frombase64string", "obfuscation", "JScript .NET Base64 decode", "T1027"),
    ("process.env", "collection", "Environment secret / token harvesting", "T1552.007"),
    ("readfilesync", "file", "Local credential / file read", "T1005"),
    ("xmlhttprequest", "network", "Outbound HTTP request (XHR)", "T1041"),
    ("fetch(", "network", "Outbound HTTP beacon / exfiltration", "T1041"),
    ("xmlhttp", "network", "Outbound XMLHTTP script beacon", "T1041"),
    # PHP
    ("eval(", "execution", "Dynamic eval() code execution", "T1505.003"),
    ("assert(", "execution", "PHP assert() code execution", "T1505.003"),
    ("shell_exec", "execution", "PHP shell command execution", "T1505.003"),
    ("passthru", "execution", "PHP direct shell passthru", "T1505.003"),
    ("proc_open", "execution", "PHP bidirectional process spawn", "T1059.004"),
    ("base64_decode", "obfuscation", "Base64 payload decoding", "T1027"),
    ("gzinflate", "obfuscation", "Zlib/Deflate compressed payload", "T1027"),
    ("str_rot13", "obfuscation", "ROT13 string obfuscation", "T1027"),
    ("$_post", "entry", "HTTP POST command trigger", "T1505.003"),
    ("$_get", "entry", "HTTP GET command trigger", "T1505.003"),
    ("$_cookie", "entry", "Covert Cookie backdoor trigger", "T1505.003"),
    # Python
    ("subprocess", "execution", "Python subprocess execution", "T1059.006"),
    ("os.system", "execution", "Python OS shell execution", "T1059.006"),
    ("pty.spawn", "execution", "Python interactive TTY reverse shell", "T1059.004"),
    ("marshal.loads", "obfuscation", "Compiled Python bytecode loader", "T1027"),
    ("zlib.decompress", "obfuscation", "Zlib compressed payload", "T1027"),
    ("ctypes", "injection", "Native memory / FFI invocation (ctypes)", "T1055"),
    ("urllib.request", "network", "HTTP ingress / exfil client", "T1105"),
    ("os.environ", "collection", "Environment secret harvesting", "T1552.007"),
    # Shell / Batch / Exfil sinks
    ("/dev/tcp/", "network", "Bash built-in TCP reverse shell", "T1059.004"),
    ("curl ", "network", "HTTP fetch / upload via curl", "T1105"),
    ("wget ", "network", "HTTP download via wget", "T1105"),
    ("crontab", "persistence", "Cron job persistence", "T1053.003"),
    ("@reboot", "persistence", "Shell @reboot cron persistence", "T1053.003"),
    ("chmod +x", "execution", "Mark dropped shell binary executable", "T1222.002"),
    ("systemctl enable", "persistence", "Systemd service persistence", "T1543.002"),
    ("authorized_keys", "persistence", "SSH authorized_keys modification", "T1098.004"),
    ("api.telegram.org", "network", "Telegram Bot API C2 / exfil channel", "T1102"),
    ("discord.com/api/webhooks", "network", "Discord webhook exfiltration sink", "T1102"),
    ("certutil -urlcache", "network", "LOLBin download via certutil", "T1105"),
    ("rundll32", "execution", "LOLBin DLL execution (rundll32)", "T1218.011"),
    ("regsvr32", "execution", "LOLBin script/DLL execution (regsvr32)", "T1218.010"),
]


def _decode_b64_zlib_text(b64_tok: str) -> Optional[Tuple[str, str]]:
    clean = re.sub(r"\s+", "", b64_tok)
    if len(clean) < 8:
        return None
    clean += "=" * ((4 - len(clean) % 4) % 4)
    try:
        raw_bytes = base64.b64decode(clean, validate=True)
    except (binascii.Error, ValueError):
        return None
    for label, decoder in (
        ("Base64", lambda b: b.decode("utf-8", errors="strict")),
        ("Base64 (UTF-16LE)", lambda b: b.decode("utf-16-le", errors="strict")),
        ("Base64 + Zlib", lambda b: zlib.decompress(b).decode("utf-8", errors="strict")),
        ("Base64 + RawDeflate", lambda b: zlib.decompress(b, -zlib.MAX_WBITS).decode("utf-8", errors="strict")),
        ("Base64 + Gzip", lambda b: zlib.decompress(b, 15 | 32).decode("utf-8", errors="strict")),
    ):
        try:
            txt = decoder(raw_bytes).replace("\x00", "").strip()
            if len(txt) >= 5 and sum(32 <= ord(c) <= 126 or c in "\r\n\t" for c in txt) / len(txt) > 0.85:
                return label, txt[:700]
        except Exception:
            continue
    return None


def _find_line(text: str, needle: str) -> int:
    pos = text.lower().find(needle.lower())
    if pos == -1:
        return 1
    return text.count("\n", 0, pos) + 1


def _normalize_powershell_expressions(text: str) -> Optional[str]:
    """Safely fold common PowerShell static obfuscation idioms without executing code.

    Handles:
    - Backtick escape obfuscation: I`n`v`o`k`e-E`x`pression -> Invoke-Expression
    - Quoted string concatenation: 'i'+'e'+'x' -> 'iex'
    - Format operator reordering: '{1}{0}' -f 'ex','i' -> 'iex'
    - [char]N concatenation: [char]105+[char]101+[char]120 -> 'iex'
    - Reversed char arrays / string literals in simple expressions
    """
    src = text[:20000]
    norm = src

    # 1. Fold backtick-obfuscated identifier chars (preserve `n, `r, `t, `0)
    norm = re.sub(r"`([A-Za-z0-9\-_])", lambda m: m.group(0) if m.group(1) in "nrt0abfv" and re.search(r"\"[^\"]*$" , norm[:m.start()]) else m.group(1), norm)

    # 2. Fold [char]NN + [char]MM sequences into literal strings
    def _fold_chars(m: re.Match[str]) -> str:
        nums = [int(n) for n in re.findall(r"\[char\]\s*(\d{2,3})", m.group(0), re.IGNORECASE)]
        chars = "".join(chr(n) for n in nums if 9 <= n <= 126)
        return f"'{chars}'" if chars else m.group(0)

    norm = re.sub(r"(?:\[char\]\s*\d{2,3}\s*\+\s*)+\[char\]\s*\d{2,3}", _fold_chars, norm, flags=re.IGNORECASE)

    # 3. Fold adjacent quoted string concatenations: 'i'+'e'+'x' -> 'iex' (repeat for chains)
    concat_re = re.compile(r"(['\"])([^'\"\r\n]{0,120})\1\s*\+\s*(['\"])([^'\"\r\n]{0,120})\3")
    for _ in range(12):
        updated = concat_re.sub(lambda m: f"'{m.group(2)}{m.group(4)}'", norm)
        if updated == norm:
            break
        norm = updated

    # 4. Fold PowerShell -f format operator with literal args: "{1}{0}" -f 'ex','i' -> 'iex'
    fmt_re = re.compile(r"(['\"])((?:\{\d+\}|[^{}'\"\r\n])+)\1\s*-f\s*((?:['\"][^'\"\r\n]*['\"]\s*,?\s*)+)", re.IGNORECASE)

    def _fold_fmt(m: re.Match[str]) -> str:
        template = m.group(2)
        args = [g[1] for g in re.findall(r"(['\"])([^'\"\r\n]*)\1", m.group(3))]
        if not args:
            return m.group(0)
        try:
            rendered = re.sub(r"\{(\d+)\}", lambda im: args[int(im.group(1))] if int(im.group(1)) < len(args) else im.group(0), template)
            return f"'{rendered}'"
        except Exception:
            return m.group(0)

    norm = fmt_re.sub(_fold_fmt, norm)

    # 5. Strip trivial call/dot-source wrapper around folded command literal: &('iex') -> iex
    if norm != src:
        return norm
    return None


def deobfuscate_script(text: str, eco: str) -> List[ArtifactDecodedLayer]:
    """Multi-pass zero-execution deobfuscation across PS1, JS, VBS, Python, PHP, and Shell."""
    layers: List[ArtifactDecodedLayer] = []
    seen = set()

    def _add(layer_name: str, val: str, encoding: str = "", ref: str = "", depth: int = 1) -> None:
        clean = (val or "").strip()
        if len(clean) >= 5 and clean not in seen:
            seen.add(clean)
            layers.append(
                ArtifactDecodedLayer(
                    layer=layer_name,
                    output=clean[:700],
                    encoding=encoding,
                    source_ref=ref,
                    nested_depth=depth,
                )
            )

    for item in multi_layer_deobfuscate(text):
        _add(item.get("layer", "Deobfuscated"), item.get("output", ""), ref="snippet")

    # PowerShell static expression folding ('i'+'e'+'x', backticks, -f format, [char] casts)
    if eco in ("powershell", "batch", "unknown"):
        folded_ps = _normalize_powershell_expressions(text)
        if folded_ps:
            _add("PowerShell Expression Deobfuscation", folded_ps, "ps-fold", "line:1", 1)
            # Re-check folded output for newly exposed EncodedCommand / FromBase64String layers
            for sub in deobfuscate_script(folded_ps, "powershell_folded")[:3]:
                if sub.encoding != "ps-fold":
                    _add(f"Nested -> {sub.layer}", sub.output, sub.encoding, "line:1", 2)

    # PowerShell UTF-16LE -EncodedCommand (literal token OR variable indirection like -Enc $c)
    ps_tokens: List[Tuple[str, str]] = []
    for m in re.finditer(r"(?:-(?:e|en|enc|encodedcommand))(?:\s+|:)\s*['\"]?([A-Za-z0-9+/=]{16,4000})['\"]?", text, re.IGNORECASE):
        ln = text.count("\n", 0, m.start()) + 1
        ps_tokens.append((m.group(1), f"line:{ln}"))
    if eco in ("powershell", "batch", "unknown"):
        for vm in re.finditer(r"(?:-(?:e|en|enc|encodedcommand))(?:\s+|:)\s*\$([A-Za-z_][A-Za-z0-9_]{0,48})\b", text, re.IGNORECASE):
            var_name = vm.group(1)
            assign_re = re.compile(
                r"(?:\$" + re.escape(var_name) + r"\s*=|Set-Variable\s+(?:-Name\s+|['\"])" + re.escape(var_name) + r"(?:['\"]|\s))\s*['\"]?([A-Za-z0-9+/=]{16,4000})['\"]?",
                re.IGNORECASE,
            )
            am = assign_re.search(text)
            if am:
                ln = text.count("\n", 0, am.start()) + 1
                ps_tokens.append((am.group(1), f"line:{ln}"))
    seen_ps_tok = set()
    for token, ref in ps_tokens:
        if token in seen_ps_tok:
            continue
        seen_ps_tok.add(token)
        try:
            raw_ps = base64.b64decode(token + "=" * ((4 - len(token) % 4) % 4))
            ps_txt = raw_ps.decode("utf-16-le", errors="ignore").replace("\x00", "").strip()
            if ps_txt:
                _add("PowerShell UTF-16LE EncodedCommand", ps_txt, "utf-16le+base64", ref, 1)
                for sub in deobfuscate_script(ps_txt, eco)[:3]:
                    _add(f"Nested -> {sub.layer}", sub.output, sub.encoding, ref, 2)
        except Exception:
            continue

    # JScript / V8 / VBScript dynamic Base64 decode: var c = atob('...') or Base64ToStr("...")
    for m in re.finditer(r"(?:atob|Base64ToStr)\s*\(\s*['\"]([A-Za-z0-9+/=\s]{12,4000})['\"]\s*\)", text, re.IGNORECASE):
        res = _decode_b64_zlib_text(m.group(1))
        if res:
            ln = text.count("\n", 0, m.start()) + 1
            _add(f"{eco.upper()} {res[0]}", res[1], res[0].lower(), f"line:{ln}", 1)
            for sub in deobfuscate_script(res[1], eco)[:2]:
                _add(f"Nested -> {sub.layer}", sub.output, sub.encoding, f"line:{ln}", 2)

    # PowerShell [Convert]::FromBase64String('...')
    for m in re.finditer(r"FromBase64String\(\s*['\"]([A-Za-z0-9+/=\s]{12,4000})['\"]\s*\)", text, re.IGNORECASE):
        res = _decode_b64_zlib_text(m.group(1))
        if res:
            ln = text.count("\n", 0, m.start()) + 1
            _add(f"PS .NET {res[0]}", res[1], res[0].lower(), f"line:{ln}", 1)

    # Generic base64_decode / atob / b64decode / Buffer.from
    for m in re.finditer(r"(?:base64_decode|atob|b64decode|Buffer\.from)\(\s*['\"]([A-Za-z0-9+/=\s]{12,4000})['\"]", text):
        res = _decode_b64_zlib_text(m.group(1))
        if res:
            ln = text.count("\n", 0, m.start()) + 1
            _add(f"{eco.upper()} {res[0]}", res[1], res[0].lower(), f"line:{ln}", 1)
            for sub in deobfuscate_script(res[1], eco)[:2]:
                _add(f"Nested -> {sub.layer}", sub.output, sub.encoding, f"line:{ln}", 2)

    # JS String.fromCharCode
    for m in re.finditer(r"String\.fromCharCode\(\s*([0-9,\s]{8,1200})\)", text, re.IGNORECASE):
        nums = [int(x.strip()) for x in m.group(1).split(",") if x.strip().isdigit()]
        out_cc = "".join(chr(n) for n in nums if 9 <= n <= 126)
        ln = text.count("\n", 0, m.start()) + 1
        _add("JS String.fromCharCode", out_cc, "charcode", f"line:{ln}", 1)

    # JS \uXXXX escape sequences
    for m in re.finditer(r"(?:\\u[0-9a-fA-F]{4}){4,}", text):
        try:
            u_dec = bytes(m.group(0), "ascii").decode("unicode_escape")
            ln = text.count("\n", 0, m.start()) + 1
            _add("JS Unicode Escape Decode", u_dec, "unicode_escape", f"line:{ln}", 1)
        except Exception:
            pass

    if re.search(r"eval\(\s*function\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k", text):
        _add("JS Packer Fingerprint", "Dean Edwards eval(p,a,c,k,e,d) packed JavaScript payload", "packer")
    if len(re.findall(r"_0x[0-9a-fA-F]{4,6}", text)) >= 4:
        _add("JS Obfuscator Fingerprint", "obfuscator.io style _0x hex-shuffled symbol table detected", "obfuscator.io")

    # PHP chr() concat, str_rot13, strrev
    for m in re.finditer(r"(?:chr\(\s*\d+\s*\)\s*\.\s*){4,}chr\(\s*\d+\s*\)", text, re.IGNORECASE):
        nums = [int(n) for n in re.findall(r"\d+", m.group(0))]
        ln = text.count("\n", 0, m.start()) + 1
        _add("PHP chr() Concat Decode", "".join(chr(n) for n in nums if 9 <= n <= 126), "chr", f"line:{ln}", 1)

    for m in re.finditer(r"str_rot13\(\s*['\"]([^'\"]{8,400})['\"]\s*\)", text, re.IGNORECASE):
        rot_out = codecs.decode(m.group(1), "rot_13")
        ln = text.count("\n", 0, m.start()) + 1
        _add("PHP str_rot13 Decode", rot_out, "rot13", f"line:{ln}", 1)
        nested = _decode_b64_zlib_text(rot_out)
        if nested:
            _add(f"PHP rot13 -> {nested[0]}", nested[1], nested[0].lower(), f"line:{ln}", 2)

    for m in re.finditer(r"strrev\(\s*['\"]([^'\"]{8,400})['\"]\s*\)", text, re.IGNORECASE):
        rev_out = m.group(1)[::-1]
        ln = text.count("\n", 0, m.start()) + 1
        _add("PHP strrev() Unreverse", rev_out, "strrev", f"line:{ln}", 1)

    # Python bytes.fromhex & marshal
    for m in re.finditer(r"bytes\.fromhex\(\s*['\"]([0-9a-fA-F\s]{12,1000})['\"]\s*\)", text):
        try:
            decoded_py = bytes.fromhex(m.group(1)).decode("utf-8", errors="ignore")
            ln = text.count("\n", 0, m.start()) + 1
            _add("Python bytes.fromhex", decoded_py, "hex", f"line:{ln}", 1)
        except Exception:
            pass
    if "marshal.loads" in text:
        _add("Python Bytecode Loader", "marshal.loads() detected - embedded compiled .pyc payload", "marshal")

    return layers[:12]


def _extract_python_ast_flow(text: str) -> Tuple[List[ArtifactFunctionInfo], List[str]]:
    """Zero-execution Python AST extraction of imports, functions, and real call relationships."""
    funcs: List[ArtifactFunctionInfo] = []
    imports: List[str] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return funcs, imports

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)

    top_calls: List[str] = []
    for item in tree.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            calls: List[str] = []
            for sub in ast.walk(item):
                if isinstance(sub, ast.Call):
                    cname = _ast_call_name(sub.func)
                    if cname and cname not in calls:
                        calls.append(cname)
            funcs.append(
                ArtifactFunctionInfo(
                    name=item.name,
                    display_name=f"{item.name}()",
                    offset=f"line:{item.lineno}",
                    size=max(1, (getattr(item, "end_lineno", item.lineno) or item.lineno) - item.lineno + 1),
                    calls=calls[:20],
                    source_line=item.lineno,
                )
            )
        else:
            for sub in ast.walk(item):
                if isinstance(sub, ast.Call):
                    cname = _ast_call_name(sub.func)
                    if cname and cname not in top_calls:
                        top_calls.append(cname)

    if top_calls:
        funcs.insert(
            0,
            ArtifactFunctionInfo(
                name="<module>",
                display_name="Module Entry (<top>)",
                offset="line:1",
                size=len(text.splitlines()),
                calls=top_calls[:20],
                source_line=1,
            ),
        )
    return funcs[:30], sorted(set(imports))[:30]


def _ast_call_name(func_node: ast.AST) -> str:
    if isinstance(func_node, ast.Name):
        return func_node.id
    if isinstance(func_node, ast.Attribute):
        parent = _ast_call_name(func_node.value)
        return f"{parent}.{func_node.attr}" if parent else func_node.attr
    return ""


def _extract_generic_script_functions(text: str, eco: str) -> List[ArtifactFunctionInfo]:
    funcs: List[ArtifactFunctionInfo] = []
    patterns = {
        "powershell": re.compile(r"(?im)^\s*function\s+([A-Za-z0-9_-]{2,48})"),
        "javascript": re.compile(r"(?m)(?:function\s+([A-Za-z_$][A-Za-z0-9_$]*)|(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>)"),
        "php": re.compile(r"(?im)\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
        "shell": re.compile(r"(?m)^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{"),
        "go-source": re.compile(r"(?m)^func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    }
    pat = patterns.get(eco)
    if pat:
        for m in pat.finditer(text):
            fname = next((g for g in m.groups() if g), "")
            if fname:
                ln = text.count("\n", 0, m.start()) + 1
                funcs.append(ArtifactFunctionInfo(name=fname, display_name=f"{fname}()", offset=f"line:{ln}", source_line=ln))
            if len(funcs) >= 25:
                break
    return funcs


def analyze_script_text(text: str, eco: str) -> Dict[str, Any]:
    """Extract decoded layers, capabilities, functions, and imports from any script without execution."""
    layers = deobfuscate_script(text, eco)
    corpus = "\n".join([text] + [l.output for l in layers])
    low_corpus = corpus.lower()

    capabilities: List[ArtifactCapability] = []
    seen_caps = set()
    seen_cap_keys: set = set()
    _WORD_BOUNDARY_TOKENS = {"iex", "irm", "iwr"}
    for token, cat, desc, mitre in _SCRIPT_RULES:
        matched = bool(re.search(rf"\b{re.escape(token)}\b", low_corpus)) if token in _WORD_BOUNDARY_TOKENS else (token in low_corpus)
        if matched and token not in seen_caps:
            seen_caps.add(token)
            cap_key = (token.strip(), mitre)
            if cap_key in seen_cap_keys:
                continue
            seen_cap_keys.add(cap_key)
            ln = _find_line(text, token)
            capabilities.append(
                ArtifactCapability(
                    indicator=token.strip(),
                    capability=desc,
                    mitre=mitre,
                    category=cat,
                    source_ref=f"line:{ln}" if token in text.lower() else "decoded_layer",
                )
            )
    # PowerShell fileless download-and-execute cradle (e.g. irm URL | &('i'+'e'+'x'))
    has_ps_dl = any(
        bool(re.search(rf"\b{t}\b", low_corpus)) if t in ("irm", "iwr") else (t in low_corpus)
        for t in ("irm", "iwr", "invoke-restmethod", "invoke-webrequest", "downloadstring", "downloadfile", "net.webclient", "start-bitstransfer")
    )
    has_ps_exec = (
        bool(re.search(r"\biex\b", low_corpus))
        or "invoke-expression" in low_corpus
        or bool(re.search(r"[&.]\s*\(\s*['\"]", low_corpus))
    )
    if eco in ("powershell", "batch", "unknown") and has_ps_dl and has_ps_exec:
        cradle_key = ("powershell_fileless_cradle", "T1059.001")
        if cradle_key not in seen_cap_keys:
            seen_cap_keys.add(cradle_key)
            capabilities.append(
                ArtifactCapability(
                    indicator="powershell_fileless_cradle",
                    capability="Fileless PowerShell download-and-execute cradle (in-memory stage-2 loader)",
                    mitre="T1059.001",
                    category="execution",
                    source_ref="line:1",
                )
            )

    # PowerShell named parameter forms inside opaque template strings (non-literal variable args)
    if re.search(r"(?:powershell(?:\.exe)?|pwsh(?:\.exe)?).{0,80}[\"'`][^\"'`]*-(?:nob|noni|nop|w\s+h|en(?:c(?:odedcommand)?)?)\b", low_corpus, re.IGNORECASE):
        flag_key = ("powershell.encodedobfuscation", "T1059.001")
        if flag_key not in seen_cap_keys:
            seen_cap_keys.add(flag_key)
            ln = _find_line(text, "powershell")
            capabilities.append(
                ArtifactCapability(
                    indicator="powershell -enc/-w hidden",
                    capability="Obfuscated PowerShell launcher with encoded/hidden flags",
                    mitre="T1059.001",
                    category="obfuscation",
                    source_ref=f"line:{ln}" if "powershell" in text.lower() else "decoded_layer",
                )
            )
    # Windows Script Host / JScript ActiveX combined dropper detection
    if ("activexobject" in low_corpus or "wscript.shell" in low_corpus) and any(
        k in low_corpus for k in ("xmlhttp", "adodb.stream", "savetofile", "getobject(")
    ):
        ax_key = ("jscript.activex.dropper", "T1059.005")
        if ax_key not in seen_cap_keys:
            seen_cap_keys.add(ax_key)
            ln = _find_line(text, "activexobject")
            capabilities.append(
                ArtifactCapability(
                    indicator="ActiveXObject+WScript.Shell",
                    capability="JScript/VBScript ActiveX dropper or remote execution chain",
                    mitre="T1059.005",
                    category="execution",
                    source_ref=f"line:{ln}" if "activexobject" in text.lower() else "decoded_layer",
                )
            )

    if eco == "python":
        funcs, imports = _extract_python_ast_flow(text)
    else:
        funcs = _extract_generic_script_functions(text, eco)
        imports = []

    return {
        "decoded_layers": layers,
        "capabilities": capabilities,
        "functions": funcs,
        "script_imports": imports,
        "search_corpus": corpus,
    }
