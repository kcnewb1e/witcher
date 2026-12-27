"""Detection-engineering-grade YARA rule generator with self-match verification.

Key safeguards vs naive string dumping:
1. Never emits Witcher display tokens like 'kernel32.dll!CreateProcessW' as string literals;
   uses `pe.imports("kernel32.dll", "CreateProcessW")` instead for real PE import matching.
2. Filters benign/noise URLs (docs_oss, social_community, localhost_ipc, XML schemas, DoH)
   and generic runtime/framework strings (System.Net.Http, WebClient, http/1.1, mscorlib).
3. Verifies every emitted string actually exists in raw artifact bytes (ASCII or UTF-16LE),
   so encoded-only runtime plaintexts never break rule matching on disk.
4. Supports hex byte signatures for PIC shellcode (sockaddr_in imm64, PEB walk, ROR13) and
   raw encoded string literals with inline comments describing what they decode to.
5. Enforces magic + filesize guards (including `dotnet` as PE `uint16(0) == 0x5A4D`).
6. Compiles & self-match tests generated rules via `yara-python` when available.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

from backend.analyzers.ioc_classifier import classify_ip_ioc, classify_url

try:
    import yara  # type: ignore
except Exception:
    yara = None

_GENERIC_NOISE_STRS = {
    "http/1.0",
    "http/1.1",
    "http/1.1h",
    "http/2",
    "get ",
    "post ",
    "content-type",
    "user-agent",
    "kernel32.dll",
    "user32.dll",
    "advapi32.dll",
    "ntdll.dll",
    "ws2_32.dll",
    "wininet.dll",
    "winhttp.dll",
    "mscorlib",
    "system.net.http",
    "system.net.sockets",
    "system.diagnostics.process",
    "system.windows.forms",
    "system.core",
    "system.io",
    "webclient",
    "httpclient",
    "httpwebrequest",
    "httpwebresponse",
    "webrequest",
    "webresponse",
    "tcpclient",
    "processstartinfo",
    "filestream",
    "memorymappedfile",
    "deletefiles",
    "gzipstream",
    "deflatestream",
    "getexecutingassembly",
    "remotecertificatevalidationcallback",
    "loadlibrarya",
    "loadlibraryw",
    "getprocaddress",
    "virtualprotect",
    "virtualalloc",
    "createfilew",
    "createfilea",
    "writefile",
    "readfile",
    "closehandle",
    "sleep",
    "exitprocess",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "mozilla/5.0",
    "registry",
    "registrykey",
    "software\\microsoft\\windows\\currentversion",
}

_EXTRA_BENIGN_URL_SUBSTRS = (
    "cloudflare-dns.com",
    "dns.google",
    "docs.rs/",
    "doc.rust-lang.org",
    "crates.io/",
    "github.com/rust-lang",
    "schemas.microsoft.com",
    "microsoft.com/en-us",
    "golang.org",
    "pkg.go.dev",
    "pypi.org",
    "npmjs.com",
    "w3.org",
    "digicert.com",
    "sectigo.com",
    "letsencrypt.org",
    "ocsp.",
    "crl.",
    "timestamp.",
    "127.0.0.1",
    "localhost",
)


def _safe_ident(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name or "artifact")
    if cleaned and cleaned[0].isdigit():
        cleaned = f"f_{cleaned}"
    return cleaned[:38] or "artifact"


def _yara_escape(s: str) -> str:
    out: List[str] = []
    for ch in s:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif 32 <= code <= 126:
            out.append(ch)
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            hi, lo = (code >> 8) & 0xFF, code & 0xFF
            out.append(f"\\x{hi:02x}")
            if 32 <= lo <= 126 and lo not in (34, 92):
                out.append(chr(lo))
            else:
                out.append(f"\\x{lo:02x}")
        else:
            out.append("?")
    return "".join(out)


def _present_in_raw(raw: Optional[bytes], text: str) -> bool:
    if raw is None:
        return True
    if not text:
        return False
    asc = text.encode("latin-1", errors="ignore")
    if asc and asc in raw:
        return True
    u16 = text.encode("utf-16-le", errors="ignore")
    if u16 and u16 in raw:
        return True
    # Case-insensitive quick check for ASCII strings
    if len(asc) >= 5 and asc.lower() in raw.lower():
        return True
    return False


def _is_generic_or_noisy_str(s: str) -> bool:
    low = s.strip().lower()
    if len(low) < 6 or len(low) > 96:
        return True
    if low in _GENERIC_NOISE_STRS:
        return True
    if "!" in low and any(d in low for d in (".dll!", ".so!")):
        return True
    if low.startswith(("system.", "microsoft.", "newtonsoft.", "http/1.", "http://", "https://", "std::", ".?av", "__imp_", ".")):
        return True
    if "http://" in low or "https://" in low:
        return True
    if any(b in low for b in _EXTRA_BENIGN_URL_SUBSTRS):
        return True
    # Reject truncated/random HTTP header fragments like "http/1.1H"
    if re.match(r"^https?/\d\.\d[a-z]?$", low):
        return True
    # Reject pure hex hashes of length 32/40/64 unless explicitly an encoded key
    if re.fullmatch(r"[0-9a-f]{32,64}", low):
        return True
    # Reject strings with very low alphanumeric diversity (punctuation/whitespace junk)
    if sum(1 for c in low if c.isalnum()) < 4:
        return True
    return False


def _clean_single_url(url: str) -> str:
    raw = (url or "").strip().rstrip(".,;'\")")
    if not raw.lower().startswith(("http://", "https://")):
        return ""
    # Split concatenated Rust/Go string literals (e.g. "https://a.comhttps://b.com")
    m2 = re.search(r"https?://", raw[8:], re.IGNORECASE)
    if m2:
        raw = raw[: 8 + m2.start()]
    # Ensure host has a valid TLD (avoid truncated "https://eth.drpc")
    host = raw.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
    if "." not in host:
        return ""
    tld = host.rsplit(".", 1)[-1].lower()
    if not re.fullmatch(r"[a-z]{2,12}", tld) and not host.replace(".", "").isdigit():
        return ""
    # Drop obvious public DNS resolver concat artifacts & sequential byte patterns like 16.15.14.13
    if host.startswith("1.1.1.") or host.startswith("8.8.8.") or host.startswith("1.0.0."):
        return ""
    if host.replace(".", "").isdigit():
        octs = [int(x) for x in host.split(".") if x.isdigit()]
        if len(octs) == 4 and (
            all(octs[i + 1] - octs[i] == 1 for i in range(3))
            or all(octs[i] - octs[i + 1] == 1 for i in range(3))
        ):
            return ""
    # Reject truncated RPC-like host without real TLD (e.g. "https://eth.drpc")
    if "/" not in raw[8:] and tld in ("drpc", "rpc", "http", "https", "www"):
        return ""
    return raw[:110]


def _is_sequential_ip(ip_str: str) -> bool:
    clean = (ip_str or "").split(":", 1)[0]
    if not clean.replace(".", "").isdigit():
        return False
    octs = [int(x) for x in clean.split(".") if x.isdigit()]
    if len(octs) != 4:
        return False
    return all(octs[i + 1] - octs[i] == 1 for i in range(3)) or all(octs[i] - octs[i + 1] == 1 for i in range(3))


def _is_high_signal_url(url: str) -> bool:
    low = (url or "").strip().lower()
    if not low.startswith(("http://", "https://")):
        return False
    if any(b in low for b in _EXTRA_BENIGN_URL_SUBSTRS):
        return False
    info = classify_url(url)
    if info.get("is_noise"):
        return False
    if info.get("category") in ("docs_oss", "social_community", "localhost_ipc", "xml_schema_noise", "truncated_fragment"):
        return False
    return info.get("risk_tier") in ("high", "medium")


def _filesize_cap(size_bytes: int) -> str:
    if size_bytes <= 0:
        return ""
    target = max(size_bytes * 3, 256 * 1024)
    if target <= 512 * 1024:
        return "512KB"
    if target <= 1 * 1024 * 1024:
        return "1MB"
    if target <= 2 * 1024 * 1024:
        return "2MB"
    if target <= 5 * 1024 * 1024:
        return "5MB"
    if target <= 10 * 1024 * 1024:
        return "10MB"
    if target <= 20 * 1024 * 1024:
        return "20MB"
    if target <= 50 * 1024 * 1024:
        return "50MB"
    return "100MB"


def _select_pe_imports(imports: List[Any], ecosystem: str) -> List[Tuple[str, str]]:
    if ecosystem != "pe" or not imports:
        return []
    priority = {
        "virtualallocex",
        "writeprocessmemory",
        "createremotethread",
        "ntunmapviewofsection",
        "queueuserapc",
        "isdebuggerpresent",
        "bitblt",
        "internetopenurla",
        "internetopenurlw",
        "internetconnecta",
        "httpsendrequesta",
        "urldownloadtofilea",
        "urldownloadtofilew",
        "regsetvalueexa",
        "regsetvalueexw",
        "createprocessa",
        "createprocessw",
        "shellexecutea",
        "shellexecutew",
        "virtualprotect",
    }
    out: List[Tuple[str, str]] = []
    seen = set()
    for imp in imports:
        lib = str(getattr(imp, "library", "") or "").strip()
        sym = str(getattr(imp, "symbol", "") or "").strip()
        if not lib or not sym or sym.startswith("(") or sym.startswith("ord_"):
            continue
        if sym.lower() in priority and (lib.lower(), sym.lower()) not in seen:
            seen.add((lib.lower(), sym.lower()))
            out.append((lib, sym))
        if len(out) >= 4:
            break
    return out


def _build_hex_sigs(raw: Optional[bytes], shellcode_info: Optional[Dict[str, Any]]) -> List[Tuple[str, str]]:
    if not raw or not shellcode_info:
        return []
    sigs: List[Tuple[str, str]] = []
    for st in (shellcode_info.get("sockaddr_targets") or [])[:2]:
        rh = str(st.get("raw_hex") or "").replace("0x", "").strip()
        if len(rh) == 16:
            # Convert big-endian literal back to little-endian memory bytes
            le_bytes = bytes.fromhex(rh)[::-1]
            if le_bytes in raw:
                hex_fmt = " ".join(f"{b:02X}" for b in le_bytes)
                sigs.append((hex_fmt, f"AF_INET sockaddr_in {st.get('endpoint', '')}"))
    if shellcode_info.get("peb_walk") and shellcode_info.get("ror13_hash"):
        if b"\x65\x48\x8b\x52\x60" in raw:
            sigs.append(("65 48 8B 52 60", "x64 PEB walk (gs:[0x60])"))
        elif b"\x64\xa1\x30\x00\x00\x00" in raw:
            sigs.append(("64 A1 30 00 00 00", "x86 PEB walk (fs:[0x30])"))
        m_ror = re.search(rb"\xc1[\xc8-\xcf]\x0d", raw)
        if m_ror:
            sigs.append((" ".join(f"{b:02X}" for b in m_ror.group(0)), "ROR13 API hash rotation"))
    return sigs[:4]


def _verify_yara(source: str, raw: Optional[bytes]) -> Tuple[bool, str]:
    if yara is None:
        return False, "draft_yara_unavailable"
    try:
        compiled = yara.compile(source=source)
    except Exception as exc:
        return False, f"compile_error:{type(exc).__name__}"
    if raw is None:
        return True, "compiled_no_raw"
    try:
        hits = compiled.match(data=raw)
        return bool(hits), ("verified_self_match" if hits else "compiled_no_self_match")
    except Exception as exc:
        return False, f"match_error:{type(exc).__name__}"


def _format_rule(
    rule_name: str,
    meta_lines: List[str],
    modules: List[str],
    string_lines: List[str],
    condition: str,
) -> str:
    imports_hdr = "".join(f'import "{m}"\n' for m in dict.fromkeys(modules))
    if imports_hdr:
        imports_hdr += "\n"
    meta_block = "\n".join(f"        {ln}" for ln in meta_lines)
    str_block = f"    strings:\n" + "\n".join(f"        {ln}" for ln in string_lines) + "\n" if string_lines else ""
    return (
        f"{imports_hdr}"
        f"rule {rule_name}\n"
        "{\n"
        "    meta:\n"
        f"{meta_block}\n"
        f"{str_block}"
        "    condition:\n"
        f"        {condition}\n"
        "}\n"
    )


def build_quality_yara_rule(
    filename: str,
    sha256: str,
    ecosystem: str,
    file_magic: str,
    strings: List[str],
    urls: List[str],
    caps: List[Any],
    ips: Optional[List[str]] = None,
    suspicious_paths: Optional[List[str]] = None,
    imports: Optional[List[Any]] = None,
    obf_string_report: Optional[Dict[str, Any]] = None,
    shellcode_info: Optional[Dict[str, Any]] = None,
    packer_report: Optional[Dict[str, Any]] = None,
    raw: Optional[bytes] = None,
    size_bytes: int = 0,
    imphash: str = "",
    risk_score: int = 0,
    verdict: str = "",
) -> str:
    """Build a detection-engineering YARA rule verified to compile & self-match raw bytes."""
    eff_size = size_bytes or (len(raw) if raw is not None else 0)
    rule_name = f"witcher_{_safe_ident(filename.rsplit('.', 1)[0])}_{sha256[:6]}"
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    mitres = sorted({str(getattr(c, "mitre", "") or "").strip() for c in caps if getattr(c, "mitre", "")})

    # 1. High-signal IOC strings (urls & non-loopback IPs verified on disk)
    ioc_strs: List[Tuple[str, str]] = []
    seen = set()
    for u in urls:
        uc = _clean_single_url(u)
        if not uc:
            continue
        if uc not in seen and _is_high_signal_url(uc) and _present_in_raw(raw, uc):
            seen.add(uc)
            ioc_strs.append((uc, ""))
        if len(ioc_strs) >= 4:
            break
    for ip_val in (ips or []):
        ip_c = (ip_val or "").strip()
        if ip_c.startswith(("1.1.1.", "8.8.8.", "1.0.0.")) or _is_sequential_ip(ip_c):
            continue
        info = classify_ip_ioc(ip_c)
        if not info.get("is_noise") and info.get("category") not in ("localhost_ipc", "private_lan") and ip_c not in seen:
            if _present_in_raw(raw, ip_c):
                seen.add(ip_c)
                ioc_strs.append((ip_c, ""))
        if len(ioc_strs) >= 5:
            break

    # 2. Raw encoded string literals (for obfuscated-string malware like vigenere_b64)
    enc_strs: List[Tuple[str, str]] = []
    for ds in ((obf_string_report or {}).get("decoded_strings") or [])[:12]:
        enc_val = str(ds.get("encoded") or "").strip()
        dec_val = str(ds.get("decoded") or "").strip()
        if 12 <= len(enc_val) <= 92 and enc_val not in seen and _present_in_raw(raw, enc_val):
            # Prefer encoded strings that decode to IOCs/persistence/AV/plugins
            if re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|http|/|\.php|\.exe|\.dll|run|startup|cred|avast|kaspersky)", dec_val, re.I):
                seen.add(enc_val)
                enc_strs.append((enc_val, f"decodes to: {dec_val[:48].replace(chr(10), ' ').replace(chr(13), ' ')}"))
        if len(enc_strs) >= 4:
            break

    # 3. Hex byte signatures for PIC shellcode / sockaddr_in / PEB+ROR13
    hex_sigs = _build_hex_sigs(raw, shellcode_info)

    # 4. Unique high-signal plaintext strings (paths & non-generic strings present on disk)
    uniq_strs: List[Tuple[str, str]] = []
    for s in list(suspicious_paths or []) + list(strings or []):
        sc = (s or "").strip()
        if sc in seen or _is_generic_or_noisy_str(sc):
            continue
        if _present_in_raw(raw, sc):
            seen.add(sc)
            uniq_strs.append((sc, ""))
        if len(uniq_strs) >= 4:
            break

    # 5. Real PE import checks (NEVER emit "dll!api" as a string literal!)
    pe_imps = _select_pe_imports(imports or [], ecosystem)

    # Only include generic $str* fallback when there are NO strong $ioc/$enc/$hx signatures
    # (prevents mass false positives like 'HttpWebRequest and HttpWebResponse'!)
    include_strs_in_cond = bool(uniq_strs) and not (ioc_strs or enc_strs or hex_sigs) and len(uniq_strs) >= 1
    emitted_uniq = uniq_strs if include_strs_in_cond else []

    # Assemble string table (ONLY referenced groups!)
    str_lines: List[str] = []
    for i, (val, cmt) in enumerate(ioc_strs, start=1):
        suffix = f" // {cmt}" if cmt else ""
        str_lines.append(f'$ioc{i} = "{_yara_escape(val)}" ascii wide nocase{suffix}')
    for i, (val, cmt) in enumerate(enc_strs, start=1):
        suffix = f" // {cmt}" if cmt else ""
        str_lines.append(f'$enc{i} = "{_yara_escape(val)}" ascii{suffix}')
    for i, (hx, cmt) in enumerate(hex_sigs, start=1):
        str_lines.append(f"$hx{i} = {{ {hx} }} // {cmt}")
    for i, (val, cmt) in enumerate(emitted_uniq, start=1):
        str_lines.append(f'$str{i} = "{_yara_escape(val)}" ascii wide nocase')

    # Magic & filesize guards
    modules: List[str] = []
    cond_parts: List[str] = []
    if ecosystem in ("pe", "dotnet", "go-binary") and (file_magic.startswith("MZ") or ecosystem in ("pe", "dotnet")):
        cond_parts.append("uint16(0) == 0x5A4D")
    elif ecosystem in ("elf", "go-binary"):
        cond_parts.append("uint32(0) == 0x464C457F")

    fcap = _filesize_cap(eff_size)
    if fcap:
        cond_parts.append(f"filesize < {fcap}")

    # Build strict behavioral/indicator logic (referencing every defined string group!)
    logic_clauses: List[str] = []
    if ioc_strs:
        logic_clauses.append("(1 of ($ioc*))")
    if enc_strs:
        req = min(2, len(enc_strs))
        logic_clauses.append(f"({req} of ($enc*))")
    if hex_sigs:
        req = min(2, len(hex_sigs))
        logic_clauses.append(f"({req} of ($hx*))")
    if emitted_uniq:
        req = min(2, len(emitted_uniq))
        logic_clauses.append(f"({req} of ($str*))")

    # Add PE import guard only for real native PE with suspicious imports (tightens FP drastically!)
    pe_clause = ""
    if pe_imps and ecosystem == "pe":
        modules.append("pe")
        # Require at least 1 or 2 real suspicious imports when available
        checks = [f'pe.imports("{_yara_escape(lib)}", "{_yara_escape(sym)}")' for lib, sym in pe_imps[:3]]
        pe_clause = f"({' and '.join(checks[:2])})" if len(checks) >= 2 else checks[0]

    if logic_clauses:
        if len(logic_clauses) == 1:
            body_logic = logic_clauses[0]
        else:
            body_logic = "(" + " or ".join(logic_clauses) + ")"
        if pe_clause and not hex_sigs and not enc_strs:
            # Pair unique strings/URLs with PE import anchor only when it holds for raw bytes
            cond_parts.append(body_logic)
            if ioc_strs:
                cond_parts.append(pe_clause)
        elif pe_clause and len(pe_imps) >= 2 and not hex_sigs:
            cond_parts.append(body_logic)
            cond_parts.append(pe_clause)
        else:
            cond_parts.append(body_logic)
    elif pe_clause:
        cond_parts.append(pe_clause)
    else:
        # Clean structural fallback when zero discriminating strings exist on disk
        # (e.g. VMProtect/Themida/UPX packed binaries). Avoid pe.imphash() because
        # OpenSSL-less libyara 3.x builds fail to compile it; keep imphash in meta:.
        str_lines = []
        modules = ["pe"] if ecosystem in ("pe", "dotnet") else []
        pk_secs = [str(s) for s in ((packer_report or {}).get("packer_sections") or []) if s]
        dom_sec = str((packer_report or {}).get("dominant_section") or "").strip()
        if ecosystem in ("pe", "dotnet") and pk_secs:
            sec_checks = " or ".join(
                f'(pe.sections[i].name == "{_yara_escape(sn)}" and pe.sections[i].raw_data_size > 0)' for sn in pk_secs[:3]
            )
            cond_parts.append(f"for any i in (0..pe.number_of_sections - 1) : ({sec_checks})")
            if imphash and pe_imps:
                checks = [f'pe.imports("{_yara_escape(lib)}", "{_yara_escape(sym)}")' for lib, sym in pe_imps[:2]]
                cond_parts.append(checks[0])
        elif ecosystem in ("pe", "dotnet") and (packer_report or {}).get("raw_text_wiped") and dom_sec:
            cond_parts.append(f'for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == "{_yara_escape(dom_sec)}" and pe.sections[i].raw_data_size > 0)')
        elif ecosystem in ("pe", "dotnet") and imphash:
            cond_parts.append(f'pe.imphash() == "{imphash.lower()}"')
        else:
            if ecosystem in ("pe", "dotnet"):
                cond_parts = ["uint16(0) == 0x5A4D", f"filesize == {eff_size}"]
            elif ecosystem in ("elf", "go-binary"):
                cond_parts = ["uint32(0) == 0x464C457F", f"filesize == {eff_size}"]
            else:
                cond_parts = [f"filesize == {eff_size}"]

    def make_meta(quality_status: str) -> List[str]:
        m = [
            f'description = "Auto-generated detection draft for {_yara_escape(filename)}"',
            f'author = "Witcher Artifact Flow"',
            f'date = "{today}"',
            'tlp = "TLP:AMBER"',
            f'ecosystem = "{_yara_escape(ecosystem)}"',
            f'verdict = "{_yara_escape(verdict or "TRIAGE")}"',
            f'risk_score = {int(risk_score)}',
            f'sha256 = "{sha256}"',
        ]
        if imphash:
            m.append(f'imphash = "{imphash.lower()}"')
        if (packer_report or {}).get("detected"):
            m.append(f'packer = "{_yara_escape(str(packer_report.get("protector") or "unknown"))}"')
        if mitres:
            m.append(f'mitre_attack = "{", ".join(mitres[:12])}"')
        m.append(f'quality = "{quality_status}"')
        return m

    condition = " and ".join(cond_parts)
    candidate_rule = _format_rule(rule_name, make_meta("pending"), modules, str_lines, condition)
    matched, qstatus = _verify_yara(candidate_rule, raw)

    # Fallback 1: if pe.imphash() failed on OpenSSL-less libyara, drop to exact header + filesize
    if not matched and "pe.imphash()" in condition and raw is not None:
        fb_cond = "uint16(0) == 0x5A4D" + (f" and filesize == {eff_size}" if eff_size else "")
        fb_rule = _format_rule(rule_name, make_meta("pending"), [], str_lines, fb_cond)
        fb_matched, fb_status = _verify_yara(fb_rule, raw)
        if fb_matched:
            return _format_rule(rule_name, make_meta(fb_status), [], str_lines, fb_cond)

    # Fallback 2: if PE import guard caused mismatch (e.g. case sensitivity/forwarded export), retry without pe.imports
    if not matched and pe_clause and raw is not None:
        retry_parts = [p for p in cond_parts if p != pe_clause]
        retry_mods = [m for m in modules if m != "pe"]
        if retry_parts:
            retry_rule = _format_rule(rule_name, make_meta("pending"), retry_mods, str_lines, " and ".join(retry_parts))
            r_matched, r_status = _verify_yara(retry_rule, raw)
            if r_matched:
                return _format_rule(rule_name, make_meta(r_status), retry_mods, str_lines, " and ".join(retry_parts))

    return _format_rule(rule_name, make_meta(qstatus), modules, str_lines, condition)
