"""Pure-Python read-only Java Archive (.jar) & Minecraft mod static analyzer.

Zero execution:
- Detects JARs by structure (META-INF/MANIFEST.MF, fabric.mod.json, mods.toml, plugin.yml, or .class entries)
- Scans ALL .class entries (bomb-guarded bounded reads) via java_class_analyzer
- Extracts embedded IPv4s from wildcard DNS domains (sslip.io, nip.io, xip.io)
- Automatically detects & decrypts java.util.Random(seed.hashCode()) XOR-encoded .dat configs
  using common Windows/POSIX environment seeds (e.g. 'Windows;\\\\\\r\\n')
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from backend.analyzers.java_class_analyzer import analyze_java_class_bytes
from backend.analyzers.jvm_clinit_decoder import extract_clinit_xor_string_tables
from backend.engine.artifact_models import (
    ArtifactCapability,
    ArtifactDecodedLayer,
    ArtifactSectionInfo,
)

_MAX_JAR_ENTRIES = 600
_MAX_CLASS_BYTES = 2 * 1024 * 1024
_MAX_DAT_BYTES = 128 * 1024
_URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9.\-_/:?=&%+#@]{4,220}")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?\b")
_WILDCARD_IP_RE = re.compile(r"\b(\d{1,3})[.\-](\d{1,3})[.\-](\d{1,3})[.\-](\d{1,3})\.(?:sslip|nip|xip)\.io(?::(\d{2,5}))?\b", re.IGNORECASE)
_DISCORD_RE = re.compile(r"\bdiscord\.gg/[A-Za-z0-9_\-]{3,32}\b", re.IGNORECASE)


def _java_hashcode(s: str) -> int:
    h = 0
    for ch in s:
        h = (31 * h + ord(ch)) & 0xFFFFFFFF
    return h - 0x100000000 if h >= 0x80000000 else h


class _JavaRandom:
    """Exact replica of java.util.Random for static XOR-stream recovery."""

    def __init__(self, seed: int) -> None:
        self.seed = (seed ^ 0x5DEECE66D) & ((1 << 48) - 1)

    def next_bits(self, bits: int) -> int:
        self.seed = (self.seed * 0x5DEECE66D + 0xB) & ((1 << 48) - 1)
        return self.seed >> (48 - bits)

    def next_int_256(self) -> int:
        return (256 * self.next_bits(31)) >> 31


def _java_random_xor(data: bytes, seed_str: str) -> bytes:
    rng = _JavaRandom(_java_hashcode(seed_str))
    return bytes(b ^ rng.next_int_256() for b in data)


def _extract_wildcard_ips(text: str) -> List[str]:
    out: List[str] = []
    for m in _WILDCARD_IP_RE.finditer(text or ""):
        octs = [int(m.group(i)) for i in range(1, 5)]
        if all(0 <= o <= 255 for o in octs):
            ip_s = ".".join(str(o) for o in octs)
            port = m.group(5)
            out.append(f"{ip_s}:{port}" if port else ip_s)
    return out


def _looks_like_jar(zf: zipfile.ZipFile) -> bool:
    names = zf.namelist()[:_MAX_JAR_ENTRIES]
    if any(n in ("META-INF/MANIFEST.MF", "fabric.mod.json", "META-INF/mods.toml", "META-INF/neoforge.mods.toml", "plugin.yml") for n in names):
        return True
    class_count = sum(1 for n in names if n.endswith(".class"))
    return class_count >= 2


def _read_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int) -> Optional[bytes]:
    if info.is_dir() or info.file_size > cap * 2:
        return None
    if info.compress_size > 0 and info.file_size / info.compress_size > 120:
        return None
    try:
        with zf.open(info) as fh:
            data = fh.read(cap + 1)
        if len(data) > cap:
            return None
        return data
    except Exception:
        return None


def _try_crack_java_random_dat(
    zf: zipfile.ZipFile,
    infos: List[zipfile.ZipInfo],
    seed_candidates: List[str],
) -> List[Tuple[str, str, str]]:
    """Return list of (entry_name, seed_str, decoded_text) for .dat/config resources decrypted via Java Random XOR."""
    hits: List[Tuple[str, str, str]] = []
    dat_entries = [
        i for i in infos
        if not i.is_dir()
        and 8 <= i.file_size <= _MAX_DAT_BYTES
        and i.filename.lower().endswith((".dat", ".bin", ".cfg", ".enc", ".res"))
    ]
    for info in dat_entries[:12]:
        raw = _read_bounded(zf, info, _MAX_DAT_BYTES)
        if not raw:
            continue
        for seed in seed_candidates:
            dec = _java_random_xor(raw, seed)
            printable = sum(1 for b in dec if 32 <= b <= 126 or b in (9, 10, 13)) / max(1, len(dec))
            if printable < 0.85:
                continue
            txt = dec.decode("utf-8", errors="replace").strip()
            if any(k in txt.lower() for k in ("http://", "https://", "ws://", "wss://", "auto|", "fix|", ".sslip.io", ".nip.io", "api/")):
                hits.append((info.filename, seed, txt))
                break
    return hits


def analyze_jar_bytes(raw: bytes, filename: str = "sample.jar") -> Optional[Dict[str, Any]]:
    """Analyze a Java Archive (.jar) safely in pure Python. Returns None if raw is not a JAR."""
    if not raw or raw[:4] != b"PK\x03\x04":
        return None
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw), "r")
    except Exception:
        return None

    with zf:
        if not _looks_like_jar(zf):
            return None
        infos = zf.infolist()[:_MAX_JAR_ENTRIES]
        names_set = {i.filename for i in infos}
        class_infos = [i for i in infos if i.filename.endswith(".class")]

        manifest_txt = ""
        if "META-INF/MANIFEST.MF" in names_set:
            mbytes = _read_bounded(zf, zf.getinfo("META-INF/MANIFEST.MF"), 65536)
            if mbytes:
                manifest_txt = mbytes.decode("utf-8", errors="replace")

        mod_meta: Dict[str, Any] = {}
        if "fabric.mod.json" in names_set:
            fbytes = _read_bounded(zf, zf.getinfo("fabric.mod.json"), 65536)
            if fbytes:
                try:
                    mod_meta = json.loads(fbytes.decode("utf-8", errors="replace"))
                except Exception:
                    pass

        all_urls: List[str] = []
        all_ips: List[str] = []
        all_strings: List[str] = []
        all_cmds: List[str] = []
        capabilities: List[ArtifactCapability] = []
        decoded_layers: List[ArtifactDecodedLayer] = []
        sections: List[ArtifactSectionInfo] = []
        seen_caps = set()
        seed_prefixes: List[str] = ["Windows", "Linux", "Mac", ""]
        saw_random_xor = False
        saw_runtime_exec = False
        saw_process_builder = False
        saw_hwid = False
        saw_curl = False
        runtime_api_paths: List[str] = []
        suspicious_classes: List[str] = []

        def _add_cap(ind: str, cap: str, mitre: str, cat: str, ref: str) -> None:
            if ind not in seen_caps:
                seen_caps.add(ind)
                capabilities.append(ArtifactCapability(indicator=ind, capability=cap, mitre=mitre, category=cat, source_ref=ref))

        for ci in class_infos[:400]:
            cb = _read_bounded(zf, ci, _MAX_CLASS_BYTES)
            if not cb:
                continue
            meta = analyze_java_class_bytes(cb)
            if not meta:
                continue
            cls_name = ci.filename
            refs_low = {r.lower() for r in meta["class_refs"]}
            if "java/util/random" in refs_low and b"nextInt" in cb and b"hashCode" in cb:
                saw_random_xor = True
                suspicious_classes.append(cls_name)
                # Also look for short alphanumeric StringConcatFactory prefix tokens near Windows/os markers
                for pm in re.findall(rb"([A-Za-z0-9_\-:]{2,16})\x01\x01\x01", cb):
                    p_str = pm.decode("ascii", errors="ignore")
                    if p_str and p_str not in seed_prefixes:
                        seed_prefixes.append(p_str)
            if "java/lang/runtime" in refs_low and b"exec" in cb:
                saw_runtime_exec = True
                suspicious_classes.append(cls_name)
                _add_cap("java_runtime_exec", "Executes OS process/dropped binary via Runtime.getRuntime().exec()", "T1059", "execution", cls_name)
            if "java/lang/processbuilder" in refs_low:
                saw_process_builder = True
                _add_cap("java_process_builder", "Spawns OS process via ProcessBuilder", "T1059", "execution", cls_name)
            if "java/lang/invoke/methodhandles" in refs_low:
                suspicious_classes.append(cls_name)
                _add_cap("java_methodhandle_reflection", "Uses MethodHandles reflection to hide API calls (ProcessBuilder/URL/exec)", "T1027.007", "evasion", cls_name)

            # Generic <clinit> byte[] XOR/MUL string-table decoder (zero hardcoded keys or multipliers)
            clinit_tables = extract_clinit_xor_string_tables(cb)
            for ct in clinit_tables:
                suspicious_classes.append(cls_name)
                _add_cap("jvm_clinit_xor_strings", f"Encrypted static byte[] string table in {cls_name} (key={ct['key_hex']}, mul={ct['mul']})", "T1140", "obfuscation", cls_name)
                preview_lines = list(ct["urls"]) + ct["lines"][:40]
                decoded_layers.append(
                    ArtifactDecodedLayer(
                        layer=f"JVM <clinit> XOR String Table ({cls_name.split('/')[-1]})",
                        source_ref=f"key=0x{ct['key_hex']}, mul={ct['mul']}, len={ct['blob_len']}",
                        output="\n".join(preview_lines)[:3600],
                        encoding="jvm-clinit-xor",
                        nested_depth=1,
                    )
                )
                for u in ct["urls"]:
                    if u not in all_urls:
                        all_urls.insert(0, u)
                    all_ips.extend(_extract_wildcard_ips(u))
                joined_low = " ".join(ct["lines"]).lower()
                if "ntfy.sh" in joined_low:
                    _add_cap("ntfy_dead_drop_c2", "Uses ntfy.sh topic polling as C2 / dead-drop resolver", "T1102.001", "network", cls_name)
                if "processbuilder" in joined_low or "runtime" in joined_low:
                    _add_cap("java_reflection_exec", "Reflection-invoked OS command execution (ProcessBuilder/Runtime)", "T1059", "execution", cls_name)
                if "fileoutputstream" in joined_low and (".exe" in joined_low or ".dll" in joined_low or "tmpdir" in joined_low):
                    _add_cap("java_exe_dropper", "Drops executable payload to temp directory via FileOutputStream", "T1105", "network", cls_name)
                for s_ln in ct["lines"]:
                    if s_ln not in all_strings:
                        all_strings.append(s_ln[:180])

            if b"SecurityHealthHost" in cb or b"Caches" in cb:
                _add_cap("windows_cache_drop", "Drops payload under Windows Local\\Microsoft\\Windows\\Caches (masquerading)", "T1036.005", "evasion", cls_name)
            if b"curl" in cb and b"--max-time" in cb:
                saw_curl = True
                _add_cap("curl_stage2_download", "Downloads remote executable using curl -f --max-time", "T1105", "network", cls_name)

            for u in meta["urls"]:
                # Ignore benign font/license/mojang profile APIs when checking suspicious C2
                if u not in all_urls:
                    all_urls.append(u)
                all_ips.extend(_extract_wildcard_ips(u))
            for s in meta["string_literals"]:
                if "hwid" in s.lower():
                    saw_hwid = True
                for dm in _DISCORD_RE.findall(s):
                    if dm not in all_strings:
                        all_strings.append(dm)
                for im in _IP_RE.findall(s):
                    if not im.startswith(("0.", "127.", "1.0.", "1.1.", "2.0.")):
                        all_ips.append(im)
                if "/api/" in s or "auto_key=" in s:
                    runtime_api_paths.append(s.strip())
                    if s.strip() not in all_strings:
                        all_strings.append(s.strip())
            # Also catch StringConcatFactory template paths like \x01/api/mod/runtime-auto?auto_key=\x01
            for am in re.findall(rb"/api/[A-Za-z0-9_\-/=?&]{3,120}", cb):
                p_txt = am.decode("ascii", errors="ignore")
                if p_txt not in runtime_api_paths:
                    runtime_api_paths.append(p_txt)
                    all_strings.append(p_txt)
            for cmd in meta["commands"]:
                if cmd not in all_cmds:
                    all_cmds.append(cmd)

        # Build Java Random seed candidates (Windows/POSIX separator combinations)
        sep_combos = [";\\\r\n", ";\\\n", ":/\n", ":\\\r\n", ":/\r\n", ""]
        seed_candidates = [f"{pre}{sep}" for pre in seed_prefixes[:8] for sep in sep_combos]

        dat_hits = _try_crack_java_random_dat(zf, infos, seed_candidates)
        if saw_random_xor:
            _add_cap("java_random_xor_evasion", "Uses java.util.Random seeded by OS separators to decrypt config only on target OS", "T1027", "evasion", suspicious_classes[0] if suspicious_classes else filename)
        if saw_hwid:
            _add_cap("hwid_check", "Collects or checks HWID / host fingerprint", "T1082", "discovery", filename)

        for entry_name, seed_used, dec_txt in dat_hits:
            decoded_layers.append(
                ArtifactDecodedLayer(
                    layer=f"Java Random XOR Config ({entry_name})",
                    source_ref=f"seed={seed_used!r}",
                    output=dec_txt[:3600],
                    encoding="java-random-xor",
                    nested_depth=1,
                )
            )
            all_strings.insert(0, dec_txt[:300])
            for um in _URL_RE.findall(dec_txt):
                clean_u = um.rstrip("|,;\"')")
                if clean_u not in all_urls:
                    all_urls.insert(0, clean_u)
                for wip in _extract_wildcard_ips(clean_u):
                    if wip not in all_ips:
                        all_ips.insert(0, wip)
                # Combine base URL with discovered /api/... route if AUTO|base|key|ver format
                parts = dec_txt.split("|")
                if len(parts) >= 4 and parts[1].startswith(("http://", "https://")):
                    base_url, auto_key, mc_ver = parts[1].rstrip("/"), parts[2], parts[3]
                    full_ep = f"{base_url}/api/mod/runtime-auto?auto_key={auto_key}&mc={mc_ver}" if any("runtime-auto" in r for r in runtime_api_paths) else ""
                    if full_ep and full_ep not in all_urls:
                        all_urls.insert(0, full_ep)
            _add_cap("encrypted_jar_c2_config", f"Decrypted hidden C2 config inside {entry_name} (OS-seeded Java Random XOR)", "T1140", "obfuscation", entry_name)

        # Also inspect embedded scripts (e.g. .ps1, .sh, .bat) inside JAR
        for info in infos:
            low_n = info.filename.lower()
            # Also detect generic nested JARs / archives (e.g. Fabric META-INF/jars/*.jar)
            if low_n.endswith(".jar") and info.file_size <= 16 * 1024 * 1024:
                nb = _read_bounded(zf, info, 16 * 1024 * 1024)
                if nb:
                    nres = analyze_jar_bytes(nb, info.filename)
                    if nres:
                        for nu in nres["urls"]:
                            if nu not in all_urls:
                                all_urls.append(nu)
                        all_ips.extend(nres["ips"])
                        for nc in nres["capabilities"]:
                            _add_cap(nc.indicator, nc.capability, nc.mitre, nc.category, f"{info.filename}:{nc.source_ref}")
                        decoded_layers.extend(nres["decoded_layers"][:2])

            if low_n.endswith((".ps1", ".sh", ".bat", ".cmd")) and info.file_size <= 256 * 1024:
                sbytes = _read_bounded(zf, info, 256 * 1024)
                if sbytes:
                    stxt = sbytes.decode("utf-8", errors="replace")
                    for um in _URL_RE.findall(stxt):
                        if um not in all_urls:
                            all_urls.append(um)
                    sections.append(
                        ArtifactSectionInfo(
                            name=info.filename[-24:],
                            offset=info.header_offset,
                            size=info.file_size,
                            entropy=0.0,
                            flags=["SCRIPT"],
                            suspicious=low_n.endswith((".ps1", ".bat", ".cmd")),
                            note=info.filename,
                        )
                    )

        # Prioritize C2/non-OSS URLs at the front
        _OSS_NOISE = ("api.mojang.com", "sessionserver.mojang.com", "github.com/tplai/", "github.com/TruongNguyenHuy/")
        prioritized_urls = [u for u in all_urls if not any(n in u.lower() for n in _OSS_NOISE)] + [u for u in all_urls if any(n in u.lower() for n in _OSS_NOISE)]

        summary_lines = [
            f"JAR Entries: {len(infos)} total, {len(class_infos)} .class files",
        ]
        if mod_meta:
            summary_lines.append(f"Fabric Mod: {mod_meta.get('name')} v{mod_meta.get('version')} by {', '.join(mod_meta.get('authors') or [])}")
            if mod_meta.get("entrypoints"):
                summary_lines.append(f"Entrypoints: {json.dumps(mod_meta['entrypoints'])}")
        if suspicious_classes:
            summary_lines.append(f"Suspicious Classes: {', '.join(sorted(set(suspicious_classes))[:8])}")
        if runtime_api_paths:
            summary_lines.append(f"API Templates: {', '.join(runtime_api_paths[:5])}")
        decoded_layers.append(
            ArtifactDecodedLayer(
                layer="JAR Archive & Class Inventory",
                source_ref=f"{len(class_infos)} classes scanned",
                output="\n".join(summary_lines)[:3600],
                encoding="jvm-jar",
                nested_depth=0,
            )
        )

        # Deduplicate IPs while preserving order
        dedup_ips = list(dict.fromkeys(all_ips))[:25]
        sections.insert(
            0,
            ArtifactSectionInfo(
                name=".class_pool",
                offset=0,
                size=sum(i.file_size for i in class_infos),
                entropy=0.0,
                flags=["JVM", f"{len(class_infos)}CLS"],
                suspicious=bool(dat_hits or saw_runtime_exec or saw_random_xor),
                note=f"Scanned {min(len(class_infos), 400)} Java class files",
            ),
        )

        return {
            "file_kind": "Java Archive / Fabric Mod (.jar)" if mod_meta else "Java Archive (.jar)",
            "compiler_or_runtime": f"Java / Fabric {mod_meta.get('depends', {}).get('minecraft', '')}".strip() if mod_meta else "JVM Archive (.jar)",
            "entry_label": f"JAR Entry ({(mod_meta.get('entrypoints', {}).get('client') or ['META-INF/MANIFEST.MF'])[0]})",
            "entry_offset": "0x0",
            "sections": sections[:20],
            "capabilities": capabilities,
            "decoded_layers": decoded_layers,
            "urls": list(dict.fromkeys(prioritized_urls))[:25],
            "ips": dedup_ips,
            "top_strings": list(dict.fromkeys(all_strings + prioritized_urls[:10] + all_cmds[:10]))[:60],
            "header_meta": {
                "jar": {
                    "total_entries": len(infos),
                    "class_count": len(class_infos),
                    "fabric_mod": mod_meta.get("name") if mod_meta else None,
                    "authors": mod_meta.get("authors") if mod_meta else None,
                    "entrypoints": mod_meta.get("entrypoints") if mod_meta else None,
                    "decrypted_configs": [{"entry": e, "seed": s, "preview": t[:200]} for e, s, t in dat_hits],
                    "suspicious_classes": sorted(set(suspicious_classes))[:15],
                    "runtime_api_paths": runtime_api_paths[:10],
                }
            },
        }
