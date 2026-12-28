"""Orchestrator for Universal Zero-Execution File & Malware Behavioral Flow Analysis.

Combines PE (pefile), ELF/.so/Go (pyelftools), Script AST/Deobfuscation (Python, PowerShell,
JS/TS/VBS, PHP, Shell, Batch), Unknown Blob analysis (entropy heatmap, XOR C2 hunter, embedded
magic carving), optional isolated radare2 sidecar delegation, DAG flow graph generation,
auto-YARA rule drafting, and grounded AI explanation.
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import os
import re
import uuid
import zlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx

from backend.analyzers.aplib_lcg_hunter import hunt_aplib_lcg_blobs
from backend.analyzers.apk_analyzer import analyze_apk_bytes
from backend.analyzers.artifact_ai import enrich_artifact_with_ai, plan_unpack_strategies_with_ai
from backend.analyzers.blob_analyzer import (
    bytes_entropy,
    carve_embedded_magics,
    compute_entropy_profile,
    hunt_xor_strings,
)
from backend.analyzers.deep_re_engine import find_import_xrefs_r2, run_ghidra_headless, run_radare2_local
from backend.analyzers.dotnet_analyzer import analyze_dotnet_bytes, is_benign_xml_url
from backend.analyzers.elf_analyzer import analyze_elf_bytes, extract_go_metadata
from backend.analyzers.flow_builder import (
    build_artifact_flow_graph,
    build_artifact_summary_lines,
    build_yara_draft,
)
from backend.analyzers.ioc_classifier import (
    classify_ip_ioc,
    classify_url,
    defang_indicator,
    group_urls_by_domain,
    is_pseudo_version_ip,
    is_sensitive_path,
    match_known_good_library,
)
from backend.analyzers.kill_switch_hunter import hunt_kill_switches
from backend.analyzers.packer_detector import detect_packer_and_blind_spots
from backend.analyzers.jar_analyzer import analyze_jar_bytes
from backend.analyzers.java_class_analyzer import analyze_java_class_bytes
from backend.analyzers.pe_analyzer import analyze_pe_bytes
from backend.analyzers.vmp_emu_client import check_vmp_emu_availability, run_vmp_emulation
from backend.analyzers.vmp_triage import run_vmp_static_triage
from backend.analyzers.vmp_wine_client import check_vmp_wine_availability, run_vmp_wine_unpack
from backend.analyzers.pseudo_readable import rewrite_pseudocode_with_ai, simplify_pseudocode_deterministic
from backend.analyzers.shellcode_hunter import scan_shellcode_indicators
from backend.analyzers.string_obf_hunter import detect_network_blind_spot, hunt_obfuscated_strings
from backend.analyzers.script_flow_analyzer import analyze_script_text
from backend.analyzers.unpack_engine import run_auto_unpack, run_declarative_recipe
from backend.engine.artifact_models import (
    ArtifactCapability,
    ArtifactDecodedLayer,
    ArtifactExportItem,
    ArtifactFlowRecord,
    ArtifactFunctionInfo,
    ArtifactImportItem,
    ArtifactSectionInfo,
    ArtifactUnpackAttempt,
    ArtifactUnpackedChild,
)
from backend.engine.models import EvidenceRef, GraphEdge, GraphNode, KillChainStage, NodeType, TTPMapping, TimelineEvent, TrustZone
from backend.storage import WitcherStore
from .threat_intel import _load_intel_config, analyze_domain_passive, classify_ip_scope

MAX_ARTIFACT_BYTES = int(os.getenv("WITCHER_MAX_ARTIFACT_BYTES", str(50 * 1024 * 1024)))

_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{6,180}")
_UTF16_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,120}")
_URL_RE = re.compile(r"(?:https?|wss?)://[^\s'\"<>\\)]{4,140}", re.IGNORECASE)
_IP_PORT_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?\b")
_DOMAIN_RE = re.compile(
    r"\b((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|top|xyz|tk|ru|cn|pw|cc|dev|app|ai|id|info|biz|me|co|click|buzz|test))\b",
    re.IGNORECASE,
)
_SUSP_PATH_RE = re.compile(
    r"(?:/etc/shadow|/etc/passwd|/etc/cron[^\s'\"]*|/etc/systemd/[^\s'\"]+|/dev/shm/[^\s'\"]+|/tmp/\.[^\s'\"]+|/root/\.ssh[^\s'\"]*|HK(?:CU|LM):?\\[^\s'\"]+|SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\[^\s'\"]+|C:\\Windows\\Temp\\[^\s'\"]+)",
    re.IGNORECASE,
)


def _detect_magic_and_ecosystem(
    raw: bytes,
    filename: str,
    pe_meta: Optional[Dict[str, Any]],
    elf_meta: Optional[Dict[str, Any]],
    go_meta: Optional[Dict[str, Any]],
) -> Tuple[str, str, str]:
    """Return (file_kind, ecosystem, magic_summary) strictly prioritizing magic bytes over extension."""
    lower = (filename or "artifact.bin").lower()
    if pe_meta:
        prefix = "Golang " if go_meta else ""
        return f"{prefix}PE {pe_meta['kind_tag']}", ("go-binary" if go_meta else "pe"), f"MZ/PE {pe_meta['arch']} ({pe_meta['subsystem']})"
    if elf_meta:
        prefix = "Golang " if go_meta else ""
        tag = "Shared Object (.so)" if elf_meta.get("is_shared") else elf_meta["type"]
        return f"{prefix}{elf_meta['class']} {tag}", ("go-binary" if go_meta else "elf"), f"ELF {elf_meta['class']} {elf_meta['arch']}"
    if raw[:4] == b"\xca\xfe\xba\xbe" and len(raw) >= 8:
        minor = int.from_bytes(raw[4:6], "big")
        major = int.from_bytes(raw[6:8], "big")
        if minor == 0 and 45 <= major <= 72:
            return "Java Class Bytecode (.class)", "java-class", f"JVM bytecode class v{major}.{minor}"
    if raw[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O Binary", "macho", "Mach-O executable/dylib"
    if raw[:4] == b"PK\x03\x04":
        return "ZIP / Archive Container", "archive", "PK\\x03\\x04 ZIP/JAR/APK/OOXML"
    if raw[:5] == b"%PDF-":
        return "PDF Document", "pdf", raw[:10].decode("ascii", errors="ignore").strip()

    head_txt = raw[:8192].decode("utf-8", errors="ignore").lower()
    if lower.endswith((".ps1", ".psm1", ".psd1")) or any(k in head_txt for k in ("-encodedcommand", "-enc ", "invoke-expression", "frombase64string", "new-object net.webclient", "amsiutils", "powershell.exe -nop", "powershell -nop")):
        return "PowerShell Script", "powershell", "PowerShell text script"
    if lower.endswith((".php", ".phtml", ".php5")) or "<?php" in head_txt or "<?=" in head_txt:
        return "PHP Script / Webshell", "php", "PHP source script"
    if lower.endswith((".vbs", ".hta")):
        return "VBScript / HTA Script", "vbscript", "Windows Script Host text"
    if lower.endswith((".js", ".mjs", ".cjs", ".ts")):
        return "JavaScript / Node.js", "javascript", "JS/TS script"
    if any(k in head_txt for k in ("require(", "child_process", "string.fromcharcode", "_0x", "module.exports", "wscript.shell", "activexobject")):
        return (
            ("VBScript / HTA Script", "vbscript", "Windows Script Host text")
            if lower.endswith(".vbs") or ("wscript.shell" in head_txt and "function(" not in head_txt and "=>" not in head_txt)
            else ("JavaScript / JScript", "javascript", "JS/JScript text")
        )
    if lower.endswith((".py", ".pyw")) or head_txt.startswith("#!/usr/bin/env python") or head_txt.startswith("#!/usr/bin/python") or any(k in head_txt for k in ("import subprocess", "import socket", "base64.b64decode", "marshal.loads", "def ")):
        return "Python Script / Implant", "python", "Python source script"
    if lower.endswith(".go") or ("package main" in head_txt and "func " in head_txt):
        return "Golang Source", "go-source", "Go source file"
    if lower.endswith((".bat", ".cmd")):
        return "Windows Batch Script", "batch", "CMD/BAT script"
    if lower.endswith((".sh", ".bash")) or raw[:32].startswith(b"#!") or "/dev/tcp/" in head_txt:
        return "Shell / POSIX Script", "shell", "POSIX shell script"
    return "Raw Binary / Unknown Artifact", "unknown", "Generic binary/text blob"


async def _query_re_sandbox(raw: bytes, filename: str) -> Optional[Dict[str, Any]]:
    url = os.getenv("WITCHER_RE_SANDBOX_URL", "").strip()
    if not url:
        return None
    try:
        async with httpx.AsyncClient(timeout=25.0, follow_redirects=False) as client:
            resp = await client.post(
                f"{url.rstrip('/')}/analyze",
                content=raw,
                headers={"X-Filename": filename, "Content-Type": "application/octet-stream"},
            )
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        return None
    return None


def _extract_binary_strings(raw: bytes) -> List[str]:
    # Scan up to 16 MB for URLs/high-signal ASCII and UTF-16LE strings so metadata near EOF (.NET BSJB) is never missed
    scan_buf = raw[:16 * 1024 * 1024]
    out: List[str] = []
    seen = set()
    for m in _ASCII_STR_RE.finditer(scan_buf):
        s = m.group(0).decode("ascii", errors="ignore")
        if s not in seen:
            if len(out) < 2500 or any(k in s.lower() for k in ("http://", "https://", ".dll", ".exe", "t.me/", "discord")):
                seen.add(s)
                out.append(s)
        if len(out) >= 4000:
            break
    for m in _UTF16_STR_RE.finditer(raw[:2 * 1024 * 1024]):
        try:
            s = m.group(0).decode("utf-16-le", errors="ignore")
            if s and s not in seen:
                seen.add(s)
                out.append(s)
        except Exception:
            continue
        if len(out) >= 4800:
            break
    return out


def _scan_embedded_templates_and_obf(
    raw: bytes,
    capabilities: List[ArtifactCapability],
    decoded_layers: List[ArtifactDecodedLayer],
    header_meta: Dict[str, Any],
) -> None:
    """Detect embedded exploit templates, miner configs, droppers, lures, and Go garble obfuscation."""
    if len(raw) < 1024:
        return
    seen_ind = {c.indicator for c in capabilities}

    def _add_cap(indicator: str, category: str, severity: str, description: str, mitre_id: str) -> None:
        if indicator not in seen_ind:
            seen_ind.add(indicator)
            capabilities.append(
                ArtifactCapability(
                    capability=description,
                    indicator=indicator,
                    category=category,
                    severity=severity,
                    mitre=mitre_id,
                    source_ref="static:template_scan",
                )
            )

    findings: List[str] = []

    # 1. Go garble obfuscation (zeroed buildinfo + intact JSON/XML tags)
    if b"\xff Go buildinf:" in raw and b"\x07unknown\x00" in raw:
        findings.append("Go buildinfo zeroed/unknown (garble-style obfuscation)")
        header_meta["go_garble_suspected"] = True
        _add_cap("garble_obfuscation", "evasion", "high", "Go binary shows stripped/zeroed .go.buildinfo consistent with garble obfuscation", "T1027.002")

    # 2. XMRig cryptominer config.json template
    if b'"randomx"' in raw and b'"donate-level"' in raw and b'"pools"' in raw:
        findings.append("Embedded XMRig config.json template (${poolUrl}/${userWallet} injected at runtime)")
        _add_cap("xmrig_config_template", "impact", "high", "Embedded XMRig RandomX cryptominer configuration template", "T1496")

    # 3. TeamCity / JetBrains XStream Deserialization RCE template (CVE-2026-63077)
    if b"HSQLMetadataStorage_-SchemaMismatchException" in raw:
        findings.append("TeamCity/JetBrains XStream deserialization RCE XML template (CVE-2026-63077, HSQLDB/.jspws)")
        _add_cap("teamcity_xstream_rce", "exploit", "critical", "JetBrains TeamCity XStream deserialization RCE payload (CVE-2026-63077)", "T1190")

    # 4. AWS EC2 DescribeInstances lateral-movement recon
    if b"ec2DescribeInstancesResponse" in raw or (b'xml:"instancesSet>item"' in raw and b'xml:"privateIpAddress"' in raw):
        findings.append("AWS EC2 DescribeInstances XML parser (cloud lateral-movement target discovery)")
        _add_cap("aws_ec2_recon", "discovery", "high", "Parses AWS EC2 DescribeInstances XML to enumerate private/public IPs for lateral movement", "T1580")

    # 5. ClickFix social-engineering lure
    if b"function beacon(e)" in raw and b"b.gif?e=" in raw and b"copyText(" in raw:
        findings.append("Embedded ClickFix HTML/JS phishing lure (clipboard command copy + /b.gif beacon)")
        _add_cap("clickfix_lure", "initial-access", "high", "Embedded ClickFix clipboard-hijack lure with OS detection and beacon tracking", "T1204.004")

    # 6. Cross-platform Node.js dropper template
    if b"__BASE__" in raw and b"__FALLBACK__" in raw and b"child_process" in raw:
        findings.append("Embedded Node.js cross-platform stage-2 dropper template (__BASE__/__FALLBACK__)")
        _add_cap("nodejs_dropper_template", "execution", "high", "Cross-platform Node.js downloader/spawner template dropping runtime-supplied binary", "T1105")

    # 7. Runtime-injected C2 schema summary (json struct tags intact even under garble)
    if b'json:"msg_id"' in raw and b'json:"encrypt_public_key"' in raw:
        findings.append("Runtime C2 protocol JSON schema: msg_id, msg_type, command_id, encrypt_public_key, server_time")
        _add_cap("c2_json_protocol", "c2", "high", "Structured WebSocket/JSON C2 protocol schema (encrypted comms + tasking)", "T1071.001")

    if findings:
        header_meta["embedded_templates"] = findings
        decoded_layers.append(
            ArtifactDecodedLayer(
                layer="Embedded Templates & Obfuscation Fingerprints",
                source_ref="static_rodata_scan",
                output="\n".join(f"- {f}" for f in findings),
                encoding="utf-8",
                nested_depth=1,
            )
        )


def _tag_capability_sources(caps: List[ArtifactCapability], default_source: str, import_symbols: Optional[set[str]] = None) -> List[ArtifactCapability]:
    """Attach consistent provenance tags (import:*, decoded:*, static:*) to capabilities lacking source_ref."""
    out: List[ArtifactCapability] = []
    sym_set = import_symbols or set()
    for c in caps:
        ref = (c.source_ref or "").strip()
        if not ref:
            if c.indicator in sym_set or "::" in (c.indicator or "") or c.category in ("import", "api"):
                ref = f"import:{default_source.split(':', 1)[-1]}"
            else:
                ref = default_source
            c = c.model_copy(update={"source_ref": ref})
        out.append(c)
    return out


def _assess_unpack_completeness(
    rec: ArtifactFlowRecord,
    skipped_count: int = 0,
    hit_depth_limit: bool = False,
) -> Tuple[str, List[str]]:
    """Determine honestly whether static unpacking fully resolved a blind spot or was only partial."""
    reasons: List[str] = []
    if skipped_count > 0:
        reasons.append(f"Auto-unpack cap skipped {skipped_count} additional carved/recovered payload(s).")
    if hit_depth_limit:
        reasons.append("Recursive unpacking stopped at max depth limit (L2).")

    ok_targets = {
        (a.target or "").lower()
        for a in (rec.unpack_attempts or [])
        if a.status == "success"
    }
    full_ok = "full" in ok_targets
    if not full_ok:
        for sec in rec.sections or []:
            sname = str(sec.name or "")
            if float(sec.entropy or 0.0) >= 7.2 and int(sec.size or 0) >= 8192:
                if sname.lower() not in ok_targets and not any(sname.lower() in t for t in ok_targets if t):
                    reasons.append(f"Residual high-entropy section {sname} (ent {sec.entropy:.2f}, {sec.size:,} B).")
                    if len(reasons) >= 5:
                        break

    packer = rec.packer_report or {}
    if packer.get("is_static_blind_spot"):
        failed_cnt = sum(1 for a in (rec.unpack_attempts or []) if a.status in ("no_payload", "error", "skipped"))
        if failed_cnt > 0 and not full_ok:
            reasons.append(f"{failed_cnt} unpack strategy attempt(s) returned no payload, error, or were skipped.")

    for ch in rec.unpacked_children or []:
        if ch.is_known_good_lib:
            continue
        if float(ch.entropy_after or 0.0) >= 7.4 and not ch.embedded_urls and not ch.embedded_ips and ch.capabilities_count == 0:
            reasons.append(f"Child {ch.child_id} ({ch.method}) remains high-entropy ({ch.entropy_after:.2f}) with zero IOCs/capabilities.")

    if reasons:
        return "partial_unpack", reasons[:6]
    return "resolved_by_unpack", []


def _apply_unpack_blind_spot_status(
    rec: ArtifactFlowRecord,
    method_label: str,
    skipped_count: int = 0,
    hit_depth_limit: bool = False,
) -> None:
    """Update network_blind_spot honestly to partial_unpack vs resolved_by_unpack."""
    non_lib_children = [c for c in (rec.unpacked_children or []) if not c.is_known_good_lib]
    if not non_lib_children:
        return
    recovered_any = any(
        c.embedded_urls or c.embedded_ips or c.capabilities_count > 0 for c in non_lib_children
    ) or bool(rec.decoded_layers)
    prev_bs = rec.network_blind_spot or {}
    had_blind_spot = bool(prev_bs.get("active")) or bool((rec.packer_report or {}).get("is_static_blind_spot"))
    if not had_blind_spot and skipped_count == 0 and not hit_depth_limit:
        return

    bs_type, residual_reasons = _assess_unpack_completeness(
        rec, skipped_count=skipped_count, hit_depth_limit=hit_depth_limit
    )
    if not recovered_any:
        return

    if bs_type == "partial_unpack":
        rec.network_blind_spot = {
            "active": True,
            "severity": "medium",
            "blind_spot_type": "partial_unpack",
            "protector": str((rec.packer_report or {}).get("protector") or prev_bs.get("protector") or ""),
            "network_api_count": int(prev_bs.get("network_api_count") or len(rec.imports)),
            "sample_apis": list(prev_bs.get("sample_apis") or []),
            "encoded_strings_count": int(prev_bs.get("encoded_strings_count") or 0),
            "decoded_strings_count": len(rec.decoded_layers),
            "residual_reasons": residual_reasons,
            "reason": (
                f"Partial static unpack via {method_label}: some payload data was recovered, "
                f"but {len(residual_reasons)} unresolved indicator(s) remain."
            ),
            "recommendation": "Pivot to isolated dynamic analysis or memory dumping to inspect remaining encrypted/gated stages.",
        }
    else:
        rec.network_blind_spot = {
            "active": False,
            "severity": "none",
            "blind_spot_type": "resolved_by_unpack",
            "protector": str((rec.packer_report or {}).get("protector") or prev_bs.get("protector") or ""),
            "network_api_count": int(prev_bs.get("network_api_count") or len(rec.imports)),
            "sample_apis": [],
            "encoded_strings_count": 0,
            "decoded_strings_count": len(rec.decoded_layers),
            "residual_reasons": [],
            "reason": f"Static blind spot resolved via {method_label}; decrypted payload indicators recovered.",
            "recommendation": "",
        }


def _merge_child_flow_into_parent(
    parent: ArtifactFlowRecord,
    child: ArtifactFlowRecord,
    child_meta: ArtifactUnpackedChild,
) -> None:
    """Merge an unpacked/decrypted child payload's DAG flow graph and IOCs into parent cleanly.

    Known-good dependency DLLs (e.g. liblzma.dll) are tagged CONTAINS_LIB/DEPENDENCY_DLL,
    collapsed by default in the UI, and do NOT artificially inflate parent risk.
    """
    prefix = f"unp:{child_meta.child_id}:"
    fg = parent.flow_graph
    existing_ids = {n.id for n in fg.nodes}
    is_lib = bool(child.known_good_lib or child_meta.is_known_good_lib)
    lib_name = (child.known_good_lib or {}).get("name") or child.file_kind
    cluster_label = f"{lib_name} ({child_meta.method.split(':')[0][:18]})"

    anchor_id = "art:packed" if "art:packed" in existing_ids else ("art:entry" if "art:entry" in existing_ids else (fg.nodes[0].id if fg.nodes else ""))
    gate_id = f"{prefix}gate"
    if gate_id not in existing_ids:
        edge_lbl = "CONTAINS_LIB" if is_lib else "UNPACKED"
        gate_badges = (["DEPENDENCY_DLL", "KNOWN_OSS"] if is_lib else ["UNPACKED", child_meta.key or child_meta.offset or "STATIC"])
        fg.nodes.append(
            GraphNode(
                id=gate_id,
                label=(f"Lib: {lib_name[:24]}" if is_lib else f"Unpacked ({child_meta.method.split(':')[0][:16]})"),
                subtitle=f"{child_meta.file_kind} · {child_meta.entropy_before}->{child_meta.entropy_after}"[:46],
                node_type=NodeType.CONTAINER if is_lib else NodeType.PROCESS,
                trust_zone=TrustZone.WORKLOAD,
                stage=KillChainStage.POST_EXPLOIT,
                host=parent.filename,
                timestamp="00:00:02",
                relevance=0.40 if is_lib else 0.94,
                is_choke_point=not is_lib,
                badges=gate_badges,
                ttp=TTPMapping(mitre=[] if is_lib else ["T1140"]),
                evidence=[
                    EvidenceRef(
                        source=f"{parent.filename}@{child_meta.offset or '0x0'}",
                        sha256=child_meta.sha256,
                        snippet=f"Method: {child_meta.method} | Target: {child_meta.target} | Key: {child_meta.key or '-'} | Output: {child_meta.size_bytes:,} B ({child_meta.file_kind})",
                    )
                ],
                ai_rationale=(
                    f"Dependency library dikenal ({lib_name}) tersemat di dalam artefak; bukan stage-2 malware."
                    if is_lib
                    else f"Payload berhasil dibuka lewat {child_meta.method} ({child_meta.entropy_before} -> {child_meta.entropy_after}) dan dianalisis ulang secara rekursif."
                ),
                metadata={
                    "re_filter": "libs" if is_lib else "decode",
                    "risk_tier": "low" if is_lib else "high",
                    "is_cluster_root": True,
                    "cluster_id": gate_id,
                    "cluster_label": cluster_label,
                    "collapsed_default": is_lib,
                },
            )
        )
        existing_ids.add(gate_id)
        if anchor_id:
            fg.edges.append(
                GraphEdge(
                    id=f"{anchor_id}->{gate_id}:{edge_lbl}",
                    source=anchor_id,
                    target=gate_id,
                    label=edge_lbl,
                    weight=1.0,
                    is_attack_path=not is_lib,
                    timestamp="00:00:02",
                    evidence_ref=child_meta.offset or parent.filename,
                    confidence="direct",
                    correlation_basis="recursive_unpack",
                )
            )

    child_entry_mapped = ""
    for cn in child.flow_graph.nodes:
        new_id = f"{prefix}{cn.id}"
        if new_id in existing_ids:
            continue
        if cn.id == "art:entry":
            child_entry_mapped = new_id
        merged_meta = dict(cn.metadata or {})
        merged_meta["cluster_parent"] = gate_id
        merged_meta["cluster_label"] = cluster_label
        merged_meta["collapsed_default"] = is_lib
        cloned = cn.model_copy(
            update={
                "id": new_id,
                "host": parent.filename,
                "badges": [*cn.badges[:2], f"L{child_meta.depth}"],
                "metadata": merged_meta,
            }
        )
        fg.nodes.append(cloned)
        existing_ids.add(new_id)

    if child_entry_mapped:
        stage_lbl = "LIB_ENTRY" if is_lib else "EXEC_STAGE2"
        fg.edges.append(
            GraphEdge(
                id=f"{gate_id}->{child_entry_mapped}:{stage_lbl}",
                source=gate_id,
                target=child_entry_mapped,
                label=stage_lbl,
                weight=1.0,
                is_attack_path=not is_lib,
                timestamp="00:00:03",
                evidence_ref=child_meta.sha256[:12],
                confidence="direct",
                correlation_basis="recursive_unpack",
            )
        )

    existing_edge_ids = {e.id for e in fg.edges}
    for ce in child.flow_graph.edges:
        ns = f"{prefix}{ce.source}"
        nt = f"{prefix}{ce.target}"
        eid = f"{ns}->{nt}:{ce.label}"
        if ns in existing_ids and nt in existing_ids and eid not in existing_edge_ids:
            fg.edges.append(ce.model_copy(update={"id": eid, "source": ns, "target": nt}))
            existing_edge_ids.add(eid)

    fg.timeline = [
        TimelineEvent(timestamp=n.timestamp or f"00:00:{i:02d}", node_id=n.id, stage=n.stage, title=n.label, host=parent.filename)
        for i, n in enumerate(fg.nodes)
    ]
    fg.blast_radius_node_ids = [n.id for n in fg.nodes if n.is_crown_jewel or n.metadata.get("risk_tier") == "high"]

    # Bubble up only non-noise IOCs & non-lib risks
    if not is_lib:
        parent.embedded_urls = list(
            dict.fromkeys(
                re.sub(r"[\x00-\x1f\x7f]+", "", u).strip()
                for u in (parent.embedded_urls + child.embedded_urls)
                if re.sub(r"[\x00-\x1f\x7f]+", "", u).strip()
            )
        )[:25]
        parent.embedded_ips = list(dict.fromkeys(parent.embedded_ips + child.embedded_ips))[:25]
        parent.suspicious_paths = list(dict.fromkeys(parent.suspicious_paths + child.suspicious_paths))[:20]
        if child.top_strings:
            parent.top_strings = list(dict.fromkeys(parent.top_strings + child.top_strings))[:120]
        # Recompute domain_groups and ioc_details so unpacked child IOCs render categorized in UI
        re_urls = [classify_url(u) for u in parent.embedded_urls]
        re_ips = [classify_ip_ioc(ip) for ip in parent.embedded_ips]
        parent.domain_groups = group_urls_by_domain(re_urls)
        parent.ioc_details = {
            "urls": [u for u in re_urls if not u.get("is_noise")][:25],
            "ips": [ip for ip in re_ips if not ip.get("is_noise")][:15],
            "dropped_noise_urls": (parent.ioc_details or {}).get("dropped_noise_urls", 0),
            "dropped_noise_ips": (parent.ioc_details or {}).get("dropped_noise_ips", 0),
        }
        seen_caps = {c.indicator for c in parent.capabilities}
        method_short = (child_meta.method or "unpack").split(":", 1)[0][:20]
        for cc in child.capabilities:
            if cc.indicator not in seen_caps:
                seen_caps.add(cc.indicator)
                orig_ref = (cc.source_ref or "").strip()
                new_ref = f"decoded:L{child_meta.depth}/{method_short}"
                if orig_ref and not orig_ref.startswith("decoded:"):
                    new_ref = f"{new_ref} ({orig_ref[:32]})"
                parent.capabilities.append(cc.model_copy(update={"source_ref": new_ref}))
        for dl in child.decoded_layers[:6]:
            parent.decoded_layers.append(dl.model_copy(update={"layer": f"[Unpacked L{child_meta.depth}] {dl.layer}"}))
        delta_unpack = 16 if child.risk_score >= 45 else (10 if (child.capabilities or child.embedded_urls) else 0)
        parent.risk_score = max(parent.risk_score, min(99, child.risk_score + delta_unpack))
        if delta_unpack > 0:
            parent.risk_breakdown.append({
                "signal": f"Hidden executable/script unpacked via {child_meta.method} (child={child.risk_score})",
                "delta": delta_unpack,
                "category": "unpack",
            })
        parent.verdict = _score_to_verdict(parent.risk_score)
        parent.what_is_it = f"{parent.what_is_it} -> Berhasil di-unpack ({child_meta.method}) mengungkap {child.file_kind} ({child.risk_score}/100)."
        parent.what_it_does.append(f"Unpacked L{child_meta.depth} ({child_meta.method}, key={child_meta.key or '-'}): {child.what_is_it}")
    else:
        parent.what_it_does.append(f"Embedded Library L{child_meta.depth} ({child_meta.method}): teridentifikasi {lib_name} (known-good OSS, bukan malware stage-2).")


def _score_to_verdict(score: int) -> str:
    if score >= 75:
        return "MALICIOUS / HIGH RISK"
    if score >= 45:
        return "SUSPICIOUS ARTIFACT"
    return "LOW / BENIGN"


def _build_hex_previews(raw: bytes, sections: List[ArtifactSectionInfo], resources: List[Dict[str, Any]], overlay_off: int) -> Dict[str, str]:
    previews: Dict[str, str] = {"head": raw[:64].hex()}
    for s in sections:
        if s.suspicious and 0 <= s.offset < len(raw):
            previews[s.name] = raw[s.offset : s.offset + 64].hex()
    for r in resources[:4]:
        if r.get("suspicious") and 0 < int(r.get("offset") or 0) < len(raw):
            off = int(r["offset"])
            previews[f"rsrc:{r['name']}"] = raw[off : off + 64].hex()
    if overlay_off > 0 and overlay_off < len(raw):
        previews["overlay"] = raw[overlay_off : overlay_off + 64].hex()
    return previews


async def analyze_artifact_flow(
    raw: bytes,
    filename: str,
    store: Optional[WitcherStore] = None,
    use_external_hash_lookup: bool = False,
    depth: int = 0,
    run_unpack: bool = True,
    ancestor_shas: Optional[set] = None,
) -> ArtifactFlowRecord:
    """Perform full zero-execution static analysis and build an interactive DAG flow record."""
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError(f"Artifact exceeds {MAX_ARTIFACT_BYTES // (1024 * 1024)} MB static analysis limit")
    if not raw:
        raise ValueError("Empty artifact payload")

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    case_id = f"ART-{uuid.uuid4().hex[:8].upper()}"
    sha256 = hashlib.sha256(raw).hexdigest()
    md5 = hashlib.md5(raw).hexdigest()  # Forensic cross-lookup compatibility only
    overall_entropy = bytes_entropy(raw)
    entropy_profile = compute_entropy_profile(raw)

    pe_meta = analyze_pe_bytes(raw)
    elf_meta = analyze_elf_bytes(raw, filename) if pe_meta is None else None
    apk_meta = analyze_apk_bytes(raw, filename) if (pe_meta is None and elf_meta is None and raw[:4] == b"PK\x03\x04") else None
    jar_meta = analyze_jar_bytes(raw, filename) if (pe_meta is None and elf_meta is None and apk_meta is None and raw[:4] == b"PK\x03\x04") else None
    go_meta = (elf_meta.get("go_info") if elf_meta else None) or extract_go_metadata(raw)
    file_kind, ecosystem, file_magic = _detect_magic_and_ecosystem(raw, filename, pe_meta, elf_meta, go_meta)
    if apk_meta:
        file_kind = apk_meta["file_kind"]
        ecosystem = apk_meta["ecosystem"]
        file_magic = apk_meta["file_magic"]
    elif jar_meta:
        file_kind = jar_meta["file_kind"]
        ecosystem = "java-jar"
        file_magic = "PK\\x03\\x04 JVM Archive (.jar)"
    is_binary_fmt = bool(pe_meta or elf_meta or apk_meta or jar_meta or ecosystem in ("macho", "archive", "pdf"))

    ascii_strings = _extract_binary_strings(raw) if is_binary_fmt else []
    raw_script_slice = "" if is_binary_fmt else raw[:512 * 1024].decode("utf-8", errors="ignore")
    low_raw_head = raw_script_slice[:8192].lower()

    sections: List[ArtifactSectionInfo] = []
    imports: List[ArtifactImportItem] = []
    exports: List[ArtifactExportItem] = []
    functions: List[ArtifactFunctionInfo] = []
    capabilities: List[ArtifactCapability] = []
    decoded_layers: List[ArtifactDecodedLayer] = []
    inline_syscalls: List[Dict[str, Any]] = []
    header_meta: Dict[str, Any] = {}
    arch = ""
    compiler_or_runtime = ""
    compile_ts = ""
    imphash = ""
    entry_label = f"Entry: {filename}"
    entry_offset = "line:1"
    packed_flag = overall_entropy >= 7.1

    resources: List[Dict[str, Any]] = []
    overlay_off = 0
    overlay_size = 0
    upx_hint = False
    dotnet_meta: Optional[Dict[str, Any]] = None
    # Check for existing duplicate SHA-256 without blocking re-analysis
    dup_case_id: Optional[str] = None
    if store is not None and depth == 0:
        existing_dups = [d for d in store.find_artifacts_by_sha256(sha256) if d.get("case_id") != case_id]
        if existing_dups:
            dup_case_id = str(existing_dups[0]["case_id"])

    signature_info: Dict[str, Any] = {}
    if pe_meta:
        sections = pe_meta["sections"]
        imports = pe_meta["imports"]
        exports = pe_meta["exports"]
        resources = pe_meta.get("resources") or []
        overlay_off = int(pe_meta.get("overlay_offset") or 0)
        overlay_size = int(pe_meta.get("overlay_size") or 0)
        upx_hint = any("upx" in p.lower() for p in (pe_meta.get("packer_hints") or []))
        pe_imp_syms = {imp.symbol for imp in pe_meta["imports"] if imp.symbol}
        capabilities.extend(_tag_capability_sources(pe_meta["capabilities"], "static:pe", pe_imp_syms))
        arch = pe_meta["arch"]
        compile_ts = pe_meta["compile_timestamp"]
        imphash = pe_meta["imphash"]
        signature_info = pe_meta.get("signature_info") or {}
        entry_label = "DllMain / Export" if pe_meta["is_dll"] else "PE EntryPoint"
        entry_offset = pe_meta["entry_point"]
        packed_flag = packed_flag or bool(pe_meta["packer_hints"]) or any(s.suspicious and s.entropy >= 7.1 for s in sections)

        # Deep .NET / CLR BSJB + #~ metadata parsing (ImplMap P/Invoke, AssemblyRef, TypeRef, #US)
        dotnet_meta = analyze_dotnet_bytes(raw)
        if dotnet_meta:
            ecosystem = "dotnet"
            file_kind = f"PE32+ .NET / CIL Assembly ({pe_meta['kind_tag']})"
            compiler_or_runtime = f".NET CLR {dotnet_meta['clr_version']}"
            entry_label = ".NET CLR Main"
            entry_offset = dotnet_meta["bsjb_offset"]
            packed_flag = False
            imports.extend(dotnet_meta["imports"])
            dn_imp_syms = {imp.symbol for imp in dotnet_meta["imports"] if imp.symbol}
            capabilities.extend(_tag_capability_sources(dotnet_meta["capabilities"], "static:dotnet", dn_imp_syms))
            # Mark #Strings-only tokens as symbol_only so DAG never creates fake INVOKES edges
            for km in dotnet_meta["key_methods"][:20]:
                functions.append(ArtifactFunctionInfo(name=km, display_name=f"{km}()", offset=dotnet_meta["bsjb_offset"], symbol_only=True))
        else:
            compiler_or_runtime = f"Go {go_meta['go_version']}" if go_meta else ("MinGW/GCC PE" if pe_meta.get("is_mingw_crt") else pe_meta["subsystem"])

        header_meta = {
            "subsystem": pe_meta["subsystem"],
            "image_base": pe_meta["image_base"],
            "is_dll": pe_meta["is_dll"],
            "is_mingw_crt": bool(pe_meta.get("is_mingw_crt")),
            "signed_table_present": pe_meta["signed_table_present"],
            "overlay_offset": overlay_off,
            "overlay_size": overlay_size,
            "is_truncated": bool(pe_meta.get("is_truncated")),
            "expected_size_bytes": int(pe_meta.get("expected_size_bytes") or 0),
            "missing_bytes": int(pe_meta.get("missing_bytes") or 0),
            "missing_pct": float(pe_meta.get("missing_pct") or 0.0),
            "truncated_sections": list(pe_meta.get("truncated_sections") or []),
            "packer_hints": pe_meta["packer_hints"],
            "dotnet": (
                {
                    "clr_version": dotnet_meta["clr_version"],
                    "bsjb_offset": dotnet_meta["bsjb_offset"],
                    "tilde_parsed": dotnet_meta.get("tilde_parsed", False),
                    "assembly_refs": dotnet_meta.get("assembly_refs", [])[:25],
                    "module_refs": dotnet_meta.get("module_refs", [])[:20],
                    "pinvoke_count": len(dotnet_meta.get("pinvoke_map") or []),
                    "pinvoke_map": (dotnet_meta.get("pinvoke_map") or [])[:30],
                    "dll_refs": dotnet_meta["dll_refs"],
                    "namespaces": dotnet_meta["namespaces"][:20],
                    "us_count": dotnet_meta["us_count"],
                    "strings_count": dotnet_meta["strings_count"],
                }
                if dotnet_meta
                else None
            ),
        }
    elif elf_meta:
        sections = elf_meta["sections"]
        imports = elf_meta["imports"]
        exports = elf_meta["exports"]
        elf_imp_syms = {imp.symbol for imp in elf_meta["imports"] if imp.symbol}
        capabilities.extend(_tag_capability_sources(elf_meta["capabilities"], "static:elf", elf_imp_syms))
        inline_syscalls = elf_meta["inline_syscalls"]
        arch = elf_meta["arch"]
        compiler_or_runtime = f"Go {go_meta['go_version']}" if go_meta else ("Stripped ELF" if elf_meta["stripped"] else "ELF w/ symbols")
        entry_label = ".init_array (.so)" if elf_meta.get("init_array") else "ELF _start / Entry"
        entry_offset = elf_meta["init_array"][0] if elf_meta.get("init_array") else elf_meta["entry_point"]
        packed_flag = packed_flag or bool(elf_meta["upx_packed"])
        upx_hint = bool(elf_meta["upx_packed"])
        header_meta = {
            "type": elf_meta["type"],
            "is_shared": elf_meta["is_shared"],
            "stripped": elf_meta["stripped"],
            "nx": elf_meta["nx"],
            "relro": elf_meta["relro"],
            "canary": elf_meta["canary"],
            "needed_libs": elf_meta["needed_libs"],
            "init_array": elf_meta["init_array"],
            "go_info": go_meta,
            "packer_hints": ["UPX"] if elf_meta["upx_packed"] else [],
        }
        if go_meta:
            for gsym in go_meta.get("symbols", [])[:15]:
                functions.append(ArtifactFunctionInfo(name=gsym, display_name=gsym, offset="gopclntab"))
    elif apk_meta:
        sections = apk_meta["sections"]
        imports = apk_meta["imports"]
        capabilities.extend(_tag_capability_sources(apk_meta["capabilities"], "static:apk"))
        decoded_layers.extend(apk_meta["decoded_layers"])
        signature_info = apk_meta["signature_info"]
        arch = apk_meta["arch"]
        compiler_or_runtime = apk_meta["compiler_or_runtime"]
        entry_label = apk_meta["entry_label"]
        entry_offset = apk_meta["entry_offset"]
        header_meta = dict(apk_meta["header_meta"])
        packed_flag = bool(apk_meta["blind_spots"] or apk_meta["packer_hints"])
        # Inject decompressed DEX URLs/strings ahead of raw compressed bytes
        ascii_strings = list(apk_meta.get("dex_strings") or []) + ascii_strings
    elif jar_meta:
        sections = jar_meta["sections"]
        capabilities.extend(_tag_capability_sources(jar_meta["capabilities"], "decoded:jvm"))
        decoded_layers.extend(jar_meta["decoded_layers"])
        compiler_or_runtime = jar_meta["compiler_or_runtime"]
        entry_label = jar_meta["entry_label"]
        entry_offset = jar_meta["entry_offset"]
        header_meta = dict(jar_meta["header_meta"])
        packed_flag = False
        ascii_strings = list(dict.fromkeys(jar_meta["urls"] + jar_meta["ips"] + jar_meta["top_strings"] + ascii_strings))
    elif not is_binary_fmt:
        script_res = analyze_script_text(raw_script_slice, ecosystem)
        decoded_layers = script_res["decoded_layers"]
        capabilities.extend(_tag_capability_sources(script_res["capabilities"], "decoded:script"))
        functions = script_res["functions"]
        for mod in script_res["script_imports"]:
            imports.append(ArtifactImportItem(library=mod, symbol=mod, category="import"))
        compiler_or_runtime = file_kind
        entry_label = "Script Entry" if ecosystem != "php" else "HTTP/PHP Entry"
        if any(c.indicator in ("$_post", "$_get", "$_cookie") for c in capabilities):
            entry_label = "HTTP Trigger ($_POST/$_GET)"
        if ecosystem == "python" and functions:
            entry_offset = functions[0].offset

    # Generic scan for embedded exploit templates, miner configs, droppers, lures & garble
    if is_binary_fmt:
        _scan_embedded_templates_and_obf(raw, capabilities, decoded_layers, header_meta)

    # Pure-Python JVM .class constant-pool extraction (zero external javap dependency)
    if ecosystem == "java-class":
        jc_meta = analyze_java_class_bytes(raw)
        if jc_meta:
            header_meta["java_class"] = {
                "major_version": jc_meta["major_version"],
                "minor_version": jc_meta["minor_version"],
                "jdk_release": jc_meta["jdk_release"],
                "constant_pool_count": jc_meta["constant_pool_count"],
                "urls": jc_meta["urls"],
                "commands": jc_meta["commands"],
            }
            decoded_layers.append(
                ArtifactDecodedLayer(
                    layer=f"JVM Constant Pool ({jc_meta['jdk_release']})",
                    source_ref=f"cp_count={jc_meta['constant_pool_count']}",
                    output=jc_meta["formatted_layer"],
                    encoding="jvm-bytecode",
                    nested_depth=1,
                )
            )
            ascii_strings = list(dict.fromkeys(jc_meta["top_strings"] + ascii_strings))

    # Always run safe blob checks & obfuscated string-table recovery on binaries / unknown files
    xor_hits = hunt_xor_strings(raw) if (is_binary_fmt or ecosystem == "unknown") else []
    raw_carves = carve_embedded_magics(raw) if (is_binary_fmt or ecosystem == "unknown") else []
    # Filter random-magic Gzip/Zlib hits inside encrypted/high-entropy regions (e.g. VMProtect .vmp1)
    embedded_carves = []
    for cv in raw_carves:
        if "gzip" in cv.magic_type.lower() and overall_entropy >= 7.3:
            try:
                zlib.decompress(raw[cv.offset : cv.offset + 256 * 1024], 16 + zlib.MAX_WBITS)
            except Exception:
                try:
                    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    out_chk = dec.decompress(raw[cv.offset : cv.offset + 65536], 1024)
                    if len(out_chk) < 32:
                        continue
                except Exception:
                    continue
        embedded_carves.append(cv)
    obf_string_report: Dict[str, Any] = {}
    if is_binary_fmt or ecosystem == "unknown":
        obf_string_report = await asyncio.to_thread(hunt_obfuscated_strings, raw)
        if obf_string_report.get("decoded_strings"):
            dec_preview = "\n".join(item["decoded"] for item in obf_string_report["decoded_strings"][:120])
            decoded_layers.append(
                ArtifactDecodedLayer(
                    layer=f"Obfuscated Strings ({obf_string_report.get('method') or 'decoded'})",
                    source_ref=f"key={obf_string_report.get('key_used') or '-'} ({obf_string_report.get('decoded_count', 0)}/{obf_string_report.get('encoded_count', 0)})",
                    output=dec_preview[:3600],
                    encoding=str(obf_string_report.get("method") or "encoded_table"),
                    nested_depth=1,
                )
            )
    lcg_report: Dict[str, Any] = {}
    if pe_meta and not dotnet_meta:
        lcg_report = await asyncio.to_thread(hunt_aplib_lcg_blobs, raw)
        if lcg_report.get("detected"):
            header_meta["aplib_lcg_report"] = {
                k: v for k, v in lcg_report.items() if k != "capabilities"
            }
            lcg_txt = "\n".join(item["decoded"] for item in lcg_report.get("decoded_strings") or [])
            decoded_layers.append(
                ArtifactDecodedLayer(
                    layer=f"LCG64 + aPLib .data Blobs ({lcg_report['decoded_count']}/{lcg_report['blob_count']})",
                    source_ref=f"seed={lcg_report.get('seed_hex')}@{lcg_report.get('seed_va')}",
                    output=lcg_txt[:4000],
                    encoding="lcg64+aplib",
                    nested_depth=2,
                )
            )
            seen_c_lcg = {c.indicator for c in capabilities}
            for lc_cap in lcg_report.get("capabilities") or []:
                if lc_cap.indicator not in seen_c_lcg:
                    seen_c_lcg.add(lc_cap.indicator)
                    capabilities.append(lc_cap)

    # Optional isolated radare2 sidecar enrichment OR local read-only radare2/rabin2 fallback
    radare_data: Dict[str, Any] = {"available": False}
    auto_import_sinks: List[Dict[str, Any]] = []
    if pe_meta or elf_meta or ecosystem in ("macho", "dotnet"):
        r2_res = await _query_re_sandbox(raw, filename)
        if not r2_res:
            r2_res = await asyncio.to_thread(
                run_radare2_local,
                raw,
                filename,
                bool(pe_meta and not dotnet_meta and len(raw) <= 2 * 1024 * 1024),
            )
        if r2_res:
            radare_data = {"available": True, **r2_res}
            if r2_res.get("file_magic"):
                file_magic = str(r2_res["file_magic"])[:120]
            if r2_res.get("upx_packed_check"):
                packed_flag = True
            for lib in (r2_res.get("libraries") or [])[:25]:
                if not any(imp.library.lower() == str(lib).lower() for imp in imports):
                    imports.append(ArtifactImportItem(library=str(lib), symbol="(linked lib)", category="library"))
            entry_disasm = str(r2_res.get("entry_disasm") or "")
            if not functions or (dotnet_meta and all(f.symbol_only for f in functions)):
                for rf in (r2_res.get("functions_preview") or [])[:25]:
                    fname = str(rf.get("name") or "")
                    if not fname or fname.lower().startswith(("section.", "loc.", "reloc.", "sym.imp.")):
                        continue
                    functions.append(
                        ArtifactFunctionInfo(
                            name=fname,
                            display_name=fname,
                            offset=str(rf.get("offset") or ""),
                            size=int(rf.get("size") or 0),
                            cc=int(rf.get("cc") or 0),
                            calls=[str(c) for c in (rf.get("calls") or [])],
                            disasm_preview=entry_disasm if fname.startswith(("entry", "main")) else "",
                        )
                    )
        # ALWAYS run r2 Import-XREF sink tracing automatically on native PE/ELF <= 6 MB (zero manual click needed!)
        if (pe_meta or elf_meta) and not dotnet_meta and len(raw) <= 6 * 1024 * 1024 and depth == 0:
            xref_res = await asyncio.to_thread(find_import_xrefs_r2, raw, filename)
            auto_import_sinks = list(xref_res.get("import_sinks") or [])
            if xref_res.get("decoder_candidates"):
                radare_data["decoder_candidates"] = list(xref_res["decoder_candidates"])

    # Global capability dedup (by indicator+mitre) to eliminate duplicate MITRE tags in UI/YARA
    dedup_caps: List[ArtifactCapability] = []
    seen_cap_keys: set = set()
    for cap in capabilities:
        ck = ((cap.indicator or "").lower(), (cap.mitre or "").upper())
        if ck not in seen_cap_keys:
            seen_cap_keys.add(ck)
            dedup_caps.append(cap)
    capabilities = dedup_caps

    # Search corpus spanning raw text/strings + decoded layers + XOR + Go symbols
    go_syms_txt = "\n".join(go_meta.get("symbols", [])) if go_meta else ""
    search_corpus = "\n".join(
        [raw_script_slice if not is_binary_fmt else "\n".join(ascii_strings), go_syms_txt]
        + [d.output for d in decoded_layers]
        + [x.get("recovered", "") for x in xor_hits]
    )

    # For raw unknown blobs also run light capability scan on decoded/XOR strings
    if ecosystem == "unknown" and (decoded_layers or xor_hits or raw_script_slice):
        extra_res = analyze_script_text("\n".join([raw_script_slice] + [x.get("recovered", "") for x in xor_hits]), "unknown")
        if not decoded_layers:
            decoded_layers = extra_res["decoded_layers"]
        seen_c = {c.indicator for c in capabilities}
        for c in extra_res["capabilities"]:
            if c.indicator not in seen_c:
                seen_c.add(c.indicator)
                capabilities.append(c)

    raw_urls = list(dict.fromkeys((dotnet_meta["urls"] if dotnet_meta else []) + sorted(set(_URL_RE.findall(search_corpus)))))
    # Deduplicate after cleaning (CA/CRL/OCSP/DER artifacts dropped!) and RANK high-risk URLs FIRST before capping!
    _tier_ord = {"high": 0, "medium": 1, "low": 2, "noise": 3}
    classified_urls_map: Dict[str, Dict[str, Any]] = {}
    for u in raw_urls:
        info = classify_url(u)
        if info["url"] not in classified_urls_map:
            classified_urls_map[info["url"]] = info
    classified_urls = list(classified_urls_map.values())
    kept_urls = sorted(
        [item for item in classified_urls if not item["is_noise"] and item["category"] != "truncated_fragment"],
        key=lambda x: (_tier_ord.get(x.get("risk_tier", "low"), 3), x.get("url", "")),
    )
    embedded_urls = [item["url"] for item in kept_urls][:25]
    domain_groups = group_urls_by_domain(kept_urls)

    # General-purpose PIC shellcode / reverse_tcp stager scan (sockaddr_in imm64, PEB walk, ROR13, RWX stub)
    shellcode_info: Dict[str, Any] = {}
    if is_binary_fmt or ecosystem == "unknown":
        shellcode_info = scan_shellcode_indicators(
            raw=raw,
            sections=sections,
            import_count=len(imports),
            entry_offset=entry_offset,
            image_base_hex=str(header_meta.get("image_base") or ""),
        )
        seen_sc = {c.indicator for c in capabilities}
        for sc_cap in shellcode_info.get("capabilities") or []:
            if sc_cap.indicator not in seen_sc:
                seen_sc.add(sc_cap.indicator)
                capabilities.append(sc_cap)
        if shellcode_info.get("peb_walk") or shellcode_info.get("sockaddr_targets") or shellcode_info.get("minimal_import_rwx_stub"):
            header_meta["shellcode_indicators"] = {
                "peb_walk": bool(shellcode_info.get("peb_walk")),
                "ror13_hash": bool(shellcode_info.get("ror13_hash")),
                "rwx_custom_section": bool(shellcode_info.get("rwx_custom_section")),
                "rwx_sections": shellcode_info.get("rwx_sections") or [],
                "minimal_import_rwx_stub": bool(shellcode_info.get("minimal_import_rwx_stub")),
                "sockaddr_targets": shellcode_info.get("sockaddr_targets") or [],
            }

    raw_ip_candidates = list(
        dict.fromkeys(
            (dotnet_meta["ips"] if dotnet_meta else [])
            + [st["endpoint"] for st in (shellcode_info.get("sockaddr_targets") or [])]
            + sorted(
                {
                    f"{m[0]}:{m[1]}" if m[1] else m[0]
                    for m in _IP_PORT_RE.findall(search_corpus)
                    if classify_ip_scope(m[0]) in ("public_global", "rfc5737_doc")
                    and not is_pseudo_version_ip(m[0], has_port=bool(m[1]))
                }
            )
        )
    )
    classified_ips = [classify_ip_ioc(ip) for ip in raw_ip_candidates]
    kept_ips = [item for item in classified_ips if not item["is_noise"]]
    embedded_ips = [item["value"] for item in kept_ips][:15]

    cand_domains = {m.lower() for m in _DOMAIN_RE.findall(search_corpus) if not is_benign_xml_url(m)}
    for grp in domain_groups:
        dom = grp.get("domain", "")
        if dom and not dom.replace(".", "").isdigit():
            cand_domains.add(dom)
    embedded_domains = [analyze_domain_passive(d) for d in sorted(cand_domains)[:14]]

    raw_paths = list(
        dict.fromkeys((dotnet_meta["file_targets"] if dotnet_meta else []) + sorted(set(_SUSP_PATH_RE.findall(search_corpus))))
    )
    suspicious_paths = [p for p in raw_paths if is_sensitive_path(p)][:20]
    packer_report: Dict[str, Any] = {}
    vmp_analysis: Dict[str, Any] = {}
    if pe_meta or elf_meta or dotnet_meta:
        packer_report = detect_packer_and_blind_spots(
            raw=raw,
            filename=filename,
            sections=sections,
            overall_entropy=overall_entropy,
            ecosystem=ecosystem,
            signature_info=signature_info,
            import_count=len(imports),
        )
        header_meta["packer_report"] = packer_report
        if packer_report.get("detected") and packer_report.get("kind") in ("virtualizer", "packer"):
            packed_flag = True
        if pe_meta and (packer_report.get("is_static_blind_spot") or packer_report.get("is_commercial_virtualizer")):
            vmp_analysis = run_vmp_static_triage(
                raw=raw,
                filename=filename,
                sha256=sha256,
                imports=imports,
                packer_report=packer_report,
            )
            vmp_analysis["emulation_available"] = check_vmp_emu_availability()

    kill_switch_report = hunt_kill_switches(
        raw=raw,
        urls=embedded_urls,
        domains=[str(d.get("domain") or "") for d in embedded_domains],
        imports=imports,
        strings_list=ascii_strings if is_binary_fmt else raw_script_slice.splitlines(),
    )
    network_blind_spot = detect_network_blind_spot(
        imports,
        embedded_urls,
        embedded_ips,
        obf_string_report,
        packer_report=packer_report,
    )
    if pe_meta and pe_meta.get("is_truncated"):
        ts_list = list(pe_meta.get("truncated_sections") or [])
        decoded_layers.append(
            ArtifactDecodedLayer(
                layer="Truncated / Incomplete PE Header",
                encoding="PE Section Table Bounds Check",
                source_ref="PE headers",
                output=(
                    f"Actual File Size: {len(raw):,} B ({hex(len(raw))})\n"
                    f"Expected Size (from section table): {int(pe_meta.get('expected_size_bytes') or 0):,} B\n"
                    f"Missing Data: {int(pe_meta.get('missing_bytes') or 0):,} B ({pe_meta.get('missing_pct')}%)\n"
                    f"Truncated / Missing Sections: {', '.join(ts_list) or '-'}\n\n"
                    "Impact: Import Table (.rdata), strings, resources, and certificates past EOF cannot be recovered from this partial dump. "
                    "Only intact .text code below EOF is available for r2/Ghidra disassembly."
                ),
            )
        )
        if not embedded_urls and not embedded_ips:
            network_blind_spot = {
                "active": True,
                "blind_spot_type": "truncated_pe",
                "protector": f"Truncated PE ({pe_meta.get('missing_pct')}% missing)",
                "network_api_count": 0,
                "reason": (
                    f"{pe_meta.get('missing_pct')}% of the PE file is missing past EOF "
                    f"(missing sections: {', '.join(ts_list[:6])}). Import Table and .rdata strings cannot be parsed."
                ),
            }
    if apk_meta and not embedded_urls and not embedded_ips:
        locked_bs = [bs for bs in (apk_meta.get("blind_spots") or []) if not bs.get("decrypted")]
        if locked_bs:
            bs0 = locked_bs[0]
            network_blind_spot = {
                "active": True,
                "blind_spot_type": "encrypted_apk_asset",
                "protector": f"Encrypted APK asset ({bs0['entry']}, {bs0['pct_of_apk']}%)",
                "network_api_count": sum(1 for c in capabilities if c.category == "network"),
                "reason": (
                    f"Stage-2 payload inside {bs0['entry']} (entropy {bs0['entropy']}) is encrypted statically. "
                    "Inspect 'JADX Stub Decryptor Analysis' in Decoded Layers or capture plaintext in isolated Android sandbox."
                ),
            }

    known_good_lib = match_known_good_library(
        filename=filename,
        strings_list=ascii_strings[:400],
        urls=embedded_urls,
        exports=[e.name for e in exports],
    )

    # Honest, explainable risk scoring (no false 84/100 on benign launchers or known-good OSS libs!)
    risk_breakdown: List[Dict[str, Any]] = []
    risk_score = 10
    risk_breakdown.append({"signal": "Baseline static triage", "delta": 10, "category": "base"})

    high_caps = [c for c in capabilities if c.category in ("injection", "persistence", "evasion")]
    exec_net_caps = [c for c in capabilities if c.category in ("execution", "crypto", "network")]
    if high_caps:
        d = min(40, len(high_caps) * 14)
        risk_score += d
        risk_breakdown.append({"signal": f"High-risk capabilities ({len(high_caps)}: {', '.join(c.indicator for c in high_caps[:3])})", "delta": d, "category": "capability"})
    if exec_net_caps:
        # Network APIs alone are lower weight than execution/crypto combos
        net_only = all(c.category == "network" for c in exec_net_caps)
        d = min(8 if net_only else 18, len(exec_net_caps) * (3 if net_only else 6))
        risk_score += d
        risk_breakdown.append({"signal": f"Execution/crypto/network APIs ({len(exec_net_caps)})", "delta": d, "category": "capability"})
    if decoded_layers or xor_hits:
        d = 24
        risk_score += d
        risk_breakdown.append({"signal": f"Obfuscation/XOR layers ({len(decoded_layers)} decoded, {len(xor_hits)} XOR)", "delta": d, "category": "obfuscation"})
    if inline_syscalls:
        d = 20
        risk_score += d
        risk_breakdown.append({"signal": f"Direct inline syscalls ({len(inline_syscalls)})", "delta": d, "category": "evasion"})
    # Combined execution + network download + persistence/dropper chains on scripts (e.g. JScript ActiveX, PS1, Bash droppers)
    if not is_binary_fmt:
        cap_cats = {c.category for c in capabilities}
        cap_mitres = {c.mitre for c in capabilities if c.mitre}
        has_exec_chain = bool(cap_cats & {"execution", "persistence"})
        has_net_chain = bool(cap_cats & {"network", "obfuscation"})
        if has_exec_chain and has_net_chain and (kept_urls or kept_ips or decoded_layers):
            d = 22
            risk_score += d
            risk_breakdown.append({"signal": "Script dropper chain (execution + network/obfuscation + endpoint/decoded layer)", "delta": d, "category": "capability"})
        elif has_exec_chain and ("T1059.001" in cap_mitres or "T1059.005" in cap_mitres or "T1053.003" in cap_mitres) and any(
            k in low_raw_head for k in ("activexobject", "wscript.shell", "encodedcommand", "downloadstring", "@reboot", "crontab", "msxml2.xmlhttp")
        ):
            d = 18
            risk_score += d
            risk_breakdown.append({"signal": "Script execution/persistence primitive (Windows Script Host / PowerShell / Cron)", "delta": d, "category": "capability"})
        # High-risk file extensions fetched by script droppers (.exe, .dll, .ps1, .sh, .bat, .hta, .vbs, .js, .msi)
        if any(str(u.get("url") if isinstance(u, dict) else u).lower().split("?", 1)[0].endswith((".exe", ".dll", ".ps1", ".sh", ".bat", ".cmd", ".hta", ".vbs", ".js", ".msi", ".scr")) for u in kept_urls):
            d = 12
            risk_score += d
            risk_breakdown.append({"signal": "Script downloads executable/script payload URL", "delta": d, "category": "network"})
    if shellcode_info.get("minimal_import_rwx_stub"):
        d = 26
        risk_score += d
        risk_breakdown.append({"signal": f"Minimal-import RWX loader stub ({', '.join(shellcode_info.get('rwx_sections') or [])})", "delta": d, "category": "packing"})
    if shellcode_info.get("peb_walk") and shellcode_info.get("ror13_hash"):
        d = 22
        risk_score += d
        risk_breakdown.append({"signal": "PEB walk + ROR13 API hashing (shellcode resolver)", "delta": d, "category": "evasion"})
    if packed_flag:
        d = 18
        risk_score += d
        risk_breakdown.append({"signal": "High-entropy packed/encrypted sections", "delta": d, "category": "packing"})
    if packer_report.get("is_static_blind_spot") and packer_report.get("raw_text_wiped"):
        prot_name = str(packer_report.get("protector") or "Packer/Virtualizer")
        d = 14 if not signature_info.get("present") else 8
        risk_score += d
        risk_breakdown.append({"signal": f"Code/data sections wiped on disk by {prot_name}", "delta": d, "category": "packing"})
        capabilities.append(
            ArtifactCapability(
                indicator=f"packer:{prot_name}",
                capability=f"Protected by {prot_name} with wiped standard sections ({', '.join(packer_report.get('wiped_sections') or [])})",
                mitre="T1027.002",
                category="evasion",
                source_ref="packer_detector",
            )
        )
    if packer_report.get("masquerade_hint") and not signature_info.get("present"):
        mh = packer_report["masquerade_hint"]
        risk_score += 14
        risk_breakdown.append({"signal": f"Unsigned masquerade hint ({mh.get('expected_vendor', 'vendor')})", "delta": 14, "category": "evasion"})
        capabilities.append(
            ArtifactCapability(
                indicator="unsigned_masquerade",
                capability=str(mh.get("reason") or "Unsigned binary mimicking known signed software"),
                mitre="T1036.005",
                category="evasion",
                source_ref="filename_vs_signature",
            )
        )
    if is_binary_fmt and not dotnet_meta and not apk_meta and len(imports) == 0 and overall_entropy >= 7.2:
        d = 34
        risk_score += d
        risk_breakdown.append({"signal": "Zero static imports + very high entropy (crypter/loader)", "delta": d, "category": "packing"})
        capabilities.append(
            ArtifactCapability(
                indicator="zero_imports+high_entropy",
                capability="Packed/encrypted binary with zero static imports (likely dynamic API/PEB loader or crypter)",
                mitre="T1027.002",
                category="evasion",
                source_ref="headers",
            )
        )
    if pe_meta and pe_meta.get("is_truncated"):
        d = 38
        risk_score += d
        risk_breakdown.append({
            "signal": f"Truncated PE missing {pe_meta.get('missing_pct')}% (IAT/.rdata unreadable)",
            "delta": d,
            "category": "integrity",
        })
    if apk_meta:
        apk_info = (apk_meta.get("header_meta") or {}).get("apk") or {}
        if apk_meta.get("blind_spots"):
            d = 26
            risk_score += d
            bs0 = apk_meta["blind_spots"][0]
            risk_breakdown.append({"signal": f"Encrypted APK stage-2 asset ({bs0['entry']}, {bs0['pct_of_apk']}%)", "delta": d, "category": "packing"})
        if (apk_meta.get("signature_info") or {}).get("masquerade_hint"):
            d = 18
            risk_score += d
            risk_breakdown.append({"signal": "APK certificate brand masquerade (self-signed)", "delta": d, "category": "evasion"})
        if int(apk_info.get("encrypted_flag_count") or 0) > 0:
            d = 14
            risk_score += d
            risk_breakdown.append({"signal": f"APK anti-unzip decoy entries ({apk_info['encrypted_flag_count']} flag_bits&1)", "delta": d, "category": "evasion"})
        if any(c.indicator in ("InMemoryDexClassLoader", "DexClassLoader") for c in capabilities):
            d = 18
            risk_score += d
            risk_breakdown.append({"signal": "Dynamic DEX loading (InMemoryDexClassLoader / DexClassLoader)", "delta": d, "category": "dropper"})
        if any(c.indicator == "PackageInstaller$Session" for c in capabilities):
            d = 12
            risk_score += d
            risk_breakdown.append({"signal": "Session-based APK installer (PackageInstaller$Session)", "delta": d, "category": "dropper"})
    if embedded_carves and not dotnet_meta:
        d = 10
        risk_score += d
        risk_breakdown.append({"signal": f"Embedded magic carves ({len(embedded_carves)})", "delta": d, "category": "carve"})
    high_net = [g for g in domain_groups if g["risk_tier"] == "high"] + [ip for ip in kept_ips if ip["risk_tier"] == "high"]
    med_net = [g for g in domain_groups if g["risk_tier"] == "medium"]
    if high_net:
        d = min(24, 14 + len(high_net) * 4)
        risk_score += d
        risk_breakdown.append({"signal": f"High-risk network/C2 indicators ({len(high_net)})", "delta": d, "category": "network"})
    elif med_net and not known_good_lib:
        d = 6
        risk_score += d
        risk_breakdown.append({"signal": f"External CDN/repo/API endpoints ({len(med_net)} domains)", "delta": d, "category": "network"})
    if suspicious_paths:
        d = min(16, len(suspicious_paths) * 6)
        risk_score += d
        risk_breakdown.append({"signal": f"Sensitive OS/persistence paths ({len(suspicious_paths)})", "delta": d, "category": "file"})
    # Classic download-and-execute cradle (execution API + network downloader + high-risk URL/IP)
    has_exec_cap = any(c.category == "execution" for c in capabilities)
    has_net_cap = any(c.category == "network" for c in capabilities)
    if has_exec_cap and has_net_cap and high_net:
        risk_score += 14
        risk_breakdown.append({"signal": "Download-and-execute cradle (exec + download + high-risk host)", "delta": 14, "category": "behavior"})
    if known_good_lib and not high_caps and not xor_hits and not high_net:
        risk_score = min(risk_score, 18)
        risk_breakdown.append({"signal": f"Known-good OSS library ({known_good_lib['name']})", "delta": -10, "category": "reputation"})
    if signature_info.get("signature_verified") and signature_info.get("digest_verified"):
        risk_score = max(5, risk_score - 8)
        risk_breakdown.append({"signal": f"Authenticode signature cryptographically verified ({signature_info.get('signer_cn') or 'signer'})", "delta": -8, "category": "signature"})
    elif signature_info.get("present") and signature_info.get("status") in ("signature_invalid", "digest_mismatch", "verification_error"):
        risk_score += 12
        risk_breakdown.append({"signal": f"Authenticode table present but INVALID ({signature_info.get('status')}: {str(signature_info.get('verified_note') or '')[:80]})", "delta": 12, "category": "signature"})
    elif signature_info.get("signer_cn"):
        risk_breakdown.append({"signal": f"Authenticode certificate present, signature unverified ({signature_info['signer_cn']})", "delta": 0, "category": "signature"})

    risk_score = max(5, min(99, risk_score))
    verdict = _score_to_verdict(risk_score)
    ioc_details = {
        "urls": kept_urls[:25],
        "ips": kept_ips[:15],
        "dropped_noise_urls": sum(1 for u in classified_urls if u["is_noise"] or u["category"] == "truncated_fragment"),
        "dropped_noise_ips": sum(1 for ip in classified_ips if ip["is_noise"]),
    }

    # Optional VirusTotal hash lookup
    vt_hash_info: Dict[str, Any] = {"checked": False}
    if use_external_hash_lookup:
        cfg = _load_intel_config(store)
        vt_key = cfg.get("virustotal_key", "")
        if vt_key:
            try:
                async with httpx.AsyncClient(timeout=4.5, follow_redirects=False) as client:
                    r = await client.get(
                        f"https://www.virustotal.com/api/v3/files/{sha256}",
                        headers={"x-apikey": vt_key},
                    )
                    if r.status_code == 200:
                        attr = r.json().get("data", {}).get("attributes", {})
                        stats = attr.get("last_analysis_stats", {})
                        vt_hash_info = {
                            "checked": True,
                            "malicious": stats.get("malicious", 0),
                            "suspicious": stats.get("suspicious", 0),
                            "meaningful_name": attr.get("meaningful_name", ""),
                            "tags": (attr.get("tags") or [])[:6],
                        }
                    elif r.status_code == 404:
                        vt_hash_info = {"checked": True, "malicious": 0, "note": "Hash unseen on VirusTotal"}
            except Exception as exc:
                vt_hash_info = {"checked": False, "error": type(exc).__name__}

    default_what_is, default_what_does = build_artifact_summary_lines(
        filename=filename,
        file_kind=file_kind,
        ecosystem=ecosystem,
        packed_suspect=packed_flag,
        decoded_layers=decoded_layers,
        xor_hits=xor_hits,
        caps=capabilities,
        embedded_urls=embedded_urls,
        embedded_ips=embedded_ips,
        embedded_carves=embedded_carves,
        risk_score=risk_score,
        verdict=verdict,
        known_good_lib=known_good_lib,
        domain_groups=domain_groups,
        packer_report=packer_report,
    )

    flow_graph = build_artifact_flow_graph(
        case_id=case_id,
        filename=filename,
        sha256=sha256,
        created_at=now_utc,
        ecosystem=ecosystem,
        file_kind=file_kind,
        entry_label=entry_label,
        entry_offset=entry_offset,
        packed_suspect=packed_flag,
        sections=sections,
        exports=exports,
        functions=functions,
        inline_syscalls=inline_syscalls,
        decoded_layers=decoded_layers,
        xor_hits=xor_hits,
        embedded_carves=embedded_carves,
        capabilities=capabilities,
        embedded_urls=embedded_urls,
        embedded_ips=embedded_ips,
        suspicious_paths=suspicious_paths,
        what_is_it=default_what_is,
        imports=imports,
        domain_groups=domain_groups,
        known_good_lib=known_good_lib,
        network_blind_spot=network_blind_spot,
        kill_switch_report=kill_switch_report,
        packer_report=packer_report,
    )

    ai_facts = {
        "capabilities": [c.model_dump() for c in capabilities[:12]],
        "decoded_layers": [d.model_dump() for d in decoded_layers[:5]],
        "xor_recovered": xor_hits[:5],
        "inline_syscalls": inline_syscalls[:8],
        "embedded_urls": embedded_urls[:8],
        "embedded_ips": embedded_ips[:8],
        "embedded_carves": [c.model_dump() for c in embedded_carves[:5]],
        "suspicious_paths": suspicious_paths[:8],
        "header_meta": header_meta,
    }
    what_is_it, what_it_does, ai_summary, ai_mode = await enrich_artifact_with_ai(
        filename=filename,
        file_kind=file_kind,
        ecosystem=ecosystem,
        overall_entropy=overall_entropy,
        packed_suspect=packed_flag,
        facts=ai_facts,
        flow_graph=flow_graph,
        default_what_is_it=default_what_is,
        default_what_it_does=default_what_does,
    )

    top_strings = [
        s
        for s in (ascii_strings if is_binary_fmt else raw_script_slice.splitlines())
        if len(s.strip()) >= 6 and any(k in s.lower() for k in ("http", "/bin", "/tmp", "/dev", "sock", "exec", "pass", "sudo", "cron", "cmd", "powershell", "reg", "eval"))
    ][:30]

    # Only auto-generate a YARA draft for suspicious/malicious artifacts with at least one indicator; skip benign 0-IOC files
    if risk_score >= 25 or capabilities or embedded_urls or embedded_ips or packed_flag:
        yara_draft = build_yara_draft(
            filename=filename,
            sha256=sha256,
            ecosystem=ecosystem,
            file_magic=file_magic,
            strings=top_strings,
            urls=embedded_urls,
            caps=capabilities,
            ips=embedded_ips,
            suspicious_paths=suspicious_paths,
            imports=imports,
            obf_string_report=obf_string_report,
            shellcode_info=shellcode_info,
            packer_report=packer_report,
            raw=raw,
            size_bytes=len(raw),
            imphash=imphash,
            risk_score=risk_score,
            verdict=verdict,
        )
    else:
        yara_draft = ""

    # Record explicit universal pipeline execution audit trail (so analyst sees every stage that ran or was skipped)
    pk_status = "alert" if packer_report.get("is_static_blind_spot") else ("ran" if packer_report.get("detected") else "ok")
    pk_detail = (
        f"{packer_report.get('protector')} (wiped)"
        if packer_report.get("raw_text_wiped") and packer_report.get("protector")
        else (str(packer_report.get("protector") or "none"))
    )
    bs_detail = (
        f"encrypted:{network_blind_spot.get('protector') or 'packer'}"
        if network_blind_spot.get("blind_spot_type") == "encrypted_packer"
        else f"apis={network_blind_spot.get('network_api_count', 0)}, urls={len(embedded_urls)}, ips={len(embedded_ips)}"
    )
    header_meta["pipeline_stages"] = [
        {"stage": "magic_headers", "status": "ran", "detail": ecosystem},
        {"stage": "apk_dex", "status": ("alert" if (apk_meta and apk_meta.get("blind_spots")) else ("ran" if apk_meta else "skipped")), "detail": (f"dex={((apk_meta.get('header_meta') or {}).get('apk') or {}).get('dex_count', 0)}, enc_assets={len(apk_meta.get('blind_spots') or [])}, decoys={((apk_meta.get('header_meta') or {}).get('apk') or {}).get('encrypted_flag_count', 0)}" if apk_meta else "not APK")},
        {"stage": "packer_detector", "status": pk_status, "detail": pk_detail},
        {"stage": "vmp_triage", "status": ("alert" if vmp_analysis.get("vmenter_confirmed") else ("ran" if vmp_analysis.get("analyzed") else "skipped")), "detail": (f"vmenter={vmp_analysis.get('vmenter_confirmed')}, anti={len(vmp_analysis.get('anti_analysis_profile') or [])}" if vmp_analysis.get("analyzed") else "not packed")},
        {"stage": "dotnet_tilde", "status": "ran" if dotnet_meta else "skipped", "detail": (f"pinvokes={len(dotnet_meta.get('pinvoke_map') or [])}" if dotnet_meta else "not .NET")},
        {"stage": "obf_string_hunter", "status": "ran" if (is_binary_fmt or ecosystem == "unknown") else "skipped", "detail": f"{obf_string_report.get('decoded_count', 0)}/{obf_string_report.get('encoded_count', 0)} decoded"},
        {"stage": "aplib_lcg_hunter", "status": ("alert" if lcg_report.get("detected") else ("ran" if (pe_meta and not dotnet_meta) else "skipped")), "detail": (f"{lcg_report.get('decoded_count', 0)}/{lcg_report.get('blob_count', 0)} blobs, {lcg_report.get('embedded_pe_count', 0)} PEs" if lcg_report.get("detected") else ("not PE32" if not (pe_meta and not dotnet_meta) else "0 blobs"))},
        {"stage": "shellcode_hunter", "status": "ran" if (is_binary_fmt or ecosystem == "unknown") else "skipped", "detail": f"sockaddr={len(shellcode_info.get('sockaddr_targets') or [])}, peb={bool(shellcode_info.get('peb_walk'))}, ror13={bool(shellcode_info.get('ror13_hash'))}"},
        {"stage": "kill_switch_hunter", "status": "alert" if kill_switch_report.get("detected") else "ok", "detail": f"{kill_switch_report.get('count', 0)} guard(s)"},
        {"stage": "r2_import_xref", "status": "ran" if ((pe_meta or elf_meta) and not dotnet_meta and len(raw) <= 6 * 1024 * 1024 and depth == 0) else "skipped", "detail": (f"{len(auto_import_sinks)} sinks" if auto_import_sinks else ("managed .NET IL" if dotnet_meta else (">6MB limit" if len(raw) > 6 * 1024 * 1024 else "0 sinks")))},
        {"stage": "network_blind_spot", "status": "alert" if network_blind_spot.get("active") else "ok", "detail": bs_detail},
    ]

    rec = ArtifactFlowRecord(
        case_id=case_id,
        filename=filename,
        size_bytes=len(raw),
        sha256=sha256,
        md5=md5,
        ecosystem=ecosystem,
        file_kind=file_kind,
        file_magic=file_magic,
        arch=arch,
        compiler_or_runtime=compiler_or_runtime,
        compile_timestamp=compile_ts,
        imphash=imphash,
        overall_entropy=overall_entropy,
        packed_suspect=packed_flag,
        risk_score=risk_score,
        verdict=verdict,
        what_is_it=what_is_it,
        what_it_does=what_it_does,
        ai_summary=ai_summary,
        ai_mode=ai_mode,
        created_at=now_utc,
        header_meta=header_meta,
        entropy_profile=entropy_profile,
        sections=sections,
        imports=imports,
        exports=exports,
        functions=functions,
        inline_syscalls=inline_syscalls,
        decoded_layers=decoded_layers,
        xor_recovered=xor_hits,
        embedded_carves=embedded_carves,
        capabilities=capabilities,
        embedded_ips=embedded_ips,
        embedded_urls=embedded_urls,
        embedded_domains=embedded_domains,
        ioc_details=ioc_details,
        domain_groups=domain_groups,
        signature_info=signature_info,
        known_good_lib=known_good_lib,
        risk_breakdown=risk_breakdown,
        duplicate_of_case_id=dup_case_id,
        obf_string_report=obf_string_report,
        network_blind_spot=network_blind_spot,
        packer_report=packer_report,
        vmp_analysis=vmp_analysis,
        import_sinks=auto_import_sinks,
        kill_switch_report=kill_switch_report,
        suspicious_paths=suspicious_paths,
        top_strings=top_strings,
        vt_hash=vt_hash_info,
        radare2=radare_data,
        resources=resources,
        has_raw_blob=bool(store is not None and depth == 0),
        yara_draft=yara_draft,
        flow_graph=flow_graph,
    )

    # Surface auto-discovered Import-XREF sink callers directly in DAG on first upload!
    if auto_import_sinks:
        _attach_import_sink_nodes(rec, auto_import_sinks)

    # Automatic iterative static unpacking + AI-guided unpack strategist (depth <= 2)
    should_unpack = run_unpack and depth < 2 and (
        packed_flag
        or bool(dotnet_meta)
        or bool(resources)
        or overlay_size >= 64
        or ecosystem in ("archive", "unknown")
        or b"UEsDB" in raw
    )
    if should_unpack:
        sec_dicts = [s.model_dump() for s in sections]
        recovered_items, attempts = await asyncio.to_thread(
            run_auto_unpack,
            raw,
            sec_dicts,
            resources,
            overlay_off,
            overlay_size,
            upx_hint,
        )
        rec.unpack_attempts.extend(attempts)

        # If deterministic unpackers found nothing and sample is packed/encrypted, consult AI strategist for safe recipes
        if not recovered_items and packed_flag and depth == 0:
            hex_previews = _build_hex_previews(raw, sections, resources, overlay_off)
            ai_recipes = await plan_unpack_strategies_with_ai(
                filename=filename,
                file_kind=file_kind,
                overall_entropy=overall_entropy,
                import_count=len(imports),
                sections=sec_dicts,
                resources=resources,
                overlay_size=overlay_size,
                sample_hex_previews=hex_previews,
                previous_attempts=[a.model_dump() for a in rec.unpack_attempts],
            )
            for recipe in ai_recipes:
                out_bytes, att = await asyncio.to_thread(run_declarative_recipe, raw, recipe, sec_dicts, resources, overlay_off)
                rec.unpack_attempts.append(att)
                if out_bytes:
                    recovered_items.append((att.strategy, att.target, out_bytes, att.offset, att.key, att.entropy_before, att.entropy_after or 0.0))

        seen_child_shas = set(ancestor_shas or set())
        seen_child_shas.add(sha256)
        skipped_unpack_count = max(0, len(recovered_items) - 3)
        hit_depth_limit = False
        for idx, (method, target, child_bytes, offset_hex, key, ent_b, ent_a) in enumerate(recovered_items[:3], start=1):
            csha = hashlib.sha256(child_bytes).hexdigest()
            # Prevent recursive self-unpack loops (e.g. WannaCry resource carving parent DLL!)
            if csha in seen_child_shas:
                continue
            seen_child_shas.add(csha)
            child_name = f"{filename}.unpacked_{idx}"
            if depth + 1 >= 2:
                hit_depth_limit = True
            child_rec = await analyze_artifact_flow(
                raw=child_bytes,
                filename=child_name,
                store=None,
                use_external_hash_lookup=False,
                depth=depth + 1,
                run_unpack=(depth + 1 < 2),
                ancestor_shas=seen_child_shas,
            )
            child_id = f"c{idx}_{child_rec.sha256[:6]}"
            saved_dl = False
            if store is not None and depth == 0:
                store.save_child_blob(rec.case_id, child_id, child_bytes)
                saved_dl = True
            child_meta = ArtifactUnpackedChild(
                child_id=child_id,
                method=method,
                target=target,
                offset=offset_hex,
                key=key,
                sha256=child_rec.sha256,
                size_bytes=child_rec.size_bytes,
                file_kind=child_rec.file_kind,
                ecosystem=child_rec.ecosystem,
                risk_score=child_rec.risk_score,
                verdict=child_rec.verdict,
                entropy_before=ent_b,
                entropy_after=ent_a,
                what_is_it=child_rec.what_is_it,
                depth=depth + 1,
                embedded_urls=child_rec.embedded_urls[:10],
                embedded_ips=child_rec.embedded_ips[:10],
                capabilities_count=len(child_rec.capabilities),
                is_known_good_lib=bool(child_rec.known_good_lib),
                has_download=saved_dl,
            )
            rec.unpacked_children.append(child_meta)
            _merge_child_flow_into_parent(rec, child_rec, child_meta)

        if rec.unpacked_children:
            _apply_unpack_blind_spot_status(
                rec,
                method_label=", ".join(dict.fromkeys(c.method for c in rec.unpacked_children if not c.is_known_good_lib)) or "auto_unpack",
                skipped_count=skipped_unpack_count,
                hit_depth_limit=hit_depth_limit,
            )
            rec.yara_draft = build_yara_draft(
                filename=rec.filename,
                sha256=rec.sha256,
                ecosystem=rec.ecosystem,
                file_magic=rec.file_magic,
                strings=rec.top_strings,
                urls=rec.embedded_urls,
                caps=rec.capabilities,
                ips=rec.embedded_ips,
                suspicious_paths=rec.suspicious_paths,
                imports=rec.imports,
                obf_string_report=rec.obf_string_report,
                shellcode_info=rec.header_meta.get("shellcode_indicators"),
                packer_report=rec.packer_report,
                raw=raw,
                size_bytes=rec.size_bytes,
                imphash=rec.imphash,
                risk_score=rec.risk_score,
                verdict=rec.verdict,
            )
            # Post-unpack AI enrichment: AI narrative now sees recovered child evidence
            # (previously only the opaque packed parent was visible).
            if ai_mode != "heuristic" and depth == 0:
                try:
                    post_facts = {
                        "capabilities": [c.capability for c in rec.capabilities][:8],
                        "decoded_layers": [d.model_dump() for d in rec.decoded_layers][:3],
                        "xor_recovered": [x for x in rec.xor_recovered][:4],
                        "inline_syscalls": [],
                        "embedded_urls": rec.embedded_urls[:8],
                        "embedded_ips": rec.embedded_ips[:8],
                        "embedded_carves": [
                            {
                                "method": ch.method,
                                "target": ch.target,
                                "sha256": ch.sha256,
                                "file_kind": ch.file_kind,
                                "what_is_it": ch.what_is_it,
                            }
                            for ch in rec.unpacked_children[:5]
                        ],
                        "suspicious_paths": rec.suspicious_paths[:6],
                    }
                    w2, wd2, sum2, mode2 = await enrich_artifact_with_ai(
                        filename=rec.filename,
                        file_kind=rec.file_kind,
                        ecosystem=rec.ecosystem,
                        overall_entropy=rec.overall_entropy,
                        packed_suspect=packed_flag,
                        facts=post_facts,
                        flow_graph=rec.flow_graph,
                        default_what_is_it=rec.what_is_it,
                        default_what_it_does=list(rec.what_it_does),
                    )
                    if mode2 != "heuristic":
                        rec.what_is_it = w2
                        rec.what_it_does = wd2
                        rec.ai_summary = sum2
                        rec.ai_mode = mode2
                except Exception:
                    pass

    return rec


async def reunpack_artifact_case(
    record: ArtifactFlowRecord,
    raw: bytes,
    recipe: Optional[Dict[str, Any]] = None,
    use_ai_strategist: bool = True,
    store: Optional[WitcherStore] = None,
) -> ArtifactFlowRecord:
    """Re-run auto/AI unpackers or one custom declarative recipe on stored artifact bytes and merge into DAG."""
    sec_dicts = [s.model_dump() for s in record.sections]
    overlay_off = int((record.header_meta or {}).get("overlay_offset") or 0)
    overlay_size = int((record.header_meta or {}).get("overlay_size") or 0)
    upx_hint = any("upx" in str(p).lower() for p in ((record.header_meta or {}).get("packer_hints") or []))

    recovered_items: List[Tuple[str, str, bytes, str, str, float, float]] = []
    if recipe:
        out_bytes, att = await asyncio.to_thread(run_declarative_recipe, raw, recipe, sec_dicts, record.resources, overlay_off)
        record.unpack_attempts.append(att)
        if out_bytes:
            recovered_items.append((att.strategy, att.target, out_bytes, att.offset, att.key, att.entropy_before, att.entropy_after or 0.0))
    else:
        auto_rec, auto_att = await asyncio.to_thread(run_auto_unpack, raw, sec_dicts, record.resources, overlay_off, overlay_size, upx_hint)
        recovered_items.extend(auto_rec)
        record.unpack_attempts.extend(auto_att)

        if use_ai_strategist:
            hex_previews = _build_hex_previews(raw, record.sections, record.resources, overlay_off)
            ai_recipes = await plan_unpack_strategies_with_ai(
                filename=record.filename,
                file_kind=record.file_kind,
                overall_entropy=record.overall_entropy,
                import_count=len(record.imports),
                sections=sec_dicts,
                resources=record.resources,
                overlay_size=overlay_size,
                sample_hex_previews=hex_previews,
                previous_attempts=[a.model_dump() for a in record.unpack_attempts],
            )
            for ar in ai_recipes:
                out_bytes, att = await asyncio.to_thread(run_declarative_recipe, raw, ar, sec_dicts, record.resources, overlay_off)
                record.unpack_attempts.append(att)
                if out_bytes:
                    recovered_items.append((att.strategy, att.target, out_bytes, att.offset, att.key, att.entropy_before, att.entropy_after or 0.0))

    existing_shas = {c.sha256 for c in record.unpacked_children}
    existing_shas.add(record.sha256)  # Never save a self-copy child identical to the parent artifact
    reunpack_skipped = max(0, len(recovered_items) - 4)
    for idx, (method, target, child_bytes, offset_hex, key, ent_b, ent_a) in enumerate(recovered_items[:4], start=len(record.unpacked_children) + 1):
        csha = hashlib.sha256(child_bytes).hexdigest()
        if csha in existing_shas:
            continue
        existing_shas.add(csha)
        child_rec = await analyze_artifact_flow(
            raw=child_bytes,
            filename=f"{record.filename}.unpacked_{idx}",
            store=None,
            use_external_hash_lookup=False,
            depth=1,
            run_unpack=True,
        )
        child_id = f"c{idx}_{csha[:6]}"
        saved_dl = False
        if store is not None:
            store.save_child_blob(record.case_id, child_id, child_bytes)
            saved_dl = True
        child_meta = ArtifactUnpackedChild(
            child_id=child_id,
            method=method,
            target=target,
            offset=offset_hex,
            key=key,
            sha256=csha,
            size_bytes=len(child_bytes),
            file_kind=child_rec.file_kind,
            ecosystem=child_rec.ecosystem,
            risk_score=child_rec.risk_score,
            verdict=child_rec.verdict,
            entropy_before=ent_b,
            entropy_after=ent_a,
            what_is_it=child_rec.what_is_it,
            depth=1,
            embedded_urls=child_rec.embedded_urls[:10],
            embedded_ips=child_rec.embedded_ips[:10],
            capabilities_count=len(child_rec.capabilities),
            is_known_good_lib=bool(child_rec.known_good_lib),
            has_download=saved_dl,
        )
        record.unpacked_children.append(child_meta)
        _merge_child_flow_into_parent(record, child_rec, child_meta)

    if record.unpacked_children:
        _apply_unpack_blind_spot_status(
            record,
            method_label=", ".join(dict.fromkeys(c.method for c in record.unpacked_children if not c.is_known_good_lib)) or "reunpack",
            skipped_count=reunpack_skipped,
        )
    return record


def _attach_import_sink_nodes(record: ArtifactFlowRecord, sinks: List[Dict[str, Any]]) -> None:
    """Attach top real r2 Import-XREF sink callers into the DAG (deduplicated)."""
    existing_nids = {n.id for n in record.flow_graph.nodes}
    by_caller: Dict[str, List[Dict[str, str]]] = {}
    for sk in sinks:
        by_caller.setdefault(sk["caller"], []).append(sk)
    for caller, sk_list in list(by_caller.items())[:5]:
        fid = f"sink:{caller[:22]}"
        if fid in existing_nids or caller == "(nofunc)":
            continue
        apis = list(dict.fromkeys(s["api"] for s in sk_list))
        cats = {s["category"] for s in sk_list}
        tier = "high" if cats.intersection({"network", "injection"}) else "medium"
        record.flow_graph.nodes.append(
            GraphNode(
                id=fid,
                label=f"{caller} ({apis[0][:14]})"[:32],
                subtitle=f"XREF Sink -> {', '.join(apis[:3])}"[:46],
                node_type=NodeType.PROCESS,
                trust_zone=TrustZone.PRIVILEGE,
                stage=KillChainStage.LATERAL_MOVEMENT,
                host=record.filename,
                timestamp="00:00:08",
                relevance=0.92 if tier == "high" else 0.72,
                badges=["XREF_SINK", apis[0][:16]],
                ttp=TTPMapping(mitre=["T1071"] if "network" in cats else []),
                evidence=[
                    EvidenceRef(
                        source=f"{record.filename}@{s['call_site']}",
                        sha256=record.sha256,
                        snippet=f"{caller} calls {s['api']} ({s['category']}) at {s['call_site']}",
                    )
                    for s in sk_list[:6]
                ],
                ai_rationale=f"Fungsi {caller} secara langsung memanggil API sensitif: {', '.join(apis[:5])}.",
                metadata={"re_filter": "network" if "network" in cats else "functions", "risk_tier": tier},
            )
        )
        existing_nids.add(fid)
        if "art:entry" in existing_nids:
            record.flow_graph.edges.append(
                GraphEdge(
                    id=f"art:entry->{fid}:XREF_SINK",
                    source="art:entry",
                    target=fid,
                    label="XREF_SINK",
                    is_attack_path=True,
                    confidence="direct",
                    correlation_basis="r2_import_xref",
                )
            )


async def run_deep_re_on_case(record: ArtifactFlowRecord, raw: bytes, use_ghidra: bool = True) -> ArtifactFlowRecord:
    """Run deep static radare2/rabin2 + optional Ghidra 12.1 headless decompilation (non-blocking) and merge into DAG."""
    r2_res = await asyncio.to_thread(run_radare2_local, raw, record.filename, True)
    if r2_res:
        record.radare2 = {**record.radare2, **r2_res, "available": True}
        for lib in (r2_res.get("libraries") or [])[:25]:
            if not any(imp.library.lower() == str(lib).lower() for imp in record.imports):
                record.imports.append(ArtifactImportItem(library=str(lib), symbol="(linked lib)", category="library"))

    xref_res = await asyncio.to_thread(find_import_xrefs_r2, raw, record.filename)
    if xref_res.get("import_sinks") or xref_res.get("decoder_candidates"):
        record.import_sinks = list(xref_res.get("import_sinks") or [])
        record.radare2["decoder_candidates"] = list(xref_res.get("decoder_candidates") or [])
        _attach_import_sink_nodes(record, record.import_sinks)

    gh_res = await asyncio.to_thread(run_ghidra_headless, raw, record.filename, 90) if use_ghidra else None
    if gh_res and gh_res.get("available"):
        record.radare2["ghidra"] = gh_res
        for lib in (gh_res.get("libraries") or [])[:25]:
            if not any(imp.library.lower() == str(lib).lower() for imp in record.imports):
                record.imports.append(ArtifactImportItem(library=str(lib), symbol="(ghidra ext)", category="library"))
        existing_fn_names = {f.name for f in record.functions}
        for gf in (gh_res.get("functions") or [])[:25]:
            fname = str(gf.get("name") or "")
            if not fname or fname in existing_fn_names:
                continue
            existing_fn_names.add(fname)
            record.functions.append(
                ArtifactFunctionInfo(
                    name=fname,
                    display_name=fname,
                    offset=f"0x{gf.get('offset')}" if gf.get("offset") and not str(gf.get("offset")).startswith("0x") else str(gf.get("offset") or ""),
                    size=int(gf.get("size") or 0),
                    calls=[str(c) for c in (gf.get("calls") or [])[:15]],
                    disasm_preview=str(gf.get("decomp") or "")[:4000],
                )
            )
        # Re-add top Ghidra functions into DAG with automatic deterministic readable pseudocode
        existing_nids = {n.id for n in record.flow_graph.nodes}
        for gf in (gh_res.get("functions") or [])[:8]:
            fname = str(gf.get("name") or "")
            fid = f"gh:{fname[:24]}"
            if fname and fid not in existing_nids:
                raw_c = str(gf.get("decomp") or "")[:4000]
                fcalls = [str(c) for c in (gf.get("calls") or [])[:15]]
                fapi = [str(c) for c in (gf.get("api_calls") or [])[:15]]
                fstrs = [str(s) for s in (gf.get("refs_strings") or [])[:12]]
                readable = simplify_pseudocode_deterministic(raw_c, fname, calls=fcalls, strings_hint=fstrs)
                disp_lbl = readable["suggested_name"] if readable["suggested_name"] != fname else fname
                record.flow_graph.nodes.append(
                    GraphNode(
                        id=fid,
                        label=f"{disp_lbl[:28]}()",
                        subtitle=f"Ghidra · calls:{len(fcalls)}" + (f" · {', '.join(readable['patterns'][:1])}" if readable["patterns"] else ""),
                        node_type=NodeType.PROCESS,
                        trust_zone=TrustZone.PRIVILEGE,
                        stage=KillChainStage.PRIVILEGE_ESCALATION,
                        host=record.filename,
                        timestamp="00:00:09",
                        relevance=0.87,
                        badges=["GHIDRA", f"sz:{gf.get('size', 0)}"],
                        ttp=TTPMapping(),
                        evidence=[
                            EvidenceRef(
                                source=f"{record.filename}@{gf.get('offset', '')}",
                                sha256=record.sha256,
                                snippet=(raw_c or f"Calls: {', '.join(fcalls)}")[:280],
                                raw_line=raw_c,
                            )
                        ],
                        ai_rationale=f"{readable['purpose']} {readable['flow_direction']}",
                        metadata={
                            "re_filter": "functions",
                            "original_name": fname,
                            "calls": fcalls,
                            "api_calls": fapi,
                            "refs_strings": fstrs,
                            "readable_re": readable,
                        },
                    )
                )
                existing_nids.add(fid)
                if "art:entry" in existing_nids:
                    record.flow_graph.edges.append(
                        GraphEdge(
                            id=f"art:entry->{fid}:GHIDRA_FN",
                            source="art:entry",
                            target=fid,
                            label="GHIDRA_FN",
                            is_attack_path=True,
                            confidence="direct",
                            correlation_basis="ghidra_headless",
                        )
                    )
    return record


async def beautify_artifact_function(record: ArtifactFlowRecord, node_id: str) -> ArtifactFlowRecord:
    """Rewrite a function node's raw Ghidra pseudocode/disasm into human-readable annotated code and persist."""
    target = next((n for n in record.flow_graph.nodes if n.id == node_id), None)
    if target is None:
        raise ValueError("Flow node not found")

    meta = dict(target.metadata or {})
    orig_name = str(meta.get("original_name") or target.label.rstrip("()"))
    fn_info = next((f for f in record.functions if f.name == orig_name or node_id.endswith(f.name[:24])), None)
    raw_c = ""
    if target.evidence and target.evidence[0].raw_line:
        raw_c = target.evidence[0].raw_line
    elif fn_info and fn_info.disasm_preview:
        raw_c = fn_info.disasm_preview
    elif target.evidence:
        raw_c = target.evidence[0].snippet

    calls = list(meta.get("calls") or (fn_info.calls if fn_info else []))
    strings_hint = list(meta.get("refs_strings") or [])
    offset = fn_info.offset if fn_info else (target.evidence[0].source.split("@", 1)[-1] if target.evidence and "@" in target.evidence[0].source else "")
    imported_apis = [imp.symbol for imp in record.imports if imp.category in ("injection", "execution", "persistence", "evasion", "network", "collection")][:20]

    readable = await rewrite_pseudocode_with_ai(
        raw_c=raw_c,
        func_name=orig_name,
        offset=offset,
        calls=calls,
        strings_hint=strings_hint,
        imported_apis=imported_apis,
    )
    meta["original_name"] = orig_name
    meta["calls"] = calls
    meta["readable_re"] = readable
    target.metadata = meta
    if readable.get("suggested_name") and readable["suggested_name"] != orig_name:
        target.label = f"{readable['suggested_name'][:28]}()"
        target.subtitle = f"{orig_name} · calls:{len(calls)}"[:46]
    target.ai_rationale = f"{readable.get('purpose', '')} {readable.get('flow_direction', '')}".strip()[:400]
    target.scored_by = str(readable.get("mode") or "deterministic")
    if fn_info and readable.get("suggested_name"):
        fn_info.display_name = str(readable["suggested_name"])
    return record


def compare_dynamic_trace(record: ArtifactFlowRecord, trace_text: str, trace_filename: str = "dynamic_trace") -> Dict[str, Any]:
    """Compare static predicted IOCs/files/domains against uploaded runtime telemetry (JSON/CSV/text)."""
    blob = (trace_text or "")[:2 * 1024 * 1024]
    low = blob.lower()

    obs_urls = sorted({u.rstrip(".,;'\")") for u in _URL_RE.findall(blob) if not is_benign_xml_url(u)})[:40]
    obs_ips = sorted({
        f"{m[0]}:{m[1]}" if m[1] else m[0]
        for m in _IP_PORT_RE.findall(blob)
        if not is_pseudo_version_ip(m[0], has_port=bool(m[1]))
    })[:40]
    obs_domains = sorted({d.lower() for d in _DOMAIN_RE.findall(blob) if not is_benign_xml_url(d)})[:40]

    static_domains = sorted({str(g.get("domain", "")).lower() for g in (record.domain_groups or []) if g.get("domain")})
    static_ips = sorted({ip.split(":", 1)[0] for ip in (record.embedded_ips or [])})
    static_files = sorted({os.path.basename(p.replace("\\", "/")).lower() for p in (record.suspicious_paths or []) if p})

    def _token_present(tok: str) -> bool:
        if not tok:
            return False
        pat = rf"(?<![A-Za-z0-9_.-]){re.escape(tok.lower())}(?![A-Za-z0-9_.-])"
        return bool(re.search(pat, low))

    matched_domains = [d for d in static_domains if _token_present(d)]
    unseen_domains = [d for d in static_domains if d not in matched_domains]
    runtime_only_domains = [d for d in obs_domains if d not in static_domains and d not in ("microsoft.com", "windows.com")]

    matched_ips = [ip for ip in static_ips if _token_present(ip)]
    unseen_ips = [ip for ip in static_ips if ip not in matched_ips]
    runtime_only_ips = [ip for ip in obs_ips if ip.split(":", 1)[0] not in static_ips]

    matched_files = [f for f in static_files if _token_present(f)]
    unseen_files = [f for f in static_files if f not in matched_files]

    total_static = len(static_domains) + len(static_ips) + len(static_files)
    total_matched = len(matched_domains) + len(matched_ips) + len(matched_files)
    coverage = round((total_matched / total_static) * 100, 1) if total_static > 0 else 0.0

    return {
        "trace_filename": os.path.basename(trace_filename or "trace"),
        "analyzed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "bytes_parsed": len(blob.encode("utf-8", errors="ignore")),
        "coverage_pct": coverage,
        "matched_domains": matched_domains,
        "unseen_domains": unseen_domains,
        "runtime_only_domains": runtime_only_domains[:15],
        "matched_ips": matched_ips,
        "unseen_ips": unseen_ips,
        "runtime_only_ips": runtime_only_ips[:15],
        "matched_files": matched_files,
        "unseen_files": unseen_files,
        "observed_url_count": len(obs_urls),
    }


def export_artifact_iocs(record: ArtifactFlowRecord, fmt: str = "csv", defang: bool = True) -> Tuple[str, str, str]:
    """Export categorized Artifact Flow IOCs as (content, media_type, extension)."""
    rows: List[Dict[str, str]] = []
    for u in (record.ioc_details or {}).get("urls") or [classify_url(x) for x in record.embedded_urls]:
        if u.get("is_noise"):
            continue
        val = u.get("defanged") if defang else u.get("url")
        rows.append({
            "type": "url",
            "indicator": str(val or ""),
            "domain": str(defang_indicator(u.get("domain", "")) if defang else u.get("domain", "")),
            "category": str(u.get("category", "external_api")),
            "risk_tier": str(u.get("risk_tier", "medium")),
            "reason": str(u.get("reason", "")),
        })
    for ip in (record.ioc_details or {}).get("ips") or [classify_ip_ioc(x) for x in record.embedded_ips]:
        if ip.get("is_noise"):
            continue
        val = ip.get("defanged") if defang else ip.get("value")
        rows.append({
            "type": "ip",
            "indicator": str(val or ""),
            "domain": "",
            "category": str(ip.get("category", "external_ip")),
            "risk_tier": str(ip.get("risk_tier", "medium")),
            "reason": str(ip.get("reason", "")),
        })
    for p in record.suspicious_paths:
        rows.append({
            "type": "path",
            "indicator": str(p),
            "domain": "",
            "category": "os_sensitive_path",
            "risk_tier": "high",
            "reason": "Sensitive OS or persistence path reference",
        })

    if fmt == "json":
        payload = {"case_id": record.case_id, "filename": record.filename, "sha256": record.sha256, "defanged": defang, "iocs": rows}
        return json.dumps(payload, indent=2), "application/json", "json"
    if fmt == "md":
        lines = [
            f"# IOC Export: {record.case_id} ({record.filename})",
            f"- SHA-256: `{record.sha256}`",
            f"- Verdict: **{record.verdict}** ({record.risk_score}/100)",
            f"- Defanged: `{defang}`",
            "",
            "| Type | Indicator | Category | Risk Tier | Reason |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for r in rows:
            safe_reason = str(r["reason"]).replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {r['type']} | `{r['indicator']}` | {r['category']} | {r['risk_tier']} | {safe_reason} |")
        return "\n".join(lines) + "\n", "text/markdown; charset=utf-8", "md"

    # Neutralize CSV formula injection (OWASP CSV Injection) on every cell before writing
    def _csv_safe(v: Any) -> str:
        s = str(v or "")
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + s
        return s

    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["type", "indicator", "domain", "category", "risk_tier", "reason"])
    writer.writeheader()
    for r in rows:
        writer.writerow({k: _csv_safe(v) for k, v in r.items()})
    return buf.getvalue(), "text/csv; charset=utf-8", "csv"


async def run_vmp_emulation_on_case(
    rec: ArtifactFlowRecord,
    raw: bytes,
    store: Optional[WitcherStore] = None,
    timeout_sec: int = 45,
    engine: str = "auto",
) -> ArtifactFlowRecord:
    """Run Tier 2 isolated unpacking (Wine amd64 live /proc/mem dumper or Unicorn) & trace."""
    wine_avail = check_vmp_wine_availability()
    use_wine = engine == "wine" or (engine == "auto" and wine_avail.get("available"))
    if use_wine:
        emu_res, unpacked_bytes = await run_vmp_wine_unpack(raw=raw, timeout_sec=min(timeout_sec, 45))
    else:
        emu_res, unpacked_bytes = await run_vmp_emulation(raw=raw, timeout_sec=timeout_sec)
    va = dict(rec.vmp_analysis or {})
    if not va.get("analyzed") and raw[:2] == b"MZ":
        va = run_vmp_static_triage(raw=raw, filename=rec.filename, sha256=rec.sha256, imports=rec.imports, packer_report=rec.packer_report)
    va["emulation_available"] = wine_avail if wine_avail.get("available") else check_vmp_emu_availability()
    va["wine_available"] = wine_avail
    va["emulation_result"] = emu_res
    rec.vmp_analysis = va

    # Surface any Coogan inside-out recovered URLs/IPs immediately
    seen_u = set(rec.embedded_urls)
    for u in (emu_res.get("recovered_urls") or [])[:20]:
        info = classify_url(u)
        if not info.get("is_noise") and info["url"] not in seen_u:
            seen_u.add(info["url"])
            rec.embedded_urls.append(info["url"])
    seen_ip = set(rec.embedded_ips)
    for ip_v in (emu_res.get("recovered_ips") or [])[:15]:
        info = classify_ip_ioc(ip_v)
        if not info.get("is_noise") and info["value"] not in seen_ip:
            seen_ip.add(info["value"])
            rec.embedded_ips.append(info["value"])

    # If emulation produced a reconstructed PE dump, recursively run full Witcher static pipeline on it
    if unpacked_bytes:
        csha = hashlib.sha256(unpacked_bytes).hexdigest()
        existing_shas = {c.sha256 for c in rec.unpacked_children}
        if csha != rec.sha256 and csha not in existing_shas:
            child_name = f"{rec.filename}.emu_unpacked.exe"
            child_rec = await analyze_artifact_flow(
                raw=unpacked_bytes,
                filename=child_name,
                store=None,
                use_external_hash_lookup=False,
                depth=1,
                run_unpack=False,
                ancestor_shas={rec.sha256},
            )
            child_id = f"emu_{child_rec.sha256[:6]}"
            saved_dl = False
            if store is not None:
                store.save_child_blob(rec.case_id, child_id, unpacked_bytes)
                saved_dl = True
            eng_tag = "vmp_wine" if emu_res.get("engine") == "wine_amd64" else "vmp_emu"
            child_meta = ArtifactUnpackedChild(
                child_id=child_id,
                method=f"{eng_tag}:{emu_res.get('status', 'dump')}",
                target=str(emu_res.get("oep_va") or "memory_dump"),
                offset=str(emu_res.get("oep_va") or ""),
                key="",
                sha256=child_rec.sha256,
                size_bytes=child_rec.size_bytes,
                file_kind=child_rec.file_kind,
                ecosystem=child_rec.ecosystem,
                risk_score=child_rec.risk_score,
                verdict=child_rec.verdict,
                entropy_before=rec.overall_entropy,
                entropy_after=child_rec.overall_entropy,
                what_is_it=child_rec.what_is_it,
                depth=1,
                embedded_urls=child_rec.embedded_urls[:10],
                embedded_ips=child_rec.embedded_ips[:10],
                capabilities_count=len(child_rec.capabilities),
                is_known_good_lib=bool(child_rec.known_good_lib),
                has_download=saved_dl,
            )
            rec.unpacked_children.append(child_meta)
            _merge_child_flow_into_parent(rec, child_rec, child_meta)
            _apply_unpack_blind_spot_status(rec, method_label=child_meta.method)
            # Refresh YARA rule with any newly recovered IOCs (verified on parent raw bytes)
            rec.yara_draft = build_yara_draft(
                filename=rec.filename,
                sha256=rec.sha256,
                ecosystem=rec.ecosystem,
                file_magic=rec.file_magic,
                strings=rec.top_strings,
                urls=rec.embedded_urls,
                caps=rec.capabilities,
                ips=rec.embedded_ips,
                suspicious_paths=rec.suspicious_paths,
                imports=rec.imports,
                obf_string_report=rec.obf_string_report,
                shellcode_info=(rec.header_meta or {}).get("shellcode_indicators"),
                packer_report=rec.packer_report,
                raw=raw,
                size_bytes=rec.size_bytes,
                imphash=rec.imphash,
                risk_score=rec.risk_score,
                verdict=rec.verdict,
            )

    return rec


async def analyze_artifact_bytes(
    raw: bytes,
    filename: str,
    store: Optional[WitcherStore] = None,
    use_external_hash_lookup: bool = False,
) -> Dict[str, Any]:
    """Backward-compatible wrapper returning dict payload (now backed by analyze_artifact_flow)."""
    rec = await analyze_artifact_flow(raw=raw, filename=filename, store=store, use_external_hash_lookup=use_external_hash_lookup)
    raw_elf_arch = "x86_64" if ("64" in (rec.arch or "") or "AMD" in (rec.arch or "")) else rec.arch
    elf_dict = None
    if rec.ecosystem in ("elf", "go-binary"):
        elf_dict = {**rec.header_meta, "arch": raw_elf_arch}
    go_info_dict = rec.header_meta.get("go_info") if isinstance(rec.header_meta, dict) else None
    return {
        "case_id": rec.case_id,
        "filename": rec.filename,
        "size_bytes": rec.size_bytes,
        "sha256": rec.sha256,
        "md5": rec.md5,
        "ecosystem": rec.ecosystem,
        "file_kind": rec.file_kind,
        "file_magic": rec.file_magic,
        "arch": rec.arch,
        "compiler_or_runtime": rec.compiler_or_runtime,
        "imphash": rec.imphash,
        "overall_entropy": rec.overall_entropy,
        "packed_suspect": rec.packed_suspect,
        "risk_score": rec.risk_score,
        "verdict": rec.verdict,
        "what_is_it": rec.what_is_it,
        "what_it_does": rec.what_it_does,
        "elf": elf_dict,
        "go_info": go_info_dict,
        "inline_syscalls": rec.inline_syscalls,
        "xor_recovered": rec.xor_recovered,
        "script_decoded": [d.model_dump() for d in rec.decoded_layers],
        "capabilities": [c.model_dump() for c in rec.capabilities],
        "embedded_ips": rec.embedded_ips,
        "embedded_urls": rec.embedded_urls,
        "embedded_domains": rec.embedded_domains,
        "embedded_carves": [c.model_dump() for c in rec.embedded_carves],
        "top_strings": rec.top_strings,
        "vt_hash": rec.vt_hash,
        "radare2": rec.radare2,
        "yara_draft": rec.yara_draft,
        "ai_summary": rec.ai_summary,
        "ai_mode": rec.ai_mode,
        "flow_graph": rec.flow_graph.model_dump(),
    }
