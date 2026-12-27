"""Builds a structured execution/behavioral DAG ForensicGraph and YARA rule draft from any static artifact analysis."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from backend.analyzers.ioc_classifier import (
    classify_ip_ioc,
    classify_url,
    group_urls_by_domain,
)
from backend.engine.artifact_models import (
    ArtifactCapability,
    ArtifactDecodedLayer,
    ArtifactEmbeddedCarve,
    ArtifactExportItem,
    ArtifactFunctionInfo,
    ArtifactSectionInfo,
)
from backend.engine.models import (
    EvidenceRef,
    ForensicGraph,
    GraphEdge,
    GraphNode,
    KillChainStage,
    NodeType,
    TTPMapping,
    TimelineEvent,
    TrustZone,
)


def _safe_ident(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name or "artifact")
    if cleaned and cleaned[0].isdigit():
        cleaned = f"f_{cleaned}"
    return cleaned[:40] or "artifact"


def _step_ts(idx: int) -> str:
    sec = idx % 60
    minute = (idx // 60) % 60
    return f"00:{minute:02d}:{sec:02d}"


def build_yara_draft(
    filename: str,
    sha256: str,
    ecosystem: str,
    file_magic: str,
    strings: List[str],
    urls: List[str],
    caps: List[ArtifactCapability],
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
    from backend.analyzers.yara_builder import build_quality_yara_rule

    return build_quality_yara_rule(
        filename=filename,
        sha256=sha256,
        ecosystem=ecosystem,
        file_magic=file_magic,
        strings=strings,
        urls=urls,
        caps=caps,
        ips=ips,
        suspicious_paths=suspicious_paths,
        imports=imports,
        obf_string_report=obf_string_report,
        shellcode_info=shellcode_info,
        packer_report=packer_report,
        raw=raw,
        size_bytes=size_bytes,
        imphash=imphash,
        risk_score=risk_score,
        verdict=verdict,
    )


def build_artifact_summary_lines(
    filename: str,
    file_kind: str,
    ecosystem: str,
    packed_suspect: bool,
    decoded_layers: List[ArtifactDecodedLayer],
    xor_hits: List[Dict[str, str]],
    caps: List[ArtifactCapability],
    embedded_urls: List[str],
    embedded_ips: List[str],
    embedded_carves: List[ArtifactEmbeddedCarve],
    risk_score: int,
    verdict: str,
    known_good_lib: Optional[Dict[str, Any]] = None,
    domain_groups: Optional[List[Dict[str, Any]]] = None,
    packer_report: Optional[Dict[str, Any]] = None,
) -> Tuple[str, List[str]]:
    """Build plain-language deterministic 'what_is_it' and ordered 'what_it_does' steps."""
    if known_good_lib:
        what_is_it = (
            f"{file_kind} ({filename}) cocok dengan library open-source dikenal: "
            f"{known_good_lib['name']} ({known_good_lib['vendor']}), skor risiko {risk_score}/100 ({verdict})."
        )
        steps = [
            f"Identitas Library: terdeteksi signature {', '.join(known_good_lib.get('matched_tokens', [])[:4])}.",
            "Periksa hash dan signer untuk memverifikasi tidak dimodifikasi (DLL sideload/backdoor).",
        ]
        return what_is_it, steps

    traits: List[str] = []
    pk_prot = str((packer_report or {}).get("protector") or "")
    if packer_report and packer_report.get("is_static_blind_spot") and pk_prot:
        traits.append(f"diproteksi {pk_prot} (static blind spot)")
    elif packed_suspect:
        traits.append("terkompresi/packed berentropi tinggi")
    if packer_report and packer_report.get("masquerade_hint"):
        traits.append("unsigned masquerade hint (T1036.005)")
    if decoded_layers:
        traits.append(f"mengandung {len(decoded_layers)} layer obfuscation/encoding")
    if xor_hits:
        traits.append(f"{len(xor_hits)} string terenkripsi XOR")
    if any(c.category == "injection" for c in caps):
        traits.append("kapabilitas memory/process injection")
    if any(c.category == "persistence" for c in caps):
        traits.append("mekanisme persistence")
    if any(c.category == "evasion" for c in caps):
        traits.append("teknik evasion/anti-debug")
    c2_high = [g for g in (domain_groups or []) if g.get("risk_tier") == "high"]
    if c2_high:
        traits.append(f"{len(c2_high)} domain/IP berisiko tinggi")
    elif embedded_urls or embedded_ips:
        traits.append(f"endpoint eksternal ({len(embedded_urls)} URL, {len(embedded_ips)} IP)")
    if embedded_carves:
        traits.append(f"{len(embedded_carves)} payload/container tersemat")

    if traits:
        what_is_it = f"{file_kind} ({filename}) terklasifikasi {verdict} ({risk_score}/100): {', '.join(traits[:4])}."
    else:
        what_is_it = f"{file_kind} ({filename}) terklasifikasi {verdict} ({risk_score}/100) tanpa indikator berbahaya kuat pada analisis statis."

    steps: List[str] = []
    if packer_report and packer_report.get("is_static_blind_spot"):
        steps.append(str(packer_report.get("static_limit_reason") or "Payload terenkripsi oleh packer/virtualizer."))
        for rw in (packer_report.get("recommended_workflow") or [])[:2]:
            steps.append(f"Langkah Lanjutan: {rw}")
    elif packed_suspect or decoded_layers or xor_hits:
        parts = []
        if packed_suspect:
            parts.append("unpack/decrypt section berentropi tinggi")
        if decoded_layers:
            parts.append(f"decode {decoded_layers[0].layer}")
        if xor_hits:
            parts.append(f"decrypt XOR key {xor_hits[0].get('xor_key', '')}")
        steps.append(f"Tahap Unpack/Decode: {', '.join(parts)}.")

    exec_caps = [c.capability for c in caps if c.category in ("execution", "injection")][:3]
    if exec_caps:
        steps.append(f"Tahap Eksekusi: {', '.join(exec_caps)}.")

    ev_caps = [c.capability for c in caps if c.category in ("evasion", "persistence")][:3]
    if ev_caps:
        steps.append(f"Tahap Evasion/Persistence: {', '.join(ev_caps)}.")

    if domain_groups:
        top_doms = [f"{g['domain']} ({g['category']})" for g in domain_groups[:3]]
        steps.append(f"Tahap Jaringan: referensi domain {', '.join(top_doms)}.")
    elif embedded_urls or embedded_ips:
        targets = (embedded_urls + embedded_ips)[:3]
        steps.append(f"Tahap Jaringan: mengarah ke {', '.join(targets)}.")

    if embedded_carves:
        steps.append(f"Payload Tersemat: terdeteksi {', '.join(c.magic_type for c in embedded_carves[:3])} di offset internal.")

    if not steps:
        steps.append("Tidak ditemukan alur eksekusi berbahaya otomatis; periksa tab Structure & Strings untuk verifikasi manual.")

    return what_is_it, steps


def _short_host_label(domain: str) -> str:
    d = (domain or "").strip()
    if len(d) <= 28:
        return d
    if d.endswith(".onion") and len(d) > 18:
        return f"{d[:10]}...{d[-7:]}"
    return f"{d[:16]}...{d[-9:]}"


def _cat_badge(category: str) -> str:
    mapping = {
        "c2_suspicious": "C2_RISK",
        "download_cdn": "CDN/DL",
        "repo_release": "REPO",
        "docs_oss": "OSS/DOC",
        "social_community": "SOCIAL",
        "localhost_ipc": "LOCAL",
        "external_api": "EXT_API",
        "private_lan": "LAN",
        "external_ip": "EXT_IP",
    }
    return mapping.get(category, "NET")


def build_artifact_flow_graph(
    case_id: str,
    filename: str,
    sha256: str,
    created_at: str,
    ecosystem: str,
    file_kind: str,
    entry_label: str,
    entry_offset: str,
    packed_suspect: bool,
    sections: List[ArtifactSectionInfo],
    exports: List[ArtifactExportItem],
    functions: List[ArtifactFunctionInfo],
    inline_syscalls: List[Dict[str, Any]],
    decoded_layers: List[ArtifactDecodedLayer],
    xor_hits: List[Dict[str, str]],
    embedded_carves: List[ArtifactEmbeddedCarve],
    capabilities: List[ArtifactCapability],
    embedded_urls: List[str],
    embedded_ips: List[str],
    suspicious_paths: List[str],
    what_is_it: str,
    imports: Optional[List[Any]] = None,
    domain_groups: Optional[List[Dict[str, Any]]] = None,
    known_good_lib: Optional[Dict[str, Any]] = None,
    network_blind_spot: Optional[Dict[str, Any]] = None,
    kill_switch_report: Optional[Dict[str, Any]] = None,
    packer_report: Optional[Dict[str, Any]] = None,
) -> ForensicGraph:
    """Construct a clean, non-spaghetti RE DAG ForensicGraph ready for AttackGraphCanvas."""
    nodes: Dict[str, GraphNode] = {}
    edges: List[GraphEdge] = []
    seen_edges = set()
    step_idx = 0

    def add_node(node: GraphNode) -> None:
        if node.id not in nodes:
            nodes[node.id] = node

    def add_edge(src: str, dst: str, label: str, ref: str = "", confidence: str = "direct") -> None:
        if src == dst or src not in nodes or dst not in nodes:
            return
        key = (src, dst, label)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append(
            GraphEdge(
                id=f"{src}->{dst}:{label}",
                source=src,
                target=dst,
                label=label,
                weight=1.0,
                is_attack_path=True,
                timestamp=_step_ts(step_idx),
                evidence_ref=ref or filename,
                confidence=confidence,
                correlation_basis="static_artifact_flow",
            )
        )

    # 1. Entry / Trigger Node
    entry_id = "art:entry"
    ctors = [e for e in exports if e.kind == "constructor"]
    entry_sub = f"{file_kind}" + (f" @ {entry_offset}" if entry_offset else "")
    entry_ev = [
        EvidenceRef(
            source=filename,
            sha256=sha256,
            snippet=f"Entry: {entry_label} | Offset: {entry_offset or 'top'} | Ecosystem: {ecosystem}",
        )
    ]
    if ctors:
        entry_ev.append(EvidenceRef(source=f"{filename}:.init_array", sha256=sha256, snippet=f"Constructor(s): {', '.join(c.offset for c in ctors[:4])}"))

    entry_badges = [ecosystem.upper()[:14], "KNOWN_OSS" if known_good_lib else "ENTRY"]
    add_node(
        GraphNode(
            id=entry_id,
            label=entry_label[:32],
            subtitle=entry_sub[:46],
            node_type=NodeType.FILE_ARTIFACT,
            trust_zone=TrustZone.PERIMETER,
            stage=KillChainStage.INITIAL_ACCESS,
            host=filename,
            timestamp=_step_ts(step_idx),
            relevance=0.45 if known_good_lib else 0.95,
            is_choke_point=True,
            badges=entry_badges,
            ttp=TTPMapping(),
            evidence=entry_ev,
            ai_rationale=f"Titik awal analisis/eksekusi file {filename} ({file_kind}).",
            metadata={"re_filter": "functions", "risk_tier": "low" if known_good_lib else "info"},
        )
    )
    step_idx += 1
    decode_anchors: List[str] = [entry_id]

    # 2. Unpack / Deobfuscate / Embedded Payload Stage (UI label: "Libs / Unpack")
    if packed_suspect:
        pk_id = "art:packed"
        high_secs = [s for s in sections if s.suspicious]
        sec_txt = ", ".join(f"{s.name} ({s.entropy})" for s in high_secs[:3]) or "high overall entropy"
        pk_prot = str((packer_report or {}).get("protector") or "")
        pk_blind = bool((packer_report or {}).get("is_static_blind_spot"))
        pk_lbl = f"Packer: {pk_prot}" if pk_prot else "Packer / Encrypted Region"
        pk_badges = ["T1027.002", "BLIND_SPOT" if pk_blind else "PACKED"]
        if (packer_report or {}).get("masquerade_hint"):
            pk_badges.append("T1036.005")
        pk_ev_txt = str((packer_report or {}).get("static_limit_reason") or f"High-entropy/RWX regions: {sec_txt}")
        pk_rat = (
            pk_ev_txt
            if pk_blind
            else "Section berentropi tinggi atau penanda packer terdeteksi; biasanya dipakai untuk menyembunyikan payload asli."
        )
        add_node(
            GraphNode(
                id=pk_id,
                label=pk_lbl[:32],
                subtitle=sec_txt[:46],
                node_type=NodeType.FILE_ARTIFACT,
                trust_zone=TrustZone.WORKLOAD,
                stage=KillChainStage.POST_EXPLOIT,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.94 if pk_blind else 0.90,
                badges=pk_badges[:3],
                ttp=TTPMapping(mitre=["T1027.002", "T1036.005"] if (packer_report or {}).get("masquerade_hint") else ["T1027.002"]),
                evidence=[EvidenceRef(source=filename, sha256=sha256, snippet=pk_ev_txt[:360])],
                ai_rationale=pk_rat,
                metadata={"re_filter": "decode", "is_packed_node": True, "risk_tier": "high" if pk_blind else "medium"},
            )
        )
        add_edge(entry_id, pk_id, "PACKED_BY" if pk_prot else "UNPACKS", (pk_prot or sec_txt)[:28])
        decode_anchors = [pk_id]
        step_idx += 1

    for i, layer in enumerate(decoded_layers[:4], start=1):
        did = f"art:decode:{i}"
        add_node(
            GraphNode(
                id=did,
                label=layer.layer[:30],
                subtitle=(layer.source_ref or layer.encoding or "deobfuscated")[:44],
                node_type=NodeType.PROCESS,
                trust_zone=TrustZone.WORKLOAD,
                stage=KillChainStage.POST_EXPLOIT,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.92,
                badges=["DECODED", "T1027"],
                ttp=TTPMapping(mitre=["T1027"]),
                evidence=[EvidenceRef(source=f"{filename} ({layer.source_ref or 'layer'})", sha256=sha256, snippet=layer.output[:260], raw_line=layer.output)],
                ai_rationale=f"Layer obfuscation '{layer.layer}' berhasil dibuka secara statis tanpa eksekusi.",
                metadata={"re_filter": "decode", "is_packed_node": True, "risk_tier": "high"},
            )
        )
        parent = decode_anchors[-1] if (layer.nested_depth > 1 and len(decode_anchors) > 0) else entry_id
        add_edge(parent, did, "DECODES", layer.source_ref or "static")
        decode_anchors.append(did)
        step_idx += 1

    for i, xhit in enumerate(xor_hits[:3], start=1):
        xid = f"art:xor:{i}"
        add_node(
            GraphNode(
                id=xid,
                label=f"XOR Decode ({xhit.get('xor_key', '')})",
                subtitle=xhit.get("recovered", "")[:42],
                node_type=NodeType.PROCESS,
                trust_zone=TrustZone.WORKLOAD,
                stage=KillChainStage.POST_EXPLOIT,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.93,
                badges=["XOR", "T1140"],
                ttp=TTPMapping(mitre=["T1140"]),
                evidence=[EvidenceRef(source=f"{filename}@{xhit.get('offset', '0x0')}", sha256=sha256, snippet=xhit.get("recovered", ""))],
                ai_rationale=f"String terenkripsi XOR 1-byte ({xhit.get('xor_key')}) ditemukan dan berhasil didekripsi secara statis.",
                metadata={"re_filter": "decode", "is_packed_node": True, "risk_tier": "high"},
            )
        )
        add_edge(decode_anchors[-1], xid, "XOR_KEY", xhit.get("offset", ""))
        decode_anchors.append(xid)
        step_idx += 1

    for i, carve in enumerate(embedded_carves[:3], start=1):
        cid = f"art:carve:{i}"
        add_node(
            GraphNode(
                id=cid,
                label=f"Embedded {carve.magic_type[:20]}",
                subtitle=f"Offset {carve.offset_hex}",
                node_type=NodeType.CONTAINER,
                trust_zone=TrustZone.WORKLOAD,
                stage=KillChainStage.POST_EXPLOIT,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.80,
                badges=["CARVED", carve.offset_hex],
                ttp=TTPMapping(),
                evidence=[EvidenceRef(source=f"{filename}@{carve.offset_hex}", sha256=sha256, snippet=f"{carve.description}: {carve.sample_ascii}")],
                ai_rationale=f"Terdapat signature {carve.magic_type} tersemat di dalam file pada offset {carve.offset_hex}.",
                metadata={"re_filter": "libs", "is_packed_node": True, "risk_tier": "medium"},
            )
        )
        add_edge(decode_anchors[0], cid, "CONTAINS", carve.offset_hex)
        step_idx += 1

    # 2b. Libraries & DLLs Node
    lib_names = list(dict.fromkeys([str(getattr(imp, "library", "")) for imp in (imports or []) if getattr(imp, "library", "") and getattr(imp, "library", "") != "CLR/.NET"]))[:16]
    if lib_names:
        lib_id = "art:libs"
        add_node(
            GraphNode(
                id=lib_id,
                label=f"Libs & DLLs ({len(lib_names)})",
                subtitle=", ".join(lib_names[:3])[:46],
                node_type=NodeType.CONTAINER,
                trust_zone=TrustZone.WORKLOAD,
                stage=KillChainStage.POST_EXPLOIT,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.50,
                badges=["IMPORTS", f"{len(lib_names)} LIBS"],
                ttp=TTPMapping(),
                evidence=[
                    EvidenceRef(
                        source=f"{filename} (imports/BSJB)",
                        sha256=sha256,
                        snippet=", ".join(lib_names),
                    )
                ],
                ai_rationale=f"Artefak memanggil/mereferensikan library: {', '.join(lib_names[:12])}.",
                metadata={"re_filter": "libs", "risk_tier": "low"},
            )
        )
        add_edge(entry_id, lib_id, "IMPORTS_LIBS", f"{len(lib_names)} libs")
        step_idx += 1

    # 3. Core Functions / Call Graph (ONLY real functions with call relationships or real binary offsets; NO fake #Strings INVOKES!)
    logic_anchors: List[str] = []
    fn_id_by_name: Dict[str, str] = {}
    real_call_funcs = [
        f
        for f in functions
        if not getattr(f, "symbol_only", False)
        and f.name != "<module>"
        and not f.name.lower().startswith(("section.", "loc.", "reloc.", "sym.imp.", "dbg."))
        and (f.calls or (f.offset and f.offset not in ("0x0", "") and ecosystem != "dotnet"))
    ]
    if functions and functions[0].name == "<module>" and functions[0].calls:
        real_call_funcs = [functions[0]] + real_call_funcs[:5]
    selected_funcs = real_call_funcs[:6]

    for f in selected_funcs:
        fid = f"art:fn:{_safe_ident(f.name)}"
        fn_id_by_name[f.name] = fid
        lbl = f.display_name or f.name
        off_part = f"offset {f.offset}" if f.offset else ""
        call_part = f"calls:{len(f.calls)}" if f.calls else ""
        sub = " · ".join(p for p in (off_part, call_part) if p)[:46]
        snippet_txt = (f.disasm_preview or (f"Calls: {', '.join(f.calls[:8])}" if f.calls else "") or f"Function {f.name} @ {f.offset}")[:280]
        add_node(
            GraphNode(
                id=fid,
                label=lbl[:30],
                subtitle=sub,
                node_type=NodeType.PROCESS,
                trust_zone=TrustZone.PRIVILEGE,
                stage=KillChainStage.PRIVILEGE_ESCALATION,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.72,
                badges=["FUNC", f"cc:{f.cc}" if f.cc else (f.offset or "ast")],
                ttp=TTPMapping(),
                evidence=[
                    EvidenceRef(
                        source=f"{filename} ({f.offset or 'fn'})",
                        line_start=f.source_line,
                        sha256=sha256,
                        snippet=snippet_txt,
                        raw_line=f.disasm_preview or "",
                    )
                ],
                ai_rationale=f"Fungsi statis {lbl} teridentifikasi pada {f.offset or 'source'}.",
                metadata={"re_filter": "functions", "risk_tier": "low"},
            )
        )
        logic_anchors.append(fid)
        step_idx += 1

    # Only add real CALLS edges from actual callrefs/AST/Ghidra!
    for f in selected_funcs:
        src_fid = fn_id_by_name.get(f.name)
        if not src_fid:
            continue
        for callee in f.calls:
            dst_fid = fn_id_by_name.get(callee)
            if dst_fid and dst_fid != src_fid:
                add_edge(src_fid, dst_fid, "CALLS", f.offset or f.name)
    # Link unreferenced root functions directly from entry (never fake-chain siblings!)
    targeted_ids = {e.target for e in edges}
    for fid in logic_anchors:
        if fid not in targeted_ids:
            add_edge(decode_anchors[0], fid, "DEFINES", filename)

    cap_parent = logic_anchors[0] if logic_anchors else decode_anchors[-1]

    # 4. Capabilities grouped by intent
    exec_caps = [c for c in capabilities if c.category in ("execution", "injection")]
    if exec_caps or inline_syscalls:
        eid = "art:exec"
        mitres = sorted({c.mitre for c in exec_caps if c.mitre})
        has_inj = any(c.category == "injection" for c in exec_caps) or bool(inline_syscalls)
        lines_ev = [
            EvidenceRef(source=f"{filename} ({c.source_ref or 'cap'})", sha256=sha256, snippet=f"{c.indicator}: {c.capability}")
            for c in exec_caps[:4]
        ]
        if inline_syscalls:
            sc_txt = ", ".join(f"{s['name']} (x{s['count']})" for s in inline_syscalls[:5])
            lines_ev.append(EvidenceRef(source=f"{filename}:.text", sha256=sha256, snippet=f"Raw x86_64 syscalls: {sc_txt}"))
        primary_cap = exec_caps[0].capability if exec_caps else f"Inline syscalls ({len(inline_syscalls)})"
        add_node(
            GraphNode(
                id=eid,
                label="Injection / Syscalls" if has_inj else "Process Execution API",
                subtitle=primary_cap[:46],
                node_type=NodeType.PROCESS,
                trust_zone=TrustZone.PRIVILEGE,
                stage=KillChainStage.LATERAL_MOVEMENT,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.92 if has_inj else 0.62,
                is_choke_point=not bool(logic_anchors) and has_inj,
                badges=[f"{len(exec_caps)} API", *mitres[:2]],
                ttp=TTPMapping(mitre=mitres),
                evidence=lines_ev,
                ai_rationale=f"Kapabilitas eksekusi terdeteksi: {', '.join(c.indicator for c in exec_caps[:5]) or 'inline syscalls'}.",
                metadata={"re_filter": "functions", "risk_tier": "high" if has_inj else "medium"},
            )
        )
        add_edge(cap_parent, eid, "EXEC_API", filename)
        cap_parent = eid
        step_idx += 1

    persist_caps = [c for c in capabilities if c.category in ("persistence", "evasion")]
    if persist_caps:
        pid = "art:persist"
        mitres = sorted({c.mitre for c in persist_caps if c.mitre})
        add_node(
            GraphNode(
                id=pid,
                label="Persistence / Evasion",
                subtitle=persist_caps[0].capability[:46],
                node_type=NodeType.PERSISTENCE_UNIT,
                trust_zone=TrustZone.IMPACT,
                stage=KillChainStage.PERSISTENCE,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.88,
                badges=[f"{len(persist_caps)} IND", *mitres[:2]],
                ttp=TTPMapping(mitre=mitres),
                evidence=[
                    EvidenceRef(source=f"{filename} ({c.source_ref or 'cap'})", sha256=sha256, snippet=f"{c.indicator}: {c.capability}")
                    for c in persist_caps[:5]
                ],
                ai_rationale=f"Terdeteksi indikator bertahan/menghindar: {', '.join(c.capability for c in persist_caps[:3])}.",
                metadata={"re_filter": "files", "risk_tier": "high"},
            )
        )
        add_edge(cap_parent, pid, "PERSISTS_EVADES", filename)
        step_idx += 1

    # 5. Network Nodes GROUPED BY DOMAIN & COLORED BY RISK TIER (no duplicate truncated nodes!)
    eff_groups = domain_groups if domain_groups is not None else group_urls_by_domain([classify_url(u) for u in embedded_urls])
    for i, grp in enumerate(eff_groups[:6], start=1):
        nid = f"art:net:dom:{i}"
        dom = str(grp.get("domain") or "")
        cat = str(grp.get("category") or "external_api")
        tier = str(grp.get("risk_tier") or "medium")
        cnt = int(grp.get("count") or 1)
        urls_in_dom = list(grp.get("urls") or [])
        badge_cat = _cat_badge(cat)
        lbl = f"{_short_host_label(dom)}" + (f" ({cnt})" if cnt > 1 else "")
        rel = 0.94 if tier == "high" else (0.64 if tier == "medium" else 0.35)
        mitres = ["T1071.001"] if tier == "high" else (["T1105"] if cat == "download_cdn" else [])
        add_node(
            GraphNode(
                id=nid,
                label=lbl[:34],
                subtitle=str(grp.get("reason") or cat)[:46],
                node_type=NodeType.EXTERNAL_IP,
                trust_zone=TrustZone.IMPACT if tier == "high" else (TrustZone.WORKLOAD if tier == "low" else TrustZone.PRIVILEGE),
                stage=KillChainStage.EXFILTRATION,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=rel,
                is_crown_jewel=(tier == "high" and i == 1),
                badges=[badge_cat, f"{cnt} URL" if cnt > 1 else tier.upper()],
                ttp=TTPMapping(mitre=mitres),
                evidence=[
                    EvidenceRef(source=filename, sha256=sha256, snippet=u[:200])
                    for u in urls_in_dom[:5]
                ],
                ai_rationale=f"Domain {dom} ({cat}, tier={tier}): {grp.get('reason', '')}. Total {cnt} URL unik.",
                metadata={
                    "re_filter": "network",
                    "risk_tier": tier,
                    "ioc_category": cat,
                    "domain": dom,
                    "url_count": cnt,
                },
            )
        )
        edge_lbl = "C2_CALL" if tier == "high" else ("REF_URL" if tier == "low" else "HTTP_CALL")
        add_edge(cap_parent, nid, edge_lbl, dom[:24])
        step_idx += 1

    # Add non-noise public/private IPs separately
    for i, ip_val in enumerate(embedded_ips[:4], start=1):
        info = classify_ip_ioc(ip_val)
        if info.get("is_noise"):
            continue
        tier = str(info["risk_tier"])
        cat = str(info["category"])
        nid = f"art:net:ip:{i}"
        rel = 0.92 if tier == "high" else (0.60 if tier == "medium" else 0.30)
        add_node(
            GraphNode(
                id=nid,
                label=ip_val[:30],
                subtitle=str(info["reason"])[:44],
                node_type=NodeType.EXTERNAL_IP,
                trust_zone=TrustZone.IMPACT if tier == "high" else TrustZone.WORKLOAD,
                stage=KillChainStage.EXFILTRATION,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=rel,
                badges=[_cat_badge(cat), tier.upper()],
                ttp=TTPMapping(mitre=["T1071"] if tier == "high" else []),
                evidence=[EvidenceRef(source=filename, sha256=sha256, snippet=f"Extracted IP: {ip_val} ({info['reason']})")],
                ai_rationale=f"IP {ip_val} ({cat}): {info['reason']}.",
                metadata={"re_filter": "network", "risk_tier": tier, "ioc_category": cat},
            )
        )
        add_edge(cap_parent, nid, "CONTACTS" if tier != "low" else "LOCAL_IPC", ip_val[:22])
        step_idx += 1

    if suspicious_paths:
        fpath_id = "art:paths"
        add_node(
            GraphNode(
                id=fpath_id,
                label="Sensitive OS File Targets",
                subtitle=suspicious_paths[0][:44],
                node_type=NodeType.FILE_ARTIFACT,
                trust_zone=TrustZone.IMPACT,
                stage=KillChainStage.EXFILTRATION,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.84,
                badges=[f"{len(suspicious_paths)} PATHS", "T1005"],
                ttp=TTPMapping(mitre=["T1005"]),
                evidence=[EvidenceRef(source=filename, sha256=sha256, snippet="; ".join(suspicious_paths[:6]))],
                ai_rationale=f"Referensi path sensitif OS/persistence ditemukan: {', '.join(suspicious_paths[:4])}.",
                metadata={"re_filter": "files", "risk_tier": "high"},
            )
        )
        add_edge(cap_parent, fpath_id, "ACCESSES_FILE", filename)

    if network_blind_spot and network_blind_spot.get("active"):
        bs_id = "art:net:blindspot"
        is_enc_pk = network_blind_spot.get("blind_spot_type") == "encrypted_packer"
        bs_prot = str(network_blind_spot.get("protector") or "Packer")
        bs_lbl = f"Blind Spot: {bs_prot}" if is_enc_pk else "Obfuscated C2 / Blind Spot"
        bs_sub = (
            "Static C2/kill-switch blocked until unpacked"
            if is_enc_pk
            else f"{network_blind_spot.get('network_api_count', 0)} net APIs · {network_blind_spot.get('encoded_strings_count', 0)} enc strs"
        )
        add_node(
            GraphNode(
                id=bs_id,
                label=bs_lbl[:34],
                subtitle=bs_sub[:46],
                node_type=NodeType.EXTERNAL_IP,
                trust_zone=TrustZone.PRIVILEGE,
                stage=KillChainStage.EXFILTRATION,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.88 if is_enc_pk else 0.86,
                badges=["BLIND_SPOT", "ENCRYPTED" if is_enc_pk else "OBF_STR"],
                ttp=TTPMapping(mitre=["T1027.002"] if is_enc_pk else ["T1027"]),
                evidence=[
                    EvidenceRef(
                        source=filename,
                        sha256=sha256,
                        snippet=str(network_blind_spot.get("reason") or ""),
                    )
                ],
                ai_rationale=f"{network_blind_spot.get('reason', '')} {network_blind_spot.get('recommendation', '')}".strip(),
                metadata={"re_filter": "network", "risk_tier": "high" if is_enc_pk else "medium"},
            )
        )
        add_edge(cap_parent, bs_id, "DYNAMIC_REQ" if is_enc_pk else "HIDDEN_NET", "blind_spot")

    if kill_switch_report and kill_switch_report.get("detected"):
        ks_findings = kill_switch_report.get("findings") or []
        ks_id = "art:killswitch"
        first_ind = str(ks_findings[0].get("indicator") or "") if ks_findings else "guard"
        mitres = sorted({str(f.get("mitre") or "") for f in ks_findings if f.get("mitre")})
        add_node(
            GraphNode(
                id=ks_id,
                label="Kill-Switch / Guard",
                subtitle=f"{len(ks_findings)} guard(s): {first_ind}"[:46],
                node_type=NodeType.PERSISTENCE_UNIT,
                trust_zone=TrustZone.PRIVILEGE,
                stage=KillChainStage.PERSISTENCE,
                host=filename,
                timestamp=_step_ts(step_idx),
                relevance=0.93,
                badges=["KILL_SWITCH", f"{len(ks_findings)} GRD"],
                ttp=TTPMapping(mitre=mitres),
                evidence=[
                    EvidenceRef(
                        source=f"{filename} ({f.get('kind', 'guard')})",
                        sha256=sha256,
                        snippet=f"[{f.get('confidence', 'med').upper()}] {f.get('indicator', '')}: {f.get('summary', '')}",
                    )
                    for f in ks_findings[:6]
                ],
                ai_rationale=str(ks_findings[0].get("summary") or "Potensi mekanisme kill-switch / execution guard terdeteksi."),
                metadata={"re_filter": "high", "risk_tier": "high"},
            )
        )
        add_edge(entry_id, ks_id, "GUARD_CHECK", "kill_switch")

    node_list = list(nodes.values())
    timeline = [
        TimelineEvent(
            timestamp=n.timestamp or "00:00:00",
            node_id=n.id,
            stage=n.stage,
            title=n.label,
            host=filename,
        )
        for n in node_list
    ]

    return ForensicGraph(
        case_id=case_id,
        title=f"Artifact Flow: {filename}",
        target_hosts=[filename],
        collection_mode="static-artifact-analysis",
        bytes_dropped_on_target=0,
        created_at=created_at,
        noise_count=0,
        noise_threshold=0.0,
        ai_engine="heuristic",
        narrative=what_is_it,
        is_demo=False,
        choke_points=[n.id for n in node_list if n.is_choke_point][:3],
        blast_radius_node_ids=[n.id for n in node_list if n.is_crown_jewel or n.metadata.get("risk_tier") == "high"],
        nodes=node_list,
        edges=edges,
        timeline=timeline,
        artifacts_manifest={f"{filename}:raw": sha256},
    )
