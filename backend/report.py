"""NIST SP 800-86 / ISO 27037 / CISO-grade DFIR report generator (Markdown, Editorial HTML A4, and PDF)."""

from __future__ import annotations

import base64
import hashlib
import html
import io
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.engine.models import ComplianceSummary, ForensicGraph, KillChainStage, NodeType


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

_BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

DEFAULT_REPORT_SECTIONS: Tuple[str, ...] = (
    "executive",
    "methodology",
    "timeline",
    "findings",
    "iocs",
    "compliance",
    "custody",
)


@dataclass
class ReportOptions:
    """Configuration options for CISO, GRC, and DFIR incident reporting."""

    tlp: str = "TLP:CLEAR"
    lead_analyst: str = "Senior DFIR Analyst"
    ciso_reviewer: str = "CISO / Security Governance"
    organization_scope: str = ""
    detected_at: str = ""
    bi_notice_ref: str = ""
    ojk_notice_ref: str = ""
    service_criticality: str = "Tier-1 Critical (Core & Payment)"
    downtime_minutes: str = "0m (Under Assessment)"
    data_exposure: str = "Under Assessment (UU PDP Review)"
    custom_exec_summary: str = ""
    include_sections: Set[str] = field(default_factory=lambda: set(DEFAULT_REPORT_SECTIONS))

    def normalized(self) -> "ReportOptions":
        tlp_clean = self.tlp.strip().upper()
        if tlp_clean not in ("TLP:RED", "TLP:AMBER", "TLP:GREEN", "TLP:CLEAR"):
            tlp_clean = "TLP:CLEAR"
        valid = {s.strip().lower() for s in self.include_sections if s.strip()} & set(DEFAULT_REPORT_SECTIONS)
        if not valid:
            valid = set(DEFAULT_REPORT_SECTIONS)
        return ReportOptions(
            tlp=tlp_clean,
            lead_analyst=(self.lead_analyst or "Senior DFIR Analyst").strip()[:80],
            ciso_reviewer=(self.ciso_reviewer or "CISO / Security Governance").strip()[:80],
            organization_scope=(self.organization_scope or "").strip()[:120],
            detected_at=(self.detected_at or "").strip()[:64],
            bi_notice_ref=(self.bi_notice_ref or "").strip()[:80],
            ojk_notice_ref=(self.ojk_notice_ref or "").strip()[:80],
            service_criticality=(self.service_criticality or "Tier-1 Critical (Core & Payment)").strip()[:80],
            downtime_minutes=(self.downtime_minutes or "0m (Under Assessment)").strip()[:64],
            data_exposure=(self.data_exposure or "Under Assessment (UU PDP Review)").strip()[:80],
            custom_exec_summary=(self.custom_exec_summary or "").strip()[:900],
            include_sections=valid,
        )


def _md_cell(value: str) -> str:
    """Neutralize table pipes, newlines, and inline backticks from untrusted log strings."""
    return (
        (value or "")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("|", "\\|")
        .replace("`", "'")
    )


def _h(value: str) -> str:
    """Escape untrusted text safely for HTML/WeasyPrint rendering."""
    return html.escape(str(value or ""), quote=True)


def _extract_base64_previews(text: str) -> List[str]:
    """Safely decode printable ASCII Base64 fragments from evidence snippets without execution."""
    decoded_items: List[str] = []
    for tok in _BASE64_TOKEN_RE.findall(text or "")[:3]:
        try:
            raw = base64.b64decode(tok, validate=True)
            txt = raw.decode("utf-8", errors="strict").strip()
            if len(txt) >= 6 and all(32 <= ord(ch) <= 126 or ch in "\r\n\t" for ch in txt):
                decoded_items.append(txt[:200])
        except Exception:
            continue
    return decoded_items


def _is_public_ip(val: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address((val or "").strip())
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast:
            return False
        return not any(ip_obj in net for net in _RFC1918_NETS)
    except ValueError:
        return False


def _parse_iso_dt(ts: str) -> Optional[datetime]:
    try:
        return datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _group_stage_dossiers(signal_nodes: List[Any]) -> List[Dict[str, Any]]:
    """Aggregate raw graph nodes by kill-chain stage with deduplicated evidence, inferences, and TTPs."""
    stage_order = [
        "Initial Access",
        "Post-Exploit",
        "Privilege Escalation",
        "Lateral Movement",
        "Exfiltration",
        "Persistence",
        "Covering Tracks",
    ]
    by_stage: Dict[str, List[Any]] = {}
    for n in signal_nodes:
        by_stage.setdefault(n.stage.value, []).append(n)

    dossiers: List[Dict[str, Any]] = []
    ordered_keys = [s for s in stage_order if s in by_stage] + [s for s in by_stage if s not in stage_order]
    for idx, stg in enumerate(ordered_keys, start=1):
        group = by_stage[stg]
        entities: List[str] = []
        mitre: List[str] = []
        owasp: List[str] = []
        nist: List[str] = []
        inferences: List[str] = []
        analyst_notes: List[str] = []
        remediations: List[str] = []
        observations: List[Dict[str, str]] = []
        decoded_payloads: List[str] = []
        seen_obs: Set[str] = set()
        seen_dec: Set[str] = set()

        seen_sentences: Set[str] = set()

        epistemic_statuses = sorted({getattr(n, "epistemic_status", "observed") or "observed" for n in group})
        for n in group:
            if n.label not in entities:
                entities.append(n.label)
            for tag in n.ttp.mitre:
                if tag not in mitre:
                    mitre.append(tag)
            for tag in n.ttp.owasp:
                if tag not in owasp:
                    owasp.append(tag)
            for tag in n.ttp.nist:
                if tag not in nist:
                    nist.append(tag)
            if n.ai_rationale:
                for sent in re.split(r"(?<=[.!?])\s+", n.ai_rationale.strip()):
                    s_clean = sent.strip()
                    s_key = s_clean.lower()
                    if s_clean and s_key not in seen_sentences:
                        seen_sentences.add(s_key)
                        inferences.append(s_clean)
            if n.triage_note:
                note_entry = f"{n.label} [{n.triage_status.value}]: {n.triage_note}"
                if note_entry not in analyst_notes:
                    analyst_notes.append(note_entry)
            if n.remediation and n.remediation not in remediations:
                remediations.append(n.remediation)
            for ev in n.evidence:
                snip = (ev.raw_line or ev.snippet or "").strip()
                obs_key = f"{ev.source}|{ev.line_start}|{snip[:120]}"
                if obs_key not in seen_obs and snip:
                    seen_obs.add(obs_key)
                    loc = f"{ev.source}:{ev.line_start}" if ev.line_start else ev.source
                    observations.append({
                        "entity": n.label,
                        "loc": loc,
                        "sha256": ev.sha256[:12] if ev.sha256 else "unhashed",
                        "snippet": snip,
                    })
                    for dec in _extract_base64_previews(snip):
                        if dec not in seen_dec:
                            seen_dec.add(dec)
                            decoded_payloads.append(dec)

        dossiers.append({
            "index": idx,
            "stage": stg,
            "entities": entities,
            "epistemic_statuses": epistemic_statuses,
            "max_rel": round(max(n.relevance for n in group) * 100),
            "mitre": mitre,
            "owasp": owasp,
            "nist": nist,
            "inferences": inferences,
            "analyst_notes": analyst_notes,
            "observations": observations,
            "decoded_payloads": decoded_payloads,
            "remediations": remediations,
        })
    return dossiers


def _compute_report_context(graph: ForensicGraph, compliance: ComplianceSummary, opts: ReportOptions) -> Dict[str, Any]:
    """Compute formal DFIR case metadata, evidence items, IOCs, and SHA-256 report seal."""
    o = opts.normalized()
    signal_nodes = [n for n in graph.nodes if not n.is_noise]
    has_root = any(n.is_crown_jewel for n in signal_nodes)
    has_exfil = any(n.stage == KillChainStage.EXFILTRATION and n.outcome != "blocked" for n in signal_nodes)
    has_privesc = any(n.stage == KillChainStage.PRIVILEGE_ESCALATION for n in signal_nodes)
    has_persist = any(n.stage == KillChainStage.PERSISTENCE for n in signal_nodes)

    if has_root or has_exfil:
        severity = "CRITICAL"
    elif has_privesc or has_persist:
        severity = "HIGH"
    elif signal_nodes:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    parsed_dts = [dt for ev in graph.timeline if ev.timestamp and (dt := _parse_iso_dt(ev.timestamp)) is not None]
    if len(parsed_dts) >= 2:
        first_dt = min(parsed_dts)
        last_dt = max(parsed_dts)
        delta_sec = int(max(0.0, (last_dt - first_dt).total_seconds()))
        mins, secs = divmod(delta_sec, 60)
        hours, mins = divmod(mins, 60)
        dwell_time = f"{hours}h {mins:02d}m {secs:02d}s" if hours else f"{mins}m {secs:02d}s"
        incident_window = f"{first_dt.strftime('%Y-%m-%dT%H:%M:%SZ')} to {last_dt.strftime('%H:%M:%SZ')}"
    else:
        dwell_time = "Single Window"
        incident_window = graph.created_at

    seen_stages: List[str] = []
    for ev in graph.timeline:
        if ev.stage.value not in seen_stages:
            seen_stages.append(ev.stage.value)

    inbound_ips: List[Tuple[str, str, str]] = []
    exfil_ips: List[Tuple[str, str, str]] = []
    blocked_egress_ips: List[Tuple[str, str, str]] = []
    persistence_files: List[Tuple[str, str, str]] = []
    staged_files: List[Tuple[str, str, str]] = []
    compromised_accounts: List[Tuple[str, str, str]] = []
    seen_ioc: Set[str] = set()
    ip_roles: Dict[str, Dict[str, str]] = {}

    for n in signal_nodes:
        ev0 = n.evidence[0] if n.evidence else None
        ref = f"{ev0.source}:{ev0.line_start}" if ev0 and ev0.line_start else (ev0.source if ev0 else n.host)
        if n.node_type == NodeType.EXTERNAL_IP and _is_public_ip(n.label):
            ip_val = n.label.strip()
            if n.stage == KillChainStage.EXFILTRATION and n.outcome != "blocked":
                ip_roles[ip_val] = {"kind": "exfil", "ref": ref, "cmd": f"nft add rule inet filter output ip daddr {ip_val} drop"}
            elif n.outcome == "blocked" or "FW_BLOCKED_EGRESS" in (n.badges or []):
                if ip_val not in ip_roles:
                    ip_roles[ip_val] = {"kind": "blocked_egress", "ref": ref, "cmd": f"Verify host egress block maintained for {ip_val}"}
            elif n.stage != KillChainStage.LATERAL_MOVEMENT:
                existing_role = ip_roles.get(ip_val)
                if not existing_role or existing_role["kind"] not in ("exfil", "inbound"):
                    ip_roles[ip_val] = {"kind": "inbound", "ref": ref, "cmd": f"nft add rule inet filter input ip saddr {ip_val} drop"}
        elif n.node_type == NodeType.PERSISTENCE_UNIT:
            path_val = n.subtitle if n.subtitle.startswith("/") else n.label
            key = f"file:{path_val}"
            if key not in seen_ioc:
                seen_ioc.add(key)
                persistence_files.append((path_val, n.stage.value, n.remediation or "Quarantine and remove persistence unit"))
        elif n.node_type == NodeType.FILE_ARTIFACT:
            path_val = n.subtitle if n.subtitle.startswith("/") else n.label
            key = f"file:{path_val}"
            if key not in seen_ioc:
                seen_ioc.add(key)
                staged_files.append((path_val, n.stage.value, n.remediation or "Quarantine and inspect staged artifact"))
        elif n.node_type == NodeType.USER_ACCOUNT:
            key = f"acct:{n.label}"
            if key not in seen_ioc:
                seen_ioc.add(key)
                compromised_accounts.append((n.label, n.subtitle or n.host, n.remediation or "Rotate credentials & audit sudoers"))

    for ip_val, meta in ip_roles.items():
        if meta["kind"] == "exfil":
            exfil_ips.append((ip_val, meta["ref"], meta["cmd"]))
        elif meta["kind"] == "blocked_egress":
            blocked_egress_ips.append((ip_val, meta["ref"], meta["cmd"]))
        else:
            inbound_ips.append((ip_val, meta["ref"], meta["cmd"]))
    persistence_paths = persistence_files + staged_files

    node_by_id = {n.id: n for n in signal_nodes}
    contained_count = sum(1 for n in signal_nodes if n.triage_status.value == "contained")
    confirmed_count = sum(1 for n in signal_nodes if n.triage_status.value == "confirmed")
    reviewed_count = sum(1 for n in signal_nodes if n.triage_status.value != "unreviewed")
    report_type = "Final (Post-Containment)" if (contained_count > 0 and compliance.gaps_remaining == 0) else (
        "Supplemental Examination" if reviewed_count > 0 else "Initial"
    )

    target_write_label = (
        f"{graph.bytes_dropped_on_target}B target write (SSH zero-drop)"
        if graph.bytes_dropped_on_target is not None
        else "Off-target uploaded log stream (target disk not directly probed)"
    )
    method_short = (
        f"{graph.collection_mode} ({graph.bytes_dropped_on_target}B SSH)"
        if graph.bytes_dropped_on_target is not None
        else f"{graph.collection_mode} (off-target upload)"
    )
    evidence_items: List[Dict[str, str]] = []
    for idx, (stream_name, digest) in enumerate(graph.artifacts_manifest.items(), start=1):
        evidence_items.append({
            "item": f"Item #{idx}",
            "stream": stream_name,
            "sha256": digest,
            "method": f"{graph.collection_mode} ({target_write_label})",
            "method_short": method_short,
        })
    if not evidence_items:
        seen_src: Set[str] = set()
        for n in signal_nodes:
            for ev in n.evidence:
                if ev.source and ev.source not in seen_src:
                    seen_src.add(ev.source)
                    evidence_items.append({
                        "item": f"Item #{len(evidence_items) + 1}",
                        "stream": ev.source,
                        "sha256": ev.sha256 or "unhashed-stream",
                        "method": f"{graph.collection_mode} ({target_write_label})",
                        "method_short": method_short,
                    })

    software_utilized: List[Dict[str, str]] = [
        {
            "item": "Tool #1",
            "name": "Witcher Zero-Drop Collector",
            "version": "v2.4.0 (POSIX / AsyncSSH)",
            "role": f"Log & telemetry ingestion ({target_write_label})",
        },
        {
            "item": "Tool #2",
            "name": "Witcher Anchor-and-Pivot Correlator",
            "version": "v2.4.0 (DAG Engine)",
            "role": f"Multi-stage kill-chain correlation ({len(signal_nodes)} signals, {graph.noise_count} noise suppressed)",
        },
        {
            "item": "Tool #3",
            "name": f"Relevance Scoring ({graph.ai_engine})",
            "version": "Deterministic Grounding Gate",
            "role": f"Threshold cutoff {graph.noise_threshold:.2f} separating observations from analytical synthesis",
        },
        {
            "item": "Tool #4",
            "name": "Compliance & CoC Evaluator",
            "version": "GRC Posture Engine v2.4",
            "role": "Host technical posture & regulatory SLA tracking (NIST, PCI-DSS, OJK, BI)",
        },
    ]

    # Regulatory SLA & Business / Data Impact Metadata
    detected_ts = o.detected_at or f"{graph.created_at} (Ingestion T0)"
    bi_notice_display = o.bi_notice_ref or "Pending (<=1h SLA per PBI No. 2/2024)"
    ojk_notice_display = o.ojk_notice_ref or "Pending (<=24h Initial / <=5 Business Days per POJK 11 & SEOJK 29)"
    blob_all = " ".join(f"{n.label} {n.subtitle} {n.ai_rationale}" for n in signal_nodes).lower()
    if "os command injection" in blob_all or "932100" in blob_all:
        root_cause_summary = "OS Command Injection detection-only WAF policy (CRS 932) paired with service-worker command execution and payload download."
    elif "into outfile" in blob_all or "union select" in blob_all:
        root_cause_summary = "SQL injection (INTO OUTFILE / UNION SELECT) combined with permissive web/privilege boundary."
    elif has_root:
        root_cause_summary = "Unauthorized initial access / execution escalating through host privilege transition to UID=0."
    else:
        root_cause_summary = "Unauthorized web/process execution and staged payload fetch inside observed telemetry window." if signal_nodes else "Routine telemetry review"

    # ISO/IEC 27037 Chronological Chain of Custody Transfer Log
    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    acq_ts = graph.created_at or generated_utc
    coc_events: List[Dict[str, str]] = []
    for evi in evidence_items:
        coc_events.append({
            "step": f"CoC-{len(coc_events) + 1:02d}",
            "utc": acq_ts,
            "item": evi["item"],
            "action": "Collection & SHA-256 Hash Computation" if graph.bytes_dropped_on_target is None else "Zero-Drop Acquisition & SHA-256 Hash",
            "src": evi["stream"],
            "dst": f"Witcher Vault ({o.lead_analyst})",
            "custody": f"{evi['stream']} -> Witcher Vault ({o.lead_analyst})",
            "digest": evi["sha256"],
        })
    coc_events.append({
        "step": f"CoC-{len(coc_events) + 1:02d}",
        "utc": generated_utc,
        "item": "All Items",
        "action": "Draft Examination Export (Unsigned Pending Attestation)",
        "src": o.lead_analyst,
        "dst": o.ciso_reviewer,
        "custody": f"{o.lead_analyst} -> {o.ciso_reviewer}",
        "digest": f"{len(evidence_items)} item(s) intact",
    })

    # Top priority containment actions
    priority_actions: List[Tuple[str, str]] = []
    if exfil_ips:
        ips_txt = ", ".join(x[0] for x in exfil_ips[:3])
        priority_actions.append((
            "Block Confirmed Egress Exfiltration Sink(s)",
            f"Block outbound egress to {ips_txt} and rotate credentials potentially exposed to staged archives.",
        ))
    if inbound_ips:
        in_txt = ", ".join(x[0] for x in inbound_ips[:3])
        priority_actions.append((
            "Enforce Perimeter / WAF Blocking on Threat Origins",
            f"Enforce blocking WAF enforcement on detected signatures and restrict ingress/egress for {in_txt}.",
        ))
    if persistence_files:
        paths_txt = ", ".join(p[0] for p in persistence_files[:3])
        priority_actions.append((
            "Eradicate Unauthorized Persistence Units",
            f"Quarantine and remove unauthorized persistence artifacts ({paths_txt}) and re-verify unit integrity.",
        ))
    if staged_files:
        st_txt = ", ".join(p[0] for p in staged_files[:3])
        priority_actions.append((
            "Quarantine Staged / Dropped Payload Files",
            f"Isolate and capture disk checksums for temporary/web artifacts ({st_txt}) before removal.",
        ))
    if has_privesc or compromised_accounts:
        priority_actions.append((
            "Close Privilege Escalation & Audit Sudoers",
            "Audit NOPASSWD sudoers rules, strip unauthorized SUID/POSIX capabilities (getcap), and rotate root keys.",
        ))
    if not priority_actions:
        priority_actions.append((
            "Maintain Continuous Monitoring",
            "Preserve evidence bundle SHA-256 manifest and review open compliance controls.",
        ))

    # Post-Incident CAPA (ISO/IEC 27043 & OJK 5-Working-Day Follow-Up)
    capa_rows: List[Dict[str, str]] = []
    for idx, (act_title, act_desc) in enumerate(priority_actions, start=1):
        capa_rows.append({
            "id": f"CAPA-{idx:02d}",
            "action": f"{act_title}: {act_desc}",
            "standard": "NIST SP 800-61 / OJK SEOJK-29",
            "owner": "SecOps & Infra Lead",
            "sla": "Immediate (0-24h)",
        })
    if not o.bi_notice_ref or not o.ojk_notice_ref:
        capa_rows.append({
            "id": f"CAPA-{len(capa_rows) + 1:02d}",
            "action": "Submit regulator cyber incident notice (BI <=1h, OJK <=24h) and file complete DFIR dossier within 5 business days.",
            "standard": "BI PBI No. 2/2024 & OJK POJK 11",
            "owner": "CISO & Senior GRC",
            "sla": "BI 1h / OJK 24h & 5d",
        })
    elif report_type != "Final (Post-Containment)":
        capa_rows.append({
            "id": f"CAPA-{len(capa_rows) + 1:02d}",
            "action": "Complete 5-working-day OJK full DFIR dossier submission & retain BI KKS incident archive.",
            "standard": "BI PBI No. 2/2024 & OJK SEOJK-29",
            "owner": "CISO & Senior GRC",
            "sla": "<=5 Business Days",
        })
    if "no customer data" not in o.data_exposure.lower():
        capa_rows.append({
            "id": f"CAPA-{len(capa_rows) + 1:02d}",
            "action": "Complete customer / PII scope classification and evaluate breach notification under UU PDP No. 27/2022 (<=3x24h).",
            "standard": "UU PDP Art. 46 / ISO 27043",
            "owner": "DPO & Legal GRC",
            "sla": "Within 72h (3x24h)",
        })

    bytes_note = (
        "Zero-drop SSH acquisition wrote 0 bytes to target disk."
        if graph.bytes_dropped_on_target == 0
        else "Analyzed from off-target uploaded log files (host disk writes not directly probed by Witcher)."
    )
    if o.custom_exec_summary:
        exec_summary = o.custom_exec_summary
    elif has_root or has_exfil:
        exec_summary = (
            f"Witcher Forensics identified a {severity} multi-stage security incident affecting "
            f"{', '.join(graph.target_hosts)}. Evidence indicates {'privilege escalation to root (UID 0)' if has_root else 'unauthorized host execution'}"
            f"{' paired with confirmed outbound data exfiltration' if has_exfil else ''}"
            f"{' and persistent backdoor installation' if has_persist else ''}. "
            f"{bytes_note}"
        )
    else:
        exec_summary = (
            f"Forensic investigation on {', '.join(graph.target_hosts)} recorded {len(signal_nodes)} correlated signal events "
            f"and suppressed {graph.noise_count} routine baseline lines using {graph.ai_engine}. {bytes_note}"
        )

    seal_basis = "|".join([
        graph.case_id,
        graph.created_at,
        o.tlp,
        o.lead_analyst,
        o.ciso_reviewer,
        o.organization_scope,
        o.detected_at,
        o.bi_notice_ref,
        o.ojk_notice_ref,
        o.service_criticality,
        o.downtime_minutes,
        o.data_exposure,
        o.custom_exec_summary,
        ",".join(sorted(o.include_sections)),
        str(len(signal_nodes)),
        str(compliance.overall_percent),
        *(f"{n.id}:{n.stage.value}:{n.epistemic_status}:{n.triage_status.value}" for n in signal_nodes),
        *(f"{e.source}->{e.target}:{e.label}" for e in graph.edges),
        *(f"{ev.timestamp}:{ev.node_id}:{ev.title}" for ev in graph.timeline),
        *(f"{c.control_id}:{c.status.value}:{c.verification_mode}" for c in compliance.controls),
        *(f"{k}:{v}" for k, v in sorted(graph.artifacts_manifest.items())),
        *(f"{sg.get('area', '')}:{sg.get('status', '')}" if isinstance(sg, dict) else str(sg) for sg in (graph.scope_gaps or [])),
    ])
    report_seal = hashlib.sha256(seal_basis.encode("utf-8")).hexdigest()

    return {
        "options": o,
        "signal_nodes": signal_nodes,
        "node_by_id": node_by_id,
        "stage_dossiers": _group_stage_dossiers(signal_nodes),
        "severity": severity,
        "has_root": has_root,
        "has_exfil": has_exfil,
        "has_persist": has_persist,
        "dwell_time": dwell_time,
        "incident_window": incident_window,
        "report_type": report_type,
        "seen_stages": seen_stages,
        "inbound_ips": inbound_ips,
        "exfil_ips": exfil_ips,
        "blocked_egress_ips": blocked_egress_ips,
        "persistence_paths": persistence_paths,
        "persistence_files": persistence_files,
        "staged_files": staged_files,
        "target_write_label": target_write_label,
        "compromised_accounts": compromised_accounts,
        "evidence_items": evidence_items,
        "software_utilized": software_utilized,
        "priority_actions": priority_actions,
        "detected_ts": detected_ts,
        "bi_notice_display": bi_notice_display,
        "ojk_notice_display": ojk_notice_display,
        "root_cause_summary": root_cause_summary,
        "coc_events": coc_events,
        "capa_rows": capa_rows,
        "contained_count": contained_count,
        "confirmed_count": confirmed_count,
        "exec_summary": exec_summary,
        "report_seal": report_seal,
        "generated_utc": generated_utc,
    }


def generate_markdown_report(
    graph: ForensicGraph,
    compliance: ComplianceSummary,
    options: Optional[ReportOptions] = None,
) -> str:
    """Render a NIST SP 800-86 / ISO 27037 / CISO-compliant Markdown DFIR report."""
    ctx = _compute_report_context(graph, compliance, options or ReportOptions())
    opts: ReportOptions = ctx["options"]
    inc = opts.include_sections
    scope_str = opts.organization_scope or ", ".join(graph.target_hosts)
    lines: List[str] = []

    if graph.is_demo:
        lines.append("> **[DEMO FIXTURE]** This report was generated from a seeded simulation case, not a live production breach.")
        lines.append("")

    comp_str = f"{compliance.overall_percent}%" if compliance.overall_percent is not None else "Not Assessed"
    b_dropped_md = f"{graph.bytes_dropped_on_target}B dropped" if graph.bytes_dropped_on_target is not None else "off-target upload"
    lines.extend([
        f"# Digital Evidence Forensic Report: {graph.case_id}",
        "",
        "## Case Information",
        "",
        "| Field | Value | Field | Value |",
        "| :--- | :--- | :--- | :--- |",
        f"| **Agency / Case #** | `{_md_cell(graph.case_id)}` | **Classification** | `{opts.tlp}` |",
        f"| **Type of Report** | {_md_cell(ctx['report_type'])} | **Severity** | `{ctx['severity']}` |",
        f"| **Date/Time Completed (UTC)** | `{ctx['generated_utc']}` | **Date/Time Incident Occurred** | `{_md_cell(ctx['incident_window'])}` |",
        f"| **Target Scope** | `{_md_cell(scope_str)}` | **Observed Event Span** | `{ctx['dwell_time']}` (actual attacker dwell time unconfirmed) |",
        f"| **Lead DFIR Examiner** | {_md_cell(opts.lead_analyst)} | **CISO Reviewer** | {_md_cell(opts.ciso_reviewer)} |",
        f"| **Collection Mode** | `{graph.collection_mode}` (`{b_dropped_md}`) | **Report Seal** | `sha256:{ctx['report_seal']}` |",
        *(["", f"- **Incident Story**: {graph.narrative}"] if graph.narrative else []),
        "",
    ])

    if "executive" in inc:
        lines.extend([
            "## 1. Executive Summary & Impact Assessment",
            "",
            ctx["exec_summary"],
            "",
            f"- **Attack Chain Progression**: {' -> '.join(ctx['seen_stages']) if ctx['seen_stages'] else 'N/A'}",
            f"- **Triage Containment Progress**: `{ctx['contained_count']}` contained, `{ctx['confirmed_count']}` confirmed across `{len(ctx['signal_nodes'])}` signal entities.",
            f"- **Technical & Governance Compliance Readiness**: **{comp_str}** ({compliance.assessed_count}/{compliance.applicable_count} controls assessed, {compliance.gaps_remaining} open/unassessed).",
            "",
            "### Governance, Regulatory SLA & Business Impact (BI / OJK / UU PDP)",
            "",
            "| Field | Value |",
            "| :--- | :--- |",
            f"| **Incident Detected (T0)** | `{_md_cell(ctx['detected_ts'])}` |",
            f"| **BI Initial Notification (PBI No. 2/2024, 1h SLA)** | {_md_cell(ctx['bi_notice_display'])} |",
            f"| **OJK Filing Status (POJK 11 / SEOJK 29, 24h & 5d SLA)** | {_md_cell(ctx['ojk_notice_display'])} |",
            f"| **Service Criticality Tier** | {_md_cell(opts.service_criticality)} |",
            f"| **Service Disruption / Downtime** | {_md_cell(opts.downtime_minutes)} |",
            f"| **Customer / PII Exposure (UU PDP)** | {_md_cell(opts.data_exposure)} |",
            f"| **Primary Root Cause Vector** | {_md_cell(ctx['root_cause_summary'])} |",
            "",
        ])

    if "methodology" in inc:
        lines.extend([
            "## 2. Evidence Submitted, Tool Validation & Limitations (NIST SP 800-86 / ISO 27037 & 27042)",
            "",
            "| Evidence Item | Telemetry Stream / Source | SHA-256 Digest | Acquisition Mode |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for evi in ctx["evidence_items"]:
            lines.append(f"| {evi['item']} | `{_md_cell(evi['stream'])}` | `{_md_cell(evi['sha256'])}` | {_md_cell(evi['method'])} |")
        lines.extend([
            "",
            "| Tool # | Software Utilized | Version & Validation | Forensic Function |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for sw in ctx["software_utilized"]:
            lines.append(f"| {sw['item']} | {_md_cell(sw['name'])} | `{_md_cell(sw['version'])}` | {_md_cell(sw['role'])} |")
        lines.extend([
            "",
            f"- **ISO/IEC 27042 Scope & Analytical Limitations**: Examination covers submitted host telemetry, web/auth logs, and persistence unit artifacts ({_md_cell(ctx['target_write_label'])}). Volatile kernel RAM dumps or rotated logs purged prior to collection are outside scope unless captured separately. Automated `{graph.ai_engine}` relevance scores indicate analytical synthesis requiring human confirmation (`triage_status`) for formal submission.",
            "",
        ])

    if "timeline" in inc:
        lines.extend([
            "## 3. Chronological Attack Timeline",
            "",
            "| UTC Timestamp | Stage | Entity | Host | Epistemic Basis |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        node_by_id = ctx["node_by_id"]
        for ev in graph.timeline:
            nd = node_by_id.get(ev.node_id)
            basis = f"Direct Observation ({nd.evidence[0].source})" if (nd and nd.evidence) else "Analytical Correlation"
            lines.append(
                f"| `{_md_cell(ev.timestamp)}` | {_md_cell(ev.stage.value)} | `{_md_cell(ev.title)}` | `{_md_cell(ev.host)}` | {_md_cell(basis)} |"
            )
        lines.append("")

    if "findings" in inc:
        lines.extend([
            "## 4. Forensic Examination & Technical Findings",
            "",
        ])
        for n in ctx["signal_nodes"]:
            mitre = ", ".join(n.ttp.mitre) or "-"
            owasp = ", ".join(n.ttp.owasp) or "-"
            nist = ", ".join(n.ttp.nist) or "-"
            verdict_tag = f" [Verdict: {n.triage_status.value}]" if n.triage_status.value != "unreviewed" else ""
            lines.append(f"### {_md_cell(n.label)} ({n.stage.value} - Relevance {round(n.relevance * 100)}% via `{_md_cell(n.scored_by)}`){verdict_tag}")
            lines.append(f"- **MITRE ATT&CK**: {mitre} | **OWASP**: {owasp} | **NIST**: {nist}")
            if n.triage_note:
                lines.append(f"- **Analyst Verdict Note**: {_md_cell(n.triage_note)}")
            if n.ai_rationale:
                lines.append(f"- **Analytical Inference**: {_md_cell(n.ai_rationale)}")
            if n.evidence:
                ev0 = n.evidence[0]
                loc = f"{ev0.source}:{ev0.line_start}" if ev0.line_start else ev0.source
                hash_tag = f", `sha256:{ev0.sha256[:8]}`" if ev0.sha256 else ""
                lines.append(f"- **Direct Observation (`{_md_cell(loc)}`{hash_tag})**: `{_md_cell(ev0.snippet)}`")
                for dec in _extract_base64_previews(ev0.snippet):
                    lines.append(f"- **Base64 Decoded Payload Preview**: `{_md_cell(dec)}`")
            if n.remediation:
                lines.append(f"- **Recommended Containment**: {n.remediation}")
            lines.append("")

    benign_nodes = [n for n in graph.nodes if n.triage_status.value == "benign_fp"]
    if benign_nodes:
        lines.extend(["## Marked Benign False Positives", ""])
        for bn in benign_nodes:
            note = f" - {_md_cell(bn.triage_note)}" if bn.triage_note else ""
            lines.append(f"- `{_md_cell(bn.label)}` ({_md_cell(bn.host)}){note}")
        lines.append("")

    if "iocs" in inc:
        lines.extend([
            "## 5. IOC Containment Appendix",
            "",
            "| Category | Indicator / Path | Evidence Source | Containment Action |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for ip_val, ref, cmd in ctx["inbound_ips"]:
            lines.append(f"| Inbound Attacker IP | `{_md_cell(ip_val)}` | `{_md_cell(ref)}` | `{_md_cell(cmd)}` |")
        for ip_val, ref, cmd in ctx["exfil_ips"]:
            lines.append(f"| Outbound Exfil Sink | `{_md_cell(ip_val)}` | `{_md_cell(ref)}` | `{_md_cell(cmd)}` |")
        for ip_val, ref, cmd in ctx["blocked_egress_ips"]:
            lines.append(f"| Blocked Outbound IP | `{_md_cell(ip_val)}` | `{_md_cell(ref)}` | `{_md_cell(cmd)}` |")
        for fpath, stg, rem in ctx["persistence_paths"]:
            lines.append(f"| File / Persistence ({_md_cell(stg)}) | `{_md_cell(fpath)}` | Host Artifact | {_md_cell(rem)} |")
        for acct, sub, rem in ctx["compromised_accounts"]:
            lines.append(f"| Compromised Account | `{_md_cell(acct)}` | `{_md_cell(sub)}` | {_md_cell(rem)} |")
        lines.append("")

    if "compliance" in inc:
        lines.extend([
            "## 6. Technical & Governance Compliance Posture Assessment",
            "",
            f"Overall Readiness: **{comp_str}** ({compliance.assessed_count}/{compliance.applicable_count} controls assessed, {compliance.gaps_remaining} open/unassessed). Host-level checks reflect observed telemetry only; unverified controls stay Not Assessed until live probe or attestation.",
            "",
            "| Control | Standard | Status | Verification Mode | Timestamp | Note |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for c in compliance.controls:
            lines.append(
                f"| `{_md_cell(c.control_id)}` | {_md_cell(c.standard)} | **{c.status.value}** | `{_md_cell(c.verification_mode)}` | `{_md_cell(c.verified_at or '-')}` | {_md_cell(c.analyst_note or c.detail)} |"
            )
        lines.extend([
            "",
            "### Post-Incident CAPA (Corrective & Preventive Action Plan - ISO 27043 / OJK 5-Day Follow-Up)",
            "",
            "| CAPA # | Corrective Action | Standard Ref | Owner / PIC | Target SLA |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for cr in ctx["capa_rows"]:
            lines.append(f"| `{cr['id']}` | {_md_cell(cr['action'])} | {_md_cell(cr['standard'])} | {_md_cell(cr['owner'])} | `{_md_cell(cr['sla'])}` |")
        lines.append("")

    if "custody" in inc:
        lines.extend([
            "## 7. Chronological Chain of Custody Log (ISO/IEC 27037) & Sign-Off",
            "",
            "| Event # | UTC Timestamp | Evidence Item | Action | From -> Custody | Integrity Digest |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for ce in ctx["coc_events"]:
            lines.append(
                f"| `{ce['step']}` | `{_md_cell(ce['utc'])}` | {_md_cell(ce['item'])} | {_md_cell(ce['action'])} | {_md_cell(ce['custody'])} | `{_md_cell(ce['digest'])}` |"
            )
        lines.extend([
            "",
            f"- **Lead DFIR Sign-Off**: {opts.lead_analyst} | Status: Unsigned Draft (Pending Examiner & CISO Attestation)",
            f"- **CISO Approval**: {opts.ciso_reviewer} | Full SHA-256 Report Seal: `sha256:{ctx['report_seal']}`",
        ])

    return "\n".join(lines) + "\n"


def _stage_dot_color(stage: str) -> str:
    return {
        "Initial Access": "#991B1B",
        "Post-Exploit": "#1D4ED8",
        "Privilege Escalation": "#B45309",
        "Lateral Movement": "#4338CA",
        "Exfiltration": "#BE123C",
        "Persistence": "#6D28D9",
        "Covering Tracks": "#A16207",
    }.get(stage, "#475569")


def _tlp_pill_css(tlp: str) -> str:
    if tlp == "TLP:RED":
        return "background:rgba(220,38,38,0.22);color:#FECACA;border:1px solid rgba(248,113,113,0.45);"
    if tlp == "TLP:GREEN":
        return "background:rgba(16,185,129,0.2);color:#A7F3D0;border:1px solid rgba(52,211,153,0.4);"
    return "background:rgba(245,158,11,0.2);color:#FDE68A;border:1px solid rgba(251,191,36,0.42);"


def _stage_header_gradient(stage: str) -> Tuple[str, str]:
    """Return subtle editorial header gradient and dot color for a Kill-Chain stage dossier."""
    return {
        "Initial Access": ("linear-gradient(90deg, rgba(153,27,27,0.08) 0%, #F8FAFC 65%, #FFFFFF 100%)", "#991B1B"),
        "Post-Exploit": ("linear-gradient(90deg, rgba(29,78,216,0.07) 0%, #F8FAFC 65%, #FFFFFF 100%)", "#1D4ED8"),
        "Privilege Escalation": ("linear-gradient(90deg, rgba(180,83,9,0.08) 0%, #F8FAFC 65%, #FFFFFF 100%)", "#B45309"),
        "Lateral Movement": ("linear-gradient(90deg, rgba(67,56,202,0.07) 0%, #F8FAFC 65%, #FFFFFF 100%)", "#4338CA"),
        "Exfiltration": ("linear-gradient(90deg, rgba(190,18,60,0.085) 0%, #F8FAFC 65%, #FFFFFF 100%)", "#BE123C"),
        "Persistence": ("linear-gradient(90deg, rgba(109,40,217,0.08) 0%, #F8FAFC 65%, #FFFFFF 100%)", "#6D28D9"),
        "Covering Tracks": ("linear-gradient(90deg, rgba(161,98,7,0.08) 0%, #F8FAFC 65%, #FFFFFF 100%)", "#A16207"),
    }.get(stage, ("linear-gradient(90deg, #F1F5F9 0%, #FFFFFF 100%)", "#475569"))


_SVG_PATHS: Dict[str, str] = {
    "lock": "<rect x='4' y='11' width='16' height='9' rx='2'/><path d='M8 11V7a4 4 0 0 1 8 0v4'/>",
    "seal": "<path d='M12 2l7 4v6c0 5-3.5 9-7 10-3.5-1-7-5-7-10V6l7-4z'/><path d='M9 12l2 2 4-4'/>",
    "arrow": "<path d='M5 12h14'/><path d='m13 6 6 6-6 6'/>",
    "hash": "<path d='M4 9h16M4 15h16M10 3L8 21M16 3l-2 18'/>",
    "database": "<ellipse cx='12' cy='5' rx='8' ry='3'/><path d='M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5'/><path d='M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3'/>",
    "cpu": "<rect x='6' y='6' width='12' height='12' rx='2'/><path d='M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4'/>",
    "clock": "<circle cx='12' cy='12' r='9'/><path d='M12 7v5l3 2'/>",
    "target": "<circle cx='12' cy='12' r='9'/><circle cx='12' cy='12' r='5'/><circle cx='12' cy='12' r='1.5'/>",
    "bolt": "<path d='M13 2L4 14h7l-1 8 10-12h-7l0-8z'/>",
    "alert": "<path d='M12 3L2 20h20L12 3z'/><path d='M12 10v4M12 17h.01'/>",
    "org": "<path d='M3 21h18'/><path d='M5 21V7l8-4v18'/><path d='M19 21V11l-6-4'/><path d='M9 9v.01M9 12v.01M9 15v.01'/>",
    "community": "<path d='M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2'/><circle cx='9' cy='7' r='4'/><path d='M22 21v-2a4 4 0 0 0-3-3.87'/><path d='M16 3.13a4 4 0 0 1 0 7.75'/>",
}


def _svg_icon(name: str, color: str = "currentColor", size: int = 12) -> str:
    """Return a crisp inline SVG vector icon with unified stroke styling."""
    path = _SVG_PATHS.get(name, _SVG_PATHS["seal"])
    return (
        f"<svg width='{size}' height='{size}' viewBox='0 0 24 24' fill='none' "
        f"stroke='{color}' stroke-width='2.1' stroke-linecap='round' stroke-linejoin='round' "
        f"style='flex-shrink:0;'>{path}</svg>"
    )


def generate_html_report(
    graph: ForensicGraph,
    compliance: ComplianceSummary,
    options: Optional[ReportOptions] = None,
) -> str:
    """Render a luxury Swiss-editorial light A4 HTML report with obsidian hero ribbon and deduplicated Stage Dossiers."""
    ctx = _compute_report_context(graph, compliance, options or ReportOptions())
    opts: ReportOptions = ctx["options"]
    inc = opts.include_sections
    scope_str = opts.organization_scope or ", ".join(graph.target_hosts)
    tlp_css = _tlp_pill_css(opts.tlp)

    parts: List[str] = [
        "<!DOCTYPE html>",
        "<html lang='en'><head><meta charset='utf-8'/>",
        f"<title>Witcher Forensics Report - {_h(graph.case_id)}</title>",
        """<style>
@page {
  size: A4;
  margin: 12mm 0 16mm 0;
  @bottom-left {
    content: "Witcher Forensics · Digital Evidence Forensic Report";
    font-family: 'DejaVu Sans', Arial, sans-serif;
    font-size: 7.5pt;
    color: #64748B;
    padding-left: 18mm;
  }
  @bottom-right {
    content: "Page " counter(page) " of " counter(pages);
    font-family: 'DejaVu Sans', Arial, sans-serif;
    font-size: 7.5pt;
    color: #475569;
    padding-right: 18mm;
  }
}
@page :first { margin-top: 0; }
* { box-sizing: border-box; }
body {
  font-family: Inter, -apple-system, BlinkMacSystemFont, 'DejaVu Sans', sans-serif;
  color: #1E293B;
  background: #FFFFFF;
  margin: 0;
  padding: 0;
  font-size: 9.8pt;
  line-height: 1.58;
}
.mono { font-family: 'JetBrains Mono', 'DejaVu Sans Mono', monospace; }
.nowrap { white-space: nowrap; }

/* Luxury Obsidian-to-Midnight Gradient Hero Banner (zero border-top slop) */
.hero-masthead {
  background: linear-gradient(135deg, #0A0F1A 0%, #131D33 58%, #1E293B 100%);
  color: #F8FAFC;
  padding: 28px 34px 24px 34px;
  position: relative;
}
.hero-shimmer {
  height: 3px;
  background: linear-gradient(90deg, #DC2626 0%, #EA580C 38%, #38BDF8 76%, rgba(56,189,248,0.08) 100%);
}
.hero-flex { display: flex; justify-content: space-between; align-items: flex-start; gap: 20px; }
.hero-eyebrow {
  font-size: 8pt; font-weight: 700; letter-spacing: 1.6px; text-transform: uppercase;
  color: #94A3B8; margin-bottom: 6px;
}
.hero-title { font-size: 19pt; font-weight: 800; color: #FFFFFF; margin: 0 0 4px 0; letter-spacing: -0.3px; line-height: 1.15; }
.hero-sub { font-size: 9pt; color: #CBD5E1; }
.hero-meta { text-align: right; font-size: 8pt; color: #94A3B8; line-height: 1.65; }
.tlp-pill {
  display: inline-flex; align-items: center; gap: 5px; padding: 3px 10px; border-radius: 999px;
  font-size: 7.5pt; font-weight: 700; letter-spacing: 0.7px; margin-bottom: 6px;
}

.sheet-body { padding: 22px 34px 28px 34px; }
.demo-strip {
  background: linear-gradient(90deg, #FEF3C7 0%, #FFFBEB 100%);
  color: #92400E; padding: 7px 12px; border-radius: 6px;
  font-size: 8.2pt; font-weight: 600; margin-bottom: 16px;
}

/* Integrated Smoked-Glass Stat Ribbon inside Obsidian Masthead */
.hero-ribbon {
  margin-top: 16px;
  padding: 10px 14px;
  border-radius: 8px;
  background: linear-gradient(90deg, rgba(255,255,255,0.06) 0%, rgba(255,255,255,0.025) 100%);
  border: 1px solid rgba(255,255,255,0.09);
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
}
.ribbon-k { font-size: 6.8pt; font-weight: 700; letter-spacing: 0.9px; text-transform: uppercase; color: #94A3B8; }
.ribbon-v { font-size: 10.8pt; font-weight: 800; color: #FFFFFF; margin-top: 2px; display: flex; align-items: center; gap: 6px; }
.ribbon-s { font-size: 7.2pt; color: #94A3B8; margin-top: 1px; }

/* Stage-Grouped Forensic Dossiers (smooth tonal cards, zero thick vertical bar clutter) */
.dossier-card {
  border-radius: 10px;
  border: 1px solid #E2E8F0;
  box-shadow: 0 2px 10px rgba(15, 23, 42, 0.035);
  overflow: visible;
  margin-bottom: 14px;
  background: #FFFFFF;
  break-inside: auto;
  page-break-inside: auto;
}
.dossier-head {
  padding: 10px 15px;
  border-bottom: 1px solid #E8EDF4;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  break-inside: avoid;
  page-break-inside: avoid;
  break-after: avoid;
  page-break-after: avoid;
}
.dossier-title { font-size: 10pt; font-weight: 800; color: #0F172A; display: flex; align-items: center; gap: 7px; }
.dossier-stage-num { font-size: 7.5pt; font-weight: 700; letter-spacing: 0.9px; text-transform: uppercase; color: #64748B; }
.dossier-body { padding: 11px 15px 13px 15px; }
.entity-row { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 8px; }
.entity-chip {
  display: inline-block; padding: 2px 8px; border-radius: 6px;
  background: #F1F5F9; color: #1E293B; font-size: 7.6pt; font-weight: 600;
}
.obs-block {
  background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 7px;
  padding: 8px 11px; margin-top: 7px;
  break-inside: avoid; page-break-inside: avoid;
}
.obs-meta {
  display: flex; justify-content: space-between; gap: 8px;
  font-size: 7.2pt; color: #64748B; margin-bottom: 3px; font-weight: 600;
}
.obs-code {
  font-size: 7.7pt; color: #0F172A; line-height: 1.5; word-break: break-word; overflow-wrap: anywhere;
}
.decoded-well {
  background: linear-gradient(90deg, rgba(153,27,27,0.07) 0%, #FFF7F7 100%);
  border: 1px solid #FECACA; border-radius: 7px;
  padding: 7px 11px; font-size: 7.8pt; color: #881337; margin-top: 7px; word-break: break-word; overflow-wrap: anywhere;
}
.contain-foot {
  margin-top: 8px; padding-top: 7px; border-top: 1px solid #F1F5F9;
  font-size: 8pt; color: #475569;
}
.case-grid {
  width: 100%; border-collapse: collapse; margin-bottom: 22px; font-size: 8.3pt;
  border: 1px solid #CBD5E1; border-radius: 6px; overflow: hidden;
}
.case-grid td { padding: 6px 10px; border: 1px solid #E2E8F0; }
.case-label {
  background: #F1F5F9; color: #475569; font-weight: 700; width: 19%;
  font-size: 7.5pt; text-transform: uppercase; letter-spacing: 0.4px;
}
.case-val { background: #FFFFFF; color: #0F172A; width: 31%; font-weight: 500; }

/* Swiss Asymmetrical Executive Grid */
.asym-exec { display: grid; grid-template-columns: 1.55fr 1fr; gap: 22px; margin-bottom: 20px; }
.pull-summary {
  background: linear-gradient(135deg, #F8FAFC 0%, #F1F5F9 100%);
  border-radius: 8px; padding: 14px 16px; color: #1E293B; font-size: 9.5pt; line-height: 1.62;
  border: 1px solid #E2E8F0;
}
.facts-card {
  background: linear-gradient(160deg, #0F172A 0%, #1E293B 100%);
  color: #E2E8F0; border-radius: 8px; padding: 14px 16px; font-size: 8.2pt;
}
.facts-head {
  font-size: 7.5pt; font-weight: 700; letter-spacing: 1px; text-transform: uppercase;
  color: #94A3B8; margin-bottom: 8px;
}
.fact-row {
  display: flex; justify-content: space-between; gap: 8px; padding: 5px 0;
  border-bottom: 1px solid rgba(255,255,255,0.08);
}
.fact-row:last-child { border-bottom: none; }

.flow-strip {
  background: linear-gradient(90deg, #F8FAFC 0%, #F1F5F9 50%, #F8FAFC 100%);
  border: 1px solid #E2E8F0; border-radius: 8px; padding: 9px 14px;
  margin-bottom: 16px; display: flex; flex-wrap: wrap; align-items: center; gap: 7px;
}
.gov-grid {
  display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 14px; margin-bottom: 18px;
}
.gov-card {
  border-radius: 8px; border: 1px solid #E2E8F0; min-width: 0; overflow: hidden;
  background: linear-gradient(165deg, #FFFFFF 0%, #F8FAFC 100%);
  padding: 11px 14px; font-size: 8pt;
}
.gov-title {
  font-size: 7.2pt; font-weight: 800; letter-spacing: 0.8px; text-transform: uppercase;
  color: #475569; margin-bottom: 7px; border-bottom: 1px solid #E2E8F0; padding-bottom: 4px;
}
.gov-row {
  display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 6px 8px; padding: 3.5px 0;
  border-bottom: 1px solid #F1F5F9; min-width: 0;
}
.gov-row > span:first-child { flex-shrink: 0; white-space: nowrap; }
.gov-row .pill { white-space: normal; word-break: break-word; text-align: right; max-width: 66%; }
.gov-row:last-child { border-bottom: none; }
.scope-box {
  background: linear-gradient(90deg, rgba(15,23,42,0.03) 0%, #F8FAFC 100%);
  border: 1px solid #E2E8F0; border-radius: 8px; padding: 10px 14px;
  font-size: 8.1pt; color: #334155; line-height: 1.55; margin: 6px 0 18px 0;
}
.flow-pill {
  display: inline-flex; align-items: center; gap: 6px; padding: 3px 9px; border-radius: 999px;
  background: #FFFFFF; border: 1px solid #E2E8F0; font-size: 8pt; font-weight: 600; color: #0F172A;
}
.dot { width: 6.5px; height: 6.5px; border-radius: 999px; display: inline-block; }

h2 {
  font-size: 10.5pt; font-weight: 800; letter-spacing: 0.5px; text-transform: uppercase;
  color: #0F172A; border-bottom: 1px solid #CBD5E1; padding-bottom: 5px;
  margin: 22px 0 10px 0; page-break-after: avoid; break-after: avoid;
}
.action-list { margin: 8px 0 16px 0; }
.action-item {
  display: flex; gap: 11px; padding: 8px 0; border-bottom: 1px solid #F1F5F9; font-size: 8.8pt;
}
.action-num {
  width: 20px; height: 20px; border-radius: 999px;
  background: linear-gradient(135deg, #0F172A, #334155); color: #FFFFFF;
  font-size: 8pt; font-weight: 700; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
}

.page-break { page-break-before: always; }

table.data-table { width: 100%; border-collapse: collapse; margin: 6px 0 18px 0; font-size: 8.2pt; }
table.data-table th {
  text-align: left; padding: 7px 9px; font-size: 7.2pt; text-transform: uppercase;
  letter-spacing: 0.6px; color: #475569; border-bottom: 1.5px solid #94A3B8; background: #F8FAFC;
}
table.data-table td { padding: 7px 9px; border-bottom: 1px solid #E2E8F0; vertical-align: top; }
table.data-table tr:nth-child(even) td { background: #FAFBFC; }

.card-grid-2 { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 9px; margin: 6px 0 14px 0; }
.card-stack { display: block; margin: 6px 0 14px 0; }
.card-stack > .coc-card { margin-bottom: 7px; }
.pill {
  display: inline-flex; align-items: center; gap: 4px; flex-shrink: 0;
  font-size: 7.1pt; font-weight: 700; padding: 2px 7px; border-radius: 5px; white-space: nowrap;
}
.pill-dark { background: #0F172A; color: #FFFFFF; border-radius: 999px; }
.pill-neutral { background: #F1F5F9; color: #334155; }
.pill-blue { background: rgba(14, 165, 233, 0.11); color: #0369A1; }
.pill-emerald { background: rgba(16, 185, 129, 0.13); color: #047857; }
.pill-amber { background: rgba(245, 158, 11, 0.14); color: #92400E; }
.pill-rose { background: rgba(225, 29, 72, 0.12); color: #9F1239; }
.pill-violet { background: rgba(109, 40, 217, 0.11); color: #5B21B6; }
.cmd-well {
  background: #F8FAFC; border: 1px solid #E2E8F0; border-radius: 6px;
  padding: 5px 9px; font-size: 7.4pt; color: #0F172A; margin-top: 6px;
  word-break: break-word; overflow-wrap: anywhere;
}
.signoff-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 14px; margin-top: 10px; page-break-inside: avoid; }
.signoff-box {
  background: linear-gradient(155deg, #FFFFFF 0%, #F8FAFC 100%); min-width: 0;
  border: 1px solid #CBD5E1; border-radius: 9px; padding: 12px 15px; font-size: 8.3pt;
}
.sign-line { border-bottom: 1px dashed #94A3B8; height: 22px; margin: 6px 0; }
.coc-timeline { display: flex; flex-direction: column; gap: 8px; margin: 8px 0 12px 0; }
.coc-card {
  border-radius: 9px; border: 1px solid #E2E8F0; min-width: 0;
  background: linear-gradient(160deg, #FFFFFF 0%, #F8FAFC 100%);
  padding: 9px 13px; page-break-inside: avoid;
  box-shadow: 0 1px 6px rgba(15, 23, 42, 0.03);
}
.coc-card-freeze {
  border: 1px solid #CBD5E1;
  background: linear-gradient(135deg, #F8FAFC 0%, #EFF6FF 100%);
}
.coc-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 7px; }
.coc-left { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; min-width: 0; }
.coc-badge {
  width: 22px; height: 22px; border-radius: 999px;
  background: rgba(16, 185, 129, 0.13); color: #047857;
  display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;
}
.coc-badge-freeze { background: rgba(15, 23, 42, 0.1); color: #0F172A; }
.coc-badge-blue { background: rgba(14, 165, 233, 0.13); color: #0369A1; }
.coc-badge-amber { background: rgba(245, 158, 11, 0.14); color: #B45309; }
.coc-badge-rose { background: rgba(225, 29, 72, 0.12); color: #BE123C; }
.coc-step {
  font-size: 7pt; font-weight: 800; letter-spacing: 0.4px;
  padding: 1.5px 7px; border-radius: 999px; background: #0F172A; color: #FFFFFF;
}
.coc-item {
  font-size: 7.2pt; font-weight: 700; padding: 1.5px 7px; border-radius: 5px;
  background: #F1F5F9; color: #334155;
}
.coc-action { font-size: 8.2pt; font-weight: 700; color: #0F172A; }
.coc-utc { font-size: 7.1pt; color: #64748B; white-space: nowrap; flex-shrink: 0; }
.coc-flow {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px 10px;
  padding-top: 6px; border-top: 1px solid #F1F5F9; font-size: 7.4pt; min-width: 0;
}
.coc-flow .pill { white-space: normal; word-break: break-word; max-width: 100%; }
.coc-transfer { display: flex; align-items: center; flex-wrap: wrap; gap: 6px; min-width: 0; }
.coc-endpoint {
  padding: 2.5px 8px; border-radius: 6px; background: #F1F5F9; color: #1E293B; font-weight: 600;
}
.coc-vault {
  padding: 2.5px 8px; border-radius: 6px; background: rgba(14, 165, 233, 0.1); color: #0369A1; font-weight: 600;
}
.coc-digest {
  display: flex; align-items: flex-start; gap: 5px; padding: 3px 8px; min-width: 0; width: 100%; flex: 1 1 100%;
  border-radius: 6px; background: #F1F5F9; color: #0F172A; font-size: 6.8pt; white-space: normal; word-break: break-all; overflow-wrap: anywhere;
}
.coc-digest > span { min-width: 0; flex: 1 1 auto; overflow-wrap: anywhere; word-break: break-all; }
.seal-banner {
  margin-top: 10px; border-radius: 8px;
  background: linear-gradient(135deg, #0F172A 0%, #1E293B 100%);
  color: #E2E8F0; padding: 10px 14px; display: flex; justify-content: space-between; align-items: center; gap: 14px;
  page-break-inside: avoid;
}
</style></head><body>""",
    ]

    # Top Obsidian Luxury Gradient Hero Masthead with integrated smoked-glass Stat Ribbon
    root_label = "ROOT UID=0" if ctx["has_root"] else "UNPRIVILEGED"
    exfil_label = "DETECTED" if ctx["has_exfil"] else "NONE"
    sev_dot = "#EF4444" if ctx["severity"] == "CRITICAL" else ("#F59E0B" if ctx["severity"] == "HIGH" else "#38BDF8")
    comp_val = compliance.overall_percent
    comp_html_val = f"{comp_val}%" if comp_val is not None else "Not Assessed"
    comp_dot = "#34D399" if (comp_val or 0) >= 80 else ("#FBBF24" if (comp_val or 0) >= 50 else "#F87171")
    tlp_icon_name = "lock" if opts.tlp == "TLP:RED" else ("community" if opts.tlp in ("TLP:GREEN", "TLP:CLEAR") else "org")
    tlp_icon_color = "#FECACA" if opts.tlp == "TLP:RED" else ("#A7F3D0" if opts.tlp in ("TLP:GREEN", "TLP:CLEAR") else "#FDE68A")
    parts.append(f"""
<div class="hero-masthead">
  <div class="hero-flex">
    <div>
      <div class="hero-eyebrow">Witcher Forensics · Digital Evidence Forensic Report</div>
      <div class="hero-title">{_h(graph.title)}</div>
      <div class="hero-sub">Case <span class="mono">#{_h(graph.case_id)}</span> · Target Scope: <span class="mono">{_h(scope_str)}</span></div>
    </div>
    <div class="hero-meta">
      <div class="tlp-pill" style="{tlp_css}">{_svg_icon(tlp_icon_name, tlp_icon_color, 11)}<span>{_h(opts.tlp)}</span></div>
      <div>Report Type: <strong>{_h(ctx['report_type'])}</strong></div>
      <div>Completed: <span class="mono">{_h(ctx['generated_utc'])}</span></div>
      <div>Seal ID: <span class="mono">{_h(ctx['report_seal'][:16])}</span></div>
    </div>
  </div>
  <div class="hero-ribbon">
    <div>
      <div class="ribbon-k">Incident Severity</div>
      <div class="ribbon-v"><span class="dot" style="background:{sev_dot};"></span>{_h(ctx['severity'])}</div>
      <div class="ribbon-s">Observed Span: {_h(ctx['dwell_time'])}</div>
    </div>
    <div>
      <div class="ribbon-k">Privilege Impact</div>
      <div class="ribbon-v"><span class="dot" style="background:{'#F87171' if ctx['has_root'] else '#38BDF8'};"></span>{_h(root_label)}</div>
      <div class="ribbon-s">{len(ctx['signal_nodes'])} correlated signals</div>
    </div>
    <div>
      <div class="ribbon-k">Data Exfiltration</div>
      <div class="ribbon-v"><span class="dot" style="background:{'#FB7185' if ctx['has_exfil'] else '#64748B'};"></span>{_h(exfil_label)}</div>
      <div class="ribbon-s">{len(ctx['exfil_ips'])} confirmed sink(s)</div>
    </div>
    <div>
      <div class="ribbon-k">Compliance Ready</div>
      <div class="ribbon-v"><span class="dot" style="background:{comp_dot};"></span>{_h(comp_html_val)}</div>
      <div class="ribbon-s">{compliance.assessed_count}/{compliance.applicable_count} verified · {compliance.gaps_remaining} open/pending</div>
    </div>
  </div>
</div>
<div class="hero-shimmer"></div>
<div class="sheet-body">
""")

    if graph.is_demo:
        parts.append("<div class='demo-strip'>DEMO FIXTURE: Generated from a seeded simulation scenario, not a live production breach.</div>")

    # Formal Legal / DFIR Case Information Table
    parts.append(f"""
<table class="case-grid">
  <tr>
    <td class="case-label">Agency / Case #</td><td class="case-val mono">{_h(graph.case_id)}</td>
    <td class="case-label">Incident Window</td><td class="case-val mono">{_h(ctx['incident_window'])}</td>
  </tr>
  <tr>
    <td class="case-label">Report Completed</td><td class="case-val mono">{_h(ctx['generated_utc'])}</td>
    <td class="case-label">Type of Report</td><td class="case-val">{_h(ctx['report_type'])}</td>
  </tr>
  <tr>
    <td class="case-label">Lead Examiner</td><td class="case-val">{_h(opts.lead_analyst)}</td>
    <td class="case-label">CISO / Approver</td><td class="case-val">{_h(opts.ciso_reviewer)}</td>
  </tr>
  <tr>
    <td class="case-label">Integrity Seal</td>
    <td class="case-val mono" colspan="3" style="font-size:7.6pt;word-break:break-all;">sha256:{_h(ctx['report_seal'])}</td>
  </tr>
</table>
""")

    if "executive" in inc:
        parts.append(f"""
<h2>1. Executive Summary &amp; Kill-Chain Progression</h2>
<div class="asym-exec">
  <div class="pull-summary">
    {("<div style='margin-bottom:6px;'><span class='pill pill-blue mono'>AI-Assisted Brief Synthesis</span></div>" if opts.custom_exec_summary else "")}{_h(ctx['exec_summary'])}
    <div style="margin-top:8px;font-size:8.4pt;color:#475569;">
      <strong>Collection &amp; Accounting:</strong> {_h(ctx['target_write_label'])} · {len(ctx['signal_nodes'])} signal nodes ({(graph.accounting or {}).get('distinct_source_lines_in_signals', len(ctx['signal_nodes']))} distinct source lines) · {graph.noise_count} suppressed.
    </div>
  </div>
  <div class="facts-card">
    <div class="facts-head">Incident Quick Facts</div>
    <div class="fact-row"><span>Ingress IP</span><span class="mono">{_h(ctx['inbound_ips'][0][0] if ctx['inbound_ips'] else 'N/A')}</span></div>
    <div class="fact-row"><span>Exfil Sink</span><span class="mono" style="color:#FDA4AF;">{_h(ctx['exfil_ips'][0][0] if ctx['exfil_ips'] else 'None')}</span></div>
    <div class="fact-row"><span>Choke Point</span><span class="mono">{_h(ctx['node_by_id'][graph.choke_points[0]].label if graph.choke_points and graph.choke_points[0] in ctx['node_by_id'] else 'N/A')}</span></div>
    <div class="fact-row"><span>Scoring Engine</span><span class="mono">{_h(graph.ai_engine)}</span></div>
  </div>
</div>
""")
        if ctx["seen_stages"]:
            parts.append("<div class='flow-strip'><span style='font-size:7.2pt;font-weight:700;color:#64748B;text-transform:uppercase;margin-right:4px;'>Kill Chain:</span>")
            for idx, stg in enumerate(ctx["seen_stages"]):
                if idx > 0:
                    parts.append("<span style='color:#94A3B8;font-weight:700;'>&rarr;</span>")
                parts.append(f"<span class='flow-pill'><span class='dot' style='background:{_stage_dot_color(stg)};'></span>{_h(stg)}</span>")
            parts.append("</div>")

        bi_pill_txt = opts.bi_notice_ref or "Pending (<=1h SLA)"
        ojk_pill_txt = opts.ojk_notice_ref or "Pending (<=24h / 5d SLA)"
        bi_pill_cls = "pill-emerald" if opts.bi_notice_ref else "pill-amber"
        ojk_pill_cls = "pill-emerald" if opts.ojk_notice_ref else "pill-amber"
        pii_pill_cls = "pill-emerald" if "no customer" in opts.data_exposure.lower() else ("pill-rose" if "confirmed" in opts.data_exposure.lower() else "pill-amber")
        parts.append(f"""
<div class="gov-grid">
  <div class="gov-card">
    <div class="gov-title" style="display:flex;align-items:center;gap:6px;">{_svg_icon("clock", "#0F172A", 12)} BI &amp; OJK Regulatory Notification SLA</div>
    <div class="gov-row"><span style="color:#64748B;">Detected (T0)</span><span class="mono" style="color:#0F172A;text-align:right;font-size:7.3pt;word-break:break-word;">{_h(ctx['detected_ts'])}</span></div>
    <div class="gov-row"><span style="color:#64748B;">BI PBI 2/2024 (1h)</span><span class="pill {bi_pill_cls}">{_h(bi_pill_txt)}</span></div>
    <div class="gov-row"><span style="color:#64748B;">OJK POJK 11 / SEOJK 29</span><span class="pill {ojk_pill_cls}">{_h(ojk_pill_txt)}</span></div>
  </div>
  <div class="gov-card">
    <div class="gov-title" style="display:flex;align-items:center;gap:6px;">{_svg_icon("database", "#0F172A", 12)} Business &amp; Data Privacy Impact (UU PDP)</div>
    <div class="gov-row"><span style="color:#64748B;">Asset Tier</span><span class="pill pill-neutral">{_h(opts.service_criticality)}</span></div>
    <div class="gov-row"><span style="color:#64748B;">Service Disruption</span><span class="mono" style="color:#0F172A;text-align:right;font-size:7.4pt;word-break:break-word;">{_h(opts.downtime_minutes)}</span></div>
    <div class="gov-row"><span style="color:#64748B;">Customer / PII Impact</span><span class="pill {pii_pill_cls}">{_h(opts.data_exposure)}</span></div>
  </div>
</div>
""")

        parts.append("<h2>Priority Containment Actions</h2><div class='card-stack'>")
        for idx, (act_title, act_desc) in enumerate(ctx["priority_actions"], start=1):
            parts.append(f"""
<div class="coc-card">
  <div style="display:flex;align-items:flex-start;gap:9px;">
    <span class="coc-badge coc-badge-rose">{_svg_icon("bolt", "#BE123C", 12)}</span>
    <div style="min-width:0;flex:1;">
      <div style="display:flex;align-items:center;gap:6px;margin-bottom:2px;">
        <span class="pill pill-dark mono">ACT-0{idx}</span>
        <span class="coc-action">{_h(act_title)}</span>
      </div>
      <div style="font-size:8.2pt;color:#334155;line-height:1.5;">{_h(act_desc)}</div>
    </div>
  </div>
</div>""")
        parts.append("</div>")

    if "methodology" in inc:
        parts.append("<h2>2. Evidence Submitted, Tool Validation &amp; Limitations (NIST SP 800-86 / ISO 27037 &amp; 27042)</h2>")
        parts.append("<div class='card-grid-2'>")
        for evi in ctx["evidence_items"]:
            parts.append(f"""
<div class="coc-card">
  <div class="coc-top">
    <div class="coc-left">
      <span class="coc-badge">{_svg_icon("lock", "#047857", 11)}</span>
      <span class="pill pill-dark mono">{_h(evi['item'])}</span>
      <span class="coc-action mono">{_h(evi['stream'])}</span>
    </div>
  </div>
  <div class="coc-flow">
    <span class="pill pill-blue">{_h(evi.get('method_short') or evi['method'])}</span>
    <span class="coc-digest mono">{_svg_icon("hash", "#047857", 10)}<span>{_h(evi['sha256'])}</span></span>
  </div>
</div>""")
        parts.append("</div><div class='card-grid-2'>")
        for sw in ctx["software_utilized"]:
            parts.append(f"""
<div class="coc-card">
  <div class="coc-top">
    <div class="coc-left">
      <span class="coc-badge coc-badge-blue">{_svg_icon("cpu", "#0369A1", 11)}</span>
      <span class="pill pill-neutral mono">{_h(sw['item'])}</span>
      <span class="coc-action">{_h(sw['name'])}</span>
    </div>
    <span class="pill pill-blue mono">{_h(sw['version'])}</span>
  </div>
  <div style="font-size:7.6pt;color:#475569;line-height:1.45;padding-top:4px;border-top:1px solid #F1F5F9;">{_h(sw['role'])}</div>
</div>""")
        parts.append("</div>")
        parts.append(f"""
<div class="scope-box" style="display:flex;align-items:flex-start;gap:9px;">
  <span class="coc-badge coc-badge-amber" style="margin-top:1px;">{_svg_icon("alert", "#B45309", 12)}</span>
  <div>
    <strong>ISO/IEC 27042 Scope, Assumptions &amp; Analytical Limitations:</strong> Examination covers submitted host telemetry, web/auth logs, and persistence units ({_h(ctx['target_write_label'])}). Volatile kernel memory (RAM) images or logs rotated prior to collection are outside scope unless collected independently. Automated <span class="mono">{_h(graph.ai_engine)}</span> scoring denotes analytical synthesis that must be backed by direct log observations and analyst verdict confirmation for formal regulatory filing.
  </div>
</div>
""")

    if "timeline" in inc:
        parts.append("<h2>3. Chronological Attack Timeline</h2><div class='card-stack'>")
        node_by_id = ctx["node_by_id"]
        for idx, ev in enumerate(graph.timeline, start=1):
            nd = node_by_id.get(ev.node_id)
            basis = f"Observation ({nd.evidence[0].source})" if (nd and nd.evidence) else "Correlation"
            dot_col = _stage_dot_color(ev.stage.value)
            parts.append(f"""
<div class="coc-card" style="padding:7px 12px;">
  <div class="coc-top" style="margin-bottom:4px;">
    <div class="coc-left">
      <span class="pill pill-neutral mono">T-{idx:02d}</span>
      <span class="pill" style="background:rgba(15,23,42,0.05);color:#0F172A;"><span class="dot" style="background:{dot_col};"></span>{_h(ev.stage.value)}</span>
      <span class="coc-action mono">{_h(ev.title)}</span>
      <span class="pill pill-blue mono">{_h(ev.host)}</span>
    </div>
    <span class="coc-utc mono">{_svg_icon("clock", "#64748B", 10)} {_h(ev.timestamp)}</span>
  </div>
  <div style="font-size:7.3pt;color:#475569;padding-top:4px;border-top:1px solid #F1F5F9;">
    <strong>Evidentiary Basis:</strong> <span class="mono">{_h(basis)}</span>
  </div>
</div>""")
        parts.append("</div>")

    if "findings" in inc:
        parts.append("<h2>4. Forensic Examination &amp; Decoded Payloads</h2>")
        for d in ctx["stage_dossiers"]:
            hdr_grad, hdr_dot = _stage_header_gradient(d["stage"])
            mitre = ", ".join(d["mitre"]) or "-"
            nist = ", ".join(d["nist"]) or "-"
            parts.append(f"""
<div class="dossier-card">
  <div class="dossier-head" style="background:{hdr_grad};">
    <div>
      <div class="dossier-stage-num">Stage {d['index']} · Kill-Chain Examination</div>
      <div class="dossier-title"><span class="dot" style="background:{hdr_dot};"></span>{_h(d['stage'])}</div>
    </div>
    <div style="text-align:right;font-size:7.6pt;color:#475569;">
      <div class="mono" style="font-weight:700;color:#0F172A;">Peak Relevance {d['max_rel']}%</div>
      <div class="mono">MITRE: {_h(mitre)} | NIST: {_h(nist)}</div>
    </div>
  </div>
  <div class="dossier-body">
    <div class="entity-row">
      {''.join(f"<span class='pill pill-blue mono' style='margin-right:4px;'>{_h(ep.upper())}</span>" for ep in d.get('epistemic_statuses', []))}
      {''.join(f"<span class='entity-chip mono'>{_h(ent)}</span>" for ent in d['entities'])}
    </div>
""")
            if d["inferences"]:
                parts.append(
                    f"<div style='font-size:8.6pt;color:#1E293B;line-height:1.58;'><strong>Analytical Synthesis:</strong> {_h(' '.join(d['inferences']))}</div>"
                )
            if d["analyst_notes"]:
                parts.append(
                    f"<div style='font-size:8.3pt;color:#0F766E;margin-top:4px;'><strong>Analyst Verdict Notes:</strong> {_h(' | '.join(d['analyst_notes']))}</div>"
                )
            for obs in d["observations"]:
                sha_part = f" · sha256:{_h(obs['sha256'])}" if obs["sha256"] else ""
                parts.append(f"""
    <div class="obs-block">
      <div class="obs-meta">
        <span>Observed Entity: <strong class="mono" style="color:#0F172A;">{_h(obs['entity'])}</strong></span>
        <span class="mono">{_h(obs['loc'])}{sha_part}</span>
      </div>
      <div class="obs-code mono">{_h(obs['snippet'])}</div>
    </div>""")
            for dec in d["decoded_payloads"]:
                parts.append(f"<div class='decoded-well mono'><strong>Base64 Decoded Payload:</strong> {_h(dec)}</div>")
            if d["remediations"]:
                rem_items = "".join(f"<li>{_h(r)}</li>" for r in d["remediations"])
                parts.append(
                    f"<div class='contain-foot'><strong>Stage Containment:</strong><ul style='margin:4px 0 0 16px;padding:0;'>{rem_items}</ul></div>"
                )
            parts.append("  </div>\n</div>")

        if getattr(graph, "scope_gaps", None):
            gap_items = "".join(
                f"<li><strong>{_h(sg.get('area', 'Scope Gap'))}:</strong> {_h(sg.get('detail', ''))}</li>"
                if isinstance(sg, dict)
                else f"<li>{_h(str(sg))}</li>"
                for sg in graph.scope_gaps
            )
            parts.append(f"""
<div class="scope-box" style="margin-top:8px;">
  <strong>Not Observed Within Scope (Telemetry Gaps):</strong>
  <ul style="margin:4px 0 0 16px;padding:0;">{gap_items}</ul>
</div>""")

    if "iocs" in inc:
        parts.append("<h2>5. IOC Containment Appendix</h2><div class='card-stack'>")
        ioc_cards: List[Tuple[str, str, str, str, str, str]] = []
        for ip_val, ref, cmd in ctx["inbound_ips"]:
            ioc_cards.append(("Inbound Attacker IP", ip_val, ref, cmd, "pill-rose", "coc-badge-rose"))
        for ip_val, ref, cmd in ctx["exfil_ips"]:
            ioc_cards.append(("Outbound Exfil Sink", ip_val, ref, cmd, "pill-rose", "coc-badge-rose"))
        for ip_val, ref, cmd in ctx["blocked_egress_ips"]:
            ioc_cards.append(("Blocked Outbound IP", ip_val, ref, cmd, "pill-amber", "coc-badge-amber"))
        for fpath, stg, rem in ctx["persistence_paths"]:
            ioc_cards.append((f"Artifact ({stg})", fpath, "Host Disk", rem, "pill-violet", "coc-badge-freeze"))
        for acct, sub, rem in ctx["compromised_accounts"]:
            ioc_cards.append(("Compromised Account", acct, sub, rem, "pill-amber", "coc-badge-amber"))
        if ioc_cards:
            for cat, ind, src, act, p_cls, b_cls in ioc_cards:
                parts.append(f"""
<div class="coc-card" style="padding:8px 12px;">
  <div class="coc-top" style="margin-bottom:5px;">
    <div class="coc-left">
      <span class="coc-badge {b_cls}">{_svg_icon("target", "currentColor", 11)}</span>
      <span class="pill {p_cls}">{_h(cat)}</span>
      <span class="coc-action mono">{_h(ind)}</span>
    </div>
    <span class="pill pill-neutral mono">{_h(src)}</span>
  </div>
  <div class="cmd-well mono"><strong>Containment:</strong> {_h(act)}</div>
</div>""")
        else:
            parts.append("<div class='coc-card' style='font-size:8.2pt;color:#64748B;'>No high-risk external IPs, persistence paths, or account pivots recorded.</div>")
        parts.append("</div>")

    if "compliance" in inc:
        comp_hdr = f"{compliance.overall_percent}% Ready" if compliance.overall_percent is not None else "Not Assessed"
        parts.append(f"<h2>6. Technical &amp; Governance Compliance Posture ({_h(comp_hdr)}, {compliance.gaps_remaining} Open/Unassessed)</h2>")
        parts.append(f"""
<div class="scope-box" style="margin:4px 0 10px 0;padding:8px 12px;display:flex;align-items:center;gap:8px;">
  {_svg_icon("seal", "#0F172A", 13)}
  <span>{_h(getattr(compliance, 'scope_note', '') or 'Host-level controls measure observed telemetry indicators; administrative regulator filings (BI 1h SLA, OJK 24h & 5-day reporting) require explicit GRC ticket attestation.')}</span>
</div>""")
        parts.append("<div class='card-stack'>")
        for c in compliance.controls:
            st = c.status.value
            if st == "Comply":
                st_cls, b_cls, b_col, ico = "pill-emerald", "coc-badge", "#047857", "seal"
            elif st == "Pending Verification":
                st_cls, b_cls, b_col, ico = "pill-blue", "coc-badge coc-badge-blue", "#0369A1", "clock"
            elif st in ("Action Needed", "Not Assessed"):
                st_cls, b_cls, b_col, ico = "pill-amber", "coc-badge coc-badge-amber", "#B45309", "clock"
            elif st == "Not Applicable":
                st_cls, b_cls, b_col, ico = "pill-neutral", "coc-badge coc-badge-blue", "#475569", "seal"
            else:
                st_cls, b_cls, b_col, ico = "pill-rose", "coc-badge coc-badge-rose", "#BE123C", "alert"
            missing_line = (
                f"<div style='font-size:7.2pt;color:#92400E;margin-top:2px;'><strong>Missing / Required Evidence:</strong> {_h(c.missing_evidence)}</div>"
                if getattr(c, "missing_evidence", "")
                else ""
            )
            parts.append(f"""
<div class="coc-card" style="padding:8px 12px;">
  <div class="coc-top" style="margin-bottom:5px;align-items:flex-start;">
    <div class="coc-left">
      <span class="{b_cls}">{_svg_icon(ico, b_col, 11)}</span>
      <span class="pill pill-dark mono">{_h(c.control_id)}</span>
      <span class="pill pill-neutral">{_h(c.standard)}</span>
      <span class="pill {st_cls}">{_h(st)}</span>
    </div>
    <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:flex-end;gap:5px;flex-shrink:0;max-width:48%;">
      <span class="pill pill-blue mono">{_h(c.verification_mode)}</span>
      <span class="coc-utc mono">{_h(c.verified_at or 'pending')}</span>
    </div>
  </div>
  <div style="font-size:8pt;font-weight:600;color:#0F172A;margin-bottom:2px;">{_h(c.title)}</div>
  <div style="font-size:7.5pt;color:#475569;">{_h(c.analyst_note or c.detail)}</div>
  {missing_line}
</div>""")
        parts.append("</div>")
        parts.append("<h2>Post-Incident CAPA Plan (ISO/IEC 27043 / OJK 5-Working-Day Follow-Up)</h2><div class='card-stack'>")
        for cr in ctx["capa_rows"]:
            parts.append(f"""
<div class="coc-card" style="padding:8px 12px;">
  <div class="coc-top" style="margin-bottom:5px;align-items:flex-start;">
    <div class="coc-left">
      <span class="coc-badge coc-badge-blue">{_svg_icon("seal", "#0369A1", 11)}</span>
      <span class="pill pill-dark mono">{_h(cr['id'])}</span>
      <span class="pill pill-blue mono">{_h(cr['standard'])}</span>
    </div>
    <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:flex-end;gap:5px;flex-shrink:0;max-width:48%;">
      <span class="pill pill-neutral">{_h(cr['owner'])}</span>
      <span class="pill pill-amber mono">{_h(cr['sla'])}</span>
    </div>
  </div>
  <div style="font-size:8.1pt;color:#1E293B;line-height:1.48;">{_h(cr['action'])}</div>
</div>""")
        parts.append("</div>")

    if "custody" in inc:
        svg_lock = _svg_icon("lock", "currentColor", 12)
        svg_seal = _svg_icon("seal", "currentColor", 12)
        svg_arrow = _svg_icon("arrow", "#64748B", 13)
        svg_hash = _svg_icon("hash", "#047857", 11)
        parts.append("<h2>7. Chronological Chain of Custody Log (ISO/IEC 27037) &amp; Integrity Seal</h2>")
        parts.append("<div class='coc-timeline'>")
        for ce in ctx["coc_events"]:
            is_freeze = ce["item"] == "All Items"
            card_cls = "coc-card coc-card-freeze" if is_freeze else "coc-card"
            badge_cls = "coc-badge coc-badge-freeze" if is_freeze else "coc-badge"
            badge_svg = svg_seal if is_freeze else svg_lock
            digest_prefix = "" if is_freeze or str(ce["digest"]).startswith("sha256:") else "sha256:"
            parts.append(f"""
<div class="{card_cls}">
  <div class="coc-top">
    <div class="coc-left">
      <span class="{badge_cls}">{badge_svg}</span>
      <span class="coc-step mono">{_h(ce['step'])}</span>
      <span class="coc-item mono">{_h(ce['item'])}</span>
      <span class="coc-action">{_h(ce['action'])}</span>
    </div>
    <span class="coc-utc mono">{_h(ce['utc'])}</span>
  </div>
  <div class="coc-flow">
    <div class="coc-transfer">
      <span class="coc-endpoint mono">{_h(ce['src'])}</span>
      {svg_arrow}
      <span class="coc-vault mono">{_h(ce['dst'])}</span>
    </div>
    <span class="coc-digest mono">{svg_hash}{digest_prefix}{_h(ce['digest'])}</span>
  </div>
</div>""")
        parts.append("</div>")
        parts.append(f"""
<div class="signoff-grid">
  <div class="signoff-box">
    <div><strong>Lead DFIR Examiner</strong></div>
    <div class="sign-line"></div>
    <div>Name: <strong>{_h(opts.lead_analyst)}</strong></div>
    <div>Attested UTC: <span class="mono">Unsigned Draft (Pending Sign-Off)</span></div>
  </div>
  <div class="signoff-box">
    <div><strong>CISO / Governance Approval</strong></div>
    <div class="sign-line"></div>
    <div>Reviewer: <strong>{_h(opts.ciso_reviewer)}</strong></div>
    <div>Full SHA-256 Seal: <span class="mono" style="word-break:break-all;">{_h(ctx['report_seal'])}</span></div>
  </div>
</div>
<div class="seal-banner">
  <div style="display:flex;align-items:center;gap:8px;flex-shrink:0;">
    <span style="color:#34D399;display:inline-flex;">{svg_seal}</span>
    <span style="font-size:7.4pt;font-weight:700;letter-spacing:0.8px;text-transform:uppercase;color:#94A3B8;">Cryptographic SHA-256 Seal</span>
  </div>
  <div class="mono" style="font-size:7.2pt;color:#F8FAFC;word-break:break-all;text-align:right;">sha256:{_h(ctx['report_seal'])}</div>
</div>
""")

    parts.append("</div></body></html>")
    return "".join(parts)


def _safe_pdf_url_fetcher(url: str):
    """Block external HTTP/HTTPS/file fetches during PDF rendering (defense-in-depth)."""
    if url and url.startswith("data:image/"):
        from weasyprint import default_url_fetcher  # type: ignore

        return default_url_fetcher(url)
    raise ValueError(f"Blocked external resource fetch in PDF renderer: {url[:80]}")


def generate_pdf_report(
    graph: ForensicGraph,
    compliance: ComplianceSummary,
    options: Optional[ReportOptions] = None,
) -> bytes:
    """Render an editorial multi-page A4 PDF report using WeasyPrint, falling back to ReportLab when headless libs are absent."""
    opts = (options or ReportOptions()).normalized()
    html_doc = generate_html_report(graph, compliance, opts)
    try:
        from weasyprint import HTML  # type: ignore

        return HTML(string=html_doc, url_fetcher=_safe_pdf_url_fetcher).write_pdf()
    except Exception:
        return _render_reportlab_pdf(graph, compliance, opts)


def _render_reportlab_pdf(
    graph: ForensicGraph,
    compliance: ComplianceSummary,
    opts: ReportOptions,
) -> bytes:
    """Pure-Python structured A4 PDF fallback via ReportLab (used if system Pango libraries are unavailable)."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    ctx = _compute_report_context(graph, compliance, opts)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=38, bottomMargin=38)
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("WH1", parent=styles["Heading1"], fontSize=15, textColor=colors.HexColor("#0F172A"), spaceAfter=4)
    h2 = ParagraphStyle("WH2", parent=styles["Heading2"], fontSize=11, textColor=colors.HexColor("#991B1B"), spaceBefore=10, spaceAfter=4)
    body = ParagraphStyle("WBody", parent=styles["BodyText"], fontSize=8.5, leading=12, textColor=colors.HexColor("#1E293B"))

    story: List[Any] = [
        Paragraph(f"WITCHER FORENSICS - DIGITAL EVIDENCE FORENSIC REPORT ({_h(graph.case_id)})", h1),
        Paragraph(f"<b>Classification:</b> {_h(opts.tlp)} | <b>Report Type:</b> {_h(ctx['report_type'])} | <b>Severity:</b> {_h(ctx['severity'])} | <b>Seal:</b> sha256:{_h(ctx['report_seal'])}", body),
        Paragraph(f"<b>Incident Window:</b> {_h(ctx['incident_window'])} | <b>Dwell Time:</b> {_h(ctx['dwell_time'])}", body),
        Spacer(1, 8),
        Paragraph("1. Executive Summary", h2),
        Paragraph(_h(ctx["exec_summary"]), body),
        Spacer(1, 6),
        Paragraph("2. Chronological Attack Timeline", h2),
    ]
    tl_rows = [["UTC Time", "Stage", "Entity", "Host"]]
    for ev in graph.timeline[:30]:
        tl_rows.append([ev.timestamp, ev.stage.value, ev.title[:36], ev.host])
    tbl = Table(tl_rows, colWidths=[105, 95, 200, 110])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
    ]))
    story.append(tbl)
    story.append(Spacer(1, 8))
    comp_rl = f"{compliance.overall_percent}% Ready" if compliance.overall_percent is not None else "Not Assessed"
    story.append(Paragraph(f"3. Regulatory Compliance ({comp_rl}, {compliance.gaps_remaining} Open/Unassessed)", h2))
    comp_rows = [["Control", "Standard", "Status", "Mode"]]
    for c in compliance.controls:
        comp_rows.append([c.control_id, c.standard, c.status.value, c.verification_mode])
    ctbl = Table(comp_rows, colWidths=[110, 80, 110, 210])
    ctbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.5),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
    ]))
    story.append(ctbl)
    story.append(Spacer(1, 10))
    story.append(Paragraph("4. Chain of Custody & Sign-Off", h2))
    story.append(Paragraph(f"<b>Lead DFIR:</b> {_h(opts.lead_analyst)} | <b>CISO Reviewer:</b> {_h(opts.ciso_reviewer)} | <b>Target Preservation:</b> {_h(ctx['target_write_label'])}", body))
    doc.build(story)
    return buf.getvalue()
