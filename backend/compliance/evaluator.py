"""Compliance evaluator mapping forensic graph findings to NIST, PCI-DSS, OJK, and BI."""

from __future__ import annotations

import ipaddress
import re
import shlex
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

try:
    import asyncssh  # type: ignore
except ImportError:  # pragma: no cover
    asyncssh = None

from collector.witcher_collect import resolve_ssh_known_hosts, validate_ssh_target
from backend.engine.models import (
    ComplianceControl,
    ComplianceStatus,
    ComplianceSummary,
    ForensicGraph,
    GraphNode,
)

_SAFE_ARTIFACT_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]{3,160}$")


def _extract_safe_artifact_path(node: Optional[GraphNode]) -> Optional[str]:
    """Extract a validated absolute artifact path from node evidence/subtitle without shell metacharacters."""
    if node is None:
        return None
    candidates: List[str] = []
    if node.evidence:
        candidates.append(node.evidence[0].source or "")
    candidates.append(node.subtitle or "")
    for raw in candidates:
        cand = raw.strip()
        if cand.startswith("Modified:"):
            cand = cand.split(":", 1)[1].strip()
        if _SAFE_ARTIFACT_PATH_RE.match(cand) and ".." not in cand:
            return cand
    return None


def resolve_dynamic_live_probe(rule: Dict[str, Any], matched_node: Optional[GraphNode]) -> str:
    """Resolve an allowlisted live SSH probe, binding actual case artifact paths or IPs when present."""
    cid = rule.get("control_id", "")
    base_cmd = rule.get("live_probe_cmd") or ""
    if cid == "BI PBI-23/6":
        art_path = _extract_safe_artifact_path(matched_node)
        if art_path:
            return f"test ! -e {shlex.quote(art_path)} && echo OK || echo FAIL"
    elif cid == "OJK SEOJK-29" and matched_node is not None:
        try:
            ip_obj = ipaddress.ip_address(matched_node.label.strip())
            if not ip_obj.is_private:
                return f"(ss -tunp 2>/dev/null | grep -F {shlex.quote(str(ip_obj))} >/dev/null || nft list ruleset 2>/dev/null | grep -F {shlex.quote(str(ip_obj))} >/dev/null) && echo OK || echo FAIL"
        except ValueError:
            pass
    return base_cmd


DEFAULT_RULES_PATH = Path(__file__).parent / "controls.yaml"


def load_controls(path: Path = DEFAULT_RULES_PATH) -> List[Dict[str, Any]]:
    """Load declarative compliance controls from YAML."""
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return list(data.get("controls", []))


def _node_matches_rule(node: GraphNode, rule: Dict[str, Any]) -> bool:
    """Evaluate whether a GraphNode satisfies a declarative compliance rule filter."""
    if node.is_noise or node.outcome == "blocked" or node.is_context_ancestor:
        return False

    node_types = set(rule.get("node_types") or [])
    badge_any = set(rule.get("badge_any") or [])
    stages = set(rule.get("trigger_stages") or [])
    keywords = [k.lower() for k in (rule.get("trigger_keywords") or [])]
    match_mode = (rule.get("match_mode") or "any").lower()
    haystack = f"{node.label} {node.subtitle} {node.node_type.value}".lower()

    if match_mode == "all":
        if node_types and node.node_type.value not in node_types:
            return False
        if badge_any and not any(b in (node.badges or []) for b in badge_any):
            return False
        if stages and node.stage.value not in stages:
            return False
        if keywords and not any(kw in haystack for kw in keywords):
            return False
        return bool(node_types or badge_any or stages or keywords)

    if node_types and node.node_type.value not in node_types:
        return False
    if badge_any and not any(b in (node.badges or []) for b in badge_any):
        return False
    if stages or keywords:
        return node.stage.value in stages or any(kw in haystack for kw in keywords)
    return bool(node_types or badge_any)


def evaluate_compliance(
    graph: ForensicGraph,
    overrides: Optional[Dict[str, Tuple[ComplianceStatus, str, Optional[str], str]]] = None,
) -> ComplianceSummary:
    """Evaluate a ForensicGraph honestly against NIST, PCI-DSS, OJK, and BI controls without equating missing evidence to compliance."""
    rules = load_controls()
    overrides = overrides or {}
    controls: List[ComplianceControl] = []
    case_ts = graph.created_at[11:19] + "Z" if len(graph.created_at) >= 19 else (graph.created_at or None)

    has_docker_scope = (
        "docker" in (graph.collection_mode or "").lower()
        or any(n.node_type.value == "Container" for n in graph.nodes)
        or any("docker" in k.lower() or "manifest.json" in k.lower() for k in graph.artifacts_manifest)
    )
    invalid_streams = [
        k for k, v in graph.artifacts_manifest.items()
        if not re.fullmatch(r"[0-9a-fA-F]{64}", str(v or "").strip())
    ]
    invalid_len_nodes = [
        n for n in graph.nodes
        if not n.is_noise and "INVALID_HASH_LEN" in (n.badges or [])
    ]
    no_hash_nodes = [
        n for n in graph.nodes
        if not n.is_noise and "NO_ARTIFACT_HASH" in (n.badges or [])
    ]

    for rule in rules:
        cid = rule["control_id"]
        std = rule["standard"]
        title = rule["title"]
        semantics = (rule.get("semantics") or "violation").lower()
        req_ev = rule.get("required_evidence") or ""
        matched_node = None
        v_mode = "unverified"
        verified_at: Optional[str] = None
        analyst_note = ""
        missing_ev = ""
        ev_refs: List[str] = []
        basis = ""
        criteria = f"Rule semantics={semantics}"
        if rule.get("trigger_stages"):
            criteria += f"; stages={','.join(rule['trigger_stages'])}"
        if rule.get("node_types"):
            criteria += f"; node_types={','.join(rule['node_types'])}"

        if rule.get("requires_scope") == "docker" and not has_docker_scope:
            status = ComplianceStatus.NOT_APPLICABLE
            v_mode = "out-of-scope"
            detail = "Not Applicable: case telemetry does not include container image or daemon artifacts."
            missing_ev = "Container image or daemon telemetry (out of scope)"
            basis = "out-of-scope"
        elif semantics == "integrity_manifest" or rule.get("always_pass_when_manifest_present"):
            if not graph.artifacts_manifest:
                status = ComplianceStatus.NOT_ASSESSED
                v_mode = "telemetry-absent"
                detail = "No artifact SHA-256 manifest recorded for evidence chain verification."
                missing_ev = req_ev or "SHA-256 stream manifest"
                basis = "manifest-absent"
            elif invalid_streams:
                status = ComplianceStatus.GAP_FOUND
                v_mode = "auto-manifest"
                detail = (
                    f"Stream manifest SHA-256 validation failed for: {', '.join(invalid_streams)} "
                    "(expected 64-hex SHA-256)."
                )
                missing_ev = f"Valid 64-hex SHA-256 digest for {', '.join(invalid_streams)}"
                basis = "stream-manifest-invalid"
            else:
                status = ComplianceStatus.COMPLY
                v_mode = "auto-manifest"
                verified_at = case_ts
                stream_names = ", ".join(graph.artifacts_manifest.keys())
                ev_refs = [f"manifest:{k}:{str(v)[:12]}" for k, v in graph.artifacts_manifest.items()]
                detail = (
                    f"Full 64-hex SHA-256 stream manifest verified across "
                    f"{len(graph.artifacts_manifest)} forensic stream(s) ({stream_names})."
                )
                warnings: List[str] = []
                if invalid_len_nodes:
                    warnings.append(
                        "Inline EDR artifact hash warning (non-stream): "
                        + ", ".join(n.label for n in invalid_len_nodes)
                        + " recorded a non-64-hex digest"
                    )
                if no_hash_nodes:
                    warnings.append(
                        "File-level digest absent in source telemetry for: "
                        + ", ".join(n.label for n in no_hash_nodes)
                    )
                if warnings:
                    detail += " " + "; ".join(warnings) + "."
                    missing_ev = "; ".join(warnings)
                    basis = "stream-manifest-verified-with-inline-edr-warnings"
                else:
                    basis = "stream-manifest-verified"
        elif semantics == "governance_sla" or rule.get("manual_governance_required"):
            status = ComplianceStatus.ACTION_NEEDED
            v_mode = "unverified"
            detail = (
                "Regulator SLA filing requires GRC ticket reference and UTC timestamp attestation; "
                "regulatory applicability depends on verified organizational profile."
            )
            missing_ev = req_ev or "Regulator notice reference and UTC submission timestamp"
            basis = "governance-attestation-required"
        else:
            matched_nodes = [n for n in graph.nodes if _node_matches_rule(n, rule)]
            matched_node = matched_nodes[0] if matched_nodes else None
            for mn in matched_nodes[:5]:
                if mn.evidence:
                    ev_refs.append(f"{mn.evidence[0].source}:{mn.evidence[0].line_start}")
                else:
                    ev_refs.append(mn.id)

            if matched_node is not None:
                if semantics == "detection_proof":
                    status = ComplianceStatus.PENDING_VERIFICATION
                    v_mode = "telemetry-partial"
                    detail = (
                        f"Detection telemetry observed ('{matched_node.label}' in {matched_node.stage.value} "
                        f"on {matched_node.host}); SIEM alert routing, alert latency, and sensor coverage "
                        "are not independently verified."
                    )
                    missing_ev = req_ev
                    basis = "detection-telemetry-observed-pipeline-unverified"
                elif semantics == "indicator_only":
                    status = ComplianceStatus.PENDING_VERIFICATION
                    v_mode = "indicator-only"
                    if cid == "PCI-DSS 7.2":
                        detail = (
                            f"Service-account process execution observed ('{matched_node.label}' under www-data "
                            f"on {matched_node.host}); /etc/passwd login shell and sudoers configuration are not "
                            "present in log telemetry."
                        )
                    else:
                        detail = (
                            f"External communication indicator observed ('{matched_node.label}' on "
                            f"{matched_node.host}); active firewall/nftables blocklist and host isolation state "
                            "are not present in log telemetry."
                        )
                    missing_ev = req_ev
                    basis = "log-indicator-requires-host-config"
                else:
                    status = ComplianceStatus.ACTION_NEEDED if cid == "PCI-DSS 10.3" else ComplianceStatus.GAP_FOUND
                    v_mode = "telemetry-observed"
                    detail = f"Observed violating indicator '{matched_node.label}' ({matched_node.stage.value}) on {matched_node.host}."
                    basis = "observed-violation"
            else:
                status = ComplianceStatus.NOT_ASSESSED
                v_mode = "telemetry-absent"
                verified_at = None
                detail = "No violating indicator observed in ingested log slice; absence of evidence does not prove control compliance without host/live verification."
                missing_ev = req_ev
                basis = "no-indicator-in-log-slice"

        if cid in overrides:
            ov_status, ov_mode, ov_ts, ov_note = overrides[cid]
            status = ov_status
            v_mode = ov_mode
            verified_at = ov_ts
            analyst_note = ov_note
            basis = f"analyst-override:{ov_mode}"

        resolved_probe = resolve_dynamic_live_probe(rule, matched_node)
        controls.append(
            ComplianceControl(
                control_id=cid,
                standard=std,
                title=title,
                status=status,
                verification_mode=v_mode,
                analyst_note=analyst_note,
                linked_node_id=matched_node.id if matched_node else None,
                linked_node_label=matched_node.label if matched_node else None,
                detail=detail,
                remediation_cmd=rule.get("remediation_cmd", ""),
                verified_at=verified_at,
                can_reverify_live=bool(resolved_probe),
                probe_cmd_hint=resolved_probe,
                criteria=criteria,
                required_evidence=req_ev,
                missing_evidence=missing_ev,
                evidence_refs=ev_refs,
                assessment_basis=basis,
            )
        )

    applicable = [c for c in controls if c.status != ComplianceStatus.NOT_APPLICABLE]
    by_standard: Dict[str, int] = {}
    for std in ("NIST", "PCI-DSS", "OJK", "BI"):
        std_rows = [c for c in applicable if c.standard == std]
        if std_rows:
            passed = sum(1 for c in std_rows if c.status == ComplianceStatus.COMPLY)
            by_standard[std] = round((passed / len(std_rows)) * 100)

    comply_count = sum(1 for c in applicable if c.status == ComplianceStatus.COMPLY)
    gap_count = sum(1 for c in applicable if c.status == ComplianceStatus.GAP_FOUND)
    action_needed_count = sum(1 for c in applicable if c.status == ComplianceStatus.ACTION_NEEDED)
    pending_verification_count = sum(1 for c in applicable if c.status == ComplianceStatus.PENDING_VERIFICATION)
    not_assessed_count = sum(1 for c in applicable if c.status == ComplianceStatus.NOT_ASSESSED)
    not_applicable_count = len(controls) - len(applicable)
    assessed_count = comply_count + gap_count
    gaps_remaining = len(applicable) - comply_count

    return ComplianceSummary(
        overall_percent=round((comply_count / len(applicable)) * 100) if applicable else None,
        gaps_remaining=gaps_remaining,
        assessed_count=assessed_count,
        applicable_count=len(applicable),
        total_controls=len(controls),
        not_applicable_count=not_applicable_count,
        comply_count=comply_count,
        gap_count=gap_count,
        action_needed_count=action_needed_count,
        pending_verification_count=pending_verification_count,
        not_assessed_count=not_assessed_count,
        scope_note="Control applicability (NIST, PCI-DSS, OJK, BI) reflects default template mapping; formal regulatory scope requires verified organizational/asset inventory context.",
        by_standard=by_standard,
        controls=controls,
    )


async def reverify_control_live(
    control_id: str,
    host: str,
    username: str = "root",
    port: int = 22,
    key_path: Optional[str] = None,
    password: Optional[str] = None,
    graph: Optional[ForensicGraph] = None,
) -> Dict[str, Any]:
    """Run an allowlisted zero-drop live SSH verification probe against a real target host."""
    clean_host = validate_ssh_target(host)
    if clean_host in ("demo-local", "localhost-sim"):
        raise ValueError("Real SSH target host is required for live verification; use Manual Attestation for offline or demo cases.")

    rules = {r["control_id"]: r for r in load_controls()}
    rule = rules.get(control_id)
    if not rule:
        raise ValueError(f"Unknown control_id: {control_id}")

    matched_node: Optional[GraphNode] = None
    if graph is not None:
        summary = evaluate_compliance(graph)
        ctrl = next((c for c in summary.controls if c.control_id == control_id), None)
        if ctrl and ctrl.linked_node_id:
            matched_node = next((n for n in graph.nodes if n.id == ctrl.linked_node_id), None)

    # Probe command is read strictly from controls.yaml allowlist + validated server-side graph paths.
    probe_cmd = resolve_dynamic_live_probe(rule, matched_node)
    if not probe_cmd:
        raise ValueError(f"Control {control_id} has no live SSH probe configured")

    if asyncssh is None:
        raise RuntimeError("asyncssh is not installed")

    ts = datetime.now(timezone.utc).strftime("%H:%M:%SZ")
    async with asyncssh.connect(
        clean_host,
        port=port,
        username=username,
        client_keys=[key_path] if key_path else None,
        password=password,
        known_hosts=resolve_ssh_known_hosts(),
        connect_timeout=10,
    ) as conn:
        res = await conn.run(probe_cmd, check=False)
        out = (res.stdout or "").strip()
        passed = res.exit_status == 0 and "FAIL" not in out
        return {
            "control_id": control_id,
            "status": ComplianceStatus.COMPLY.value if passed else ComplianceStatus.GAP_FOUND.value,
            "verification_mode": "ssh-live",
            "verified_at": ts if passed else None,
            "probe_output": out or f"exit={res.exit_status}",
        }
