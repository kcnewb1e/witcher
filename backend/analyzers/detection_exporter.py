"""Deterministic SOC detection exporter (Suricata, Sigma YAML, STIX 2.1)."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from backend.engine.artifact_models import ArtifactFlowRecord

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _clean_url(url: str) -> str:
    return _CTRL_RE.sub("", (url or "").strip())


def _extract_hosts(rec: ArtifactFlowRecord) -> List[str]:
    hosts: List[str] = []
    seen = set()
    for raw_u in rec.embedded_urls or []:
        u = _clean_url(raw_u)
        if not u:
            continue
        parsed = urlparse(u if "://" in u else f"http://{u}")
        host = (parsed.hostname or "").lower().strip(".")
        if host and host not in ("upx.sf.net", "localhost", "127.0.0.1") and host not in seen:
            seen.add(host)
            hosts.append(host)
    return hosts


def _clean_ips(rec: ArtifactFlowRecord) -> List[Tuple[str, str]]:
    """Return deduplicated (ipv4, port_or_empty) tuples, stripping trailing :port safely."""
    out: List[Tuple[str, str]] = []
    seen = set()
    for raw_ip in rec.embedded_ips or []:
        s = _CTRL_RE.sub("", (raw_ip or "").strip())
        if not s:
            continue
        port = ""
        if ":" in s and s.count(":") == 1:
            host_p, port_p = s.split(":", 1)
            if port_p.isdigit() and 1 <= int(port_p) <= 65535:
                s, port = host_p.strip(), port_p
        if s.startswith(("127.", "0.", "10.", "192.168.")):
            continue
        key = (s, port)
        if s and key not in seen:
            seen.add(key)
            out.append(key)
    return out


def build_suricata_rules(rec: ArtifactFlowRecord) -> str:
    """Generate Suricata 6/7-compliant rules using only standard classification.config classtypes."""
    sid_base = 9100000 + (int(rec.sha256[:4], 16) % 80000) * 10
    lines: List[str] = [
        f"# Witcher Suricata Rules for {rec.case_id} ({rec.filename})",
        f"# SHA256: {rec.sha256}",
    ]
    idx = 0
    for host in _extract_hosts(rec)[:15]:
        idx += 1
        lines.append(
            f'alert tls any any -> any any (msg:"WITCHER {rec.case_id} TLS SNI {host}"; '
            f'flow:to_server,established; tls.sni; content:"{host}"; nocase; endswith; '
            f'classtype:trojan-activity; sid:{sid_base + idx}; rev:1;)'
        )
        idx += 1
        lines.append(
            f'alert http any any -> any any (msg:"WITCHER {rec.case_id} HTTP Host {host}"; '
            f'flow:to_server,established; http.host; content:"{host}"; nocase; '
            f'classtype:trojan-activity; sid:{sid_base + idx}; rev:1;)'
        )
    for ip, port in _clean_ips(rec)[:15]:
        idx += 1
        dst_port = port if port else "any"
        proto = "tcp" if port else "ip"
        port_lbl = f" port {port}" if port else ""
        lines.append(
            f'alert {proto} any any -> {ip} {dst_port} (msg:"WITCHER {rec.case_id} Outbound IP {ip}{port_lbl}"; '
            f'classtype:trojan-activity; sid:{sid_base + idx}; rev:1;)'
        )
    caps = {c.indicator for c in (rec.capabilities or [])}
    if "teamcity_xstream_rce" in caps:
        idx += 1
        lines.append(
            f'alert http any any -> any any (msg:"WITCHER {rec.case_id} TeamCity CVE-2026-63077 Attempt"; '
            f'flow:to_server,established; http.uri; content:"/app/agents/v1/commands/error"; '
            f'classtype:attempted-admin; sid:{sid_base + idx}; rev:1;)'
        )
    if "clickfix_lure" in caps:
        idx += 1
        lines.append(
            f'alert http any any -> any any (msg:"WITCHER {rec.case_id} ClickFix Beacon"; '
            f'flow:to_server,established; http.uri; content:"/b.gif?e="; '
            f'classtype:trojan-activity; sid:{sid_base + idx}; rev:1;)'
        )
    if idx == 0:
        lines.append("# No routable network indicators or signatured exploit URIs found.")
    return "\n".join(lines) + "\n"


def build_sigma_rule(rec: ArtifactFlowRecord) -> str:
    """Generate strict Sigma 2.x multi-document YAML separated by logsource category.

    Never mixes process_creation fields (Hashes/CommandLine) with network_connection
    fields (DestinationHostname/DestinationIp) in the same rule.
    """
    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    hosts = _extract_hosts(rec)[:10]
    ips = _clean_ips(rec)[:10]
    caps = {c.indicator for c in (rec.capabilities or [])}
    cmd_terms: List[str] = []
    if "xmrig_config_template" in caps:
        cmd_terms.extend(["--donate-level", "randomx"])
    if "nodejs_dropper_template" in caps:
        cmd_terms.extend(["onenote_", "linux_amd64_"])

    tags = ["attack.execution"]
    for c in rec.capabilities or []:
        if c.mitre:
            tag = f"attack.{c.mitre.lower()}"
            if tag not in tags:
                tags.append(tag)

    level = "critical" if rec.risk_score >= 85 else ("high" if rec.risk_score >= 60 else "medium")
    docs: List[str] = []

    # Rule 1: process_creation (hash + real CLI terms only)
    proc_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"witcher:sigma:proc:{rec.sha256}"))
    proc_lines: List[str] = [
        f"title: Witcher Process Detection - {rec.case_id} ({rec.file_kind})",
        f"id: {proc_id}",
        "status: experimental",
        f"description: Auto-generated Sigma process rule for {rec.filename} (SHA256 {rec.sha256})",
        "author: Witcher Artifact Flow",
        f"date: {date_str}",
        "tags:",
    ]
    proc_lines.extend(f"  - {t}" for t in tags[:10])
    proc_lines.extend([
        "logsource:",
        "  category: process_creation",
        "detection:",
        "  selection_hash:",
        f"    Hashes|contains: '{rec.sha256}'",
    ])
    proc_cond = ["selection_hash"]
    if cmd_terms:
        proc_lines.append("  selection_cmd:")
        proc_lines.append("    CommandLine|contains:")
        proc_lines.extend(f"      - '{term}'" for term in cmd_terms)
        proc_cond.append("selection_cmd")
    proc_lines.extend([
        f"  condition: {' or '.join(proc_cond)}",
        "falsepositives:",
        "  - Unknown",
        f"level: {level}",
    ])
    docs.append("\n".join(proc_lines))

    # Rule 2: network_connection (hostnames/IPs only, valid per Sigma schema)
    if hosts or ips:
        net_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"witcher:sigma:net:{rec.sha256}"))
        net_lines: List[str] = [
            f"title: Witcher Network Detection - {rec.case_id} ({rec.file_kind})",
            f"id: {net_id}",
            "status: experimental",
            f"description: Auto-generated Sigma network rule for {rec.filename} (SHA256 {rec.sha256})",
            "author: Witcher Artifact Flow",
            f"date: {date_str}",
            "tags:",
        ]
        net_lines.extend(f"  - {t}" for t in tags[:10])
        net_lines.extend([
            "logsource:",
            "  category: network_connection",
            "detection:",
        ])
        net_cond: List[str] = []
        if hosts:
            net_lines.append("  selection_host:")
            net_lines.append("    DestinationHostname|endswith:")
            net_lines.extend(f"      - '{h}'" for h in hosts)
            net_cond.append("selection_host")
        if ips:
            net_lines.append("  selection_ip:")
            net_lines.append("    DestinationIp:")
            net_lines.extend(f"      - '{ip}'" for ip, _ in ips)
            net_cond.append("selection_ip")
        net_lines.extend([
            f"  condition: {' or '.join(net_cond)}",
            "falsepositives:",
            "  - Unknown",
            f"level: {level}",
        ])
        docs.append("\n".join(net_lines))

    return "\n---\n".join(docs) + "\n"


def build_stix_bundle(rec: ArtifactFlowRecord) -> str:
    """Generate a strict STIX 2.1 JSON bundle with valid indicator -> indicates -> malware relationships."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    malware_id = f"malware--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:mal:{rec.sha256}')}"
    hash_ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:sha:{rec.sha256}')}"
    objects: List[Dict[str, Any]] = [
        {
            "type": "malware",
            "spec_version": "2.1",
            "id": malware_id,
            "created": now,
            "modified": now,
            "name": f"{rec.case_id}:{rec.filename}",
            "is_family": False,
            "malware_types": ["unknown"],
            "description": (rec.what_is_it or rec.file_kind)[:500],
        },
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": hash_ind_id,
            "created": now,
            "modified": now,
            "name": f"File SHA-256 ({rec.case_id})",
            "indicator_types": ["malicious-activity"],
            "pattern_type": "stix",
            "pattern": f"[file:hashes.'SHA-256' = '{rec.sha256}']",
            "valid_from": now,
        },
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:rel:sha:{rec.sha256}')}",
            "created": now,
            "modified": now,
            "relationship_type": "indicates",
            "source_ref": hash_ind_id,
            "target_ref": malware_id,
        },
    ]
    for host in _extract_hosts(rec)[:15]:
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:dom:{rec.case_id}:{host}')}"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": now,
            "modified": now,
            "name": f"Domain {host}",
            "indicator_types": ["malicious-activity"],
            "pattern_type": "stix",
            "pattern": f"[domain-name:value = '{host}']",
            "valid_from": now,
        })
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:rel:dom:{rec.sha256}:{host}')}",
            "created": now,
            "modified": now,
            "relationship_type": "indicates",
            "source_ref": ind_id,
            "target_ref": malware_id,
        })
    for ip, port in _clean_ips(rec)[:15]:
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:ip:{rec.case_id}:{ip}:{port}')}"
        pattern = (
            f"[ipv4-addr:value = '{ip}' AND network-traffic:dst_port = {port}]"
            if port
            else f"[ipv4-addr:value = '{ip}']"
        )
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": now,
            "modified": now,
            "name": f"IPv4 {ip}" + (f":{port}" if port else ""),
            "indicator_types": ["malicious-activity"],
            "pattern_type": "stix",
            "pattern": pattern,
            "valid_from": now,
        })
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:rel:ip:{rec.sha256}:{ip}:{port}')}",
            "created": now,
            "modified": now,
            "relationship_type": "indicates",
            "source_ref": ind_id,
            "target_ref": malware_id,
        })
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:bundle:{rec.case_id}:{rec.sha256}')}",
        "objects": objects,
    }
    return json.dumps(bundle, indent=2)


def export_detections(rec: ArtifactFlowRecord, fmt: str) -> Tuple[str, str, str]:
    """Return (content, media_type, extension) for suricata, sigma, or stix."""
    f = (fmt or "suricata").lower().strip()
    if f == "sigma":
        return build_sigma_rule(rec), "text/yaml; charset=utf-8", "yml"
    if f == "stix":
        return build_stix_bundle(rec), "application/json; charset=utf-8", "stix.json"
    return build_suricata_rules(rec), "text/plain; charset=utf-8", "rules"
