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


def _clean_ips(rec: ArtifactFlowRecord) -> List[str]:
    return [i.strip() for i in (rec.embedded_ips or []) if i and not i.strip().startswith(("127.", "0.", "10.", "192.168."))]


def build_suricata_rules(rec: ArtifactFlowRecord) -> str:
    """Generate copy-paste Suricata rules for recovered domains, IPs, and exploit indicators."""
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
            f'tls.sni; content:"{host}"; nocase; endswith; '
            f'classtype:trojan-activity; sid:{sid_base + idx}; rev:1;)'
        )
        idx += 1
        lines.append(
            f'alert http any any -> any any (msg:"WITCHER {rec.case_id} HTTP Host {host}"; '
            f'http.host; content:"{host}"; nocase; '
            f'classtype:trojan-activity; sid:{sid_base + idx}; rev:1;)'
        )
    for ip in _clean_ips(rec)[:15]:
        idx += 1
        lines.append(
            f'alert ip any any -> {ip} any (msg:"WITCHER {rec.case_id} Outbound IP {ip}"; '
            f'classtype:command-and-control; sid:{sid_base + idx}; rev:1;)'
        )
    caps = {c.indicator for c in (rec.capabilities or [])}
    if "teamcity_xstream_rce" in caps:
        idx += 1
        lines.append(
            f'alert http any any -> any any (msg:"WITCHER {rec.case_id} TeamCity CVE-2026-63077 Attempt"; '
            f'http.uri; content:"/app/agents/v1/commands/error"; '
            f'classtype:attempted-admin; sid:{sid_base + idx}; rev:1;)'
        )
    if "clickfix_lure" in caps:
        idx += 1
        lines.append(
            f'alert http any any -> any any (msg:"WITCHER {rec.case_id} ClickFix Beacon"; '
            f'http.uri; content:"/b.gif?e="; '
            f'classtype:social-engineering; sid:{sid_base + idx}; rev:1;)'
        )
    if idx == 0:
        lines.append("# No routable network indicators or signatured exploit URIs found.")
    return "\n".join(lines) + "\n"


def build_sigma_rule(rec: ArtifactFlowRecord) -> str:
    """Generate a Sigma YAML detection rule from artifact hashes, capabilities, and hosts."""
    rule_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"witcher:{rec.sha256}"))
    date_str = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    hosts = _extract_hosts(rec)[:10]
    caps = {c.indicator for c in (rec.capabilities or [])}
    cmd_terms: List[str] = []
    if "xmrig_config_template" in caps:
        cmd_terms.extend(["--donate-level", "randomx"])
    if "nodejs_dropper_template" in caps:
        cmd_terms.extend(["onenote_", "linux_amd64_"])
    if "clickfix_lure" in caps:
        cmd_terms.append("/b.gif?e=")

    tags = ["attack.execution"]
    for c in rec.capabilities or []:
        if c.mitre:
            tag = f"attack.{c.mitre.lower()}"
            if tag not in tags:
                tags.append(tag)

    level = "critical" if rec.risk_score >= 85 else ("high" if rec.risk_score >= 60 else "medium")
    lines: List[str] = [
        f"title: Witcher Detection - {rec.case_id} ({rec.file_kind})",
        f"id: {rule_id}",
        "status: experimental",
        f"description: Auto-generated Sigma rule for {rec.filename} (SHA256 {rec.sha256})",
        "author: Witcher Artifact Flow",
        f"date: {date_str}",
        "tags:",
    ]
    for t in tags[:10]:
        lines.append(f"  - {t}")
    lines.extend([
        "logsource:",
        "  category: process_creation" if cmd_terms or not hosts else "  category: network_connection",
        "detection:",
        "  selection_hash:",
        f"    Hashes|contains: '{rec.sha256}'",
    ])
    cond_parts = ["selection_hash"]
    if hosts:
        lines.append("  selection_net:")
        lines.append("    DestinationHostname|endswith:")
        for h in hosts:
            lines.append(f"      - '{h}'")
        cond_parts.append("selection_net")
    if cmd_terms:
        lines.append("  selection_cmd:")
        lines.append("    CommandLine|contains:")
        for term in cmd_terms:
            lines.append(f"      - '{term}'")
        cond_parts.append("selection_cmd")
    lines.append(f"  condition: {' or '.join(cond_parts)}")
    lines.append(f"level: {level}")
    return "\n".join(lines) + "\n"


def build_stix_bundle(rec: ArtifactFlowRecord) -> str:
    """Generate a STIX 2.1 JSON bundle containing malware, indicator, and relationship objects."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    malware_id = f"malware--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:mal:{rec.sha256}')}"
    objects: List[Dict[str, Any]] = [
        {
            "type": "malware",
            "spec_version": "2.1",
            "id": malware_id,
            "created": now,
            "modified": now,
            "name": f"{rec.case_id}:{rec.filename}",
            "is_family": False,
            "description": (rec.what_is_it or rec.file_kind)[:500],
        },
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:sha:{rec.sha256}')}",
            "created": now,
            "modified": now,
            "name": f"File SHA-256 ({rec.case_id})",
            "pattern_type": "stix",
            "pattern": f"[file:hashes.'SHA-256' = '{rec.sha256}']",
            "valid_from": now,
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
            "pattern_type": "stix",
            "pattern": f"[domain-name:value = '{host}']",
            "valid_from": now,
        })
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:rel:{rec.sha256}:{host}')}",
            "created": now,
            "modified": now,
            "relationship_type": "communicates-with",
            "source_ref": malware_id,
            "target_ref": ind_id,
        })
    for ip in _clean_ips(rec)[:15]:
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:ip:{rec.case_id}:{ip}')}"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": now,
            "modified": now,
            "name": f"IPv4 {ip}",
            "pattern_type": "stix",
            "pattern": f"[ipv4-addr:value = '{ip}']",
            "valid_from": now,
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
