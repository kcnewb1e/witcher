"""Deterministic SOC detection exporter (Suricata 6/7, Sigma 2.x YAML, STIX 2.1).

Strictly sanitizes/validates all extracted filenames, hosts, IPv4 addresses, and tags
to prevent rule/YAML/pattern injection from untrusted malware strings.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

import yaml

from backend.analyzers.ioc_classifier import is_noise_xml_url
from backend.engine.artifact_models import ArtifactFlowRecord

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_FQDN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_MITRE_RE = re.compile(r"^[Tt]\d{4}(?:\.\d{3})?$")
_NOISE_MARKER_HOSTS = {"upx.sf.net", "localhost", "w3.org", "www.w3.org", "schemas.xmlsoap.org", "schemas.microsoft.com"}


def _clean_text(val: str, max_len: int = 160) -> str:
    return _CTRL_RE.sub(" ", (val or "").strip())[:max_len]


def _escape_suricata(val: str) -> str:
    """Escape characters that can break or inject Suricata rule strings/options."""
    return _clean_text(val).replace("\\", "\\\\").replace('"', "").replace(";", "")


def _escape_stix_str(val: str) -> str:
    """Escape backslash and single quote inside STIX 2.1 single-quoted literals."""
    return _CTRL_RE.sub("", (val or "").strip()).replace("\\", "\\\\").replace("'", "\\'")


def _extract_hosts(rec: ArtifactFlowRecord, include_noise: bool = False) -> List[str]:
    hosts: List[str] = []
    seen = set()
    for raw_u in rec.embedded_urls or []:
        u = _CTRL_RE.sub("", (raw_u or "").strip())
        if not u:
            continue
        if not include_noise and is_noise_xml_url(u):
            continue
        parsed = urlparse(u if "://" in u else f"http://{u}")
        host = (parsed.hostname or "").lower().strip(".")
        if not host or host in seen:
            continue
        if not include_noise and (host in _NOISE_MARKER_HOSTS or host.endswith(".w3.org")):
            continue
        if not _FQDN_RE.match(host):
            continue
        seen.add(host)
        hosts.append(host)
    return hosts


def _clean_ips(rec: ArtifactFlowRecord) -> List[Tuple[str, str]]:
    """Return validated public (ipv4, port_or_empty) tuples."""
    out: List[Tuple[str, str]] = []
    seen = set()
    for raw_ip in rec.embedded_ips or []:
        s = _CTRL_RE.sub("", (raw_ip or "").strip())
        if not s:
            continue
        port = ""
        if ":" in s and s.count(":") == 1:
            host_p, port_p = s.split(":", 1)
            if not (port_p.isdigit() and 1 <= int(port_p) <= 65535):
                continue
            s, port = host_p.strip(), port_p
        try:
            addr = ipaddress.IPv4Address(s)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
            continue
        ip_str = str(addr)
        key = (ip_str, port)
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def build_suricata_rules(rec: ArtifactFlowRecord, include_noise: bool = False) -> str:
    """Generate Suricata 6/7-compliant rules using only standard classification.config classtypes."""
    sid_base = 9100000 + (int(rec.sha256[:4], 16) % 80000) * 10
    safe_case = _escape_suricata(rec.case_id)
    safe_file = _clean_text(rec.filename, 120)
    safe_sha = re.sub(r"[^0-9a-fA-F]", "", rec.sha256 or "")[:64]
    lines: List[str] = [
        f"# Witcher Suricata Rules for {safe_case} ({safe_file})",
        f"# SHA256: {safe_sha}",
    ]
    idx = 0
    for host in _extract_hosts(rec, include_noise=include_noise)[:15]:
        idx += 1
        lines.append(
            f'alert tls any any -> any any (msg:"WITCHER {safe_case} TLS SNI {host}"; '
            f'flow:to_server,established; tls.sni; content:"{host}"; nocase; endswith; '
            f'classtype:trojan-activity; sid:{sid_base + idx}; rev:1;)'
        )
        idx += 1
        lines.append(
            f'alert http any any -> any any (msg:"WITCHER {safe_case} HTTP Host {host}"; '
            f'flow:to_server,established; http.host; content:"{host}"; nocase; bsize:{len(host)}; '
            f'classtype:trojan-activity; sid:{sid_base + idx}; rev:1;)'
        )
    for ip, port in _clean_ips(rec)[:15]:
        idx += 1
        dst_port = port if port else "any"
        proto = "tcp" if port else "ip"
        port_lbl = f" port {port}" if port else ""
        lines.append(
            f'alert {proto} any any -> {ip} {dst_port} (msg:"WITCHER {safe_case} Outbound IP {ip}{port_lbl}"; '
            f'classtype:trojan-activity; sid:{sid_base + idx}; rev:1;)'
        )
    caps = {c.indicator for c in (rec.capabilities or [])}
    if "teamcity_xstream_rce" in caps:
        idx += 1
        lines.append(
            f'alert http any any -> any any (msg:"WITCHER {safe_case} TeamCity CVE-2026-63077 Attempt"; '
            f'flow:to_server,established; http.uri; content:"/app/agents/v1/commands/error"; '
            f'classtype:attempted-admin; sid:{sid_base + idx}; rev:1;)'
        )
    if "clickfix_lure" in caps:
        idx += 1
        lines.append(
            f'alert http any any -> any any (msg:"WITCHER {safe_case} ClickFix Beacon"; '
            f'flow:to_server,established; http.uri; content:"/b.gif?e="; '
            f'classtype:trojan-activity; sid:{sid_base + idx}; rev:1;)'
        )
    if idx == 0:
        lines.append("# No routable network indicators or signatured exploit URIs found.")
    return "\n".join(lines) + "\n"


def build_sigma_rule(rec: ArtifactFlowRecord, include_noise: bool = False) -> str:
    """Generate strict Sigma 2.x multi-document YAML safely via yaml.safe_dump()."""
    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    hosts = _extract_hosts(rec, include_noise=include_noise)[:10]
    ips = _clean_ips(rec)[:10]
    caps = {c.indicator for c in (rec.capabilities or [])}
    cmd_terms: List[str] = []
    if "xmrig_config_template" in caps:
        cmd_terms.extend(["--donate-level", "randomx"])
    if "nodejs_dropper_template" in caps:
        cmd_terms.extend(["onenote_", "linux_amd64_"])

    tags: List[str] = ["attack.execution"]
    for c in rec.capabilities or []:
        m = (c.mitre or "").strip()
        if _MITRE_RE.match(m):
            tag = f"attack.{m.lower()}"
            if tag not in tags:
                tags.append(tag)

    safe_case = _clean_text(rec.case_id, 40)
    safe_kind = _clean_text(rec.file_kind, 60)
    safe_file = _clean_text(rec.filename, 120)
    safe_sha = re.sub(r"[^0-9a-fA-F]", "", rec.sha256 or "")[:64]
    level = "critical" if rec.risk_score >= 85 else ("high" if rec.risk_score >= 60 else "medium")

    docs: List[Dict[str, Any]] = []

    proc_det: Dict[str, Any] = {"selection_hash": {"Hashes|contains": safe_sha}}
    proc_cond = ["selection_hash"]
    if cmd_terms:
        proc_det["selection_cmd"] = {"CommandLine|contains": cmd_terms}
        proc_cond.append("selection_cmd")
    proc_det["condition"] = " or ".join(proc_cond)
    docs.append({
        "title": f"Witcher Process Detection - {safe_case} ({safe_kind})",
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"witcher:sigma:proc:{safe_sha}")),
        "status": "experimental",
        "description": f"Auto-generated Sigma process rule for {safe_file} (SHA256 {safe_sha})",
        "author": "Witcher Artifact Flow",
        "date": date_str,
        "tags": tags[:10],
        "logsource": {"category": "process_creation"},
        "detection": proc_det,
        "falsepositives": ["Unknown"],
        "level": level,
    })

    if hosts or ips:
        net_det: Dict[str, Any] = {}
        net_cond: List[str] = []
        if hosts:
            net_det["selection_host"] = {"DestinationHostname|endswith": hosts}
            net_cond.append("selection_host")
        if ips:
            net_det["selection_ip"] = {"DestinationIp": [ip for ip, _ in ips]}
            net_cond.append("selection_ip")
        net_det["condition"] = " or ".join(net_cond)
        docs.append({
            "title": f"Witcher Network Detection - {safe_case} ({safe_kind})",
            "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"witcher:sigma:net:{safe_sha}")),
            "status": "experimental",
            "description": f"Auto-generated Sigma network rule for {safe_file} (SHA256 {safe_sha})",
            "author": "Witcher Artifact Flow",
            "date": date_str,
            "tags": tags[:10],
            "logsource": {"category": "network_connection"},
            "detection": net_det,
            "falsepositives": ["Unknown"],
            "level": level,
        })

    return "\n---\n".join(yaml.safe_dump(doc, sort_keys=False, allow_unicode=False).strip() for doc in docs) + "\n"


def build_stix_bundle(rec: ArtifactFlowRecord, include_noise: bool = False) -> str:
    """Generate a strict STIX 2.1 JSON bundle with escaped literals and valid indicates relationships."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    safe_sha = re.sub(r"[^0-9a-fA-F]", "", rec.sha256 or "")[:64]
    malware_id = f"malware--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:mal:{safe_sha}')}"
    hash_ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:sha:{safe_sha}')}"
    objects: List[Dict[str, Any]] = [
        {
            "type": "malware",
            "spec_version": "2.1",
            "id": malware_id,
            "created": now,
            "modified": now,
            "name": f"{_clean_text(rec.case_id, 40)}:{_clean_text(rec.filename, 120)}",
            "is_family": False,
            "malware_types": ["unknown"],
            "description": _clean_text(rec.what_is_it or rec.file_kind, 500),
        },
        {
            "type": "indicator",
            "spec_version": "2.1",
            "id": hash_ind_id,
            "created": now,
            "modified": now,
            "name": f"File SHA-256 ({_clean_text(rec.case_id, 40)})",
            "description": f"SHA-256 file hash extracted from {_clean_text(rec.filename, 120)}",
            "indicator_types": ["malicious-activity"],
            "pattern_type": "stix",
            "pattern": f"[file:hashes.'SHA-256' = '{_escape_stix_str(safe_sha)}']",
            "valid_from": now,
        },
        {
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:rel:sha:{safe_sha}')}",
            "created": now,
            "modified": now,
            "relationship_type": "indicates",
            "source_ref": hash_ind_id,
            "target_ref": malware_id,
        },
    ]
    for host in _extract_hosts(rec, include_noise=include_noise)[:15]:
        esc_h = _escape_stix_str(host)
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:dom:{rec.case_id}:{host}')}"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": now,
            "modified": now,
            "name": f"Domain {host}",
            "description": f"Domain extracted statically from {_clean_text(rec.case_id, 40)}",
            "indicator_types": ["malicious-activity"],
            "pattern_type": "stix",
            "pattern": f"[domain-name:value = '{esc_h}']",
            "valid_from": now,
        })
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:rel:dom:{safe_sha}:{host}')}",
            "created": now,
            "modified": now,
            "relationship_type": "indicates",
            "source_ref": ind_id,
            "target_ref": malware_id,
        })
    for ip, port in _clean_ips(rec)[:15]:
        esc_ip = _escape_stix_str(ip)
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:ip:{rec.case_id}:{ip}:{port}')}"
        pattern = (
            f"[ipv4-addr:value = '{esc_ip}' AND network-traffic:dst_port = {int(port)}]"
            if port
            else f"[ipv4-addr:value = '{esc_ip}']"
        )
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": now,
            "modified": now,
            "name": f"IPv4 {ip}" + (f":{port}" if port else ""),
            "description": f"Public IPv4 endpoint extracted statically from {_clean_text(rec.case_id, 40)}",
            "indicator_types": ["malicious-activity"],
            "pattern_type": "stix",
            "pattern": pattern,
            "valid_from": now,
        })
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:rel:ip:{safe_sha}:{ip}:{port}')}",
            "created": now,
            "modified": now,
            "relationship_type": "indicates",
            "source_ref": ind_id,
            "target_ref": malware_id,
        })
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(uuid.NAMESPACE_URL, f'witcher:bundle:{rec.case_id}:{safe_sha}')}",
        "objects": objects,
    }
    return json.dumps(bundle, indent=2)


def export_detections(rec: ArtifactFlowRecord, fmt: str, include_noise: bool = False) -> Tuple[str, str, str]:
    """Return (content, media_type, extension) for suricata, sigma, or stix."""
    f = (fmt or "suricata").lower().strip()
    if f == "sigma":
        return build_sigma_rule(rec, include_noise=include_noise), "text/yaml; charset=utf-8", "yml"
    if f == "stix":
        return build_stix_bundle(rec, include_noise=include_noise), "application/json; charset=utf-8", "stix.json"
    return build_suricata_rules(rec, include_noise=include_noise), "text/plain; charset=utf-8", "rules"
