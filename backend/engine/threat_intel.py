"""Hybrid Threat Intelligence, Behavioral C2 Rating, On-Demand DNS/DGA, and Cross-Case IP Relations."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import os
import re
import socket
import threading
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx

from backend.storage import WitcherStore
from .models import ForensicGraph, KillChainStage, NodeType

_INTEL_LOCK = threading.Lock()
_INTEL_CONFIG: Optional[Dict[str, Any]] = None

_RFC1918_OR_SPECIAL = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_RFC5737_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

_HIGH_RISK_TLDS = (".top", ".xyz", ".tk", ".ru", ".cn", ".pw", ".cc", ".buzz", ".click", ".gq", ".cf", ".ml")


def _load_intel_config(store: Optional[WitcherStore] = None) -> Dict[str, Any]:
    global _INTEL_CONFIG
    with _INTEL_LOCK:
        if _INTEL_CONFIG is None:
            cfg: Dict[str, Any] = {
                "abuseipdb_key": os.getenv("ABUSEIPDB_API_KEY", "").strip(),
                "virustotal_key": os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
                "external_enabled": os.getenv("WITCHER_THREAT_INTEL_EXTERNAL", "false").lower() == "true",
            }
            if store is not None:
                raw = store.get_meta("threat_intel_config")
                if raw:
                    try:
                        saved = json.loads(raw)
                        if isinstance(saved, dict):
                            cfg["external_enabled"] = bool(saved.get("external_enabled", cfg["external_enabled"]))
                    except Exception:
                        pass
            _INTEL_CONFIG = cfg
        return dict(_INTEL_CONFIG)


def _mask_secret(val: str) -> str:
    if not val:
        return ""
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}...{val[-4:]}"


def get_public_intel_config(store: Optional[WitcherStore] = None) -> Dict[str, Any]:
    cfg = _load_intel_config(store)
    return {
        "external_enabled": bool(cfg.get("external_enabled")),
        "has_abuseipdb_key": bool(cfg.get("abuseipdb_key")),
        "abuseipdb_preview": _mask_secret(cfg.get("abuseipdb_key", "")),
        "has_virustotal_key": bool(cfg.get("virustotal_key")),
        "virustotal_preview": _mask_secret(cfg.get("virustotal_key", "")),
        "sandbox_url": os.getenv("WITCHER_RE_SANDBOX_URL", "").strip() or "http://re-sandbox:9090",
    }


def update_intel_config(
    store: Optional[WitcherStore] = None,
    external_enabled: Optional[bool] = None,
    abuseipdb_key: Optional[str] = None,
    virustotal_key: Optional[str] = None,
    clear_keys: bool = False,
) -> Dict[str, Any]:
    global _INTEL_CONFIG
    cfg = _load_intel_config(store)
    if clear_keys:
        cfg["abuseipdb_key"] = ""
        cfg["virustotal_key"] = ""
    if external_enabled is not None:
        cfg["external_enabled"] = bool(external_enabled)
    if abuseipdb_key is not None and abuseipdb_key.strip():
        cfg["abuseipdb_key"] = abuseipdb_key.strip()[:256]
    if virustotal_key is not None and virustotal_key.strip():
        cfg["virustotal_key"] = virustotal_key.strip()[:256]
    with _INTEL_LOCK:
        _INTEL_CONFIG = dict(cfg)
    # Persist only non-secret config in SQLite (strictly excluding API tokens per storage policy).
    if store is not None:
        store.set_meta("threat_intel_config", json.dumps({"external_enabled": cfg["external_enabled"]}))
    return get_public_intel_config(store)


def _normalize_indicator(raw: str) -> str:
    """Extract clean IPv4/IPv6 or hostname from URL, ip:port, or node label."""
    val = (raw or "").strip()
    if not val:
        return ""
    if "://" in val:
        val = val.split("://", 1)[1].split("/", 1)[0]
    val = val.split("/", 1)[0].strip()
    # Strip trailing :port for IPv4/hostname while preserving IPv6 brackets
    if val.startswith("[") and "]" in val:
        val = val[1 : val.index("]")]
    elif val.count(":") == 1:
        host_part, port_part = val.rsplit(":", 1)
        if port_part.isdigit():
            val = host_part
    # Fallback regex extraction if analyst passed noisy label like "bash -> 203.0.113.88"
    try:
        ipaddress.ip_address(val)
        return val
    except ValueError:
        pass
    ip_m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", val)
    if ip_m:
        return ip_m.group(1)
    dom_m = re.search(r"\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z]{2,})+)\b", val)
    if dom_m:
        return dom_m.group(1).lower()
    return val


def classify_ip_scope(val: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(_normalize_indicator(val))
        if any(ip_obj in net for net in _RFC5737_DOC_NETS):
            return "rfc5737_doc"
        if ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_reserved or any(ip_obj in net for net in _RFC1918_OR_SPECIAL):
            return "rfc1918_or_special"
        return "public_global"
    except ValueError:
        return "invalid"


def is_public_routable_ip(val: str) -> bool:
    return classify_ip_scope(val) == "public_global"


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def analyze_domain_passive(domain: str) -> Dict[str, Any]:
    """Passive DGA, entropy, and suspicious-TLD check without making outbound DNS queries."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean:
        return {"domain": "", "dga_suspect": False, "entropy": 0.0, "signals": []}
    labels = [lbl for lbl in clean.split(".") if lbl]
    lead = labels[1] if (len(labels) >= 3 and labels[0] == "www") else (labels[0] if labels else clean)
    ent = shannon_entropy(lead)
    digits = sum(1 for c in lead if c.isdigit())
    signals: List[str] = []
    if ent >= 3.6 and len(lead) >= 12:
        signals.append(f"High subdomain Shannon entropy ({ent})")
    if len(lead) >= 24:
        signals.append(f"Long label length ({len(lead)} chars, DNS tunneling/DGA indicator)")
    if lead and (digits / len(lead)) > 0.35 and len(lead) >= 8:
        signals.append("High numeric ratio in hostname label")
    if any(clean.endswith(tld) for tld in _HIGH_RISK_TLDS):
        signals.append("High-risk or commonly abused TLD")
    return {
        "domain": clean,
        "entropy": ent,
        "dga_suspect": bool(signals),
        "signals": signals,
    }


def compute_behavioral_ip_profile(ip: str, graph: ForensicGraph) -> Dict[str, Any]:
    """Compute local DFIR behavioral & C2/DGA risk profile for an IP or domain without prefix collisions."""
    clean_ip = _normalize_indicator(ip)
    try:
        ipaddress.ip_address(clean_ip)
        is_ip_addr = True
    except ValueError:
        is_ip_addr = False

    ip_scope = classify_ip_scope(clean_ip) if is_ip_addr else "domain"
    is_pub = ip_scope == "public_global"
    is_external_routable_or_doc = ip_scope in ("public_global", "rfc5737_doc")

    ip_match_re = re.compile(rf"(?<![\d.]){re.escape(clean_ip)}(?![\d.])") if (clean_ip and is_ip_addr) else None

    def _node_matches(n: Any) -> bool:
        if n.is_noise or not clean_ip:
            return False
        hay = [n.label, n.subtitle, *(ev.snippet for ev in n.evidence)]
        if ip_match_re:
            return any(ip_match_re.search(h or "") for h in hay)
        return any(clean_ip.lower() in (h or "").lower() for h in hay)

    matching = [n for n in graph.nodes if _node_matches(n)]
    total_hits = sum(max(1, n.attempt_count) for n in matching) or 0
    stages = sorted({n.stage.value for n in matching})
    blocked_nodes = [n for n in matching if getattr(n, "outcome", "observed") == "blocked" or "FW_BLOCKED_EGRESS" in n.badges]
    active_nodes = [n for n in matching if n not in blocked_nodes]
    has_exfil = any(n.stage == KillChainStage.EXFILTRATION and "EXFIL_CONFIRMED" in n.badges or (n.stage == KillChainStage.EXFILTRATION and n not in blocked_nodes) for n in matching)
    has_blocked_only = bool(blocked_nodes) and not active_nodes
    has_ingress = any(n.stage == KillChainStage.INITIAL_ACCESS and n not in blocked_nodes for n in matching)
    has_lateral = any(n.stage == KillChainStage.LATERAL_MOVEMENT for n in matching)

    snippets_blob = " ".join(ev.snippet for n in matching for ev in n.evidence).lower()
    exploit_hits = sum(
        1 for kw in ("union select", "into outfile", "../", "pkexec", "curl ", "base64", "split", "shell.php", "eval(", "command_injection")
        if kw in snippets_blob
    )

    explicit_beacon = any(k in snippets_blob for k in ("--beacon", "*/15", "*/2", "curl -sk", "base64 -d"))
    beacon_suspect = (not has_blocked_only) and (explicit_beacon or (":8443" in snippets_blob and total_hits >= 2))

    if not is_ip_addr:
        passive = analyze_domain_passive(clean_ip)
        score = 25
        tags: List[str] = ["Domain / Hostname"]
        if passive.get("dga_suspect"):
            score += 40
            tags.extend(passive.get("signals", [])[:2])
        if has_exfil:
            score += 38
            tags.append("Outbound Exfil / C2 Domain")
        if has_ingress:
            score += 20
            tags.append("Inbound Attack Host")
        if exploit_hits > 0:
            score += min(20, exploit_hits * 7)
            tags.append("Exploit Telemetry Match")
        if beacon_suspect:
            score += 15
            tags.append("Beacon / C2 Cadence")
        score = min(99, score)
        verdict = (
            "High Risk DGA / C2 Domain"
            if score >= 75
            else ("Suspicious Domain" if score >= 50 else "Low Risk / Local Asset")
        )
        note = (
            f"Matched {len(matching)} graph signal(s) (entropy {passive.get('entropy', 0.0)})."
            if matching
            else f"Passive hostname entropy {passive.get('entropy', 0.0)} evaluated against telemetry."
        )
        return {
            "ip": clean_ip,
            "indicator_kind": "domain",
            "is_public": bool("." in clean_ip and not clean_ip.endswith((".local", ".internal", ".lan"))),
            "behavioral_score": score,
            "verdict": verdict,
            "beacon_suspect": beacon_suspect or bool(passive.get("dga_suspect")),
            "hit_count": total_hits,
            "stages": stages,
            "tags": tags,
            "rationale": note,
        }

    if not is_external_routable_or_doc:
        score = 45 if has_lateral else 15
        verdict = "Internal Pivot Host" if has_lateral else "Private / Special Local"
        tags = ["Internal / Special Local IP"]
    elif has_blocked_only:
        score = 52
        tags = ["RFC5737 Test-Net" if ip_scope == "rfc5737_doc" else "Public IPv4", "Blocked Egress Attempt"]
        verdict = "Blocked Outbound Attempt"
    else:
        score = 35
        tags = ["RFC5737 Test-Net" if ip_scope == "rfc5737_doc" else "Public IPv4"]
        if has_exfil:
            score += 40
            tags.append("Outbound Exfil / Egress")
        elif any("OUTBOUND_CONN" in n.badges or "T1071" in n.ttp.mitre for n in active_nodes):
            score += 22
            tags.append("Unverified Outbound Channel")
        if has_ingress:
            score += 25
            tags.append("Inbound Attack Origin")
        if exploit_hits > 0:
            score += min(25, exploit_hits * 8)
            tags.append("Exploit Telemetry Match")
        if beacon_suspect:
            score += 18
            tags.append("Beacon / C2 Pattern")
        if total_hits >= 50:
            score += 10
            tags.append(f"High Probe Volume ({total_hits})")
        score = min(99, score)
        if score >= 80:
            verdict = "High Risk C2 / Attacker"
        elif score >= 60:
            verdict = "Suspicious / Redirector"
        else:
            verdict = "Observed External IP"

    note = (
        f"Behavioral score {score}/100 across {', '.join(stages) or 'no active signals'}."
        + (" Outbound transfer or beacon indicators observed." if (has_exfil or beacon_suspect) else " Evaluated via host telemetry.")
    )
    return {
        "ip": clean_ip,
        "indicator_kind": "ip",
        "is_public": is_pub,
        "ip_scope": ip_scope,
        "behavioral_score": score,
        "verdict": verdict,
        "beacon_suspect": beacon_suspect,
        "hit_count": total_hits,
        "stages": stages,
        "tags": tags,
        "rationale": note,
    }


def _resolve_dns_sync(indicator: str) -> Dict[str, Any]:
    target = (indicator or "").strip()
    try:
        try:
            ipaddress.ip_address(target)
            is_ip = True
        except ValueError:
            is_ip = False

        if is_ip:
            if not is_public_routable_ip(target):
                return {"query": target, "type": "PTR", "records": [], "note": "Skipped external PTR for private/documentation IP"}
            try:
                host_name, aliases, _ = socket.gethostbyaddr(target)
                recs = [host_name] + [a for a in aliases if a != host_name]
                passive = analyze_domain_passive(host_name)
                return {"query": target, "type": "PTR", "records": recs[:4], "domain_analysis": passive, "note": "Reverse DNS resolved"}
            except Exception:
                return {"query": target, "type": "PTR", "records": [], "note": "No PTR record"}
        else:
            passive = analyze_domain_passive(target)
            if "." not in target or target.endswith((".local", ".internal", ".lan")):
                return {"query": target, "type": "A/AAAA", "records": [], "domain_analysis": passive, "note": "Skipped DNS for local/internal hostname"}
            try:
                infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
                ips = sorted({info[4][0].split("%")[0] for info in infos})[:6]
                return {"query": target, "type": "A/AAAA", "records": ips, "domain_analysis": passive, "note": f"Resolved {len(ips)} IP(s)"}
            except Exception:
                return {"query": target, "type": "A/AAAA", "records": [], "domain_analysis": passive, "note": "Unresolved / NXDOMAIN"}
    except Exception:
        return {"query": target, "type": "ERROR", "records": [], "note": "DNS resolution error"}


async def inspect_dns_on_demand(indicator: str, store: Optional[WitcherStore] = None, force_live: bool = True) -> Dict[str, Any]:
    """Perform bounded on-demand DNS lookup with SQLite cache (never auto-triggered during ingest)."""
    clean = (indicator or "").strip()
    if not clean:
        return {"query": "", "records": [], "note": "Empty indicator"}
    cache_key = f"dns:{clean.lower()}"
    if store is not None and not force_live:
        cached = store.get_intel_cache(cache_key)
        if cached:
            try:
                return json.loads(cached[0])
            except Exception:
                pass
    if not force_live:
        return {"query": clean, "type": "PASSIVE", "records": [], "domain_analysis": analyze_domain_passive(clean), "note": "Passive mode (click Lookup DNS to resolve)"}
    res = await asyncio.to_thread(_resolve_dns_sync, clean)
    if store is not None:
        store.set_intel_cache(cache_key, "dns", json.dumps(res), datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    return res


async def rate_ip_hybrid(
    ip: str,
    graph: ForensicGraph,
    store: Optional[WitcherStore] = None,
    use_external: bool = False,
    include_dns: bool = False,
) -> Dict[str, Any]:
    """Combine behavioral C2/DGA telemetry rating, cached external Threat Intel, and optional on-demand DNS."""
    profile = compute_behavioral_ip_profile(ip, graph)
    cfg = _load_intel_config(store)
    external_result: Dict[str, Any] = {"checked": False, "source": "local-behavioral"}
    is_domain = profile.get("indicator_kind") == "domain"

    if use_external and profile["is_public"] and profile["ip"]:
        cache_key = f"{'dom' if is_domain else 'ip'}:{profile['ip']}"
        cached = store.get_intel_cache(cache_key) if store else None
        fresh_hit = False
        if cached:
            try:
                ts = datetime.strptime(cached[1][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) - ts < timedelta(hours=24):
                    external_result = json.loads(cached[0])
                    fresh_hit = True
            except Exception:
                pass

        if not fresh_hit:
            ab_key = cfg.get("abuseipdb_key", "")
            vt_key = cfg.get("virustotal_key", "")
            if (ab_key and not is_domain) or vt_key:
                ext_data: Dict[str, Any] = {"checked": True, "providers": []}
                async with httpx.AsyncClient(timeout=4.5, follow_redirects=False) as client:
                    if ab_key and not is_domain:
                        try:
                            r = await client.get(
                                "https://api.abuseipdb.com/api/v2/check",
                                params={"ipAddress": profile["ip"], "maxAgeInDays": "90"},
                                headers={"Key": ab_key, "Accept": "application/json"},
                            )
                            if r.status_code == 200:
                                d = r.json().get("data", {})
                                ext_data["providers"].append("AbuseIPDB")
                                ext_data["abuse_confidence"] = d.get("abuseConfidenceScore")
                                ext_data["isp"] = d.get("isp")
                                ext_data["country"] = d.get("countryCode")
                                ext_data["usage_type"] = d.get("usageType")
                                ext_data["is_tor"] = d.get("isTor")
                        except Exception as exc:
                            ext_data["abuseipdb_error"] = type(exc).__name__
                    if vt_key:
                        vt_path = f"domains/{profile['ip']}" if is_domain else f"ip_addresses/{profile['ip']}"
                        try:
                            r = await client.get(
                                f"https://www.virustotal.com/api/v3/{vt_path}",
                                headers={"x-apikey": vt_key},
                            )
                            if r.status_code == 200:
                                attr = r.json().get("data", {}).get("attributes", {})
                                stats = attr.get("last_analysis_stats", {})
                                ext_data["providers"].append("VirusTotal")
                                ext_data["vt_malicious"] = stats.get("malicious", 0)
                                ext_data["vt_suspicious"] = stats.get("suspicious", 0)
                                ext_data["asn"] = attr.get("asn")
                                ext_data["as_owner"] = attr.get("as_owner")
                        except Exception as exc:
                            ext_data["virustotal_error"] = type(exc).__name__
                external_result = ext_data
                if store is not None and ext_data.get("providers"):
                    store.set_intel_cache(
                        cache_key,
                        "dom" if is_domain else "ip",
                        json.dumps(ext_data),
                        datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    )
            else:
                external_result = {
                    "checked": False,
                    "source": "local-behavioral",
                    "note": "No AbuseIPDB/VirusTotal key configured; using behavioral C2 & SQLite correlation.",
                }

    # Combine behavioral score & external reputation without letting clean AWS/Cloud score mask confirmed C2
    combined_score = profile["behavioral_score"]
    ab_score = external_result.get("abuse_confidence")
    vt_mal = external_result.get("vt_malicious")
    if isinstance(ab_score, (int, float)):
        combined_score = max(combined_score, int(ab_score))
        if ab_score == 0 and profile["behavioral_score"] >= 75:
            profile["tags"].append("Clean-IP Redirector Alert (AbuseIPDB=0)")
    if isinstance(vt_mal, int) and vt_mal > 0:
        combined_score = max(combined_score, min(99, 60 + vt_mal * 6))

    dns_info = await inspect_dns_on_demand(profile["ip"], store=store, force_live=include_dns)
    return {
        **profile,
        "combined_score": combined_score,
        "external_intel": external_result,
        "dns": dns_info,
    }


def _ipv4_subnet24(ip: str) -> Optional[str]:
    try:
        obj = ipaddress.ip_address((ip or "").strip())
        if isinstance(obj, ipaddress.IPv4Address) and classify_ip_scope(str(obj)) in ("public_global", "rfc5737_doc"):
            parts = str(obj).split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except ValueError:
        pass
    return None


def find_ip_and_ioc_relations(case_id: str, store: WitcherStore) -> Dict[str, Any]:
    """Discover intra-case subnet /24 clusters and cross-case shared IPs, domains, and SHA-256 artifacts."""
    all_cases = store.load_all_cases()
    target = next((g for g in all_cases if g.case_id == case_id), None)
    if target is None:
        return {"case_id": case_id, "subnet_clusters": [], "cross_case_ips": [], "cross_case_hashes": []}

    target_ips: Dict[str, Dict[str, Any]] = {}
    subnet_map: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    for n in target.nodes:
        if n.is_noise:
            continue
        if n.node_type == NodeType.EXTERNAL_IP and classify_ip_scope(n.label) in ("public_global", "rfc5737_doc"):
            ip_val = n.label.strip()
            target_ips[ip_val] = {"ip": ip_val, "stage": n.stage.value, "label": n.label}
            sub = _ipv4_subnet24(ip_val)
            if sub:
                subnet_map[sub].append({"ip": ip_val, "stage": n.stage.value, "node_id": n.id})

    target_hashes = {
        v: k for k, v in target.artifacts_manifest.items() if v and len(v) == 64
    }

    cross_ip_hits: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    cross_hash_hits: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    cross_case_subnets: set[str] = set()
    for other in all_cases:
        if other.case_id == case_id or (not target.is_demo and other.is_demo):
            continue
        other_pub_ips = {
            n.label.strip(): n.stage.value
            for n in other.nodes
            if not n.is_noise and n.node_type == NodeType.EXTERNAL_IP and classify_ip_scope(n.label) in ("public_global", "rfc5737_doc")
        }
        for ip_val in target_ips:
            if ip_val in other_pub_ips:
                cross_ip_hits[ip_val].append({
                    "case_id": other.case_id,
                    "title": other.title,
                    "hosts": ", ".join(other.target_hosts),
                    "stage": other_pub_ips[ip_val],
                })
            else:
                sub_t = _ipv4_subnet24(ip_val)
                for o_ip, o_stg in other_pub_ips.items():
                    if sub_t and _ipv4_subnet24(o_ip) == sub_t:
                        cross_case_subnets.add(sub_t)
                        cross_ip_hits[ip_val].append({
                            "case_id": other.case_id,
                            "title": other.title,
                            "hosts": ", ".join(other.target_hosts),
                            "stage": f"{o_stg} (shared {sub_t}: {o_ip})",
                        })

        for stream, digest in other.artifacts_manifest.items():
            if digest in target_hashes:
                cross_hash_hits[digest].append({
                    "case_id": other.case_id,
                    "stream": stream,
                    "hosts": ", ".join(other.target_hosts),
                })

    subnet_clusters = [
        {"subnet": sub, "members": members}
        for sub, members in subnet_map.items()
        if len(members) >= 2 or sub in cross_case_subnets
    ]
    cross_case_ips = [
        {"ip": ip_val, "stage": meta["stage"], "related_cases": hits}
        for ip_val, meta in target_ips.items()
        if (hits := cross_ip_hits.get(ip_val))
    ]
    cross_case_hashes = [
        {"sha256": dig, "local_stream": target_hashes[dig], "related_cases": hits}
        for dig, hits in cross_hash_hits.items()
    ]
    return {
        "case_id": case_id,
        "subnet_clusters": subnet_clusters,
        "cross_case_ips": cross_case_ips,
        "cross_case_hashes": cross_case_hashes,
    }
