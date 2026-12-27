"""Passive read-only DNS enrichment via DNS-over-HTTPS (never contacts target HTTP host)."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any, Dict, List
from urllib.parse import urlparse

import httpx

_FQDN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_SKIP_DOMAINS = {"upx.sf.net", "localhost", "example.com", "example.org", "example.net"}
_DOH_URL = "https://cloudflare-dns.com/dns-query"
_RECORD_TYPES = ("A", "AAAA", "CNAME", "NS")


def extract_resolvable_domains(urls: List[str], limit: int = 10) -> List[str]:
    """Return deduplicated public FQDNs from extracted URLs."""
    out: List[str] = []
    seen = set()
    for raw_u in urls or []:
        u = re.sub(r"[\x00-\x1f\x7f]+", "", (raw_u or "").strip())
        if not u:
            continue
        parsed = urlparse(u if "://" in u else f"http://{u}")
        host = (parsed.hostname or "").lower().strip(".")
        if not host or host in _SKIP_DOMAINS or host in seen:
            continue
        if not _FQDN_RE.match(host):
            continue
        seen.add(host)
        out.append(host)
        if len(out) >= limit:
            break
    return out


async def _doh_query(client: httpx.AsyncClient, domain: str, rtype: str) -> List[str]:
    try:
        resp = await client.get(
            _DOH_URL,
            params={"name": domain, "type": rtype},
            headers={"Accept": "application/dns-json"},
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        answers = data.get("Answer") or []
        vals: List[str] = []
        expected = {"A": 1, "AAAA": 28, "CNAME": 5, "NS": 2}.get(rtype)
        for ans in answers:
            if expected and ans.get("type") != expected:
                continue
            val = str(ans.get("data") or "").strip().rstrip(".")
            if val and val not in vals:
                vals.append(val)
        return vals[:10]
    except Exception:
        return []


def _system_dns_fallback(domain: str) -> Dict[str, List[str]]:
    a_list: List[str] = []
    aaaa_list: List[str] = []
    try:
        for fam, _, _, _, sockaddr in socket.getaddrinfo(domain, None):
            ip_s = str(sockaddr[0])
            if fam == socket.AF_INET and ip_s not in a_list:
                a_list.append(ip_s)
            elif fam == socket.AF_INET6 and ip_s not in aaaa_list:
                aaaa_list.append(ip_s)
    except Exception:
        pass
    return {"a": a_list[:10], "aaaa": aaaa_list[:10]}


async def resolve_domains_passive_dns(domains: List[str]) -> Dict[str, Dict[str, Any]]:
    """Resolve A/AAAA/CNAME/NS records passively via Cloudflare DoH (with system DNS fallback)."""
    results: Dict[str, Dict[str, Any]] = {}
    safe_domains = [d.lower().strip(".") for d in domains[:10] if _FQDN_RE.match((d or "").lower().strip("."))]
    if not safe_domains:
        return results

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        for dom in safe_domains:
            entry: Dict[str, Any] = {"a": [], "aaaa": [], "cname": [], "ns": [], "provider": "cloudflare-doh"}
            for rt in _RECORD_TYPES:
                entry[rt.lower()] = await _doh_query(client, dom, rt)
            if not entry["a"] and not entry["aaaa"]:
                fb = _system_dns_fallback(dom)
                if fb["a"] or fb["aaaa"]:
                    entry["a"] = fb["a"]
                    entry["aaaa"] = fb["aaaa"]
                    entry["provider"] = "system-dns"
            results[dom] = entry
    return results


def filter_public_ipv4s(ips: List[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for raw in ips or []:
        try:
            addr = ipaddress.IPv4Address(str(raw).strip())
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
            continue
        s = str(addr)
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out
