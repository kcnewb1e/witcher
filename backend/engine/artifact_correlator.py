"""Cross-case campaign correlation and 2-artifact diff/compare helpers."""

from __future__ import annotations

from typing import Any, Dict, List, Set
from urllib.parse import urlparse

from backend.engine.artifact_models import ArtifactFlowRecord
from backend.storage import WitcherStore


def _domains_of(urls: List[str]) -> Set[str]:
    out: Set[str] = set()
    for u in urls or []:
        if not u:
            continue
        p = urlparse(u if "://" in u else f"http://{u}")
        h = (p.hostname or "").lower().strip(".")
        if h and h not in ("upx.sf.net", "localhost", "127.0.0.1"):
            out.add(h)
    return out


def correlate_artifact_cases(store: WitcherStore, case_id: str) -> Dict[str, Any]:
    """Find other artifact cases sharing hashes, imphash, domains, IPs, or capabilities."""
    target_raw = store.get_artifact_case(case_id)
    if target_raw is None:
        return {"case_id": case_id, "related": []}
    target = ArtifactFlowRecord(**target_raw)
    t_domains = _domains_of(target.embedded_urls)
    t_ips = set(target.embedded_ips or [])
    t_caps = {c.indicator for c in (target.capabilities or []) if c.indicator}
    t_imphash = (target.imphash or "").strip().lower()

    related: List[Dict[str, Any]] = []
    for other_raw in store.load_all_artifact_cases():
        oid = str(other_raw.get("case_id") or "")
        if not oid or oid == case_id:
            continue
        try:
            other = ArtifactFlowRecord(**other_raw)
        except Exception:
            continue
        reasons: List[str] = []
        if other.sha256 and other.sha256 == target.sha256:
            reasons.append("exact_sha256")
        if t_imphash and (other.imphash or "").strip().lower() == t_imphash:
            reasons.append(f"imphash:{t_imphash[:12]}")
        shared_doms = sorted(t_domains & _domains_of(other.embedded_urls))
        if shared_doms:
            reasons.append(f"domains:{','.join(shared_doms[:3])}")
        shared_ips = sorted(t_ips & set(other.embedded_ips or []))
        if shared_ips:
            reasons.append(f"ips:{','.join(shared_ips[:3])}")
        shared_caps = sorted(t_caps & {c.indicator for c in (other.capabilities or []) if c.indicator})
        if len(shared_caps) >= 2:
            reasons.append(f"shared_caps:{len(shared_caps)}")
        if reasons:
            related.append({
                "case_id": oid,
                "filename": other.filename,
                "ecosystem": other.ecosystem,
                "risk_score": other.risk_score,
                "verdict": other.verdict,
                "match_score": len(reasons) * 20 + (40 if "exact_sha256" in reasons else 0),
                "reasons": reasons,
            })

    related.sort(key=lambda x: (-x["match_score"], -x["risk_score"]))
    return {"case_id": case_id, "sha256": target.sha256, "related_count": len(related), "related": related[:25]}


def compare_two_artifacts(rec_a: ArtifactFlowRecord, rec_b: ArtifactFlowRecord) -> Dict[str, Any]:
    """Return structured diff between two analyzed artifact records."""
    urls_a, urls_b = set(rec_a.embedded_urls or []), set(rec_b.embedded_urls or [])
    ips_a, ips_b = set(rec_a.embedded_ips or []), set(rec_b.embedded_ips or [])
    caps_a = {c.indicator for c in (rec_a.capabilities or []) if c.indicator}
    caps_b = {c.indicator for c in (rec_b.capabilities or []) if c.indicator}
    return {
        "case_a": {"case_id": rec_a.case_id, "filename": rec_a.filename, "risk_score": rec_a.risk_score, "entropy": rec_a.overall_entropy, "ecosystem": rec_a.ecosystem},
        "case_b": {"case_id": rec_b.case_id, "filename": rec_b.filename, "risk_score": rec_b.risk_score, "entropy": rec_b.overall_entropy, "ecosystem": rec_b.ecosystem},
        "same_sha256": rec_a.sha256 == rec_b.sha256,
        "risk_delta": rec_b.risk_score - rec_a.risk_score,
        "entropy_delta": round(float(rec_b.overall_entropy or 0.0) - float(rec_a.overall_entropy or 0.0), 3),
        "urls": {"shared": sorted(urls_a & urls_b), "only_a": sorted(urls_a - urls_b), "only_b": sorted(urls_b - urls_a)},
        "ips": {"shared": sorted(ips_a & ips_b), "only_a": sorted(ips_a - ips_b), "only_b": sorted(ips_b - ips_a)},
        "capabilities": {"shared": sorted(caps_a & caps_b), "only_a": sorted(caps_a - caps_b), "only_b": sorted(caps_b - caps_a)},
    }
