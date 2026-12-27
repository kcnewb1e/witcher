"""Unit tests for Phase 2 roadmap features:
- Operational detection exporter (Suricata, Sigma YAML, STIX 2.1)
- Cross-case campaign correlation
- Two-artifact diff/compare
"""

from __future__ import annotations

import json
from pathlib import Path

from backend.analyzers.detection_exporter import export_detections
from backend.engine.artifact_correlator import (
    compare_two_artifacts,
    correlate_artifact_cases,
)
from backend.engine.artifact_models import ArtifactCapability, ArtifactFlowRecord
from backend.engine.models import ForensicGraph
from backend.storage import WitcherStore


def _sample_record(
    case_id: str,
    sha256: str,
    urls: list[str],
    ips: list[str],
    caps: list[tuple[str, str]],
    risk: int = 92,
) -> ArtifactFlowRecord:
    return ArtifactFlowRecord(
        case_id=case_id,
        filename=f"{case_id}.elf",
        size_bytes=12345,
        sha256=sha256,
        md5="0" * 32,
        ecosystem="elf",
        file_kind="Golang ELF64 EXEC",
        file_magic="ELF ELF64 x64",
        arch="x64",
        compiler_or_runtime="Go",
        overall_entropy=6.3,
        risk_score=risk,
        verdict="MALICIOUS / HIGH RISK",
        what_is_it="Synthetic test sample",
        embedded_urls=urls,
        embedded_ips=ips,
        capabilities=[
            ArtifactCapability(
                capability=ind,
                indicator=ind,
                category="exploit",
                severity="high",
                mitre=mitre,
            )
            for ind, mitre in caps
        ],
        flow_graph=ForensicGraph(
            case_id=case_id,
            title=case_id,
            target_hosts=[f"{case_id}.elf"],
            collection_mode="artifact",
            created_at="2026-12-27T00:00:00Z",
            nodes=[],
            edges=[],
            timeline=[],
        ),
    )


def test_detection_exporter_suricata_sigma_stix() -> None:
    rec = _sample_record(
        "ART-TEST1",
        "a" * 64,
        ["https://ecosquid-usell-images.s3.us-east-2.amazonaws.com/\x08\x00"],
        ["195.160.221.203"],
        [("teamcity_xstream_rce", "T1190"), ("clickfix_lure", "T1204.004")],
    )
    suri, s_ct, s_ext = export_detections(rec, "suricata")
    assert s_ext == "rules"
    assert "ecosquid-usell-images.s3.us-east-2.amazonaws.com" in suri
    assert "\x08" not in suri
    assert "195.160.221.203" in suri
    assert "CVE-2026-63077" in suri
    assert "/b.gif?e=" in suri

    sigma, sig_ct, sig_ext = export_detections(rec, "sigma")
    assert sig_ext == "yml"
    assert "DestinationHostname|endswith:" in sigma
    assert "attack.t1190" in sigma
    assert "level: critical" in sigma

    stix_raw, st_ct, st_ext = export_detections(rec, "stix")
    assert st_ext == "stix.json"
    bundle = json.loads(stix_raw)
    assert bundle["type"] == "bundle"
    types = {o["type"] for o in bundle["objects"]}
    assert {"malware", "indicator", "relationship"}.issubset(types)


def test_cross_case_correlation_and_compare(tmp_path: Path) -> None:
    store = WitcherStore(db_path=tmp_path / "corr.db")
    r1 = _sample_record(
        "ART-C1",
        "1" * 64,
        ["https://shared-c2.example/stage.sh", "https://only-a.example/x"],
        ["198.51.100.10"],
        [("teamcity_xstream_rce", "T1190"), ("clickfix_lure", "T1204.004")],
        risk=90,
    )
    r2 = _sample_record(
        "ART-C2",
        "2" * 64,
        ["https://shared-c2.example/other.sh", "https://only-b.example/y"],
        ["198.51.100.10"],
        [("teamcity_xstream_rce", "T1190"), ("clickfix_lure", "T1204.004")],
        risk=95,
    )
    store.save_artifact_case(r1)
    store.save_artifact_case(r2)

    corr = correlate_artifact_cases(store, "ART-C1")
    assert corr["related_count"] == 1
    hit = corr["related"][0]
    assert hit["case_id"] == "ART-C2"
    assert any("domains:shared-c2.example" in r for r in hit["reasons"])
    assert any("ips:198.51.100.10" in r for r in hit["reasons"])
    assert any("shared_caps:2" in r for r in hit["reasons"])

    diff = compare_two_artifacts(r1, r2)
    assert diff["same_sha256"] is False
    assert diff["risk_delta"] == 5
    assert diff["urls"]["only_a"] == ["https://only-a.example/x", "https://shared-c2.example/stage.sh"]
    assert diff["ips"]["shared"] == ["198.51.100.10"]
