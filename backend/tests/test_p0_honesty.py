"""Regression tests for P0 honesty upgrades: partial_unpack, capability provenance,
AI system_prompt + cache hardening, safe detection filtering, and trace-diff boundaries.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from backend.analyzers import detection_exporter
from backend.analyzers.artifact_copilot import ask_artifact_copilot
from backend.artifact_report import (
    _build_static_confidence_profile,
    generate_artifact_html,
    generate_artifact_markdown,
    generate_artifact_pdf,
)
from backend.engine import ai_scorer, artifact_analyzer
from backend.engine.artifact_models import (
    ArtifactCapability,
    ArtifactFlowRecord,
    ArtifactSectionInfo,
    ArtifactUnpackAttempt,
    ArtifactUnpackedChild,
)
from backend.engine.models import ForensicGraph


def _mk_rec(**overrides) -> ArtifactFlowRecord:
    base = dict(
        case_id="ART-P0TEST",
        filename="sample.exe",
        size_bytes=20000,
        sha256="b" * 64,
        ecosystem="windows-pe",
        file_kind="PE32+ Executable",
        risk_score=85,
        verdict="MALICIOUS / HIGH RISK",
        what_is_it="Packed sample.",
        flow_graph=ForensicGraph(
            case_id="ART-P0TEST",
            title="Test",
            target_hosts=[],
            collection_mode="static_artifact",
            created_at="2026-12-28T00:00:00Z",
            timeline=[],
            nodes=[],
            edges=[],
        ),
    )
    base.update(overrides)
    return ArtifactFlowRecord(**base)


def test_partial_unpack_vs_resolved_and_silent_cutoffs():
    # Residual high-entropy section + skipped payload -> partial_unpack
    rec = _mk_rec(
        packer_report={"is_static_blind_spot": True, "protector": "CustomCrypter"},
        sections=[ArtifactSectionInfo(name=".enc", offset=4096, size=16384, entropy=7.85)],
        unpacked_children=[
            ArtifactUnpackedChild(
                child_id="c1_abc123",
                method="xor_1byte:overlay",
                sha256="c" * 64,
                size_bytes=4096,
                file_kind="PE32",
                ecosystem="windows-pe",
                risk_score=80,
                verdict="MALICIOUS / HIGH RISK",
                embedded_urls=["http://c2.example/a"],
            )
        ],
        unpack_attempts=[
            ArtifactUnpackAttempt(strategy="xor_1byte:overlay", target="overlay", status="success"),
            ArtifactUnpackAttempt(strategy="upx_decompress", target="full", status="no_payload"),
        ],
    )
    artifact_analyzer._apply_unpack_blind_spot_status(rec, "xor_1byte:overlay", skipped_count=2, hit_depth_limit=True)
    assert rec.network_blind_spot["blind_spot_type"] == "partial_unpack"
    assert rec.network_blind_spot["active"] is True
    reasons = " ".join(rec.network_blind_spot["residual_reasons"])
    assert "skipped 2" in reasons
    assert "max depth limit" in reasons
    assert ".enc" in reasons

    # Clean full unpack -> resolved_by_unpack
    clean_rec = _mk_rec(
        packer_report={"is_static_blind_spot": True, "protector": "UPX"},
        sections=[ArtifactSectionInfo(name=".text", offset=4096, size=16384, entropy=6.1)],
        unpacked_children=[
            ArtifactUnpackedChild(
                child_id="c1_def456",
                method="upx_decompress",
                sha256="d" * 64,
                size_bytes=40000,
                file_kind="ELF Binary",
                ecosystem="linux-elf",
                risk_score=90,
                verdict="MALICIOUS / HIGH RISK",
                embedded_ips=["45.156.87.88"],
            )
        ],
        unpack_attempts=[ArtifactUnpackAttempt(strategy="upx_decompress", target="full", status="success")],
    )
    artifact_analyzer._apply_unpack_blind_spot_status(clean_rec, "upx_decompress")
    assert clean_rec.network_blind_spot["blind_spot_type"] == "resolved_by_unpack"
    assert clean_rec.network_blind_spot["active"] is False


def test_capability_provenance_tagging_and_child_merge():
    caps = [
        ArtifactCapability(indicator="VirtualProtect", capability="Mem perm", category="injection"),
        ArtifactCapability(indicator="custom_xor", capability="XOR loop", category="evasion"),
        ArtifactCapability(indicator="preset", capability="Already tagged", category="general", source_ref="static:existing"),
    ]
    tagged = artifact_analyzer._tag_capability_sources(caps, "static:pe", import_symbols={"VirtualProtect"})
    assert tagged[0].source_ref == "import:pe"
    assert tagged[1].source_ref == "static:pe"
    assert tagged[2].source_ref == "static:existing"

    parent = _mk_rec()
    child = _mk_rec(
        case_id="CHILD",
        filename="child.bin",
        capabilities=[
            ArtifactCapability(indicator="InternetOpenA", capability="HTTP API", category="network", source_ref="import:pe")
        ],
    )
    meta = ArtifactUnpackedChild(
        child_id="c1_aaa111",
        method="xor_1byte:overlay",
        sha256="e" * 64,
        size_bytes=4096,
        file_kind="PE32",
        ecosystem="windows-pe",
        risk_score=80,
        verdict="MALICIOUS / HIGH RISK",
        depth=1,
    )
    artifact_analyzer._merge_child_flow_into_parent(parent, child, meta)
    assert parent.capabilities[0].source_ref == "decoded:L1/xor_1byte (import:pe)"


def test_compare_dynamic_trace_uses_token_boundaries():
    rec = _mk_rec(
        domain_groups=[{"domain": "bad.cc"}, {"domain": "real.st"}],
        embedded_ips=["45.156.87.88"],
        suspicious_paths=["C:\\Temp\\a.exe"],
    )
    # "mybad.cc", "145.156.87.88", and "nota.exe" must NOT match!
    diff = artifact_analyzer.compare_dynamic_trace(rec, "connected to mybad.cc and 145.156.87.88 dropped nota.exe and real.st")
    assert diff["matched_domains"] == ["real.st"]
    assert "bad.cc" in diff["unseen_domains"]
    assert diff["matched_ips"] == []
    assert diff["matched_files"] == []


def test_detection_exporter_safe_noise_filter_and_suricata_bsize():
    rec = _mk_rec(
        embedded_urls=[
            "http://schemas.xmlsoap.org/soap/envelope/",
            "http://www.w3.org/2001/XMLSchema",
            "https://upx.sf.net",
            "https://storage.googleapis.com/bucket/p.bin",
            "https://c2.eviltest.top/gate",
        ]
    )
    sur = detection_exporter.build_suricata_rules(rec, include_noise=False)
    assert "schemas.xmlsoap.org" not in sur
    assert "w3.org" not in sur
    assert "upx.sf.net" not in sur
    assert "storage.googleapis.com" in sur  # dual-use NOT silently dropped
    assert 'http.host; content:"c2.eviltest.top"; nocase; bsize:15;' in sur

    sur_noisy = detection_exporter.build_suricata_rules(rec, include_noise=True)
    assert "schemas.xmlsoap.org" in sur_noisy


def test_ai_cache_key_includes_system_prompt_and_skips_invalid_json():
    k1 = ai_scorer._ai_cache_key("openai", "m", "same-user", "sys-a")
    k2 = ai_scorer._ai_cache_key("openai", "m", "same-user", "sys-b")
    assert k1 != k2

    ai_scorer.clear_ai_cache()
    with patch("backend.engine.ai_scorer._query_llm_uncached", new=AsyncMock(return_value="not json {")):
        out = asyncio.run(ai_scorer._query_llm("openai", "https://api.example", "sk-x", "m", "p", system_prompt="s", expect_json=True))
    assert out == "not json {"
    assert ai_scorer._ai_cache_get(ai_scorer._ai_cache_key("openai", "m", "p", "s")) is None

    mock_post = AsyncMock()
    mock_resp = MagicMock()
    mock_resp.raise_for_status = MagicMock()
    mock_resp.json.return_value = {"choices": [{"message": {"content": '{"ok":true}'}}]}
    mock_post.return_value = mock_resp
    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=False)
    mock_client.post = mock_post
    with patch("backend.engine.ai_scorer.httpx.AsyncClient", return_value=mock_client), patch(
        "backend.engine.ai_scorer.validate_ai_base_url", return_value="https://api.openai.com/v1"
    ):
        asyncio.run(ai_scorer._query_llm_uncached("openai", "https://api.openai.com/v1", "sk-x", "m", "user-data", system_prompt="sys-rule", expect_json=True))
    sent_json = mock_post.call_args.kwargs["json"]
    assert sent_json["messages"][0] == {"role": "system", "content": "sys-rule"}
    assert sent_json["messages"][1] == {"role": "user", "content": "user-data"}
    assert sent_json["response_format"] == {"type": "json_object"}


def test_partial_unpack_and_source_ref_in_report_and_copilot():
    rec = _mk_rec(
        packer_report={"is_static_blind_spot": True, "protector": "CustomPacker", "kind": "packer"},
        network_blind_spot={
            "active": True,
            "severity": "medium",
            "blind_spot_type": "partial_unpack",
            "reason": "Partial static unpack via xor_1byte.",
            "residual_reasons": ["Residual high-entropy section .rsrc (ent 7.82, 40,960 B)."],
        },
        capabilities=[
            ArtifactCapability(indicator="VirtualProtect", capability="Mem perm", category="injection", mitre="T1055", source_ref="import:pe"),
            ArtifactCapability(indicator="http_c2_loop", capability="Beacon loop", category="network", mitre="T1071.001", source_ref="decoded:L1/xor_1byte"),
        ],
    )
    prof = _build_static_confidence_profile(rec.model_dump())
    assert prof["label"] == "PARTIAL UNPACK (VERIFY DYNAMIC)"
    assert prof["short_label"] == "Confidence: PARTIAL"

    md = generate_artifact_markdown(rec.model_dump())
    assert "PARTIAL UNPACK (VERIFY DYNAMIC)" in md
    assert "Residual high-entropy section .rsrc" in md
    assert "`decoded:L1/xor_1byte`" in md
    assert "`import:pe`" in md

    html = generate_artifact_html(rec.model_dump())
    assert "Confidence: PARTIAL" in html
    assert "src-decoded" in html and "src-import" in html
    pdf = generate_artifact_pdf(rec.model_dump())
    assert pdf.startswith(b"%PDF-")

    with patch("backend.analyzers.artifact_copilot._get_runtime_config", return_value={"provider": "heuristic"}):
        ans = asyncio.run(ask_artifact_copilot(rec, "Summarize the attack chain."))
    assert "PARTIAL UNPACK" in ans["answer"]
