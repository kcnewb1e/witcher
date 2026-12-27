"""Sprint 2 hardening regression tests: decompression bomb guards, Authenticode verification,
report Chain of Custody / defang / CSV formula neutralization, AI response cache + prompt
redaction, container concurrency guard, hash-chained audit logs, and widened artifact case_id.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import zlib
from pathlib import Path

import pytest

from backend.analyzers import pe_analyzer
from backend.analyzers.unpack_engine import (
    MAX_DECOMPRESS_RATIO,
    _bounded_decompress,
    _try_zlib_at,
    run_auto_unpack,
)
from backend.artifact_report import (
    _defang_text,
    _neutralize_cell,
    _sanitize_url_fetcher,
    generate_artifact_html,
    generate_artifact_markdown,
)
from backend.engine import ai_copilot, ai_scorer
from backend.engine.artifact_analyzer import ArtifactFlowRecord, analyze_artifact_bytes, export_artifact_iocs
from backend.storage import WitcherStore


def _minimal_report_record() -> dict:
    return {
        "case_id": "ART-TEST0001",
        "filename": "dropper.exe",
        "sha256": "a" * 64,
        "size_bytes": 4096,
        "collected_at": "2026-12-27T00:00:00Z",
        "what_is_it": "Drops payload and calls http://evil.com/gate.php from admin@evil.com on 45.33.32.200",
        "what_it_does": [
            "Downloads stage 2 from hxxp://bad.xyz/payload.bin",
            "Contacts c2@evil.com via https://bit.ly/abc123",
        ],
        "embedded_urls": ["https://bit.ly/abc123", "http://45.33.32.200/evil.ps1"],
        "embedded_ips": ["45.33.32.200"],
        "nodes": [],
        "edges": [],
    }


def test_zip_zlib_bomb_guard_blocks_high_ratio_payload():
    bomb = zlib.compress(b"A" * (8 * 1024 * 1024), 9)
    assert len(bomb) < 64 * 1024
    out = _bounded_decompress(zlib.decompressobj(), bomb, limit=1 * 1024 * 1024)
    assert out == b""
    assert _try_zlib_at(b"JUNK" + bomb, 4) is None


def test_zip_zlib_normal_payload_still_recovers():
    payload = b"MZ" + b"\x00" * 64 + b"hello stage2 " * 100
    comp = zlib.compress(payload, 6)
    out = _bounded_decompress(zlib.decompressobj(), comp, limit=4 * 1024 * 1024)
    assert out == payload


def test_authenticode_spc_digest_extraction_and_malformed_table():
    def tlv(tag: int, body: bytes) -> bytes:
        if len(body) < 128:
            return bytes([tag, len(body)]) + body
        return bytes([tag, 0x82]) + len(body).to_bytes(2, "big") + body

    oid_signed = bytes.fromhex("06092a864886f70d010702")
    oid_pe = bytes.fromhex("060a2b060104018237020104")
    data_seq = tlv(0x30, oid_pe + tlv(0xA0, tlv(0x30, b"")))

    def build_content_info(oid_sha: bytes, digest: bytes) -> bytes:
        alg_id = tlv(0x30, oid_sha + b"\x05\x00")
        di = tlv(0x30, alg_id + tlv(0x04, digest))
        spc = tlv(0x30, data_seq + di)
        encap = tlv(0x30, oid_signed + tlv(0xA0, tlv(0x04, spc)))
        sd = tlv(0x30, b"\x02\x01\x01" + tlv(0x31, b"") + encap)
        return tlv(0x30, oid_signed + tlv(0xA0, sd))

    digest256 = bytes(range(32))
    algo, dig = pe_analyzer._extract_spc_indirect_digest(
        build_content_info(bytes.fromhex("0609608648016503040201"), digest256)
    )
    assert algo == "sha256"
    assert dig == digest256

    digest1 = bytes(range(20))
    algo1, dig1 = pe_analyzer._extract_spc_indirect_digest(
        build_content_info(bytes.fromhex("06052b0e03021a"), digest1)
    )
    assert algo1 == "sha1"
    assert dig1 == digest1

    # Malformed certificate table / non-PE bytes must not crash
    info = pe_analyzer._inspect_authenticode(b"MZ" + b"\x00" * 200, 10**9, 10**9)
    assert info["present"] is True
    assert info["status"] in ("invalid_table", "verification_error", "digest_mismatch", "signature_invalid")


def test_report_chain_of_custody_and_defang():
    rec = _minimal_report_record()
    md = generate_artifact_markdown(rec)
    assert "Chain of Custody" in md
    assert rec["sha256"] in md
    assert "admin[@]evil[.]com" in md
    assert "http://evil.com" not in md
    assert "hxxp://bad[.]xyz" in md
    assert "45[.]33[.]32[.]200" in md
    assert "[DEFANGED-FETCHER]" in md

    html = generate_artifact_html(rec)
    assert "Chain of Custody" in html
    assert "http://evil.com" not in html
    assert "45[.]33[.]32[.]200" in html


def test_csv_formula_neutralization_and_markdown_escape():
    assert _neutralize_cell("=cmd|' /C calc'!A0").startswith("'=")
    assert _neutralize_cell("+1+1").startswith("'+")
    assert _neutralize_cell("-2+3").startswith("'-")
    assert _neutralize_cell("@SUM(A1)").startswith("'@")
    assert _neutralize_cell("safe") == "safe"
    assert _sanitize_url_fetcher("https://bit.ly/x").startswith("[DEFANGED-FETCHER]")
    assert _defang_text("see https://evil.com/a and 1.2.3.4") == "see hxxps://evil[.]com/a and 1[.]2[.]3[.]4"

    rec = ArtifactFlowRecord(
        case_id="ART-TEST0001",
        filename="x.exe",
        sha256="b" * 64,
        size_bytes=10,
        flow_graph={
            "case_id": "ART-TEST0001",
            "title": "t",
            "target_hosts": [],
            "collection_mode": "static",
            "created_at": "2026-12-27T00:00:00Z",
            "timeline": [],
            "nodes": [],
            "edges": [],
        },
        embedded_urls=["http://45.33.32.200/evil.ps1"],
        embedded_ips=["45.33.32.200"],
        suspicious_paths=['=HYPERLINK("http://evil.com")'],
    )
    csv_txt, _, _ = export_artifact_iocs(rec, fmt="csv", defang=True)
    assert "'=HYPERLINK" in csv_txt
    assert "45[.]33[.]32[.]200" in csv_txt
    md_txt, _, _ = export_artifact_iocs(rec, fmt="md", defang=True)
    assert "| path |" in md_txt


def test_ai_cache_hit_and_clear(monkeypatch):
    ai_scorer.clear_ai_cache()
    calls = {"n": 0}

    async def fake_uncached(provider, base_url, api_key, model, prompt, timeout=15.0):
        calls["n"] += 1
        return '{"ok": true}'

    monkeypatch.setattr(ai_scorer, "_query_llm_uncached", fake_uncached)
    monkeypatch.setattr(ai_scorer, "_AI_CACHE_TTL_SEC", 300)

    r1 = asyncio.run(ai_scorer._query_llm("openai", "https://api.openai.com/v1", "k", "m1", "same prompt"))
    r2 = asyncio.run(ai_scorer._query_llm("openai", "https://api.openai.com/v1", "k", "m1", "same prompt"))
    r3 = asyncio.run(ai_scorer._query_llm("openai", "https://api.openai.com/v1", "k", "m1", "other prompt"))
    assert r1 == r2 == r3 == '{"ok": true}'
    assert calls["n"] == 2
    ai_scorer.clear_ai_cache()
    asyncio.run(ai_scorer._query_llm("openai", "https://api.openai.com/v1", "k", "m1", "same prompt"))
    assert calls["n"] == 3


def test_ai_copilot_prompt_redacts_secrets_and_wraps_untrusted(monkeypatch):
    captured = {}

    async def fake_llm(provider, base_url, api_key, model, prompt, timeout=15.0):
        captured["prompt"] = prompt
        return '{"plain_summary": "ok", "behavior_steps": [], "hardening_cmd": "", "next_pivots": []}'

    monkeypatch.setattr(ai_copilot, "_query_llm", fake_llm)
    monkeypatch.setattr(
        ai_copilot,
        "_get_runtime_config",
        lambda: {
            "provider": "openai",
            "base_url": "https://api.openai.com/v1",
            "api_key": "sk-test",
            "model": "m1",
            "redact_pii": True,
        },
    )
    monkeypatch.setattr(ai_copilot, "get_active_engine_label", lambda cfg=None: "openai:m1")

    from backend.engine.models import GraphNode, KillChainStage, NodeType, TrustZone

    node = GraphNode(
        id="n1",
        label="cmd",
        stage=KillChainStage.POST_EXPLOIT,
        node_type=NodeType.PROCESS,
        trust_zone=TrustZone.WORKLOAD,
        subtitle="curl http://evil.com/x",
        evidence=[],
    )
    from backend.engine.models import ForensicGraph

    graph = ForensicGraph(
        case_id="CASE-TEST-1",
        title="test",
        target_hosts=[],
        collection_mode="logs",
        created_at="2026-12-27T00:00:00Z",
        nodes=[node],
        edges=[],
        timeline=[],
    )
    res = asyncio.run(ai_copilot.deobfuscate_and_explain_node(node, graph))
    assert "plain_summary" in res
    prompt = captured.get("prompt", "")
    assert "<UNTRUSTED_NODE_EVIDENCE>" in prompt
    assert "</UNTRUSTED_NODE_EVIDENCE>" in prompt
    assert "Authorization: Bearer " not in prompt


def test_container_semaphores_guard_concurrency(monkeypatch):
    from backend.analyzers import vmp_emu_client, vmp_wine_client

    monkeypatch.setenv("WITCHER_VMP_MAX_CONCURRENCY", "1")
    monkeypatch.setattr(vmp_wine_client, "_WINE_SEMAPHORE", None)
    monkeypatch.setattr(vmp_wine_client, "_WINE_SEMAPHORE_LOOP", None)

    async def slow_wine(*a, **k):
        await asyncio.sleep(0.15)
        return {"status": "ok"}, None

    monkeypatch.setattr(vmp_wine_client, "_run_wine_sync", slow_wine)
    monkeypatch.setattr(vmp_wine_client.asyncio, "to_thread", lambda fn, *a: asyncio.sleep(0.15, result=({"status": "ok"}, None)))

    async def run_two():
        t1 = asyncio.create_task(vmp_wine_client.run_vmp_wine_unpack(b"MZ" + b"\x00" * 64, timeout_sec=10))
        await asyncio.sleep(0.01)
        t2 = asyncio.create_task(vmp_wine_client.run_vmp_wine_unpack(b"MZ" + b"\x00" * 64, timeout_sec=10))
        return await asyncio.gather(t1, t2)

    res = asyncio.run(run_two())
    assert all(r[0].get("status") in ("ok", "busy") for r in res)


def test_audit_log_hash_chain_and_tamper_detection(tmp_path: Path):
    store = WitcherStore(tmp_path / "audit.db")
    store.append_audit_log("ART-AAAA1111", "analyst", "upload", {"sha256": "x"})
    store.append_audit_log("ART-AAAA1111", "analyst", "report", {"fmt": "pdf"})
    chain = store.verify_audit_chain("ART-AAAA1111")
    assert chain["ok"] is True
    assert chain["entries"] == 2
    logs = store.load_audit_logs("ART-AAAA1111")
    assert logs[0]["prev_hash"] == ""
    assert logs[1]["prev_hash"] == logs[0]["entry_hash"]

    # Tamper: modify detail_json directly, chain must break
    with store._connect() as conn:
        conn.execute(
            "UPDATE audit_logs SET detail_json = ? WHERE case_id = ? AND action = 'upload'",
            ('{"sha256": "tampered"}', "ART-AAAA1111"),
        )
    broken = store.verify_audit_chain("ART-AAAA1111")
    assert broken["ok"] is False
    assert broken["broken_at"] == 0


def test_artifact_case_id_is_wide_and_unique():
    from backend.engine.artifact_analyzer import analyze_artifact_flow

    sample = b"powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQ=="
    rec1 = asyncio.run(analyze_artifact_flow(raw=sample, filename="a.ps1", run_unpack=False))
    rec2 = asyncio.run(analyze_artifact_flow(raw=sample, filename="a.ps1", run_unpack=False))
    assert re.fullmatch(r"ART-[0-9A-F]{8}", rec1.case_id)
    assert rec1.case_id != rec2.case_id
