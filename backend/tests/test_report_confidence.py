"""Unit and render tests for Static Confidence & Analysis Limits in MD/HTML/PDF reports."""

from __future__ import annotations

from backend.artifact_report import (
    _build_static_confidence_profile,
    _defang_text,
    generate_artifact_html,
    generate_artifact_markdown,
    generate_artifact_pdf,
)


def _base_rec(**overrides):
    rec = {
        "case_id": "ART-CONF01",
        "filename": "sample.exe",
        "size_bytes": 4096,
        "sha256": "a" * 64,
        "ecosystem": "windows-pe",
        "file_kind": "PE32+ Executable",
        "overall_entropy": 5.2,
        "packed_suspect": False,
        "risk_score": 20,
        "verdict": "LOW / BENIGN",
        "ai_mode": "heuristic",
        "what_is_it": "Benign test binary.",
        "what_it_does": [],
        "embedded_urls": [],
        "embedded_ips": [],
        "sections": [],
        "capabilities": [],
        "flow_graph": {"nodes": [], "edges": []},
    }
    rec.update(overrides)
    return rec


def test_defang_text_all_tlds():
    assert _defang_text("http://canary.check.evil/ping") == "hxxp://canary[.]check[.]evil/ping"
    assert _defang_text("https://voidrat.st/static/a.exe") == "hxxps://voidrat[.]st/static/a.exe"
    assert _defang_text("https://ntfy.sh/topic") == "hxxps://ntfy[.]sh/topic"


def test_confidence_profiles_all_states():
    # 1. Static-only clean
    p_static = _build_static_confidence_profile(_base_rec())
    assert p_static["level"] == "static"
    assert "STATIC-ONLY" in p_static["label"]

    # 2. Packed + zero IOC should never read as clean
    p_packed = _build_static_confidence_profile(_base_rec(packed_suspect=True, overall_entropy=7.9))
    assert p_packed["level"] == "limited"
    assert "ZERO IOC" in p_packed["label"]
    assert "do not interpret zero" in p_packed["reason"].lower()

    # 3. Environment guards detected
    p_guard = _build_static_confidence_profile(
        _base_rec(
            kill_switch_report={
                "detected": True,
                "count": 1,
                "findings": [{"kind": "mutex_guard", "mitre": "T1480.002", "indicator": "Global\\M1", "confidence": "high"}],
            }
        )
    )
    assert p_guard["level"] == "moderate"
    assert p_guard["guard_count"] == 1

    # 4. Corroborated with dynamic trace
    p_dyn = _build_static_confidence_profile(
        _base_rec(dynamic_comparison={"trace_filename": "zeek_conn.log", "coverage_pct": 85.0})
    )
    assert p_dyn["level"] == "corroborated"
    assert "zeek_conn.log" in p_dyn["evidence_mode"]

    # 5. Active packer blind spot + commercial virtualizer + guards
    p_blind = _build_static_confidence_profile(
        _base_rec(
            risk_score=88,
            packed_suspect=True,
            packer_report={
                "is_static_blind_spot": True,
                "is_commercial_virtualizer": True,
                "protector": "VMProtect 3.x",
                "wiped_sections": [".text"],
                "dominant_section": ".vmp1",
                "dominant_section_ratio": 0.91,
                "dominant_entropy": 7.94,
            },
            kill_switch_report={
                "detected": True,
                "count": 1,
                "findings": [{"kind": "network_canary", "mitre": "T1480", "indicator": "http://canary.check.evil/ping", "confidence": "high"}],
            },
        )
    )
    assert p_blind["level"] == "limited"
    assert p_blind["blind_status"] == "Active (wiped / encrypted)"
    assert p_blind["protector"] == "VMProtect 3.x"
    assert p_blind["guards"][0]["indicator"] == "hxxp://canary[.]check[.]evil/ping"
    assert any("Wine/Unicorn" in s for s in p_blind["next_steps"])


def test_markdown_html_pdf_include_confidence_and_defang():
    rec = _base_rec(
        risk_score=88,
        verdict="MALICIOUS / HIGH RISK",
        packed_suspect=True,
        packer_report={
            "is_static_blind_spot": True,
            "is_commercial_virtualizer": True,
            "protector": "VMProtect 3.x",
            "wiped_sections": [".text"],
            "dominant_section": ".vmp1",
            "dominant_section_ratio": 0.91,
            "dominant_entropy": 7.94,
        },
        kill_switch_report={
            "detected": True,
            "count": 1,
            "findings": [{"kind": "network_canary", "mitre": "T1480", "indicator": "http://canary.check.evil/ping", "confidence": "high"}],
        },
    )
    md = generate_artifact_markdown(rec)
    assert "## Static Confidence & Analysis Limits" in md
    assert "LIMITED (STATIC BLIND SPOT)" in md
    assert "hxxp://canary[.]check[.]evil/ping" in md
    assert "http://canary.check.evil/ping" not in md

    html = generate_artifact_html(rec)
    assert "Static Confidence &amp; Analysis Limits" in html
    assert "Confidence: LIMITED" in html
    assert "do not treat zero extracted IOCs as clean" in html
    assert "hxxp://canary[.]check[.]evil/ping" in html
    assert "http://canary.check.evil/ping" not in html

    pdf = generate_artifact_pdf(rec)
    assert pdf.startswith(b"%PDF-") and len(pdf) > 5000
