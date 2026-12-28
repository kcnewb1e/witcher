"""Unit and render tests for Static Confidence & Analysis Limits in MD/HTML/PDF reports."""

from __future__ import annotations

from backend.artifact_report import (
    _build_static_confidence_profile,
    _clean_prose_text,
    _defang_ip_ports,
    _defang_text,
    _format_cap_source,
    _highlight_yara,
    _short_word_truncate,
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


def test_report_prose_and_defang_helpers():
    assert _defang_ip_ports("sockaddr_in(72.59.145.240:60233)") == "sockaddr_in(72[.]59[.]145[.]240:60233)"
    cleaned = _clean_prose_text(
        "PE EXE (Executable) (420fb1ac9e607d1f3621794177564fe8ce3cecb32bdec341c34420644e33563f.exe) -> "
        "Berhasil di-unpack (xor_1byte:rsrc) mengungkap PE EXE (Executable) (50/100)."
    )
    assert "Berhasil" not in cleaned and "mengungkap" not in cleaned
    assert "Unpacked (xor_1byte:rsrc) revealing" in cleaned
    assert "420fb1ac...4e33563f.exe" in cleaned
    assert "\u2192" in cleaned

    short = _short_word_truncate("Direct PEB traversal for stealth module resolution", 20)
    assert short.endswith("...")
    assert short == "Direct PEB..."  # truncated at a word boundary, not mid-word

    src = _format_cap_source("decoded:L1/xor_1byte (import:KERNEL32.dll!GetProcAddress)")
    assert "src-decoded" in src and "DECODED" in src
    assert "KERNEL32.dll!GetProcAddress" in src

    yara = _highlight_yara('import "pe"\nrule x { strings: $a = "hi" condition: $a }')
    assert "yk-kw" in yara and "yk-str" in yara


def test_report_typography_and_section_numbering_regressions():
    rec = _base_rec(
        risk_score=90,
        verdict="MALICIOUS / HIGH RISK",
        what_is_it=(
            "PE EXE (Executable) (sample.exe) classified as MALICIOUS / HIGH RISK (90/100): "
            "external endpoints (1 IP). -> Berhasil di-unpack (xor_1byte) mengungkap PE EXE (Executable) (50/100)."
        ),
        what_it_does=["Direct PEB traversal for stealth module resolution with extra padding text here."],
        embedded_ips=["72.59.145.240:60233"],
        sections=[{"name": "6EqFgDN", "offset": 1024, "size": 2540032, "entropy": 6.507, "flags": ["R", "X"], "note": ""}],
        capabilities=[
            {
                "indicator": "KERNEL32.dll!GetProcAddress",
                "capability": "Dynamic API resolution (stealth imports)",
                "mitre": "T1027.007",
                "category": "evasion",
                "source_ref": "decoded:L1/xor_1byte (import:KERNEL32.dll!GetProcAddress)",
            }
        ],
        flow_graph={
            "nodes": [
                {
                    "id": "art:entry",
                    "stage": "Initial Access",
                    "label": "PE EntryPoint",
                    "subtitle": "PE EXE (Executable) @ 0x140223200",
                    "node_type": "FileArtifact",
                    "risk_score": 90,
                    "is_choke_point": True,
                }
            ],
            "edges": [],
        },
        yara_draft='rule witcher_test {\n strings:\n  $hx1 = { 02 00 EB } // sockaddr_in 72.59.145.240:60233\n condition:\n  $hx1\n}',
    )
    html = generate_artifact_html(rec)

    # Legacy Indonesian prose must be normalized, never leaked
    assert "Berhasil" not in html and "mengungkap" not in html
    # Every rendered IOC (including IPv4:port) is defanged
    assert "72.59.145.240" not in html
    assert "72[.]59[.]145[.]240:60233" in html
    # Section numbers are contiguous even when decoded_layers is empty
    for num in ("01.", "02.", "03.", "04.", "05."):
        assert f"sec-num'>{num}" in html or f"sec-num\">{num}" in html
    # YARA uses the syntax-highlighted card and marks it as a draft
    assert "yara-card" in html and "VALIDATE BEFORE DEPLOYMENT" in html
    # Empty Notes column is omitted and sizes are human-readable
    assert "<th style='width:24%'>Notes</th>" not in html
    assert "2.4 MB" in html
    # KPI strip and running header/footer contract
    assert "kpi-strip" in html and "running(runbar)" in html and "TLP:AMBER" in html
