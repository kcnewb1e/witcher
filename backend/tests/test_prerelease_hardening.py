"""Pre-release security & QA regression tests."""

from __future__ import annotations

import json

import pytest
import yaml
from fastapi import HTTPException

from backend.analyzers.detection_exporter import export_detections
from backend.analyzers.ioc_classifier import defang_indicator
from backend.app import require_api_token
from backend.engine.artifact_models import ArtifactCapability, ArtifactFlowRecord
from backend.engine.models import ForensicGraph


def _rec(filename: str, urls: list[str], ips: list[str]) -> ArtifactFlowRecord:
    return ArtifactFlowRecord(
        case_id="ART-SEC1",
        filename=filename,
        size_bytes=100,
        sha256="f" * 64,
        md5="0" * 32,
        ecosystem="elf",
        file_kind="ELF64 EXEC",
        file_magic="ELF",
        arch="x64",
        compiler_or_runtime="Go",
        overall_entropy=6.1,
        risk_score=90,
        verdict="MALICIOUS / HIGH RISK",
        what_is_it="Sec test",
        embedded_urls=urls,
        embedded_ips=ips,
        capabilities=[
            ArtifactCapability(capability="bad", indicator="teamcity_xstream_rce", category="exploit", mitre="T1190")
        ],
        flow_graph=ForensicGraph(
            case_id="ART-SEC1", title="ART-SEC1", target_hosts=["x"],
            collection_mode="artifact", created_at="2026-12-27T00:00:00Z", nodes=[], edges=[], timeline=[],
        ),
    )


def test_detection_exporter_blocks_rule_yaml_and_stix_injection() -> None:
    rec = _rec(
        'evil.exe\nalert ip any any -> any any (msg:"INJ"; sid:1;)',
        ["https://good.example.com/a", "http://bad;sid:999;/x"],
        ["172.16.0.5", "169.254.169.254", "999.999.1.1", "195.160.221.203:4444"],
    )
    suri, _, _ = export_detections(rec, "suricata")
    assert "\nalert ip any any -> any any (msg:\"INJ\"" not in suri
    assert "bad;sid:999;" not in suri
    assert "172.16.0.5" not in suri
    assert "169.254.169.254" not in suri
    assert "999.999.1.1" not in suri
    assert "195.160.221.203 4444" in suri

    sigma, _, _ = export_detections(rec, "sigma")
    docs = list(yaml.safe_load_all(sigma))
    assert len(docs) == 2
    assert "INJ" in docs[0]["description"]
    assert "logsource" in docs[0]

    stix, _, _ = export_detections(rec, "stix")
    bundle = json.loads(stix)
    assert bundle["type"] == "bundle"


def test_defang_indicator_handles_ws_and_wss() -> None:
    assert defang_indicator("wss://api.example.com/ws") == "wxxss://api[.]example[.]com/ws"
    assert defang_indicator("ws://195.160.221.203:8080/") == "wxxs://195[.]160[.]221[.]203:8080/"
    assert defang_indicator("https://a.b.com/path") == "hxxps://a[.]b[.]com/path"


def test_require_api_token_fails_closed_on_witcher_bind_addr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WITCHER_API_TOKEN", raising=False)
    monkeypatch.delenv("WITCHER_ALLOW_UNAUTH_LOCAL", raising=False)
    monkeypatch.setenv("WITCHER_HOST", "127.0.0.1")
    monkeypatch.setenv("WITCHER_BIND_ADDR", "0.0.0.0")
    with pytest.raises(HTTPException) as exc:
        require_api_token(None)
    assert exc.value.status_code == 503


def test_safe_pdf_url_fetcher_blocks_external_and_file_schemes() -> None:
    from backend.artifact_report import _safe_pdf_url_fetcher

    with pytest.raises(ValueError):
        _safe_pdf_url_fetcher("file:///etc/passwd")
    with pytest.raises(ValueError):
        _safe_pdf_url_fetcher("https://attacker.invalid/ssrf.png")
