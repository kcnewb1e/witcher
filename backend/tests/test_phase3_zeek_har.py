"""Unit tests for Zeek TSV/JSONL and HAR runtime trace normalization."""

from __future__ import annotations

import json

from backend.analyzers.zeek_har_parser import normalize_runtime_trace


def test_normalize_har_trace() -> None:
    har = json.dumps({
        "log": {
            "entries": [
                {
                    "serverIPAddress": "198.51.100.42",
                    "request": {
                        "method": "GET",
                        "url": "https://ecosquid-usell-images.s3.us-east-2.amazonaws.com/m_fs_stage.sh",
                    },
                }
            ]
        }
    })
    out = normalize_runtime_trace(har, "capture.har")
    assert "ecosquid-usell-images.s3.us-east-2.amazonaws.com/m_fs_stage.sh" in out
    assert "dst=198.51.100.42" in out


def test_normalize_zeek_tsv_and_jsonl() -> None:
    tsv = (
        "#separator \\x09\n"
        "#fields\tts\tid.resp_h\tid.resp_p\thost\turi\n"
        "1700000000.0\t195.160.221.203\t8080\tc2.example.invalid\t/b.gif?e=copy\n"
    )
    out_tsv = normalize_runtime_trace(tsv, "http.log")
    assert "id.resp_h=195.160.221.203" in out_tsv
    assert "host=c2.example.invalid" in out_tsv
    assert "uri=/b.gif?e=copy" in out_tsv

    jsonl = json.dumps({"id.resp_h": "203.0.113.5", "id.resp_p": 443, "server_name": "runtime-c2.example"})
    out_json = normalize_runtime_trace(jsonl, "ssl.log")
    assert "id.resp_h=203.0.113.5" in out_json
    assert "server_name=runtime-c2.example" in out_json
