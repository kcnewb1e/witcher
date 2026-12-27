"""Unit tests for passive DNS extraction and IPv4 filtering helpers."""

from __future__ import annotations

from backend.analyzers.passive_dns import (
    extract_resolvable_domains,
    filter_public_ipv4s,
)


def test_extract_resolvable_domains_filters_noise_and_bad_hosts() -> None:
    urls = [
        "https://file-installer.cc/v1/6b9ajgy63r",
        "http://upx.sf.net",
        "http://localhost:8080/test",
        "https://bad;host/x",
        "https://file-installer.cc/other",
    ]
    assert extract_resolvable_domains(urls) == ["file-installer.cc"]


def test_filter_public_ipv4s_excludes_private_and_reserved() -> None:
    ips = ["94.183.203.50", "127.0.0.1", "10.0.0.5", "172.16.1.2", "169.254.169.254", "bad", "94.183.203.50"]
    assert filter_public_ipv4s(ips) == ["94.183.203.50"]
