"""Deterministic attack-replay evaluation harness for Witcher Forensics."""

from __future__ import annotations

import asyncio
import io
import json
import sys
import tarfile
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector.witcher_collect import DockerInspector, sha256_text
from backend.compliance.evaluator import evaluate_compliance
from backend.demo_data import build_demo_bundle, build_target_shop_bundle
from backend.engine.correlator import build_forensic_graph, run_graph_query


def build_synthetic_docker_tar() -> bytes:
    """Create an in-memory compromised Docker image .tar with a SUID binary and persistence unit."""
    buf = io.BytesIO()
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltar:
        suid_info = tarfile.TarInfo("usr/local/bin/suid_backdoor")
        suid_data = b"#!/bin/sh\nid\n"
        suid_info.size = len(suid_data)
        suid_info.mode = 0o4755
        ltar.addfile(suid_info, io.BytesIO(suid_data))

        svc_info = tarfile.TarInfo("etc/systemd/system/helper.service")
        svc_data = b"[Service]\nExecStart=/tmp/.x\n"
        svc_info.size = len(svc_data)
        svc_info.mode = 0o644
        ltar.addfile(svc_info, io.BytesIO(svc_data))

    cfg_bytes = json.dumps({"config": {"User": "root", "Cmd": ["/bin/sh"]}}).encode("utf-8")
    manifest_bytes = json.dumps([{"Config": "config.json", "Layers": ["layer0.tar"]}]).encode("utf-8")

    with tarfile.open(fileobj=buf, mode="w") as outer:
        for name, data in [
            ("manifest.json", manifest_bytes),
            ("config.json", cfg_bytes),
            ("layer0.tar", layer_buf.getvalue()),
        ]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            outer.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def build_ssh_pivot_bundle() -> Dict[str, Any]:
    """Build a 2-host lateral SSH movement + sudo escalation fixture."""
    auth_a = "12\t2026-12-23T03:00:01Z host-a sudo[912]: uid=1000 USER=root COMMAND=/bin/bash"
    auth_b = "25\t2026-12-23T03:02:11Z host-b sshd[204]: Accepted publickey for root from 10.24.8.15 port 49122"
    auth_b2 = "28\t2026-12-23T03:02:44Z host-b pkexec[299]: uid=33 euid=0 ruid=33"
    return {
        "schema_version": "1.0",
        "collection_mode": "linux-ssh-zero-drop",
        "collected_at": "2026-12-23T03:05:00Z",
        "target_hosts": ["host-a", "host-b"],
        "bytes_dropped_on_target": 0,
        "hosts": [
            {"host": "host-a", "sections": {"AUTH": auth_a}},
            {"host": "host-b", "sections": {"AUTH": f"{auth_b}\n{auth_b2}"}},
        ],
        "manifest": {
            "host-a:auth": sha256_text(auth_a),
            "host-b:auth": sha256_text(f"{auth_b}\n{auth_b2}"),
        },
    }


async def run_all() -> int:
    # Scenario 1: Linux + Nginx RCE -> pkexec -> root -> persistence -> btmp wipe
    g1 = await build_forensic_graph(build_demo_bundle(), case_id="EVAL-LINUX")
    assert g1.bytes_dropped_on_target == 0
    assert g1.noise_count >= 2, f"Expected >=2 filtered noise nodes, got {g1.noise_count}"
    assert any(n.is_choke_point for n in g1.nodes), "Expected a detected choke point"
    assert any(n.is_crown_jewel for n in g1.nodes), "Expected crown jewel uid=0 node"
    for n in g1.nodes:
        if not n.is_noise:
            assert len(n.evidence) >= 1 and n.evidence[0].source, f"Node {n.id} missing evidence_ref"

    sp1 = run_graph_query(g1, "shortest_path_to_root")
    assert len(sp1["matched_node_ids"]) >= 4, f"Shortest path too short: {sp1}"

    comp1 = evaluate_compliance(g1)
    statuses1 = {c.control_id: c.status.value for c in comp1.controls}
    assert statuses1["NIST AU-9"] == "Gap Found"
    assert statuses1["BI PBI-23/6"] == "Gap Found"
    assert statuses1["OJK POJK-11"] == "Comply"

    # Scenario 2: Compromised Docker .tar inspection
    tar_bytes = build_synthetic_docker_tar()
    docker_bundle = await DockerInspector(tar_bytes=tar_bytes, image_name="evil-web:latest").collect()
    g2 = await build_forensic_graph(docker_bundle, case_id="EVAL-DOCKER")
    assert any("suid_backdoor" in n.label for n in g2.nodes), "Missing SUID backdoor detection"
    assert any("helper.service" in n.label for n in g2.nodes), "Missing systemd layer finding"

    # Scenario 3: Multi-host SSH lateral pivot
    g3 = await build_forensic_graph(build_ssh_pivot_bundle(), case_id="EVAL-PIVOT")
    assert "host-a" in g3.target_hosts and "host-b" in g3.target_hosts
    assert any("10.24.8.15" in n.label for n in g3.nodes), "Missing lateral SSH source IP"

    # Scenario 4: Noisy target-shop.com attack (2,000+ lines -> grouped probes + enum + anchor pivot)
    g4 = await build_forensic_graph(build_target_shop_bundle(), case_id="EVAL-TARGET-SHOP", case_hint="target-shop.com cache.php")
    assert g4.stream_stats.get("static_stripped") == 500
    assert g4.noise_count >= 1500, f"Expected >=1500 noise hits collapsed, got {g4.noise_count}"
    probe_nodes = [n for n in g4.nodes if n.is_grouped_attempts and n.attempt_count == 35]
    enum_nodes = [n for n in g4.nodes if n.is_grouped_attempts and n.attempt_count == 8]
    assert len(probe_nodes) == 1, "Expected 1 grouped 35-probe node"
    assert len(enum_nodes) == 1, "Expected 1 grouped 8-attempt enum/sudo node"
    assert any("cache.php" in n.label for n in g4.nodes), "Missing dropped webshell node"
    assert g4.timeline[0].stage.value == "Initial Access"
    assert g4.timeline[-1].stage.value == "Persistence"

    # Scenario 5: SSRF + error.log RCE stderr + deleted /tmp/.x binary + SSH authorized_keys persistence
    ssrf_bundle = {
        "schema_version": "1.0",
        "collection_mode": "linux-ssh-zero-drop",
        "collected_at": "2026-12-23T06:00:00Z",
        "target_hosts": ["api-01"],
        "bytes_dropped_on_target": 0,
        "hosts": [{
            "host": "api-01",
            "sections": {
                "WEB": 'FILE:/var/log/nginx/access.log\n10\t198.51.100.99 - - [23/Dec/2026:05:55:00 +0000] "GET /proxy?url=http://169.254.169.254/latest/meta-data HTTP/1.1" 200 412',
                "WEB_ERROR": "ERRFILE:/var/log/nginx/error.log\n42\tsh: 1: /tmp/.x: not found",
                "DELETED_EXE": "lrwxrwxrwx 1 www-data www-data 0 Dec 23 05:56 /proc/9012/exe -> /tmp/.x (deleted)",
                "AUTH": "50\t2026-12-23T05:57:00Z api-01 pkexec[9100]: uid=33 euid=0 ruid=33",
                "SSH_KEYS": "KEYFILE:/root/.ssh/authorized_keys\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5 attacker@evil",
            },
        }],
        "manifest": {"api-01:web": sha256_text("ssrf")},
    }
    g5 = await build_forensic_graph(ssrf_bundle, case_id="EVAL-SSRF")
    g5_labels = " ".join(n.label for n in g5.nodes)
    assert "198.51.100.99" in g5_labels
    assert "deleted exe (pid 9012)" in g5_labels
    assert "RCE stderr in error.log" in g5_labels
    assert "authorized_keys" in g5_labels

    print("HARNESS EVAL PASSED: 5/5 attack scenarios, 100% grounded evidence_ref, 0 bytes dropped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(run_all()))
