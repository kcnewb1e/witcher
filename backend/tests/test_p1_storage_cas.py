"""Regression tests for P1 CAS blob cleanup, refcounting, and deletion audit logging."""

from __future__ import annotations

import hashlib

from backend.engine.artifact_models import ArtifactFlowRecord
from backend.engine.models import ForensicGraph
from backend.storage import WitcherStore


def _mk_case(case_id: str, sha256: str) -> ArtifactFlowRecord:
    return ArtifactFlowRecord(
        case_id=case_id,
        filename=f"{case_id}.bin",
        size_bytes=128,
        sha256=sha256,
        flow_graph=ForensicGraph(
            case_id=case_id,
            title="Test",
            target_hosts=[],
            collection_mode="static_artifact",
            created_at="2026-12-28T00:00:00Z",
            timeline=[],
            nodes=[],
            edges=[],
        ),
    )


def test_delete_artifact_case_refcounts_cas_blob_and_writes_audit_log(tmp_path):
    store = WitcherStore(tmp_path / "witcher.db")
    raw = b"MZ" + b"\x90" * 200
    digest = hashlib.sha256(raw).hexdigest()
    cas_path = tmp_path / "artifact_blobs" / "sha256" / digest[:2] / f"{digest}.bin"

    # Two cases share the exact same CAS blob
    store.save_artifact_case(_mk_case("ART-ONE", digest))
    store.save_artifact_blob("ART-ONE", raw)
    store.save_artifact_case(_mk_case("ART-TWO", digest))
    store.save_artifact_blob("ART-TWO", raw)
    assert cas_path.exists()

    # Deleting ART-ONE removes its pointer but MUST keep shared CAS blob for ART-TWO
    assert store.delete_artifact_case("ART-ONE") is True
    assert not (tmp_path / "artifact_blobs" / "ART-ONE.bin.sha256").exists()
    assert cas_path.exists()
    logs_one = store.load_audit_logs("ART-ONE")
    assert any(l["action"] == "delete_artifact_case" and l["detail"]["cas_removed"] is False for l in logs_one)

    # Deleting ART-TWO (last reference) removes pointer AND CAS blob
    assert store.delete_artifact_case("ART-TWO") is True
    assert not (tmp_path / "artifact_blobs" / "ART-TWO.bin.sha256").exists()
    assert not cas_path.exists()
    logs_two = store.load_audit_logs("ART-TWO")
    assert any(l["action"] == "delete_artifact_case" and l["detail"]["cas_removed"] is True for l in logs_two)


def test_cleanup_orphan_artifact_blobs_sweeps_pointers_and_cas(tmp_path):
    store = WitcherStore(tmp_path / "witcher.db")
    blob_dir = tmp_path / "artifact_blobs"
    orphan_sha = hashlib.sha256(b"orphan").hexdigest()
    orphan_cas = store._cas_blob_path(orphan_sha)
    orphan_cas.write_bytes(b"orphan")
    (blob_dir / "ART-GHOST.bin.sha256").write_text(orphan_sha, encoding="utf-8")

    live_sha = hashlib.sha256(b"live").hexdigest()
    store.save_artifact_case(_mk_case("ART-LIVE", live_sha))
    live_cas = store.save_artifact_blob("ART-LIVE", b"live")

    removed = store.cleanup_orphan_artifact_blobs()
    assert removed >= 2
    assert not (blob_dir / "ART-GHOST.bin.sha256").exists()
    assert not orphan_cas.exists()
    assert live_cas.exists()
