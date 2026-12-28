"""Lightweight SQLite persistence store with WAL mode for cases and compliance states.

Strictly excludes SSH passwords, private keys, and API tokens.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from backend.engine.models import ComplianceStatus, ForensicGraph

logger = logging.getLogger(__name__)


def _default_db_path() -> Path:
    env_path = os.getenv("WITCHER_DB_PATH")
    if env_path:
        return Path(env_path)
    docker_dir = Path("/app/data")
    if docker_dir.exists() and os.access(docker_dir, os.W_OK):
        return docker_dir / "witcher.db"
    local_dir = Path(__file__).resolve().parents[1] / "data"
    local_dir.mkdir(parents=True, exist_ok=True)
    return local_dir / "witcher.db"


class WitcherStore:
    """Thread-safe SQLite store using WAL mode and explicit connection closing."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = db_path or _default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    graph_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS compliance_overrides (
                    case_id TEXT NOT NULL,
                    control_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    verification_mode TEXT NOT NULL,
                    verified_at TEXT,
                    analyst_note TEXT DEFAULT '',
                    PRIMARY KEY (case_id, control_id)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS intel_cache (
                    indicator TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS meta_kv (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS raw_artifacts (
                    case_id TEXT NOT NULL,
                    artifact_key TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    byte_size INTEGER NOT NULL,
                    raw_text TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (case_id, artifact_key)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    prev_hash TEXT DEFAULT '',
                    entry_hash TEXT DEFAULT ''
                )
                """
            )
            # Migration for pre-existing audit_logs tables (hash chain columns)
            for col, ddl in (("prev_hash", "ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT DEFAULT ''"),
                             ("entry_hash", "ALTER TABLE audit_logs ADD COLUMN entry_hash TEXT DEFAULT ''")):
                try:
                    cols = [r[1] for r in conn.execute("PRAGMA table_info(audit_logs)").fetchall()]
                    if col not in cols:
                        conn.execute(ddl)
                except Exception:
                    pass
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS learned_parsers (
                    parser_key TEXT PRIMARY KEY,
                    parser_id TEXT NOT NULL,
                    version TEXT NOT NULL,
                    spec_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ingestion_reports (
                    case_id TEXT PRIMARY KEY,
                    reports_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS artifact_cases (
                    case_id TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    ecosystem TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    analysis_json TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_artifact_sha256 ON artifact_cases(sha256)")

    def save_case(self, graph: ForensicGraph) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cases (case_id, created_at, graph_json)
                VALUES (?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    created_at = excluded.created_at,
                    graph_json = excluded.graph_json
                """,
                (graph.case_id, graph.created_at, graph.model_dump_json()),
            )

    def load_all_cases(self) -> List[ForensicGraph]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT graph_json FROM cases ORDER BY created_at DESC"
            ).fetchall()
        return [ForensicGraph.model_validate_json(row[0]) for row in rows]

    def get_case(self, case_id: str) -> Optional[ForensicGraph]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT graph_json FROM cases WHERE case_id = ?", (case_id,)
            ).fetchone()
        return ForensicGraph.model_validate_json(row[0]) if row else None

    def save_compliance_override(
        self,
        case_id: str,
        control_id: str,
        status: ComplianceStatus,
        verification_mode: str,
        verified_at: Optional[str],
        analyst_note: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO compliance_overrides (
                    case_id, control_id, status, verification_mode, verified_at, analyst_note
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id, control_id) DO UPDATE SET
                    status = excluded.status,
                    verification_mode = excluded.verification_mode,
                    verified_at = excluded.verified_at,
                    analyst_note = excluded.analyst_note
                """,
                (case_id, control_id, status.value, verification_mode, verified_at, analyst_note),
            )

    def load_overrides(
        self, case_id: str
    ) -> Dict[str, Tuple[ComplianceStatus, str, Optional[str], str]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT control_id, status, verification_mode, verified_at, analyst_note
                FROM compliance_overrides WHERE case_id = ?
                """,
                (case_id,),
            ).fetchall()
        return {
            r[0]: (ComplianceStatus(r[1]), r[2], r[3], r[4] or "")
            for r in rows
        }

    def delete_override(self, case_id: str, control_id: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM compliance_overrides WHERE case_id = ? AND control_id = ?",
                (case_id, control_id),
            )

    def delete_case(self, case_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM cases WHERE case_id = ?", (case_id,))
            conn.execute("DELETE FROM compliance_overrides WHERE case_id = ?", (case_id,))
            conn.execute("DELETE FROM raw_artifacts WHERE case_id = ?", (case_id,))
        if cur.rowcount > 0:
            self.append_audit_log(case_id, "system", "delete_case", {"case_id": case_id})
        return cur.rowcount > 0

    def save_raw_artifacts(self, case_id: str, artifacts: List[Dict[str, object]]) -> None:
        if not artifacts:
            return
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            for item in artifacts:
                conn.execute(
                    """
                    INSERT INTO raw_artifacts (case_id, artifact_key, source_name, sha256, byte_size, raw_text, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(case_id, artifact_key) DO NOTHING
                    """,
                    (
                        case_id,
                        str(item.get("artifact_key") or f"{item.get('filename', item.get('source_name', 'unknown'))}:{str(item.get('sha256', ''))[:12]}"),
                        str(item.get("source_name") or item.get("filename") or "unknown"),
                        str(item.get("sha256", "")),
                        int(item.get("byte_size", 0) or 0),
                        str(item.get("raw_text") or item.get("content") or ""),
                        now_utc,
                    ),
                )

    def get_raw_artifacts(self, case_id: str) -> List[Dict[str, object]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT artifact_key, source_name, sha256, byte_size, raw_text, created_at FROM raw_artifacts WHERE case_id = ? ORDER BY source_name",
                (case_id,),
            ).fetchall()
        return [
            {
                "artifact_key": r[0],
                "source_name": r[1],
                "sha256": r[2],
                "byte_size": r[3],
                "raw_text": r[4],
                "created_at": r[5],
            }
            for r in rows
        ]

    def append_audit_log(self, case_id: str, actor: str, action: str, detail: Dict[str, object]) -> None:
        import hashlib

        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        actor_s = (actor or "system")[:80]
        action_s = action[:64]
        detail_json = json.dumps(detail)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_logs WHERE case_id = ? ORDER BY id DESC LIMIT 1",
                (case_id,),
            ).fetchone()
            prev_hash = (row[0] or "") if row else ""
            entry_hash = hashlib.sha256(
                (prev_hash + "|" + case_id + "|" + actor_s + "|" + action_s + "|" + detail_json + "|" + now_utc).encode("utf-8")
            ).hexdigest()
            conn.execute(
                "INSERT INTO audit_logs (case_id, actor, action, detail_json, created_at, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (case_id, actor_s, action_s, detail_json, now_utc, prev_hash, entry_hash),
            )

    def load_audit_logs(self, case_id: str) -> List[Dict[str, object]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT actor, action, detail_json, created_at, prev_hash, entry_hash FROM audit_logs WHERE case_id = ? ORDER BY id ASC",
                (case_id,),
            ).fetchall()
        out: List[Dict[str, object]] = []
        for actor, action, detail_json, created_at, prev_hash, entry_hash in rows:
            try:
                detail = json.loads(detail_json)
            except Exception:
                detail = {"raw": detail_json}
            out.append({
                "actor": actor,
                "action": action,
                "detail": detail,
                "created_at": created_at,
                "prev_hash": prev_hash or "",
                "entry_hash": entry_hash or "",
            })
        return out

    def verify_audit_chain(self, case_id: str) -> Dict[str, object]:
        """Verify the hash chain of audit_logs for a case (tamper detection)."""
        import hashlib

        logs = self.load_audit_logs(case_id)
        expected_prev = ""
        broken_at: Optional[int] = None
        for idx, entry in enumerate(logs):
            detail_json = json.dumps(entry.get("detail"))
            recomputed = hashlib.sha256(
                (
                    expected_prev
                    + "|"
                    + case_id
                    + "|"
                    + str(entry.get("actor") or "")
                    + "|"
                    + str(entry.get("action") or "")
                    + "|"
                    + detail_json
                    + "|"
                    + str(entry.get("created_at") or "")
                ).encode("utf-8")
            ).hexdigest()
            if entry.get("prev_hash") != expected_prev or entry.get("entry_hash") != recomputed:
                broken_at = idx
                break
            expected_prev = str(entry.get("entry_hash") or "")
        return {
            "case_id": case_id,
            "ok": broken_at is None,
            "entries": len(logs),
            "broken_at": broken_at,
            "head_hash": expected_prev if broken_at is None else "",
        }

    def get_intel_cache(self, indicator: str) -> Optional[Tuple[str, str]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json, updated_at FROM intel_cache WHERE indicator = ?",
                (indicator,),
            ).fetchone()
        return (row[0], row[1]) if row else None

    def set_intel_cache(self, indicator: str, kind: str, payload_json: str, updated_at: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO intel_cache (indicator, kind, payload_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(indicator) DO UPDATE SET
                    kind = excluded.kind,
                    payload_json = excluded.payload_json,
                    updated_at = excluded.updated_at
                """,
                (indicator, kind, payload_json, updated_at),
            )

    def get_meta(self, key: str) -> Optional[str]:
        with self._connect() as conn:
            row = conn.execute("SELECT v FROM meta_kv WHERE k = ?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, val: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO meta_kv (k, v) VALUES (?, ?)
                ON CONFLICT(k) DO UPDATE SET v = excluded.v
                """,
                (key, val),
            )

    def save_learned_parser(self, spec_dict: Dict[str, Any]) -> None:
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        pid = str(spec_dict.get("parser_id") or "")
        ver = str(spec_dict.get("version") or "1.0.0")
        pkey = f"{pid}@{ver}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO learned_parsers (parser_key, parser_id, version, spec_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(parser_key) DO UPDATE SET
                    spec_json = excluded.spec_json,
                    updated_at = excluded.updated_at
                """,
                (pkey, pid, ver, json.dumps(spec_dict), now_utc),
            )

    def load_learned_parsers(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT spec_json FROM learned_parsers ORDER BY updated_at DESC").fetchall()
        out: List[Dict[str, Any]] = []
        for (sj,) in rows:
            try:
                out.append(json.loads(sj))
            except Exception:
                continue
        return out

    def save_ingestion_reports(self, case_id: str, reports: List[Dict[str, Any]]) -> None:
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ingestion_reports (case_id, reports_json, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    reports_json = excluded.reports_json,
                    created_at = excluded.created_at
                """,
                (case_id, json.dumps(reports), now_utc),
            )

    def load_ingestion_reports(self, case_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT reports_json FROM ingestion_reports WHERE case_id = ?", (case_id,)).fetchone()
        if not row:
            return []
        try:
            return list(json.loads(row[0]))
        except Exception:
            return []

    def save_artifact_case(self, record: Any) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO artifact_cases (case_id, sha256, filename, ecosystem, risk_score, verdict, created_at, analysis_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    sha256 = excluded.sha256,
                    filename = excluded.filename,
                    ecosystem = excluded.ecosystem,
                    risk_score = excluded.risk_score,
                    verdict = excluded.verdict,
                    created_at = excluded.created_at,
                    analysis_json = excluded.analysis_json
                """,
                (
                    record.case_id,
                    record.sha256,
                    record.filename,
                    record.ecosystem,
                    int(record.risk_score),
                    record.verdict,
                    record.created_at,
                    record.model_dump_json(),
                ),
            )

    def load_all_artifact_cases(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT analysis_json FROM artifact_cases ORDER BY created_at DESC"
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for (raw,) in rows:
            try:
                out.append(json.loads(raw))
            except Exception:
                continue
        return out

    def get_artifact_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT analysis_json FROM artifact_cases WHERE case_id = ?", (case_id,)
            ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except Exception:
            return None

    def _remove_unreferenced_cas_blob(self, digest: str) -> bool:
        """Delete a CAS blob only when no artifact_cases row and no .bin.sha256 pointer references it."""
        clean = "".join(ch for ch in (digest or "").lower() if ch in "0123456789abcdef")
        if len(clean) != 64:
            return False
        with self._connect() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM artifact_cases WHERE lower(sha256) = ?", (clean,)).fetchone()[0]
        if cnt > 0:
            return False
        blob_dir = self.db_path.parent / "artifact_blobs"
        if blob_dir.exists():
            for ptr in blob_dir.glob("*.bin.sha256"):
                try:
                    if ptr.read_text(encoding="utf-8").strip().lower() == clean:
                        return False
                except OSError:
                    continue
        cas_path = blob_dir / "sha256" / clean[:2] / f"{clean}.bin"
        if cas_path.exists():
            try:
                os.chmod(cas_path, 0o600)
                cas_path.unlink()
                return True
            except OSError as exc:
                logger.warning("Failed deleting CAS blob %s: %s", cas_path, exc)
        return False

    def delete_artifact_case(self, case_id: str) -> bool:
        blob_path = self.artifact_blob_path(case_id)
        ptr_path = blob_path.with_suffix(".bin.sha256")
        cas_digest = ""
        if ptr_path.exists():
            try:
                cas_digest = ptr_path.read_text(encoding="utf-8").strip().lower()
                os.chmod(ptr_path, 0o600)
                ptr_path.unlink()
            except OSError as exc:
                logger.warning("Failed deleting CAS pointer %s: %s", ptr_path, exc)
        if blob_path.exists():
            try:
                os.chmod(blob_path, 0o600)
                blob_path.unlink()
            except OSError as exc:
                logger.warning("Failed deleting artifact blob %s: %s", blob_path, exc)
        # Clean up any carved child blobs for this case (including emu_* / nested child_L* blobs)
        safe_id = "".join(ch for ch in (case_id or "") if ch.isalnum() or ch in ("-", "_"))[:32] or "unknown"
        blob_dir = self.db_path.parent / "artifact_blobs"
        removed = 0
        if blob_dir.exists():
            prefixes = (f"{safe_id}_*.bin", f"{safe_id}-*.bin")
            seen_files = set()
            for pat in prefixes:
                for child_file in blob_dir.glob(pat):
                    if child_file in seen_files:
                        continue
                    seen_files.add(child_file)
                    try:
                        os.chmod(child_file, 0o600)
                        child_file.unlink()
                        removed += 1
                    except OSError as exc:
                        logger.warning("Failed deleting child blob %s: %s", child_file, exc)
        with self._connect() as conn:
            if not cas_digest:
                row = conn.execute("SELECT sha256 FROM artifact_cases WHERE case_id = ?", (case_id,)).fetchone()
                if row and row[0]:
                    cas_digest = str(row[0]).strip().lower()
            cur = conn.execute("DELETE FROM artifact_cases WHERE case_id = ?", (case_id,))
            deleted_row = cur.rowcount > 0
        cas_removed = self._remove_unreferenced_cas_blob(cas_digest) if cas_digest else False
        if deleted_row or removed > 0 or cas_removed:
            self.append_audit_log(
                case_id,
                "system",
                "delete_artifact_case",
                {"case_id": case_id, "sha256": cas_digest, "child_blobs_removed": removed, "cas_removed": cas_removed},
            )
        return deleted_row or removed > 0 or cas_removed

    def cleanup_orphan_artifact_blobs(self) -> int:
        """Delete orphan child blobs, .bin.sha256 pointers, and unreferenced CAS blobs."""
        blob_dir = self.db_path.parent / "artifact_blobs"
        if not blob_dir.exists():
            return 0
        with self._connect() as conn:
            rows = conn.execute("SELECT case_id, sha256 FROM artifact_cases").fetchall()
        live_cases = {str(r[0]) for r in rows if r and r[0]}
        live_shas = {str(r[1]).strip().lower() for r in rows if r and r[1]}
        removed = 0
        for ptr in blob_dir.glob("*.bin.sha256"):
            cid = ptr.name[: -len(".bin.sha256")]
            if cid not in live_cases:
                try:
                    os.chmod(ptr, 0o600)
                    ptr.unlink()
                    removed += 1
                except OSError as exc:
                    logger.warning("Failed removing orphan pointer %s: %s", ptr, exc)
            else:
                try:
                    live_shas.add(ptr.read_text(encoding="utf-8").strip().lower())
                except OSError:
                    continue
        for f in blob_dir.glob("*.bin"):
            stem = f.stem
            # Child patterns: ART-XXXX_<child>.bin or ART-XXXX-<child>.bin (not the primary ART-XXXX.bin itself)
            parent_id = None
            for sep in ("_", "-"):
                if sep in stem:
                    parent_id = stem.split(sep, 1)[0]
                    break
            if not parent_id or parent_id == stem:
                continue
            if parent_id in live_cases or stem in live_cases:
                continue
            try:
                os.chmod(f, 0o600)
                f.unlink()
                removed += 1
            except OSError as exc:
                logger.warning("Failed removing orphan blob %s: %s", f, exc)
        cas_root = blob_dir / "sha256"
        if cas_root.exists():
            for cf in cas_root.rglob("*.bin"):
                if cf.stem.lower() not in live_shas:
                    try:
                        os.chmod(cf, 0o600)
                        cf.unlink()
                        removed += 1
                    except OSError as exc:
                        logger.warning("Failed removing orphan CAS blob %s: %s", cf, exc)
        return removed

    def child_blob_path(self, case_id: str, child_id: str) -> Path:
        safe_case = "".join(ch for ch in (case_id or "") if ch.isalnum() or ch in ("-", "_"))[:32] or "unknown"
        safe_child = "".join(ch for ch in (child_id or "") if ch.isalnum() or ch in ("-", "_"))[:32] or "child"
        blob_dir = self.db_path.parent / "artifact_blobs"
        blob_dir.mkdir(parents=True, exist_ok=True)
        return blob_dir / f"{safe_case}_{safe_child}.bin"

    def save_child_blob(self, case_id: str, child_id: str, raw: bytes) -> Path:
        path = self.child_blob_path(case_id, child_id)
        if path.exists():
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        path.write_bytes(raw)
        try:
            os.chmod(path, 0o400)
        except OSError:
            pass
        return path

    def load_child_blob(self, case_id: str, child_id: str) -> Optional[bytes]:
        path = self.child_blob_path(case_id, child_id)
        if not path.exists():
            return None
        try:
            return path.read_bytes()
        except OSError:
            return None

    def artifact_blob_path(self, case_id: str) -> Path:
        safe_id = "".join(ch for ch in (case_id or "") if ch.isalnum() or ch in ("-", "_"))[:32] or "unknown"
        blob_dir = self.db_path.parent / "artifact_blobs"
        blob_dir.mkdir(parents=True, exist_ok=True)
        return blob_dir / f"{safe_id}.bin"

    def _cas_blob_path(self, sha256: str) -> Path:
        digest = "".join(ch for ch in (sha256 or "").lower() if ch in "0123456789abcdef")
        if len(digest) != 64:
            digest = hashlib.sha256(digest.encode("utf-8")).hexdigest()
        cas_dir = self.db_path.parent / "artifact_blobs" / "sha256" / digest[:2]
        cas_dir.mkdir(parents=True, exist_ok=True)
        return cas_dir / f"{digest}.bin"

    def save_artifact_blob(self, case_id: str, raw: bytes) -> Path:
        """Store blob using SHA-256 content-addressed deduplication with per-case pointer."""
        digest = hashlib.sha256(raw).hexdigest()
        cas_path = self._cas_blob_path(digest)
        if not cas_path.exists():
            cas_path.write_bytes(raw)
            try:
                os.chmod(cas_path, 0o400)
            except OSError:
                pass
        ptr_path = self.artifact_blob_path(case_id).with_suffix(".bin.sha256")
        ptr_path.write_text(digest, encoding="utf-8")
        return cas_path

    def load_artifact_blob(self, case_id: str) -> Optional[bytes]:
        # 1. Backward-compatible fallback for legacy per-case raw blobs
        path = self.artifact_blob_path(case_id)
        if path.exists():
            try:
                return path.read_bytes()
            except OSError:
                return None
        # 2. Content-addressed pointer lookup (deduplicated storage)
        ptr_path = path.with_suffix(".bin.sha256")
        if ptr_path.exists():
            try:
                digest = ptr_path.read_text(encoding="utf-8").strip()
                cas_path = self._cas_blob_path(digest)
                if cas_path.exists():
                    return cas_path.read_bytes()
            except OSError:
                return None
        return None

    def find_artifacts_by_sha256(self, sha256: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT case_id, filename, ecosystem, risk_score, verdict, created_at FROM artifact_cases WHERE sha256 = ? ORDER BY created_at DESC",
                (sha256,),
            ).fetchall()
        return [
            {
                "case_id": r[0],
                "filename": r[1],
                "ecosystem": r[2],
                "risk_score": r[3],
                "verdict": r[4],
                "created_at": r[5],
            }
            for r in rows
        ]
