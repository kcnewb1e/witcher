"""Universal Log Intelligence Engine: content-based detection, layered parsing, validation gate, and quarantine."""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any, Dict, List, Optional, Tuple

from collector.log_adapters import AdapterStreamState, normalize_log_line

from .ai_discovery import discover_schema_with_ai, extract_generic_entities, infer_declarative_spec_locally
from .detector import (
    decode_bytes_safely,
    detect_binary_container,
    detect_format,
    split_logical_records,
)
from .models import (
    CanonicalEvent,
    IngestionObservability,
    ParserSpec,
    UnparsedRecord,
)
from .registry import ParserRegistry, canonical_to_collector_routes, extract_fields_by_spec
from .validator import validate_parser_spec


class UniversalLogEngine:
    """Layered adaptive log engine: Native Adapters -> Learned Registry -> AI/Local Discovery -> Quarantine."""

    def __init__(self, registry: Optional[ParserRegistry] = None) -> None:
        if registry is None:
            store_obj = None
            try:
                from backend.storage import WitcherStore
                store_obj = WitcherStore()
            except Exception:
                store_obj = None
            registry = ParserRegistry(store=store_obj)
        self.registry = registry

    def process_bytes(
        self,
        raw_bytes: bytes,
        filename: str = "stream.log",
        allow_ai_discovery: bool = True,
    ) -> Tuple[List[CanonicalEvent], List[Tuple[str, str]], IngestionObservability]:
        """Process raw file bytes end-to-end with encoding detection, format classification, and observability."""
        file_hash = hashlib.sha256(raw_bytes).hexdigest()
        bin_kind = detect_binary_container(raw_bytes, filename)
        if bin_kind == "evtx_binary":
            obs = IngestionObservability(
                filename=filename,
                detected_format="evtx_binary",
                encoding="binary",
                parser_id="binary.evtx.guard",
                parser_version="1.0.0",
                status="Unsupported Format",
                validation_status="binary_evtx_requires_export",
            )
            return [], [], obs

        text, encoding = decode_bytes_safely(raw_bytes)
        return self.process_text(text, filename=filename, encoding=encoding, file_hash=file_hash, allow_ai_discovery=allow_ai_discovery)

    def process_text(
        self,
        text: str,
        filename: str = "stream.log",
        encoding: str = "utf-8",
        file_hash: str = "",
        allow_ai_discovery: bool = True,
    ) -> Tuple[List[CanonicalEvent], List[Tuple[str, str]], IngestionObservability]:
        """Detect format from content, run layered parsing, and never silently drop unparsed records."""
        if not file_hash:
            file_hash = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

        detected_fmt, conf, fmt_meta = detect_format(text, filename=filename)
        logical_records = split_logical_records(text, detected_fmt)
        total_records = len(logical_records)

        if total_records == 0:
            obs = IngestionObservability(
                filename=filename,
                detected_format=detected_fmt,
                encoding=encoding,
                status="Malformed Input" if text.strip() else "Successfully Parsed",
            )
            return [], [], obs

        # Layer 1: Try native deterministic line adapters for standard line formats
        # (Skip Layer 1 for whole-document/SIEM formats handled by structured Layer 2 specs: cef, leef, xml, json_array, json_multiline)
        adapter_state = AdapterStreamState()
        native_routes: List[Tuple[str, str]] = []
        unmatched_records: List[Tuple[int, int, str]] = []
        seen_hashes = set()
        duplicate_count = 0

        skip_layer1 = detected_fmt in ("cef", "leef", "xml", "json_array", "json_multiline", "web_access_clf", "nginx_error")
        for ls, le, rec in logical_records:
            rec_hash = hashlib.sha256(rec.encode("utf-8", errors="replace")).hexdigest()
            if rec_hash in seen_hashes:
                duplicate_count += 1
            else:
                seen_hashes.add(rec_hash)

            routed = None if (skip_layer1 or "\n" in rec) else normalize_log_line(rec, filename, adapter_state)
            if routed is not None:
                native_routes.extend(routed)
            else:
                unmatched_records.append((ls, le, rec))

        flushed = adapter_state.flush_audit()
        if flushed:
            native_routes.extend(flushed)

        # If Layer 1 handled the majority of records cleanly, return native results + quarantine any leftovers
        if native_routes and len(unmatched_records) < max(1, int(total_records * 0.5)):
            quarantine = [
                UnparsedRecord(
                    source_file=filename,
                    line_start=ls,
                    line_end=le,
                    raw_line=raw[:512],
                    failure_reason="Record did not match native adapter rules",
                    detected_format=detected_fmt,
                )
                for ls, le, raw in unmatched_records[:50]
            ]
            parsed_cnt = total_records - len(unmatched_records)
            status = "Successfully Parsed" if not unmatched_records else "Partially Parsed"
            obs = IngestionObservability(
                filename=filename,
                detected_format=detected_fmt,
                encoding=encoding,
                parser_id="native.adapters.v1",
                parser_version="1.0.0",
                total_records=total_records,
                parsed_records=parsed_cnt,
                unparsed_records=len(unmatched_records),
                duplicate_records=duplicate_count,
                status=status,
                quarantined_samples=quarantine,
            )
            return [], native_routes, obs

        # Layer 2: Check versioned ParserRegistry (built-in CEF/LEEF/XML + previously learned AI/local specs)
        samples = [rec for _, _, rec in logical_records[:15]]
        matched_spec: Optional[ParserSpec] = self.registry.match(detected_fmt, samples)
        ai_meta: Dict[str, Any] = {"ai_discovery_used": False, "ai_provider": "", "ai_model": ""}
        validation_status = "passed"

        # Layer 3: Dynamic schema discovery (local structural inference or external AI) + Validation Gate
        if matched_spec is None:
            candidate_spec: Optional[ParserSpec] = None
            if allow_ai_discovery:
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    loop = None
                if loop is None:
                    candidate_spec, ai_meta = asyncio.run(discover_schema_with_ai(samples, detected_fmt))
                else:
                    candidate_spec = infer_declarative_spec_locally(samples, detected_fmt)
            else:
                candidate_spec = infer_declarative_spec_locally(samples, detected_fmt)

            if candidate_spec is not None:
                val = validate_parser_spec(candidate_spec, samples)
                if val.passed:
                    validated_spec = candidate_spec.model_copy(update={"validated": True})
                    matched_spec = self.registry.register(validated_spec)
                    validation_status = "passed"
                else:
                    validation_status = f"failed: {'; '.join(val.errors[:2])}"

        if matched_spec is None:
            fallback_events, fallback_failed = extract_generic_entities(logical_records, source_file=filename, file_hash=file_hash)
            if fallback_events:
                routes_fb: List[Tuple[str, str]] = list(native_routes)
                for fev in fallback_events:
                    routes_fb.extend(canonical_to_collector_routes(fev))
                quarantine = [
                    UnparsedRecord(
                        source_file=filename,
                        line_start=ls,
                        line_end=le,
                        raw_line=raw[:512],
                        failure_reason=reason,
                        detected_format=detected_fmt,
                    )
                    for ls, le, raw, reason in fallback_failed[:50]
                ]
                obs = IngestionObservability(
                    filename=filename,
                    detected_format=detected_fmt,
                    encoding=encoding,
                    parser_id="fallback.entity_extractor.v1",
                    parser_version="1.0.0",
                    total_records=total_records,
                    parsed_records=0,
                    partial_records=len(fallback_events),
                    unparsed_records=len(fallback_failed),
                    duplicate_records=duplicate_count,
                    ai_discovery_used=bool(ai_meta.get("ai_discovery_used")),
                    ai_provider=str(ai_meta.get("ai_provider") or ""),
                    ai_model=str(ai_meta.get("ai_model") or ""),
                    validation_status=validation_status,
                    status="Partially Parsed",
                    quarantined_samples=quarantine,
                )
                return fallback_events, routes_fb, obs

            quarantine = [
                UnparsedRecord(
                    source_file=filename,
                    line_start=ls,
                    line_end=le,
                    raw_line=raw[:512],
                    failure_reason="No matching parser specification; schema discovery required or validation failed",
                    detected_format=detected_fmt,
                )
                for ls, le, raw in logical_records[:50]
            ]
            status = "Validation Failed" if validation_status.startswith("failed") else (
                "Schema Discovery Required" if detected_fmt in ("unknown", "kv_log", "csv", "tsv", "json_lines") else "Unsupported Format"
            )
            obs = IngestionObservability(
                filename=filename,
                detected_format=detected_fmt,
                encoding=encoding,
                total_records=total_records,
                unparsed_records=total_records,
                duplicate_records=duplicate_count,
                ai_discovery_used=bool(ai_meta.get("ai_discovery_used")),
                ai_provider=str(ai_meta.get("ai_provider") or ""),
                ai_model=str(ai_meta.get("ai_model") or ""),
                validation_status=validation_status,
                status=status,
                quarantined_samples=quarantine,
            )
            return [], [], obs

        # Execute validated declarative spec
        canonical_events, failed_recs = extract_fields_by_spec(matched_spec, logical_records, source_file=filename, file_hash=file_hash)
        routes: List[Tuple[str, str]] = list(native_routes)
        for ev in canonical_events:
            routes.extend(canonical_to_collector_routes(ev))

        quarantine = [
            UnparsedRecord(
                source_file=filename,
                line_start=ls,
                line_end=le,
                raw_line=raw[:512],
                failure_reason=reason,
                detected_format=detected_fmt,
            )
            for ls, le, raw, reason in failed_recs[:50]
        ]

        parsed_cnt = len(canonical_events)
        unparsed_cnt = len(failed_recs)
        malformed_cnt = sum(1 for _, _, _, r in failed_recs if "Malformed" in r)
        if parsed_cnt == 0 and total_records > 0:
            status = "Malformed Input" if malformed_cnt else "Validation Failed"
        elif unparsed_cnt > 0:
            status = "Partially Parsed"
        else:
            status = "Successfully Parsed"

        obs = IngestionObservability(
            filename=filename,
            detected_format=detected_fmt,
            encoding=encoding,
            parser_id=matched_spec.parser_id,
            parser_version=matched_spec.version,
            total_records=total_records,
            parsed_records=parsed_cnt,
            unparsed_records=unparsed_cnt,
            duplicate_records=duplicate_count,
            malformed_records=malformed_cnt,
            ai_discovery_used=bool(ai_meta.get("ai_discovery_used")),
            ai_provider=str(ai_meta.get("ai_provider") or ""),
            ai_model=str(ai_meta.get("ai_model") or ""),
            validation_status=validation_status,
            status=status,
            quarantined_samples=quarantine,
        )
        return canonical_events, routes, obs
