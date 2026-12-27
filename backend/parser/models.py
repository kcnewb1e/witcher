"""Canonical event, declarative parser specification, and observability models."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class FieldMappingRule(BaseModel):
    source_field: str
    target_field: str
    data_type: str = "string"


class ParserSignature(BaseModel):
    required_keys: List[str] = Field(default_factory=list)
    regex_pattern: str = ""
    min_match_ratio: float = 0.5


class ParserSpec(BaseModel):
    parser_id: str
    name: str
    version: str = "1.0.0"
    format_type: Literal[
        "json_lines",
        "json_array",
        "json_object",
        "csv",
        "tsv",
        "kv",
        "cef",
        "leef",
        "xml",
        "regex_lines",
    ]
    vendor: str = "generic"
    event_type: str = "security_telemetry"
    detection_signature: ParserSignature = Field(default_factory=ParserSignature)
    delimiter: str = ","
    record_regex: str = ""
    timestamp_field: str = ""
    timestamp_format: str = "auto"
    timestamp_timezone: str = "unknown"
    field_mappings: List[FieldMappingRule] = Field(default_factory=list)
    validation_rules: List[str] = Field(default_factory=list)
    sample_fixtures: List[str] = Field(default_factory=list)
    source: Literal["builtin", "ai_learned", "local_inferred", "manual"] = "builtin"
    validated: bool = False
    created_at: str = ""


class CanonicalEvent(BaseModel):
    timestamp: str = ""
    event_id: str = ""
    event_kind: str = "event"
    event_category: List[str] = Field(default_factory=list)
    event_type: List[str] = Field(default_factory=list)
    event_action: str = ""
    event_outcome: str = "unknown"
    event_dataset: str = ""
    event_original: str = ""

    host_name: str = ""
    host_id: str = ""
    host_ip: str = ""
    host_os_name: str = ""
    host_os_version: str = ""

    source_ip: str = ""
    source_port: Optional[int] = None
    destination_ip: str = ""
    destination_port: Optional[int] = None

    network_protocol: str = ""
    network_transport: str = ""
    network_direction: str = ""
    network_bytes: Optional[int] = None
    network_packets: Optional[int] = None

    http_method: str = ""
    http_status_code: Optional[int] = None
    http_request_id: str = ""
    url_original: str = ""
    url_path: str = ""
    url_query: str = ""

    user_name: str = ""
    user_id: str = ""
    authentication_method: str = ""
    authentication_result: str = ""

    process_pid: Optional[int] = None
    process_parent_pid: Optional[int] = None
    process_name: str = ""
    process_executable: str = ""
    process_command_line: str = ""
    file_name: str = ""
    file_path: str = ""
    file_hash_sha256: str = ""

    rule_id: str = ""
    rule_name: str = ""
    rule_category: str = ""

    parser_id: str = ""
    parser_version: str = "1.0.0"
    parser_detected_format: str = ""
    parser_confidence: float = 0.0
    parser_status: str = "parsed"

    evidence_file_name: str = ""
    evidence_file_hash: str = ""
    evidence_line_start: Optional[int] = None
    evidence_line_end: Optional[int] = None
    evidence_record_index: int = 0
    evidence_raw_event_hash: str = ""
    evidence_original_timestamp: str = ""
    evidence_original_timezone: str = "unknown"

    vendor_fields: Dict[str, Any] = Field(default_factory=dict)


class UnparsedRecord(BaseModel):
    source_file: str
    line_start: int
    line_end: int
    raw_line: str
    failure_reason: str
    detected_format: str = "unknown"


class ValidationResult(BaseModel):
    passed: bool
    score: float = 0.0
    parsed_count: int = 0
    total_count: int = 0
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


class IngestionObservability(BaseModel):
    filename: str
    detected_format: str
    encoding: str = "utf-8"
    parser_id: str = ""
    parser_version: str = ""
    total_records: int = 0
    parsed_records: int = 0
    partial_records: int = 0
    unparsed_records: int = 0
    duplicate_records: int = 0
    malformed_records: int = 0
    ai_discovery_used: bool = False
    ai_provider: str = ""
    ai_model: str = ""
    validation_status: str = "not_required"
    status: str = "Successfully Parsed"
    quarantined_samples: List[UnparsedRecord] = Field(default_factory=list)
