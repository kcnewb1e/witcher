"""Parser Validation Gate: prevents unsafe, hallucinated, or non-deterministic parsers from entering production."""

from __future__ import annotations

import ipaddress
import re
from typing import List

from .models import ParserSpec, ValidationResult
from .registry import extract_fields_by_spec, validate_safe_regex


def validate_parser_spec(spec: ParserSpec, sample_records: List[str]) -> ValidationResult:
    """Validate structural safety, extraction accuracy, data types, repeatability, and anti-hallucination."""
    errors: List[str] = []
    warnings: List[str] = []

    if spec.record_regex:
        regex_err = validate_safe_regex(spec.record_regex)
        if regex_err:
            errors.append(regex_err)
    if spec.detection_signature.regex_pattern:
        sig_err = validate_safe_regex(spec.detection_signature.regex_pattern)
        if sig_err:
            errors.append(f"Signature {sig_err}")

    if not spec.field_mappings and spec.format_type not in ("kv", "json_lines", "json_array", "json_object", "csv", "tsv"):
        errors.append("ParserSpec must define at least one field mapping")

    if errors:
        return ValidationResult(passed=False, score=0.0, errors=errors, warnings=warnings)

    records = [(i + 1, i + 1, ln) for i, ln in enumerate(sample_records) if ln.strip() and not ln.lstrip().startswith("#")]
    if not records:
        return ValidationResult(passed=False, score=0.0, errors=["No non-empty sample records provided"])

    ev1, fail1 = extract_fields_by_spec(spec, records, source_file="validation_sample")
    ev2, _ = extract_fields_by_spec(spec, records, source_file="validation_sample")

    # Deterministic repeatability check
    if [e.model_dump() for e in ev1] != [e.model_dump() for e in ev2]:
        errors.append("Parser output is not deterministic across repeated runs")

    parsed_count = len(ev1)
    total_count = len(records)
    if parsed_count == 0:
        errors.append("Parser extracted 0 records from sample")
        return ValidationResult(passed=False, score=0.0, parsed_count=0, total_count=total_count, errors=errors)

    ratio = parsed_count / total_count
    if ratio < 0.5:
        errors.append(f"Parsed record yield too low ({parsed_count}/{total_count} = {ratio:.0%})")

    # Data-type, provenance, and anti-hallucination checks
    for ev in ev1:
        if not ev.event_original:
            errors.append("Original evidence was dropped during normalization")
            break
        for ip_val, label in ((ev.source_ip, "source_ip"), (ev.destination_ip, "destination_ip")):
            if ip_val:
                try:
                    ipaddress.ip_address(ip_val)
                except ValueError:
                    errors.append(f"Invalid {label} extracted: {ip_val}")
                    break
                if ip_val not in ev.event_original:
                    errors.append(f"Anti-hallucination check failed: {ip_val} absent from raw record")
                    break
        if ev.http_status_code is not None and not (100 <= ev.http_status_code <= 599):
            errors.append(f"Invalid HTTP status code: {ev.http_status_code}")
            break
        if ev.file_hash_sha256 and not re.fullmatch(r"[0-9a-fA-F]{64}", ev.file_hash_sha256):
            warnings.append(f"Non-64-hex SHA-256 extracted: {ev.file_hash_sha256}")

    if fail1:
        warnings.append(f"{len(fail1)} sample record(s) quarantined during validation")

    passed = len(errors) == 0
    return ValidationResult(
        passed=passed,
        score=round(ratio, 3) if passed else 0.0,
        parsed_count=parsed_count,
        total_count=total_count,
        errors=errors,
        warnings=warnings,
    )
