"""Versioned parser registry and safe declarative parser execution engine (zero eval/exec)."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
import threading
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .detector import parse_timestamp_aware
from .models import CanonicalEvent, FieldMappingRule, ParserSignature, ParserSpec

_NESTED_QUANT_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*?]")
_KV_EXTRACT_RE = re.compile(r"""([A-Za-z0-9_.-]+)=("([^"]*)"|'([^']*)'|(\S+))""")


def validate_safe_regex(pattern: str) -> Optional[str]:
    """Check regex length, syntax, and obvious catastrophic backtracking patterns."""
    if not pattern:
        return None
    if len(pattern) > 500:
        return "Regex exceeds maximum allowed length (500 chars)"
    if _NESTED_QUANT_RE.search(pattern):
        return "Regex rejected due to nested quantifier (ReDoS risk)"
    try:
        re.compile(pattern)
    except re.error as exc:
        return f"Invalid regex: {exc}"
    return None


def _get_nested(obj: Dict[str, Any], path: str) -> Any:
    """Resolve dot-separated path or flat key from dict."""
    if path in obj:
        return obj[path]
    cur: Any = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _flatten_dict(d: Dict[str, Any], prefix: str = "") -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in d.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(_flatten_dict(v, key))
        else:
            out[key] = v
    return out


def _coerce_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        return int(str(val).strip())
    except ValueError:
        return None


def _apply_field_mappings(
    raw_fields: Dict[str, Any],
    mappings: List[FieldMappingRule],
    ts_field: str,
    raw_record: str,
    spec: ParserSpec,
    source_file: str,
    file_hash: str,
    line_start: int,
    line_end: int,
    rec_index: int,
) -> CanonicalEvent:
    """Map extracted dict fields into CanonicalEvent while preserving all unmapped fields in vendor_fields."""
    ev = CanonicalEvent(
        event_original=raw_record,
        parser_id=spec.parser_id,
        parser_version=spec.version,
        parser_detected_format=spec.format_type,
        parser_confidence=0.92 if spec.validated else 0.75,
        parser_status="parsed",
        evidence_file_name=source_file,
        evidence_file_hash=file_hash,
        evidence_line_start=line_start,
        evidence_line_end=line_end,
        evidence_record_index=rec_index,
        evidence_raw_event_hash=hashlib.sha256(raw_record.encode("utf-8", errors="replace")).hexdigest(),
    )

    mapped_sources = set()
    field_map_attr = {
        "source.ip": "source_ip",
        "source_ip": "source_ip",
        "source.port": "source_port",
        "source_port": "source_port",
        "destination.ip": "destination_ip",
        "destination_ip": "destination_ip",
        "destination.port": "destination_port",
        "destination_port": "destination_port",
        "host.name": "host_name",
        "host.hostname": "host_name",
        "host_name": "host_name",
        "host.ip": "host_ip",
        "user.name": "user_name",
        "user_name": "user_name",
        "http.request.method": "http_method",
        "http_method": "http_method",
        "http.response.status_code": "http_status_code",
        "http_status_code": "http_status_code",
        "url.path": "url_path",
        "url_path": "url_path",
        "url.query": "url_query",
        "url_query": "url_query",
        "url.original": "url_original",
        "url_original": "url_original",
        "network.protocol": "network_protocol",
        "network.transport": "network_transport",
        "network.direction": "network_direction",
        "network.bytes": "network_bytes",
        "event.action": "event_action",
        "event_action": "event_action",
        "event.outcome": "event_outcome",
        "event.dataset": "event_dataset",
        "process.pid": "process_pid",
        "process.parent.pid": "process_parent_pid",
        "process.name": "process_name",
        "process.executable": "process_executable",
        "process.command_line": "process_command_line",
        "file.name": "file_name",
        "file.path": "file_path",
        "file.hash.sha256": "file_hash_sha256",
        "rule.id": "rule_id",
        "rule.name": "rule_name",
        "authentication.method": "authentication_method",
        "authentication.result": "authentication_result",
    }

    for rule in mappings:
        val = _get_nested(raw_fields, rule.source_field)
        if val is None or val == "":
            continue
        mapped_sources.add(rule.source_field)
        attr = field_map_attr.get(rule.target_field)
        if attr:
            if attr in ("source_port", "destination_port", "http_status_code", "network_bytes", "process_pid", "process_parent_pid"):
                coerced = _coerce_int(val)
                if coerced is not None:
                    setattr(ev, attr, coerced)
            else:
                setattr(ev, attr, str(val).strip())

    # Timestamp resolution
    raw_ts_val = _get_nested(raw_fields, ts_field) if ts_field else None
    if raw_ts_val is None:
        for cand_k in ("@timestamp", "timestamp", "time", "ts", "UtcTime", "event_time", "datetime", "date"):
            raw_ts_val = _get_nested(raw_fields, cand_k)
            if raw_ts_val:
                break
    if raw_ts_val:
        norm_ts, orig_ts, orig_tz, _ = parse_timestamp_aware(raw_ts_val)
        ev.timestamp = norm_ts
        ev.evidence_original_timestamp = orig_ts
        ev.evidence_original_timezone = orig_tz

    # Preserve all unmapped/vendor-specific fields
    flat = _flatten_dict(raw_fields)
    ev.vendor_fields = {k: v for k, v in flat.items() if k not in mapped_sources}
    if not ev.event_dataset:
        ev.event_dataset = spec.event_type or spec.vendor
    return ev


def extract_fields_by_spec(
    spec: ParserSpec,
    records: List[Tuple[int, int, str]],
    source_file: str = "stream",
    file_hash: str = "",
) -> Tuple[List[CanonicalEvent], List[Tuple[int, int, str, str]]]:
    """Execute a declarative ParserSpec safely on logical records.

    Returns (parsed_events, failed_records[(line_start, line_end, raw, reason)]).
    """
    effective_regex = spec.record_regex or (spec.detection_signature.regex_pattern if spec.format_type == "regex_lines" else "")
    if effective_regex:
        err = validate_safe_regex(effective_regex)
        if err:
            return [], [(ls, le, raw, err) for ls, le, raw in records]
        compiled_re = re.compile(effective_regex)
    else:
        compiled_re = None

    parsed: List[CanonicalEvent] = []
    failed: List[Tuple[int, int, str, str]] = []
    csv_header: Optional[List[str]] = None

    for idx, (ls, le, raw) in enumerate(records, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            if s.startswith("# Fields:") or s.startswith("#Fields:"):
                csv_header = s.split(":", 1)[1].strip().split()
            continue

        raw_dict: Optional[Dict[str, Any]] = None
        fail_reason = ""

        if spec.format_type in ("json_lines", "json_array", "json_object"):
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    raw_dict = obj
                else:
                    fail_reason = "JSON record is not an object"
            except json.JSONDecodeError as exc:
                fail_reason = f"Malformed JSON: {exc.msg}"

        elif spec.format_type in ("csv", "tsv"):
            delim = "\t" if spec.format_type == "tsv" else (spec.delimiter or ",")
            try:
                row = next(csv.reader(io.StringIO(s), delimiter=delim))
            except Exception as exc:
                row = []
                fail_reason = f"CSV parse error: {exc}"
            if row:
                if csv_header is None and all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_ .-]*", c.strip()) for c in row):
                    csv_header = [c.strip() for c in row]
                    continue
                if csv_header and len(row) == len(csv_header):
                    raw_dict = dict(zip(csv_header, row))
                else:
                    raw_dict = {f"col_{i}": v for i, v in enumerate(row)}

        elif spec.format_type == "kv":
            matches = _KV_EXTRACT_RE.findall(s)
            if matches:
                raw_dict = {m[0]: (m[2] or m[3] or m[4]) for m in matches}
            else:
                fail_reason = "No key=value pairs found"

        elif spec.format_type == "cef":
            # CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
            parts = s.split("|", 7)
            if len(parts) >= 7 and parts[0].startswith("CEF:"):
                raw_dict = {
                    "cef.version": parts[0].replace("CEF:", ""),
                    "device.vendor": parts[1],
                    "device.product": parts[2],
                    "device.version": parts[3],
                    "rule.id": parts[4],
                    "rule.name": parts[5],
                    "severity": parts[6],
                }
                if len(parts) == 8:
                    for m in _KV_EXTRACT_RE.findall(parts[7]):
                        raw_dict[m[0]] = m[2] or m[3] or m[4]
            else:
                fail_reason = "Invalid CEF header"

        elif spec.format_type == "leef":
            # LEEF:Version|Vendor|Product|Version|EventID|Extension
            parts = s.split("|", 5)
            if len(parts) >= 5 and parts[0].startswith("LEEF:"):
                raw_dict = {
                    "leef.version": parts[0].replace("LEEF:", ""),
                    "device.vendor": parts[1],
                    "device.product": parts[2],
                    "device.version": parts[3],
                    "rule.id": parts[4],
                }
                if len(parts) == 6:
                    for m in _KV_EXTRACT_RE.findall(parts[5]):
                        raw_dict[m[0]] = m[2] or m[3] or m[4]
            else:
                fail_reason = "Invalid LEEF header"

        elif spec.format_type == "xml":
            try:
                elem = ET.fromstring(s)
                raw_dict = {"tag": elem.tag, **{k: v for k, v in elem.attrib.items()}}
                for child in elem.iter():
                    if child.text and child.text.strip():
                        key = child.attrib.get("Name") or child.tag
                        raw_dict[key] = child.text.strip()
                    for ak, av in child.attrib.items():
                        raw_dict[f"{child.tag}.{ak}"] = av
            except ET.ParseError as exc:
                fail_reason = f"Malformed XML: {exc}"

        elif spec.format_type == "regex_lines" and compiled_re is not None:
            m = compiled_re.search(s)
            if m:
                raw_dict = m.groupdict() if m.groupdict() else {f"g{i}": g for i, g in enumerate(m.groups(), start=1)}
            else:
                fail_reason = "Record did not match declarative regex"

        if raw_dict is None:
            failed.append((ls, le, raw, fail_reason or "Unparsed record"))
            continue

        parsed.append(
            _apply_field_mappings(
                raw_dict,
                spec.field_mappings,
                spec.timestamp_field,
                raw,
                spec,
                source_file,
                file_hash,
                ls,
                le,
                idx,
            )
        )

    return parsed, failed


def canonical_to_collector_routes(ev: CanonicalEvent) -> List[Tuple[str, str]]:
    """Bridge a CanonicalEvent into Witcher's collector section tuple(s) for downstream correlation."""
    ts = ev.timestamp or ev.evidence_original_timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = ev.host_name or "collected-host"
    raw_s = ev.event_original.replace("\n", " ").strip()[:512]

    if ev.process_executable or ev.process_command_line or ev.process_pid:
        sysmon_obj = {
            "UtcTime": ts,
            "EventID": 1,
            "EventType": "ProcessCreate",
            "Computer": host,
            "User": ev.user_name or "unknown",
            "ProcessId": ev.process_pid or 0,
            "ParentProcessId": ev.process_parent_pid or 0,
            "Image": ev.process_executable or ev.process_name or "unknown",
            "CommandLine": ev.process_command_line or ev.process_executable or raw_s[:240],
            "_raw_line": raw_s,
        }
        return [("SYSMON", json.dumps(sysmon_obj))]

    if ev.source_ip and ev.url_path and (ev.rule_id or ev.http_status_code):
        act = (ev.event_action or ("BLOCK" if ev.http_status_code in (403, 406) else "LOG")).upper()
        if ev.rule_id or act in ("BLOCK", "DENY", "DETECT", "CHALLENGE"):
            uri = f"{ev.url_path}?{ev.url_query}" if ev.url_query else ev.url_path
            line = "|".join([
                ts,
                ev.parser_id or "universal-waf",
                act,
                ev.rule_id or "-",
                ev.source_ip,
                (ev.http_method or "GET").upper(),
                host,
                uri,
                str(ev.http_status_code or 200),
                "-",
                ev.rule_name or raw_s[:180],
                raw_s,
            ])
            return [("WAF", line)]

    if ev.source_ip and ev.destination_ip and (ev.destination_port or ev.network_transport):
        act = (ev.event_action or "ALLOW").upper()
        if any(k in act for k in ("DENY", "BLOCK", "DROP", "REJECT")):
            act = "DENY"
        elif any(k in act for k in ("ALLOW", "ACCEPT", "PERMIT", "PASS")):
            act = "ALLOW"
        line = "|".join([
            ts,
            ev.parser_id or "universal",
            act,
            ev.source_ip,
            str(ev.source_port or 0),
            ev.destination_ip,
            str(ev.destination_port or 0),
            (ev.network_transport or "TCP").upper(),
            host,
            ev.rule_name or ev.rule_id or "fw-rule",
            raw_s,
        ])
        return [("FIREWALL", line)]

    if ev.user_name and (ev.authentication_result or ev.authentication_method):
        res = (ev.authentication_result or "").lower()
        verb = "Failed password" if any(k in res for k in ("fail", "deny")) else "Accepted publickey"
        sip = ev.source_ip or "127.0.0.1"
        return [("AUTH", f"{ts} {host} sshd[0]: {verb} for {ev.user_name} from {sip} port 22 ssh2")]

    if ev.source_ip and ev.url_path and ev.http_status_code:
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            clf_ts = dt.strftime("%d/%b/%Y:%H:%M:%S +0000")
        except Exception:
            clf_ts = "01/Jan/1970:00:00:00 +0000"
        uri = f"{ev.url_path}?{ev.url_query}" if ev.url_query else ev.url_path
        return [("WEB", f'{ev.source_ip} - - [{clf_ts}] "{ev.http_method or "GET"} {uri} HTTP/1.1" {ev.http_status_code} 512 "-" "-" host={host}')]

    return []


class ParserRegistry:
    """Thread-safe versioned registry of native and learned declarative ParserSpecs."""

    def __init__(self, store: Any = None) -> None:
        self._lock = threading.RLock()
        self._specs: Dict[str, ParserSpec] = {}
        self._store = store
        self._seed_builtin_specs()
        if store is not None:
            self.load_from_store(store)

    def _seed_builtin_specs(self) -> None:
        builtins = [
            ParserSpec(
                parser_id="builtin.cef.v1",
                name="CEF Security Telemetry Parser",
                version="1.0.0",
                format_type="cef",
                vendor="arcsight-cef",
                event_type="security_alert",
                detection_signature=ParserSignature(regex_pattern=r"^CEF:\d+\|"),
                field_mappings=[
                    FieldMappingRule(source_field="src", target_field="source.ip", data_type="ip"),
                    FieldMappingRule(source_field="spt", target_field="source.port", data_type="int"),
                    FieldMappingRule(source_field="dst", target_field="destination.ip", data_type="ip"),
                    FieldMappingRule(source_field="dpt", target_field="destination.port", data_type="int"),
                    FieldMappingRule(source_field="proto", target_field="network.transport", data_type="string"),
                    FieldMappingRule(source_field="act", target_field="event.action", data_type="string"),
                    FieldMappingRule(source_field="dhost", target_field="host.name", data_type="string"),
                    FieldMappingRule(source_field="suser", target_field="user.name", data_type="string"),
                    FieldMappingRule(source_field="request", target_field="url.path", data_type="string"),
                    FieldMappingRule(source_field="rule.id", target_field="rule.id", data_type="string"),
                    FieldMappingRule(source_field="rule.name", target_field="rule.name", data_type="string"),
                    FieldMappingRule(source_field="rt", target_field="@timestamp", data_type="timestamp"),
                ],
                source="builtin",
                validated=True,
            ),
            ParserSpec(
                parser_id="builtin.leef.v1",
                name="LEEF Security Telemetry Parser",
                version="1.0.0",
                format_type="leef",
                vendor="qradar-leef",
                event_type="security_alert",
                detection_signature=ParserSignature(regex_pattern=r"^LEEF:\d[\d.]*\|"),
                field_mappings=[
                    FieldMappingRule(source_field="src", target_field="source.ip", data_type="ip"),
                    FieldMappingRule(source_field="srcPort", target_field="source.port", data_type="int"),
                    FieldMappingRule(source_field="dst", target_field="destination.ip", data_type="ip"),
                    FieldMappingRule(source_field="dstPort", target_field="destination.port", data_type="int"),
                    FieldMappingRule(source_field="proto", target_field="network.transport", data_type="string"),
                    FieldMappingRule(source_field="action", target_field="event.action", data_type="string"),
                    FieldMappingRule(source_field="usrName", target_field="user.name", data_type="string"),
                    FieldMappingRule(source_field="rule.id", target_field="rule.id", data_type="string"),
                    FieldMappingRule(source_field="devTime", target_field="@timestamp", data_type="timestamp"),
                ],
                source="builtin",
                validated=True,
            ),
            ParserSpec(
                parser_id="builtin.win_event_xml.v1",
                name="Windows Event XML Parser",
                version="1.0.0",
                format_type="xml",
                vendor="microsoft-windows",
                event_type="windows_event",
                detection_signature=ParserSignature(regex_pattern=r"<Event\b"),
                field_mappings=[
                    FieldMappingRule(source_field="IpAddress", target_field="source.ip", data_type="ip"),
                    FieldMappingRule(source_field="TargetUserName", target_field="user.name", data_type="string"),
                    FieldMappingRule(source_field="SubjectUserName", target_field="user.name", data_type="string"),
                    FieldMappingRule(source_field="Computer", target_field="host.name", data_type="string"),
                    FieldMappingRule(source_field="ProcessId", target_field="process.pid", data_type="int"),
                    FieldMappingRule(source_field="ParentProcessId", target_field="process.parent.pid", data_type="int"),
                    FieldMappingRule(source_field="Image", target_field="process.executable", data_type="string"),
                    FieldMappingRule(source_field="NewProcessName", target_field="process.executable", data_type="string"),
                    FieldMappingRule(source_field="CommandLine", target_field="process.command_line", data_type="string"),
                    FieldMappingRule(source_field="TimeCreated.SystemTime", target_field="@timestamp", data_type="timestamp"),
                    FieldMappingRule(source_field="EventID", target_field="rule.id", data_type="string"),
                ],
                source="builtin",
                validated=True,
            ),
            ParserSpec(
                parser_id="builtin.web_access_clf.v1",
                name="Nginx / Apache Access Log Parser",
                version="1.0.0",
                format_type="regex_lines",
                vendor="nginx-apache",
                event_type="web_access",
                detection_signature=ParserSignature(
                    regex_pattern=r'^(?P<source_ip>\S+)\s+\S+\s+(?P<user_name>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"(?P<http_method>[A-Z]+)\s+(?P<url_path>[^\s?"]+)(?:\?(?P<url_query>[^\s"]+))?\s+HTTP/[\d.]+"\s+(?P<http_status_code>\d{3})\s+(?P<network_bytes>\d+|-)(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?(?:.*?host=(?P<host_name>[^\s"]+))?',
                    min_match_ratio=0.5,
                ),
                timestamp_field="ts",
                field_mappings=[
                    FieldMappingRule(source_field="source_ip", target_field="source.ip", data_type="ip"),
                    FieldMappingRule(source_field="user_name", target_field="user.name", data_type="string"),
                    FieldMappingRule(source_field="http_method", target_field="http.request.method", data_type="string"),
                    FieldMappingRule(source_field="url_path", target_field="url.path", data_type="string"),
                    FieldMappingRule(source_field="url_query", target_field="url.query", data_type="string"),
                    FieldMappingRule(source_field="http_status_code", target_field="http.response.status_code", data_type="int"),
                    FieldMappingRule(source_field="network_bytes", target_field="network.bytes", data_type="int"),
                    FieldMappingRule(source_field="host_name", target_field="host.name", data_type="string"),
                    FieldMappingRule(source_field="ts", target_field="@timestamp", data_type="timestamp"),
                ],
                source="builtin",
                validated=True,
            ),
            ParserSpec(
                parser_id="builtin.nginx_error.v1",
                name="Nginx Native Error Log Parser",
                version="1.0.0",
                format_type="regex_lines",
                vendor="nginx",
                event_type="web_error",
                detection_signature=ParserSignature(
                    regex_pattern=r'^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<lvl>\w+)\]\s+\d+#\d+:\s+\*\d+\s+(?P<msg>[^,]+),\s+client:\s+(?P<source_ip>[^\s,]+)(?:,\s+server:\s+(?P<host_name>[^\s,]+))?.*?request:\s+"(?P<http_method>[A-Z]+)\s+(?P<url_path>[^\s?"]+)(?:\?(?P<url_query>[^\s"]+))?[^"]*"(?:,\s+upstream:\s+"(?P<upstream>[^"]+)")?',
                    min_match_ratio=0.4,
                ),
                timestamp_field="ts",
                field_mappings=[
                    FieldMappingRule(source_field="source_ip", target_field="source.ip", data_type="ip"),
                    FieldMappingRule(source_field="host_name", target_field="host.name", data_type="string"),
                    FieldMappingRule(source_field="http_method", target_field="http.request.method", data_type="string"),
                    FieldMappingRule(source_field="url_path", target_field="url.path", data_type="string"),
                    FieldMappingRule(source_field="url_query", target_field="url.query", data_type="string"),
                    FieldMappingRule(source_field="lvl", target_field="event.action", data_type="string"),
                    FieldMappingRule(source_field="msg", target_field="rule.name", data_type="string"),
                    FieldMappingRule(source_field="ts", target_field="@timestamp", data_type="timestamp"),
                ],
                source="builtin",
                validated=True,
            ),
        ]
        for b in builtins:
            self._specs[f"{b.parser_id}@{b.version}"] = b

    def load_from_store(self, store: Any) -> None:
        if not hasattr(store, "load_learned_parsers"):
            return
        for item in store.load_learned_parsers():
            try:
                spec = ParserSpec(**item)
                self._specs[f"{spec.parser_id}@{spec.version}"] = spec
            except Exception:
                continue

    def register(self, spec: ParserSpec) -> ParserSpec:
        """Register a validated ParserSpec; bump minor version rather than silently overwriting a stable spec."""
        with self._lock:
            key = f"{spec.parser_id}@{spec.version}"
            if key in self._specs and self._specs[key].validated:
                parts = spec.version.split(".")
                if len(parts) == 3 and all(p.isdigit() for p in parts):
                    parts[2] = str(int(parts[2]) + 1)
                    spec = spec.model_copy(update={"version": ".".join(parts)})
                    key = f"{spec.parser_id}@{spec.version}"
                else:
                    spec = spec.model_copy(update={"version": f"{spec.version}.1"})
                    key = f"{spec.parser_id}@{spec.version}"
            if not spec.created_at:
                spec = spec.model_copy(update={"created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})
            self._specs[key] = spec
            if self._store is not None and hasattr(self._store, "save_learned_parser"):
                self._store.save_learned_parser(spec.model_dump())
            return spec

    def list_specs(self) -> List[ParserSpec]:
        with self._lock:
            return list(self._specs.values())

    def match(self, detected_format: str, samples: List[str]) -> Optional[ParserSpec]:
        """Find highest-priority validated spec matching the sample content."""
        with self._lock:
            candidates = sorted(
                [s for s in self._specs.values() if s.validated],
                key=lambda s: (0 if s.source == "ai_learned" else (1 if s.source == "local_inferred" else 2), s.version),
            )
            non_empty = [ln.strip() for ln in samples if ln.strip()][:15]
            if not non_empty:
                return None

            for spec in candidates:
                sig = spec.detection_signature
                if spec.format_type == "xml" and detected_format == "xml":
                    if not sig.regex_pattern or any(re.search(sig.regex_pattern, ln) for ln in non_empty):
                        return spec
                if (
                    spec.format_type == detected_format
                    or (spec.format_type == "regex_lines" and bool(sig.regex_pattern))
                    or (
                        detected_format in ("json_array", "json_object", "json_multiline")
                        and spec.format_type in ("json_lines", "json_array", "json_object")
                    )
                ):
                    if sig.required_keys:
                        try:
                            first_obj = json.loads(non_empty[0])
                            if isinstance(first_obj, dict) and all(_get_nested(first_obj, k) is not None for k in sig.required_keys):
                                return spec
                        except Exception:
                            pass
                    if sig.regex_pattern:
                        err = validate_safe_regex(sig.regex_pattern)
                        if not err:
                            pat = re.compile(sig.regex_pattern)
                            hits = sum(1 for ln in non_empty if pat.search(ln))
                            if hits / len(non_empty) >= sig.min_match_ratio:
                                return spec
                    elif spec.format_type in ("cef", "leef") and detected_format == spec.format_type:
                        return spec
            return None
