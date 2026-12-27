"""Provider-neutral external AI schema discovery and deterministic local schema inference."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import re
from typing import Any, Dict, List, Optional, Tuple

import httpx

from backend.engine.ai_scorer import (
    _extract_json_payload,
    _get_runtime_config,
    _parse_response_json,
    validate_ai_base_url,
)
from .models import FieldMappingRule, ParserSignature, ParserSpec
from .privacy import build_isolated_schema_prompt, redact_for_ai

_COMMON_CANONICAL_ALIASES: Dict[str, str] = {
    "src": "source.ip",
    "src_ip": "source.ip",
    "srcip": "source.ip",
    "sourceaddress": "source.ip",
    "sourceipaddress": "source.ip",
    "client_addr": "source.ip",
    "client_ip": "source.ip",
    "clientip": "source.ip",
    "remote_addr": "source.ip",
    "ip": "source.ip",
    "spt": "source.port",
    "src_port": "source.port",
    "srcport": "source.port",
    "dst": "destination.ip",
    "dst_ip": "destination.ip",
    "dstip": "destination.ip",
    "destinationaddress": "destination.ip",
    "dpt": "destination.port",
    "dst_port": "destination.port",
    "dstport": "destination.port",
    "proto": "network.transport",
    "protocol": "network.transport",
    "direction": "network.direction",
    "bytes": "network.bytes",
    "method": "http.request.method",
    "http_method": "http.request.method",
    "status": "http.response.status_code",
    "status_code": "http.response.status_code",
    "http_status": "http.response.status_code",
    "uri": "url.path",
    "path": "url.path",
    "request_path": "url.path",
    "url": "url.path",
    "query": "url.query",
    "host": "host.name",
    "hostname": "host.name",
    "computer": "host.name",
    "user": "user.name",
    "username": "user.name",
    "user_name": "user.name",
    "useridentity.username": "user.name",
    "account": "user.name",
    "pid": "process.pid",
    "ppid": "process.parent.pid",
    "process": "process.name",
    "image": "process.executable",
    "executable": "process.executable",
    "cmd": "process.command_line",
    "cmdline": "process.command_line",
    "command_line": "process.command_line",
    "action": "event.action",
    "eventname": "event.action",
    "disposition": "event.action",
    "verdict": "event.action",
    "rule": "rule.id",
    "rule_id": "rule.id",
    "signature": "rule.name",
    "sha256": "file.hash.sha256",
}

_KV_PAIR_RE = re.compile(r"""([A-Za-z0-9_.-]+)=("([^"]*)"|'([^']*)'|(\S+))""")


def infer_declarative_spec_locally(samples: List[str], detected_format: str) -> Optional[ParserSpec]:
    """Deterministically infer a declarative ParserSpec for structured/semi-structured unknown schemas without calling an LLM."""
    non_empty = [ln.strip() for ln in samples if ln.strip() and not ln.lstrip().startswith("#")]
    if not non_empty:
        return None

    sig_seed = "|".join(non_empty[:3])
    short_id = hashlib.sha256(sig_seed.encode("utf-8", errors="replace")).hexdigest()[:10]
    mappings: List[FieldMappingRule] = []
    ts_field = ""
    req_keys: List[str] = []

    if detected_format in ("json_lines", "json_array", "json_object", "json_multiline"):
        obj = None
        for cand_ln in non_empty[:10]:
            try:
                parsed_obj = json.loads(cand_ln)
                if isinstance(parsed_obj, dict):
                    obj = parsed_obj
                    break
            except Exception:
                continue
        if obj is None:
            return None
        from .registry import _flatten_dict
        flat_obj = _flatten_dict(obj)
        req_keys = list(obj.keys())[:3]
        for k in flat_obj.keys():
            lk = k.lower()
            if lk in ("@timestamp", "timestamp", "ts", "time", "event_time", "eventtime", "datetime", "utctime") and not ts_field:
                ts_field = k
            elif lk in _COMMON_CANONICAL_ALIASES:
                mappings.append(FieldMappingRule(source_field=k, target_field=_COMMON_CANONICAL_ALIASES[lk]))
        return ParserSpec(
            parser_id=f"local.json.{short_id}",
            name=f"Local JSON Schema ({short_id})",
            version="1.0.0",
            format_type="json_lines",
            vendor="local-inferred",
            detection_signature=ParserSignature(required_keys=req_keys),
            timestamp_field=ts_field,
            field_mappings=mappings,
            source="local_inferred",
        )

    if detected_format in ("csv", "tsv"):
        delim = "\t" if detected_format == "tsv" else ","
        try:
            header = next(csv.reader(io.StringIO(non_empty[0]), delimiter=delim))
        except Exception:
            return None
        for idx, col in enumerate(header):
            c_clean = col.strip()
            lk = c_clean.lower()
            if lk in ("@timestamp", "timestamp", "ts", "time", "event_time", "datetime", "date") and not ts_field:
                ts_field = c_clean
            elif lk in _COMMON_CANONICAL_ALIASES:
                mappings.append(FieldMappingRule(source_field=c_clean, target_field=_COMMON_CANONICAL_ALIASES[lk]))
        return ParserSpec(
            parser_id=f"local.{detected_format}.{short_id}",
            name=f"Local {detected_format.upper()} Schema ({short_id})",
            version="1.0.0",
            format_type=detected_format,  # type: ignore[arg-type]
            delimiter=delim,
            vendor="local-inferred",
            detection_signature=ParserSignature(regex_pattern=re.escape(non_empty[0][:40])),
            timestamp_field=ts_field,
            field_mappings=mappings,
            source="local_inferred",
        )

    if detected_format == "kv_log":
        pairs = _KV_PAIR_RE.findall(non_empty[0])
        keys = [m[0] for m in pairs]
        if not keys:
            return None
        for k in keys:
            lk = k.lower()
            if lk in ("@timestamp", "timestamp", "ts", "time", "event_time", "datetime") and not ts_field:
                ts_field = k
            elif lk in _COMMON_CANONICAL_ALIASES:
                mappings.append(FieldMappingRule(source_field=k, target_field=_COMMON_CANONICAL_ALIASES[lk]))
        sig_pat = ".*".join(re.escape(f"{k}=") for k in keys[:3])
        return ParserSpec(
            parser_id=f"local.kv.{short_id}",
            name=f"Local KV Schema ({short_id})",
            version="1.0.0",
            format_type="kv",
            vendor="local-inferred",
            detection_signature=ParserSignature(regex_pattern=sig_pat),
            timestamp_field=ts_field,
            field_mappings=mappings,
            source="local_inferred",
        )

    return None


async def _call_provider_with_isolation(
    provider: str,
    base_url: str,
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    timeout: float = 15.0,
) -> Tuple[str, Dict[str, int]]:
    """Call external AI provider with system/user isolation, retry/backoff, and usage extraction."""
    clean_url = validate_ai_base_url(base_url, provider)
    usage: Dict[str, int] = {"prompt_tokens": 0, "completion_tokens": 0}
    last_exc: Optional[Exception] = None

    for attempt in range(2):
        try:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
                if provider == "ollama":
                    resp = await client.post(
                        f"{clean_url}/api/generate",
                        json={"model": model, "system": system_prompt, "prompt": user_prompt, "stream": False, "format": "json"},
                    )
                    resp.raise_for_status()
                    data = _parse_response_json(resp, provider)
                    usage["prompt_tokens"] = int(data.get("prompt_eval_count") or 0)
                    usage["completion_tokens"] = int(data.get("eval_count") or 0)
                    return str(data.get("response") or ""), usage
                if provider == "openai":
                    headers = {"Content-Type": "application/json"}
                    if api_key:
                        headers["Authorization"] = f"Bearer {api_key}"
                    resp = await client.post(
                        f"{clean_url}/chat/completions",
                        headers=headers,
                        json={
                            "model": model,
                            "temperature": 0.1,
                            "max_tokens": 1200,
                            "response_format": {"type": "json_object"},
                            "messages": [
                                {"role": "system", "content": system_prompt},
                                {"role": "user", "content": user_prompt},
                            ],
                        },
                    )
                    resp.raise_for_status()
                    data = _parse_response_json(resp, provider)
                    u = data.get("usage") or {}
                    usage["prompt_tokens"] = int(u.get("prompt_tokens") or 0)
                    usage["completion_tokens"] = int(u.get("completion_tokens") or 0)
                    return str(data["choices"][0]["message"]["content"]), usage
                if provider == "gemini":
                    headers = {"Content-Type": "application/json"}
                    if api_key:
                        headers["x-goog-api-key"] = api_key
                    resp = await client.post(
                        f"{clean_url}/models/{model}:generateContent",
                        headers=headers,
                        json={
                            "systemInstruction": {"parts": [{"text": system_prompt}]},
                            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                            "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
                        },
                    )
                    resp.raise_for_status()
                    data = _parse_response_json(resp, provider)
                    um = data.get("usageMetadata") or {}
                    usage["prompt_tokens"] = int(um.get("promptTokenCount") or 0)
                    usage["completion_tokens"] = int(um.get("candidatesTokenCount") or 0)
                    return str(data["candidates"][0]["content"]["parts"][0]["text"]), usage
        except Exception as exc:
            last_exc = exc
            if attempt == 0:
                await asyncio.sleep(0.5)
    raise RuntimeError(f"AI schema discovery failed: {last_exc}")


def _build_spec_from_ai_payload(
    payload: Dict[str, Any],
    provider: str,
    sanitized: List[str],
) -> ParserSpec:
    """Construct a declarative ParserSpec from a validated AI JSON response."""
    pspec = payload.get("parser_specification") or {}
    fmt = str(pspec.get("format_type") or "regex_lines")
    if fmt not in ("json_lines", "json_array", "json_object", "csv", "tsv", "kv", "cef", "leef", "xml", "regex_lines"):
        fmt = "regex_lines"

    mappings = []
    for f in payload.get("fields") or []:
        if isinstance(f, dict) and f.get("source_field") and f.get("target_field"):
            mappings.append(
                FieldMappingRule(
                    source_field=str(f["source_field"]),
                    target_field=str(f["target_field"]),
                    data_type=str(f.get("data_type") or "string"),
                )
            )

    ts_info = payload.get("timestamp") or {}
    short_id = hashlib.sha256("\n".join(sanitized[:2]).encode("utf-8", errors="replace")).hexdigest()[:10]
    rec_re = str(pspec.get("record_regex") or "")
    return ParserSpec(
        parser_id=f"ai.{provider}.{short_id}",
        name=str(payload.get("format_detected") or f"AI Discovered ({short_id})"),
        version="1.0.0",
        format_type=fmt,  # type: ignore[arg-type]
        vendor=f"ai-{provider}",
        event_type=str((payload.get("event_classification") or {}).get("type") or "security_telemetry"),
        detection_signature=ParserSignature(regex_pattern=rec_re[:200]),
        delimiter=str(pspec.get("delimiter") or ","),
        record_regex=rec_re,
        timestamp_field=str(ts_info.get("field") or ""),
        timestamp_format=str(ts_info.get("format") or "auto"),
        timestamp_timezone=str(ts_info.get("timezone") or "unknown"),
        field_mappings=mappings,
        validation_rules=[str(v) for v in (payload.get("validation_requirements") or [])],
        sample_fixtures=sanitized[:3],
        source="ai_learned",
    )


async def discover_schema_with_ai(
    samples: List[str],
    detected_format: str,
    redaction_policy: str = "balanced",
) -> Tuple[Optional[ParserSpec], Dict[str, Any]]:
    """Use configured external AI provider (with redaction, prompt isolation, and 1-step self-repair) to propose a ParserSpec."""
    from .validator import validate_parser_spec

    cfg = _get_runtime_config()
    provider = str(cfg.get("provider") or "heuristic")
    model = str(cfg.get("model") or "heuristic-v1")
    meta: Dict[str, Any] = {
        "ai_discovery_used": False,
        "ai_provider": provider,
        "ai_model": model,
        "redaction_counts": {},
        "usage": {},
        "retry_used": False,
        "error": "",
    }

    if provider == "heuristic":
        return infer_declarative_spec_locally(samples, detected_format), meta

    policy = redaction_policy if cfg.get("redact_pii", True) else "none"
    sanitized, red_counts = redact_for_ai(samples, policy=policy)
    meta["redaction_counts"] = red_counts
    if not sanitized:
        return None, meta

    sys_prompt, usr_prompt = build_isolated_schema_prompt(sanitized, detected_format)
    try:
        raw_reply, usage = await _call_provider_with_isolation(
            provider=provider,
            base_url=str(cfg.get("base_url") or ""),
            api_key=str(cfg.get("api_key") or ""),
            model=model,
            system_prompt=sys_prompt,
            user_prompt=usr_prompt,
        )
        meta["ai_discovery_used"] = True
        meta["usage"] = usage
        payload = _extract_json_payload(raw_reply)
        if not isinstance(payload, dict):
            meta["error"] = "AI response did not contain a valid JSON object"
            return infer_declarative_spec_locally(samples, detected_format), meta

        spec = _build_spec_from_ai_payload(payload, provider, sanitized)
        val = validate_parser_spec(spec, samples)
        if val.passed:
            return spec, meta

        # 1-step self-repair retry with exact validation failure feedback
        meta["retry_used"] = True
        repair_prompt = (
            f"{usr_prompt}\n\n"
            f"Previous parser_specification failed validation: {'; '.join(val.errors[:3])}. "
            "Fix the record_regex / format_type / field_mappings so every sample record matches and return valid JSON."
        )
        raw_reply2, usage2 = await _call_provider_with_isolation(
            provider=provider,
            base_url=str(cfg.get("base_url") or ""),
            api_key=str(cfg.get("api_key") or ""),
            model=model,
            system_prompt=sys_prompt,
            user_prompt=repair_prompt,
        )
        meta["usage"] = {
            "prompt_tokens": usage.get("prompt_tokens", 0) + usage2.get("prompt_tokens", 0),
            "completion_tokens": usage.get("completion_tokens", 0) + usage2.get("completion_tokens", 0),
        }
        payload2 = _extract_json_payload(raw_reply2)
        if isinstance(payload2, dict):
            spec2 = _build_spec_from_ai_payload(payload2, provider, sanitized)
            val2 = validate_parser_spec(spec2, samples)
            if val2.passed:
                return spec2, meta
            meta["error"] = "; ".join(val2.errors[:2])
        return spec, meta
    except Exception as exc:
        meta["error"] = str(exc)
        return infer_declarative_spec_locally(samples, detected_format), meta


_GEN_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")
_GEN_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_GEN_HTTP_RE = re.compile(r'\b(GET|POST|PUT|DELETE|PATCH|HEAD)\s+(/[^\s"]*)')
_GEN_STATUS_RE = re.compile(r"\b([245]\d{2})\b")
_GEN_USER_RE = re.compile(r"(?i)\b(?:user|account|principal|actor)[=:\s]+([A-Za-z0-9._@-]{2,40})")
_GEN_ACTION_RE = re.compile(r"(?i)\b(DENY|BLOCK|DROP|ALLOW|FAILED|ERROR|CRITICAL|UNAUTHORIZED|FORBIDDEN|LOGIN|CREATE|DELETE|EXEC)\b")


def extract_generic_entities(
    records: List[Tuple[int, int, str]],
    source_file: str = "stream.log",
    file_hash: str = "",
) -> Tuple[List[Any], List[Tuple[int, int, str, str]]]:
    """Extract grounded entity tokens from semi-structured unknown records as a last-resort partial parser."""
    from .detector import parse_timestamp_aware
    from .models import CanonicalEvent

    events: List[CanonicalEvent] = []
    failed: List[Tuple[int, int, str, str]] = []

    for idx, (ls, le, raw) in enumerate(records, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        ts_m = _GEN_TS_RE.search(s)
        ips = _GEN_IP_RE.findall(s)
        http_m = _GEN_HTTP_RE.search(s)
        st_m = _GEN_STATUS_RE.search(s)
        usr_m = _GEN_USER_RE.search(s)
        act_m = _GEN_ACTION_RE.search(s)

        if not (ts_m or ips or http_m or usr_m):
            failed.append((ls, le, raw, "No structured forensic entities (timestamp, IP, HTTP path, user) found"))
            continue

        norm_ts, orig_ts, orig_tz = "", "", "unknown"
        if ts_m:
            norm_ts, orig_ts, orig_tz, _ = parse_timestamp_aware(ts_m.group(1))

        events.append(
            CanonicalEvent(
                timestamp=norm_ts,
                event_action=(act_m.group(1).upper() if act_m else "OBSERVED"),
                event_dataset="generic_entity_extract",
                event_original=raw,
                source_ip=ips[0] if ips else "",
                destination_ip=ips[1] if len(ips) > 1 else "",
                http_method=http_m.group(1).upper() if http_m else "",
                url_path=http_m.group(2) if http_m else "",
                http_status_code=int(st_m.group(1)) if st_m else None,
                user_name=usr_m.group(1) if usr_m else "",
                parser_id="fallback.entity_extractor.v1",
                parser_version="1.0.0",
                parser_detected_format="semi_structured",
                parser_confidence=0.6,
                parser_status="partial",
                evidence_file_name=source_file,
                evidence_file_hash=file_hash,
                evidence_line_start=ls,
                evidence_line_end=le,
                evidence_record_index=idx,
                evidence_raw_event_hash=hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest(),
                evidence_original_timestamp=orig_ts,
                evidence_original_timezone=orig_tz,
            )
        )
    return events, failed
