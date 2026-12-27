"""Autonomous one-shot artifact analysis router (zero extra clicks).

Runs automatically inside POST /api/artifacts/analyze right after magic-byte classification
and initial static analysis. Dispatches ecosystem-appropriate follow-up engines (recursive
auto-unpack + AI strategist, deep RE via radare2/Ghidra) within strict time & size guards,
and records every routing decision in header_meta['auto_pipeline_log'].
"""

from __future__ import annotations

import asyncio
from typing import Any, List, Optional

from backend.engine.artifact_analyzer import reunpack_artifact_case, run_deep_re_on_case
from backend.engine.artifact_models import ArtifactFlowRecord

_MAX_ROUTER_TIMEOUT_S = 45.0
_AUTO_DEEP_RE_MAX_BYTES = 4 * 1024 * 1024


async def run_autonomous_enrichment(
    record: ArtifactFlowRecord,
    raw: bytes,
    store: Optional[Any] = None,
) -> ArtifactFlowRecord:
    """Automatically run follow-up unpack & deep RE stages tailored to the detected ecosystem."""
    log: List[str] = [f"classified={record.ecosystem}"]
    eco = (record.ecosystem or "unknown").lower()

    # 1. Decide whether recursive auto-unpack should run automatically
    should_unpack = False
    unpack_reason = ""
    if eco in ("android-apk", "java-jar"):
        # Only run generic binary unpacker if APK still has NO recovered C2 URLs/IPs
        # (apk_analyzer / jar_analyzer already handle inner DEX, .class pools, and encrypted .dat configs)
        if not record.embedded_urls and not record.embedded_ips and record.packed_suspect:
            should_unpack = True
            unpack_reason = "apk_or_jar_locked_asset"
        else:
            log.append(f"auto_unpack=handled_by_{'apk' if eco == 'android-apk' else 'jar'}_analyzer")
    elif eco in ("pe", "dotnet", "elf", "go-binary", "macho", "archive", "unknown"):
        already_decrypted = any(
            ch.method != "slice_raw" and float(ch.entropy_after or 0.0) < 7.5
            for ch in (record.unpacked_children or [])
        )
        if already_decrypted:
            log.append(f"auto_unpack=already_decrypted(children={len(record.unpacked_children)})")
        elif record.packed_suspect or (record.network_blind_spot or {}).get("active") or len(record.unpacked_children) == 0:
            if len(raw) <= 25 * 1024 * 1024 and not record.known_good_lib:
                should_unpack = True
                unpack_reason = "packed_or_blind_spot" if record.packed_suspect else "default_carve"
            else:
                log.append("auto_unpack=skipped_size_or_oss_lib")
    else:
        log.append("auto_unpack=skipped_script")

    if should_unpack:
        try:
            record = await asyncio.wait_for(
                reunpack_artifact_case(record, raw, recipe=None, use_ai_strategist=True, store=store),
                timeout=_MAX_ROUTER_TIMEOUT_S,
            )
            decrypted_children = [
                ch for ch in (record.unpacked_children or [])
                if ch.method != "slice_raw" and float(ch.entropy_after or 0.0) < 7.5
            ]
            if record.unpacked_children and not decrypted_children:
                log.append(f"auto_unpack=raw_only_still_encrypted(children={len(record.unpacked_children)})")
            else:
                log.append(f"auto_unpack=ran({unpack_reason}, decrypted={len(decrypted_children)}, total={len(record.unpacked_children)})")
        except asyncio.TimeoutError:
            log.append(f"auto_unpack=timeout({_MAX_ROUTER_TIMEOUT_S:.0f}s)")
        except Exception as exc:
            log.append(f"auto_unpack=error({type(exc).__name__})")

    # 2. Decide whether Deep RE (radare2/Ghidra) should run automatically
    is_trunc_pe = bool((record.header_meta or {}).get("is_truncated"))
    should_deep_re = (
        eco in ("pe", "elf", "go-binary", "macho")
        and len(raw) <= _AUTO_DEEP_RE_MAX_BYTES
        and not record.known_good_lib
        and bool(is_trunc_pe or record.packed_suspect or (record.network_blind_spot or {}).get("active") or record.risk_score >= 45)
    )
    if should_deep_re:
        try:
            record = await asyncio.wait_for(
                run_deep_re_on_case(record, raw, use_ghidra=False),
                timeout=_MAX_ROUTER_TIMEOUT_S,
            )
            log.append(f"auto_deep_re=ran(funcs={len(record.functions)})")
        except asyncio.TimeoutError:
            log.append(f"auto_deep_re=timeout({_MAX_ROUTER_TIMEOUT_S:.0f}s)")
        except Exception as exc:
            log.append(f"auto_deep_re=error({type(exc).__name__})")
    else:
        if eco == "android-apk":
            log.append("auto_deep_re=handled_by_jadx_dexdump")
        elif eco in ("dotnet",):
            log.append("auto_deep_re=skipped_managed_dotnet")
        elif len(raw) > _AUTO_DEEP_RE_MAX_BYTES:
            log.append("auto_deep_re=skipped_gt_4mb")
        else:
            log.append("auto_deep_re=not_needed")

    log.append(
        f"result=urls:{len(record.embedded_urls)},ips:{len(record.embedded_ips)},"
        f"caps:{len(record.capabilities)},layers:{len(record.decoded_layers)}"
    )

    hm = dict(record.header_meta or {})
    hm["auto_pipeline_log"] = log
    hm["auto_pipeline_completed"] = True
    record.header_meta = hm
    return record
