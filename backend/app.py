"""Witcher Forensics FastAPI backend with SQLite WAL persistence, async offloading, and optional API auth."""

from __future__ import annotations

import asyncio
import io
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field

from collector.witcher_collect import (
    DockerInspector,
    LinuxSSHCollector,
    StreamingLogCollector,
    WebLogCollector,
    validate_ssh_target,
)
from backend.compliance.evaluator import evaluate_compliance, reverify_control_live
from backend.demo_data import build_demo_bundle, build_target_shop_bundle
from backend.engine.ai_copilot import (
    ask_case_copilot,
    deobfuscate_and_explain_node,
    synthesize_executive_brief,
)
from backend.engine.artifact_analyzer import (
    MAX_ARTIFACT_BYTES,
    analyze_artifact_bytes,
    analyze_artifact_flow,
    beautify_artifact_function,
    compare_dynamic_trace,
    export_artifact_iocs,
    reunpack_artifact_case,
    run_deep_re_on_case,
    run_vmp_emulation_on_case,
)
from backend.analyzers.vmp_emu_client import check_vmp_emu_availability
from backend.analyzers.vmp_triage import run_vmp_static_triage
from backend.analyzers.vmp_wine_client import check_vmp_wine_availability
from backend.engine.artifact_models import ArtifactFlowRecord, ArtifactSummary
from backend.artifact_report import generate_artifact_html, generate_artifact_markdown, generate_artifact_pdf
from backend.engine.threat_intel import (
    find_ip_and_ioc_relations,
    get_public_intel_config,
    inspect_dns_on_demand,
    rate_ip_hybrid,
    update_intel_config,
)
from backend.engine.ai_scorer import (
    fetch_provider_models,
    get_public_ai_config,
    rescore_graph,
    test_ai_connection,
    update_ai_config,
)
from backend.engine.correlator import STAGE_ORDER, build_forensic_graph, build_narrative, normalize_timestamp, run_graph_query
from backend.engine.models import (
    CaseSummary,
    ComplianceStatus,
    ComplianceSummary,
    ForensicGraph,
    NodeVerdict,
    TimelineEvent,
)
from backend.report import (
    DEFAULT_REPORT_SECTIONS,
    ReportOptions,
    generate_html_report,
    generate_markdown_report,
    generate_pdf_report,
)
from backend.storage import WitcherStore


STORE: Optional[WitcherStore] = None


def get_store() -> WitcherStore:
    global STORE
    if STORE is None:
        STORE = WitcherStore()
    return STORE


def require_api_token(authorization: Optional[str] = Header(default=None)) -> None:
    """Enforce Bearer token; fail-closed on non-loopback host unless explicitly allowed."""
    expected = os.getenv("WITCHER_API_TOKEN", "").strip()
    if expected:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Missing Bearer API token")
        provided = authorization.split("Bearer ", 1)[1].strip()
        if not secrets.compare_digest(provided, expected):
            raise HTTPException(status_code=403, detail="Invalid API token")
        return
    # Fail-closed safeguard: when bound on non-loopback interface, require WITCHER_API_TOKEN
    if os.getenv("WITCHER_ALLOW_UNAUTH_LOCAL", "").strip().lower() in ("1", "true", "yes"):
        return
    bind_host = os.getenv("WITCHER_HOST", "127.0.0.1").strip().lower()
    bind_addr = os.getenv("WITCHER_BIND_ADDR", "127.0.0.1").strip().lower()
    loopback = ("127.0.0.1", "localhost", "::1", "")
    if bind_host not in loopback or bind_addr not in loopback:
        raise HTTPException(
            status_code=503,
            detail="WITCHER_API_TOKEN is required when exposing Witcher on a non-loopback interface.",
        )


@asynccontextmanager
async def lifespan(app: FastAPI):
    store = get_store()
    existing = store.load_all_cases()
    if not existing:
        threshold = float(os.getenv("WITCHER_NOISE_THRESHOLD", "0.75"))
        demo_graph = await build_forensic_graph(
            build_demo_bundle(),
            case_id="INC-204",
            title="prod-linux-01 Nginx RCE to Root Trace",
            noise_threshold=threshold,
            is_demo=True,
        )
        store.save_case(demo_graph)

        shop_graph = await build_forensic_graph(
            build_target_shop_bundle(),
            case_id="INC-205",
            title="target-shop.com Noisy Webshell to Root Trace",
            noise_threshold=threshold,
            case_hint="target-shop.com cache.php upload",
            is_demo=True,
        )
        store.save_case(shop_graph)
    yield


app = FastAPI(title="Witcher Forensics API", version="1.1.0", lifespan=lifespan)

_cors_raw = os.getenv(
    "WITCHER_CORS_ORIGINS",
    "http://localhost:3000,http://127.0.0.1:3000,http://localhost:5173,http://127.0.0.1:5173",
)
_cors_origins = [o.strip() for o in _cors_raw.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

MAX_DOCKER_TAR_BYTES = max(1, int(os.getenv("WITCHER_MAX_DOCKER_MB", "256"))) * 1024 * 1024
MAX_BUNDLE_JSON_BYTES = max(1, int(os.getenv("WITCHER_MAX_BUNDLE_MB", "64"))) * 1024 * 1024

# Lightweight per-client sliding-window rate limiter for expensive endpoints.
# Loopback clients (UI lokal pada mesin ini / TestClient) dikecualikan secara default;
# set WITCHER_RATE_LIMIT_LOOPBACK=1 untuk menegakkannya juga pada loopback.
_RATE_LIMIT_RPM = max(5, int(os.getenv("WITCHER_RATE_LIMIT_RPM", "120")))
_RATE_LIMIT_WINDOW_SEC = 60.0
_RATE_LIMIT_LOOPBACK = os.getenv("WITCHER_RATE_LIMIT_LOOPBACK", "0") == "1"
_rate_buckets: Dict[str, List[float]] = {}
_rate_lock = asyncio.Lock()


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip()
    return h in ("127.0.0.1", "::1", "localhost", "testclient", "") or h.startswith("127.")


async def rate_limit_heavy(request: Request) -> None:
    """Sliding-window limiter for heavy artifact/report endpoints (429 when exceeded)."""
    import time as _time

    host = getattr(getattr(request, "client", None), "host", "") or ""
    if _is_loopback_host(host) and not _RATE_LIMIT_LOOPBACK:
        return
    key = f"{host}:{request.url.path}"
    now = _time.monotonic()
    async with _rate_lock:
        bucket = _rate_buckets.get(key)
        if bucket is None:
            bucket = []
            _rate_buckets[key] = bucket
        cutoff = now - _RATE_LIMIT_WINDOW_SEC
        if bucket and bucket[0] < cutoff:
            bucket[:] = [t for t in bucket if t >= cutoff]
        if len(bucket) >= _RATE_LIMIT_RPM:
            retry = max(1, int(_RATE_LIMIT_WINDOW_SEC - (now - bucket[0])))
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit terlampaui ({_RATE_LIMIT_RPM} req/menit). Coba lagi dalam {retry} detik.",
                headers={"Retry-After": str(retry)},
            )
        bucket.append(now)
        # Opportunistic cleanup of stale buckets
        if len(_rate_buckets) > 2048:
            for k in list(_rate_buckets.keys())[:512]:
                if _rate_buckets[k] and _rate_buckets[k][-1] < cutoff:
                    _rate_buckets.pop(k, None)


async def _read_upload_bounded(upload: UploadFile, max_bytes: int, label: str) -> bytes:
    """Read an UploadFile in chunks, aborting immediately on size overflow."""
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"{label} exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _assert_safe_ssh_key_path(key_path: Optional[str]) -> Optional[str]:
    """Block arbitrary server filesystem key_path reads unless explicitly enabled by admin env."""
    if not key_path:
        return None
    if os.getenv("WITCHER_ALLOW_SERVER_KEY_PATH", "").lower() != "true":
        raise HTTPException(
            status_code=400,
            detail="Server-side key_path is disabled; supply an ephemeral SSH password or set WITCHER_ALLOW_SERVER_KEY_PATH=true",
        )
    return key_path


class SSHCollectRequest(BaseModel):
    hosts: List[str]
    username: str = "root"
    port: int = 22
    key_path: Optional[str] = None
    password: Optional[str] = None
    bastion_host: Optional[str] = None
    use_sudo: bool = False
    since: str = "24h"
    title: Optional[str] = None
    case_hint: Optional[str] = None
    pivot_before_min: int = 0
    pivot_after_min: int = 0


class WebLogCollectRequest(BaseModel):
    host: str = "auto"
    web_log: str = ""
    auth_log: str = ""
    title: Optional[str] = None
    case_hint: Optional[str] = None
    pivot_before_min: int = 0
    pivot_after_min: int = 0


class QueryRequest(BaseModel):
    query: str


class ReverifyRequest(BaseModel):
    control_id: str
    host: str
    username: str = "root"
    port: int = 22
    key_path: Optional[str] = None
    password: Optional[str] = None


class ManualAttestRequest(BaseModel):
    control_id: str
    status: ComplianceStatus = ComplianceStatus.COMPLY
    analyst_note: str = "Verified manually by DFIR analyst"


class NodeVerdictRequest(BaseModel):
    verdict: NodeVerdict
    analyst_note: str = ""


class AIConfigUpdateRequest(BaseModel):
    provider: str = "heuristic"
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    clear_api_key: bool = False
    model: Optional[str] = None
    redact_pii: Optional[bool] = None
    noise_threshold: Optional[float] = None


class AIModelFetchRequest(BaseModel):
    provider: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None


class AITestRequest(BaseModel):
    provider: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    model: Optional[str] = None


class AskCopilotRequest(BaseModel):
    question: str
    focus_node_id: Optional[str] = None


class IntelConfigUpdateRequest(BaseModel):
    external_enabled: Optional[bool] = None
    abuseipdb_key: Optional[str] = None
    virustotal_key: Optional[str] = None
    clear_keys: bool = False


class IPEnrichRequest(BaseModel):
    indicator: str
    use_external: Optional[bool] = None
    include_dns: bool = False


@app.get("/api/health")
def health() -> Dict[str, Any]:
    store = get_store()
    ai_cfg = get_public_ai_config()
    return {
        "status": "ok",
        "cases": len(store.load_all_cases()),
        "ai_provider": ai_cfg["provider"],
        "ai_model": ai_cfg["model"],
        "ai_mode": ai_cfg["mode"],
        "auth_enabled": bool(os.getenv("WITCHER_API_TOKEN", "").strip()),
    }


@app.get("/api/ai/config", dependencies=[Depends(require_api_token)])
def get_ai_config() -> Dict[str, Any]:
    return get_public_ai_config()


@app.post("/api/ai/config", dependencies=[Depends(require_api_token)])
def save_ai_config(req: AIConfigUpdateRequest) -> Dict[str, Any]:
    try:
        return update_ai_config(
            provider=req.provider,
            base_url=req.base_url,
            api_key=req.api_key,
            clear_api_key=req.clear_api_key,
            model=req.model,
            redact_pii=req.redact_pii,
            noise_threshold=req.noise_threshold,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/ai/models", dependencies=[Depends(require_api_token)])
async def list_ai_models(req: AIModelFetchRequest) -> Dict[str, Any]:
    try:
        models = await fetch_provider_models(
            provider=req.provider,
            base_url=req.base_url,
            api_key=req.api_key,
        )
        return {"models": models}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Model fetch failed: {str(exc)[:220]}") from exc


@app.post("/api/ai/test", dependencies=[Depends(require_api_token)])
async def test_ai_config(req: AITestRequest) -> Dict[str, Any]:
    try:
        return await test_ai_connection(
            provider=req.provider,
            base_url=req.base_url,
            api_key=req.api_key,
            model=req.model,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/cases/{case_id}/rescore", dependencies=[Depends(require_api_token)])
async def rescore_case(case_id: str) -> Dict[str, Any]:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    updated_graph, summary = await rescore_graph(graph)
    store.save_case(updated_graph)
    return {"graph": updated_graph, "summary": summary}


@app.post("/api/cases/{case_id}/ask", dependencies=[Depends(require_api_token)])
async def ask_copilot_endpoint(case_id: str, req: AskCopilotRequest) -> Dict[str, Any]:
    graph = get_store().get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return await ask_case_copilot(graph, req.question, focus_node_id=req.focus_node_id)


@app.post("/api/cases/{case_id}/nodes/{node_id:path}/explain", dependencies=[Depends(require_api_token)])
async def explain_node_endpoint(case_id: str, node_id: str) -> Dict[str, Any]:
    graph = get_store().get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    target = next((n for n in graph.nodes if n.id == node_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Node not found")
    return await deobfuscate_and_explain_node(target, graph)


@app.post("/api/cases/{case_id}/ai-brief", dependencies=[Depends(require_api_token)])
async def synthesize_brief_endpoint(case_id: str) -> Dict[str, Any]:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    comp = evaluate_compliance(graph, overrides=store.load_overrides(case_id))
    return await synthesize_executive_brief(graph, comp)


@app.get("/api/intel/config", dependencies=[Depends(require_api_token)])
def get_intel_config_endpoint() -> Dict[str, Any]:
    return get_public_intel_config(get_store())


@app.post("/api/intel/config", dependencies=[Depends(require_api_token)])
def update_intel_config_endpoint(req: IntelConfigUpdateRequest) -> Dict[str, Any]:
    return update_intel_config(
        store=get_store(),
        external_enabled=req.external_enabled,
        abuseipdb_key=req.abuseipdb_key,
        virustotal_key=req.virustotal_key,
        clear_keys=req.clear_keys,
    )


@app.post("/api/cases/{case_id}/enrich/ip", dependencies=[Depends(require_api_token)])
async def enrich_ip_endpoint(case_id: str, req: IPEnrichRequest) -> Dict[str, Any]:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    cfg = get_public_intel_config(store)
    use_ext = cfg["external_enabled"] if req.use_external is None else bool(req.use_external)
    return await rate_ip_hybrid(
        ip=req.indicator,
        graph=graph,
        store=store,
        use_external=use_ext,
        include_dns=req.include_dns,
    )


@app.get("/api/cases/{case_id}/relations", dependencies=[Depends(require_api_token)])
def get_case_relations_endpoint(case_id: str) -> Dict[str, Any]:
    store = get_store()
    if store.get_case(case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return find_ip_and_ioc_relations(case_id, store)


@app.post("/api/cases/{case_id}/artifacts/analyze", dependencies=[Depends(require_api_token)])
async def analyze_case_artifact_endpoint(
    case_id: str,
    file: Optional[UploadFile] = File(None),
    code_snippet: Optional[str] = Form(None),
    filename: Optional[str] = Form(None),
    use_external_hash: bool = Form(False),
) -> Dict[str, Any]:
    store = get_store()
    if store.get_case(case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    if file is not None:
        raw = await _read_upload_bounded(file, MAX_ARTIFACT_BYTES, "Artifact sample")
        target_name = os.path.basename(file.filename or filename or "artifact.bin") or "artifact.bin"
    elif code_snippet and code_snippet.strip():
        if len(code_snippet) > 2 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="code_snippet exceeds 2 MB limit")
        raw = code_snippet.encode("utf-8", errors="replace")
        target_name = os.path.basename((filename or "snippet.txt").strip()) or "snippet.txt"
    else:
        raise HTTPException(status_code=400, detail="Upload an artifact file or provide code_snippet")
    try:
        return await analyze_artifact_bytes(
            raw=raw,
            filename=target_name,
            store=store,
            use_external_hash_lookup=use_external_hash,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/cases", response_model=List[CaseSummary], dependencies=[Depends(require_api_token)])
def list_cases() -> List[CaseSummary]:
    cases = get_store().load_all_cases()
    return [
        CaseSummary(
            case_id=g.case_id,
            title=g.title,
            target_hosts=g.target_hosts,
            collection_mode=g.collection_mode,
            created_at=g.created_at,
            node_count=len(g.nodes),
            noise_count=g.noise_count,
            choke_points=g.choke_points,
            bytes_dropped_on_target=g.bytes_dropped_on_target,
            is_demo=g.is_demo,
        )
        for g in cases
    ]


@app.get("/api/cases/{case_id}/graph", response_model=ForensicGraph, dependencies=[Depends(require_api_token)])
def get_case_graph(case_id: str) -> ForensicGraph:
    graph = get_store().get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return graph


@app.delete("/api/cases/{case_id}", dependencies=[Depends(require_api_token)])
def delete_case(case_id: str) -> Dict[str, Any]:
    store = get_store()
    existing = store.get_case(case_id)
    if existing is None:
        raise HTTPException(status_code=404, detail="Case not found")
    if existing.is_demo:
        raise HTTPException(status_code=400, detail="Cannot delete seeded demo fixture")
    store.delete_case(case_id)
    return {"deleted": True, "case_id": case_id}


@app.post("/api/cases/{case_id}/query", dependencies=[Depends(require_api_token)])
def query_case_graph(case_id: str, req: QueryRequest) -> Dict[str, Any]:
    graph = get_store().get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return run_graph_query(graph, req.query)


@app.post("/api/cases/{case_id}/nodes/{node_id:path}/verdict", dependencies=[Depends(require_api_token)])
def set_node_verdict(case_id: str, node_id: str, req: NodeVerdictRequest) -> Dict[str, Any]:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    target = next((n for n in graph.nodes if n.id == node_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Node not found")

    noise_before = sum(1 for n in graph.nodes if n.is_noise)
    stream_floor = max(0, graph.noise_count - noise_before)

    target.triage_status = req.verdict
    target.triage_note = req.analyst_note.strip()[:240]

    if req.verdict == NodeVerdict.BENIGN_FP:
        target.metadata.setdefault("pre_verdict_relevance", target.relevance)
        target.relevance = min(target.relevance, 0.25)
        target.is_noise = True
    else:
        orig_rel = target.metadata.pop("pre_verdict_relevance", None)
        if orig_rel is not None:
            target.relevance = float(orig_rel)
        if req.verdict in (NodeVerdict.CONFIRMED, NodeVerdict.CONTAINED):
            target.is_noise = False
        else:
            target.is_noise = target.relevance < graph.noise_threshold

    noise_after = sum(1 for n in graph.nodes if n.is_noise)
    graph.noise_count = stream_floor + noise_after

    # Recompute derived graph projections so choke points, blast radius, timeline & narrative reflect updated verdict
    import networkx as nx
    g_nx = nx.DiGraph()
    for n in graph.nodes:
        if not n.is_noise:
            g_nx.add_node(n.id)
    for e in graph.edges:
        if e.is_attack_path and e.source in g_nx and e.target in g_nx:
            g_nx.add_edge(e.source, e.target)
    for n in graph.nodes:
        n.is_choke_point = False
    new_chokes: List[str] = []
    if len(g_nx.nodes) >= 3:
        betw = nx.betweenness_centrality(g_nx)
        node_map = {n.id: n for n in graph.nodes}
        cands = {k: v for k, v in betw.items() if not node_map[k].is_crown_jewel and not node_map[k].is_context_ancestor} or betw
        best_id = max(cands, key=lambda k: cands[k])
        if cands[best_id] > 0:
            new_chokes.append(best_id)
            node_map[best_id].is_choke_point = True
    graph.choke_points = new_chokes
    graph.blast_radius_node_ids = [
        n.id for n in graph.nodes
        if not n.is_noise and (n.is_crown_jewel or n.trust_zone.value == "04_impact")
    ]
    graph.timeline = [
        TimelineEvent(
            timestamp=normalize_timestamp(n.timestamp, graph.created_at) if n.timestamp else "",
            node_id=n.id,
            stage=n.stage,
            title=n.label,
            host=n.host,
        )
        for n in graph.nodes
        if not n.is_noise
    ]
    graph.timeline.sort(key=lambda t: (0 if t.timestamp else 1, t.timestamp, STAGE_ORDER.get(t.stage, 50)))
    graph.narrative = build_narrative(graph.nodes, graph.timeline, new_chokes)

    store.save_case(graph)
    store.append_audit_log(case_id, "analyst", "node_verdict", {"node_id": node_id, "verdict": req.verdict.value})
    comp = evaluate_compliance(graph, overrides=store.load_overrides(case_id))
    return {"graph": graph, "compliance": comp}


class ReportExportRequest(BaseModel):
    tlp: str = "TLP:CLEAR"
    lead_analyst: str = "Senior DFIR Analyst"
    ciso_reviewer: str = "CISO / Security Governance"
    scope: str = ""
    detected_at: str = ""
    bi_notice_ref: str = ""
    ojk_notice_ref: str = ""
    service_criticality: str = "Tier-1 Critical (Core & Payment)"
    downtime_minutes: str = "0m (Under Assessment)"
    data_exposure: str = "Under Assessment (UU PDP Review)"
    custom_exec_summary: str = ""
    sections: List[str] = list(DEFAULT_REPORT_SECTIONS)


@app.post("/api/cases/{case_id}/report", dependencies=[Depends(require_api_token)])
def export_case_report_post(case_id: str, req: ReportExportRequest) -> Dict[str, str]:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    comp = evaluate_compliance(graph, overrides=store.load_overrides(case_id))
    sec_set = set(req.sections) if req.sections else set(DEFAULT_REPORT_SECTIONS)
    opts = ReportOptions(
        tlp=req.tlp,
        lead_analyst=req.lead_analyst,
        ciso_reviewer=req.ciso_reviewer,
        organization_scope=req.scope,
        detected_at=req.detected_at,
        bi_notice_ref=req.bi_notice_ref,
        ojk_notice_ref=req.ojk_notice_ref,
        service_criticality=req.service_criticality,
        downtime_minutes=req.downtime_minutes,
        data_exposure=req.data_exposure,
        custom_exec_summary=req.custom_exec_summary,
        include_sections=sec_set,
    )
    md = generate_markdown_report(graph, comp, opts)
    html_doc = generate_html_report(graph, comp, opts)
    store.append_audit_log(case_id, req.lead_analyst or "analyst", "REPORT_GENERATED", {"tlp": req.tlp, "sections": len(sec_set)})
    return {
        "filename": f"{case_id}_incident_report.md",
        "pdf_filename": f"{case_id}_forensic_report.pdf",
        "markdown": md,
        "html": html_doc,
    }


@app.get("/api/cases/{case_id}/report", dependencies=[Depends(require_api_token)])
def export_case_report(
    case_id: str,
    tlp: str = Query(default="TLP:CLEAR"),
    lead_analyst: str = Query(default="Senior DFIR Analyst"),
    ciso_reviewer: str = Query(default="CISO / Security Governance"),
    scope: str = Query(default=""),
    detected_at: str = Query(default=""),
    bi_notice_ref: str = Query(default=""),
    ojk_notice_ref: str = Query(default=""),
    service_criticality: str = Query(default="Tier-1 Critical (Core & Payment)"),
    downtime_minutes: str = Query(default="0m (Under Assessment)"),
    data_exposure: str = Query(default="Under Assessment (UU PDP Review)"),
    custom_exec_summary: str = Query(default=""),
    sections: str = Query(default=""),
) -> Dict[str, str]:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    comp = evaluate_compliance(graph, overrides=store.load_overrides(case_id))
    sec_set = {s.strip() for s in sections.split(",") if s.strip()} if sections.strip() else set(DEFAULT_REPORT_SECTIONS)
    opts = ReportOptions(
        tlp=tlp,
        lead_analyst=lead_analyst,
        ciso_reviewer=ciso_reviewer,
        organization_scope=scope,
        detected_at=detected_at,
        bi_notice_ref=bi_notice_ref,
        ojk_notice_ref=ojk_notice_ref,
        service_criticality=service_criticality,
        downtime_minutes=downtime_minutes,
        data_exposure=data_exposure,
        custom_exec_summary=custom_exec_summary,
        include_sections=sec_set,
    )
    md = generate_markdown_report(graph, comp, opts)
    html_doc = generate_html_report(graph, comp, opts)
    store.append_audit_log(case_id, lead_analyst or "analyst", "REPORT_GENERATED", {"tlp": tlp, "sections": len(sec_set)})
    return {
        "filename": f"{case_id}_incident_report.md",
        "pdf_filename": f"{case_id}_forensic_report.pdf",
        "markdown": md,
        "html": html_doc,
    }


def _render_pdf_response(case_id: str, opts: ReportOptions) -> Response:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    comp = evaluate_compliance(graph, overrides=store.load_overrides(case_id))
    pdf_bytes = generate_pdf_report(graph, comp, opts)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{case_id}_forensic_report.pdf"'},
    )


@app.post("/api/cases/{case_id}/report/pdf", dependencies=[Depends(require_api_token)])
def export_case_report_pdf_post(case_id: str, req: ReportExportRequest) -> Response:
    opts = ReportOptions(
        tlp=req.tlp,
        lead_analyst=req.lead_analyst,
        ciso_reviewer=req.ciso_reviewer,
        organization_scope=req.scope,
        detected_at=req.detected_at,
        bi_notice_ref=req.bi_notice_ref,
        ojk_notice_ref=req.ojk_notice_ref,
        service_criticality=req.service_criticality,
        downtime_minutes=req.downtime_minutes,
        data_exposure=req.data_exposure,
        custom_exec_summary=req.custom_exec_summary,
        include_sections=set(req.sections) if req.sections else set(DEFAULT_REPORT_SECTIONS),
    )
    return _render_pdf_response(case_id, opts)


@app.get("/api/cases/{case_id}/report/pdf", dependencies=[Depends(require_api_token)])
def export_case_report_pdf_get(
    case_id: str,
    tlp: str = Query(default="TLP:CLEAR"),
    lead_analyst: str = Query(default="Senior DFIR Analyst"),
    ciso_reviewer: str = Query(default="CISO / Security Governance"),
    scope: str = Query(default=""),
    detected_at: str = Query(default=""),
    bi_notice_ref: str = Query(default=""),
    ojk_notice_ref: str = Query(default=""),
    service_criticality: str = Query(default="Tier-1 Critical (Core & Payment)"),
    downtime_minutes: str = Query(default="0m (Under Assessment)"),
    data_exposure: str = Query(default="Under Assessment (UU PDP Review)"),
    custom_exec_summary: str = Query(default=""),
    sections: str = Query(default=""),
) -> Response:
    sec_set = {s.strip() for s in sections.split(",") if s.strip()} if sections.strip() else set(DEFAULT_REPORT_SECTIONS)
    opts = ReportOptions(
        tlp=tlp,
        lead_analyst=lead_analyst,
        ciso_reviewer=ciso_reviewer,
        organization_scope=scope,
        detected_at=detected_at,
        bi_notice_ref=bi_notice_ref,
        ojk_notice_ref=ojk_notice_ref,
        service_criticality=service_criticality,
        downtime_minutes=downtime_minutes,
        data_exposure=data_exposure,
        custom_exec_summary=custom_exec_summary,
        include_sections=sec_set,
    )
    return _render_pdf_response(case_id, opts)


@app.post("/api/collect/ssh", response_model=ForensicGraph, dependencies=[Depends(require_api_token)])
async def collect_ssh(req: SSHCollectRequest) -> ForensicGraph:
    safe_key_path = _assert_safe_ssh_key_path(req.key_path)
    try:
        for h in req.hosts:
            if h.strip():
                validate_ssh_target(h)
        if req.bastion_host and req.bastion_host.strip():
            validate_ssh_target(req.bastion_host)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    collector = LinuxSSHCollector(
        hosts=req.hosts,
        username=req.username,
        port=req.port,
        key_path=safe_key_path,
        password=req.password,
        bastion_host=req.bastion_host,
        use_sudo=req.use_sudo,
        since=req.since,
    )
    bundle = await collector.collect()
    if not bundle.get("hosts") and bundle.get("errors"):
        raise HTTPException(status_code=400, detail=bundle["errors"])
    graph = await build_forensic_graph(
        bundle,
        title=req.title,
        case_hint=req.case_hint,
        pivot_before_min=req.pivot_before_min,
        pivot_after_min=req.pivot_after_min,
    )
    store = get_store()
    store.save_case(graph)
    store.append_audit_log(case_id=graph.case_id, actor="collector", action="ssh_collect", detail={"hosts": graph.target_hosts})
    return graph


@app.post("/api/collect/logs", response_model=ForensicGraph, dependencies=[Depends(require_api_token)])
async def collect_logs(req: WebLogCollectRequest) -> ForensicGraph:
    collector = WebLogCollector(
        host=req.host,
        web_log=req.web_log,
        auth_log=req.auth_log,
        case_hint=req.case_hint,
    )
    bundle = await collector.collect()
    graph = await build_forensic_graph(
        bundle,
        title=req.title,
        case_hint=req.case_hint,
        pivot_before_min=req.pivot_before_min,
        pivot_after_min=req.pivot_after_min,
    )
    store = get_store()
    store.save_case(graph)
    store.append_audit_log(case_id=graph.case_id, actor="collector", action="inline_log_collect", detail={"hosts": graph.target_hosts})
    return graph


@app.post("/api/collect/logs-upload", response_model=ForensicGraph, dependencies=[Depends(require_api_token)])
async def collect_logs_upload(
    files: Optional[List[UploadFile]] = File(None),
    web_file: Optional[UploadFile] = File(None),
    auth_file: Optional[UploadFile] = File(None),
    host: str = Form("auto"),
    case_hint: Optional[str] = Form(None),
    pivot_before_min: int = Form(0),
    pivot_after_min: int = Form(0),
) -> ForensicGraph:
    if web_file is None and auth_file is None and not files:
        raise HTTPException(status_code=400, detail="Provide at least one log file")

    bounded_web = io.BytesIO(await _read_upload_bounded(web_file, MAX_BUNDLE_JSON_BYTES, web_file.filename or "web.log")) if web_file else None
    bounded_auth = io.BytesIO(await _read_upload_bounded(auth_file, MAX_BUNDLE_JSON_BYTES, auth_file.filename or "auth.log")) if auth_file else None
    extra = []
    for i, f in enumerate(files or []):
        if f is not None:
            raw_bytes = await _read_upload_bounded(f, MAX_BUNDLE_JSON_BYTES, f.filename or f"stream_{i}.log")
            extra.append((io.BytesIO(raw_bytes), f.filename or f"stream_{i}.log"))

    collector = StreamingLogCollector(
        host=host or "auto",
        web_stream=bounded_web,
        web_filename=(web_file.filename or "access.log") if web_file else "access.log",
        auth_stream=bounded_auth,
        auth_filename=(auth_file.filename or "auth.log") if auth_file else "auth.log",
        extra_streams=extra,
        case_hint=case_hint,
    )
    bundle = await asyncio.to_thread(collector.collect_sync)
    resolved_hosts = ", ".join(bundle.get("target_hosts") or ["collected-host"])
    graph = await build_forensic_graph(
        bundle,
        title=f"Stream Ingest: {resolved_hosts}",
        case_hint=case_hint,
        pivot_before_min=pivot_before_min,
        pivot_after_min=pivot_after_min,
    )
    store = get_store()
    store.save_case(graph)
    if bundle.get("raw_artifacts"):
        store.save_raw_artifacts(graph.case_id, bundle["raw_artifacts"])
    if bundle.get("ingestion_observability"):
        store.save_ingestion_reports(graph.case_id, bundle["ingestion_observability"])
    store.append_audit_log(case_id=graph.case_id, actor="collector", action="logs_upload", detail={"hosts": graph.target_hosts, "files": len(extra)})
    return graph


@app.post("/api/collect/docker", response_model=ForensicGraph, dependencies=[Depends(require_api_token)])
async def collect_docker(file: UploadFile = File(...), image_name: str = Form("uploaded-image.tar")) -> ForensicGraph:
    raw = await _read_upload_bounded(file, MAX_DOCKER_TAR_BYTES, "Docker .tar upload")
    inspector = DockerInspector(tar_bytes=raw, image_name=image_name or file.filename or "image.tar")
    try:
        bundle = await asyncio.to_thread(inspector.inspect_sync)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    graph = await build_forensic_graph(bundle, title=f"Docker Image: {inspector.image_name}")
    get_store().save_case(graph)
    return graph


@app.post("/api/collect/bundle", response_model=ForensicGraph, dependencies=[Depends(require_api_token)])
async def collect_bundle(file: UploadFile = File(...)) -> ForensicGraph:
    raw = await _read_upload_bounded(file, MAX_BUNDLE_JSON_BYTES, "Offline bundle JSON")
    try:
        bundle = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid witcher bundle JSON: {exc}") from exc
    graph = await build_forensic_graph(bundle)
    get_store().save_case(graph)
    return graph


@app.get("/api/cases/{case_id}/compliance", response_model=ComplianceSummary, dependencies=[Depends(require_api_token)])
def get_compliance(case_id: str) -> ComplianceSummary:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return evaluate_compliance(graph, overrides=store.load_overrides(case_id))


@app.post("/api/cases/{case_id}/compliance/reverify", dependencies=[Depends(require_api_token)])
async def reverify_compliance(case_id: str, req: ReverifyRequest) -> Dict[str, Any]:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    safe_key_path = _assert_safe_ssh_key_path(req.key_path)
    try:
        result = await reverify_control_live(
            control_id=req.control_id,
            host=req.host,
            username=req.username,
            port=req.port,
            key_path=safe_key_path,
            password=req.password,
            graph=graph,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    store.save_compliance_override(
        case_id=case_id,
        control_id=req.control_id,
        status=ComplianceStatus(result["status"]),
        verification_mode="ssh-live",
        verified_at=result.get("verified_at"),
        analyst_note=result.get("probe_output", ""),
    )
    store.append_audit_log(case_id, req.username or "analyst", "COMPLIANCE_REVERIFY", {"control_id": req.control_id, "status": result["status"], "mode": "ssh-live"})
    summary = evaluate_compliance(graph, overrides=store.load_overrides(case_id))
    return {"probe": result, "compliance": summary}


@app.post("/api/cases/{case_id}/compliance/attest", dependencies=[Depends(require_api_token)])
def manual_attest_compliance(case_id: str, req: ManualAttestRequest) -> Dict[str, Any]:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    ts = datetime.now(timezone.utc).strftime("%H:%M:%SZ")
    store.save_compliance_override(
        case_id=case_id,
        control_id=req.control_id,
        status=req.status,
        verification_mode="manual",
        verified_at=ts if req.status == ComplianceStatus.COMPLY else None,
        analyst_note=req.analyst_note[:240],
    )
    store.append_audit_log(case_id, "analyst", "COMPLIANCE_ATTEST", {"control_id": req.control_id, "status": req.status.value, "mode": "manual"})
    summary = evaluate_compliance(graph, overrides=store.load_overrides(case_id))
    return {"compliance": summary}


@app.delete("/api/cases/{case_id}/compliance/override/{control_id:path}", dependencies=[Depends(require_api_token)])
def reset_compliance_override(case_id: str, control_id: str) -> Dict[str, Any]:
    store = get_store()
    graph = store.get_case(case_id)
    if graph is None:
        raise HTTPException(status_code=404, detail="Case not found")
    store.delete_override(case_id, control_id)
    store.append_audit_log(case_id, "analyst", "COMPLIANCE_RESET", {"control_id": control_id})
    summary = evaluate_compliance(graph, overrides=store.load_overrides(case_id))
    return {"compliance": summary}


@app.get("/api/parsers", dependencies=[Depends(require_api_token)])
def list_registered_parsers() -> Dict[str, Any]:
    from backend.parser.registry import ParserRegistry
    reg = ParserRegistry(store=get_store())
    specs = reg.list_specs()
    return {"count": len(specs), "parsers": [s.model_dump() for s in specs]}


@app.post("/api/parsers/discover", dependencies=[Depends(require_api_token)])
async def discover_and_register_parser(req: Dict[str, Any]) -> Dict[str, Any]:
    from backend.parser.ai_discovery import discover_schema_with_ai
    from backend.parser.detector import detect_format
    from backend.parser.registry import ParserRegistry
    from backend.parser.validator import validate_parser_spec

    sample_text = str(req.get("sample_text") or "")
    filename = str(req.get("filename") or "unknown.log")
    if not sample_text.strip():
        raise HTTPException(status_code=400, detail="sample_text is required")
    fmt, conf, _ = detect_format(sample_text, filename=filename)
    samples = [ln for ln in sample_text.splitlines() if ln.strip()][:15]
    spec, meta = await discover_schema_with_ai(samples, fmt)
    if spec is None:
        return {"detected_format": fmt, "confidence": conf, "registered": False, "meta": meta}
    val = validate_parser_spec(spec, samples)
    if not val.passed:
        return {"detected_format": fmt, "confidence": conf, "registered": False, "validation": val.model_dump(), "meta": meta}
    reg = ParserRegistry(store=get_store())
    saved = reg.register(spec.model_copy(update={"validated": True}))
    return {"detected_format": fmt, "confidence": conf, "registered": True, "parser": saved.model_dump(), "validation": val.model_dump(), "meta": meta}


@app.get("/api/cases/{case_id}/ingestion-report", dependencies=[Depends(require_api_token)])
def get_case_ingestion_report(case_id: str) -> Dict[str, Any]:
    store = get_store()
    if store.get_case(case_id) is None:
        raise HTTPException(status_code=404, detail="Case not found")
    reports = store.load_ingestion_reports(case_id)
    return {"case_id": case_id, "reports": reports}


# ---------------------------------------------------------------------------
# Witcher Artifact Flow (Primary Single-File Static Analysis API)
# ---------------------------------------------------------------------------

@app.post("/api/artifacts/analyze", response_model=ArtifactFlowRecord, dependencies=[Depends(require_api_token), Depends(rate_limit_heavy)])
async def analyze_standalone_artifact(
    file: Optional[UploadFile] = File(None),
    code_snippet: Optional[str] = Form(None),
    filename: Optional[str] = Form(None),
    use_external_hash: bool = Form(False),
) -> ArtifactFlowRecord:
    """Upload ANY single file or paste script snippet to analyze identity, flow graph, decode layers, and YARA draft."""
    if file is not None:
        raw = await _read_upload_bounded(file, MAX_ARTIFACT_BYTES, "Artifact sample")
        target_name = os.path.basename(file.filename or filename or "artifact.bin") or "artifact.bin"
    elif code_snippet and code_snippet.strip():
        if len(code_snippet) > 2 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="code_snippet exceeds 2 MB limit")
        raw = code_snippet.encode("utf-8", errors="replace")
        target_name = os.path.basename((filename or "snippet.txt").strip()) or "snippet.txt"
    else:
        raise HTTPException(status_code=400, detail="Provide either an artifact file or code_snippet")

    store = get_store()
    try:
        record = await analyze_artifact_flow(
            raw=raw,
            filename=target_name,
            store=store,
            use_external_hash_lookup=use_external_hash,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    store.save_artifact_blob(record.case_id, raw)
    # Autonomous zero-click enrichment: auto-dispatches unpack & deep RE by ecosystem
    try:
        from backend.engine.autonomous_router import run_autonomous_enrichment

        record = await run_autonomous_enrichment(record, raw, store=store)
    except Exception:
        pass
    store.save_artifact_case(record)
    try:
        store.cleanup_orphan_artifact_blobs()
    except Exception:
        pass
    store.append_audit_log(
        case_id=record.case_id,
        actor="analyst",
        action="artifact_analyze",
        detail={"filename": record.filename, "sha256": record.sha256, "ecosystem": record.ecosystem, "risk_score": record.risk_score},
    )
    return record


@app.get("/api/artifacts", response_model=List[ArtifactSummary], dependencies=[Depends(require_api_token)])
def list_artifacts() -> List[ArtifactSummary]:
    rows = get_store().load_all_artifact_cases()
    out: List[ArtifactSummary] = []
    for r in rows:
        fg = r.get("flow_graph") or {}
        out.append(
            ArtifactSummary(
                case_id=str(r.get("case_id", "")),
                filename=str(r.get("filename", "")),
                sha256=str(r.get("sha256", "")),
                size_bytes=int(r.get("size_bytes") or 0),
                ecosystem=str(r.get("ecosystem", "unknown")),
                file_kind=str(r.get("file_kind", "")),
                risk_score=int(r.get("risk_score") or 0),
                verdict=str(r.get("verdict", "")),
                what_is_it=str(r.get("what_is_it", "")),
                node_count=len(fg.get("nodes") or []),
                edge_count=len(fg.get("edges") or []),
                created_at=str(r.get("created_at", "")),
                duplicate_of_case_id=r.get("duplicate_of_case_id"),
            )
        )
    return out


@app.get("/api/artifacts/{case_id}", response_model=ArtifactFlowRecord, dependencies=[Depends(require_api_token)])
def get_artifact_detail(case_id: str) -> ArtifactFlowRecord:
    data = get_store().get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    return ArtifactFlowRecord(**data)


@app.delete("/api/artifacts/{case_id}", dependencies=[Depends(require_api_token)])
def delete_artifact(case_id: str) -> Dict[str, Any]:
    deleted = get_store().delete_artifact_case(case_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    return {"deleted": True, "case_id": case_id}


@app.post("/api/artifacts/{case_id}/unpack", response_model=ArtifactFlowRecord, dependencies=[Depends(require_api_token), Depends(rate_limit_heavy)])
async def unpack_artifact_case_endpoint(case_id: str, req: Optional[Dict[str, Any]] = None) -> ArtifactFlowRecord:
    """Run auto/AI unpack strategist or one custom declarative recipe on stored artifact bytes and update DAG flow."""
    store = get_store()
    data = store.get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    raw = store.load_artifact_blob(case_id)
    if raw is None:
        raise HTTPException(status_code=409, detail="Raw artifact blob unavailable for this legacy case; re-upload the file to unpack.")
    rec = ArtifactFlowRecord(**data)
    body = req or {}
    recipe = body.get("recipe") if isinstance(body.get("recipe"), dict) else None
    use_ai = bool(body.get("use_ai_strategist", True))
    updated = await reunpack_artifact_case(rec, raw, recipe=recipe, use_ai_strategist=use_ai, store=store)
    updated.has_raw_blob = True
    store.save_artifact_case(updated)
    store.append_audit_log(
        case_id=case_id,
        actor="analyst",
        action="artifact_unpack",
        detail={"children": len(updated.unpacked_children), "attempts": len(updated.unpack_attempts), "custom_recipe": bool(recipe)},
    )
    return updated


@app.get("/api/artifacts/{case_id}/children/{child_id}/download", dependencies=[Depends(require_api_token)])
def download_carved_child(case_id: str, child_id: str) -> Response:
    """Safely download carved/unpacked child bytes as quarantined binary attachment."""
    store = get_store()
    data = store.get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    blob = store.load_child_blob(case_id, child_id)
    if blob is None:
        raise HTTPException(status_code=404, detail="Carved child binary not available (re-run unpack/analysis to persist)")
    safe_child = "".join(ch for ch in child_id if ch.isalnum() or ch in ("-", "_"))[:32] or "child"
    return Response(
        content=blob,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{case_id}_{safe_child}.quarantined"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/api/artifacts/{case_id}/iocs/export", dependencies=[Depends(require_api_token)])
def export_artifact_iocs_endpoint(
    case_id: str,
    fmt: str = Query("csv", pattern="^(csv|json|md)$"),
    defang: bool = Query(True),
) -> Response:
    """Export categorized Artifact Flow IOCs (optionally defanged) as CSV, JSON, or Markdown."""
    data = get_store().get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    rec = ArtifactFlowRecord(**data)
    content, media_type, ext = export_artifact_iocs(rec, fmt=fmt, defang=defang)
    return Response(
        content=content.encode("utf-8"),
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{case_id}_iocs.{ext}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/api/artifacts/{case_id}/detections", dependencies=[Depends(require_api_token)])
def export_artifact_detections_endpoint(
    case_id: str,
    fmt: str = Query("suricata", pattern="^(suricata|sigma|stix)$"),
    include_noise: bool = Query(False),
) -> Response:
    """Export operational Suricata rules, Sigma YAML, or STIX 2.1 bundle for an artifact case."""
    from backend.analyzers.detection_exporter import export_detections

    data = get_store().get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    rec = ArtifactFlowRecord(**data)
    content, media_type, ext = export_detections(rec, fmt=fmt, include_noise=include_noise)
    return Response(
        content=content.encode("utf-8"),
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{case_id}.{ext}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/api/artifacts/{case_id}/correlations", dependencies=[Depends(require_api_token)])
def get_artifact_correlations_endpoint(case_id: str) -> Dict[str, Any]:
    """Find other stored artifact cases sharing SHA-256, imphash, domains, IPs, or capabilities."""
    from backend.engine.artifact_correlator import correlate_artifact_cases

    store = get_store()
    if store.get_artifact_case(case_id) is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    return correlate_artifact_cases(store, case_id)


@app.post("/api/artifacts/{case_id}/enrich/dns", response_model=ArtifactFlowRecord, dependencies=[Depends(require_api_token), Depends(rate_limit_heavy)])
async def enrich_artifact_dns_endpoint(case_id: str) -> ArtifactFlowRecord:
    """Opt-in passive DNS lookup (A/AAAA/CNAME/NS via DoH) for extracted domains. Never contacts target HTTP hosts."""
    from backend.analyzers.ioc_classifier import classify_ip_ioc
    from backend.analyzers.passive_dns import (
        extract_resolvable_domains,
        filter_public_ipv4s,
        resolve_domains_passive_dns,
    )

    store = get_store()
    data = store.get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    rec = ArtifactFlowRecord(**data)
    domains = extract_resolvable_domains(rec.embedded_urls, limit=10)
    dns_map = await resolve_domains_passive_dns(domains)

    hm = dict(rec.header_meta or {})
    hm["passive_dns"] = dns_map
    rec.header_meta = hm

    # Merge resolved public IPv4 addresses into embedded_ips and ioc_details
    discovered_ips: List[str] = []
    for entry in dns_map.values():
        discovered_ips.extend(filter_public_ipv4s(entry.get("a") or []))
    if discovered_ips:
        rec.embedded_ips = list(dict.fromkeys((rec.embedded_ips or []) + discovered_ips))[:25]
        ioc_det = dict(rec.ioc_details or {})
        existing_ips = list(ioc_det.get("ips") or [])
        existing_vals = {str(x.get("value") or "") for x in existing_ips if isinstance(x, dict)}
        for ip in discovered_ips:
            if ip not in existing_vals:
                classified = classify_ip_ioc(ip)
                classified["source"] = "passive_dns"
                existing_ips.append(classified)
                existing_vals.add(ip)
        ioc_det["ips"] = existing_ips[:25]
        rec.ioc_details = ioc_det

    store.save_artifact_case(rec)
    store.append_audit_log(
        case_id=case_id,
        actor="analyst",
        action="artifact_passive_dns",
        detail={"domains": list(dns_map.keys()), "resolved_ips": discovered_ips},
    )
    return rec


@app.post("/api/artifacts/compare", dependencies=[Depends(require_api_token)])
def compare_artifacts_endpoint(req: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two analyzed artifact cases and return structured IOC/capability/risk deltas."""
    from backend.engine.artifact_correlator import compare_two_artifacts

    case_a = str(req.get("case_a") or "").strip()
    case_b = str(req.get("case_b") or "").strip()
    if not case_a or not case_b or case_a == case_b:
        raise HTTPException(status_code=400, detail="Provide two distinct non-empty case_a and case_b IDs")
    store = get_store()
    data_a = store.get_artifact_case(case_a)
    data_b = store.get_artifact_case(case_b)
    if data_a is None or data_b is None:
        raise HTTPException(status_code=404, detail="One or both artifact cases not found")
    return compare_two_artifacts(ArtifactFlowRecord(**data_a), ArtifactFlowRecord(**data_b))


class ArtifactAskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=600)


@app.get("/api/artifacts/{case_id}/hunting", dependencies=[Depends(require_api_token)])
def export_artifact_hunting_endpoint(
    case_id: str,
    fmt: str = Query("kql", pattern="^(kql|spl|eql)$"),
) -> Response:
    """Export deterministic KQL (Defender), SPL (Splunk), or EQL (Elastic) hunting queries."""
    from backend.analyzers.artifact_copilot import build_hunting_query

    data = get_store().get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    safe_case = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in case_id)[:32] or "case"
    content, media_type, ext = build_hunting_query(ArtifactFlowRecord(**data), fmt=fmt)
    return Response(
        content=content.encode("utf-8"),
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{safe_case}_hunt.{ext}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@app.post("/api/artifacts/{case_id}/enrich/roles", response_model=ArtifactFlowRecord, dependencies=[Depends(require_api_token), Depends(rate_limit_heavy)])
async def enrich_artifact_url_roles_endpoint(case_id: str) -> ArtifactFlowRecord:
    """Classify extracted URLs into DFIR roles (primary_c2, dead_drop_resolver, stage2_payload, benign_oss, etc.)."""
    from backend.analyzers.artifact_copilot import enrich_url_roles_with_ai

    store = get_store()
    data = store.get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    rec = ArtifactFlowRecord(**data)
    prev_roles = (rec.header_meta or {}).get("url_roles")
    roles, engine, note = await enrich_url_roles_with_ai(rec, previous_roles=prev_roles if isinstance(prev_roles, list) else None)
    hm = dict(rec.header_meta or {})
    hm["url_roles"] = roles
    hm["url_roles_engine"] = engine
    if note:
        hm["url_roles_note"] = note
    else:
        hm.pop("url_roles_note", None)
    rec.header_meta = hm
    store.save_artifact_case(rec)
    return rec


@app.post("/api/artifacts/{case_id}/ask", dependencies=[Depends(require_api_token), Depends(rate_limit_heavy)])
async def ask_artifact_copilot_endpoint(case_id: str, req: ArtifactAskRequest) -> Dict[str, Any]:
    """Evidence-grounded Artifact AI Copilot with verified citations and deterministic fallback."""
    from backend.analyzers.artifact_copilot import ask_artifact_copilot

    data = get_store().get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    question = req.question.strip()
    if not question:
        raise HTTPException(status_code=400, detail="Provide a non-empty question")
    return await ask_artifact_copilot(ArtifactFlowRecord(**data), question)


@app.post("/api/artifacts/{case_id}/dynamic-trace", response_model=ArtifactFlowRecord, dependencies=[Depends(require_api_token), Depends(rate_limit_heavy)])
async def upload_dynamic_trace_endpoint(
    case_id: str,
    file: Optional[UploadFile] = File(None),
    trace_text: Optional[str] = Form(None),
) -> ArtifactFlowRecord:
    """Upload runtime trace (Sysmon/Procmon/PCAP/sandbox summary) to compare against static predictions."""
    store = get_store()
    data = store.get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    if file is not None:
        raw = await _read_upload_bounded(file, 5 * 1024 * 1024, "Dynamic trace")
        txt = raw.decode("utf-8", errors="replace")
        tname = os.path.basename(file.filename or "trace.log")
    elif trace_text and trace_text.strip():
        if len(trace_text) > 5 * 1024 * 1024:
            raise HTTPException(status_code=413, detail="trace_text exceeds 5 MB limit")
        txt = trace_text
        tname = "pasted_trace.txt"
    else:
        raise HTTPException(status_code=400, detail="Provide a dynamic trace file or trace_text")
    rec = ArtifactFlowRecord(**data)
    from backend.analyzers.zeek_har_parser import normalize_runtime_trace

    normalized_txt = normalize_runtime_trace(txt, tname)
    rec.dynamic_comparison = compare_dynamic_trace(rec, normalized_txt, tname)
    store.save_artifact_case(rec)
    store.append_audit_log(
        case_id=case_id,
        actor="analyst",
        action="dynamic_trace_compare",
        detail={"trace_filename": tname, "coverage_pct": rec.dynamic_comparison.get("coverage_pct", 0)},
    )
    return rec


@app.post("/api/artifacts/{case_id}/deep-re", response_model=ArtifactFlowRecord, dependencies=[Depends(require_api_token), Depends(rate_limit_heavy)])
async def deep_re_artifact_case_endpoint(case_id: str, use_ghidra: bool = Query(True)) -> ArtifactFlowRecord:
    """Run deep local radare2/rabin2 + optional Ghidra 12.1 headless decompilation on stored artifact bytes."""
    store = get_store()
    data = store.get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    raw = store.load_artifact_blob(case_id)
    if raw is None:
        raise HTTPException(status_code=409, detail="Raw artifact blob unavailable; re-upload the file.")
    rec = ArtifactFlowRecord(**data)
    updated = await run_deep_re_on_case(rec, raw, use_ghidra=use_ghidra)
    updated.has_raw_blob = True
    store.save_artifact_case(updated)
    return updated


@app.get("/api/artifacts/vmp/status", dependencies=[Depends(require_api_token)])
def vmp_emu_status_endpoint() -> Dict[str, Any]:
    """Check whether isolated Docker Wine and Unicorn unpacker sidecars are available."""
    wine = check_vmp_wine_availability()
    unicorn = check_vmp_emu_availability()
    return {
        "available": bool(wine.get("available") or unicorn.get("available")),
        "mode": wine.get("mode") if wine.get("available") else unicorn.get("mode"),
        "wine": wine,
        "unicorn": unicorn,
    }


@app.post("/api/artifacts/{case_id}/vmp-unpack", response_model=ArtifactFlowRecord, dependencies=[Depends(require_api_token), Depends(rate_limit_heavy)])
async def vmp_unpack_endpoint(
    case_id: str,
    timeout_sec: int = Query(30, ge=5, le=60),
    engine: str = Query("auto", pattern="^(auto|wine|unicorn)$"),
) -> ArtifactFlowRecord:
    """Run Tier 2 isolated unpacking (Wine amd64 or Unicorn) & inside-out API trace."""
    store = get_store()
    data = store.get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    raw = store.load_artifact_blob(case_id)
    if raw is None:
        raise HTTPException(status_code=409, detail="Raw artifact blob unavailable; re-upload the file.")
    rec = ArtifactFlowRecord(**data)
    updated = await run_vmp_emulation_on_case(rec, raw, store=store, timeout_sec=timeout_sec, engine=engine)
    updated.has_raw_blob = True
    store.save_artifact_case(updated)
    return updated


@app.get("/api/artifacts/{case_id}/vmp-capture-kit", dependencies=[Depends(require_api_token)])
def vmp_capture_kit_endpoint(case_id: str) -> Response:
    """Download a tailored Markdown Companion Capture Kit for isolated Windows VM dumping."""
    store = get_store()
    data = store.get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    rec = ArtifactFlowRecord(**data)
    va = rec.vmp_analysis or {}
    kit_md = str(va.get("capture_kit_md") or "")
    if not kit_md:
        raw = store.load_artifact_blob(case_id)
        if raw and raw[:2] == b"MZ":
            va = run_vmp_static_triage(raw, rec.filename, rec.sha256, rec.imports, rec.packer_report)
            kit_md = str(va.get("capture_kit_md") or "")
    if not kit_md:
        raise HTTPException(status_code=404, detail="Capture kit not available for this artifact type.")
    safe_name = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in rec.filename)[:40]
    return Response(
        content=kit_md.encode("utf-8"),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{case_id}_{safe_name}_capture_kit.md"'},
    )


@app.post("/api/artifacts/{case_id}/beautify-func/{node_id:path}", response_model=ArtifactFlowRecord, dependencies=[Depends(require_api_token)])
async def beautify_artifact_func_endpoint(case_id: str, node_id: str) -> ArtifactFlowRecord:
    """Rewrite a Ghidra/r2 function's opaque pseudocode into human-readable annotated code and persist."""
    store = get_store()
    data = store.get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    rec = ArtifactFlowRecord(**data)
    try:
        updated = await beautify_artifact_function(rec, node_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    store.save_artifact_case(updated)
    return updated


@app.post("/api/artifacts/{case_id}/explain-node/{node_id:path}", dependencies=[Depends(require_api_token)])
async def explain_artifact_node(case_id: str, node_id: str) -> Dict[str, Any]:
    data = get_store().get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    rec = ArtifactFlowRecord(**data)
    target = next((n for n in rec.flow_graph.nodes if n.id == node_id), None)
    if target is None:
        raise HTTPException(status_code=404, detail="Flow node not found")
    return await deobfuscate_and_explain_node(target, rec.flow_graph)


@app.get("/api/artifacts/{case_id}/audit", dependencies=[Depends(require_api_token)])
async def get_artifact_audit(case_id: str) -> Dict[str, Any]:
    """Return hash-chained audit trail and chain verification for an artifact case."""
    store = get_store()
    if store.get_artifact_case(case_id) is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    logs = store.load_audit_logs(case_id)
    chain = store.verify_audit_chain(case_id)
    return {"case_id": case_id, "chain": chain, "entries": logs}


@app.post("/api/artifacts/{case_id}/report", dependencies=[Depends(require_api_token), Depends(rate_limit_heavy)])
def export_artifact_report(case_id: str, fmt: str = Query("pdf", pattern="^(pdf|html|md)$")) -> Response:
    data = get_store().get_artifact_case(case_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Artifact case not found")
    safe_case = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in str(case_id))[:32] or "case"
    safe_name = "".join(ch if ch.isalnum() or ch in ("-", "_", ".") else "_" for ch in str(data.get("filename", "artifact")))[:48]
    if fmt == "md":
        md = generate_artifact_markdown(data)
        return Response(
            content=md.encode("utf-8"),
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_case}_{safe_name}_report.md"',
                "X-Content-Type-Options": "nosniff",
            },
        )
    if fmt == "html":
        html_doc = generate_artifact_html(data)
        return Response(
            content=html_doc.encode("utf-8"),
            media_type="text/html; charset=utf-8",
            headers={
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:;",
                "X-Content-Type-Options": "nosniff",
            },
        )
    pdf_bytes = generate_artifact_pdf(data)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_case}_{safe_name}_report.pdf"',
            "X-Content-Type-Options": "nosniff",
        },
    )
