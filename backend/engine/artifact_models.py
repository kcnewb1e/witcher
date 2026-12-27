"""Pydantic schemas for Universal File & Malware Behavioral Flow Analysis."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from .models import ForensicGraph


class ArtifactSectionInfo(BaseModel):
    name: str
    offset: int = 0
    size: int = 0
    virtual_size: int = 0
    entropy: float = 0.0
    flags: List[str] = Field(default_factory=list)
    executable: bool = False
    writable: bool = False
    suspicious: bool = False
    note: str = ""


class ArtifactImportItem(BaseModel):
    library: str
    symbol: str
    category: str = "general"
    capability: str = ""
    mitre: str = ""


class ArtifactExportItem(BaseModel):
    name: str
    offset: str = ""
    kind: str = "export"
    note: str = ""


class ArtifactFunctionInfo(BaseModel):
    name: str
    display_name: str = ""
    offset: str = ""
    size: int = 0
    cc: int = 0
    calls: List[str] = Field(default_factory=list)
    disasm_preview: str = ""
    source_line: Optional[int] = None
    symbol_only: bool = False


class ArtifactDecodedLayer(BaseModel):
    layer: str
    source_ref: str = ""
    output: str
    encoding: str = ""
    nested_depth: int = 1


class ArtifactEmbeddedCarve(BaseModel):
    offset: int
    offset_hex: str
    magic_type: str
    description: str
    sample_ascii: str = ""


class ArtifactEntropyBin(BaseModel):
    offset: int
    size: int
    entropy: float


class ArtifactCapability(BaseModel):
    indicator: str
    capability: str
    mitre: str = ""
    category: str = "general"
    source_ref: str = ""


class ArtifactUnpackAttempt(BaseModel):
    strategy: str
    target: str = "full"
    status: str = "no_payload"  # success | no_payload | error | skipped
    offset: str = ""
    key: str = ""
    entropy_before: float = 0.0
    entropy_after: Optional[float] = None
    output_size: int = 0
    detected_kind: str = ""
    detail: str = ""
    suggested_by: str = "auto"


class ArtifactUnpackedChild(BaseModel):
    child_id: str
    method: str
    target: str = ""
    offset: str = ""
    key: str = ""
    sha256: str
    size_bytes: int
    file_kind: str
    ecosystem: str
    risk_score: int
    verdict: str
    entropy_before: float = 0.0
    entropy_after: float = 0.0
    what_is_it: str = ""
    depth: int = 1
    embedded_urls: List[str] = Field(default_factory=list)
    embedded_ips: List[str] = Field(default_factory=list)
    capabilities_count: int = 0
    is_known_good_lib: bool = False
    has_download: bool = False


class ArtifactFlowRecord(BaseModel):
    case_id: str
    filename: str
    size_bytes: int
    sha256: str
    md5: str = ""
    ecosystem: str = "unknown"
    file_kind: str = "Generic Artifact"
    file_magic: str = ""
    arch: str = ""
    compiler_or_runtime: str = ""
    compile_timestamp: str = ""
    imphash: str = ""
    overall_entropy: float = 0.0
    packed_suspect: bool = False
    risk_score: int = 0
    verdict: str = "LOW / BENIGN"
    what_is_it: str = ""
    what_it_does: List[str] = Field(default_factory=list)
    ai_summary: str = ""
    ai_mode: str = "heuristic"
    created_at: str = ""
    header_meta: Dict[str, Any] = Field(default_factory=dict)
    entropy_profile: List[ArtifactEntropyBin] = Field(default_factory=list)
    sections: List[ArtifactSectionInfo] = Field(default_factory=list)
    imports: List[ArtifactImportItem] = Field(default_factory=list)
    exports: List[ArtifactExportItem] = Field(default_factory=list)
    functions: List[ArtifactFunctionInfo] = Field(default_factory=list)
    inline_syscalls: List[Dict[str, Any]] = Field(default_factory=list)
    decoded_layers: List[ArtifactDecodedLayer] = Field(default_factory=list)
    xor_recovered: List[Dict[str, str]] = Field(default_factory=list)
    embedded_carves: List[ArtifactEmbeddedCarve] = Field(default_factory=list)
    capabilities: List[ArtifactCapability] = Field(default_factory=list)
    embedded_ips: List[str] = Field(default_factory=list)
    embedded_urls: List[str] = Field(default_factory=list)
    embedded_domains: List[Dict[str, Any]] = Field(default_factory=list)
    ioc_details: Dict[str, Any] = Field(default_factory=dict)
    domain_groups: List[Dict[str, Any]] = Field(default_factory=list)
    signature_info: Dict[str, Any] = Field(default_factory=dict)
    known_good_lib: Optional[Dict[str, Any]] = None
    risk_breakdown: List[Dict[str, Any]] = Field(default_factory=list)
    duplicate_of_case_id: Optional[str] = None
    dynamic_comparison: Dict[str, Any] = Field(default_factory=dict)
    obf_string_report: Dict[str, Any] = Field(default_factory=dict)
    network_blind_spot: Dict[str, Any] = Field(default_factory=dict)
    packer_report: Dict[str, Any] = Field(default_factory=dict)
    vmp_analysis: Dict[str, Any] = Field(default_factory=dict)
    import_sinks: List[Dict[str, Any]] = Field(default_factory=list)
    kill_switch_report: Dict[str, Any] = Field(default_factory=dict)
    suspicious_paths: List[str] = Field(default_factory=list)
    top_strings: List[str] = Field(default_factory=list)
    vt_hash: Dict[str, Any] = Field(default_factory=dict)
    radare2: Dict[str, Any] = Field(default_factory=dict)
    unpack_attempts: List[ArtifactUnpackAttempt] = Field(default_factory=list)
    unpacked_children: List[ArtifactUnpackedChild] = Field(default_factory=list)
    resources: List[Dict[str, Any]] = Field(default_factory=list)
    has_raw_blob: bool = False
    yara_draft: str = ""
    flow_graph: ForensicGraph


class ArtifactSummary(BaseModel):
    case_id: str
    filename: str
    sha256: str
    size_bytes: int
    ecosystem: str
    file_kind: str
    risk_score: int
    verdict: str
    what_is_it: str
    node_count: int
    edge_count: int
    created_at: str
    duplicate_of_case_id: Optional[str] = None
