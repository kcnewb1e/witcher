from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional, Union
from pydantic import BaseModel, Field


class NodeType(str, Enum):
    EXTERNAL_IP = "ExternalIP"
    WEB_ENDPOINT = "WebEndpoint"
    CONTAINER = "Container"
    USER_ACCOUNT = "UserAccount"
    PROCESS = "Process"
    FILE_ARTIFACT = "FileArtifact"
    PERSISTENCE_UNIT = "PersistenceUnit"
    ANTI_FORENSIC_EVENT = "AntiForensicEvent"


class TrustZone(str, Enum):
    PERIMETER = "01_perimeter"
    WORKLOAD = "02_workload"
    PRIVILEGE = "03_privilege"
    IMPACT = "04_impact"


class KillChainStage(str, Enum):
    INITIAL_ACCESS = "Initial Access"
    POST_EXPLOIT = "Post-Exploit"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    EXFILTRATION = "Exfiltration"
    PERSISTENCE = "Persistence"
    COVERING_TRACKS = "Covering Tracks"
    LATERAL_MOVEMENT = "Lateral Movement"
    BENIGN_NOISE = "Routine Noise"


class NodeVerdict(str, Enum):
    UNREVIEWED = "unreviewed"
    CONFIRMED = "confirmed"
    BENIGN_FP = "benign_fp"
    CONTAINED = "contained"


class TTPMapping(BaseModel):
    mitre: List[str] = Field(default_factory=list)
    owasp: List[str] = Field(default_factory=list)
    nist: List[str] = Field(default_factory=list)


class EvidenceRef(BaseModel):
    source: str
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    sha256: str = ""
    snippet: str = ""
    raw_line: str = ""


class GraphNode(BaseModel):
    id: str
    label: str
    subtitle: str = ""
    node_type: NodeType
    trust_zone: TrustZone
    stage: KillChainStage
    host: str = "localhost"
    timestamp: Optional[str] = None
    relevance: float = 0.0
    is_noise: bool = False
    is_choke_point: bool = False
    is_crown_jewel: bool = False
    attempt_count: int = 1
    is_grouped_attempts: bool = False
    badges: List[str] = Field(default_factory=list)
    ttp: TTPMapping = Field(default_factory=TTPMapping)
    evidence: List[EvidenceRef] = Field(default_factory=list)
    ai_rationale: str = ""
    scored_by: str = "heuristic"
    remediation: str = ""
    triage_status: NodeVerdict = NodeVerdict.UNREVIEWED
    triage_note: str = ""
    outcome: str = "observed"
    is_context_ancestor: bool = False
    epistemic_status: str = "observed"
    epistemic_notes: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str
    weight: float = 1.0
    is_attack_path: bool = True
    timestamp: Optional[str] = None
    evidence_ref: str = ""
    confidence: Union[float, str] = "direct"
    correlation_basis: str = "direct"


class TimelineEvent(BaseModel):
    timestamp: str
    node_id: str
    stage: KillChainStage
    title: str
    host: str


class ComplianceStatus(str, Enum):
    GAP_FOUND = "Gap Found"
    ACTION_NEEDED = "Action Needed"
    COMPLY = "Comply"
    NOT_ASSESSED = "Not Assessed"
    NOT_APPLICABLE = "Not Applicable"
    PENDING_VERIFICATION = "Pending Verification"


class ComplianceControl(BaseModel):
    control_id: str
    standard: str
    title: str
    status: ComplianceStatus
    verification_mode: str = "unverified"
    analyst_note: str = ""
    linked_node_id: Optional[str] = None
    linked_node_label: Optional[str] = None
    detail: str = ""
    remediation_cmd: str = ""
    verified_at: Optional[str] = None
    can_reverify_live: bool = False
    probe_cmd_hint: str = ""
    criteria: str = ""
    required_evidence: str = ""
    missing_evidence: str = ""
    evidence_refs: List[str] = Field(default_factory=list)
    assessment_basis: str = ""


class ComplianceSummary(BaseModel):
    overall_percent: Optional[int] = None
    gaps_remaining: int
    assessed_count: int = 0
    applicable_count: int = 0
    total_controls: int = 0
    not_applicable_count: int = 0
    comply_count: int = 0
    gap_count: int = 0
    action_needed_count: int = 0
    pending_verification_count: int = 0
    not_assessed_count: int = 0
    scope_note: str = ""
    by_standard: Dict[str, Optional[int]]
    controls: List[ComplianceControl]


class ForensicGraph(BaseModel):
    case_id: str
    title: str
    target_hosts: List[str]
    collection_mode: str
    bytes_dropped_on_target: Optional[int] = 0
    created_at: str
    noise_count: int = 0
    noise_threshold: float = 0.75
    ai_engine: str = "heuristic"
    narrative: str = ""
    case_hint: Optional[str] = None
    is_demo: bool = False
    stream_stats: Dict[str, int] = Field(default_factory=dict)
    choke_points: List[str] = Field(default_factory=list)
    blast_radius_node_ids: List[str] = Field(default_factory=list)
    ingestion_warnings: List[str] = Field(default_factory=list)
    mapper_version: str = "1.3.0"
    scope_gaps: List[Dict[str, str]] = Field(default_factory=list)
    accounting: Dict[str, Any] = Field(default_factory=dict)
    nodes: List[GraphNode]
    edges: List[GraphEdge]
    timeline: List[TimelineEvent]
    artifacts_manifest: Dict[str, str] = Field(default_factory=dict)


class CaseSummary(BaseModel):
    case_id: str
    title: str
    target_hosts: List[str]
    collection_mode: str
    created_at: str
    node_count: int
    noise_count: int
    choke_points: List[str]
    bytes_dropped_on_target: Optional[int] = None
    is_demo: bool = False
