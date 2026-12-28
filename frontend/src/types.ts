export type NodeType =
  | "ExternalIP"
  | "WebEndpoint"
  | "Container"
  | "UserAccount"
  | "Process"
  | "FileArtifact"
  | "PersistenceUnit"
  | "AntiForensicEvent";

export type TrustZone =
  | "01_perimeter"
  | "02_workload"
  | "03_privilege"
  | "04_impact";

export interface TTPMapping {
  mitre: string[];
  owasp: string[];
  nist: string[];
}

export interface EvidenceRef {
  source: string;
  line_start?: number | null;
  line_end?: number | null;
  sha256: string;
  snippet: string;
  raw_line?: string;
}

export type NodeVerdict = "unreviewed" | "confirmed" | "benign_fp" | "contained";

export interface GraphNode {
  id: string;
  label: string;
  subtitle: string;
  node_type: NodeType;
  trust_zone: TrustZone;
  stage: string;
  host: string;
  timestamp?: string | null;
  relevance: number;
  is_noise: boolean;
  is_choke_point: boolean;
  is_crown_jewel: boolean;
  is_context_ancestor?: boolean;
  outcome?: string;
  attempt_count?: number;
  is_grouped_attempts?: boolean;
  badges: string[];
  ttp: TTPMapping;
  evidence: EvidenceRef[];
  ai_rationale: string;
  scored_by?: string;
  remediation: string;
  triage_status?: NodeVerdict;
  triage_note?: string;
  metadata?: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  weight: number;
  is_attack_path: boolean;
  timestamp?: string | null;
  evidence_ref: string;
  confidence?: number | string;
  correlation_basis?: string;
}

export interface TimelineEvent {
  timestamp: string;
  node_id: string;
  stage: string;
  title: string;
  host: string;
}

export interface ForensicGraph {
  case_id: string;
  title: string;
  target_hosts: string[];
  collection_mode: string;
  bytes_dropped_on_target: number | null;
  created_at: string;
  noise_count: number;
  noise_threshold: number;
  ai_engine?: string;
  narrative?: string;
  case_hint?: string | null;
  is_demo?: boolean;
  stream_stats?: Record<string, number>;
  ingestion_warnings?: string[];
  choke_points: string[];
  blast_radius_node_ids: string[];
  nodes: GraphNode[];
  edges: GraphEdge[];
  timeline: TimelineEvent[];
  artifacts_manifest: Record<string, string>;
}

export interface CaseSummary {
  case_id: string;
  title: string;
  target_hosts: string[];
  collection_mode: string;
  created_at: string;
  node_count: number;
  noise_count: number;
  choke_points: string[];
  bytes_dropped_on_target: number | null;
  is_demo?: boolean;
}

export interface ComplianceControl {
  control_id: string;
  standard: string;
  title: string;
  status: "Gap Found" | "Action Needed" | "Comply" | "Not Assessed" | "Not Applicable" | "Pending Verification";
  verification_mode?: string;
  analyst_note?: string;
  linked_node_id?: string | null;
  linked_node_label?: string | null;
  detail: string;
  remediation_cmd: string;
  verified_at?: string | null;
  can_reverify_live: boolean;
  probe_cmd_hint?: string;
  criteria?: string;
  required_evidence?: string;
  missing_evidence?: string;
  evidence_refs?: string[];
  assessment_basis?: string;
}

export interface ComplianceSummary {
  overall_percent: number | null;
  gaps_remaining: number;
  assessed_count?: number;
  applicable_count?: number;
  total_controls?: number;
  not_applicable_count?: number;
  comply_count?: number;
  gap_count?: number;
  action_needed_count?: number;
  pending_verification_count?: number;
  not_assessed_count?: number;
  scope_note?: string;
  by_standard: Record<string, number | null>;
  controls: ComplianceControl[];
}

export type AIProviderId = "heuristic" | "openai" | "gemini" | "ollama";

export interface AIConfigPublic {
  provider: AIProviderId;
  base_url: string;
  model: string;
  redact_pii: boolean;
  noise_threshold: number;
  has_api_key: boolean;
  api_key_preview: string;
  mode: "local" | "external_cloud";
  engine_label: string;
}

export interface AIModelOption {
  id: string;
  label: string;
}

export interface AITestResult {
  ok: boolean;
  latency_ms: number;
  provider: string;
  model: string;
  detail: string;
  response_preview?: string;
}

export interface RescoreSummary {
  engine: string;
  provider: string;
  model: string;
  rescored_nodes: number;
  llm_scored_nodes: number;
  node_noise_before: number;
  node_noise_after: number;
  total_noise_count: number;
}

export interface IntelConfigPublic {
  external_enabled: boolean;
  has_abuseipdb_key: boolean;
  abuseipdb_preview: string;
  has_virustotal_key: boolean;
  virustotal_preview: string;
  sandbox_url: string;
}

export interface DNSLookupResult {
  query: string;
  type: string;
  records: string[];
  note: string;
  domain_analysis?: {
    domain: string;
    entropy: number;
    dga_suspect: boolean;
    signals: string[];
  };
}

export interface IPEnrichResult {
  ip: string;
  indicator_kind?: "ip" | "domain";
  is_public: boolean;
  behavioral_score: number;
  combined_score: number;
  verdict: string;
  beacon_suspect: boolean;
  hit_count: number;
  stages: string[];
  tags: string[];
  rationale: string;
  external_intel?: {
    checked: boolean;
    source?: string;
    note?: string;
    providers?: string[];
    abuse_confidence?: number;
    isp?: string;
    country?: string;
    usage_type?: string;
    is_tor?: boolean;
    vt_malicious?: number;
    vt_suspicious?: number;
    asn?: number;
    as_owner?: string;
    abuseipdb_error?: string;
    virustotal_error?: string;
  };
  dns?: DNSLookupResult;
}

export interface CaseRelationsResult {
  case_id: string;
  subnet_clusters: Array<{
    subnet: string;
    members: Array<{ ip: string; stage: string; node_id: string }>;
  }>;
  cross_case_ips: Array<{
    ip: string;
    stage: string;
    related_cases: Array<{ case_id: string; title: string; hosts: string; stage: string }>;
  }>;
  cross_case_hashes: Array<{
    sha256: string;
    local_stream: string;
    related_cases: Array<{ case_id: string; stream: string; hosts: string }>;
  }>;
}

export interface ArtifactAnalysisResult {
  filename: string;
  size_bytes: number;
  sha256: string;
  ecosystem?: string;
  file_kind: string;
  overall_entropy: number;
  packed_suspect: boolean;
  risk_score: number;
  verdict: string;
  elf?: {
    class: string;
    arch: string;
    type: string;
    entry_point: string;
    stripped: boolean;
    upx_packed: boolean;
    section_count: number;
    sections: Array<{ name: string; size: number; entropy: number }>;
  } | null;
  go_info?: {
    is_go: boolean;
    go_version: string;
    has_gopclntab: boolean;
    symbols: string[];
  } | null;
  inline_syscalls: Array<{ syscall_nr: number; name: string; count: number }>;
  xor_recovered: Array<{ xor_key: string; recovered: string }>;
  script_decoded: Array<{ layer: string; output: string }>;
  capabilities: Array<{ indicator: string; capability: string; mitre: string }>;
  embedded_ips: string[];
  embedded_urls: string[];
  embedded_domains?: Array<{
    domain: string;
    entropy: number;
    dga_suspect: boolean;
    signals: string[];
  }>;
  top_strings: string[];
  vt_hash: {
    checked: boolean;
    malicious?: number;
    suspicious?: number;
    meaningful_name?: string;
    tags?: string[];
    note?: string;
    error?: string;
  };
  radare2: {
    available: boolean;
    note?: string;
    function_count?: number;
    functions_preview?: Array<{ name: string; offset: string; size: number; cc: number }>;
    binary_info?: Record<string, unknown>;
  };
  ai_summary: string;
  ai_mode: string;
}

export interface ArtifactSectionInfo {
  name: string;
  offset: number;
  size: number;
  virtual_size: number;
  entropy: number;
  flags: string[];
  executable: boolean;
  writable: boolean;
  suspicious: boolean;
  note: string;
}

export interface ArtifactImportItem {
  library: string;
  symbol: string;
  category: string;
  capability: string;
  mitre: string;
}

export interface ArtifactExportItem {
  name: string;
  offset: string;
  kind: string;
  note: string;
}

export interface ArtifactFunctionInfo {
  name: string;
  display_name: string;
  offset: string;
  size: number;
  cc: number;
  calls: string[];
  disasm_preview: string;
  source_line?: number | null;
  symbol_only?: boolean;
}

export interface ArtifactDecodedLayer {
  layer: string;
  source_ref: string;
  output: string;
  encoding: string;
  nested_depth: number;
}

export interface ArtifactEmbeddedCarve {
  offset: number;
  offset_hex: string;
  magic_type: string;
  description: string;
  sample_ascii: string;
}

export interface ArtifactEntropyBin {
  offset: number;
  size: number;
  entropy: number;
}

export interface ArtifactCapability {
  indicator: string;
  capability: string;
  mitre: string;
  category: string;
  source_ref: string;
}

export interface ArtifactUnpackAttempt {
  strategy: string;
  target: string;
  status: string;
  offset: string;
  key: string;
  entropy_before: number;
  entropy_after?: number | null;
  output_size: number;
  detected_kind: string;
  detail: string;
  suggested_by: string;
}

export interface ArtifactUnpackedChild {
  child_id: string;
  method: string;
  target: string;
  offset: string;
  key: string;
  sha256: string;
  size_bytes: number;
  file_kind: string;
  ecosystem: string;
  risk_score: number;
  verdict: string;
  entropy_before: number;
  entropy_after: number;
  what_is_it: string;
  depth: number;
  embedded_urls: string[];
  embedded_ips: string[];
  capabilities_count: number;
  is_known_good_lib?: boolean;
  has_download?: boolean;
}

export interface ArtifactDomainGroup {
  domain: string;
  defanged_domain: string;
  category: string;
  risk_tier: "high" | "medium" | "low" | "noise";
  reason: string;
  count: number;
  urls: string[];
  defanged_urls: string[];
}

export interface ArtifactDynamicComparison {
  trace_filename?: string;
  analyzed_at?: string;
  bytes_parsed?: number;
  coverage_pct?: number;
  matched_domains?: string[];
  unseen_domains?: string[];
  runtime_only_domains?: string[];
  matched_ips?: string[];
  unseen_ips?: string[];
  runtime_only_ips?: string[];
  matched_files?: string[];
  unseen_files?: string[];
  observed_url_count?: number;
}

export interface ArtifactFlowRecord {
  case_id: string;
  filename: string;
  size_bytes: number;
  sha256: string;
  md5: string;
  ecosystem: string;
  file_kind: string;
  file_magic: string;
  arch: string;
  compiler_or_runtime: string;
  compile_timestamp: string;
  imphash: string;
  overall_entropy: number;
  packed_suspect: boolean;
  risk_score: number;
  verdict: string;
  what_is_it: string;
  what_it_does: string[];
  ai_summary: string;
  ai_mode: string;
  created_at: string;
  header_meta: Record<string, unknown>;
  entropy_profile: ArtifactEntropyBin[];
  sections: ArtifactSectionInfo[];
  imports: ArtifactImportItem[];
  exports: ArtifactExportItem[];
  functions: ArtifactFunctionInfo[];
  inline_syscalls: Array<{ syscall_nr: number; name: string; count: number }>;
  decoded_layers: ArtifactDecodedLayer[];
  xor_recovered: Array<{ xor_key: string; offset?: string; recovered: string }>;
  embedded_carves: ArtifactEmbeddedCarve[];
  capabilities: ArtifactCapability[];
  embedded_ips: string[];
  embedded_urls: string[];
  embedded_domains: Array<{
    domain: string;
    entropy: number;
    dga_suspect: boolean;
    signals: string[];
  }>;
  ioc_details?: {
    urls?: Array<{ url: string; defanged: string; domain: string; category: string; risk_tier: string; reason: string; is_noise?: boolean }>;
    ips?: Array<{ value: string; defanged: string; category: string; risk_tier: string; reason: string; is_noise?: boolean }>;
    dropped_noise_urls?: number;
    dropped_noise_ips?: number;
  };
  domain_groups?: ArtifactDomainGroup[];
  signature_info?: {
    present?: boolean;
    signer_cn?: string;
    issuer_cn?: string;
    subject?: string;
    not_before?: string;
    not_after?: string;
    digest_algo?: string;
    digest_verified?: boolean;
    signature_verified?: boolean;
    status?: string;
    verified_note?: string;
  };
  known_good_lib?: {
    id: string;
    name: string;
    vendor: string;
    category: string;
    matched_tokens?: string[];
  } | null;
  risk_breakdown?: Array<{ signal: string; delta: number; category: string }>;
  duplicate_of_case_id?: string | null;
  dynamic_comparison?: ArtifactDynamicComparison;
  obf_string_report?: {
    encoded_count?: number;
    decoded_count?: number;
    method?: string;
    key_used?: string;
    alphabet_hint?: string;
    decoded_strings?: Array<{ encoded: string; decoded: string; method: string }>;
    encoded_samples?: string[];
  };
  network_blind_spot?: {
    active?: boolean;
    severity?: string;
    blind_spot_type?: string;
    protector?: string;
    residual_reasons?: string[];
    network_api_count?: number;
    sample_apis?: string[];
    encoded_strings_count?: number;
    decoded_strings_count?: number;
    reason?: string;
    recommendation?: string;
  };
  packer_report?: {
    detected?: boolean;
    protector?: string;
    kind?: string;
    confidence?: string;
    is_commercial_virtualizer?: boolean;
    is_static_blind_spot?: boolean;
    raw_text_wiped?: boolean;
    wiped_sections?: string[];
    dominant_section?: string;
    dominant_section_ratio?: number;
    dominant_entropy?: number;
    packer_sections?: string[];
    static_limit_reason?: string;
    recommended_workflow?: string[];
    masquerade_hint?: {
      filename: string;
      expected_vendor: string;
      mitre: string;
      reason: string;
    } | null;
  };
  vmp_analysis?: {
    analyzed?: boolean;
    arch?: string;
    is_64?: boolean;
    image_base?: string;
    ep_rva?: string;
    ep_va?: string;
    ep_section?: string;
    vmenter_target_va?: string;
    vmenter_confirmed?: boolean;
    vmenter_stub_count_est?: number;
    vmp_gen_hint?: string;
    anti_analysis_profile?: Array<{ id: string; label: string; mitre: string; matched_apis: string[]; note: string }>;
    shifted_directories?: Array<{ directory: string; rva: string; size: string; section: string }>;
    emulation_available?: { available?: boolean; mode?: string; reason?: string; setup_hint?: string };
    emulation_result?: {
      engine?: string;
      status?: string;
      mode?: string;
      detail?: string;
      setup_hint?: string;
      oep_va?: string;
      insns_executed?: number;
      elapsed_sec?: number;
      loaded_dlls?: string[];
      messages?: string[];
      resolved_apis?: Array<{ dll: string; api: string }>;
      api_trace?: Array<{ dll: string; api: string; insn?: number; arg?: string }>;
      recovered_strings?: string[];
      recovered_urls?: string[];
      recovered_ips?: string[];
      memory_regions_written?: Array<{ section: string; va: string; size: number; entropy_sample: number }>;
    };
    capture_kit_md?: string;
  };
  import_sinks?: Array<{ api: string; category: string; caller: string; call_site: string }>;
  kill_switch_report?: {
    detected?: boolean;
    count?: number;
    findings?: Array<{ kind: string; indicator: string; confidence: string; mitre: string; summary: string }>;
  };
  suspicious_paths: string[];
  top_strings: string[];
  vt_hash: Record<string, unknown>;
  radare2: Record<string, unknown>;
  unpack_attempts: ArtifactUnpackAttempt[];
  unpacked_children: ArtifactUnpackedChild[];
  resources: Array<{ name: string; offset: number; offset_hex: string; size: number; entropy: number; suspicious?: boolean }>;
  has_raw_blob: boolean;
  yara_draft: string;
  flow_graph: ForensicGraph;
}

export interface ArtifactSummary {
  case_id: string;
  filename: string;
  sha256: string;
  size_bytes: number;
  ecosystem: string;
  file_kind: string;
  risk_score: number;
  verdict: string;
  what_is_it: string;
  node_count: number;
  edge_count: number;
  created_at: string;
  duplicate_of_case_id?: string | null;
}
