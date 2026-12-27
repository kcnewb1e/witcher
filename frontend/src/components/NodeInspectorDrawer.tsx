import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  X,
  ShieldWarning,
  ShieldCheck,
  ArrowRight,
  Copy,
  Check,
  CheckCircle,
  Prohibit,
  HardDrives,
  Sparkle,
  PencilSimple,
  TerminalWindow,
  GlobeHemisphereWest,
  FileCode,
  UploadSimple,
  Link,
  Cpu,
} from "@phosphor-icons/react";
import {
  ArtifactAnalysisResult,
  CaseRelationsResult,
  ComplianceSummary,
  EvidenceRef,
  ForensicGraph,
  GraphNode,
  IPEnrichResult,
  NodeVerdict,
} from "../types";
import { apiFetch } from "../utils/api";
import { animateDrawerIn, animateStaggerIn } from "../utils/motion";

interface Props {
  node: GraphNode;
  graph: ForensicGraph;
  onClose: () => void;
  onJumpCompliance: () => void;
  onSelectNode?: (nodeId: string) => void;
  onVerdictUpdated?: (graph: ForensicGraph, compliance: ComplianceSummary) => void;
}

type Tab = "evidence" | "triage" | "lineage" | "remediation";

interface TTPEntry {
  title: string;
  summary: string;
  focus: string;
}

const TTP_INFO: Record<string, TTPEntry> = {
  "T1190": { title: "Exploit Public-Facing App", summary: "Memanfaatkan celah aplikasi web atau API publik untuk masuk.", focus: "Initial Access" },
  "T1059": { title: "Command & Scripting", summary: "Eksekusi perintah via interpreter sistem (shell, python, dll).", focus: "Execution" },
  "T1059.004": { title: "Unix Shell", summary: "Menjalankan command atau payload lewat /bin/sh atau bash.", focus: "Execution" },
  "T1059.006": { title: "Python Interpreter", summary: "Eksekusi skrip atau reverse shell memakai runtime Python.", focus: "Execution" },
  "T1105": { title: "Ingress Tool Transfer", summary: "Mengunduh binary atau skrip berbahaya dari server luar.", focus: "Transfer" },
  "T1505.003": { title: "Web Shell", summary: "Skrip backdoor (mis. PHP) ditanam di direktori web untuk RCE.", focus: "Persistence" },
  "T1082": { title: "System Info Discovery", summary: "Mengintip identitas OS, user, atau host internal pasca-masuk.", focus: "Discovery" },
  "T1548": { title: "Abuse Elevation Control", summary: "Menyalahgunakan mekanisme hak akses untuk naik ke root.", focus: "PrivEsc" },
  "T1548.001": { title: "Setuid / Setgid", summary: "Eskalasi UID 0 memakai binary SUID atau pkexec.", focus: "PrivEsc" },
  "T1068": { title: "Exploit for PrivEsc", summary: "Eksploitasi celah kernel atau service lokal demi akses root.", focus: "PrivEsc" },
  "T1021": { title: "Remote Services", summary: "Berpindah ke host lain lewat protokol remote administrasi.", focus: "Lateral" },
  "T1021.004": { title: "SSH Pivot", summary: "Melompat atau mencoba autentikasi SSH ke host internal lain.", focus: "Lateral" },
  "T1110": { title: "Brute Force", summary: "Percobaan login SSH berulang dengan berbagai kredensial.", focus: "Cred Access" },
  "T1136.001": { title: "Create Local Account", summary: "Membuat akun lokal baru (termasuk UID 0) untuk akses cadangan.", focus: "Persistence" },
  "T1098.004": { title: "SSH Authorized Keys", summary: "Menanam public key di authorized_keys agar bisa login tanpa password.", focus: "Persistence" },
  "T1543": { title: "Create/Modify Service", summary: "Mendaftarkan layanan sistem baru sebagai backdoor persisten.", focus: "Persistence" },
  "T1543.002": { title: "Systemd Service", summary: "Memasang unit .service agar payload otomatis aktif saat boot.", focus: "Persistence" },
  "T1053.003": { title: "Cron Job", summary: "Menjadwalkan eksekusi berkala lewat crontab atau /etc/cron.d.", focus: "Persistence" },
  "T1574.006": { title: "LD_PRELOAD Hijack", summary: "Loads a malicious shared library before normal process initialization.", focus: "Persistence" },
  "T1070": { title: "Indicator Removal", summary: "Deletes or tampers with logs and artifacts to evade detection.", focus: "Evasion" },
  "T1070.002": { title: "Clear System Logs", summary: "Mengosongkan /var/log/btmp, wtmp, atau auth.log.", focus: "Evasion" },
  "T1070.003": { title: "Clear Command History", summary: "Menghapus .bash_history atau memakai unset HISTFILE.", focus: "Evasion" },
  "T1070.004": { title: "File Deletion", summary: "Menghapus binary payload dari disk saat proses masih berjalan.", focus: "Evasion" },
  "T1070.006": { title: "Timestomp", summary: "Memalsukan mtime file (terlihat lewat selisih ctime > 24h).", focus: "Evasion" },
  "T1036": { title: "Masquerading", summary: "Menyamarkan argv[0]/comm proses agar mirip worker sah (mis. [kworker]).", focus: "Evasion" },
  "T1620": { title: "Reflective / Fileless", summary: "Eksekusi ELF langsung di memori (memfd: atau deleted binary).", focus: "Defense Evasion" },
  "T1055": { title: "Process Injection", summary: "Anonymous rwxp memory mapping detected in target process.", focus: "Defense Evasion" },
  "T1556": { title: "PAM / Auth Backdoor", summary: "Modifikasi /etc/pam.d untuk mencuri kredensial atau bypass auth.", focus: "Persistence" },
  "T1546.010": { title: "Event Trigger / Udev", summary: "Menjalankan payload saat event device atau library hook sistem.", focus: "Persistence" },
  "T1610": { title: "Deploy Container", summary: "Menjalankan container mencurigakan dengan konfigurasi berisiko.", focus: "Execution" },
  "T1611": { title: "Escape to Host", summary: "Container berhak akses tinggi yang berisiko menembus host.", focus: "PrivEsc" },
  "T1046": { title: "Network Service Scan", summary: "Pemindaian port atau host untuk memetakan target internal.", focus: "Discovery" },
  "T1548.003": { title: "Sudo & Sudo Caching", summary: "Memanfaatkan aturan sudo permisif untuk berpindah user atau menjadi root.", focus: "PrivEsc" },
  "T1027": { title: "Obfuscated Payload", summary: "Menyamarkan skrip persistence atau command lewat encoding.", focus: "Evasion" },
  "T1132.001": { title: "Base64 Encoding", summary: "Menyandikan payload atau data curian ke format Base64.", focus: "Exfil" },
  "T1560": { title: "Archive Collected Data", summary: "Collects and archives databases or files prior to exfiltration.", focus: "Collection" },
  "T1030": { title: "Data Transfer Limits", summary: "Memecah file hasil dump ke potongan kecil (chunk) agar lolos pantauan.", focus: "Exfil" },
  "T1041": { title: "Exfil Over C2 Channel", summary: "Mengirim potongan data curian ke server C2 attacker.", focus: "Exfil" },
  "T1048": { title: "Exfil Over Alt Protocol", summary: "Mengalirkan data keluar melalui HTTP POST, DNS, atau port kustom.", focus: "Exfil" },
  "T1090": { title: "Proxy / Forwarder Tunnel", summary: "Meneruskan trafik C2/exfiltrasi melalui local port forwarder (socat/SSH tunnel).", focus: "C2 Proxy" },
  "T1595.003": { title: "Wordlist / Plugin Fuzzing", summary: "Brute-force path, file sensitif, atau plugin WordPress memakai scanner.", focus: "Recon" },
  "T1059.001": { title: "PowerShell Script", summary: "Eksekusi skrip PowerShell atau payload ScriptBlock obfuscated.", focus: "Execution" },
  "T1078": { title: "Valid Accounts", summary: "Penggunaan kredensial akun sah (SSH atau Windows Logon 4624/4625).", focus: "Auth" },
  "A04:2021": { title: "Insecure Design", summary: "Alur kontrol keluar dan integritas endpoint tidak membatasi kebocoran data.", focus: "Design" },
  "AC-4": { title: "Information Flow Control", summary: "Membatasi aliran data keluar (egress) dari server sensitif ke internet.", focus: "Egress" },
  "A01:2021": { title: "Broken Access Control", summary: "Celah otorisasi yang membuka path, API, atau hak akses terlarang.", focus: "Access" },
  "A03:2021": { title: "Injection", summary: "Input tidak tervalidasi memicu eksekusi perintah OS atau query.", focus: "Input" },
  "A05:2021": { title: "Security Misconfiguration", summary: "Konfigurasi default atau permisif (mis. container root).", focus: "Config" },
  "A07:2021": { title: "Auth Failures", summary: "Kelemahan login, session, atau kunci akses yang dimanfaatkan.", focus: "Identity" },
  "A09:2021": { title: "Logging Failures", summary: "Minimnya proteksi audit log sehingga penghapusan jejak lolos.", focus: "Audit" },
  "SI-3": { title: "Malicious Code Protection", summary: "Deteksi dan blokir payload berbahaya serta webshell di workload.", focus: "Malware" },
  "SI-4": { title: "System Monitoring", summary: "Pemantauan trafik, proses, dan anomali eksekusi secara real-time.", focus: "Monitor" },
  "SI-7": { title: "Software & Integrity", summary: "Verifikasi hash dan keutuhan file sistem serta unit layanan.", focus: "Integrity" },
  "SC-7": { title: "Boundary Protection", summary: "Pembatasan lalu lintas masuk/keluar lewat firewall atau WAF.", focus: "Network" },
  "AC-2": { title: "Account Management", summary: "Kontrol pembuatan, audit, dan pencabutan akun sistem.", focus: "Identity" },
  "AC-6": { title: "Least Privilege", summary: "Membatasi hak minimum proses dan meniadakan SUID/sudo liar.", focus: "Privilege" },
  "IA-2": { title: "Identification & Auth", summary: "Verifikasi kuat akses remote antar server (MFA/key policy).", focus: "Identity" },
  "CM-7": { title: "Least Functionality", summary: "Menonaktifkan service, port, atau binary yang tidak diperlukan.", focus: "Hardening" },
  "AU-6": { title: "Audit Review", summary: "Analisis dan korelasi catatan audit untuk investigasi insiden.", focus: "Audit" },
  "AU-9": { title: "Protection of Audit Info", summary: "Mengunci log audit agar tidak dapat di-truncate oleh penyerang.", focus: "Audit" },
};

function explainTTP(code: string, framework: string): TTPEntry {
  const base = code.split(" ")[0];
  return (
    TTP_INFO[code] ||
    TTP_INFO[base] || {
      title: `${framework} ${code}`,
      summary: `Referensi teknik atau kontrol keamanan ${framework} (${code}).`,
      focus: framework,
    }
  );
}

function extractDecodedBase64(text: string): string[] {
  const results: string[] = [];
  const candidates = text.match(/[A-Za-z0-9+/]{16,}={0,2}/g) || [];
  for (const tok of candidates.slice(0, 3)) {
    try {
      const bin = atob(tok);
      if (bin.length >= 6 && /^[\x20-\x7e\r\n\t]+$/.test(bin)) {
        results.push(bin.trim().slice(0, 200));
      }
    } catch {
      // ignore invalid base64-like tokens
    }
  }
  return results;
}

function extractDefaultIndicator(node: GraphNode): string {
  const texts = [node.label, node.subtitle, ...(node.evidence || []).slice(0, 2).map((e) => e.snippet)].join(" ");
  const ipMatch = texts.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
  if (ipMatch) return ipMatch[1];
  const domMatch = texts.match(/\b([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.(?:com|net|org|io|top|xyz|tk|ru|cn|pw|cc|dev|app|id|info|biz|me|click|local|internal))\b/i);
  if (domMatch) return domMatch[1].toLowerCase();
  return node.label;
}

interface EvidenceGroup {
  key: string;
  source: string;
  sha256: string;
  items: Array<{ ref: EvidenceRef; originalIdx: number }>;
}

export const NodeInspectorDrawer: React.FC<Props> = ({
  node,
  graph,
  onClose,
  onJumpCompliance,
  onSelectNode,
  onVerdictUpdated,
}) => {
  const [tab, setTab] = useState<Tab>("evidence");
  const [expandedSnippets, setExpandedSnippets] = useState<Record<number, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [noteInput, setNoteInput] = useState<string>(node.triage_note || "");
  const [savingVerdict, setSavingVerdict] = useState(false);
  const [explainingNode, setExplainingNode] = useState(false);
  const [explainData, setExplainData] = useState<{
    decoded_layers: Array<{ layer: string; output: string }>;
    plain_summary: string;
    behavior_steps: string[];
    hardening_cmd: string;
    next_pivots: string[];
    mode: string;
  } | null>(null);
  const [hoveredTtp, setHoveredTtp] = useState<{
    framework: string;
    code: string;
    dotColor: string;
    left: number;
    top: number;
  } | null>(null);
  const [intelTarget, setIntelTarget] = useState<string>(() => extractDefaultIndicator(node));
  const [ipIntel, setIpIntel] = useState<IPEnrichResult | null>(null);
  const [intelError, setIntelError] = useState("");
  const [loadingIpIntel, setLoadingIpIntel] = useState(false);
  const [dnsLoading, setDnsLoading] = useState(false);
  const [caseRelations, setCaseRelations] = useState<CaseRelationsResult | null>(null);
  const [artifactResult, setArtifactResult] = useState<ArtifactAnalysisResult | null>(null);
  const [analyzingArtifact, setAnalyzingArtifact] = useState(false);
  const [artifactError, setArtifactError] = useState("");
  const [useVtHash, setUseVtHash] = useState(false);
  const [pasteMode, setPasteMode] = useState(false);
  const [codeFilename, setCodeFilename] = useState("payload.php");
  const [codeSnippet, setCodeSnippet] = useState("");
  const artifactInputRef = useRef<HTMLInputElement | null>(null);
  const asideRef = useRef<HTMLElement | null>(null);
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const crosswalkRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => animateDrawerIn(asideRef.current), []);

  useEffect(() => {
    setExpandedSnippets({});
    setHoveredTtp(null);
    setExplainData(null);
    setIntelTarget(extractDefaultIndicator(node));
    setIpIntel(null);
    setIntelError("");
    setCaseRelations(null);
    setArtifactResult(null);
    setArtifactError("");
    setNoteInput(node.triage_note || "");
  }, [node.id, node.triage_note]);

  async function handleRunIpIntel(includeDns = false, overrideTarget?: string) {
    const query = (overrideTarget ?? intelTarget ?? node.label ?? "").trim();
    if (!query) {
      setIntelError("Enter an IP address or DNS hostname.");
      return;
    }
    if (overrideTarget) setIntelTarget(overrideTarget);
    setIntelError("");
    if (includeDns) setDnsLoading(true);
    else setLoadingIpIntel(true);
    try {
      const [enrichRes, relRes] = await Promise.all([
        apiFetch(`/api/cases/${encodeURIComponent(graph.case_id)}/enrich/ip`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ indicator: query, include_dns: includeDns }),
        }),
        apiFetch(`/api/cases/${encodeURIComponent(graph.case_id)}/relations`),
      ]);
      const data = await enrichRes.json();
      if (!enrichRes.ok) {
        throw new Error(data?.detail || `HTTP ${enrichRes.status}`);
      }
      setIpIntel(data as IPEnrichResult);
      if (relRes.ok) {
        setCaseRelations((await relRes.json()) as CaseRelationsResult);
      }
    } catch (err: unknown) {
      setIntelError(err instanceof Error ? err.message : "Failed to evaluate indicator");
    } finally {
      setLoadingIpIntel(false);
      setDnsLoading(false);
    }
  }

  async function handleUploadArtifact(file: File | undefined) {
    if (!file) return;
    setArtifactError("");
    setAnalyzingArtifact(true);
    try {
      const fd = new FormData();
      fd.append("file", file);
      fd.append("use_external_hash", useVtHash ? "true" : "false");
      const res = await apiFetch(
        `/api/cases/${encodeURIComponent(graph.case_id)}/artifacts/analyze`,
        { method: "POST", body: fd }
      );
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }
      setArtifactResult(data as ArtifactAnalysisResult);
    } catch (err: unknown) {
      setArtifactError(err instanceof Error ? err.message : "Artifact dissection failed");
    } finally {
      setAnalyzingArtifact(false);
      if (artifactInputRef.current) artifactInputRef.current.value = "";
    }
  }

  function handlePullNodeEvidence() {
    const rawSnip = (node.evidence || []).map((e) => e.snippet).filter(Boolean).join("\n").trim();
    const fallback = rawSnip || `${node.label}\n${node.subtitle || ""}`.trim();
    const lower = `${node.label} ${fallback}`.toLowerCase();
    if (lower.includes(".php") || lower.includes("<?php")) setCodeFilename("payload.php");
    else if (lower.includes(".js") || lower.includes("node ")) setCodeFilename("backdoor.js");
    else if (lower.includes(".py") || lower.includes("python")) setCodeFilename("implant.py");
    else if (lower.includes(".ps1") || lower.includes("-enc")) setCodeFilename("stager.ps1");
    else setCodeFilename("dropper.sh");
    setCodeSnippet(fallback);
    setPasteMode(true);
    setArtifactError("");
  }

  async function handleAnalyzeCodeSnippet() {
    if (!codeSnippet.trim()) {
      setArtifactError("Paste suspicious PHP, JS, Python, Go, or shell code first.");
      return;
    }
    setArtifactError("");
    setAnalyzingArtifact(true);
    try {
      const fd = new FormData();
      fd.append("code_snippet", codeSnippet);
      fd.append("filename", codeFilename.trim() || "payload.php");
      fd.append("use_external_hash", useVtHash ? "true" : "false");
      const res = await apiFetch(
        `/api/cases/${encodeURIComponent(graph.case_id)}/artifacts/analyze`,
        { method: "POST", body: fd }
      );
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }
      setArtifactResult(data as ArtifactAnalysisResult);
    } catch (err: unknown) {
      setArtifactError(err instanceof Error ? err.message : "Snippet dissection failed");
    } finally {
      setAnalyzingArtifact(false);
    }
  }

  async function handleExplainNode() {
    setExplainingNode(true);
    try {
      const res = await apiFetch(
        `/api/cases/${encodeURIComponent(graph.case_id)}/nodes/${encodeURIComponent(node.id)}/explain`,
        { method: "POST" }
      );
      if (res.ok) {
        setExplainData(await res.json());
      }
    } finally {
      setExplainingNode(false);
    }
  }

  useEffect(() => {
    setHoveredTtp(null);
  }, [tab]);

  useEffect(() => {
    return animateStaggerIn(bodyRef.current, ".witcher-insp-item", {
      maxItems: 10,
      duration: 185,
      stepMs: 28,
      x: 10,
      y: 0,
    });
  }, [node.id, tab]);

  const nodeMap = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph.nodes]);
  const incoming = graph.edges.filter((e) => e.target === node.id);
  const outgoing = graph.edges.filter((e) => e.source === node.id);

  const evidenceGroups = useMemo(() => {
    const groups: EvidenceGroup[] = [];
    const byKey = new Map<string, EvidenceGroup>();
    node.evidence.forEach((ref, originalIdx) => {
      const k = `${ref.source}::${ref.sha256 || ""}`;
      let g = byKey.get(k);
      if (!g) {
        g = { key: k, source: ref.source, sha256: ref.sha256 || "", items: [] };
        byKey.set(k, g);
        groups.push(g);
      }
      g.items.push({ ref, originalIdx });
    });
    return groups;
  }, [node.evidence]);

  function handleCopy(text: string, key: string) {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1600);
  }

  async function submitVerdict(nextVerdict: NodeVerdict) {
    setSavingVerdict(true);
    try {
      const encodedNode = node.id.split("/").map(encodeURIComponent).join("/");
      const res = await apiFetch(
        `/api/cases/${encodeURIComponent(graph.case_id)}/nodes/${encodedNode}/verdict`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            verdict: nextVerdict,
            analyst_note: noteInput,
          }),
        }
      );
      if (!res.ok) return;
      const data = await res.json();
      onVerdictUpdated?.(data.graph as ForensicGraph, data.compliance as ComplianceSummary);
    } finally {
      setSavingVerdict(false);
    }
  }

  const currentVerdict: NodeVerdict = node.triage_status || "unreviewed";
  const remediationText = node.remediation || "Isolate affected asset and verify binary integrity.";

  return (
    <aside
      ref={asideRef}
      className="w-[410px] shrink-0 bg-[#0E131D] border-l border-white/[0.06] flex flex-col h-full text-slate-200"
    >
      {/* Header & Linear Metadata Grid */}
      <div className="px-5 pt-4 pb-3.5 space-y-3.5">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="w-7 h-7 rounded-lg bg-orange-500/12 flex items-center justify-center shrink-0">
              <ShieldWarning weight="duotone" className="w-4 h-4 text-orange-400" />
            </span>
            <span className="text-[15px] font-semibold tracking-tight text-slate-100 truncate" title={node.label}>
              {node.label}
            </span>
            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-emerald-500/12 text-[11px] font-medium text-emerald-300 shrink-0">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
              {Math.round(node.relevance * 100)}%
            </span>
            {currentVerdict !== "unreviewed" && (
              <span
                className={`px-2 py-0.5 rounded-full text-[10px] font-medium uppercase shrink-0 ${
                  currentVerdict === "contained"
                    ? "bg-emerald-500/15 text-emerald-300"
                    : currentVerdict === "benign_fp"
                    ? "bg-slate-500/20 text-slate-300"
                    : "bg-red-500/15 text-red-200"
                }`}
              >
                {currentVerdict === "benign_fp" ? "FP" : currentVerdict}
              </span>
            )}
          </div>
          <button
            onClick={onClose}
            className="w-7 h-7 rounded-full bg-white/[0.04] hover:bg-white/[0.09] flex items-center justify-center text-slate-400 hover:text-slate-100 shrink-0 transition"
            title="Close Inspector"
          >
            <X weight="bold" className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-3 text-[12px]">
          <div className="min-w-0">
            <div className="text-[11px] text-slate-500 mb-0.5">Host</div>
            <div className="flex items-center gap-1.5 text-slate-200 font-medium truncate" title={node.host}>
              <HardDrives weight="duotone" className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <span className="truncate">{node.host}</span>
            </div>
          </div>
          <div className="min-w-0">
            <div className="text-[11px] text-slate-500 mb-0.5">Stage</div>
            <div className="flex items-center gap-1.5 text-slate-200 font-medium truncate" title={node.stage}>
              <span className="w-1.5 h-1.5 rounded-full bg-orange-400 shrink-0" />
              <span className="truncate">{node.stage}</span>
            </div>
          </div>
        </div>
      </div>

      {/* Segmented Pill Tabs */}
      <div className="px-5 pb-3">
        <div className="grid grid-cols-4 gap-1 p-1 rounded-lg bg-[#080B12] text-[11.5px] font-medium">
          {(
            [
              ["evidence", "Evidence", "Framework crosswalk, SHA-256 snippets & rationale"],
              ["triage", "Intel / RE", "IP rating, on-demand DNS, cross-case links & binary dissection"],
              ["lineage", "Lineage", "Clickable inbound & outbound attack graph hops"],
              ["remediation", "Contain", "Safe containment guidance & copyable commands"],
            ] as const
          ).map(([key, label, tip]) => (
            <button
              key={key}
              onClick={() => setTab(key)}
              title={tip}
              className={`py-1.5 px-1.5 rounded-md transition truncate ${
                tab === key
                  ? "bg-[#1B2336] text-slate-100 shadow-sm"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* Scrollable Tonal Body */}
      <div ref={bodyRef} className="flex-1 overflow-y-auto px-5 py-2 space-y-5 text-[13px]">
        {tab === "evidence" && (
          <>
            <div ref={crosswalkRef} className="witcher-insp-item relative z-30">
              <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-slate-500 mb-2">
                Crosswalk
              </div>
              <div className="flex flex-wrap gap-1.5 text-[11px]">
                {[
                  ...node.ttp.mitre.map((code) => ({ framework: "MITRE", code, dotColor: "bg-orange-400" })),
                  ...node.ttp.owasp.map((code) => ({ framework: "OWASP", code, dotColor: "bg-sky-400" })),
                  ...node.ttp.nist.map((code) => ({ framework: "NIST", code, dotColor: "bg-purple-400" })),
                ].map(({ framework, code, dotColor }) => {
                  const isActive = hoveredTtp?.framework === framework && hoveredTtp?.code === code;
                  const showTooltip = (el: HTMLElement) => {
                    const wrap = crosswalkRef.current;
                    if (!wrap) return;
                    const wrapRect = wrap.getBoundingClientRect();
                    const btnRect = el.getBoundingClientRect();
                    const tipW = 264;
                    const left = Math.max(0, Math.min(wrapRect.width - tipW, btnRect.left - wrapRect.left));
                    const top = btnRect.bottom - wrapRect.top + 8;
                    setHoveredTtp({ framework, code, dotColor, left, top });
                  };
                  return (
                    <button
                      key={`${framework}-${code}`}
                      type="button"
                      onMouseEnter={(e) => showTooltip(e.currentTarget)}
                      onMouseLeave={() => setHoveredTtp(null)}
                      onFocus={(e) => showTooltip(e.currentTarget)}
                      onBlur={() => setHoveredTtp(null)}
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full font-mono-tech cursor-help transition ${
                        isActive
                          ? "bg-white/[0.12] text-white ring-1 ring-white/20"
                          : "bg-white/[0.045] hover:bg-white/[0.09] text-slate-200"
                      }`}
                    >
                      <span className={`w-1.5 h-1.5 rounded-full ${dotColor} shrink-0`} />
                      <span>
                        {framework} {code}
                      </span>
                    </button>
                  );
                })}
                {node.ttp.mitre.length === 0 && node.ttp.owasp.length === 0 && node.ttp.nist.length === 0 && (
                  <span className="text-slate-500 text-xs">No framework tags mapped.</span>
                )}
              </div>

              {hoveredTtp && (() => {
                const info = explainTTP(hoveredTtp.code, hoveredTtp.framework);
                return (
                  <div
                    className="pointer-events-none absolute z-40 w-[264px] rounded-xl bg-[#161D2B]/98 backdrop-blur-md border border-white/[0.12] p-3 shadow-2xl space-y-1.5"
                    style={{ left: hoveredTtp.left, top: hoveredTtp.top }}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 font-mono-tech text-[10px] text-slate-300">
                        <span className={`w-1.5 h-1.5 rounded-full ${hoveredTtp.dotColor}`} />
                        <span>
                          {hoveredTtp.framework} {hoveredTtp.code}
                        </span>
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-white/[0.06] font-mono-tech text-[9.5px] text-slate-400 shrink-0">
                        {info.focus}
                      </span>
                    </div>
                    <div className="text-xs font-semibold text-slate-100">{info.title}</div>
                    <div className="text-[11px] text-slate-300 leading-snug">{info.summary}</div>
                  </div>
                );
              })()}
            </div>

            <div className="witcher-insp-item">
              <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-slate-500 mb-2">
                Grounded Evidence
              </div>
              <div className="space-y-3">
                {evidenceGroups.length === 0 ? (
                  <div className="rounded-xl bg-[#080B12] p-3.5 text-slate-500 text-xs">
                    No raw snippet attached.
                  </div>
                ) : (
                  evidenceGroups.map((group) => {
                    const combinedSnippet = group.items.map((x) => x.ref.raw_line || x.ref.snippet).join("\n");
                    const copyId = `grp-${group.key}`;
                    return (
                      <div key={group.key} className="rounded-xl bg-[#080B12] overflow-hidden">
                        <div className="px-3.5 py-2.5 bg-white/[0.025] flex items-center justify-between gap-2 font-mono-tech text-[11px]">
                          <span className="text-slate-300 truncate" title={group.source}>
                            {group.source}
                          </span>
                          <div className="flex items-center gap-2 shrink-0 text-slate-500">
                            {group.sha256 && (
                              <span title={group.sha256}>sha256:{group.sha256.slice(0, 8)}</span>
                            )}
                            <button
                              onClick={() => handleCopy(combinedSnippet, copyId)}
                              title="Copy evidence lines"
                              className="p-1 rounded hover:bg-white/[0.06] text-slate-400 hover:text-sky-300 transition"
                            >
                              {copiedKey === copyId ? (
                                <Check weight="bold" className="w-3.5 h-3.5 text-emerald-400" />
                              ) : (
                                <Copy weight="duotone" className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        </div>
                        <div className="px-3.5 py-3 space-y-1.5 font-mono-tech text-[11.5px] leading-relaxed">
                          {group.items.map(({ ref, originalIdx }) => {
                            const displayTxt = ref.raw_line || ref.snippet;
                            const isLong = displayTxt.length > 180;
                            const expanded = Boolean(expandedSnippets[originalIdx]);
                            const shown = isLong && !expanded ? `${displayTxt.slice(0, 180)}...` : displayTxt;
                            return (
                              <div key={originalIdx} className="flex items-start gap-2.5">
                                <span className="w-6 shrink-0 text-right text-slate-600 select-none">
                                  {ref.line_start ?? originalIdx + 1}
                                </span>
                                <div className="min-w-0 flex-1">
                                  <div className="text-amber-200/90 break-all">{shown}</div>
                                  {extractDecodedBase64(displayTxt).map((decoded, dIdx) => (
                                    <div
                                      key={dIdx}
                                      className="mt-1.5 px-2.5 py-1.5 rounded-md bg-rose-500/10 border border-rose-500/25 text-rose-200 text-[10.5px] break-all"
                                    >
                                      <span className="uppercase tracking-wider text-[9px] font-semibold text-rose-300 mr-2">
                                        Base64 Decoded
                                      </span>
                                      {decoded}
                                    </div>
                                  ))}
                                  {isLong && (
                                    <button
                                      onClick={() =>
                                        setExpandedSnippets((prev) => ({
                                          ...prev,
                                          [originalIdx]: !expanded,
                                        }))
                                      }
                                      className="mt-1 text-[10px] text-sky-400 hover:underline"
                                    >
                                      {expanded ? "Collapse" : `Show full (${displayTxt.length} chars)`}
                                    </button>
                                  )}
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            <div className="witcher-insp-item">
              <div className="rounded-xl bg-[#151C2B] p-4 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                    <Sparkle weight="duotone" className="w-3.5 h-3.5 text-sky-400" />
                    <span>AI Rationale</span>
                  </span>
                  <div className="flex items-center gap-1.5">
                    <span className="px-2 py-0.5 rounded-full bg-white/[0.06] font-mono-tech text-[10px] text-slate-400">
                      {explainData?.mode || node.scored_by || graph.ai_engine || "heuristic"}
                    </span>
                    <button
                      type="button"
                      disabled={explainingNode}
                      onClick={handleExplainNode}
                      className="px-2 py-0.5 rounded-full bg-violet-500/20 hover:bg-violet-500/30 border border-violet-400/40 font-mono-tech text-[10px] text-violet-200 transition cursor-pointer disabled:opacity-50"
                    >
                      {explainingNode ? "Analyzing..." : explainData ? "Refresh" : "Deep Decode & Pivots"}
                    </button>
                  </div>
                </div>
                <p className="text-[13px] text-slate-300 leading-relaxed">
                  {explainData?.plain_summary || node.ai_rationale}
                </p>
                {explainData && (
                  <div className="pt-2 border-t border-white/[0.08] space-y-2 text-[11px]">
                    {explainData.decoded_layers.length > 0 && (
                      <div className="space-y-1">
                        <div className="font-mono-tech text-[10px] uppercase text-emerald-300">
                          Multi-Layer Decoded Payloads
                        </div>
                        {explainData.decoded_layers.map((dl, idx) => (
                          <div key={idx} className="p-2 rounded-lg bg-[#0A0E17] border border-emerald-500/25 font-mono-tech text-[10.5px] text-emerald-200 break-all">
                            <span className="text-emerald-400 font-semibold">{dl.layer}: </span>
                            {dl.output}
                          </div>
                        ))}
                      </div>
                    )}
                    {explainData.behavior_steps.length > 0 && (
                      <div className="space-y-1">
                        <div className="font-mono-tech text-[10px] uppercase text-sky-300">Execution Breakdown</div>
                        {explainData.behavior_steps.map((st, idx) => (
                          <div key={idx} className="text-slate-300 leading-snug">
                            {idx + 1}. {st}
                          </div>
                        ))}
                      </div>
                    )}
                    {explainData.next_pivots.length > 0 && (
                      <div className="space-y-1">
                        <div className="font-mono-tech text-[10px] uppercase text-amber-300">Next Forensic Pivots</div>
                        {explainData.next_pivots.slice(0, 2).map((pv, idx) => (
                          <div key={idx} className="text-slate-400 leading-snug">
                            - {pv}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          </>
        )}

        {tab === "triage" && (
          <div className="space-y-4">
            {/* IP & DNS Threat Intel */}
            <div className="witcher-insp-item rounded-xl bg-[#151C2B] p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-100 whitespace-nowrap">
                  <GlobeHemisphereWest weight="duotone" className="w-4 h-4 text-sky-400 shrink-0" />
                  <span>IP &amp; DNS Intel</span>
                </span>
                <span className="px-2 py-0.5 rounded-full bg-white/[0.05] font-mono-tech text-[9.5px] text-slate-400 whitespace-nowrap">
                  Zero-Leak On-Click
                </span>
              </div>

              {/* Unified Input + Non-Wrapping Action Row */}
              <div className="flex items-center gap-1.5">
                <input
                  type="text"
                  value={intelTarget}
                  onChange={(e) => setIntelTarget(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") handleRunIpIntel(false);
                  }}
                  placeholder="IP or domain (e.g. 203.0.113.88)"
                  className="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg bg-[#0A0E17] border border-white/[0.08] focus:border-sky-500 font-mono-tech text-[11px] text-slate-200 focus:outline-none"
                />
                <button
                  type="button"
                  disabled={loadingIpIntel}
                  onClick={() => handleRunIpIntel(false)}
                  className="px-2.5 py-1.5 rounded-lg bg-sky-600/25 hover:bg-sky-600/40 border border-sky-500/45 font-mono-tech text-[10.5px] font-medium text-sky-200 whitespace-nowrap shrink-0 disabled:opacity-50"
                >
                  {loadingIpIntel ? "..." : ipIntel ? "Re-Rate" : "Rate"}
                </button>
                <button
                  type="button"
                  disabled={dnsLoading}
                  onClick={() => handleRunIpIntel(true)}
                  title="On-demand PTR / A / AAAA lookup (2.5s timeout)"
                  className="px-2.5 py-1.5 rounded-lg bg-[#0A0E17] hover:bg-white/[0.06] border border-white/[0.12] font-mono-tech text-[10.5px] text-slate-200 whitespace-nowrap shrink-0 disabled:opacity-50"
                >
                  {dnsLoading ? "..." : "DNS"}
                </button>
              </div>

              {intelError && (
                <div className="rounded-lg bg-red-950/40 border border-red-700/60 p-2 font-mono-tech text-[10.5px] text-red-200">
                  {intelError}
                </div>
              )}

              {!ipIntel ? (
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Rate behavioral C2/DGA risk &amp; check cross-case campaign links offline, or click <span className="text-slate-200 font-mono-tech">DNS</span> for bounded resolution.
                </p>
              ) : (
                <div className="space-y-2.5 text-[11px]">
                  <div className="rounded-lg bg-[#0A0E17] px-3 py-2.5 flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <div className="font-mono-tech text-[11px] text-slate-400 truncate">
                        {ipIntel.ip || intelTarget}
                      </div>
                      <div className="text-xs font-semibold text-slate-100 truncate">
                        {ipIntel.verdict || "Evaluated"}
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <div
                        className={`font-mono-tech text-sm font-bold leading-tight ${
                          (ipIntel.combined_score ?? 0) >= 75
                            ? "text-rose-400"
                            : (ipIntel.combined_score ?? 0) >= 50
                            ? "text-amber-300"
                            : "text-emerald-300"
                        }`}
                      >
                        {ipIntel.combined_score ?? 0}/100
                      </div>
                      <div className="font-mono-tech text-[9.5px] text-slate-500 whitespace-nowrap">
                        Behav {ipIntel.behavioral_score ?? 0}
                        {typeof ipIntel.external_intel?.abuse_confidence === "number"
                          ? ` | Abuse ${ipIntel.external_intel.abuse_confidence}%`
                          : ""}
                      </div>
                    </div>
                  </div>

                  {(ipIntel.tags ?? []).length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {(ipIntel.tags ?? []).slice(0, 4).map((tg, i) => (
                        <span
                          key={i}
                          className="px-2 py-0.5 rounded-full bg-white/[0.06] font-mono-tech text-[10px] text-slate-300"
                        >
                          {tg}
                        </span>
                      ))}
                    </div>
                  )}

                  {ipIntel.dns && (
                    <div className="rounded-lg bg-[#0A0E17] p-2.5 font-mono-tech text-[10.5px] space-y-1">
                      <div className="flex items-center justify-between gap-2 text-slate-400">
                        <span className="truncate">
                          {ipIntel.dns.type}:{" "}
                          <span className="text-slate-200">
                            {(ipIntel.dns.records ?? []).length > 0 ? ipIntel.dns.records.join(", ") : ipIntel.dns.note}
                          </span>
                        </span>
                        {ipIntel.dns.domain_analysis && (
                          <span
                            className={`px-1.5 py-0.5 rounded text-[9.5px] whitespace-nowrap shrink-0 ${
                              ipIntel.dns.domain_analysis.dga_suspect
                                ? "bg-rose-500/20 text-rose-300"
                                : "bg-white/[0.05] text-slate-400"
                            }`}
                          >
                            Ent {ipIntel.dns.domain_analysis.entropy}
                            {ipIntel.dns.domain_analysis.dga_suspect ? " (DGA)" : ""}
                          </span>
                        )}
                      </div>
                      {ipIntel.external_intel?.isp && (
                        <div className="text-[10px] text-slate-400 truncate">
                          ASN/ISP: {ipIntel.external_intel.isp} ({ipIntel.external_intel.country || "?"})
                          {typeof ipIntel.external_intel?.vt_malicious === "number"
                            ? ` | VT: ${ipIntel.external_intel.vt_malicious}`
                            : ""}
                        </div>
                      )}
                      {ipIntel.rationale && (
                        <div className="text-[10px] text-slate-500 leading-snug font-sans">
                          {ipIntel.rationale}
                        </div>
                      )}
                    </div>
                  )}

                  {caseRelations && (caseRelations.cross_case_ips.length > 0 || caseRelations.subnet_clusters.length > 0) && (
                    <div className="rounded-lg bg-amber-950/20 border border-amber-700/35 p-2.5 space-y-1">
                      <div className="flex items-center gap-1.5 text-[10.5px] font-semibold text-amber-300">
                        <Link weight="duotone" className="w-3.5 h-3.5 shrink-0" />
                        <span>Campaign &amp; Subnet Pivots</span>
                      </div>
                      {caseRelations.cross_case_ips.map((hit) => (
                        <div key={hit.ip} className="font-mono-tech text-[10px] text-amber-200/95">
                          {hit.ip} matched in {hit.related_cases.map((r) => `${r.case_id} (${r.stage})`).join(", ")}
                        </div>
                      ))}
                      {caseRelations.subnet_clusters.length > 0 && (
                        <div className="font-mono-tech text-[10px] text-slate-400">
                          Active /24: {caseRelations.subnet_clusters.map((s) => `${s.subnet} (${s.members.map((m) => m.ip).join(", ")})`).join(" | ")}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Malware & Script Static RE Dissector */}
            <div className="witcher-insp-item rounded-xl bg-[#151C2B] p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-100 whitespace-nowrap">
                  <FileCode weight="duotone" className="w-4 h-4 text-rose-400 shrink-0" />
                  <span>Malware &amp; Script RE</span>
                </span>
                <label className="inline-flex items-center gap-1.5 cursor-pointer text-[10px] font-mono-tech text-slate-400 whitespace-nowrap shrink-0">
                  <input
                    type="checkbox"
                    checked={useVtHash}
                    onChange={(e) => setUseVtHash(e.target.checked)}
                    className="accent-rose-500"
                  />
                  <span>VT SHA256</span>
                </label>
              </div>

              {/* Clean Segmented Input Mode Toolbar */}
              <div className="grid grid-cols-3 gap-1.5">
                <button
                  type="button"
                  disabled={analyzingArtifact}
                  onClick={() => artifactInputRef.current?.click()}
                  className="inline-flex items-center justify-center gap-1.5 py-1.5 px-2 rounded-lg bg-rose-600/20 hover:bg-rose-600/35 border border-rose-500/40 font-mono-tech text-[10.5px] text-rose-200 whitespace-nowrap disabled:opacity-50"
                >
                  <UploadSimple weight="duotone" className="w-3.5 h-3.5 shrink-0" />
                  <span>{analyzingArtifact && !pasteMode ? "..." : "Upload File"}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPasteMode((v) => !v)}
                  className={`py-1.5 px-2 rounded-lg border font-mono-tech text-[10.5px] whitespace-nowrap transition ${
                    pasteMode
                      ? "bg-violet-600/25 border-violet-400/50 text-violet-200"
                      : "bg-[#0A0E17] border-white/[0.1] text-slate-300 hover:bg-white/[0.06]"
                  }`}
                >
                  {pasteMode ? "Hide Editor" : "Paste Code"}
                </button>
                <button
                  type="button"
                  onClick={handlePullNodeEvidence}
                  title="Load this node's evidence snippet into the script dissector"
                  className="py-1.5 px-2 rounded-lg bg-[#0A0E17] hover:bg-white/[0.06] border border-white/[0.1] font-mono-tech text-[10.5px] text-sky-300 whitespace-nowrap"
                >
                  From Node
                </button>
                <input
                  ref={artifactInputRef}
                  type="file"
                  className="hidden"
                  onChange={(e) => handleUploadArtifact(e.target.files?.[0])}
                />
              </div>

              {pasteMode && (
                <div className="rounded-lg bg-[#0A0E17] border border-white/[0.08] p-2.5 space-y-2">
                  <div className="flex items-center gap-2">
                    <select
                      value={codeFilename}
                      onChange={(e) => setCodeFilename(e.target.value)}
                      className="flex-1 min-w-0 px-2 py-1 rounded bg-[#151C2B] border border-white/[0.1] font-mono-tech text-[10.5px] text-slate-200"
                    >
                      <option value="payload.php">PHP (.php)</option>
                      <option value="backdoor.js">JavaScript / Node (.js)</option>
                      <option value="implant.py">Python (.py)</option>
                      <option value="agent.go">Golang (.go)</option>
                      <option value="stager.ps1">PowerShell (.ps1)</option>
                      <option value="dropper.sh">Shell (.sh)</option>
                    </select>
                    <button
                      type="button"
                      disabled={analyzingArtifact}
                      onClick={handleAnalyzeCodeSnippet}
                      className="px-3 py-1 rounded bg-violet-600 hover:bg-violet-500 font-mono-tech text-[10.5px] font-medium text-white whitespace-nowrap shrink-0 disabled:opacity-50"
                    >
                      {analyzingArtifact ? "Running..." : "Dissect"}
                    </button>
                  </div>
                  <textarea
                    rows={4}
                    value={codeSnippet}
                    onChange={(e) => setCodeSnippet(e.target.value)}
                    placeholder="Paste suspicious PHP, JS, Python, Go, or shell payload..."
                    className="w-full p-2 rounded bg-[#070A10] border border-white/[0.08] font-mono-tech text-[10.5px] text-amber-200/90 focus:outline-none focus:border-violet-400"
                  />
                </div>
              )}

              {!artifactResult && !pasteMode && (
                <p className="text-[11px] text-slate-400 leading-relaxed">
                  Non-executing static parser for ELF, PE, Go binaries &amp; PHP, JS, Python, PS1, Shell payloads.
                </p>
              )}

              {artifactError && (
                <div className="rounded-lg bg-red-950/40 border border-red-700/60 p-2.5 font-mono-tech text-[10.5px] text-red-200">
                  {artifactError}
                </div>
              )}

              {artifactResult && (
                <div className="space-y-2.5 text-[11px]">
                  {/* Concise Result KPI Card */}
                  <div className="rounded-lg bg-[#0A0E17] p-3 flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono-tech font-semibold text-slate-100 truncate">
                          {artifactResult.filename}
                        </span>
                        <button
                          type="button"
                          onClick={() => handleCopy(artifactResult.sha256, "art-sha")}
                          title={`Copy SHA-256: ${artifactResult.sha256}`}
                          className="px-1.5 py-0.5 rounded bg-white/[0.05] hover:bg-white/[0.1] font-mono-tech text-[9.5px] text-slate-400 shrink-0"
                        >
                          {copiedKey === "art-sha" ? "Copied SHA" : `${artifactResult.sha256.slice(0, 8)}`}
                        </button>
                      </div>
                      <div className="font-mono-tech text-[10px] text-slate-400 truncate">
                        {artifactResult.file_kind} | Ent {artifactResult.overall_entropy}
                        {artifactResult.packed_suspect ? " | PACKED" : ""}
                      </div>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded-full font-mono-tech text-[10.5px] font-semibold shrink-0 whitespace-nowrap ${
                        artifactResult.risk_score >= 75
                          ? "bg-rose-500/20 text-rose-300"
                          : artifactResult.risk_score >= 45
                          ? "bg-amber-500/20 text-amber-300"
                          : "bg-emerald-500/20 text-emerald-300"
                      }`}
                    >
                      {artifactResult.risk_score}/100
                    </span>
                  </div>

                  {/* Extracted Network IOCs FIRST (DFIR Priority + 1-click IP Pivot) */}
                  {(artifactResult.embedded_ips.length > 0 || artifactResult.embedded_urls.length > 0 || (artifactResult.embedded_domains ?? []).length > 0) && (
                    <div className="rounded-lg bg-[#0A0E17] border border-amber-500/30 p-2.5 space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono-tech text-[10px] uppercase text-amber-300">
                          Extracted Network IOCs
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            handleCopy(
                              [...artifactResult.embedded_ips, ...artifactResult.embedded_urls].join("\n"),
                              "art-iocs"
                            )
                          }
                          className="font-mono-tech text-[9.5px] text-slate-400 hover:text-sky-300"
                        >
                          {copiedKey === "art-iocs" ? "Copied" : "Copy IOCs"}
                        </button>
                      </div>
                      {artifactResult.embedded_ips.map((eip) => (
                        <div key={eip} className="flex items-center justify-between gap-2 font-mono-tech text-[10.5px] text-amber-200">
                          <span className="truncate">{eip}</span>
                          <button
                            type="button"
                            onClick={() => handleRunIpIntel(false, eip)}
                            className="px-1.5 py-0.5 rounded bg-sky-500/15 hover:bg-sky-500/30 text-sky-300 text-[9.5px] shrink-0"
                          >
                            Rate IP
                          </button>
                        </div>
                      ))}
                      {artifactResult.embedded_urls.map((u, idx) => (
                        <div key={idx} className="font-mono-tech text-[10px] text-slate-300 break-all">
                          {u}
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Deobfuscated Script Layers with Copy */}
                  {artifactResult.script_decoded.length > 0 && (
                    <div className="rounded-lg bg-[#0A0E17] border border-emerald-500/30 p-2.5 space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono-tech text-[10px] uppercase text-emerald-300">
                          Deobfuscated Layers ({artifactResult.script_decoded.length})
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            handleCopy(
                              artifactResult.script_decoded.map((s) => `[${s.layer}]\n${s.output}`).join("\n\n"),
                              "art-dec"
                            )
                          }
                          className="font-mono-tech text-[9.5px] text-slate-400 hover:text-emerald-300"
                        >
                          {copiedKey === "art-dec" ? "Copied" : "Copy"}
                        </button>
                      </div>
                      {artifactResult.script_decoded.map((sl, idx) => (
                        <div key={idx} className="font-mono-tech text-[10.5px] text-emerald-200 break-all">
                          <span className="text-emerald-400 font-semibold">{sl.layer}: </span>
                          {sl.output}
                        </div>
                      ))}
                    </div>
                  )}

                  {artifactResult.go_info?.is_go && (
                    <div className="rounded-lg bg-[#0A0E17] border border-sky-500/30 p-2.5 space-y-1">
                      <div className="font-mono-tech text-[10px] uppercase text-sky-300">
                        Golang Symbols ({artifactResult.go_info.go_version})
                      </div>
                      <div className="font-mono-tech text-[10px] text-sky-200 break-all">
                        {(artifactResult.go_info.symbols ?? []).slice(0, 10).join(" | ") || "Go runtime metadata"}
                      </div>
                    </div>
                  )}

                  {artifactResult.xor_recovered.length > 0 && (
                    <div className="rounded-lg bg-[#0A0E17] border border-rose-500/30 p-2.5 space-y-1">
                      <div className="font-mono-tech text-[10px] uppercase text-rose-300">
                        XOR C2 Recovery
                      </div>
                      {artifactResult.xor_recovered.map((x, idx) => (
                        <div key={idx} className="font-mono-tech text-[10.5px] text-rose-200 break-all">
                          [{x.xor_key}] {x.recovered}
                        </div>
                      ))}
                    </div>
                  )}

                  {artifactResult.inline_syscalls.length > 0 && (
                    <div className="rounded-lg bg-[#0A0E17] border border-orange-500/30 p-2.5 space-y-1">
                      <div className="font-mono-tech text-[10px] uppercase text-orange-300">
                        Inline x86_64 Syscalls
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {artifactResult.inline_syscalls.map((sc, idx) => (
                          <span key={idx} className="px-2 py-0.5 rounded bg-orange-500/15 font-mono-tech text-[10px] text-orange-200">
                            {sc.name} (#{sc.syscall_nr}) x{sc.count}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {artifactResult.capabilities.length > 0 && (
                    <div className="space-y-1">
                      <div className="font-mono-tech text-[10px] uppercase text-slate-400">
                        Capabilities ({artifactResult.capabilities.length})
                      </div>
                      <div className="space-y-1">
                        {artifactResult.capabilities.slice(0, 8).map((c, idx) => (
                          <div
                            key={idx}
                            title={`Matched indicator: ${c.indicator}`}
                            className="flex items-center justify-between gap-2 rounded bg-[#0A0E17] px-2.5 py-1.5 font-mono-tech text-[10px]"
                          >
                            <span className="text-slate-200 truncate">{c.capability}</span>
                            <span className="text-sky-300 shrink-0">{c.mitre}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {artifactResult.ai_mode !== "heuristic" && (
                    <div className="rounded-lg bg-[#0A0E17] p-2.5 space-y-1">
                      <div className="font-mono-tech text-[9.5px] uppercase text-sky-400">
                        AI Tradecraft Brief ({artifactResult.ai_mode})
                      </div>
                      <p className="text-[11px] text-slate-300 leading-relaxed">{artifactResult.ai_summary}</p>
                    </div>
                  )}

                  {(artifactResult.elf || artifactResult.go_info?.is_go) && artifactResult.radare2 && (
                    <div className="rounded-lg bg-[#0A0E17] p-2.5 font-mono-tech text-[10px] text-slate-400 flex items-center gap-1.5">
                      <Cpu weight="duotone" className="w-3.5 h-3.5 text-violet-400 shrink-0" />
                      <span className="truncate">
                        {artifactResult.radare2.available
                          ? `radare2 Sandbox: ${artifactResult.radare2.function_count ?? 0} functions`
                          : "Tier 1 Static Engine (enable re-sandbox for radare2)"}
                      </span>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {tab === "lineage" && (
          <div className="space-y-5">
            <div className="witcher-insp-item">
              <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-slate-500 mb-2">
                Inbound Vectors ({incoming.length})
              </div>
              {incoming.length === 0 ? (
                <div className="rounded-xl bg-[#151C2B] p-3.5 text-slate-500 text-xs">
                  No inbound edges (entry vector).
                </div>
              ) : (
                <div className="space-y-2">
                  {incoming.map((e) => {
                    const srcLabel = nodeMap.get(e.source)?.label || e.source;
                    return (
                      <button
                        key={e.id}
                        onClick={() => onSelectNode?.(e.source)}
                        title={`Inspect ${srcLabel}`}
                        className="w-full text-left rounded-xl bg-[#151C2B] hover:bg-[#1B2336] p-3 transition flex items-center justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-medium text-sky-300 truncate">{srcLabel}</div>
                          <div className="font-mono-tech text-[11px] text-slate-400 truncate">
                            {e.label} -&gt; {node.label}
                          </div>
                        </div>
                        <ArrowRight weight="bold" className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="witcher-insp-item">
              <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-slate-500 mb-2">
                Outbound Impact ({outgoing.length})
              </div>
              {outgoing.length === 0 ? (
                <div className="rounded-xl bg-[#151C2B] p-3.5 text-slate-500 text-xs">
                  No outbound edges (leaf impact).
                </div>
              ) : (
                <div className="space-y-2">
                  {outgoing.map((e) => {
                    const dstLabel = nodeMap.get(e.target)?.label || e.target;
                    return (
                      <button
                        key={e.id}
                        onClick={() => onSelectNode?.(e.target)}
                        title={`Inspect ${dstLabel}`}
                        className="w-full text-left rounded-xl bg-[#151C2B] hover:bg-[#1B2336] p-3 transition flex items-center justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-medium text-rose-300 truncate">{dstLabel}</div>
                          <div className="font-mono-tech text-[11px] text-slate-400 truncate">
                            {node.label} -&gt; {e.label}
                          </div>
                        </div>
                        <ArrowRight weight="bold" className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}

        {tab === "remediation" && (
          <div className="space-y-3 witcher-insp-item">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium uppercase tracking-[0.06em] text-slate-500">
                Recommended Containment
              </span>
              <button
                onClick={() => handleCopy(remediationText, "contain")}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-[#151C2B] hover:bg-[#1B2336] text-[11px] text-slate-300 transition"
                title="Copy containment guidance"
              >
                {copiedKey === "contain" ? (
                  <>
                    <Check weight="bold" className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-300">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy weight="duotone" className="w-3.5 h-3.5" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
            <div className="rounded-xl bg-[#080B12] p-4 space-y-2">
              <div className="flex items-center gap-1.5 text-[11px] text-slate-400 font-medium">
                <TerminalWindow weight="duotone" className="w-3.5 h-3.5 text-orange-400" />
                <span>Action Guidance ({node.node_type})</span>
              </div>
              <div className="font-mono-tech text-[12px] text-slate-200 leading-relaxed whitespace-pre-wrap">
                {remediationText}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Sticky Compact 2-Row Tonal Footer */}
      <div className="px-5 py-3.5 bg-[#0B0F17] border-t border-white/[0.05] space-y-2.5 text-xs">
        <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-[#151C2B] text-[11px] font-medium">
          {(
            [
              ["confirmed", "Confirm", CheckCircle, "bg-red-500/20 text-red-200", "Confirm malicious artifact"],
              ["benign_fp", "Benign FP", Prohibit, "bg-slate-500/25 text-slate-100", "Suppress false positive into noise"],
              ["contained", "Contained", ShieldCheck, "bg-emerald-500/20 text-emerald-200", "Mark IP/process/service as contained"],
            ] as const
          ).map(([key, label, Icon, activeCls, tip]) => {
            const active = currentVerdict === key;
            return (
              <button
                key={key}
                disabled={savingVerdict}
                onClick={() => submitVerdict(active ? "unreviewed" : key)}
                title={active ? `Clear ${label} status` : tip}
                className={`inline-flex items-center justify-center gap-1.5 py-1.5 px-2 rounded-md whitespace-nowrap transition ${
                  active ? activeCls : "text-slate-400 hover:text-slate-200 hover:bg-white/[0.04]"
                }`}
              >
                <Icon weight="duotone" className="w-3.5 h-3.5 shrink-0" />
                <span>{label}</span>
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2">
          <div className="flex-1 rounded-lg bg-[#080B12] px-2.5 py-1.5 flex items-center gap-2 focus-within:ring-1 focus-within:ring-sky-500/70">
            <PencilSimple weight="duotone" className="w-3.5 h-3.5 text-slate-500 shrink-0" />
            <input
              value={noteInput}
              onChange={(e) => setNoteInput(e.target.value)}
              placeholder="Add note..."
              className="w-full bg-transparent text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none"
            />
            {noteInput !== (node.triage_note || "") && (
              <button
                disabled={savingVerdict}
                onClick={() => submitVerdict(currentVerdict === "unreviewed" ? "confirmed" : currentVerdict)}
                className="px-2 py-0.5 rounded bg-sky-600 hover:bg-sky-500 text-[10px] font-medium text-white shrink-0"
                title="Save analyst note"
              >
                Save
              </button>
            )}
          </div>
          <button
            onClick={onJumpCompliance}
            title="Inspect linked NIST, PCI-DSS, OJK, and BI compliance gaps"
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-[#EA580C] hover:bg-[#F97316] text-white font-semibold shrink-0 transition"
          >
            <span>Compliance</span>
            <ArrowRight weight="bold" className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </aside>
  );
};
