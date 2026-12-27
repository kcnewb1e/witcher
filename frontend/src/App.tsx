import React, { useEffect, useRef, useState } from "react";
import {
  Graph,
  ShieldCheck,
  FileCode,
  FileText,
  Cpu,
  Trash,
  Key,
  Lightning,
  MagicWand,
  Sparkle,
  Stack,
} from "@phosphor-icons/react";
import { animate } from "animejs";
import { apiFetch, getApiToken, setApiToken } from "./utils/api";
import { motionDuration } from "./utils/motion";
import { AttackGraphCanvas } from "./components/AttackGraphCanvas";
import { AISettingsModal } from "./components/AISettingsModal";
import { ArtifactDropzone } from "./components/ArtifactDropzone";
import { ArtifactVerdictStrip } from "./components/ArtifactVerdictStrip";
import { ArtifactDecodeView } from "./components/ArtifactDecodeView";
import { ArtifactStructureView } from "./components/ArtifactStructureView";
import { ArtifactIOCView } from "./components/ArtifactIOCView";
import { ArtifactNodePanel } from "./components/ArtifactNodePanel";
import { ArtifactCopilotPanel } from "./components/ArtifactCopilotPanel";
import {
  AIConfigPublic,
  ArtifactFlowRecord,
  ArtifactSummary,
  GraphNode,
} from "./types";

type ArtifactTab = "flow" | "decode" | "structure" | "ioc";

class DrawerErrorBoundary extends React.Component<
  { children: React.ReactNode; onReset: () => void },
  { error: string | null }
> {
  constructor(props: { children: React.ReactNode; onReset: () => void }) {
    super(props);
    this.state = { error: null };
  }
  static getDerivedStateFromError(err: Error) {
    return { error: err?.message || "Unexpected panel error" };
  }
  render() {
    if (this.state.error) {
      return (
        <aside className="w-[410px] shrink-0 bg-[#0E131D] border-l border-white/[0.06] p-5 flex flex-col justify-center gap-3 text-xs text-red-200">
          <div className="font-semibold text-red-300">Inspector Render Recovery</div>
          <div className="font-mono-tech text-[11px] bg-red-950/40 border border-red-800/60 p-3 rounded-lg break-words">
            {this.state.error}
          </div>
          <button
            type="button"
            onClick={() => {
              this.setState({ error: null });
              this.props.onReset();
            }}
            className="px-3 py-1.5 rounded bg-sky-700 hover:bg-sky-600 text-white font-semibold self-start"
          >
            Reload Inspector
          </button>
        </aside>
      );
    }
    return this.props.children;
  }
}

export function App() {
  const [artifactTab, setArtifactTab] = useState<ArtifactTab>("flow");
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [artifacts, setArtifacts] = useState<ArtifactSummary[]>([]);
  const [activeArtifact, setActiveArtifact] = useState<ArtifactFlowRecord | null>(null);
  const [showDropModal, setShowDropModal] = useState(false);
  const [selectedArtifactNode, setSelectedArtifactNode] = useState<GraphNode | null>(null);
  const [confirmDeleteArtId, setConfirmDeleteArtId] = useState<string | null>(null);

  const [aiSettingsOpen, setAiSettingsOpen] = useState(false);
  const [aiConfig, setAiConfig] = useState<AIConfigPublic | null>(null);
  const [authRequired, setAuthRequired] = useState(false);
  const [tokenInput, setTokenInput] = useState(() => getApiToken());
  const [authError, setAuthError] = useState("");
  const workspaceRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = workspaceRef.current;
    if (!el || motionDuration(160) === 0) return;
    const anim = animate(el, { opacity: [0.45, 1], duration: 160, ease: "outQuad" });
    return () => {
      anim.pause();
    };
  }, [artifactTab]);

  async function loadArtifact(caseId: string) {
    setConfirmDeleteArtId(null);
    const res = await apiFetch(`/api/artifacts/${encodeURIComponent(caseId)}`);
    if (res.ok) {
      const rec: ArtifactFlowRecord = await res.json();
      setActiveArtifact(rec);
      setSelectedArtifactNode(null);
      setShowDropModal(false);
    }
  }

  async function bootstrapSession() {
    setAuthError("");
    try {
      const artRes = await apiFetch("/api/artifacts");
      if (artRes.status === 401 || artRes.status === 403) {
        setAuthRequired(true);
        if (getApiToken()) setAuthError("Invalid API token. Verify WITCHER_API_TOKEN and retry.");
        return;
      }
      setAuthRequired(false);
      if (artRes.ok) {
        const list: ArtifactSummary[] = await artRes.json();
        setArtifacts(list);
        if (list.length > 0) await loadArtifact(list[0].case_id);
      }
      const cfgRes = await apiFetch("/api/ai/config");
      if (cfgRes.ok) setAiConfig(await cfgRes.json());
    } catch {
      // Leave initial state safely if backend is starting.
    }
  }

  useEffect(() => {
    bootstrapSession();
    const onAuthReq = () => setAuthRequired(true);
    window.addEventListener("witcher-auth-required", onAuthReq);
    return () => window.removeEventListener("witcher-auth-required", onAuthReq);
  }, []);

  async function handleUnlockToken(e: React.FormEvent) {
    e.preventDefault();
    setApiToken(tokenInput);
    await bootstrapSession();
  }

  async function handleDeleteArtifact(caseId: string) {
    const res = await apiFetch(`/api/artifacts/${encodeURIComponent(caseId)}`, { method: "DELETE" });
    if (!res.ok) return;
    const remaining = artifacts.filter((a) => a.case_id !== caseId);
    setArtifacts(remaining);
    setConfirmDeleteArtId(null);
    if (remaining.length > 0) {
      await loadArtifact(remaining[0].case_id);
    } else {
      setActiveArtifact(null);
      setCopilotOpen(false);
      setSelectedArtifactNode(null);
    }
  }

  async function handleExportArtifactReport(fmt: "pdf" | "md") {
    if (!activeArtifact) return;
    const res = await apiFetch(
      `/api/artifacts/${encodeURIComponent(activeArtifact.case_id)}/report?fmt=${fmt}`,
      { method: "POST" }
    );
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${activeArtifact.case_id}_${activeArtifact.filename}_report.${fmt}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function handleExportJson() {
    const target = activeArtifact;
    if (!target) return;
    const blob = new Blob([JSON.stringify(target, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${target.case_id}_witcher.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const handleArtifactCreated = (rec: ArtifactFlowRecord) => {
    setActiveArtifact(rec);
    setSelectedArtifactNode(null);
    setArtifactTab("flow");
    setShowDropModal(false);
    setArtifacts((prev) => [
      {
        case_id: rec.case_id,
        filename: rec.filename,
        sha256: rec.sha256,
        size_bytes: rec.size_bytes,
        ecosystem: rec.ecosystem,
        file_kind: rec.file_kind,
        risk_score: rec.risk_score,
        verdict: rec.verdict,
        what_is_it: rec.what_is_it,
        node_count: rec.flow_graph.nodes.length,
        edge_count: rec.flow_graph.edges.length,
        created_at: rec.created_at,
      },
      ...prev.filter((a) => a.case_id !== rec.case_id),
    ]);
  };

  return (
    <div className="h-screen w-screen flex flex-col bg-[#090C11] text-slate-200 overflow-hidden">
      {/* Top Bar */}
      <header className="h-10 shrink-0 bg-[#0E121A] border-b border-[#1C2333] px-3 flex items-center justify-between text-[11px] gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="flex items-center gap-2 font-bold tracking-wider text-slate-100 shrink-0">
            <img src="/logo.png" alt="Witcher" className="w-6 h-6 object-contain shrink-0" />
            <span>WITCHER ARTIFACT FLOW</span>
          </div>

          {artifacts.length > 0 && activeArtifact && (
                <select
                  value={activeArtifact.case_id}
                  onChange={(e) => loadArtifact(e.target.value)}
                  className="px-2 py-0.5 rounded-sm bg-[#131823] border border-[#242D40] font-mono-tech text-slate-200 max-w-[330px] truncate"
                >
                  {artifacts.map((a) => {
                    const shortName = a.filename.length > 26 ? `${a.filename.slice(0, 10)}...${a.filename.slice(-10)}` : a.filename;
                    return (
                      <option key={a.case_id} value={a.case_id} title={a.filename}>
                        #{a.case_id} · {shortName} ({a.risk_score})
                      </option>
                    );
                  })}
                </select>
              )}
              {activeArtifact && (
                confirmDeleteArtId === activeArtifact.case_id ? (
                  <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-sm bg-red-950/70 border border-red-700 font-mono-tech text-[10px]">
                    <button onClick={() => handleDeleteArtifact(activeArtifact.case_id)} className="px-1 bg-red-700 text-white rounded-sm">Yes</button>
                    <button onClick={() => setConfirmDeleteArtId(null)} className="px-1 text-slate-300">No</button>
                  </span>
                ) : (
                  <button
                    onClick={() => setConfirmDeleteArtId(activeArtifact.case_id)}
                    title="Delete analyzed artifact"
                    className="p-1 rounded-sm bg-[#131823] border border-[#242D40] hover:border-red-600 text-slate-400 hover:text-red-300"
                  >
                    <Trash weight="duotone" className="w-3.5 h-3.5" />
                  </button>
                )
              )}
        </div>

        <div className="flex items-center gap-2 font-mono-tech shrink-0">
          <button
            onClick={() => setAiSettingsOpen(true)}
            className={`px-2 py-0.5 rounded-sm border inline-flex items-center gap-1.5 transition ${
              aiConfig?.mode === "external_cloud"
                ? "bg-amber-950/50 border-amber-700 text-amber-300 hover:border-amber-500"
                : "bg-[#131823] border-[#242D40] text-sky-300 hover:border-sky-600"
            }`}
          >
            <Cpu weight="duotone" className="w-3.5 h-3.5" />
            <span>{aiConfig ? aiConfig.engine_label : "heuristic"}</span>
          </button>

          <button
            onClick={() => setCopilotOpen((v) => !v)}
            disabled={!activeArtifact}
            className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-sm border disabled:opacity-40 ${
              copilotOpen
                ? "bg-violet-950/70 border-violet-500 text-violet-100"
                : "bg-[#131823] border-[#242D40] text-violet-300 hover:border-violet-500/70"
            }`}
          >
            <Sparkle weight="duotone" className="w-3.5 h-3.5" />
            <span>Copilot</span>
          </button>
          <button
            onClick={() => handleExportArtifactReport("pdf")}
            disabled={!activeArtifact}
            className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-sm bg-[#131823] border border-[#242D40] hover:border-red-500/70 text-slate-200 disabled:opacity-40"
          >
            <FileText weight="duotone" className="w-3.5 h-3.5 text-red-400" />
            <span>PDF</span>
          </button>
          <button
            onClick={() => setShowDropModal(true)}
            className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-sm bg-sky-600 hover:bg-sky-500 text-white font-semibold"
          >
            <Lightning weight="duotone" className="w-3.5 h-3.5" />
            <span>Analyze File</span>
          </button>
        </div>
      </header>

      <div className="flex-1 flex overflow-hidden">
        <nav className="relative z-30 w-12 shrink-0 bg-[#0E121A] border-r border-white/[0.06] py-2.5 flex flex-col items-center gap-1.5">
          {(
            [
              { id: "flow", label: "Execution Flow", tag: "Graph", active: artifactTab === "flow", onClick: () => setArtifactTab("flow"), Icon: Graph },
              { id: "decode", label: "Strings & Decode", tag: "XOR/B64", active: artifactTab === "decode", onClick: () => setArtifactTab("decode"), Icon: MagicWand },
              { id: "structure", label: "Structure & Imports", tag: "PE/ELF", active: artifactTab === "structure", onClick: () => setArtifactTab("structure"), Icon: Stack },
              { id: "ioc", label: "IOCs & YARA", tag: "Rules", active: artifactTab === "ioc", onClick: () => setArtifactTab("ioc"), Icon: ShieldCheck },
              "divider",
              { id: "upload", label: "Analyze New File", tag: "Upload", active: showDropModal, onClick: () => setShowDropModal(true), Icon: Lightning },
              { id: "ai", label: "AI Engine Config", tag: aiConfig?.mode === "external_cloud" ? "Cloud" : "Local", active: aiSettingsOpen, onClick: () => setAiSettingsOpen(true), Icon: Cpu },
              { id: "pdf", label: "Export PDF Report", tag: "PDF", active: false, disabled: !activeArtifact, onClick: () => activeArtifact && handleExportArtifactReport("pdf"), Icon: FileText },
              { id: "md", label: "Export Markdown", tag: "MD", active: false, disabled: !activeArtifact, onClick: () => activeArtifact && handleExportArtifactReport("md"), Icon: FileText },
              { id: "json", label: "Export JSON", tag: "JSON", active: false, disabled: !activeArtifact, onClick: () => activeArtifact && handleExportJson(), Icon: FileCode },
            ] as const
          ).map((item, idx) =>
            item === "divider" ? (
              <div key={`d-${idx}`} className="w-6 h-px bg-white/[0.07] my-1.5" />
            ) : (
              <button
                key={item.id}
                onClick={item.onClick}
                disabled={"disabled" in item && item.disabled}
                aria-label={item.label}
                className={`group relative w-9 h-9 rounded-lg flex items-center justify-center transition disabled:opacity-35 disabled:cursor-not-allowed ${
                  item.active ? "bg-[#1B2336] text-sky-400" : "text-slate-400 hover:text-slate-100 hover:bg-white/[0.06]"
                }`}
              >
                {item.active && <span className="absolute -left-1.5 top-2 bottom-2 w-0.5 rounded-r bg-sky-400" />}
                <item.Icon weight="duotone" className="w-4.5 h-4.5" />
                <span className="pointer-events-none absolute left-full ml-3 top-1/2 -translate-y-1/2 flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-[#161D2B] border border-white/[0.1] shadow-xl whitespace-nowrap opacity-0 -translate-x-1 group-hover:opacity-100 group-hover:translate-x-0 transition-all duration-100">
                  <span className="text-xs font-medium text-slate-100">{item.label}</span>
                  <span className="px-1.5 py-0.5 rounded bg-white/[0.06] font-mono-tech text-[10px] text-slate-400">{item.tag}</span>
                </span>
              </button>
            )
          )}
        </nav>

        {/* Main Workspace */}
        <div ref={workspaceRef} className="flex-1 flex flex-col overflow-hidden">
          {authRequired ? (
            <div className="flex-1 flex items-center justify-center p-6">
              <form onSubmit={handleUnlockToken} className="w-full max-w-sm bg-[#10141D] border border-[#242D40] rounded p-5 space-y-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  <Key weight="duotone" className="w-4.5 h-4.5 text-amber-400" />
                  <span>API Token Required</span>
                </div>
                <input
                  type="password"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder="Bearer token"
                  className="w-full px-3 py-1.5 rounded-sm bg-[#090C11] border border-[#252E42] font-mono-tech text-xs text-slate-200"
                />
                {authError && <div className="text-[11px] font-mono-tech text-red-300">{authError}</div>}
                <button type="submit" className="w-full py-1.5 rounded-sm bg-sky-700 hover:bg-sky-600 text-xs font-semibold text-white">
                  Unlock Workspace
                </button>
              </form>
            </div>
          ) : (
            !activeArtifact ? (
              <div className="flex-1 flex items-center justify-center p-6 overflow-y-auto">
                <ArtifactDropzone onAnalyzed={handleArtifactCreated} />
              </div>
            ) : (
              <>
                <ArtifactVerdictStrip record={activeArtifact} onRecordUpdated={(u) => setActiveArtifact(u)} />
                <div className="flex-1 flex overflow-hidden">
                <div className="flex-1 flex flex-col overflow-hidden min-w-0">
                {artifactTab === "flow" ? (
                  <div className="flex-1 flex overflow-hidden">
                    <AttackGraphCanvas
                      graph={activeArtifact.flow_graph}
                      selectedNodeId={selectedArtifactNode?.id ?? null}
                      highlightedNodeIds={[]}
                      highlightedEdgeIds={[]}
                      onSelectNode={(n) => setSelectedArtifactNode(n)}
                      onRunQuery={() => {}}
                      onOpenIOCTable={() => setArtifactTab("ioc")}
                      onOpenCollector={() => setShowDropModal(true)}
                    />
                    {selectedArtifactNode && (
                      <DrawerErrorBoundary onReset={() => setSelectedArtifactNode(null)}>
                        <ArtifactNodePanel
                          key={`${activeArtifact.case_id}:${selectedArtifactNode.id}`}
                          caseId={activeArtifact.case_id}
                          node={selectedArtifactNode}
                          record={activeArtifact}
                          onRecordUpdated={(u) => setActiveArtifact(u)}
                          onClose={() => setSelectedArtifactNode(null)}
                        />
                      </DrawerErrorBoundary>
                    )}
                  </div>
                ) : artifactTab === "decode" ? (
                  <ArtifactDecodeView record={activeArtifact} />
                ) : artifactTab === "structure" ? (
                  <ArtifactStructureView record={activeArtifact} />
                ) : (
                  <ArtifactIOCView key={activeArtifact.case_id} record={activeArtifact} onRecordUpdated={(u) => setActiveArtifact(u)} />
                )}
                </div>
                {copilotOpen && (
                  <ArtifactCopilotPanel
                    key={activeArtifact.case_id}
                    caseId={activeArtifact.case_id}
                    onClose={() => setCopilotOpen(false)}
                  />
                )}
                </div>
              </>
            )
          )}
        </div>
      </div>

      {showDropModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <ArtifactDropzone
            compact
            onAnalyzed={handleArtifactCreated}
            onCancel={() => setShowDropModal(false)}
          />
        </div>
      )}

      {aiSettingsOpen && (
        <AISettingsModal
          initialConfig={aiConfig}
          onClose={() => setAiSettingsOpen(false)}
          onSaved={(cfg) => setAiConfig(cfg)}
          onRescored={() => {}}
        />
      )}

    </div>
  );
}

export default App;
