import React, { useEffect, useRef, useState } from "react";
import {
  X,
  FilePdf,
  FileText,
  FileCode,
  ShieldCheck,
  Check,
  CircleNotch,
  Sparkle,
  Lock,
  Buildings,
  UsersThree,
} from "@phosphor-icons/react";
import { ForensicGraph } from "../types";
import { apiFetch } from "../utils/api";
import { animateModalIn } from "../utils/motion";

interface Props {
  graph: ForensicGraph;
  onClose: () => void;
  onExportJson: () => void;
}

const SECTION_ITEMS = [
  { id: "executive", label: "Executive Brief & Risk" },
  { id: "methodology", label: "Zero-Drop Scope (ISO 27037)" },
  { id: "timeline", label: "Chronological Timeline" },
  { id: "findings", label: "Technical Findings & Base64" },
  { id: "iocs", label: "IOC Containment Appendix" },
  { id: "compliance", label: "NIST / PCI-DSS / OJK / BI" },
  { id: "custody", label: "Chain of Custody & Sign-Off" },
] as const;

export const ReportStudioModal: React.FC<Props> = ({ graph, onClose, onExportJson }) => {
  const [tlp, setTlp] = useState<"TLP:RED" | "TLP:AMBER" | "TLP:GREEN" | "TLP:CLEAR">("TLP:CLEAR");
  const [leadAnalyst, setLeadAnalyst] = useState("Senior DFIR Analyst");
  const [cisoReviewer, setCisoReviewer] = useState("CISO / Security Governance");
  const [scope, setScope] = useState(graph.target_hosts.join(", "));
  const [detectedAt, setDetectedAt] = useState("");
  const [biNoticeRef, setBiNoticeRef] = useState("");
  const [ojkNoticeRef, setOjkNoticeRef] = useState("");
  const [serviceCriticality, setServiceCriticality] = useState("Tier-1 Critical (Core & Payment)");
  const [downtimeMinutes, setDowntimeMinutes] = useState("0m (Under Assessment)");
  const [dataExposure, setDataExposure] = useState("Under Assessment (UU PDP Review)");
  const [customExecSummary, setCustomExecSummary] = useState("");
  const [briefMode, setBriefMode] = useState("");
  const [synthesizingBrief, setSynthesizingBrief] = useState(false);
  const [showGrcFields, setShowGrcFields] = useState(false);
  const [sections, setSections] = useState<string[]>(SECTION_ITEMS.map((s) => s.id));
  const [htmlPreview, setHtmlPreview] = useState<string>("");
  const [markdownText, setMarkdownText] = useState<string>("");
  const [loadingPreview, setLoadingPreview] = useState<boolean>(true);
  const [exportingPdf, setExportingPdf] = useState<boolean>(false);
  const [previewZoom, setPreviewZoom] = useState<"fit" | "100">("fit");
  const [errorMsg, setErrorMsg] = useState<string>("");
  const backdropRef = useRef<HTMLDivElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => animateModalIn(backdropRef.current, panelRef.current), []);

  useEffect(() => {
    setScope(graph.target_hosts.join(", "));
    setCustomExecSummary("");
    setBriefMode("");
  }, [graph.case_id, graph.target_hosts]);

  useEffect(() => {
    let cancelled = false;
    const timer = window.setTimeout(async () => {
      setLoadingPreview(true);
      setErrorMsg("");
      try {
        const res = await apiFetch(
          `/api/cases/${encodeURIComponent(graph.case_id)}/report`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              tlp,
              lead_analyst: leadAnalyst,
              ciso_reviewer: cisoReviewer,
              scope,
              detected_at: detectedAt,
              bi_notice_ref: biNoticeRef,
              ojk_notice_ref: ojkNoticeRef,
              service_criticality: serviceCriticality,
              downtime_minutes: downtimeMinutes,
              data_exposure: dataExposure,
              custom_exec_summary: customExecSummary,
              sections,
            }),
          }
        );
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        const data = await res.json();
        if (!cancelled) {
          setMarkdownText(data.markdown || "");
          setHtmlPreview(data.html || "");
        }
      } catch (err) {
        if (!cancelled) {
          setErrorMsg(err instanceof Error ? err.message : "Failed to render report preview");
        }
      } finally {
        if (!cancelled) setLoadingPreview(false);
      }
    }, 160);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [
    graph.case_id,
    tlp,
    leadAnalyst,
    cisoReviewer,
    scope,
    detectedAt,
    biNoticeRef,
    ojkNoticeRef,
    serviceCriticality,
    downtimeMinutes,
    dataExposure,
    customExecSummary,
    sections,
  ]);

  function toggleSection(id: string) {
    setSections((prev) => {
      if (prev.includes(id)) {
        return prev.length > 1 ? prev.filter((x) => x !== id) : prev;
      }
      return [...prev, id];
    });
  }

  function handleDownloadMarkdown() {
    if (!markdownText) return;
    const blob = new Blob([markdownText], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${graph.case_id}_forensic_report.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleExportPdf() {
    setExportingPdf(true);
    setErrorMsg("");
    try {
      const res = await apiFetch(`/api/cases/${encodeURIComponent(graph.case_id)}/report/pdf`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          tlp,
          lead_analyst: leadAnalyst,
          ciso_reviewer: cisoReviewer,
          scope,
          detected_at: detectedAt,
          bi_notice_ref: biNoticeRef,
          ojk_notice_ref: ojkNoticeRef,
          service_criticality: serviceCriticality,
          downtime_minutes: downtimeMinutes,
          data_exposure: dataExposure,
          custom_exec_summary: customExecSummary,
          sections,
        }),
      });
      if (!res.ok) {
        throw new Error(`PDF export failed (HTTP ${res.status})`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${graph.case_id}_forensic_report.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to export PDF");
    } finally {
      setExportingPdf(false);
    }
  }

  return (
    <div ref={backdropRef} className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div
        ref={panelRef}
        className="w-full max-w-6xl h-[88vh] bg-[#0E131D] border border-white/[0.1] rounded-xl shadow-2xl flex flex-col overflow-hidden text-slate-200"
      >
        {/* Top Modal Header */}
        <div className="px-5 py-3 bg-[#0B0F17] border-b border-white/[0.08] flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="w-7 h-7 rounded-lg bg-red-500/15 border border-red-500/30 flex items-center justify-center shrink-0">
              <ShieldCheck weight="duotone" className="w-4 h-4 text-red-400" />
            </span>
            <span className="font-semibold text-sm text-slate-100 truncate">
              Incident Report &amp; Export Studio
            </span>
            <span className="px-2 py-0.5 rounded-md bg-white/[0.05] border border-white/[0.08] font-mono-tech text-[11px] text-sky-300 shrink-0">
              #{graph.case_id} ({graph.target_hosts.join(", ")})
            </span>
            <span className="hidden sm:inline-block px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-300 font-mono-tech text-[10px]">
              NIST SP 800-86 · ISO 27037
            </span>
          </div>
          <button
            onClick={onClose}
            className="w-7 h-7 rounded-full bg-white/[0.05] hover:bg-white/[0.1] flex items-center justify-center text-slate-400 hover:text-slate-100 transition"
            title="Close Report Studio"
          >
            <X weight="bold" className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* Body: Left Config Rail + Right Live A4 Editorial Preview */}
        <div className="flex-1 flex min-h-0 overflow-hidden">
          <aside className="w-72 shrink-0 bg-[#0B0F17] border-r border-white/[0.07] p-4 flex flex-col justify-between gap-4 overflow-y-auto [scrollbar-color:rgba(148,163,184,0.28)_transparent] [scrollbar-width:thin]">
            <div className="space-y-4 text-xs">
              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-[10.5px] font-mono-tech uppercase tracking-wider text-slate-500">
                    TLP Classification
                  </span>
                  <span className="font-mono-tech text-[9.5px] text-slate-400">FIRST TLP 2.0</span>
                </div>
                <div className="grid grid-cols-4 gap-1 p-1 rounded-xl bg-[#080B12] border border-white/[0.06]">
                  {(
                    [
                      {
                        id: "TLP:RED" as const,
                        short: "RED",
                        scope: "Direct Only",
                        hint: "Named investigators only. Do not forward.",
                        Icon: Lock,
                        activeCls: "bg-red-500/20 text-red-100 border-red-500/50 shadow-[0_0_12px_rgba(239,68,68,0.16)]",
                        iconColor: "text-red-400",
                      },
                      {
                        id: "TLP:AMBER" as const,
                        short: "AMBER",
                        scope: "Org + BI/OJK",
                        hint: "Internal teams & regulators (CISO, Remediators, BI/OJK).",
                        Icon: Buildings,
                        activeCls: "bg-amber-500/20 text-amber-100 border-amber-500/50 shadow-[0_0_12px_rgba(245,158,11,0.16)]",
                        iconColor: "text-amber-300",
                      },
                      {
                        id: "TLP:GREEN" as const,
                        short: "GREEN",
                        scope: "Community",
                        hint: "Trusted peer SOC, CERT & partner threat sharing.",
                        Icon: UsersThree,
                        activeCls: "bg-emerald-500/20 text-emerald-100 border-emerald-500/50 shadow-[0_0_12px_rgba(16,185,129,0.16)]",
                        iconColor: "text-emerald-300",
                      },
                      {
                        id: "TLP:CLEAR" as const,
                        short: "CLEAR",
                        scope: "Unrestricted",
                        hint: "Standard/non-confidential or lab evaluation sharing.",
                        Icon: ShieldCheck,
                        activeCls: "bg-sky-500/20 text-sky-100 border-sky-500/50 shadow-[0_0_12px_rgba(56,189,248,0.16)]",
                        iconColor: "text-sky-300",
                      },
                    ] as const
                  ).map((item) => {
                    const active = tlp === item.id;
                    const IconComp = item.Icon;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        title={item.hint}
                        onClick={() => setTlp(item.id)}
                        className={`py-1.5 px-1.5 rounded-lg border transition flex flex-col items-center gap-0.5 cursor-pointer ${
                          active
                            ? item.activeCls
                            : "border-transparent text-slate-400 hover:text-slate-200 hover:bg-white/[0.03]"
                        }`}
                      >
                        <IconComp
                          weight="duotone"
                          className={`w-4 h-4 ${active ? item.iconColor : "text-slate-500"}`}
                        />
                        <span className="font-mono-tech text-[10px] font-bold tracking-wide">{item.short}</span>
                        <span className="text-[9px] opacity-75 leading-tight">{item.scope}</span>
                      </button>
                    );
                  })}
                </div>
                <div className="mt-1.5 px-2 py-1 rounded-md bg-white/[0.03] border border-white/[0.05] text-[10px] text-slate-400 leading-snug">
                  {tlp === "TLP:RED"
                    ? "Restricted to named investigators only. Do not forward."
                    : tlp === "TLP:AMBER"
                    ? "Limited to internal teams & regulators (BI/OJK need-to-know)."
                    : tlp === "TLP:CLEAR"
                    ? "Standard/unrestricted sharing for non-sensitive or evaluation cases."
                    : "Shareable with trusted peer SOC/CERT partners (no public release)."}
                </div>
              </div>

              <div className="space-y-2.5">
                <div>
                  <label className="block text-[10.5px] font-mono-tech uppercase tracking-wider text-slate-500 mb-1">
                    Lead DFIR Analyst
                  </label>
                  <input
                    value={leadAnalyst}
                    onChange={(e) => setLeadAnalyst(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-md bg-[#111622] border border-white/[0.08] focus:border-sky-400 focus:outline-none text-slate-100 text-xs"
                  />
                </div>
                <div>
                  <label className="block text-[10.5px] font-mono-tech uppercase tracking-wider text-slate-500 mb-1">
                    CISO / Reviewer
                  </label>
                  <input
                    value={cisoReviewer}
                    onChange={(e) => setCisoReviewer(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-md bg-[#111622] border border-white/[0.08] focus:border-sky-400 focus:outline-none text-slate-100 text-xs"
                  />
                </div>
                <div>
                  <label className="block text-[10.5px] font-mono-tech uppercase tracking-wider text-slate-500 mb-1">
                    Organization / Scope
                  </label>
                  <input
                    value={scope}
                    onChange={(e) => setScope(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-md bg-[#111622] border border-white/[0.08] focus:border-sky-400 focus:outline-none text-slate-100 text-xs font-mono-tech"
                  />
                </div>
              </div>

              <div className="rounded-lg bg-[#0D1320] border border-white/[0.08] overflow-hidden">
                <button
                  type="button"
                  onClick={() => setShowGrcFields((v) => !v)}
                  className="w-full px-2.5 py-2 flex items-center justify-between text-left hover:bg-white/[0.03] transition"
                >
                  <span className="text-[10.5px] font-mono-tech uppercase tracking-wider text-amber-300 font-semibold">
                    BI / OJK &amp; Impact Log
                  </span>
                  <span className="text-[10px] font-mono-tech text-slate-400">
                    {showGrcFields ? "Hide" : "Edit"}
                  </span>
                </button>
                {showGrcFields && (
                  <div className="p-2.5 pt-1 space-y-2 border-t border-white/[0.06]">
                    <div>
                      <label className="block text-[9.5px] font-mono-tech uppercase text-slate-400 mb-0.5">
                        Detection UTC (T0)
                      </label>
                      <input
                        placeholder="Auto (Ingestion T0)"
                        value={detectedAt}
                        onChange={(e) => setDetectedAt(e.target.value)}
                        className="w-full px-2 py-1 rounded bg-[#080C14] border border-white/[0.08] text-slate-100 text-[11px] font-mono-tech focus:border-amber-400 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-[9.5px] font-mono-tech uppercase text-slate-400 mb-0.5">
                        BI 1h Notice Ref (PBI 2/2024)
                      </label>
                      <input
                        placeholder="e.g. BI-KKS-001 @ 01:35Z"
                        value={biNoticeRef}
                        onChange={(e) => setBiNoticeRef(e.target.value)}
                        className="w-full px-2 py-1 rounded bg-[#080C14] border border-white/[0.08] text-slate-100 text-[11px] font-mono-tech focus:border-amber-400 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-[9.5px] font-mono-tech uppercase text-slate-400 mb-0.5">
                        OJK 24h / 5d Ref (POJK 11)
                      </label>
                      <input
                        placeholder="e.g. OJK-SIPENA-88 @ 02:10Z"
                        value={ojkNoticeRef}
                        onChange={(e) => setOjkNoticeRef(e.target.value)}
                        className="w-full px-2 py-1 rounded bg-[#080C14] border border-white/[0.08] text-slate-100 text-[11px] font-mono-tech focus:border-amber-400 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-[9.5px] font-mono-tech uppercase text-slate-400 mb-0.5">
                        Asset Tier &amp; Downtime
                      </label>
                      <select
                        value={serviceCriticality}
                        onChange={(e) => setServiceCriticality(e.target.value)}
                        className="w-full px-2 py-1 rounded bg-[#080C14] border border-white/[0.08] text-slate-100 text-[11px] focus:border-amber-400 focus:outline-none mb-1.5"
                      >
                        <option value="Tier-1 Critical (Core & Payment)">Tier-1 Critical (Core &amp; Payment)</option>
                        <option value="Tier-2 High (Customer Facing)">Tier-2 High (Customer Facing)</option>
                        <option value="Tier-3 Internal (Non-Production)">Tier-3 Internal (Non-Production)</option>
                      </select>
                      <input
                        value={downtimeMinutes}
                        onChange={(e) => setDowntimeMinutes(e.target.value)}
                        className="w-full px-2 py-1 rounded bg-[#080C14] border border-white/[0.08] text-slate-100 text-[11px] font-mono-tech focus:border-amber-400 focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-[9.5px] font-mono-tech uppercase text-slate-400 mb-0.5">
                        Data / PII Exposure (UU PDP)
                      </label>
                      <select
                        value={dataExposure}
                        onChange={(e) => setDataExposure(e.target.value)}
                        className="w-full px-2 py-1 rounded bg-[#080C14] border border-white/[0.08] text-slate-100 text-[11px] focus:border-amber-400 focus:outline-none"
                      >
                        <option value="Under Assessment (UU PDP Review)">Under Assessment (UU PDP)</option>
                        <option value="Confirmed Exposed (PII & Transactional)">Confirmed Exposed (PII)</option>
                        <option value="Suspected Exfiltration (Forensic Triage)">Suspected Exfiltration</option>
                        <option value="No Customer Data Exposed">No Customer Data Exposed</option>
                      </select>
                    </div>
                  </div>
                )}
              </div>

              <div>
                <div className="text-[10.5px] font-mono-tech uppercase tracking-wider text-slate-500 mb-1.5">
                  Included Report Sections
                </div>
                <div className="space-y-1">
                  {SECTION_ITEMS.map((sec) => {
                    const checked = sections.includes(sec.id);
                    return (
                      <button
                        key={sec.id}
                        type="button"
                        onClick={() => toggleSection(sec.id)}
                        className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-md border text-left transition ${
                          checked
                            ? "bg-white/[0.05] border-white/[0.12] text-slate-100"
                            : "bg-transparent border-white/[0.04] text-slate-500 hover:text-slate-300"
                        }`}
                      >
                        <span className="text-[11px]">{sec.label}</span>
                        <span
                          className={`w-4 h-4 rounded flex items-center justify-center ${
                            checked ? "bg-sky-500/20 text-sky-300" : "bg-white/[0.04] text-transparent"
                          }`}
                        >
                          <Check weight="bold" className="w-2.5 h-2.5" />
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            <div className="space-y-2 pt-3 border-t border-white/[0.07]">
              {errorMsg && (
                <div className="p-2 rounded bg-red-950/60 border border-red-700/60 text-red-200 text-[11px]">
                  {errorMsg}
                </div>
              )}
              <button
                type="button"
                disabled={synthesizingBrief}
                onClick={async () => {
                  setSynthesizingBrief(true);
                  setErrorMsg("");
                  try {
                    const res = await apiFetch(`/api/cases/${encodeURIComponent(graph.case_id)}/ai-brief`, {
                      method: "POST",
                    });
                    if (!res.ok) throw new Error(`HTTP ${res.status}`);
                    const d = await res.json();
                    setCustomExecSummary(d.executive_brief || "");
                    setBriefMode(d.mode || "ai");
                  } catch (err) {
                    setErrorMsg(err instanceof Error ? err.message : "AI brief failed");
                  } finally {
                    setSynthesizingBrief(false);
                  }
                }}
                className="w-full py-1.5 px-3 rounded-lg bg-violet-600/20 hover:bg-violet-600/30 border border-violet-400/40 text-violet-200 font-medium text-xs inline-flex items-center justify-center gap-1.5 transition cursor-pointer disabled:opacity-50"
              >
                <Sparkle weight="duotone" className="w-3.5 h-3.5 text-violet-300" />
                <span>
                  {synthesizingBrief
                    ? "Synthesizing Brief..."
                    : briefMode
                    ? `AI Brief Applied (${briefMode})`
                    : "AI Synthesize Executive Brief"}
                </span>
              </button>
              <button
                type="button"
                onClick={handleExportPdf}
                disabled={exportingPdf}
                className="w-full py-2 px-3 rounded-lg bg-gradient-to-r from-[#DC2626] to-[#EA580C] hover:from-[#EF4444] hover:to-[#F97316] disabled:opacity-60 text-white font-semibold text-xs inline-flex items-center justify-center gap-2 shadow-lg transition cursor-pointer"
              >
                {exportingPdf ? (
                  <CircleNotch className="w-4 h-4 animate-spin" />
                ) : (
                  <FilePdf weight="duotone" className="w-4 h-4" />
                )}
                <span>{exportingPdf ? "Rendering A4 PDF..." : "Export PDF Report"}</span>
              </button>
              <button
                type="button"
                onClick={handleDownloadMarkdown}
                disabled={!markdownText}
                className="w-full py-1.5 px-3 rounded-lg bg-[#151C2B] hover:bg-[#1D273B] border border-white/[0.09] text-slate-100 text-xs font-medium inline-flex items-center justify-center gap-2 transition cursor-pointer disabled:opacity-50"
              >
                <FileText weight="duotone" className="w-3.5 h-3.5 text-sky-400" />
                <span>Download Markdown (.md)</span>
              </button>
              <button
                type="button"
                onClick={onExportJson}
                className="w-full py-1.5 px-3 rounded-lg bg-transparent hover:bg-white/[0.05] border border-white/[0.06] text-slate-400 hover:text-slate-200 text-xs inline-flex items-center justify-center gap-2 transition cursor-pointer"
              >
                <FileCode weight="duotone" className="w-3.5 h-3.5" />
                <span>Export JSON Bundle</span>
              </button>
            </div>
          </aside>

          {/* Right Live Centered A4 Paper Sheet Preview Desk */}
          <div className="flex-1 bg-[#111622] p-5 flex flex-col min-w-0 overflow-hidden">
            <div className="flex items-center justify-between text-[11px] font-mono-tech text-slate-400 mb-3 shrink-0">
              <span>SWISS EDITORIAL A4 PREVIEW</span>
              <div className="flex items-center gap-2">
                <span>
                  {loadingPreview ? "Updating preview..." : `${sections.length} / ${SECTION_ITEMS.length} sections`}
                </span>
                <div className="inline-flex rounded-full bg-[#0B0F17] border border-white/[0.08] p-0.5 text-[10px]">
                  <button
                    type="button"
                    onClick={() => setPreviewZoom("fit")}
                    className={`px-2 py-0.5 rounded-full transition ${
                      previewZoom === "fit" ? "bg-white/[0.12] text-slate-100" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Fit A4
                  </button>
                  <button
                    type="button"
                    onClick={() => setPreviewZoom("100")}
                    className={`px-2 py-0.5 rounded-full transition ${
                      previewZoom === "100" ? "bg-white/[0.12] text-slate-100" : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Wide
                  </button>
                </div>
              </div>
            </div>
            <div className="flex-1 overflow-auto flex justify-center items-start">
              <div
                className={`h-full rounded-sm bg-white shadow-[0_24px_60px_rgba(0,0,0,0.65)] overflow-hidden transition-all ${
                  previewZoom === "fit" ? "w-full max-w-[794px]" : "w-full"
                }`}
              >
                <iframe
                  title="Forensic Report Live A4 Preview"
                  sandbox=""
                  srcDoc={htmlPreview || "<html><body style='font-family:sans-serif;padding:24px;color:#64748B;'>Loading report preview...</body></html>"}
                  className="w-full h-full border-0 bg-white"
                />
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
