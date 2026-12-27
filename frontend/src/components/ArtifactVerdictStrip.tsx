import { useState } from "react";
import { Copy, Check, CaretDown, CaretUp, ShieldWarning, ShieldCheck, Warning, Package, CircleNotch, SealCheck } from "@phosphor-icons/react";
import { ArtifactFlowRecord } from "../types";
import { apiFetch } from "../utils/api";

interface Props {
  record: ArtifactFlowRecord;
  onRecordUpdated?: (updated: ArtifactFlowRecord) => void;
}

export function ArtifactVerdictStrip({ record, onRecordUpdated }: Props) {
  const [copied, setCopied] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [toolsOpen, setToolsOpen] = useState(false);
  const [unpackBusy, setUnpackBusy] = useState(false);
  const [deepReBusy, setDeepReBusy] = useState(false);
  const autoLog: string[] = Array.isArray(record.header_meta?.auto_pipeline_log)
    ? (record.header_meta.auto_pipeline_log as string[])
    : [];
  const autoDone = Boolean(record.header_meta?.auto_pipeline_completed);

  async function triggerDeepRe() {
    setDeepReBusy(true);
    try {
      const res = await apiFetch(`/api/artifacts/${encodeURIComponent(record.case_id)}/deep-re?use_ghidra=true`, {
        method: "POST",
      });
      if (res.ok) {
        onRecordUpdated?.(await res.json());
      }
    } finally {
      setDeepReBusy(false);
    }
  }

  async function triggerAutoUnpack() {
    setUnpackBusy(true);
    try {
      const res = await apiFetch(`/api/artifacts/${encodeURIComponent(record.case_id)}/unpack`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ use_ai_strategist: true }),
      });
      if (res.ok) {
        onRecordUpdated?.(await res.json());
      }
    } finally {
      setUnpackBusy(false);
    }
  }

  const isHigh = record.risk_score >= 75;
  const isMed = record.risk_score >= 45 && !isHigh;
  const badgeStyle = isHigh
    ? "bg-red-950/70 border-red-700 text-red-300"
    : isMed
    ? "bg-amber-950/70 border-amber-700 text-amber-300"
    : "bg-emerald-950/70 border-emerald-700 text-emerald-300";
  const Icon = isHigh ? ShieldWarning : isMed ? Warning : ShieldCheck;

  function copySha() {
    navigator.clipboard?.writeText(record.sha256);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1200);
  }

  const signerCn = record.signature_info?.signer_cn;
  const sigVerified = Boolean(record.signature_info?.signature_verified && record.signature_info?.digest_verified);
  const sigInvalid = Boolean(
    record.signature_info?.present &&
      !sigVerified &&
      ["signature_invalid", "digest_mismatch", "verification_error"].includes(record.signature_info?.status || "")
  );
  const knownLib = record.known_good_lib;

  return (
    <div className="shrink-0 bg-[#0D111A] border-b border-white/[0.07] px-4 py-2 text-xs">
      <div className="flex flex-wrap items-center gap-2 justify-between">
        <div className="flex items-center gap-2 min-w-0 flex-wrap">
          <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md border font-mono-tech text-[11px] font-bold shrink-0 ${badgeStyle}`}>
            <Icon weight="duotone" className="w-3.5 h-3.5" />
            {record.verdict} · {record.risk_score}/100
          </span>
          <span className="px-2 py-0.5 rounded bg-[#151C2B] border border-white/[0.08] font-mono-tech text-[10px] text-sky-300 shrink-0">
            {record.file_kind}
          </span>
          {record.arch && (
            <span className="px-2 py-0.5 rounded bg-[#151C2B] border border-white/[0.08] font-mono-tech text-[10px] text-slate-300 shrink-0">
              {record.arch}
            </span>
          )}
          <span className="px-2 py-0.5 rounded bg-[#151C2B] border border-white/[0.08] font-mono-tech text-[10px] text-slate-300 shrink-0">
            Ent {record.overall_entropy}
          </span>
          {record.packer_report?.detected && (
            <span
              className={`px-2 py-0.5 rounded font-mono-tech text-[10px] border shrink-0 ${
                record.packer_report.is_static_blind_spot
                  ? "bg-red-950/60 border-red-700/70 text-red-300"
                  : "bg-amber-950/60 border-amber-700/70 text-amber-300"
              }`}
              title={record.packer_report.static_limit_reason || ""}
            >
              Packer: {record.packer_report.protector}
            </span>
          )}
          {record.packer_report?.masquerade_hint && !signerCn && (
            <span
              className="px-2 py-0.5 rounded bg-red-950/60 border border-red-700/70 font-mono-tech text-[10px] text-red-300 shrink-0"
              title={record.packer_report.masquerade_hint.reason}
            >
              Unsigned Masquerade
            </span>
          )}
          {knownLib && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-700/70 font-mono-tech text-[10px] text-emerald-300 shrink-0">
              <SealCheck weight="duotone" className="w-3 h-3" />
              OSS: {knownLib.name}
            </span>
          )}
          {signerCn && (
            <span
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded font-mono-tech text-[10px] shrink-0 border ${
                sigVerified
                  ? "bg-sky-950/60 border-sky-700/70 text-sky-200"
                  : sigInvalid
                  ? "bg-red-950/60 border-red-700/70 text-red-300"
                  : "bg-slate-900/60 border-slate-700/70 text-slate-300"
              }`}
              title={record.signature_info?.verified_note || ""}
            >
              <SealCheck weight="duotone" className="w-3 h-3" />
              {sigVerified ? "Signed (verified): " : sigInvalid ? "Signed (INVALID): " : "Signed (unverified): "}
              {signerCn}
            </span>
          )}
          {!signerCn && sigInvalid && (
            <span
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-red-950/60 border border-red-700/70 font-mono-tech text-[10px] text-red-300 shrink-0"
              title={record.signature_info?.verified_note || ""}
            >
              <SealCheck weight="duotone" className="w-3 h-3" />
              Authenticode INVALID
            </span>
          )}
          {record.duplicate_of_case_id && (
            <span className="px-2 py-0.5 rounded bg-amber-950/60 border border-amber-700/60 font-mono-tech text-[10px] text-amber-300 shrink-0">
              Dup of #{record.duplicate_of_case_id}
            </span>
          )}
          <button
            onClick={copySha}
            title="Copy SHA-256"
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#151C2B] border border-white/[0.08] hover:border-sky-600 font-mono-tech text-[10px] text-slate-400 hover:text-slate-200 shrink-0"
          >
            {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
            <span>sha256:{record.sha256.slice(0, 10)}</span>
          </button>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {autoDone && (
            <span
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-700/70 font-mono-tech text-[10px] text-emerald-300"
              title={autoLog.join(" -> ")}
            >
              <Check className="w-3 h-3" />
              Auto-Pipeline Done
            </span>
          )}
          {record.unpacked_children.length > 0 && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-700 font-mono-tech text-[10px] text-emerald-300">
              <Package className="w-3 h-3" />
              {record.unpacked_children.length} unpacked
            </span>
          )}
          {record.has_raw_blob && (
            <div className="relative">
              <button
                onClick={() => setToolsOpen((v) => !v)}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#151C2B] border border-white/[0.1] hover:border-sky-600 font-mono-tech text-[10px] text-slate-300 hover:text-white"
              >
                <Package className="w-3 h-3" />
                <span>Tools</span>
                <CaretDown className="w-2.5 h-2.5" />
              </button>
              {toolsOpen && (
                <div className="absolute right-0 mt-1 w-40 rounded-md bg-[#0F1623] border border-white/[0.12] shadow-xl z-30 py-1">
                  <button
                    disabled={unpackBusy}
                    onClick={() => {
                      setToolsOpen(false);
                      triggerAutoUnpack();
                    }}
                    className="w-full text-left px-3 py-1.5 text-[10.5px] font-mono-tech text-sky-300 hover:bg-white/[0.06] disabled:opacity-50 flex items-center gap-1.5"
                  >
                    {unpackBusy ? <CircleNotch className="w-3 h-3 animate-spin" /> : <Package className="w-3 h-3" />}
                    <span>{unpackBusy ? "Unpacking..." : "Re-run Unpack + AI"}</span>
                  </button>
                  <button
                    disabled={deepReBusy}
                    onClick={() => {
                      setToolsOpen(false);
                      triggerDeepRe();
                    }}
                    className="w-full text-left px-3 py-1.5 text-[10.5px] font-mono-tech text-purple-300 hover:bg-white/[0.06] disabled:opacity-50 flex items-center gap-1.5"
                  >
                    {deepReBusy ? <CircleNotch className="w-3 h-3 animate-spin" /> : <Package className="w-3 h-3" />}
                    <span>{deepReBusy ? "Ghidra/r2..." : "Re-run Deep RE"}</span>
                  </button>
                </div>
              )}
            </div>
          )}
          <button
            onClick={() => {
              setToolsOpen(false);
              setExpanded((v) => !v);
            }}
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#151C2B] border border-white/[0.08] hover:border-sky-600 text-[10.5px] font-mono-tech text-sky-300 hover:text-sky-200 shrink-0"
          >
            <span>{expanded ? "Collapse" : `Expand ${record.what_it_does.length} steps`}</span>
            {expanded ? <CaretUp className="w-3 h-3" /> : <CaretDown className="w-3 h-3" />}
          </button>
        </div>
      </div>

      <p className={`mt-1 text-[11.5px] text-slate-300 leading-snug ${expanded ? "" : "line-clamp-1"}`}>
        <span className="text-slate-500 font-mono-tech mr-1.5">FILE:</span>
        {record.what_is_it}
      </p>

      {expanded && (
        <div className="mt-2 pt-2 border-t border-white/[0.06] space-y-2">
          {record.what_it_does.length > 0 && (
            <ol className="grid gap-1 text-[11px] text-slate-300 list-decimal list-inside">
              {record.what_it_does.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          )}
          {Array.isArray(record.risk_breakdown) && record.risk_breakdown.length > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {record.risk_breakdown.map((rb, i) => (
                <span
                  key={i}
                  className={`px-2 py-0.5 rounded font-mono-tech text-[10px] border ${
                    rb.delta < 0
                      ? "bg-emerald-950/40 border-emerald-800/60 text-emerald-300"
                      : rb.delta >= 14
                      ? "bg-red-950/40 border-red-800/60 text-red-300"
                      : "bg-[#131823] border-white/[0.08] text-slate-300"
                  }`}
                >
                  {rb.delta >= 0 ? `+${rb.delta}` : rb.delta} {rb.signal}
                </span>
              ))}
            </div>
          )}
          {Array.isArray((record.header_meta as Record<string, unknown>)?.pipeline_stages) && (
            <div className="flex flex-wrap gap-1.5 pt-1 border-t border-white/[0.05]">
              <span className="text-[9.5px] font-mono-tech text-slate-500 uppercase self-center mr-1">Pipeline:</span>
              {((record.header_meta as Record<string, unknown>).pipeline_stages as Array<{ stage: string; status: string; detail: string }>).map((ps, i) => (
                <span
                  key={i}
                  title={ps.detail}
                  className={`px-1.5 py-0.5 rounded font-mono-tech text-[9.5px] border ${
                    ps.status === "alert"
                      ? "bg-amber-950/50 border-amber-700/70 text-amber-300"
                      : ps.status === "ran" || ps.status === "ok"
                      ? "bg-sky-950/40 border-sky-800/60 text-sky-300"
                      : "bg-[#131823] border-white/[0.06] text-slate-500"
                  }`}
                >
                  {ps.stage}: {ps.detail || ps.status}
                </span>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
