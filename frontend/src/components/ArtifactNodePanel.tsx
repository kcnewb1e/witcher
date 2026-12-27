import { useMemo, useState } from "react";
import {
  X,
  Sparkle,
  CircleNotch,
  ShieldCheck,
  Code,
  MagicWand,
  Copy,
  Check,
  ArrowsOutSimple,
  ArrowsInSimple,
  CaretDown,
  CaretUp,
} from "@phosphor-icons/react";
import { ArtifactFlowRecord, GraphNode } from "../types";
import { apiFetch } from "../utils/api";

interface Props {
  caseId: string;
  node: GraphNode;
  record?: ArtifactFlowRecord;
  onRecordUpdated?: (updated: ArtifactFlowRecord) => void;
  onClose: () => void;
}

interface ReadableMeta {
  original_name?: string;
  suggested_name?: string;
  purpose?: string;
  flow_direction?: string;
  patterns?: string[];
  variable_map?: Array<{ old: string; new: string; meaning: string }>;
  readable_code?: string;
  mode?: string;
  confidence?: string;
}

function quickCleanPseudoC(raw: string): string {
  if (!raw) return "";
  let txt = raw
    .replace(/LOCK\(\);\s*([\s\S]*?)\s*UNLOCK\(\);/g, (_m, body) => {
      const hit = String(body).match(/\*([A-Za-z0-9_]+)/);
      return `atomic_increment(${hit ? hit[1] : "ref_count"}); // shared_ptr refcount++`;
    })
    .replace(/\bundefined8\b/g, "u64")
    .replace(/\bundefined4\b/g, "u32")
    .replace(/\bundefined2\b/g, "u16")
    .replace(/\bundefined1\b/g, "u8")
    .replace(/\bundefined\s+\*\*\*/g, "vtable_t*")
    .replace(/\bundefined\s+\*/g, "ptr_t")
    .replace(/\b__thiscall\b\s*/g, "");

  let skippedSeh = false;
  const lines: string[] = [];
  for (const ln of txt.split("\n")) {
    if (/^\s*(?:u32|u64|int|void\s*\*|u8\s*\*)\s+(?:extraout_[A-Z0-9]+|in_[A-Z0-9]+|puStack_c|local_10|local_8)\s*;\s*$/.test(ln)) {
      continue;
    }
    if (/^\s*(?:puStack_c\s*=\s*&LAB_|local_10\s*=\s*ExceptionList;|ExceptionList\s*=\s*&local_10;|local_8\s*=\s*0x|local_8\._\d+_\d+_\s*=)/.test(ln)) {
      if (!skippedSeh) {
        lines.push("  // [MSVC SEH exception frame setup omitted]");
        skippedSeh = true;
      }
      continue;
    }
    let out = ln
      .replace(/\*\(vtable_t\*\)\s*(this|\([^)]+\))\s*=\s*&(PTR_FUN_[0-9A-Fa-f]+)\s*;/g, "$1->vtable = &$2; // C++ vtable")
      .replace(/\*\((?:u32|u64|u16|u8|int|void\s*\*)\s*\*\)\(\(int\)this\s*\+\s*(0x[0-9a-fA-F]+|\d+)\)/g, "this->field_$1");
    if (out.includes("__Mtx_init_in_situ(")) out += " // init std::mutex";
    lines.push(out);
  }
  return lines.join("\n").trim();
}

function renderCodeLine(line: string, idx: number) {
  const cIdx = line.indexOf("//");
  const codePart = cIdx >= 0 ? line.slice(0, cIdx) : line;
  const commentPart = cIdx >= 0 ? line.slice(cIdx) : "";
  const isPureComment = cIdx >= 0 && codePart.trim() === "";

  if (isPureComment) {
    return (
      <div key={idx} className="text-slate-500 italic leading-[1.65]">
        {line || " "}
      </div>
    );
  }

  const tokens = codePart.split(/(\b(?:if|else|return|while|for|void|int|char|u8|u16|u32|u64|ptr_t|vtable_t)\b|\bFUN_[0-9A-Fa-f]+\b|\batomic_increment\b|\b0x[0-9A-Fa-f]+\b)/g);
  return (
    <div key={idx} className="leading-[1.65]">
      {tokens.map((tok, i) => {
        if (/^(?:if|else|return|while|for)$/.test(tok)) {
          return <span key={i} className="text-violet-300 font-semibold">{tok}</span>;
        }
        if (/^(?:void|int|char|u8|u16|u32|u64|ptr_t|vtable_t)$/.test(tok)) {
          return <span key={i} className="text-sky-300">{tok}</span>;
        }
        if (/^(?:FUN_[0-9A-Fa-f]+|atomic_increment)$/.test(tok)) {
          return <span key={i} className="text-amber-200">{tok}</span>;
        }
        if (/^0x[0-9A-Fa-f]+$/.test(tok)) {
          return <span key={i} className="text-emerald-300/90">{tok}</span>;
        }
        return <span key={i} className="text-slate-200">{tok}</span>;
      })}
      {commentPart && <span className="text-emerald-500/75 italic">{commentPart}</span>}
      {codePart === "" && commentPart === "" ? " " : null}
    </div>
  );
}

export function ArtifactNodePanel({ caseId, node, record, onRecordUpdated, onClose }: Props) {
  const [busy, setBusy] = useState(false);
  const [beautifyBusy, setBeautifyBusy] = useState(false);
  const [beautifyErr, setBeautifyErr] = useState("");
  const [codeView, setCodeView] = useState<"readable" | "raw">("readable");
  const [wideMode, setWideMode] = useState(false);
  const [varsOpen, setVarsOpen] = useState(true);
  const [copiedCode, setCopiedCode] = useState(false);
  const [unpackBusy, setUnpackBusy] = useState(false);
  const [unpackMsg, setUnpackMsg] = useState("");
  const [aiNote, setAiNote] = useState<string>("");
  const [showCustom, setShowCustom] = useState(false);
  const [recipeStrategy, setRecipeStrategy] = useState("xor_hex");
  const [recipeTarget, setRecipeTarget] = useState("full");
  const [recipeOffset, setRecipeOffset] = useState("0x0");
  const [recipeKey, setRecipeKey] = useState("");

  const isPackedLike = Boolean(
    node.metadata?.is_packed_node ||
      /(?:packed|carve|xor|decode|unp:)/i.test(node.id) ||
      node.badges.some((b) => /^(?:PACKED|CARVED|XOR|DECODED|UNPACKED)$/i.test(b))
  );

  const isFuncNode = Boolean(
    node.id.startsWith("gh:") ||
      node.id.startsWith("art:fn:") ||
      node.badges.some((b) => /^(?:GHIDRA|FUNC)$/i.test(b))
  );

  const visibleEvidence = node.evidence.filter((ev) => {
    const content = (ev.raw_line || ev.snippet || "").trim();
    return content !== "" && content.toLowerCase() !== "calls:";
  });

  const readableMeta = (node.metadata?.readable_re || null) as ReadableMeta | null;
  const origName = typeof node.metadata?.original_name === "string" ? node.metadata.original_name : "";
  const primaryRawCode = visibleEvidence[0]?.raw_line || visibleEvidence[0]?.snippet || "";
  const hasPseudoC =
    isFuncNode &&
    primaryRawCode.length > 40 &&
    (primaryRawCode.includes("{") || primaryRawCode.includes("FUN_") || primaryRawCode.includes("undefined"));

  const quickCleaned = useMemo(() => (hasPseudoC ? quickCleanPseudoC(primaryRawCode) : ""), [hasPseudoC, primaryRawCode]);
  const flowSteps = useMemo(() => {
    const rawFlow = readableMeta?.flow_direction || "";
    if (!rawFlow) return [];
    return rawFlow
      .split(/\s*->\s*/)
      .map((s) => s.trim())
      .filter(Boolean);
  }, [readableMeta?.flow_direction]);

  const riskTier = typeof node.metadata?.risk_tier === "string" ? node.metadata.risk_tier : "";
  const tierColor =
    riskTier === "high"
      ? "bg-red-950/60 border-red-700/60 text-red-300"
      : riskTier === "medium"
      ? "bg-amber-950/60 border-amber-700/60 text-amber-300"
      : "bg-slate-800/60 border-slate-600/60 text-slate-300";

  function copyCode(text: string) {
    navigator.clipboard?.writeText(text);
    setCopiedCode(true);
    window.setTimeout(() => setCopiedCode(false), 1200);
  }

  async function runBeautify() {
    setBeautifyBusy(true);
    setBeautifyErr("");
    try {
      const res = await apiFetch(
        `/api/artifacts/${encodeURIComponent(caseId)}/beautify-func/${encodeURIComponent(node.id)}`,
        { method: "POST" }
      );
      if (!res.ok) {
        const d = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        setBeautifyErr(d.detail || `Beautify failed (${res.status})`);
        return;
      }
      const updated: ArtifactFlowRecord = await res.json();
      onRecordUpdated?.(updated);
      setCodeView("readable");
    } catch (err) {
      setBeautifyErr(err instanceof Error ? err.message : "Failed to beautify pseudocode");
    } finally {
      setBeautifyBusy(false);
    }
  }

  async function runUnpack(customRecipe?: Record<string, unknown>) {
    setUnpackBusy(true);
    setUnpackMsg("");
    try {
      const res = await apiFetch(`/api/artifacts/${encodeURIComponent(caseId)}/unpack`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(customRecipe ? { recipe: customRecipe, use_ai_strategist: false } : { use_ai_strategist: true }),
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        setUnpackMsg(d.detail || `Unpack failed (HTTP ${res.status})`);
        return;
      }
      const updated: ArtifactFlowRecord = await res.json();
      onRecordUpdated?.(updated);
      const count = updated.unpacked_children.length;
      setUnpackMsg(
        count > 0
          ? `DAG diperbarui: ${count} payload ter-unpack (${updated.flow_graph.nodes.length} nodes).`
          : `Selesai (${updated.unpack_attempts.length} strategi dicoba), belum menemukan payload plaintext.`
      );
    } catch (err) {
      setUnpackMsg(err instanceof Error ? err.message : "Unpack request failed");
    } finally {
      setUnpackBusy(false);
    }
  }

  async function handleExplain() {
    setBusy(true);
    try {
      const res = await apiFetch(
        `/api/artifacts/${encodeURIComponent(caseId)}/explain-node/${encodeURIComponent(node.id)}`,
        { method: "POST" }
      );
      if (res.ok) {
        const d = await res.json();
        setAiNote(d.summary || d.explanation || JSON.stringify(d));
      } else {
        setAiNote(`AI explain unavailable (HTTP ${res.status})`);
      }
    } catch (err) {
      setAiNote(err instanceof Error ? err.message : "Failed to explain node");
    } finally {
      setBusy(false);
    }
  }

  const stageMap: Record<string, string> = {
    "Initial Access": "ENTRY",
    "Post-Exploit": "LIBS / UNPACK",
    "Privilege Escalation": "FUNCTIONS",
    "Lateral Movement": "EXECUTION API",
    Persistence: "CAPABILITIES",
    Exfiltration: "TARGETS / NETWORK",
  };
  const stageDisplay = stageMap[node.stage] || node.stage;

  return (
    <aside
      className={`${
        wideMode ? "w-[680px]" : "w-[460px]"
      } max-w-[60vw] shrink-0 bg-[#0D121B] border-l border-white/[0.08] flex flex-col overflow-hidden text-xs transition-[width] duration-200`}
    >
      {/* Header */}
      <div className="px-5 py-3.5 border-b border-white/[0.07] flex items-start justify-between gap-3 bg-[#101622]">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-mono-tech text-[10px] tracking-wide text-sky-400 uppercase font-semibold">
              {stageDisplay}
            </span>
            {riskTier && (
              <span className={`px-1.5 py-0.5 rounded border font-mono-tech text-[9px] uppercase ${tierColor}`}>
                {riskTier}
              </span>
            )}
          </div>
          <h3 className="text-[14px] font-semibold text-slate-100 break-words mt-1 leading-snug">
            {node.label}
          </h3>
          {(node.subtitle || origName) && (
            <div className="text-[11px] text-slate-400 break-words mt-0.5 font-mono-tech">
              {node.subtitle || `orig: ${origName}`}
            </div>
          )}
        </div>
        <div className="flex items-center gap-1 shrink-0">
          {hasPseudoC && (
            <button
              onClick={() => setWideMode((v) => !v)}
              title={wideMode ? "Compact panel" : "Expand panel for easier code reading"}
              className="p-1.5 rounded-md hover:bg-white/[0.08] text-slate-400 hover:text-slate-100 transition"
            >
              {wideMode ? <ArrowsInSimple className="w-4 h-4" /> : <ArrowsOutSimple className="w-4 h-4" />}
            </button>
          )}
          <button
            onClick={onClose}
            className="p-1.5 rounded-md hover:bg-white/[0.08] text-slate-400 hover:text-slate-100 transition"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 overflow-y-auto px-5 py-4 space-y-5">
        {/* Badges */}
        <div className="flex flex-wrap gap-1.5">
          {node.badges.map((b, i) => (
            <span
              key={i}
              className="px-2 py-0.5 rounded-md bg-[#161D2C] border border-white/[0.08] font-mono-tech text-[10px] text-slate-300"
            >
              {b}
            </span>
          ))}
          {readableMeta?.patterns?.slice(0, 3).map((pt, i) => (
            <span
              key={`pt-${i}`}
              className="px-2 py-0.5 rounded-md bg-emerald-950/45 border border-emerald-700/50 font-mono-tech text-[10px] text-emerald-300"
            >
              {pt}
            </span>
          ))}
          {node.ttp.mitre.map((m) => (
            <span
              key={m}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-sky-950/60 border border-sky-700/60 font-mono-tech text-[10px] text-sky-300"
            >
              <ShieldCheck className="w-3 h-3" />
              MITRE {m}
            </span>
          ))}
        </div>

        {/* Purpose & Flow */}
        <section className="bg-[#121926] border border-white/[0.07] rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[10px] font-mono-tech tracking-wider text-slate-400 uppercase font-semibold">
              Mau Apa &amp; Kemana?
            </span>
            {readableMeta?.mode && (
              <span className="px-2 py-0.5 rounded-full bg-white/[0.05] border border-white/[0.07] font-mono-tech text-[9.5px] text-sky-300">
                {readableMeta.mode}
              </span>
            )}
          </div>
          <p className="text-[12.5px] text-slate-200 leading-relaxed">
            {readableMeta?.purpose || node.ai_rationale || "Node teridentifikasi dari analisis statis artefak."}
          </p>

          {flowSteps.length > 0 && (
            <div className="pt-2.5 border-t border-white/[0.06] space-y-2">
              <div className="text-[9.5px] font-mono-tech text-slate-500 uppercase tracking-wider">
                Alur Eksekusi
              </div>
              <ol className="space-y-1.5">
                {flowSteps.map((step, i) => (
                  <li key={i} className="flex items-start gap-2 text-[11px] leading-snug">
                    <span className="w-4 h-4 rounded-full bg-sky-950 border border-sky-700/70 text-sky-300 font-mono-tech text-[9px] flex items-center justify-center shrink-0 mt-0.5">
                      {i + 1}
                    </span>
                    <span className="text-slate-300 font-mono-tech text-[10.5px]">{step}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}
        </section>

        {/* Variable Map (clean stacked rows, zero cramped inline wrapping) */}
        {readableMeta?.variable_map && readableMeta.variable_map.length > 0 && (
          <section className="bg-[#121926] border border-white/[0.07] rounded-xl overflow-hidden">
            <button
              type="button"
              onClick={() => setVarsOpen((v) => !v)}
              className="w-full px-4 py-2.5 flex items-center justify-between text-[10px] font-mono-tech tracking-wider text-slate-300 uppercase hover:bg-white/[0.03] transition"
            >
              <span>Variable Map ({readableMeta.variable_map.length} renamed)</span>
              {varsOpen ? <CaretUp className="w-3.5 h-3.5 text-slate-400" /> : <CaretDown className="w-3.5 h-3.5 text-slate-400" />}
            </button>
            {varsOpen && (
              <div className="divide-y divide-white/[0.05] border-t border-white/[0.06] max-h-60 overflow-y-auto">
                {readableMeta.variable_map.map((vm, i) => (
                  <div key={i} className="px-4 py-2.5 space-y-0.5 hover:bg-white/[0.02]">
                    <div className="flex items-center gap-2 font-mono-tech text-[11px]">
                      <span className="text-slate-400 line-through">{vm.old}</span>
                      <span className="text-slate-600">-&gt;</span>
                      <span className="text-emerald-300 font-semibold">{vm.new}</span>
                    </div>
                    {vm.meaning && (
                      <div className="text-[11px] text-slate-400 leading-snug">{vm.meaning}</div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Code Viewer */}
        {visibleEvidence.length > 0 && (
          <section className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[10px] font-mono-tech tracking-wider text-slate-400 uppercase font-semibold">
                <Code className="w-3.5 h-3.5" />
                <span>{hasPseudoC ? "Pseudocode Decompiler" : "Static Evidence"}</span>
              </div>
              {hasPseudoC && (
                <div className="inline-flex rounded-md border border-white/[0.1] overflow-hidden text-[10px] font-mono-tech">
                  <button
                    onClick={() => setCodeView("readable")}
                    className={`px-2.5 py-1 transition ${
                      codeView === "readable"
                        ? "bg-emerald-700/70 text-emerald-50 font-semibold"
                        : "bg-[#131A27] text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Readable
                  </button>
                  <button
                    onClick={() => setCodeView("raw")}
                    className={`px-2.5 py-1 transition ${
                      codeView === "raw"
                        ? "bg-sky-700/70 text-sky-50 font-semibold"
                        : "bg-[#131A27] text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    Raw C
                  </button>
                </div>
              )}
            </div>

            {visibleEvidence.map((ev, i) => {
              const rawText = ev.raw_line || ev.snippet;
              const showReadable = hasPseudoC && i === 0 && codeView === "readable";
              const displayText = showReadable
                ? readableMeta?.readable_code || quickCleaned || rawText
                : rawText;
              const lines = displayText.split("\n");

              return (
                <div key={i} className="bg-[#080B11] border border-white/[0.08] rounded-xl overflow-hidden shadow-inner">
                  <div className="px-3.5 py-2 bg-[#121824] border-b border-white/[0.06] font-mono-tech text-[10px] text-slate-400 flex items-center justify-between gap-2">
                    <span className="truncate">{ev.source}{ev.line_start ? `:${ev.line_start}` : ""}</span>
                    <div className="flex items-center gap-2 shrink-0">
                      {showReadable && (
                        <span className="px-1.5 py-0.5 rounded bg-emerald-950/60 border border-emerald-800/60 text-[9px] text-emerald-300">
                          {readableMeta?.mode ? `renamed` : "auto-clean"}
                        </span>
                      )}
                      <button
                        onClick={() => copyCode(displayText)}
                        title="Copy code"
                        className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded hover:bg-white/[0.08] text-slate-400 hover:text-slate-100"
                      >
                        {copiedCode ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      </button>
                    </div>
                  </div>
                  <div className="p-3.5 font-mono-tech text-[11px] overflow-x-auto max-h-96 overflow-y-auto whitespace-pre">
                    {hasPseudoC && i === 0
                      ? lines.map((ln, li) => renderCodeLine(ln, li))
                      : <div className="text-slate-200 whitespace-pre-wrap break-words leading-relaxed">{displayText}</div>}
                  </div>
                </div>
              );
            })}
          </section>
        )}

        {/* Primary Actions Row */}
        <div className="pt-1 space-y-2">
          <div className={`grid ${hasPseudoC ? "grid-cols-2" : "grid-cols-1"} gap-2`}>
            {hasPseudoC && (
              <button
                disabled={beautifyBusy}
                onClick={runBeautify}
                className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-700 hover:bg-emerald-600 disabled:opacity-50 text-[11.5px] font-semibold text-white transition"
              >
                {beautifyBusy ? <CircleNotch className="w-4 h-4 animate-spin" /> : <MagicWand weight="duotone" className="w-4 h-4" />}
                <span>{beautifyBusy ? "Renaming..." : "Beautify (AI)"}</span>
              </button>
            )}
            <button
              disabled={busy}
              onClick={handleExplain}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-purple-700/85 hover:bg-purple-600 disabled:opacity-50 text-[11.5px] font-semibold text-white transition"
            >
              {busy ? <CircleNotch className="w-4 h-4 animate-spin" /> : <Sparkle weight="duotone" className="w-4 h-4" />}
              <span>{busy ? "Analyzing..." : "AI Explain"}</span>
            </button>
          </div>
          {beautifyErr && (
            <div className="text-[11px] font-mono-tech text-red-300 bg-red-950/30 border border-red-800/50 rounded-lg p-2">
              {beautifyErr}
            </div>
          )}
        </div>

        {/* Unpack Lab (only on packed/carved/encoded nodes) */}
        {isPackedLike && (
          <div className="space-y-2.5 pt-3 border-t border-white/[0.07]">
            <div className="text-[10px] font-mono-tech text-sky-400 uppercase tracking-wider font-semibold">
              Unpack &amp; Decrypt Lab (Safe Static)
            </div>
            <button
              disabled={unpackBusy || !record?.has_raw_blob}
              onClick={() => runUnpack()}
              className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-sky-700 hover:bg-sky-600 disabled:opacity-40 text-xs font-semibold text-white transition"
            >
              {unpackBusy ? <CircleNotch className="w-4 h-4 animate-spin" /> : <Sparkle weight="duotone" className="w-4 h-4" />}
              <span>{unpackBusy ? "Unpacking..." : "Auto-Unpack + AI Strategist"}</span>
            </button>
            <button
              type="button"
              onClick={() => setShowCustom((v) => !v)}
              className="w-full text-[11px] font-mono-tech text-slate-400 hover:text-sky-300 text-left"
            >
              {showCustom ? "- Hide custom recipe" : "+ Try custom XOR / RC4 / Zlib / Base64 recipe"}
            </button>
            {showCustom && (
              <div className="bg-[#121926] border border-white/[0.07] rounded-lg p-3 space-y-2 text-[11px]">
                <select
                  value={recipeStrategy}
                  onChange={(e) => setRecipeStrategy(e.target.value)}
                  className="w-full px-2 py-1.5 rounded bg-[#090C11] border border-[#242D40] font-mono-tech text-slate-200"
                >
                  <option value="xor_hex">xor_hex (hex key)</option>
                  <option value="xor_utf8">xor_utf8 (text key)</option>
                  <option value="rc4_hex">rc4_hex (hex key)</option>
                  <option value="rc4_utf8">rc4_utf8 (text key)</option>
                  <option value="add_byte">add_byte (delta 0x01..0xff)</option>
                  <option value="zlib_offset">zlib_offset</option>
                  <option value="gzip_offset">gzip_offset</option>
                  <option value="base64_offset">base64_offset</option>
                  <option value="extract_resource">extract_resource</option>
                  <option value="slice_raw">slice_raw</option>
                </select>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    value={recipeTarget}
                    onChange={(e) => setRecipeTarget(e.target.value)}
                    placeholder="full / .rsrc / overlay"
                    className="px-2 py-1.5 rounded bg-[#090C11] border border-[#242D40] font-mono-tech text-slate-200"
                  />
                  <input
                    value={recipeOffset}
                    onChange={(e) => setRecipeOffset(e.target.value)}
                    placeholder="offset 0x0"
                    className="px-2 py-1.5 rounded bg-[#090C11] border border-[#242D40] font-mono-tech text-slate-200"
                  />
                </div>
                <input
                  value={recipeKey}
                  onChange={(e) => setRecipeKey(e.target.value)}
                  placeholder="key / delta (e.g. 5a or secret)"
                  className="w-full px-2 py-1.5 rounded bg-[#090C11] border border-[#242D40] font-mono-tech text-slate-200"
                />
                <button
                  disabled={unpackBusy || !record?.has_raw_blob}
                  onClick={() =>
                    runUnpack({
                      strategy: recipeStrategy,
                      target: recipeTarget || "full",
                      offset: recipeOffset || "0x0",
                      key: recipeKey,
                    })
                  }
                  className="w-full py-1.5 rounded bg-emerald-700 hover:bg-emerald-600 disabled:opacity-40 text-white font-semibold"
                >
                  Run Recipe &amp; Update DAG
                </button>
              </div>
            )}
            {unpackMsg && (
              <div className="text-[11px] font-mono-tech bg-sky-950/30 border border-sky-800/50 text-sky-200 p-2.5 rounded-lg">
                {unpackMsg}
              </div>
            )}
          </div>
        )}

        {aiNote && (
          <div className="bg-purple-950/30 border border-purple-700/50 rounded-xl p-3.5 text-[11.5px] text-purple-100 leading-relaxed whitespace-pre-wrap">
            {aiNote}
          </div>
        )}
      </div>
    </aside>
  );
}
