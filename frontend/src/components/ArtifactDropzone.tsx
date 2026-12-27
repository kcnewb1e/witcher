import React, { useRef, useState } from "react";
import {
  FileArrowUp,
  Code,
  ShieldWarning,
  CircleNotch,
  Lightning,
  CheckCircle,
} from "@phosphor-icons/react";
import { ArtifactFlowRecord } from "../types";
import { apiFetch } from "../utils/api";

interface Props {
  onAnalyzed: (record: ArtifactFlowRecord) => void;
  compact?: boolean;
  onCancel?: () => void;
}

export function ArtifactDropzone({ onAnalyzed, compact = false, onCancel }: Props) {
  const [tab, setTab] = useState<"file" | "paste">("file");
  const [dragOver, setDragOver] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [snippet, setSnippet] = useState("");
  const [snippetName, setSnippetName] = useState("sample.ps1");
  const [useVt, setUseVt] = useState(false);
  const [busy, setBusy] = useState(false);
  const [stageText, setStageText] = useState("");
  const [error, setError] = useState("");
  const inputRef = useRef<HTMLInputElement | null>(null);

  async function submitAnalysis(fileToSend?: File) {
    const f = fileToSend ?? selectedFile;
    if (tab === "file" && !f) {
      setError("Pilih atau tarik 1 file terlebih dahulu.");
      return;
    }
    if (tab === "paste" && !snippet.trim()) {
      setError("Paste kode script terlebih dahulu.");
      return;
    }
    setError("");
    setBusy(true);
    setStageText("Detecting magic & parsing structure...");
    const timer = window.setTimeout(() => setStageText("Deobfuscating & building execution flow graph..."), 650);
    try {
      const form = new FormData();
      if (tab === "file" && f) {
        form.append("file", f, f.name);
        form.append("filename", f.name);
      } else {
        form.append("code_snippet", snippet);
        form.append("filename", snippetName || "snippet.txt");
      }
      form.append("use_external_hash", useVt ? "true" : "false");

      const res = await apiFetch("/api/artifacts/analyze", {
        method: "POST",
        body: form,
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        throw new Error(d.detail || `Analysis failed (HTTP ${res.status})`);
      }
      const record: ArtifactFlowRecord = await res.json();
      onAnalyzed(record);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal menganalisis file");
    } finally {
      window.clearTimeout(timer);
      setBusy(false);
      setStageText("");
    }
  }

  function handleDrop(e: React.DragEvent) {
    e.preventDefault();
    setDragOver(false);
    if (busy) return;
    const f = e.dataTransfer.files?.[0];
    if (f) {
      setTab("file");
      setSelectedFile(f);
      submitAnalysis(f);
    }
  }

  const cardWidth = compact ? "max-w-xl" : "max-w-2xl";

  return (
    <div className={`w-full ${cardWidth} bg-[#0E131D] border border-white/[0.08] rounded-xl shadow-2xl overflow-hidden`}>
      <div className="px-5 py-3.5 border-b border-white/[0.06] flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Lightning weight="duotone" className="w-4 h-4 text-sky-400" />
            <span>Analyze Any File Artifact</span>
          </h2>
          <p className="text-[11px] text-slate-400 mt-0.5">
            100% statis (zero-execution) untuk <code className="text-sky-300">.ps1</code>, <code className="text-sky-300">.js</code>, <code className="text-sky-300">.py</code>, <code className="text-sky-300">.php</code>, <code className="text-sky-300">.sh</code>, <code className="text-sky-300">.exe/.dll</code>, <code className="text-sky-300">.so/.elf/.bin</code>, Go &amp; blob tak dikenal.
          </p>
        </div>
        {onCancel && (
          <button onClick={onCancel} className="text-xs text-slate-400 hover:text-slate-100 px-2 py-1 rounded hover:bg-white/[0.06]">
            Close
          </button>
        )}
      </div>

      <div className="px-5 pt-3 flex items-center gap-2">
        <button
          onClick={() => setTab("file")}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition ${
            tab === "file" ? "bg-sky-950/60 border-sky-600 text-sky-200" : "bg-[#131823] border-white/[0.06] text-slate-400 hover:text-slate-200"
          }`}
        >
          <FileArrowUp weight="duotone" className="w-3.5 h-3.5" />
          Upload File
        </button>
        <button
          onClick={() => setTab("paste")}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition ${
            tab === "paste" ? "bg-sky-950/60 border-sky-600 text-sky-200" : "bg-[#131823] border-white/[0.06] text-slate-400 hover:text-slate-200"
          }`}
        >
          <Code weight="duotone" className="w-3.5 h-3.5" />
          Paste Script / Code
        </button>
      </div>

      <div className="p-5 space-y-3">
        {tab === "file" ? (
          <div
            onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
            onDragLeave={() => setDragOver(false)}
            onDrop={handleDrop}
            onClick={() => inputRef.current?.click()}
            className={`cursor-pointer rounded-xl border-2 border-dashed p-8 text-center transition ${
              dragOver
                ? "border-sky-400 bg-sky-950/30"
                : selectedFile
                ? "border-emerald-600/70 bg-emerald-950/20"
                : "border-[#2A354D] hover:border-sky-500/70 bg-[#090C11]/70"
            }`}
          >
            <input
              ref={inputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) setSelectedFile(f);
                e.currentTarget.value = "";
              }}
            />
            {selectedFile ? (
              <div className="space-y-1">
                <CheckCircle weight="duotone" className="w-8 h-8 text-emerald-400 mx-auto" />
                <div className="text-sm font-mono-tech text-slate-100">{selectedFile.name}</div>
                <div className="text-[11px] text-slate-400">{(selectedFile.size / 1024).toFixed(1)} KB siap dianalisis</div>
              </div>
            ) : (
              <div className="space-y-1.5">
                <FileArrowUp weight="duotone" className="w-9 h-9 text-sky-400 mx-auto" />
                <div className="text-sm font-medium text-slate-200">Tarik &amp; lepas 1 file di sini, atau klik untuk memilih</div>
                <div className="text-[11px] font-mono-tech text-slate-500">
                  Max 50 MB | Deteksi magic bytes otomatis (tidak bergantung ekstensi)
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <label className="text-[11px] text-slate-400">Nama file / ekstensi:</label>
              <input
                value={snippetName}
                onChange={(e) => setSnippetName(e.target.value)}
                placeholder="sample.ps1"
                className="px-2.5 py-1 rounded bg-[#090C11] border border-[#242D40] font-mono-tech text-xs text-slate-200 w-44"
              />
            </div>
            <textarea
              value={snippet}
              onChange={(e) => setSnippet(e.target.value)}
              rows={7}
              placeholder="Paste PowerShell, JavaScript, Python, PHP, Bash, atau payload Base64 di sini..."
              className="w-full p-3 rounded-lg bg-[#090C11] border border-[#242D40] font-mono-tech text-xs text-slate-200 focus:outline-none focus:border-sky-500"
            />
          </div>
        )}

        <div className="flex items-center justify-between pt-1">
          <label className="inline-flex items-center gap-2 text-[11px] text-slate-400 cursor-pointer">
            <input
              type="checkbox"
              checked={useVt}
              onChange={(e) => setUseVt(e.target.checked)}
              className="rounded border-slate-600"
            />
            <span>Cek reputasi hash SHA-256 ke VirusTotal (opsional)</span>
          </label>
          <button
            disabled={busy}
            onClick={() => submitAnalysis()}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-xs font-semibold text-white transition"
          >
            {busy ? <CircleNotch className="w-4 h-4 animate-spin" /> : <Lightning weight="duotone" className="w-4 h-4" />}
            <span>{busy ? "Analyzing..." : "Analyze & Build Flow"}</span>
          </button>
        </div>

        {busy && stageText && (
          <div className="text-[11px] font-mono-tech text-sky-300 bg-sky-950/30 border border-sky-800/60 px-3 py-2 rounded-lg">
            {stageText}
          </div>
        )}
        {error && (
          <div className="flex items-center gap-2 text-[11px] font-mono-tech text-red-300 bg-red-950/40 border border-red-800/60 px-3 py-2 rounded-lg">
            <ShieldWarning weight="duotone" className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>
    </div>
  );
}
