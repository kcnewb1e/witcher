import { Cpu, Function as FunctionIcon, Stack, WarningCircle } from "@phosphor-icons/react";
import { ArtifactFlowRecord } from "../types";

interface Props {
  record: ArtifactFlowRecord;
}

export function ArtifactStructureView({ record }: Props) {
  return (
    <div className="flex-1 overflow-y-auto p-5 space-y-5 bg-[#090C11]">
      <div>
        <h2 className="text-sm font-semibold text-slate-100">Binary Structure, Entropy, Imports &amp; Functions</h2>
        <p className="text-[11px] text-slate-400">
          {record.file_magic} | MD5: <code className="text-slate-300">{record.md5}</code>
          {record.imphash ? <> | ImpHash: <code className="text-slate-300">{record.imphash}</code></> : null}
        </p>
      </div>

      {/* Entropy Heatmap */}
      {record.entropy_profile.length > 0 && (
        <section className="bg-[#0E131D] border border-white/[0.06] rounded-lg p-4 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200 flex items-center gap-1.5">
              <Stack weight="duotone" className="w-4 h-4 text-sky-400" />
              Entropy Heatmap ({record.entropy_profile.length} chunks · overall {record.overall_entropy}/8.0)
            </span>
            <span className="font-mono-tech text-[10px] text-slate-400">Green &lt; 6.0 · Amber 6.0-7.1 · Red &gt;= 7.1 (packed/encrypted)</span>
          </div>
          <div className="flex items-end gap-0.5 h-16">
            {record.entropy_profile.map((b, i) => {
              const pct = Math.max(8, Math.round((b.entropy / 8) * 100));
              const color = b.entropy >= 7.1 ? "bg-red-500" : b.entropy >= 6.0 ? "bg-amber-400" : "bg-emerald-500/80";
              return (
                <div
                  key={i}
                  title={`offset 0x${b.offset.toString(16)} (${b.size} B) | entropy ${b.entropy}`}
                  className={`flex-1 rounded-t-sm ${color} transition-all`}
                  style={{ height: `${pct}%` }}
                />
              );
            })}
          </div>
        </section>
      )}

      {/* Sections */}
      {record.sections.length > 0 && (
        <section className="bg-[#0E131D] border border-white/[0.06] rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b border-white/[0.06] text-xs font-semibold text-slate-200">
            Sections ({record.sections.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#131823] text-slate-400 font-mono-tech text-[10px]">
                <tr>
                  <th className="px-3 py-2">Name</th>
                  <th className="px-3 py-2">Offset</th>
                  <th className="px-3 py-2">Size</th>
                  <th className="px-3 py-2">Entropy</th>
                  <th className="px-3 py-2">Flags</th>
                  <th className="px-3 py-2">Notes</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05] font-mono-tech text-[11px]">
                {record.sections.map((s, i) => (
                  <tr key={i} className={s.suspicious ? "bg-red-950/20" : ""}>
                    <td className="px-3 py-2 text-slate-100">{s.name}</td>
                    <td className="px-3 py-2 text-slate-400">0x{s.offset.toString(16)}</td>
                    <td className="px-3 py-2 text-slate-300">{s.size.toLocaleString()}</td>
                    <td className={`px-3 py-2 ${s.entropy >= 7.1 ? "text-red-300 font-bold" : "text-slate-300"}`}>{s.entropy}</td>
                    <td className="px-3 py-2 text-sky-300">{s.flags.join("") || "-"}</td>
                    <td className="px-3 py-2 text-slate-400 font-sans">
                      {s.suspicious && <WarningCircle weight="duotone" className="w-3.5 h-3.5 text-amber-400 inline mr-1" />}
                      {s.note || "-"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Exports / Constructors */}
      {record.exports.length > 0 && (
        <section className="bg-[#0E131D] border border-white/[0.06] rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b border-white/[0.06] text-xs font-semibold text-slate-200">
            Exports &amp; Constructors ({record.exports.length})
          </div>
          <div className="p-3 grid sm:grid-cols-2 lg:grid-cols-3 gap-2 font-mono-tech text-[11px]">
            {record.exports.slice(0, 30).map((e, i) => (
              <div key={i} className={`px-2.5 py-1.5 rounded border ${e.kind === "constructor" ? "bg-amber-950/30 border-amber-700/50 text-amber-200" : "bg-[#131823] border-white/[0.06] text-slate-200"}`}>
                <div className="truncate">{e.name}</div>
                <div className="text-[10px] text-slate-400">{e.kind} · {e.offset}</div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Imports */}
      {record.imports.length > 0 && (
        <section className="bg-[#0E131D] border border-white/[0.06] rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b border-white/[0.06] text-xs font-semibold text-slate-200 flex items-center gap-2">
            <Cpu weight="duotone" className="w-4 h-4 text-emerald-400" />
            <span>Imports / Modules ({record.imports.length}{record.imports.length > 120 ? ", showing first 120" : ""})</span>
          </div>
          <div className="overflow-x-auto max-h-80 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#131823] text-slate-400 font-mono-tech text-[10px] sticky top-0">
                <tr>
                  <th className="px-3 py-2">Library</th>
                  <th className="px-3 py-2">Symbol</th>
                  <th className="px-3 py-2">Category</th>
                  <th className="px-3 py-2">Capability</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05] font-mono-tech text-[11px]">
                {record.imports.slice(0, 120).map((imp, i) => (
                  <tr key={i} className={imp.mitre ? "bg-sky-950/20" : ""}>
                    <td className="px-3 py-1.5 text-slate-400">{imp.library}</td>
                    <td className="px-3 py-1.5 text-slate-100">{imp.symbol}</td>
                    <td className="px-3 py-1.5 text-sky-300">{imp.category}</td>
                    <td className="px-3 py-1.5 text-slate-300 font-sans">{imp.capability || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Functions & Call graph */}
      {record.functions.length > 0 && (
        <section className="bg-[#0E131D] border border-white/[0.06] rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b border-white/[0.06] text-xs font-semibold text-slate-200 flex items-center gap-2">
            <FunctionIcon weight="duotone" className="w-4 h-4 text-purple-400" />
            <span>Functions &amp; Call Graph ({record.functions.length})</span>
          </div>
          <div className="p-3 space-y-2">
            {record.functions.map((f, i) => (
              <div key={i} className="bg-[#131823] border border-white/[0.06] rounded-lg p-3 space-y-1">
                <div className="flex items-center justify-between text-xs font-mono-tech">
                  <span className="text-purple-200 font-semibold">{f.display_name || f.name}</span>
                  <span className="text-slate-400">{f.offset}{f.cc ? ` · cc=${f.cc}` : ""}</span>
                </div>
                {f.calls.length > 0 && (
                  <div className="text-[11px] font-mono-tech text-sky-300">
                    Calls: {f.calls.join(", ")}
                  </div>
                )}
                {f.disasm_preview && (
                  <pre className="mt-1 p-2 rounded bg-[#090C11] text-[10px] font-mono-tech text-slate-300 overflow-x-auto">
                    {f.disasm_preview}
                  </pre>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {record.inline_syscalls.length > 0 && (
        <section className="bg-[#0E131D] border border-red-800/40 rounded-lg p-4 space-y-2">
          <div className="text-xs font-semibold text-red-200">Inline x86_64 Syscalls Detected</div>
          <div className="flex flex-wrap gap-2 font-mono-tech text-[11px]">
            {record.inline_syscalls.map((sc, i) => (
              <span key={i} className="px-2.5 py-1 rounded bg-red-950/50 border border-red-700/60 text-red-200">
                #{sc.syscall_nr} {sc.name} (x{sc.count})
              </span>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
