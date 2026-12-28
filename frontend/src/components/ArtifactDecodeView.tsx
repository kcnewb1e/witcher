import { useMemo, useState } from "react";
import { MagicWand, Key, Package, MagnifyingGlass, DownloadSimple } from "@phosphor-icons/react";
import { ArtifactFlowRecord } from "../types";
import { apiFetch } from "../utils/api";

interface Props {
  record: ArtifactFlowRecord;
}

export function ArtifactDecodeView({ record }: Props) {
  const [query, setQuery] = useState("");
  const q = query.trim().toLowerCase();

  const filteredStrings = useMemo(
    () => (q ? record.top_strings.filter((s) => s.toLowerCase().includes(q)) : record.top_strings),
    [q, record.top_strings]
  );

  async function downloadChild(childId: string) {
    const res = await apiFetch(
      `/api/artifacts/${encodeURIComponent(record.case_id)}/children/${encodeURIComponent(childId)}/download`
    );
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${record.case_id}_${childId}.quarantined`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="flex-1 overflow-y-auto p-5 space-y-5 bg-[#090C11]">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Strings, Deobfuscation &amp; Carved Payloads</h2>
          <p className="text-[11px] text-slate-400">All decoding layers run statically with zero code execution.</p>
        </div>
        <div className="relative w-64">
          <MagnifyingGlass className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter strings..."
            className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-[#0E131D] border border-white/[0.08] font-mono-tech text-xs text-slate-200 focus:outline-none focus:border-sky-500"
          />
        </div>
      </div>

      {/* Unpacked Payloads & Attempt Log */}
      <section className="space-y-2.5">
        <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-slate-200">
          <Package weight="duotone" className="w-4 h-4 text-emerald-400" />
          <span>Unpacked / Decrypted Payloads ({record.unpacked_children.length}) &amp; Strategy Log ({record.unpack_attempts.length})</span>
          {record.unpack_attempts.length > 0 && (() => {
            const ok = record.unpack_attempts.filter((a) => a.status === "success").length;
            const fail = record.unpack_attempts.filter((a) => a.status === "error" || a.status === "no_payload").length;
            const skip = record.unpack_attempts.filter((a) => a.status === "skipped").length;
            return (
              <span className="px-1.5 py-0.5 rounded bg-[#131823] border border-white/[0.08] font-mono-tech text-[9.5px] font-normal text-slate-300">
                {ok} ok / {fail} no-hit / {skip} skipped
              </span>
            );
          })()}
        </div>
        {record.unpacked_children.length > 0 && (
          <div className="grid sm:grid-cols-2 gap-2.5">
            {record.unpacked_children.map((ch) => (
              <div key={ch.child_id} className="bg-emerald-950/20 border border-emerald-700/50 rounded-lg p-3 space-y-1.5">
                <div className="flex items-center justify-between text-xs gap-2">
                  <span className="font-semibold text-emerald-200 truncate">{ch.method}</span>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {ch.is_known_good_lib && (
                      <span className="px-1.5 py-0.5 rounded bg-sky-950/60 border border-sky-700/60 font-mono-tech text-[9.5px] text-sky-300">
                        OSS LIB
                      </span>
                    )}
                    <span className="font-mono-tech text-[10px] text-emerald-300">{ch.risk_score}/100</span>
                  </div>
                </div>
                <div className="text-[11px] text-slate-300">{ch.file_kind} ({ch.size_bytes.toLocaleString()} B)</div>
                <div className="font-mono-tech text-[10px] text-slate-400">
                  target={ch.target || "full"} · offset={ch.offset || "0x0"} · key={ch.key || "-"} · ent {ch.entropy_before} -&gt; {ch.entropy_after}
                </div>
                <div className="text-[11px] text-slate-200">{ch.what_is_it}</div>
                {ch.has_download && (
                  <button
                    onClick={() => downloadChild(ch.child_id)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#131823] border border-emerald-700/60 hover:bg-emerald-900/40 font-mono-tech text-[10px] text-emerald-200"
                  >
                    <DownloadSimple className="w-3 h-3" />
                    <span>Download Carved Child (.quarantined)</span>
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
        {record.unpack_attempts.length > 0 && (
          <div className="bg-[#0E131D] border border-white/[0.06] rounded-lg overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#131823] text-slate-400 font-mono-tech text-[10px]">
                <tr>
                  <th className="px-3 py-2">Strategy</th>
                  <th className="px-3 py-2">Target</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">Key / Offset</th>
                  <th className="px-3 py-2">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05] font-mono-tech text-[10.5px]">
                {record.unpack_attempts.map((a, i) => (
                  <tr key={i} className={a.status === "success" ? "bg-emerald-950/20" : ""}>
                    <td className="px-3 py-1.5 text-slate-200">{a.strategy}</td>
                    <td className="px-3 py-1.5 text-slate-400">{a.target}</td>
                    <td className={`px-3 py-1.5 font-semibold ${a.status === "success" ? "text-emerald-300" : a.status === "error" ? "text-red-300" : "text-slate-400"}`}>
                      {a.status}
                    </td>
                    <td className="px-3 py-1.5 text-amber-300">{a.key || a.offset || "-"}</td>
                    <td className="px-3 py-1.5 text-slate-300 font-sans">{a.detail} ({a.suggested_by})</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Decoded layers */}
      <section className="space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
          <MagicWand weight="duotone" className="w-4 h-4 text-purple-400" />
          <span>Deobfuscated Layers ({record.decoded_layers.length})</span>
        </div>
        {record.decoded_layers.length === 0 ? (
          <div className="text-xs text-slate-500 bg-[#0E131D] border border-white/[0.06] rounded-lg p-3">
            No text obfuscation layers found (Base64 / UTF-16LE / charCode / rot13).
          </div>
        ) : (
          <div className="grid gap-2.5">
            {record.decoded_layers.map((d, i) => (
              <div key={i} className="bg-[#0E131D] border border-purple-800/40 rounded-lg overflow-hidden">
                <div className="px-3 py-1.5 bg-purple-950/30 border-b border-purple-800/30 flex items-center justify-between text-[11px]">
                  <span className="font-semibold text-purple-200">{d.layer}</span>
                  <span className="font-mono-tech text-slate-400">{d.source_ref || d.encoding || `depth ${d.nested_depth}`}</span>
                </div>
                <pre className="p-3 font-mono-tech text-[11px] text-slate-200 whitespace-pre-wrap break-all max-h-56 overflow-y-auto">
                  {d.output}
                </pre>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* XOR recovered */}
      <section className="space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
          <Key weight="duotone" className="w-4 h-4 text-amber-400" />
          <span>XOR Recovered Strings ({record.xor_recovered.length})</span>
        </div>
        {record.xor_recovered.length === 0 ? (
          <div className="text-xs text-slate-500 bg-[#0E131D] border border-white/[0.06] rounded-lg p-3">
            No single-byte XOR C2/shell strings found.
          </div>
        ) : (
          <div className="bg-[#0E131D] border border-white/[0.06] rounded-lg overflow-hidden">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#131823] text-slate-400 font-mono-tech text-[10px]">
                <tr>
                  <th className="px-3 py-2 w-24">Key</th>
                  <th className="px-3 py-2 w-24">Offset</th>
                  <th className="px-3 py-2">Recovered String</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.05] font-mono-tech text-[11px]">
                {record.xor_recovered.map((x, i) => (
                  <tr key={i}>
                    <td className="px-3 py-2 text-amber-300">{x.xor_key}</td>
                    <td className="px-3 py-2 text-slate-400">{x.offset || "-"}</td>
                    <td className="px-3 py-2 text-slate-200 break-all">{x.recovered}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Embedded carved files */}
      <section className="space-y-2.5">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
          <Package weight="duotone" className="w-4 h-4 text-cyan-400" />
          <span>Embedded File Signatures / Carves ({record.embedded_carves.length})</span>
        </div>
        {record.embedded_carves.length === 0 ? (
          <div className="text-xs text-slate-500 bg-[#0E131D] border border-white/[0.06] rounded-lg p-3">
            No embedded MZ/ELF/ZIP/PDF signatures found at internal offsets.
          </div>
        ) : (
          <div className="grid sm:grid-cols-2 gap-2.5">
            {record.embedded_carves.map((c, i) => (
              <div key={i} className="bg-[#0E131D] border border-cyan-800/40 rounded-lg p-3 space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-cyan-200">{c.magic_type}</span>
                  <span className="font-mono-tech text-[10px] text-cyan-400">{c.offset_hex}</span>
                </div>
                <div className="text-[11px] text-slate-400">{c.description}</div>
                <div className="font-mono-tech text-[10px] text-slate-500 break-all">{c.sample_ascii}</div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* High-signal strings */}
      <section className="space-y-2">
        <div className="text-xs font-semibold text-slate-200">High-Signal Strings ({filteredStrings.length})</div>
        <div className="bg-[#0E131D] border border-white/[0.06] rounded-lg p-3 font-mono-tech text-[11px] text-slate-300 space-y-1 max-h-72 overflow-y-auto">
          {filteredStrings.length === 0 ? (
            <div className="text-slate-500">No matching strings.</div>
          ) : (
            filteredStrings.map((s, i) => (
              <div key={i} className="break-all border-b border-white/[0.03] pb-1">
                {s}
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  );
}
