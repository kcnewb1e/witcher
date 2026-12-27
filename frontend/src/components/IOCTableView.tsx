import React, { useEffect, useRef, useState } from "react";
import {
  Copy,
  Check,
  ArrowLeft,
  Crosshair,
  GlobeHemisphereWest,
  Skull,
  Eye,
  MagnifyingGlass,
  DownloadSimple,
  ShieldSlash,
  CloudArrowUp,
  Link,
  ShieldWarning,
} from "@phosphor-icons/react";
import { CaseRelationsResult, ForensicGraph, GraphNode, IPEnrichResult } from "../types";
import { apiFetch } from "../utils/api";
import { animateStaggerIn } from "../utils/motion";

interface Props {
  graph: ForensicGraph;
  onInspectNode: (node: GraphNode) => void;
  onBackToGraph: () => void;
}

function csvCell(val: string): string {
  return `"${(val || "").replace(/"/g, '""')}"`;
}

export const IOCTableView: React.FC<Props> = ({ graph, onInspectNode, onBackToGraph }) => {
  const [filter, setFilter] = useState<string>("SIGNAL");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [copied, setCopied] = useState<"iocs" | "rules" | null>(null);
  const [relations, setRelations] = useState<CaseRelationsResult | null>(null);
  const [ipScores, setIpScores] = useState<Record<string, IPEnrichResult>>({});
  const [checkingIntel, setCheckingIntel] = useState(false);
  const tableRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    return animateStaggerIn(tableRef.current, ".witcher-ioc-row", {
      maxItems: 15,
      duration: 170,
      stepMs: 20,
      y: 4,
    });
  }, [filter, searchQuery, graph.case_id]);

  const rows = [...graph.nodes]
    .filter((n) => {
      if (filter === "SIGNAL" && n.is_noise) return false;
      if (filter === "IP" && (n.node_type !== "ExternalIP" || n.is_noise)) return false;
      if (filter === "EXFIL" && (n.stage !== "Exfiltration" || n.is_noise)) return false;
      if (filter === "PERSIST" && n.node_type !== "PersistenceUnit" && n.stage !== "Covering Tracks") return false;
      const q = searchQuery.trim().toLowerCase();
      if (!q) return true;
      const ev = n.evidence[0];
      const hay = [
        n.timestamp || "",
        n.stage,
        n.label,
        n.host,
        n.triage_status || "",
        ...n.ttp.mitre,
        ...n.ttp.nist,
        ev?.source || "",
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    })
    .sort((a, b) => {
      if (!a.timestamp && !b.timestamp) return 0;
      if (!a.timestamp) return 1;
      if (!b.timestamp) return -1;
      return a.timestamp.localeCompare(b.timestamp);
    });

  const externalBlockIps = Array.from(
    new Set(
      rows
        .filter(
          (n) =>
            n.node_type === "ExternalIP" &&
            !n.is_noise &&
            n.outcome !== "blocked" &&
            n.stage !== "Lateral Movement" &&
            /^\d{1,3}(?:\.\d{1,3}){3}$/.test(n.label.trim()) &&
            !/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.)/.test(n.label.trim())
        )
        .map((n) => n.label.trim())
    )
  );

  function handleCopyIOCs() {
    const lines = rows.map((n) => {
      const ev = n.evidence[0];
      const ref = ev ? `${ev.source}${ev.line_start ? `:${ev.line_start}` : ""}` : "-";
      return `${n.stage} | ${n.label} | ${n.host} | ${n.ttp.mitre.join(",")} | ${ref}`;
    });
    navigator.clipboard.writeText(lines.join("\n"));
    setCopied("iocs");
    window.setTimeout(() => setCopied(null), 1800);
  }

  function handleCopyBlockRules() {
    if (externalBlockIps.length === 0) return;
    const exfilIpSet = new Set(
      rows
        .filter((n) => n.node_type === "ExternalIP" && n.stage === "Exfiltration" && n.outcome !== "blocked")
        .map((n) => n.label.trim())
    );
    const cmds = externalBlockIps.flatMap((ip) =>
      exfilIpSet.has(ip)
        ? [
            `nft add rule inet filter output ip daddr ${ip} drop  # Egress exfil sink`,
            `# iptables -I OUTPUT -d ${ip} -j DROP`,
          ]
        : [
            `nft add rule inet filter input ip saddr ${ip} drop`,
            `# iptables -I INPUT -s ${ip} -j DROP`,
          ]
    );
    navigator.clipboard.writeText(cmds.join("\n"));
    setCopied("rules");
    window.setTimeout(() => setCopied(null), 1800);
  }

  function handleExportCsv() {
    const header = ["UTC Time", "Stage", "Entity / IOC", "Host", "Verdict", "MITRE / NIST", "Evidence Ref", "Relevance"];
    const body = rows.map((n) => {
      const ev = n.evidence[0];
      const ref = ev ? `${ev.source}${ev.line_start ? `:${ev.line_start}` : ""}` : "-";
      const tags = [...n.ttp.mitre, ...n.ttp.nist].join("; ");
      return [
        n.timestamp || "-",
        n.stage,
        n.label,
        n.host,
        n.triage_status || "unreviewed",
        tags || "-",
        ref,
        `${Math.round(n.relevance * 100)}%`,
      ]
        .map(csvCell)
        .join(",");
    });
    const csv = [header.map(csvCell).join(","), ...body].join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${graph.case_id}_iocs.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function handleCorrelateAndRate() {
    setCheckingIntel(true);
    try {
      const relRes = await apiFetch(`/api/cases/${encodeURIComponent(graph.case_id)}/relations`);
      if (relRes.ok) {
        setRelations((await relRes.json()) as CaseRelationsResult);
      }
      const uniqueIps = externalBlockIps.slice(0, 6);
      const settled = await Promise.all(
        uniqueIps.map(async (ip) => {
          const r = await apiFetch(`/api/cases/${encodeURIComponent(graph.case_id)}/enrich/ip`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ indicator: ip, include_dns: false }),
          });
          return r.ok ? ((await r.json()) as IPEnrichResult) : null;
        })
      );
      const next: Record<string, IPEnrichResult> = {};
      for (const item of settled) {
        if (item?.ip) next[item.ip] = item;
      }
      setIpScores(next);
    } finally {
      setCheckingIntel(false);
    }
  }

  return (
    <div className="flex-1 overflow-y-auto p-6 bg-[#090C11] space-y-4">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">Extracted IOCs &amp; Chronology Table</h2>
          <p className="font-mono-tech text-[11px] text-slate-500">
            Ready to copy into firewall rules, EDR blocks, or SOC tickets ({rows.length} shown)
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <button
            onClick={handleCorrelateAndRate}
            disabled={checkingIntel}
            title="Rate public IPs and find cross-case /24 campaign links"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-sm bg-[#141A26] border border-amber-700/70 hover:border-amber-400 text-amber-200 font-mono-tech disabled:opacity-50"
          >
            <Link weight="duotone" className="w-3.5 h-3.5 text-amber-400" />
            <span>{checkingIntel ? "Correlating..." : "Rate & Relate IPs"}</span>
          </button>
          {externalBlockIps.length > 0 && (
            <button
              onClick={handleCopyBlockRules}
              title={`Copy nftables / iptables drop commands for ${externalBlockIps.length} external IP(s)`}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-sm bg-[#141A26] border border-red-800/70 hover:border-red-500 text-red-200 font-mono-tech"
            >
              {copied === "rules" ? <Check weight="bold" className="w-3.5 h-3.5 text-emerald-400" /> : <ShieldSlash weight="duotone" className="w-3.5 h-3.5 text-red-400" />}
              <span>{copied === "rules" ? "Copied Rules" : `Block (${externalBlockIps.length} IP)`}</span>
            </button>
          )}
          <button
            onClick={handleExportCsv}
            title="Download filtered IOC chronology as CSV"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-sm bg-[#141A26] border border-[#2A354D] hover:border-sky-400 text-slate-200 font-mono-tech"
          >
            <DownloadSimple weight="duotone" className="w-3.5 h-3.5" />
            <span>CSV</span>
          </button>
          <button
            onClick={handleCopyIOCs}
            title="Copy filtered IOC lines for firewall or EDR rules"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-sm bg-[#141A26] border border-[#2A354D] hover:border-sky-400 text-slate-200 font-mono-tech"
          >
            {copied === "iocs" ? <Check weight="bold" className="w-3.5 h-3.5 text-emerald-400" /> : <Copy weight="duotone" className="w-3.5 h-3.5" />}
            <span>{copied === "iocs" ? "Copied" : "Copy IOCs"}</span>
          </button>
          <button
            onClick={onBackToGraph}
            title="Return to Attack Graph"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-sm bg-sky-700 hover:bg-sky-600 text-white font-semibold"
          >
            <ArrowLeft weight="bold" className="w-3.5 h-3.5" />
            <span>Graph</span>
          </button>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 font-mono-tech text-[11px]">
        <div className="flex gap-1.5">
        {(
          [
            ["SIGNAL", "Signal", Crosshair, "Confirmed and correlated attack nodes"],
            ["IP", "IPs", GlobeHemisphereWest, "External attacker, exfil & lateral IPs"],
            ["EXFIL", "Exfil", CloudArrowUp, "Data dump, base64 chunking, and external exfiltration"],
            ["PERSIST", "Persistence", Skull, "Persistence units and log tampering"],
            ["ALL", "All", Eye, "Include baseline routine noise"],
          ] as const
        ).map(([k, label, Icon, tip]) => (
          <button
            key={k}
            onClick={() => setFilter(k)}
            title={tip}
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-sm border ${
              filter === k
                ? "border-sky-400 bg-[#151F30] text-slate-100"
                : "border-[#242D40] bg-[#10141D] text-slate-400"
            }`}
          >
            <Icon weight="duotone" className="w-3.5 h-3.5" />
            <span>{label}</span>
          </button>
        ))}
        </div>
        <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-sm bg-[#10141D] border border-[#242D40] focus-within:border-sky-400 w-72">
          <MagnifyingGlass weight="duotone" className="w-3.5 h-3.5 text-sky-400 shrink-0" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search IOC, MITRE, host, or file..."
            className="w-full bg-transparent text-[11px] text-slate-200 focus:outline-none"
          />
        </div>
      </div>

      {relations && (
        <div className="rounded-sm bg-[#10141D] border border-amber-700/50 px-4 py-3 text-xs space-y-1.5">
          <div className="flex items-center gap-2 font-semibold text-amber-300">
            <ShieldWarning weight="duotone" className="w-4 h-4" />
            <span>Campaign &amp; IP Correlation Summary</span>
          </div>
          {relations.cross_case_ips.length === 0 && relations.cross_case_hashes.length === 0 ? (
            <div className="font-mono-tech text-[11px] text-slate-400">
              No cross-case overlaps detected. Active /24 subnets: {relations.subnet_clusters.map((s) => s.subnet).join(", ") || "none"}.
            </div>
          ) : (
            <div className="space-y-1 font-mono-tech text-[11px] text-amber-200">
              {relations.cross_case_ips.map((hit) => (
                <div key={hit.ip}>
                  Shared IP/Subnet {hit.ip} ({hit.stage}) also linked in {hit.related_cases.map((r) => `${r.case_id} [${r.stage}]`).join(", ")}
                </div>
              ))}
              {relations.cross_case_hashes.map((h) => (
                <div key={h.sha256}>
                  Shared Log SHA-256 {h.sha256.slice(0, 12)} linked in {h.related_cases.map((r) => r.case_id).join(", ")}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <div ref={tableRef} className="bg-[#10141D] border border-[#222B3E] rounded-sm overflow-hidden text-xs">
        <div className="grid grid-cols-12 px-4 py-2.5 bg-[#131823] border-b border-[#222B3E] font-mono-tech text-[10px] uppercase tracking-wider text-slate-500">
          <div className="col-span-2">UTC Time</div>
          <div className="col-span-2">Stage</div>
          <div className="col-span-3">Entity / IOC</div>
          <div className="col-span-2">MITRE / NIST</div>
          <div className="col-span-2">Evidence Ref</div>
          <div className="col-span-1 text-right">Rel</div>
        </div>
        {rows.map((n) => {
          const ev = n.evidence[0];
          const ref = ev ? `${ev.source}${ev.line_start ? `:${ev.line_start}` : ""}` : "-";
          const baseName = ev ? ev.source.split("/").pop() || ev.source : "";
          const shortRef = ev ? `${baseName}${ev.line_start ? `:${ev.line_start}` : ""}` : "-";
          return (
            <button
              key={n.id}
              onClick={() => onInspectNode(n)}
              className="witcher-ioc-row w-full text-left grid grid-cols-12 items-center px-4 py-2.5 border-b border-[#1A2130] last:border-b-0 hover:bg-[#131823]"
            >
              <div className="col-span-2 font-mono-tech text-[11px] text-slate-400 truncate">
                {n.timestamp || "-"}
              </div>
              <div
                className={`col-span-2 font-mono-tech text-[11px] font-medium ${
                  n.stage === "Exfiltration"
                    ? "text-rose-400 font-semibold"
                    : n.stage === "Privilege Escalation"
                    ? "text-orange-400 font-semibold"
                    : n.stage === "Initial Access"
                    ? "text-amber-300"
                    : n.stage === "Persistence"
                    ? "text-purple-300"
                    : n.stage === "Covering Tracks"
                    ? "text-fuchsia-300"
                    : n.stage === "Lateral Movement"
                    ? "text-cyan-300"
                    : "text-sky-300"
                }`}
              >
                {n.stage}
              </div>
              <div className="col-span-3 font-mono-tech font-medium text-slate-100 truncate pr-2 flex items-center gap-1.5" title={n.label}>
                <span className="truncate">{n.label}</span>
                {ipScores[n.label.trim()] && (
                  <span
                    className={`px-1.5 py-0.5 rounded text-[9.5px] shrink-0 ${
                      ipScores[n.label.trim()].combined_score >= 75
                        ? "bg-rose-500/20 text-rose-300"
                        : "bg-sky-500/20 text-sky-300"
                    }`}
                  >
                    {ipScores[n.label.trim()].combined_score}/100
                  </span>
                )}
              </div>
              <div className="col-span-2 font-mono-tech text-[11px] text-sky-300 truncate">
                {[...n.ttp.mitre, ...n.ttp.nist].slice(0, 2).join(", ") || "-"}
              </div>
              <div className="col-span-2 font-mono-tech text-[11px] text-slate-400 truncate pr-2" title={ref}>
                {shortRef}
              </div>
              <div className="col-span-1 text-right font-mono-tech text-[11px] text-emerald-400">
                {Math.round(n.relevance * 100)}%
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
};
