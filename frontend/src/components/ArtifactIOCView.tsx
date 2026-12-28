import { useEffect, useRef, useState } from "react";
import { Copy, Check, Globe, ShieldCheck, FileCode, DownloadSimple, Eye, EyeSlash, UploadSimple, CircleNotch, Cpu } from "@phosphor-icons/react";
import { ArtifactFlowRecord } from "../types";
import { apiFetch } from "../utils/api";

interface Props {
  record: ArtifactFlowRecord;
  onRecordUpdated?: (updated: ArtifactFlowRecord) => void;
}

const CAT_BADGE: Record<string, { label: string; cls: string }> = {
  c2_suspicious: { label: "C2 / HIGH RISK", cls: "bg-red-950/70 border-red-700/70 text-red-300" },
  download_cdn: { label: "DOWNLOAD / CDN", cls: "bg-amber-950/70 border-amber-700/70 text-amber-300" },
  repo_release: { label: "REPO / RELEASE", cls: "bg-amber-950/60 border-amber-800/70 text-amber-200" },
  external_api: { label: "EXTERNAL API", cls: "bg-amber-950/50 border-amber-800/60 text-amber-200" },
  docs_oss: { label: "DOCS / OSS", cls: "bg-slate-800/70 border-slate-600/70 text-slate-300" },
  social_community: { label: "SOCIAL", cls: "bg-slate-800/70 border-slate-600/70 text-slate-300" },
  localhost_ipc: { label: "LOCALHOST", cls: "bg-sky-950/60 border-sky-700/60 text-sky-300" },
  private_lan: { label: "PRIVATE LAN", cls: "bg-indigo-950/60 border-indigo-700/60 text-indigo-300" },
  external_ip: { label: "EXTERNAL IP", cls: "bg-amber-950/60 border-amber-700/60 text-amber-200" },
};

function defangLocal(val: string): string {
  const lower = val.toLowerCase();
  const pairs: Array<[string, string]> = [
    ["https://", "hxxps://"],
    ["http://", "hxxp://"],
    ["wss://", "wxxss://"],
    ["ws://", "wxxs://"],
  ];
  for (const [scheme, repl] of pairs) {
    if (lower.startsWith(scheme)) {
      const rest = val.slice(scheme.length);
      const i = rest.indexOf("/");
      const host = i >= 0 ? rest.slice(0, i) : rest;
      const path = i >= 0 ? rest.slice(i) : "";
      return `${repl}${host.replace(/\./g, "[.]")}${path}`;
    }
  }
  return val.replace(/\./g, "[.]");
}

const ROLE_BADGE: Record<string, string> = {
  primary_c2: "bg-red-950/70 border-red-700/70 text-red-200",
  stage2_payload: "bg-red-950/60 border-red-700/60 text-red-200",
  telegram_bot_c2: "bg-red-950/60 border-red-700/60 text-red-200",
  dead_drop_resolver: "bg-amber-950/70 border-amber-700/60 text-amber-200",
  compromised_bucket: "bg-amber-950/70 border-amber-700/60 text-amber-200",
  cloud_storage_abuse: "bg-amber-950/60 border-amber-700/60 text-amber-200",
  beacon_endpoint: "bg-amber-950/60 border-amber-700/60 text-amber-200",
  suspicious_tld: "bg-amber-950/50 border-amber-800/60 text-amber-200",
  benign_oss: "bg-emerald-950/50 border-emerald-800/60 text-emerald-200",
  legit_platform_api: "bg-slate-800/70 border-slate-600/70 text-slate-200",
  author_social: "bg-slate-800/60 border-slate-700/60 text-slate-300",
  unknown: "bg-slate-900/80 border-slate-700/60 text-slate-300",
};

function defangProseLocal(val: string): string {
  return val
    .replace(/\b(https?|wss?):\/\/[^\s<>'")]+/gi, (m) => defangLocal(m))
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, (m) => m.replace(/\./g, "[.]"));
}

export function ArtifactIOCView({ record, onRecordUpdated }: Props) {
  const [copiedYara, setCopiedYara] = useState(false);
  const [copiedIocs, setCopiedIocs] = useState(false);
  const [defanged, setDefanged] = useState(true);
  const [traceBusy, setTraceBusy] = useState(false);
  const [traceErr, setTraceErr] = useState("");
  const [traceText, setTraceText] = useState("");
  const [vmpBusy, setVmpBusy] = useState(false);
  const [vmpErr, setVmpErr] = useState("");
  const [dnsBusy, setDnsBusy] = useState(false);
  const [dnsErr, setDnsErr] = useState("");
  const [rolesBusy, setRolesBusy] = useState(false);
  const [rolesErr, setRolesErr] = useState("");
  const [huntErr, setHuntErr] = useState("");
  const [correlations, setCorrelations] = useState<Array<{ case_id: string; filename: string; risk_score: number; reasons: string[] }>>([]);
  const rolesAbortRef = useRef<AbortController | null>(null);
  const caseIdRef = useRef(record.case_id);
  caseIdRef.current = record.case_id;

  useEffect(() => {
    return () => {
      rolesAbortRef.current?.abort();
    };
  }, []);

  async function downloadHunting(fmt: "kql" | "spl" | "eql") {
    setHuntErr("");
    try {
      const res = await apiFetch(`/api/artifacts/${encodeURIComponent(record.case_id)}/hunting?fmt=${fmt}`);
      if (!res.ok) {
        const d = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        setHuntErr(typeof d.detail === "string" ? d.detail : `${fmt.toUpperCase()} export failed (${res.status})`);
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      const safeId = record.case_id.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 32) || "case";
      a.href = url;
      a.download = `${safeId}_hunt.${fmt}`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      setHuntErr(err instanceof Error ? err.message : `${fmt.toUpperCase()} export failed`);
    }
  }

  async function classifyUrlRoles() {
    rolesAbortRef.current?.abort();
    const controller = new AbortController();
    rolesAbortRef.current = controller;
    const reqCaseId = record.case_id;
    setRolesBusy(true);
    setRolesErr("");
    try {
      const res = await apiFetch(`/api/artifacts/${encodeURIComponent(reqCaseId)}/enrich/roles`, {
        method: "POST",
        signal: controller.signal,
      });
      if (controller.signal.aborted) return;
      if (!res.ok) {
        const d = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        setRolesErr(typeof d.detail === "string" ? d.detail : `URL classification failed (${res.status})`);
        return;
      }
      const updated: ArtifactFlowRecord = await res.json();
      if (!controller.signal.aborted && updated.case_id === caseIdRef.current) {
        onRecordUpdated?.(updated);
      }
    } catch (err) {
      if (!controller.signal.aborted) {
        setRolesErr(err instanceof Error ? err.message : "URL classification failed");
      }
    } finally {
      if (!controller.signal.aborted) {
        setRolesBusy(false);
      }
    }
  }

  async function resolvePassiveDns() {
    setDnsBusy(true);
    setDnsErr("");
    try {
      const res = await apiFetch(`/api/artifacts/${encodeURIComponent(record.case_id)}/enrich/dns`, {
        method: "POST",
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        setDnsErr(typeof d.detail === "string" ? d.detail : `DNS lookup failed (${res.status})`);
        return;
      }
      const updated: ArtifactFlowRecord = await res.json();
      onRecordUpdated?.(updated);
    } catch (err) {
      setDnsErr(err instanceof Error ? err.message : "DNS lookup failed");
    } finally {
      setDnsBusy(false);
    }
  }

  useEffect(() => {
    let active = true;
    setCorrelations([]);
    apiFetch(`/api/artifacts/${encodeURIComponent(record.case_id)}/correlations`)
      .then((res) => (res.ok ? res.json() : null))
      .then((d) => {
        if (active && d && Array.isArray(d.related)) {
          setCorrelations(d.related.slice(0, 6));
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [record.case_id]);

  async function runVmpEmulation() {
    setVmpBusy(true);
    setVmpErr("");
    try {
      const res = await apiFetch(`/api/artifacts/${encodeURIComponent(record.case_id)}/vmp-unpack?timeout_sec=45`, {
        method: "POST",
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        setVmpErr(d.detail || `Emulation failed (${res.status})`);
        return;
      }
      const updated: ArtifactFlowRecord = await res.json();
      onRecordUpdated?.(updated);
    } catch (err) {
      setVmpErr(err instanceof Error ? err.message : "Emulation request failed");
    } finally {
      setVmpBusy(false);
    }
  }

  async function downloadCaptureKit() {
    const res = await apiFetch(`/api/artifacts/${encodeURIComponent(record.case_id)}/vmp-capture-kit`);
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${record.case_id}_capture_kit.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function copyYara() {
    navigator.clipboard?.writeText(record.yara_draft);
    setCopiedYara(true);
    window.setTimeout(() => setCopiedYara(false), 1400);
  }

  const urlItems = record.ioc_details?.urls?.filter((u) => !u.is_noise) || [];
  const ipItems = record.ioc_details?.ips?.filter((ip) => !ip.is_noise) || [];
  const domainGroups = record.domain_groups || [];
  const totalNet = urlItems.length > 0 || ipItems.length > 0
    ? urlItems.length + ipItems.length
    : record.embedded_urls.length + record.embedded_ips.length;

  function copyAllIocs() {
    const lines = [
      ...(urlItems.length ? urlItems.map((u) => (defanged ? u.defanged : u.url)) : record.embedded_urls.map((u) => (defanged ? defangLocal(u) : u))),
      ...(ipItems.length ? ipItems.map((ip) => (defanged ? ip.defanged : ip.value)) : record.embedded_ips.map((ip) => (defanged ? defangLocal(ip) : ip))),
      ...record.suspicious_paths,
    ];
    navigator.clipboard?.writeText(lines.join("\n"));
    setCopiedIocs(true);
    window.setTimeout(() => setCopiedIocs(false), 1400);
  }

  async function downloadExport(fmt: "csv" | "json" | "md") {
    const res = await apiFetch(
      `/api/artifacts/${encodeURIComponent(record.case_id)}/iocs/export?fmt=${fmt}&defang=${defanged}`
    );
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${record.case_id}_iocs.${fmt}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function downloadDetection(fmt: "suricata" | "sigma" | "stix") {
    const res = await apiFetch(`/api/artifacts/${encodeURIComponent(record.case_id)}/detections?fmt=${fmt}`);
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${record.case_id}.${fmt === "suricata" ? "rules" : fmt === "sigma" ? "yml" : "stix.json"}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function uploadDynamicTrace(file?: File) {
    setTraceBusy(true);
    setTraceErr("");
    try {
      const fd = new FormData();
      if (file) {
        fd.append("file", file);
      } else if (traceText.trim()) {
        fd.append("trace_text", traceText);
      } else {
        setTraceErr("Select a trace file or paste a Sysmon/Procmon/PCAP/Zeek/HAR summary.");
        return;
      }
      const res = await apiFetch(`/api/artifacts/${encodeURIComponent(record.case_id)}/dynamic-trace`, {
        method: "POST",
        body: fd,
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({ detail: `HTTP ${res.status}` }));
        setTraceErr(d.detail || `Upload failed (${res.status})`);
        return;
      }
      const updated: ArtifactFlowRecord = await res.json();
      onRecordUpdated?.(updated);
      setTraceText("");
    } catch (err) {
      setTraceErr(err instanceof Error ? err.message : "Trace comparison failed");
    } finally {
      setTraceBusy(false);
    }
  }

  const dyn = record.dynamic_comparison;

  return (
    <div className="flex-1 overflow-y-auto p-5 space-y-5 bg-[#090C11]">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Categorized IOCs, Runtime Trace Compare &amp; YARA Draft</h2>
          <p className="text-[11px] text-slate-400">
            Grouped by risk tier (C2 vs CDN/Repo vs OSS/Social); defanged by default (`hxxps://`) for safe sharing.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono-tech">
          <button
            onClick={() => setDefanged((v) => !v)}
            className={`inline-flex items-center gap-1 px-2.5 py-1 rounded border ${
              defanged ? "bg-emerald-950/50 border-emerald-700/70 text-emerald-300" : "bg-amber-950/50 border-amber-700/70 text-amber-300"
            }`}
          >
            {defanged ? <EyeSlash className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
            <span>{defanged ? "Defanged" : "Raw Live"}</span>
          </button>
          <button onClick={copyAllIocs} className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#131823] border border-white/[0.08] hover:border-sky-500 text-slate-200">
            {copiedIocs ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copiedIocs ? "Copied" : "Copy All"}</span>
          </button>
          {(["csv", "json", "md"] as const).map((fmt) => (
            <button
              key={fmt}
              onClick={() => downloadExport(fmt)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#131823] border border-white/[0.08] hover:border-sky-500 text-slate-300 uppercase"
            >
              <DownloadSimple className="w-3 h-3" />
              {fmt}
            </button>
          ))}
          <span className="h-4 w-px bg-white/[0.1] mx-0.5" />
          {(["suricata", "sigma", "stix"] as const).map((fmt) => (
            <button
              key={fmt}
              onClick={() => downloadDetection(fmt)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-red-950/40 border border-red-800/50 hover:border-red-500 text-red-200 uppercase"
              title={`Download ${fmt.toUpperCase()} detection`}
            >
              <DownloadSimple className="w-3 h-3" />
              {fmt}
            </button>
          ))}
          <span className="h-4 w-px bg-white/[0.1] mx-0.5" />
          {(["kql", "spl", "eql"] as const).map((fmt) => (
            <button
              key={fmt}
              onClick={() => downloadHunting(fmt)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-violet-950/40 border border-violet-800/50 hover:border-violet-400 text-violet-200 uppercase"
              title={`Download ${fmt.toUpperCase()} hunting query`}
            >
              <DownloadSimple className="w-3 h-3" />
              {fmt}
            </button>
          ))}
          {record.embedded_urls.length > 0 && (
            <>
              <button
                onClick={classifyUrlRoles}
                disabled={rolesBusy}
                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-amber-950/50 border border-amber-700/60 hover:border-amber-400 text-amber-200 disabled:opacity-50"
                title="Classify extracted URL roles (C2 vs Dead-Drop vs Stage-2 vs Benign OSS)"
              >
                {rolesBusy ? <CircleNotch className="w-3 h-3 animate-spin" /> : <ShieldCheck className="w-3 h-3" />}
                <span>{rolesBusy ? "Classifying..." : "Classify URLs"}</span>
              </button>
              <button
                onClick={resolvePassiveDns}
                disabled={dnsBusy}
                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-sky-950/50 border border-sky-700/60 hover:border-sky-400 text-sky-200 disabled:opacity-50"
                title="Opt-in passive DNS lookup (A/AAAA/CNAME/NS via Cloudflare DoH). Never contacts target HTTP hosts."
              >
                {dnsBusy ? <CircleNotch className="w-3 h-3 animate-spin" /> : <Globe className="w-3 h-3" />}
                <span>{dnsBusy ? "Resolving..." : "Resolve DNS"}</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* Semantic URL Role Classification */}
      {(() => {
        const hm = record.header_meta as Record<string, unknown> | undefined;
        const roles = hm?.url_roles as
          | Array<{ url: string; host: string; role: string; reason: string; confidence?: number; source?: string }>
          | undefined;
        const engine = typeof hm?.url_roles_engine === "string" ? hm.url_roles_engine : "";
        const note = typeof hm?.url_roles_note === "string" ? hm.url_roles_note : "";
        if (!roles || roles.length === 0) return null;
        return (
          <section className="bg-[#0F131C] border border-amber-800/50 rounded-lg p-3.5 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono-tech uppercase text-amber-300">
              <span>URL Role Classification ({roles.length})</span>
              <span className="text-[10px] normal-case text-slate-400">
                {engine ? `engine: ${engine}` : ""}
                {note ? ` (${note})` : ""}
              </span>
            </div>
            <div className="space-y-1.5">
              {roles.map((r, i) => (
                <div key={`${r.url}-${i}`} className="px-3 py-1.5 rounded bg-[#090C11] border border-white/[0.06] text-[11px] flex flex-wrap items-center gap-2">
                  <span className={`px-1.5 py-0.5 rounded border font-mono-tech text-[9.5px] uppercase ${ROLE_BADGE[r.role] || ROLE_BADGE.unknown}`}>
                    {r.role.replace(/_/g, " ")}
                  </span>
                  <span className="font-mono-tech text-slate-100 break-all">{defanged ? defangLocal(r.url) : r.url}</span>
                  <span className="text-[10px] text-slate-400">{defanged ? defangProseLocal(r.reason) : r.reason}</span>
                  <span className="ml-auto flex items-center gap-1.5 text-[9.5px] font-mono-tech text-slate-500">
                    {typeof r.confidence === "number" && <span>{Math.round(r.confidence * 100)}%</span>}
                    {r.source && <span>{r.source}</span>}
                  </span>
                </div>
              ))}
            </div>
          </section>
        );
      })()}

      {(dnsErr || rolesErr || huntErr) && (
        <div className="px-3 py-2 rounded bg-red-950/40 border border-red-800/60 text-[11px] font-mono-tech text-red-200">
          {[dnsErr, rolesErr, huntErr].filter(Boolean).join(" | ")}
        </div>
      )}

      {/* Passive DNS Resolution Results (Opt-in DoH) */}
      {(() => {
        const pdns = (record.header_meta as Record<string, unknown> | undefined)?.passive_dns as
          | Record<string, { a?: string[]; aaaa?: string[]; cname?: string[]; ns?: string[]; provider?: string }>
          | undefined;
        const entries = pdns ? Object.entries(pdns) : [];
        if (entries.length === 0) return null;
        return (
          <section className="bg-[#0F131C] border border-sky-800/50 rounded-lg p-3.5 space-y-2">
            <div className="text-[11px] font-mono-tech uppercase text-sky-300 flex items-center justify-between">
              <span>Passive DNS Resolution ({entries.length})</span>
              <span className="text-[10px] text-slate-400 normal-case">Read-only DoH (no HTTP contact)</span>
            </div>
            <div className="space-y-1.5">
              {entries.map(([dom, info]) => (
                <div key={dom} className="px-3 py-2 rounded bg-[#090C11] border border-white/[0.06] text-[11px] font-mono-tech space-y-0.5">
                  <div className="text-slate-100">
                    {defanged ? defangLocal(dom) : dom}
                    {info.provider ? <span className="ml-2 text-[9.5px] text-slate-500">via {info.provider}</span> : null}
                  </div>
                  {(info.a?.length || 0) > 0 && (
                    <div className="text-amber-300">
                      A: {info.a!.map((ip) => (defanged ? defangLocal(ip) : ip)).join(", ")}
                    </div>
                  )}
                  {(info.cname?.length || 0) > 0 && (
                    <div className="text-slate-300">CNAME: {info.cname!.join(", ")}</div>
                  )}
                  {(info.ns?.length || 0) > 0 && (
                    <div className="text-slate-400">NS: {info.ns!.join(", ")}</div>
                  )}
                </div>
              ))}
            </div>
          </section>
        );
      })()}

      {/* Cross-Case Campaign Correlation */}
      {correlations.length > 0 && (
        <section className="bg-[#0F131C] border border-white/[0.08] rounded-lg p-3.5 space-y-2">
          <div className="text-[11px] font-mono-tech uppercase text-slate-300">
            Related Cases / Campaign Correlation ({correlations.length})
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {correlations.map((c) => (
              <div key={c.case_id} className="px-3 py-2 rounded bg-[#090C11] border border-white/[0.06] text-[11px] flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-mono-tech text-sky-300 truncate">
                    {c.case_id} <span className="text-slate-500">({c.risk_score}/100)</span>
                  </div>
                  <div className="text-[10px] text-slate-400 truncate">{c.reasons.join(" | ")}</div>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Kill-Switch & Execution Guards (HTTP/DNS canary, Mutex, Geo/Locale, Time-bomb, Anti-Analysis) */}
      {record.kill_switch_report?.detected && (record.kill_switch_report.findings?.length || 0) > 0 && (
        <section className="bg-purple-950/30 border border-purple-700/60 rounded-lg p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-purple-200 uppercase font-mono-tech text-[11px]">
              Kill-Switch &amp; Execution Guards ({record.kill_switch_report.count})
            </span>
          </div>
          <div className="space-y-1.5">
            {record.kill_switch_report.findings?.map((kf, i) => (
              <div key={i} className="px-3 py-2 rounded bg-[#090C11] border border-purple-800/40 text-xs space-y-0.5">
                <div className="flex flex-wrap items-center gap-2 font-mono-tech text-[10.5px]">
                  <span className="px-1.5 py-0.5 rounded bg-purple-950 border border-purple-700/70 text-purple-200 uppercase text-[9px]">
                    {kf.kind}
                  </span>
                  <span className={`px-1.5 py-0.5 rounded border text-[9px] uppercase ${kf.confidence === "high" ? "bg-red-950/60 border-red-700/60 text-red-300" : "bg-amber-950/50 border-amber-700/60 text-amber-300"}`}>
                    {kf.confidence}
                  </span>
                  {kf.mitre && (
                    <span className="px-1.5 py-0.5 rounded bg-sky-950/60 border border-sky-700/60 text-sky-300 text-[9px]">
                      {kf.mitre}
                    </span>
                  )}
                  <span className="text-slate-100 break-all">{defanged ? defangLocal(kf.indicator) : kf.indicator}</span>
                </div>
                <div className="text-[11px] text-slate-400">{kf.summary}</div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Commercial Packer / Virtualizer Blind-Spot Banner (mutates to resolved style once Tier 2 unpack recovers IOCs) */}
      {record.packer_report?.is_static_blind_spot && (() => {
        const bsType = record.network_blind_spot?.blind_spot_type || "";
        const bsResolved = record.network_blind_spot && record.network_blind_spot.active === false && bsType === "resolved_by_unpack";
        const bsPartial = bsType === "partial_unpack";
        const residuals = record.network_blind_spot?.residual_reasons || [];
        const sectionCls = bsResolved
          ? "bg-emerald-950/25 border-emerald-600/50"
          : bsPartial
          ? "bg-amber-950/30 border-amber-600/60"
          : "bg-red-950/35 border-red-700/60";
        const titleCls = bsResolved ? "text-emerald-300" : bsPartial ? "text-amber-300" : "text-red-300";
        const titlePrefix = bsResolved
          ? "Static Blind Spot Resolved: "
          : bsPartial
          ? "Partial Unpack (Verify Dynamic): "
          : "Static Blind Spot: ";
        return (
        <section className={`${sectionCls} border rounded-lg p-4 space-y-2.5 text-xs`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className={`font-mono-tech text-[11px] font-bold uppercase ${titleCls}`}>
              {titlePrefix}{record.packer_report.protector} ({record.packer_report.kind})
            </span>
            <div className="flex flex-wrap gap-1.5 font-mono-tech text-[9.5px]">
              {record.packer_report.raw_text_wiped && (
                <span className="px-1.5 py-0.5 rounded bg-red-950 border border-red-700/70 text-red-200 uppercase">
                  Code Wiped ({(record.packer_report.wiped_sections || []).join(", ")})
                </span>
              )}
              {record.packer_report.dominant_section && (
                <span className="px-1.5 py-0.5 rounded bg-[#090C11] border border-red-800/60 text-red-200">
                  {record.packer_report.dominant_section}: {((record.packer_report.dominant_section_ratio || 0) * 100).toFixed(1)}% · Ent {record.packer_report.dominant_entropy}
                </span>
              )}
              {record.packer_report.masquerade_hint && (
                <span className="px-1.5 py-0.5 rounded bg-amber-950 border border-amber-700/70 text-amber-200 uppercase">
                  {record.packer_report.masquerade_hint.mitre} Unsigned Masquerade
                </span>
              )}
            </div>
          </div>
          {bsPartial && residuals.length > 0 && (
            <ul className="list-disc list-inside space-y-0.5 text-[11px] text-amber-100/90 bg-amber-950/30 border border-amber-800/40 rounded px-2.5 py-1.5">
              {residuals.map((r, ri) => (
                <li key={ri}>{r}</li>
              ))}
            </ul>
          )}
          <p className="text-red-100/90 leading-snug">{record.packer_report.static_limit_reason}</p>
          {record.packer_report.masquerade_hint && (
            <p className="text-[11px] text-amber-200/90">{record.packer_report.masquerade_hint.reason}</p>
          )}
          {Array.isArray(record.packer_report.recommended_workflow) && record.packer_report.recommended_workflow.length > 0 && (
            <ol className="list-decimal list-inside space-y-1 text-[11px] text-slate-200 pt-1 border-t border-red-800/40">
              {record.packer_report.recommended_workflow.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          )}
          {record.vmp_analysis?.analyzed && (
            <div className="pt-2.5 border-t border-red-800/40 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5 font-mono-tech text-[10px]">
                  <span className="px-1.5 py-0.5 rounded bg-[#090C11] border border-red-700/60 text-red-200">
                    {record.vmp_analysis.vmp_gen_hint || "Virtualizer"}
                  </span>
                  {record.vmp_analysis.ep_va && (
                    <span className="px-1.5 py-0.5 rounded bg-[#090C11] border border-white/[0.1] text-slate-200">
                      EP {record.vmp_analysis.ep_va} ({record.vmp_analysis.ep_section})
                    </span>
                  )}
                  <span className={`px-1.5 py-0.5 rounded border ${record.vmp_analysis.vmenter_confirmed ? "bg-purple-950/70 border-purple-600/70 text-purple-200" : "bg-slate-900 border-slate-700 text-slate-300"}`}>
                    VMENTER: {record.vmp_analysis.vmenter_confirmed ? "CONFIRMED" : "UNCONFIRMED"} ({record.vmp_analysis.vmenter_stub_count_est || 0} est)
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5 font-mono-tech text-[10.5px]">
                  {record.has_raw_blob && (
                    <button
                      disabled={vmpBusy}
                      onClick={runVmpEmulation}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-purple-700 hover:bg-purple-600 disabled:opacity-50 text-white font-semibold"
                    >
                      {vmpBusy ? <CircleNotch className="w-3.5 h-3.5 animate-spin" /> : <Cpu className="w-3.5 h-3.5" />}
                      <span>{vmpBusy ? "Emulating..." : "Run Isolated Unpack"}</span>
                    </button>
                  )}
                  <button
                    onClick={downloadCaptureKit}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#131823] border border-white/[0.12] hover:border-sky-500 text-slate-200"
                  >
                    <DownloadSimple className="w-3.5 h-3.5" />
                    <span>Capture Kit (.md)</span>
                  </button>
                </div>
              </div>
              {Array.isArray(record.vmp_analysis.anti_analysis_profile) && record.vmp_analysis.anti_analysis_profile.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {record.vmp_analysis.anti_analysis_profile.map((ap) => (
                    <span
                      key={ap.id}
                      title={`${ap.note} [${ap.matched_apis.join(", ")}]`}
                      className="px-2 py-0.5 rounded bg-amber-950/50 border border-amber-700/60 font-mono-tech text-[9.5px] text-amber-200"
                    >
                      {ap.mitre} · {ap.label}
                    </span>
                  ))}
                </div>
              )}
              {vmpErr && <div className="text-[11px] text-red-300 font-mono-tech">{vmpErr}</div>}
              {record.vmp_analysis.emulation_result && (
                <div className="p-2.5 rounded bg-[#090C11] border border-purple-700/50 space-y-1 text-[11px] font-mono-tech">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-purple-300 font-bold uppercase">
                      Tier 2 ({record.vmp_analysis.emulation_result.engine || "unicorn"}): {record.vmp_analysis.emulation_result.status}
                    </span>
                    {record.vmp_analysis.emulation_result.oep_va && (
                      <span className="text-emerald-300">BASE/OEP {record.vmp_analysis.emulation_result.oep_va}</span>
                    )}
                    {(record.vmp_analysis.emulation_result.elapsed_sec || 0) > 0 && (
                      <span className="text-slate-400">
                        {record.vmp_analysis.emulation_result.api_trace?.length ?? record.vmp_analysis.emulation_result.insns_executed ?? 0} API calls · {record.vmp_analysis.emulation_result.elapsed_sec}s
                      </span>
                    )}
                  </div>
                  <div className="text-slate-300 font-sans">{record.vmp_analysis.emulation_result.detail}</div>
                  {record.vmp_analysis.emulation_result.setup_hint && (
                    <div className="text-amber-300 text-[10.5px] break-all">{record.vmp_analysis.emulation_result.setup_hint}</div>
                  )}
                  {(record.vmp_analysis.emulation_result.messages?.length || 0) > 0 && (
                    <div className="text-rose-300 text-[10px] break-all">
                      Runtime Messages: {record.vmp_analysis.emulation_result.messages?.slice(0, 4).join(" | ")}
                    </div>
                  )}
                  {(record.vmp_analysis.emulation_result.memory_regions_written?.length || 0) > 0 && (
                    <div className="text-emerald-300 text-[10px]">
                      Decrypted Sections:{" "}
                      {record.vmp_analysis.emulation_result.memory_regions_written?.map((m) => `${m.section} (ent ${m.entropy_sample})`).join(", ")}
                    </div>
                  )}
                  {(record.vmp_analysis.emulation_result.recovered_urls?.length || 0) > 0 && (
                    <div className="text-amber-300 text-[10px] break-all">
                      Recovered URLs: {record.vmp_analysis.emulation_result.recovered_urls?.slice(0, 6).map((u) => (defanged ? defangLocal(u) : u)).join(", ")}
                    </div>
                  )}
                  {(record.vmp_analysis.emulation_result.recovered_ips?.length || 0) > 0 && (
                    <div className="text-amber-300 text-[10px]">
                      Recovered IPs: {record.vmp_analysis.emulation_result.recovered_ips?.slice(0, 8).map((ip) => (defanged ? defangLocal(ip) : ip)).join(", ")}
                    </div>
                  )}
                  {(record.vmp_analysis.emulation_result.resolved_apis?.length || 0) > 0 && (
                    <div className="text-emerald-300 text-[10px]">
                      Resolved APIs ({record.vmp_analysis.emulation_result.resolved_apis?.length}):{" "}
                      {record.vmp_analysis.emulation_result.resolved_apis?.slice(0, 12).map((a) => `${a.dll}!${a.api}`).join(", ")}
                    </div>
                  )}
                  {(record.vmp_analysis.emulation_result.api_trace?.length || 0) > 0 && (
                    <div className="pt-1 border-t border-white/[0.06] text-[10px] text-slate-300 space-y-0.5 max-h-36 overflow-y-auto">
                      {record.vmp_analysis.emulation_result.api_trace?.slice(0, 20).map((t, idx) => (
                        <div key={idx}>
                          <span className="text-slate-500">{idx + 1}.</span> {t.dll}!{t.api}
                          {t.arg && <span className="text-sky-300"> ({t.arg})</span>}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
              {!record.vmp_analysis.emulation_result && record.vmp_analysis.emulation_available && !record.vmp_analysis.emulation_available.available && (
                <div className="text-[10.5px] font-mono-tech text-amber-200/80">
                  Tier 2 sidecar standby: {record.vmp_analysis.emulation_available.reason} ({record.vmp_analysis.emulation_available.setup_hint})
                </div>
              )}
            </div>
          )}
        </section>
        );
      })()}

      {/* Network Blind-Spot Warning when network APIs exist with 0 plaintext IOCs (skip duplicate if packer banner already shown) */}
      {record.network_blind_spot?.active && !(record.network_blind_spot.blind_spot_type === "encrypted_packer" && record.packer_report?.is_static_blind_spot) && (
        <div className="bg-amber-950/35 border border-amber-600/60 rounded-lg p-3.5 space-y-1.5 text-xs">
          <div className="font-mono-tech text-[11px] font-bold text-amber-300 uppercase">
            {record.network_blind_spot.blind_spot_type === "encrypted_packer"
              ? `Encrypted Payload Blind Spot: ${record.network_blind_spot.protector || "Packer"}`
              : `Network Blind Spot: ${record.network_blind_spot.network_api_count} Net APIs & 0 Plaintext IOCs`}
          </div>
          <div className="text-amber-100/90 leading-snug">{record.network_blind_spot.reason}</div>
          <div className="text-[11px] text-amber-200/75">{record.network_blind_spot.recommendation}</div>
        </div>
      )}

      {/* Recovered Obfuscated Strings (.rdata / string table) */}
      {(record.obf_string_report?.decoded_count || 0) > 0 && (
        <section className="bg-[#0E131D] border border-emerald-700/50 rounded-lg p-4 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-emerald-200">
              Recovered Obfuscated Strings ({record.obf_string_report?.decoded_count}/{record.obf_string_report?.encoded_count})
            </span>
            <span className="font-mono-tech text-[10px] px-2 py-0.5 rounded bg-emerald-950/60 border border-emerald-700/60 text-emerald-300">
              {record.obf_string_report?.method} · key={record.obf_string_report?.key_used || "-"}
            </span>
          </div>
          <div className="max-h-56 overflow-y-auto divide-y divide-white/[0.05] font-mono-tech text-[11px] bg-[#090C11] rounded border border-white/[0.06]">
            {(record.obf_string_report?.decoded_strings || []).slice(0, 40).map((ds, i) => (
              <div key={i} className="px-3 py-1.5 flex items-baseline gap-3">
                <span className="text-emerald-300 break-all min-w-[200px]">{ds.decoded}</span>
                <span className="text-slate-600 text-[9.5px] truncate ml-auto max-w-[220px]">{ds.encoded}</span>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Import-XREF Call-Sites (r2 real network/injection sinks) */}
      {Array.isArray(record.import_sinks) && record.import_sinks.length > 0 && (
        <section className="bg-[#0E131D] border border-white/[0.06] rounded-lg p-4 space-y-2">
          <div className="text-xs font-semibold text-slate-200">
            Import-XREF Sink Call-Sites ({record.import_sinks.length})
          </div>
          <div className="flex flex-wrap gap-1.5 font-mono-tech text-[10.5px]">
            {record.import_sinks.slice(0, 24).map((sk, i) => (
              <span
                key={i}
                className={`px-2 py-1 rounded border ${
                  sk.category === "network"
                    ? "bg-red-950/40 border-red-800/60 text-red-200"
                    : sk.category === "injection"
                    ? "bg-purple-950/40 border-purple-800/60 text-purple-200"
                    : "bg-[#131823] border-white/[0.08] text-slate-300"
                }`}
              >
                {sk.caller} -&gt; {sk.api} <span className="opacity-60">@{sk.call_site}</span>
              </span>
            ))}
          </div>
        </section>
      )}

      {/* Grouped Domains summary strip */}
      {domainGroups.length > 0 && (
        <div className="flex flex-wrap gap-2">
          {domainGroups.map((g) => {
            const badge = CAT_BADGE[g.category] || { label: g.category.toUpperCase(), cls: "bg-slate-800 border-slate-600 text-slate-300" };
            return (
              <div key={g.domain} className={`inline-flex items-center gap-2 px-2.5 py-1 rounded-md border text-[11px] font-mono-tech ${badge.cls}`}>
                <span>{defanged ? g.defanged_domain : g.domain}</span>
                <span className="text-[9px] opacity-80">{badge.label} · x{g.count}</span>
              </div>
            );
          })}
        </div>
      )}

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <section className="min-w-0 bg-[#0E131D] border border-white/[0.06] rounded-lg p-4 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="text-xs font-semibold text-slate-200 flex items-center gap-2">
              <Globe weight="duotone" className="w-4 h-4 text-sky-400" />
              <span>Network Indicators ({totalNet})</span>
            </div>
            {(record.ioc_details?.dropped_noise_urls || 0) + (record.ioc_details?.dropped_noise_ips || 0) > 0 && (
              <span className="text-[10px] font-mono-tech text-slate-500">
                Filtered {record.ioc_details?.dropped_noise_urls || 0} XML/frag, {record.ioc_details?.dropped_noise_ips || 0} version-IPs
              </span>
            )}
          </div>
          {totalNet === 0 ? (
            <div className="text-xs text-slate-500">No routable URLs or IPs detected.</div>
          ) : (
            <div className="space-y-1.5 font-mono-tech text-[11px] max-h-72 overflow-y-auto">
              {(urlItems.length ? urlItems : record.embedded_urls.map((u) => ({ url: u, defanged: defangLocal(u), category: "external_api", risk_tier: "medium", reason: "" }))).map((u, i) => {
                const badge = CAT_BADGE[u.category] || CAT_BADGE.external_api;
                return (
                  <div key={`u-${i}`} className="px-2.5 py-1.5 rounded bg-[#131823] border border-white/[0.04] break-all space-y-0.5">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className={`text-[9px] px-1.5 py-0.5 rounded border ${badge.cls}`}>{badge.label}</span>
                      <span className="text-slate-200">{defanged ? u.defanged : u.url}</span>
                    </div>
                    {u.reason && <div className="text-[10px] text-slate-500 font-sans">{u.reason}</div>}
                  </div>
                );
              })}
              {(ipItems.length ? ipItems : record.embedded_ips.map((ip) => ({ value: ip, defanged: defangLocal(ip), category: "external_ip", risk_tier: "medium", reason: "" }))).map((ip, i) => {
                const badge = CAT_BADGE[ip.category] || CAT_BADGE.external_ip;
                return (
                  <div key={`ip-${i}`} className="px-2.5 py-1.5 rounded bg-[#131823] border border-white/[0.04] break-all space-y-0.5">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className={`text-[9px] px-1.5 py-0.5 rounded border ${badge.cls}`}>{badge.label}</span>
                      <span className="text-slate-200">{defanged ? ip.defanged : ip.value}</span>
                    </div>
                    {ip.reason && <div className="text-[10px] text-slate-500 font-sans">{ip.reason}</div>}
                  </div>
                );
              })}
            </div>
          )}
          {record.suspicious_paths.length > 0 && (
            <div className="pt-2 border-t border-white/[0.06] space-y-1 font-mono-tech text-[11px]">
              <div className="text-[10px] text-red-300 uppercase">Sensitive OS / Persistence Paths</div>
              {record.suspicious_paths.map((p, i) => (
                <div key={i} className="text-slate-300 break-all">{p}</div>
              ))}
            </div>
          )}
        </section>

        <section className="min-w-0 bg-[#0E131D] border border-white/[0.06] rounded-lg p-4 space-y-2">
          <div className="text-xs font-semibold text-slate-200 flex items-center gap-2">
            <ShieldCheck weight="duotone" className="w-4 h-4 text-sky-400" />
            <span>Capabilities &amp; MITRE ({record.capabilities.length})</span>
          </div>
          {record.capabilities.length === 0 ? (
            <div className="text-xs text-slate-500">No malicious capability indicators detected.</div>
          ) : (
            <div className="space-y-1.5 max-h-72 overflow-y-auto">
              {record.capabilities.map((c, i) => {
                const ref = (c.source_ref || "").trim();
                const isDecoded = ref.startsWith("decoded:");
                const isImport = ref.startsWith("import:");
                const srcBadgeCls = isDecoded
                  ? "bg-emerald-950/60 border-emerald-700/60 text-emerald-200"
                  : isImport
                  ? "bg-slate-900/80 border-slate-600/70 text-slate-300"
                  : "bg-amber-950/50 border-amber-700/60 text-amber-200";
                const srcLabel = isDecoded ? "DECODED" : isImport ? "IMPORT" : "STATIC";
                return (
                <div key={i} className="px-2.5 py-2 rounded bg-[#131823] border border-white/[0.05] text-xs break-words [overflow-wrap:anywhere]">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono-tech text-slate-100 text-[11px] break-all">{c.indicator}</span>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <span
                        title={ref || "static"}
                        className={`px-1.5 py-0.5 rounded border font-mono-tech text-[9px] uppercase ${srcBadgeCls}`}
                      >
                        {srcLabel}
                      </span>
                      <span className="px-1.5 py-0.5 rounded bg-white/[0.05] font-mono-tech text-[9px] text-slate-400 uppercase">
                        {c.category}
                      </span>
                      {c.mitre && (
                        <span className="px-1.5 py-0.5 rounded bg-sky-950/60 border border-sky-700/60 font-mono-tech text-[10px] text-sky-300">
                          {c.mitre}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{c.capability}</div>
                  {ref && <div className="text-[9.5px] font-mono-tech text-slate-500 mt-0.5">{ref}</div>}
                </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* Optional Dynamic Trace Import (Static vs Runtime Comparison) */}
      <section className="bg-[#0E131D] border border-white/[0.06] rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="text-xs font-semibold text-slate-200 flex items-center gap-2">
              <UploadSimple weight="duotone" className="w-4 h-4 text-purple-400" />
              <span>Dynamic Trace Comparison (Static vs Runtime)</span>
            </div>
            <p className="text-[11px] text-slate-400">Upload JSON/CSV/text from Sysmon, Procmon, PCAP, Zeek, HAR, or sandbox summaries to cross-check static predictions.</p>
          </div>
          <label className="cursor-pointer inline-flex items-center gap-1.5 px-3 py-1 rounded bg-purple-700 hover:bg-purple-600 text-[11px] font-semibold text-white">
            {traceBusy ? <CircleNotch className="w-3.5 h-3.5 animate-spin" /> : <UploadSimple className="w-3.5 h-3.5" />}
            <span>Upload Trace</span>
            <input
              type="file"
              accept=".json,.jsonl,.csv,.txt,.log"
              className="hidden"
              disabled={traceBusy}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) uploadDynamicTrace(f);
                e.currentTarget.value = "";
              }}
            />
          </label>
        </div>

        <div className="flex gap-2">
          <input
            value={traceText}
            onChange={(e) => setTraceText(e.target.value)}
            placeholder="Or paste runtime log (e.g. dst=198.51.100.77:8080 GET http://...)"
            className="flex-1 px-3 py-1.5 rounded bg-[#090C11] border border-white/[0.08] font-mono-tech text-[11px] text-slate-200"
          />
          <button
            disabled={traceBusy || !traceText.trim()}
            onClick={() => uploadDynamicTrace()}
            className="px-3 py-1.5 rounded bg-[#151C2B] border border-purple-700/60 hover:bg-purple-900/40 disabled:opacity-40 text-[11px] font-semibold text-purple-200"
          >
            Compare
          </button>
        </div>
        {traceErr && <div className="text-[11px] text-red-300 font-mono-tech">{traceErr}</div>}

        {dyn && dyn.trace_filename && (
          <div className="grid sm:grid-cols-3 gap-2.5 text-[11px] pt-1">
            <div className="bg-emerald-950/25 border border-emerald-800/50 rounded p-2.5 space-y-1">
              <div className="font-mono-tech text-[10px] text-emerald-300 font-semibold">
                MATCHED RUNTIME ({dyn.coverage_pct ?? 0}% coverage)
              </div>
              <div className="text-slate-300 font-mono-tech break-all">
                {[...(dyn.matched_domains || []), ...(dyn.matched_ips || []), ...(dyn.matched_files || [])].join(", ") || "None"}
              </div>
            </div>
            <div className="bg-[#131823] border border-white/[0.06] rounded p-2.5 space-y-1">
              <div className="font-mono-tech text-[10px] text-slate-400 font-semibold">
                STATIC ONLY (NOT SEEN IN TRACE)
              </div>
              <div className="text-slate-400 font-mono-tech break-all">
                {[...(dyn.unseen_domains || []), ...(dyn.unseen_ips || []), ...(dyn.unseen_files || [])].join(", ") || "None"}
              </div>
            </div>
            <div className="bg-amber-950/25 border border-amber-800/50 rounded p-2.5 space-y-1">
              <div className="font-mono-tech text-[10px] text-amber-300 font-semibold">
                RUNTIME ONLY (DYNAMIC / UNPACKED)
              </div>
              <div className="text-amber-200 font-mono-tech break-all">
                {[...(dyn.runtime_only_domains || []), ...(dyn.runtime_only_ips || [])].join(", ") || "None"}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* YARA Draft */}
      <section className="bg-[#0E131D] border border-white/[0.06] rounded-lg overflow-hidden">
        <div className="px-4 py-2.5 border-b border-white/[0.06] flex items-center justify-between">
          <span className="text-xs font-semibold text-slate-200 flex items-center gap-2">
            <FileCode weight="duotone" className="w-4 h-4 text-emerald-400" />
            Auto-Generated YARA Rule Draft
          </span>
          <button
            onClick={copyYara}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#131823] border border-white/[0.08] hover:border-emerald-500 text-[11px] font-mono-tech text-slate-200"
          >
            {copiedYara ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copiedYara ? "Copied" : "Copy YARA"}
          </button>
        </div>
        <pre className="p-4 bg-[#06080D] font-mono-tech text-[11px] text-emerald-200 overflow-x-auto whitespace-pre-wrap">
          {record.yara_draft}
        </pre>
      </section>
    </div>
  );
}
