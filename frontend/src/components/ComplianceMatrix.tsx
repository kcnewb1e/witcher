import React, { useEffect, useRef, useState } from "react";
import { ArrowCounterClockwise, ArrowsClockwise, Check, CheckCircle, HardDrives, X } from "@phosphor-icons/react";
import { animate } from "animejs";
import { ComplianceSummary } from "../types";
import { apiFetch } from "../utils/api";
import { animateReadinessMeter, animateStaggerIn, prefersReducedMotion } from "../utils/motion";

function readinessColor(pct: number): string {
  if (pct >= 80) return "#10B981";
  if (pct >= 50) return "#F59E0B";
  return "#E5484D";
}

interface Props {
  caseId: string;
  defaultHost: string;
  summary: ComplianceSummary;
  onFocusNode: (nodeId: string) => void;
  onUpdated: (summary: ComplianceSummary) => void;
}

export const ComplianceMatrix: React.FC<Props> = ({
  caseId,
  defaultHost,
  summary,
  onFocusNode,
  onUpdated,
}) => {
  const [filterStd, setFilterStd] = useState("ALL");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [probeMsg, setProbeMsg] = useState<string>("");

  // Ephemeral in-memory SSH credentials for live probes (never stored to SQLite or localStorage).
  const [sshHost, setSshHost] = useState(defaultHost === "prod-linux-01" || defaultHost === "target-shop.com" ? "" : defaultHost);
  const [sshPort, setSshPort] = useState(22);
  const [sshUser, setSshUser] = useState("root");
  const [sshPass, setSshPass] = useState("");
  const [justVerifiedId, setJustVerifiedId] = useState<string | null>(null);
  const [attestingId, setAttestingId] = useState<string | null>(null);
  const [attestNote, setAttestNote] = useState<string>("Verified manually by DFIR analyst");
  const meterBarRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const meterNumRefs = useRef<Record<string, HTMLSpanElement | null>>({});
  const tableRef = useRef<HTMLDivElement | null>(null);

  const rows = summary.controls.filter((c) => filterStd === "ALL" || c.standard === filterStd);

  useEffect(() => {
    const cleanups: Array<() => void> = [];
    for (const key of ["NIST", "PCI-DSS", "OJK", "BI"]) {
      const pct = summary.by_standard[key] ?? 0;
      cleanups.push(animateReadinessMeter(meterBarRefs.current[key] || null, meterNumRefs.current[key] || null, pct));
    }
    return () => cleanups.forEach((fn) => fn());
  }, [summary.by_standard]);

  useEffect(() => {
    return animateStaggerIn(tableRef.current, ".witcher-comp-row", {
      maxItems: 12,
      duration: 180,
      stepMs: 22,
      y: 5,
    });
  }, [filterStd, caseId]);

  useEffect(() => {
    if (!justVerifiedId || !tableRef.current || prefersReducedMotion()) return;
    const rowEl = tableRef.current.querySelector(`[data-control-id="${CSS.escape(justVerifiedId)}"]`);
    if (!rowEl) return;
    const anim = animate(rowEl, {
      backgroundColor: ["rgba(16, 185, 129, 0.24)", "rgba(16, 185, 129, 0)"],
      duration: 620,
      ease: "outQuad",
    });
    return () => {
      anim.pause();
    };
  }, [justVerifiedId]);

  async function handleReverifySSH(controlId: string) {
    if (!sshHost.trim()) {
      setProbeMsg("Enter a real SSH Host above for live verification, or use Manual Check.");
      return;
    }
    setBusyId(controlId);
    setProbeMsg("");
    try {
      const res = await apiFetch(`/api/cases/${encodeURIComponent(caseId)}/compliance/reverify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          control_id: controlId,
          host: sshHost.trim(),
          port: Number(sshPort),
          username: sshUser.trim() || "root",
          password: sshPass || null,
        }),
      });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const data = await res.json();
      onUpdated(data.compliance);
      setJustVerifiedId(controlId);
      setProbeMsg(`SSH Verified [${controlId}]: ${data.probe?.probe_output || "OK"}`);
    } catch (err) {
      setProbeMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleManualAttest(controlId: string, note: string) {
    setBusyId(controlId);
    setProbeMsg("");
    try {
      const res = await apiFetch(`/api/cases/${encodeURIComponent(caseId)}/compliance/attest`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          control_id: controlId,
          status: "Comply",
          analyst_note: note.trim() || "Verified manually by DFIR analyst",
        }),
      });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const data = await res.json();
      onUpdated(data.compliance);
      setJustVerifiedId(controlId);
      setAttestingId(null);
      setProbeMsg(`Manual Attestation recorded for ${controlId}`);
    } catch (err) {
      setProbeMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  async function handleUndoOverride(controlId: string) {
    setBusyId(controlId);
    setProbeMsg("");
    try {
      const encodedControl = controlId.split("/").map(encodeURIComponent).join("/");
      const res = await apiFetch(
        `/api/cases/${encodeURIComponent(caseId)}/compliance/override/${encodedControl}`,
        { method: "DELETE" }
      );
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const data = await res.json();
      onUpdated(data.compliance);
      setProbeMsg(`Reverted verification override for ${controlId}`);
    } catch (err) {
      setProbeMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="flex-1 overflow-y-auto p-6 bg-[#090C11] space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            Regulatory &amp; Technical Compliance Matrix
          </h2>
          <p className="font-mono-tech text-[11px] text-slate-500">
            Distinguishes SSH Live Probes from Manual Attestation ({summary.overall_percent !== null ? `${summary.overall_percent}% ready` : "Not Assessed"} · {summary.assessed_count ?? summary.controls.length}/{summary.applicable_count ?? summary.controls.length} verified · {summary.gaps_remaining} open/pending)
          </p>
          {summary.scope_note && (
            <p className="font-mono-tech text-[10px] text-slate-500 mt-0.5">{summary.scope_note}</p>
          )}
        </div>
        {probeMsg && (
          <span className="px-2.5 py-1 rounded-sm bg-[#121722] border border-sky-700 font-mono-tech text-[11px] text-sky-200 max-w-md truncate">
            {probeMsg}
          </span>
        )}
      </div>

      {/* Ephemeral Live SSH Target Bar */}
      <div className="bg-[#10141D] border border-[#222B3E] rounded-sm p-3 flex flex-wrap items-center gap-2.5 text-xs">
        <span className="inline-flex items-center gap-1.5 font-mono-tech text-[11px] text-slate-400">
          <HardDrives weight="duotone" className="w-4 h-4 text-sky-400" />
          Live SSH Probe (in-memory only):
        </span>
        <input
          value={sshHost}
          onChange={(e) => setSshHost(e.target.value)}
          placeholder="Target IP / demo-target"
          className="px-2.5 py-1 rounded-sm bg-[#090C11] border border-[#252E42] font-mono-tech text-[11px] w-44"
        />
        <input
          type="number"
          value={sshPort}
          onChange={(e) => setSshPort(Number(e.target.value))}
          className="px-2 py-1 rounded-sm bg-[#090C11] border border-[#252E42] font-mono-tech text-[11px] w-20"
        />
        <input
          value={sshUser}
          onChange={(e) => setSshUser(e.target.value)}
          placeholder="user"
          className="px-2.5 py-1 rounded-sm bg-[#090C11] border border-[#252E42] font-mono-tech text-[11px] w-24"
        />
        <input
          type="password"
          value={sshPass}
          onChange={(e) => setSshPass(e.target.value)}
          placeholder="password (optional)"
          className="px-2.5 py-1 rounded-sm bg-[#090C11] border border-[#252E42] font-mono-tech text-[11px] w-44"
        />
      </div>

      {/* Horizontal Readiness Meters */}
      <div className="grid grid-cols-4 gap-3">
        {[
          ["NIST", "NIST 800-53 & 61"],
          ["PCI-DSS", "PCI-DSS v4.0"],
          ["OJK", "OJK POJK 11-2022"],
          ["BI", "BI PBI 23-6-2021"],
        ].map(([key, title]) => {
          const pct = summary.by_standard[key] ?? 0;
          const color = readinessColor(pct);
          return (
            <div key={key} className="bg-[#10141D] border border-[#222B3E] rounded-sm p-3 space-y-2">
              <div className="flex items-baseline justify-between font-mono-tech text-xs">
                <span className="font-semibold text-slate-200">{title}</span>
                <span ref={(el) => { meterNumRefs.current[key] = el; }} style={{ color }}>{pct}%</span>
              </div>
              <div className="h-1.5 bg-[#1B2232] rounded-sm overflow-hidden">
                <div
                  ref={(el) => { meterBarRefs.current[key] = el; }}
                  className="h-full"
                  style={{ width: `${pct}%`, backgroundColor: color }}
                />
              </div>
            </div>
          );
        })}
      </div>

      {/* Filter Bar */}
      <div className="flex gap-1.5 font-mono-tech text-[11px]">
        {["ALL", "NIST", "PCI-DSS", "OJK", "BI"].map((std) => (
          <button
            key={std}
            onClick={() => setFilterStd(std)}
            className={`px-3 py-1 rounded-sm border transition ${
              filterStd === std
                ? "border-sky-400 bg-[#151F30] text-slate-100"
                : "border-[#242D40] bg-[#10141D] text-slate-400 hover:text-slate-200"
            }`}
          >
            {std === "ALL" ? `All Controls (${summary.controls.length})` : std}
          </button>
        ))}
      </div>

      {/* Audit Table */}
      <div ref={tableRef} className="bg-[#10141D] border border-[#222B3E] rounded-sm overflow-hidden text-xs">
        <div className="grid grid-cols-12 px-4 py-2.5 bg-[#131823] border-b border-[#222B3E] font-mono-tech text-[10px] uppercase tracking-wider text-slate-500">
          <div className="col-span-2">Control ID</div>
          <div className="col-span-4">Verification Requirement</div>
          <div className="col-span-2">Graph Link</div>
          <div className="col-span-2">Status &amp; Proof</div>
          <div className="col-span-2 text-right">Verify Actions</div>
        </div>
        {rows.map((row) => (
          <div
            key={row.control_id}
            data-control-id={row.control_id}
            title={`${row.detail}${row.analyst_note ? `\nAnalyst Note: ${row.analyst_note}` : ""}${row.probe_cmd_hint ? `\nSSH Probe: ${row.probe_cmd_hint}` : ""}\nRemediation: ${row.remediation_cmd}`}
            className="witcher-comp-row grid grid-cols-12 items-center px-4 py-3 border-b border-[#1A2130] last:border-b-0 hover:bg-[#131823]/60"
          >
            <div className="col-span-2 font-mono-tech font-medium text-slate-200">{row.control_id}</div>
            <div className="col-span-4 text-slate-300 pr-3">
              <div>{row.title}</div>
              {row.analyst_note && (
                <div className="mt-1 font-mono-tech text-[10px] text-emerald-300/85 truncate" title={row.analyst_note}>
                  Note: {row.analyst_note}
                </div>
              )}
            </div>
            <div className="col-span-2 font-mono-tech text-[11px]">
              {row.linked_node_id ? (
                <button
                  onClick={() => onFocusNode(row.linked_node_id!)}
                  className="text-sky-300 hover:underline truncate max-w-full"
                >
                  node: {row.linked_node_label}
                </button>
              ) : (
                <span className="text-slate-500">case manifest</span>
              )}
            </div>
            <div className="col-span-2 font-mono-tech text-[11px] flex items-center gap-1.5 flex-wrap">
              <span
                className={`px-2 py-0.5 rounded-sm border whitespace-nowrap ${
                  row.status === "Comply"
                    ? "bg-emerald-950/50 border-emerald-700 text-emerald-300"
                    : row.status === "Pending Verification"
                    ? "bg-sky-950/50 border-sky-700 text-sky-300"
                    : row.status === "Action Needed" || row.status === "Not Assessed"
                    ? "bg-orange-950/50 border-orange-700 text-orange-300"
                    : row.status === "Not Applicable"
                    ? "bg-slate-900 border-slate-700 text-slate-400"
                    : "bg-red-950/50 border-red-800 text-red-300"
                }`}
              >
                {row.status}
              </span>
              {row.verification_mode && row.verification_mode !== "unverified" && (
                <span className="text-[10px] text-slate-400 whitespace-nowrap shrink-0">[{row.verification_mode}]</span>
              )}
            </div>
            <div className="col-span-2 text-right font-mono-tech text-[11px] flex items-center justify-end gap-1.5">
              {row.status === "Comply" ? (
                <>
                  <span className="text-slate-500 whitespace-nowrap">{row.verified_at || "Verified"} OK</span>
                  {(row.verification_mode === "manual" ||
                    row.verification_mode === "ssh-live" ||
                    row.verification_mode === "ssh-probe") && (
                    <button
                      disabled={busyId === row.control_id}
                      onClick={() => handleUndoOverride(row.control_id)}
                      className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-sm bg-[#161C29] border border-[#2B3954] hover:border-amber-400 text-slate-300"
                      title={`Revert verification (${row.detail})`}
                    >
                      <ArrowCounterClockwise weight="bold" className="w-3 h-3" />
                      <span>Undo</span>
                    </button>
                  )}
                </>
              ) : attestingId === row.control_id ? (
                <div className="flex items-center gap-1 w-full justify-end">
                  <input
                    value={attestNote}
                    onChange={(e) => setAttestNote(e.target.value)}
                    placeholder="Evidence note"
                    className="px-1.5 py-0.5 rounded-sm bg-[#090C11] border border-emerald-700 text-[10px] text-slate-200 w-28"
                  />
                  <button
                    disabled={busyId === row.control_id}
                    onClick={() => handleManualAttest(row.control_id, attestNote)}
                    className="p-1 rounded-sm bg-emerald-800 hover:bg-emerald-700 text-white"
                    title="Confirm attestation"
                  >
                    <Check weight="bold" className="w-3 h-3" />
                  </button>
                  <button
                    onClick={() => setAttestingId(null)}
                    className="p-1 rounded-sm bg-[#161C29] border border-[#2B3954] text-slate-400 hover:text-slate-200"
                    title="Cancel"
                  >
                    <X weight="bold" className="w-3 h-3" />
                  </button>
                </div>
              ) : (
                <>
                  {row.can_reverify_live && (
                    <button
                      disabled={busyId === row.control_id}
                      onClick={() => handleReverifySSH(row.control_id)}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded-sm bg-[#161C29] border border-[#2B3954] hover:border-sky-400 text-sky-200"
                      title={row.probe_cmd_hint ? `Run dynamic SSH probe: ${row.probe_cmd_hint}` : "Run allowlisted SSH verification command on real target"}
                    >
                      <ArrowsClockwise weight="duotone" className={`w-3.5 h-3.5 ${busyId === row.control_id ? "animate-spin" : ""}`} />
                      SSH
                    </button>
                  )}
                  <button
                    disabled={busyId === row.control_id}
                    onClick={() => {
                      setAttestNote("Verified manually by DFIR analyst");
                      setAttestingId(row.control_id);
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-sm bg-[#161C29] border border-[#2B3954] hover:border-emerald-400 text-emerald-300"
                    title="Record manual analyst verification with evidence note"
                  >
                    <CheckCircle weight="duotone" className="w-3.5 h-3.5" />
                    Manual
                  </button>
                </>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
