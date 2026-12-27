import React, { useEffect, useRef, useState } from "react";
import {
  X,
  TerminalWindow,
  UploadSimple,
  HardDrives,
  Cube,
  FileText,
  Sparkle,
  CheckCircle,
  CaretDown,
  CaretRight,
  PencilSimple,
  Trash,
  CloudArrowUp,
  ShieldCheck,
  SlidersHorizontal,
} from "@phosphor-icons/react";
import { animate } from "animejs";
import { ForensicGraph } from "../types";
import { apiFetch, getAuthHeaders } from "../utils/api";
import { animateModalIn, prefersReducedMotion } from "../utils/motion";

type DetectedKind =
  | "nginx"
  | "waf"
  | "firewall"
  | "auditd"
  | "wazuh"
  | "evtx"
  | "sysmon"
  | "auth"
  | "docker"
  | "bundle"
  | "gzip"
  | "unknown";

interface ScannedFile {
  file: File;
  kind: DetectedKind;
  badge: string;
  detectedHost: string | null;
  anchors: string[];
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function extractHostAndAnchorsFromLines(lines: string[]): {
  host: string | null;
  anchors: string[];
} {
  let host: string | null = null;
  const anchorSet = new Set<string>();
  const hostRe = /(?:host=|hostname=|devname=|"Computer"\s*:\s*"|"DeviceName"\s*:\s*"|"ClientRequestHost"\s*:\s*"|"host"\s*:\s*"|server:\s*)([A-Za-z0-9][A-Za-z0-9._-]{1,62})/;
  const syslogIsoRe = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*\s+([A-Za-z0-9][A-Za-z0-9._-]{1,62})\s+/;
  const syslogBsdRe = /^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+([A-Za-z0-9][A-Za-z0-9._-]{1,62})\s+[A-Za-z0-9_./-]+(?:\[\d+\])?:/;
  const skipHosts = new Set([
    "localhost", "127.0.0.1", "0.0.0.0", "-", "unknown", "ubuntu", "linux",
    "get", "post", "put", "delete", "patch", "head", "allow", "deny", "drop",
    "accept", "block", "reject", "process", "network", "file", "auth", "fw", "waf",
  ]);
  const ipRe = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g;
  const pathRe = /"(?:GET|POST|PUT|DELETE|PATCH)\s+([^\s?"]{3,64})/;
  const suspectRe = /(\.\.|%2f|upload|shell|cache|union|select|pkexec|sudo|euid=0|base64|curl|mysqldump|detect|command_injection|932100|4444)/i;

  for (const rawLine of lines.slice(0, 80)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    if (!host) {
      const m = line.match(hostRe) || line.match(syslogIsoRe) || line.match(syslogBsdRe);
      if (m && m[1] && !skipHosts.has(m[1].toLowerCase()) && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(m[1])) {
        host = m[1];
      }
    }
    if (suspectRe.test(line)) {
      const pm = line.match(pathRe);
      if (pm && pm[1] && !pm[1].startsWith("/static/")) anchorSet.add(pm[1]);
      for (const im of line.matchAll(ipRe)) {
        const ip = im[1];
        if (!ip.startsWith("127.") && !ip.startsWith("10.") && !ip.startsWith("192.168.")) {
          anchorSet.add(ip);
        }
      }
    }
    if (anchorSet.size >= 4) break;
  }
  return { host, anchors: Array.from(anchorSet).slice(0, 4) };
}

async function inspectLocalFile(f: File): Promise<ScannedFile> {
  const name = f.name.toLowerCase();
  if (name.endsWith(".tar")) {
    return {
      file: f,
      kind: "docker",
      badge: "Docker Image (.tar)",
      detectedHost: name.replace(/\.tar$/, ""),
      anchors: [],
    };
  }
  if (name.endsWith(".json") && !name.endsWith(".jsonl")) {
    try {
      const head = await f.slice(0, 8192).text();
      if (head.includes('"schema_version"') || head.includes('"hosts"') || head.includes('"sections"')) {
        const mHost = head.match(/"target_hosts"\s*:\s*\[\s*"([^"]+)"/);
        return {
          file: f,
          kind: "bundle",
          badge: "Witcher Bundle (.json)",
          detectedHost: mHost?.[1] || null,
          anchors: [],
        };
      }
    } catch {
      // fall through to log inspection
    }
  }

  let textSample = "";
  try {
    const slice = f.slice(0, 98304);
    if (name.endsWith(".gz") && !name.endsWith(".tar.gz") && typeof DecompressionStream !== "undefined") {
      try {
        const ds = new DecompressionStream("gzip");
        const reader = slice.stream().pipeThrough(ds).getReader();
        const { value } = await reader.read();
        reader.cancel().catch(() => {});
        if (value) textSample = new TextDecoder().decode(value);
      } catch {
        return {
          file: f,
          kind: "gzip",
          badge: "Gzip Log Stream",
          detectedHost: null,
          anchors: [],
        };
      }
    } else if (name.endsWith(".tar.gz") || name.endsWith(".tgz")) {
      return {
        file: f,
        kind: "gzip",
        badge: "Compressed Log Archive",
        detectedHost: null,
        anchors: [],
      };
    } else {
      textSample = await slice.text();
    }
  } catch {
    return { file: f, kind: "unknown", badge: "Binary / Unreadable", detectedHost: null, anchors: [] };
  }

  const lines = textSample.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const { host, anchors } = extractHostAndAnchorsFromLines(lines);

  if (lines.some((l) => l.trim().startsWith("{") && (l.includes('"ClientIP"') || l.includes('"ClientRequestURI"') || l.includes('"terminatingRuleId"') || l.includes('"transaction"')))) {
    const isCf = lines.some((l) => l.includes('"ClientRequestURI"'));
    const isAws = lines.some((l) => l.includes('"terminatingRuleId"'));
    return {
      file: f,
      kind: "waf",
      badge: isCf ? "Cloudflare WAF" : isAws ? "AWS WAF" : "ModSecurity JSON",
      detectedHost: host,
      anchors,
    };
  }
  if (lines.some((l) => l.includes("ModSecurity:"))) {
    return { file: f, kind: "waf", badge: "ModSecurity WAF", detectedHost: host, anchors };
  }
  if (lines.some((l) => /(?:srcip=.*dstip=|,TRAFFIC,|,THREAT,|filterlog|\[UFW\s|IN=.*SRC=.*DST=.*PROTO=|\b(?:ACCEPT|REJECT)\s+OK\b)/i.test(l) || (/\b(ALLOW|DENY|DROP|REJECT|ACCEPT)\b/i.test(l) && /\d{1,3}(?:\.\d{1,3}){3}:\d+.*\d{1,3}(?:\.\d{1,3}){3}:\d+/.test(l)))) {
    const isFg = lines.some((l) => l.includes("srcip="));
    const isPa = lines.some((l) => l.includes(",TRAFFIC,") || l.includes(",THREAT,"));
    const isVpc = lines.some((l) => /\b(ACCEPT|REJECT)\s+\w+$/.test(l.trim()));
    const isUfw = lines.some((l) => /\[UFW|IN=.*SRC=/.test(l));
    return {
      file: f,
      kind: "firewall",
      badge: isFg ? "FortiGate FW" : isPa ? "Palo Alto PAN-OS" : isVpc ? "AWS VPC Flow" : isUfw ? "UFW / iptables FW" : "Firewall / Flow Log",
      detectedHost: host,
      anchors,
    };
  }
  if (lines.some((l) => /\b(GET|POST|PUT|DELETE|PATCH)\s+\/\S*\s+\d{3}\s+(BLOCK|DENY|ALLOW|DETECT|LOG|MONITOR|COUNT|BYPASS)\b/i.test(l) || /#\s*Fields:.*\bclient_ip\b.*\brule_id\b/i.test(l))) {
    return { file: f, kind: "waf", badge: "WAF Security Log", detectedHost: host, anchors };
  }
  if (lines.some((l) => l.includes("type=") && l.includes("msg=audit("))) {
    return { file: f, kind: "auditd", badge: "Linux auditd", detectedHost: host, anchors };
  }
  if (lines.some((l) => l.trim().startsWith("{") && l.includes('"rule"') && (l.includes('"agent"') || l.includes('"syscheck"')))) {
    return { file: f, kind: "wazuh", badge: "Wazuh / OSSEC JSON", detectedHost: host, anchors };
  }
  if (
    lines.some((l) => (l.trim().startsWith("{") && (l.includes('"EventID"') || l.includes("SysmonForLinux"))) || (name.endsWith(".csv") && /(?:EventID|CommandLine|ScriptBlockText)/i.test(l)))
  ) {
    return {
      file: f,
      kind: name.endsWith(".csv") ? "evtx" : "sysmon",
      badge: name.endsWith(".csv") ? "Windows EVTX / Sysmon CSV" : "Sysmon / EVTX JSONL",
      detectedHost: host,
      anchors,
    };
  }
  if (lines.some((l) => /#\s*Fields:.*\b(command_line|process|event_type|pid)\b/i.test(l) || /\s+(PROCESS|NETWORK|FILE)\s+\S+\s+\d+\s+\d+\s+/.test(l))) {
    return { file: f, kind: "sysmon", badge: "EDR Telemetry Log", detectedHost: host, anchors };
  }
  if (lines.some((l) => /\d{1,3}(?:\.\d{1,3}){3}.*"(?:GET|POST|PUT|DELETE|HEAD|PATCH)\s+/.test(l) || /\[error\].*FastCGI/i.test(l) || (l.trim().startsWith("{") && (l.includes('"remote_addr"') || l.includes('"client_ip"'))))) {
    return { file: f, kind: "nginx", badge: "Nginx / Apache / Web JSON", detectedHost: host, anchors };
  }
  if (lines.some((l) => /(sshd|sudo|pkexec|useradd|systemd|pam_unix|su\[)/i.test(l))) {
    return { file: f, kind: "auth", badge: "Linux Auth / Syslog", detectedHost: host, anchors };
  }
  return { file: f, kind: "unknown", badge: "Auto-Detect Telemetry", detectedHost: host, anchors };
}

function kindBadgeClasses(kind: DetectedKind): string {
  switch (kind) {
    case "nginx":
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    case "waf":
      return "bg-rose-500/15 text-rose-300 border-rose-500/30";
    case "firewall":
      return "bg-orange-500/15 text-orange-300 border-orange-500/30";
    case "auditd":
    case "wazuh":
      return "bg-indigo-500/15 text-indigo-300 border-indigo-500/30";
    case "evtx":
    case "sysmon":
      return "bg-sky-500/15 text-sky-300 border-sky-500/30";
    case "auth":
      return "bg-violet-500/15 text-violet-300 border-violet-500/30";
    case "docker":
      return "bg-amber-500/15 text-amber-300 border-amber-500/30";
    case "bundle":
      return "bg-cyan-500/15 text-cyan-300 border-cyan-500/30";
    case "gzip":
      return "bg-teal-500/15 text-teal-300 border-teal-500/30";
    default:
      return "bg-slate-500/15 text-slate-300 border-slate-500/30";
  }
}

interface Props {
  onClose: () => void;
  onCollected: (graph: ForensicGraph) => void;
}

type Adapter = "logs" | "ssh" | "docker" | "bundle";

export const ZeroDropCollectorModal: React.FC<Props> = ({ onClose, onCollected }) => {
  const [adapter, setAdapter] = useState<Adapter>("logs");
  const [hosts, setHosts] = useState("127.0.0.1");
  const [username, setUsername] = useState("root");
  const [port, setPort] = useState(2222);
  const [password, setPassword] = useState("");
  const [bastion, setBastion] = useState("");
  const [useSudo, setUseSudo] = useState(false);
  const [since, setSince] = useState("7d");
  const [caseHint, setCaseHint] = useState("");
  const [pivotBefore, setPivotBefore] = useState(0);

  // Smart log drop states
  const [scannedFiles, setScannedFiles] = useState<ScannedFile[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const [pasteMode, setPasteMode] = useState(false);
  const [rawSnippet, setRawSnippet] = useState(
    '185.220.101.44 - - [23/Dec/2026:02:11:04 +0000] "POST /cgi-bin/..%2fsh?cmd=id HTTP/1.1" 200 541\n2026-12-23T02:14:09Z web-01 pkexec[4905]: uid=33 euid=0 ruid=33'
  );
  const [hostOverride, setHostOverride] = useState("");
  const [editingHost, setEditingHost] = useState(false);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [uploadPct, setUploadPct] = useState<number | null>(null);
  const [singleFile, setSingleFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [logs, setLogs] = useState<string[]>([
    "[ready] Zero-drop protocol standing by (0 files written to target disk)",
  ]);

  const backdropRef = useRef<HTMLDivElement | null>(null);
  const panelRef = useRef<HTMLDivElement | null>(null);
  const logBoxRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => animateModalIn(backdropRef.current, panelRef.current), []);

  useEffect(() => {
    const box = logBoxRef.current;
    if (!box || prefersReducedMotion()) return;
    const last = box.lastElementChild;
    if (!last) return;
    const anim = animate(last, {
      opacity: [0, 1],
      translateY: [5, 0],
      duration: 180,
      ease: "outExpo",
    });
    return () => {
      anim.pause();
    };
  }, [logs.length]);

  const appendLog = (msg: string) => setLogs((prev) => [...prev, msg]);

  // Derived auto-intelligence from dropped files or pasted text
  const autoDetectedHost = (() => {
    if (pasteMode) {
      const info = extractHostAndAnchorsFromLines(rawSnippet.split(/\r?\n/));
      return info.host;
    }
    return scannedFiles.find((s) => s.detectedHost)?.detectedHost || null;
  })();

  const suggestedAnchors = (() => {
    const sourceLines = pasteMode
      ? extractHostAndAnchorsFromLines(rawSnippet.split(/\r?\n/)).anchors
      : scannedFiles.flatMap((s) => s.anchors);
    return Array.from(new Set(sourceLines)).slice(0, 4);
  })();

  const effectiveHostLabel = hostOverride.trim() || autoDetectedHost || "";

  async function addIncomingFiles(fileList: FileList | File[]) {
    const arr = Array.from(fileList);
    if (!arr.length) return;
    setError("");
    const inspected = await Promise.all(arr.map(inspectLocalFile));
    setScannedFiles((prev) => {
      const existingNames = new Set(prev.map((x) => `${x.file.name}:${x.file.size}`));
      const fresh = inspected.filter((x) => !existingNames.has(`${x.file.name}:${x.file.size}`));
      return [...prev, ...fresh];
    });
    const hostHit = inspected.find((x) => x.detectedHost)?.detectedHost;
    appendLog(
      `[ready] ${inspected.length} file(s)${hostHit ? ` · ${hostHit}` : ""}`
    );
  }

  function removeFile(idx: number) {
    setScannedFiles((prev) => prev.filter((_, i) => i !== idx));
  }

  function toggleSuggestedAnchor(token: string) {
    setCaseHint((prev) => {
      const tokens = prev.split(/\s+/).filter(Boolean);
      if (tokens.includes(token)) {
        return tokens.filter((t) => t !== token).join(" ");
      }
      return [...tokens, token].join(" ");
    });
  }

  function uploadWithProgress(url: string, fd: FormData): Promise<ForensicGraph> {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", url);
      const authHeaders = getAuthHeaders();
      Object.entries(authHeaders).forEach(([k, v]) => xhr.setRequestHeader(k, v));
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable) {
          setUploadPct(Math.round((ev.loaded / ev.total) * 100));
        }
      };
      xhr.onload = () => {
        setUploadPct(null);
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(JSON.parse(xhr.responseText) as ForensicGraph);
        } else {
          reject(new Error(xhr.responseText || `HTTP ${xhr.status}`));
        }
      };
      xhr.onerror = () => {
        setUploadPct(null);
        reject(new Error("Network error while streaming telemetry"));
      };
      xhr.send(fd);
    });
  }

  async function handleRun() {
    setError("");
    setLoading(true);
    try {
      let graph: ForensicGraph;
      if (adapter === "ssh") {
        appendLog(`[stream] Connecting via AsyncSSH stdin pipe to ${hosts}:${port}...`);
        const res = await apiFetch("/api/collect/ssh", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            hosts: hosts.split(",").map((h) => h.trim()).filter(Boolean),
            username,
            port: Number(port),
            password: password || null,
            bastion_host: bastion || null,
            use_sudo: useSudo,
            since,
            case_hint: caseHint || null,
            pivot_before_min: pivotBefore,
            pivot_after_min: Math.max(30, Math.round(pivotBefore / 2)),
          }),
        });
        if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
        graph = await res.json();
      } else if (adapter === "logs") {
        if (!pasteMode) {
          if (!scannedFiles.length) {
            throw new Error("Drop at least one log file, .gz archive, Docker .tar, or bundle JSON");
          }
          // Smart auto-route if a single Docker .tar or Offline Bundle .json was dropped here
          if (scannedFiles.length === 1 && scannedFiles[0].kind === "docker") {
            const f = scannedFiles[0].file;
            appendLog(`[auto-route] Detected Docker image ${f.name}, inspecting layers...`);
            const fd = new FormData();
            fd.append("file", f);
            fd.append("image_name", f.name);
            graph = await uploadWithProgress("/api/collect/docker", fd);
          } else if (scannedFiles.length === 1 && scannedFiles[0].kind === "bundle") {
            const f = scannedFiles[0].file;
            appendLog(`[auto-route] Detected offline bundle ${f.name}, importing...`);
            const fd = new FormData();
            fd.append("file", f);
            graph = await uploadWithProgress("/api/collect/bundle", fd);
          } else {
            appendLog(`[stream] Streaming ${scannedFiles.length} file(s) with auto-classification...`);
            const fd = new FormData();
            for (const sf of scannedFiles) {
              fd.append("files", sf.file);
            }
            fd.append("host", effectiveHostLabel || "auto");
            if (caseHint.trim()) fd.append("case_hint", caseHint.trim());
            fd.append("pivot_before_min", String(pivotBefore));
            fd.append("pivot_after_min", String(Math.max(30, Math.round(pivotBefore / 2))));
            graph = await uploadWithProgress("/api/collect/logs-upload", fd);
          }
        } else {
          if (!rawSnippet.trim()) {
            throw new Error("Paste raw Web, Sysmon, or Auth log lines first");
          }
          const lines = rawSnippet.split(/\r?\n/).filter((l) => l.trim().length > 0);
          const webPart: string[] = [];
          const authPart: string[] = [];
          for (const ln of lines) {
            if (
              ln.trim().startsWith("{") ||
              /(sshd|sudo|pkexec|useradd|systemd|pam_unix|su\[)/i.test(ln)
            ) {
              authPart.push(ln);
            } else {
              webPart.push(ln);
            }
          }
          appendLog("[stream] Auto-parsing raw snippet into anchor-and-pivot graph...");
          const res = await apiFetch("/api/collect/logs", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              host: effectiveHostLabel || "auto",
              web_log: webPart.join("\n"),
              auth_log: authPart.join("\n"),
              case_hint: caseHint.trim() || null,
              pivot_before_min: pivotBefore,
              pivot_after_min: Math.max(30, Math.round(pivotBefore / 2)),
            }),
          });
          if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
          graph = await res.json();
        }
      } else if (adapter === "docker") {
        if (!singleFile) throw new Error("Select a Docker image .tar file first");
        appendLog(`[docker] Inspecting image layers in ${singleFile.name} (read-only)...`);
        const fd = new FormData();
        fd.append("file", singleFile);
        fd.append("image_name", singleFile.name);
        graph = await uploadWithProgress("/api/collect/docker", fd);
      } else {
        if (!singleFile) throw new Error("Select a witcher_bundle.json file first");
        appendLog(`[bundle] Importing ${singleFile.name}...`);
        const fd = new FormData();
        fd.append("file", singleFile);
        graph = await uploadWithProgress("/api/collect/bundle", fd);
      }

      if (graph.stream_stats && graph.stream_stats.total_lines) {
        appendLog(
          `[filter] Scanned ${graph.stream_stats.total_lines.toLocaleString()} lines -> stripped ${(graph.stream_stats.static_stripped || 0).toLocaleString()} static assets`
        );
      }
      appendLog(`[done] Correlated ${graph.nodes.length} nodes (${graph.bytes_dropped_on_target}B dropped)`);
      onCollected(graph);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  return (
    <div ref={backdropRef} className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div
        ref={panelRef}
        className="w-full max-w-4xl bg-[#0C121E] border border-white/[0.1] rounded-2xl flex flex-col overflow-hidden shadow-[0_32px_90px_rgba(0,0,0,0.85)] text-slate-200"
      >
        {/* Top Modal Header */}
        <div className="px-5 py-3.5 bg-gradient-to-r from-[#0B101B] via-[#101829] to-[#0B101B] border-b border-white/[0.08] flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <span className="w-8 h-8 rounded-xl bg-sky-500/15 border border-sky-400/30 flex items-center justify-center shrink-0">
              <Sparkle weight="duotone" className="w-4 h-4 text-sky-300" />
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="font-semibold text-sm text-slate-100 truncate">
                  Zero-Drop Telemetry Collector
                </span>
                <span className="px-2 py-0.5 rounded-full bg-emerald-500/10 border border-emerald-500/25 font-mono-tech text-[10px] text-emerald-300 shrink-0">
                  0B On-Target Writes
                </span>
              </div>
              <div className="text-[11px] text-slate-400 truncate">
                Auto-classifies logs, detects hostnames &amp; correlates attack chains automatically
              </div>
            </div>
          </div>
          <button
            onClick={onClose}
            className="w-7 h-7 rounded-full bg-white/[0.05] hover:bg-white/[0.1] flex items-center justify-center text-slate-400 hover:text-slate-100 transition shrink-0"
            title="Close Collector"
          >
            <X weight="bold" className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* Body Layout */}
        <div className="grid grid-cols-12 min-h-[460px]">
          {/* Left Source Adapters */}
          <div className="col-span-4 border-r border-white/[0.07] p-3.5 space-y-2 bg-[#090D16]">
            <div className="text-[10px] font-mono-tech uppercase tracking-wider text-slate-500 px-1.5 mb-1">
              Collection Source
            </div>
            {(
              [
                ["logs", "Smart Drop & Logs", "Auto-detect Web, Sysmon & Auth", FileText, "AUTO"],
                ["ssh", "Linux SSH Stream", "Agentless POSIX stdin pipe", HardDrives, "LIVE"],
                ["docker", "Docker Image (.tar)", "Inspect layers & SUID bits", Cube, "TAR"],
                ["bundle", "Offline Bundle (.json)", "Import collector snapshot", UploadSimple, "JSON"],
              ] as const
            ).map(([key, title, sub, Icon, tag]) => {
              const active = adapter === key;
              return (
                <button
                  key={key}
                  type="button"
                  onClick={() => {
                    setAdapter(key);
                    setError("");
                  }}
                  className={`w-full text-left p-2.5 rounded-xl border transition-all flex items-start gap-2.5 cursor-pointer ${
                    active
                      ? "bg-gradient-to-br from-[#131E33] to-[#0E1626] border-sky-400/50 shadow-[0_0_0_1px_rgba(56,189,248,0.18)]"
                      : "bg-white/[0.02] border-white/[0.06] hover:bg-white/[0.04] hover:border-white/[0.12]"
                  }`}
                >
                  <span
                    className={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 mt-0.5 ${
                      active ? "bg-sky-500/20 text-sky-300" : "bg-white/[0.05] text-slate-400"
                    }`}
                  >
                    <Icon weight="duotone" className="w-4 h-4" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="text-xs font-semibold text-slate-100 truncate">{title}</span>
                      <span
                        className={`px-1.5 py-0.5 rounded text-[9px] font-mono-tech font-semibold ${
                          active ? "bg-sky-400/15 text-sky-300" : "bg-white/[0.05] text-slate-500"
                        }`}
                      >
                        {tag}
                      </span>
                    </div>
                    <div className="text-[10.5px] text-slate-400 truncate mt-0.5">{sub}</div>
                  </div>
                </button>
              );
            })}
            <div
              className="p-2.5 rounded-xl border border-white/[0.04] bg-white/[0.015] opacity-45"
              title="Planned for Phase 2 via agentless WinRM/Impacket"
            >
              <div className="text-[11px] font-semibold text-slate-300">Windows &amp; Unix (Phase 2)</div>
              <div className="font-mono-tech text-[10px] text-slate-500">WinRM EVTX &amp; BSD SSH</div>
            </div>
          </div>

          {/* Right Workspace */}
          <div className="col-span-8 p-5 flex flex-col justify-between gap-3.5 text-xs bg-[#0C121E]">
            <div className="space-y-3.5">
              {adapter === "logs" && (
                <>
                  {/* Mode Header Strip */}
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-[11px] text-slate-300 font-medium">
                      Drop mixed logs or archives directly. Host &amp; formats are auto-detected.
                    </div>
                    <button
                      type="button"
                      onClick={() => setPasteMode((m) => !m)}
                      className="px-2.5 py-1 rounded-lg bg-white/[0.04] hover:bg-white/[0.08] border border-white/[0.08] text-[11px] font-medium text-sky-300 transition shrink-0 cursor-pointer"
                    >
                      {pasteMode ? "Switch to File Drop" : "Paste Raw Text"}
                    </button>
                  </div>

                  {!pasteMode ? (
                    <>
                      {/* Unified Drag & Drop Card */}
                      <label
                        onDragOver={(e) => {
                          e.preventDefault();
                          setIsDragging(true);
                        }}
                        onDragLeave={() => setIsDragging(false)}
                        onDrop={(e) => {
                          e.preventDefault();
                          setIsDragging(false);
                          if (e.dataTransfer.files?.length) {
                            addIncomingFiles(e.dataTransfer.files);
                          }
                        }}
                        className={`block p-5 rounded-xl border-2 border-dashed transition-all cursor-pointer text-center ${
                          isDragging
                            ? "border-sky-400 bg-sky-500/10 shadow-[0_0_24px_rgba(56,189,248,0.18)]"
                            : "border-white/[0.14] hover:border-sky-400/60 bg-gradient-to-br from-[#101829] to-[#0A0F1A]"
                        }`}
                      >
                        <input
                          type="file"
                          multiple
                          className="hidden"
                          accept=".log,.txt,.jsonl,.ndjson,.json,.csv,.gz,.tar.gz,.tgz,.tar"
                          onChange={(e) => {
                            if (e.target.files?.length) {
                              addIncomingFiles(e.target.files);
                              e.target.value = "";
                            }
                          }}
                        />
                        <div className="w-10 h-10 mx-auto mb-2.5 rounded-xl bg-sky-500/15 border border-sky-400/25 flex items-center justify-center text-sky-300">
                          <CloudArrowUp weight="duotone" className="w-5 h-5" />
                        </div>
                        <div className="text-xs font-semibold text-slate-100">
                          Drag &amp; drop Endpoint, WAF, Firewall, or Web logs (.log, .jsonl, .csv, .gz, .tar.gz)
                        </div>
                        <div className="text-[11px] text-slate-400 mt-1">
                          Endpoint: Sysmon, auditd, Wazuh, EDR, EVTX JSON/CSV | WAF: Cloudflare, AWS WAF, ModSecurity | FW: UFW, FortiGate, PAN-OS, pfSense, VPC Flow
                        </div>
                      </label>

                      {/* Scanned File Pills */}
                      {scannedFiles.length > 0 && (
                        <div className="space-y-1.5 max-h-28 overflow-y-auto pr-1 [scrollbar-color:rgba(148,163,184,0.28)_transparent] [scrollbar-width:thin]">
                          {scannedFiles.map((sf, idx) => (
                            <div
                              key={`${sf.file.name}-${idx}`}
                              className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-white/[0.03] border border-white/[0.08]"
                            >
                              <div className="flex items-center gap-2 min-w-0">
                                <CheckCircle weight="duotone" className="w-4 h-4 text-emerald-400 shrink-0" />
                                <span className="font-mono-tech text-[11px] text-slate-100 truncate">
                                  {sf.file.name}
                                </span>
                                <span className="text-[10px] text-slate-500 shrink-0">
                                  {formatBytes(sf.file.size)}
                                </span>
                              </div>
                              <div className="flex items-center gap-2 shrink-0">
                                <span
                                  className={`px-2 py-0.5 rounded-md border font-mono-tech text-[10px] ${kindBadgeClasses(sf.kind)}`}
                                >
                                  {sf.badge}
                                </span>
                                <button
                                  type="button"
                                  onClick={() => removeFile(idx)}
                                  className="text-slate-500 hover:text-rose-400 transition p-0.5 cursor-pointer"
                                  title="Remove file"
                                >
                                  <Trash className="w-3.5 h-3.5" />
                                </button>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </>
                  ) : (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between text-[10.5px] text-slate-400">
                        <span>Paste mixed Web, Sysmon JSON, or Auth log lines (auto-routed):</span>
                        <span className="font-mono-tech text-emerald-300">Auto Host + Format Detect</span>
                      </div>
                      <textarea
                        rows={5}
                        value={rawSnippet}
                        onChange={(e) => setRawSnippet(e.target.value)}
                        className="w-full p-3 rounded-xl bg-[#080C14] border border-white/[0.1] focus:border-sky-400 focus:outline-none font-mono-tech text-[11px] text-slate-200 leading-relaxed"
                      />
                    </div>
                  )}

                  {/* Auto-Detected Target Host & Anchors Banner */}
                  <div className="p-3 rounded-xl bg-white/[0.025] border border-white/[0.07] space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <ShieldCheck weight="duotone" className="w-4 h-4 text-emerald-400 shrink-0" />
                        <span className="text-[11px] text-slate-400">Target Host:</span>
                        {!editingHost ? (
                          <span className="font-mono-tech text-[11px] font-semibold text-slate-100 truncate">
                            {effectiveHostLabel || "Auto-detect on stream"}
                          </span>
                        ) : (
                          <input
                            autoFocus
                            value={hostOverride}
                            onChange={(e) => setHostOverride(e.target.value)}
                            placeholder={autoDetectedHost || "auto"}
                            className="px-2 py-0.5 rounded-md bg-[#080C14] border border-sky-400/50 font-mono-tech text-[11px] text-slate-100 w-44 focus:outline-none"
                          />
                        )}
                        {autoDetectedHost && !hostOverride && (
                          <span className="px-1.5 py-0.5 rounded-md bg-emerald-500/15 text-emerald-300 font-mono-tech text-[9.5px] shrink-0">
                            Auto-Detected
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        onClick={() => setEditingHost((v) => !v)}
                        className="inline-flex items-center gap-1 text-[10.5px] text-slate-400 hover:text-sky-300 transition shrink-0 cursor-pointer"
                      >
                        <PencilSimple className="w-3 h-3" />
                        <span>{editingHost ? "Done" : "Override"}</span>
                      </button>
                    </div>

                    {suggestedAnchors.length > 0 && (
                      <div className="flex items-center flex-wrap gap-1.5 pt-1 border-t border-white/[0.05]">
                        <span className="text-[10px] text-slate-500 mr-1">Suggested Anchors:</span>
                        {suggestedAnchors.map((tok) => {
                          const selected = caseHint.split(/\s+/).includes(tok);
                          return (
                            <button
                              key={tok}
                              type="button"
                              onClick={() => toggleSuggestedAnchor(tok)}
                              className={`px-2 py-0.5 rounded-full font-mono-tech text-[10px] border transition cursor-pointer ${
                                selected
                                  ? "bg-sky-500/20 border-sky-400/50 text-sky-200"
                                  : "bg-white/[0.03] border-white/[0.08] text-slate-300 hover:border-sky-400/40"
                              }`}
                            >
                              {selected ? "✓ " : "+ "}
                              {tok}
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  {uploadPct !== null && (
                    <div className="space-y-1">
                      <div className="flex justify-between font-mono-tech text-[10px] text-sky-300">
                        <span>Streaming telemetry...</span>
                        <span>{uploadPct}%</span>
                      </div>
                      <div className="h-1.5 bg-white/[0.06] rounded-full overflow-hidden">
                        <div className="h-full bg-gradient-to-r from-sky-500 to-cyan-400 transition-all" style={{ width: `${uploadPct}%` }} />
                      </div>
                    </div>
                  )}
                </>
              )}

              {adapter === "ssh" && (
                <div className="space-y-3">
                  <div className="grid grid-cols-3 gap-2.5">
                    <label className="col-span-2 space-y-1">
                      <span className="text-[10px] font-mono-tech uppercase tracking-wider text-slate-400">
                        Target Hosts (comma-separated)
                      </span>
                      <input
                        value={hosts}
                        onChange={(e) => setHosts(e.target.value)}
                        className="w-full px-3 py-2 rounded-xl bg-[#080C14] border border-white/[0.1] focus:border-sky-400 focus:outline-none font-mono-tech text-slate-100"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-[10px] font-mono-tech uppercase tracking-wider text-slate-400">Port</span>
                      <input
                        type="number"
                        value={port}
                        onChange={(e) => setPort(Number(e.target.value))}
                        className="w-full px-3 py-2 rounded-xl bg-[#080C14] border border-white/[0.1] focus:border-sky-400 focus:outline-none font-mono-tech text-slate-100"
                      />
                    </label>
                  </div>
                  <div className="grid grid-cols-3 gap-2.5">
                    <label className="space-y-1">
                      <span className="text-[10px] font-mono-tech uppercase tracking-wider text-slate-400">Username</span>
                      <input
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        className="w-full px-3 py-2 rounded-xl bg-[#080C14] border border-white/[0.1] focus:border-sky-400 focus:outline-none font-mono-tech text-slate-100"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-[10px] font-mono-tech uppercase tracking-wider text-slate-400">Password</span>
                      <input
                        type="password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="Optional / SSH key"
                        className="w-full px-3 py-2 rounded-xl bg-[#080C14] border border-white/[0.1] focus:border-sky-400 focus:outline-none font-mono-tech text-slate-100"
                      />
                    </label>
                    <label className="space-y-1">
                      <span className="text-[10px] font-mono-tech uppercase tracking-wider text-slate-400">Bastion</span>
                      <input
                        value={bastion}
                        onChange={(e) => setBastion(e.target.value)}
                        placeholder="Optional jump host"
                        className="w-full px-3 py-2 rounded-xl bg-[#080C14] border border-white/[0.1] focus:border-sky-400 focus:outline-none font-mono-tech text-slate-100"
                      />
                    </label>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 rounded-xl bg-white/[0.025] border border-white/[0.07]">
                    <label className="inline-flex items-center gap-2 text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={useSudo}
                        onChange={(e) => setUseSudo(e.target.checked)}
                        className="accent-sky-400"
                      />
                      <span>Use read-only sudo (-n) for protected auth logs</span>
                    </label>
                    <label className="inline-flex items-center gap-2 text-slate-400">
                      <span className="text-[10px] font-mono-tech uppercase">Lookback</span>
                      <select
                        value={since}
                        onChange={(e) => setSince(e.target.value)}
                        className="px-2.5 py-1 rounded-lg bg-[#080C14] border border-white/[0.1] font-mono-tech text-[11px] text-sky-300 focus:outline-none"
                      >
                        <option value="24h">Last 24h</option>
                        <option value="7d">Last 7 days</option>
                        <option value="30d">Last 30 days</option>
                        <option value="all">All history</option>
                      </select>
                    </label>
                  </div>
                </div>
              )}

              {(adapter === "docker" || adapter === "bundle") && (
                <label className="block p-7 border-2 border-dashed border-white/[0.14] hover:border-sky-400/60 rounded-xl bg-gradient-to-br from-[#101829] to-[#0A0F1A] text-center cursor-pointer transition">
                  <input
                    type="file"
                    className="hidden"
                    accept={adapter === "docker" ? ".tar,.tar.gz" : ".json"}
                    onChange={(e) => setSingleFile(e.target.files?.[0] || null)}
                  />
                  <div className="w-10 h-10 mx-auto mb-2.5 rounded-xl bg-sky-500/15 border border-sky-400/25 flex items-center justify-center text-sky-300">
                    {adapter === "docker" ? <Cube weight="duotone" className="w-5 h-5" /> : <UploadSimple weight="duotone" className="w-5 h-5" />}
                  </div>
                  <div className="font-mono-tech text-xs text-slate-200">
                    {singleFile
                      ? `${singleFile.name} (${formatBytes(singleFile.size)})`
                      : `Click to select ${adapter === "docker" ? "Docker .tar export" : "witcher_bundle.json"}`}
                  </div>
                </label>
              )}

              {/* Collapsible Advanced Scope & CLI */}
              {(adapter === "ssh" || adapter === "logs") && (
                <div className="rounded-xl bg-white/[0.02] border border-white/[0.07] overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setShowAdvanced((v) => !v)}
                    className="w-full px-3 py-2 flex items-center justify-between text-left hover:bg-white/[0.03] transition cursor-pointer"
                  >
                    <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-300">
                      <SlidersHorizontal weight="duotone" className="w-3.5 h-3.5 text-sky-300" />
                      <span>Advanced Correlation &amp; CLI</span>
                    </span>
                    <span className="inline-flex items-center gap-1 text-[10.5px] font-mono-tech text-slate-400">
                      <span>{pivotBefore === 0 ? "Auto Scope" : `${pivotBefore}m Window`}</span>
                      {showAdvanced ? <CaretDown className="w-3 h-3" /> : <CaretRight className="w-3 h-3" />}
                    </span>
                  </button>
                  {showAdvanced && (
                    <div className="p-3 pt-2 border-t border-white/[0.06] space-y-2.5">
                      <div className="grid grid-cols-3 gap-2.5">
                        <label className="col-span-2 space-y-1">
                          <span className="text-[10px] font-mono-tech uppercase tracking-wider text-slate-400">
                            Incident Hint / Anchor (optional)
                          </span>
                          <input
                            value={caseHint}
                            onChange={(e) => setCaseHint(e.target.value)}
                            placeholder="Optional focus e.g. 198.51.100.23 or /upload"
                            className="w-full px-2.5 py-1.5 rounded-lg bg-[#080C14] border border-white/[0.08] font-mono-tech text-[11px] focus:border-sky-400 focus:outline-none"
                          />
                        </label>
                        <label className="space-y-1">
                          <span className="text-[10px] font-mono-tech uppercase tracking-wider text-slate-400">
                            Scope Window
                          </span>
                          <select
                            value={pivotBefore}
                            onChange={(e) => setPivotBefore(Number(e.target.value))}
                            className="w-full px-2.5 py-1.5 rounded-lg bg-[#080C14] border border-white/[0.08] font-mono-tech text-[11px] focus:border-sky-400 focus:outline-none"
                          >
                            <option value={0}>Auto (Full Timeline)</option>
                            <option value={60}>Tight (-60m to +30m)</option>
                            <option value={1440}>Wide (-24h to +2h)</option>
                          </select>
                        </label>
                      </div>
                      <div className="px-2.5 py-1.5 rounded-lg bg-[#080C14] border border-white/[0.06] font-mono-tech text-[10px] text-slate-400 truncate">
                        {adapter === "logs"
                          ? "CLI: python -m collector.witcher_collect --web-file access.log.gz -o bundle.json"
                          : `CLI: witcher-collect --hosts ${hosts} --zero-drop`}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {error && (
                <div className="p-2.5 rounded-xl bg-red-950/60 border border-red-700/60 font-mono-tech text-[11px] text-red-200">
                  {error}
                </div>
              )}
            </div>

            {/* Bottom Stream Status & CTA */}
            <div className="flex items-center justify-between gap-3 pt-3 border-t border-white/[0.07]">
              <div
                ref={logBoxRef}
                className="flex-1 min-w-0 px-2.5 py-1.5 rounded-xl bg-[#080C14] border border-white/[0.07] font-mono-tech text-[10px] text-slate-300 truncate flex items-center gap-1.5"
                title={logs[logs.length - 1]}
              >
                <TerminalWindow weight="duotone" className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span className="truncate">{logs[logs.length - 1]}</span>
              </div>
              <button
                type="button"
                disabled={loading}
                onClick={handleRun}
                className="px-4 py-2 rounded-xl bg-gradient-to-r from-sky-500 to-cyan-500 hover:from-sky-400 hover:to-cyan-400 text-white font-semibold text-xs shadow-lg disabled:opacity-50 whitespace-nowrap shrink-0 transition cursor-pointer inline-flex items-center gap-1.5"
              >
                <Sparkle weight="duotone" className="w-3.5 h-3.5" />
                <span>
                  {loading
                    ? "Streaming..."
                    : adapter === "logs"
                    ? "Auto-Detect & Build Graph"
                    : adapter === "ssh"
                    ? "Stream SSH & Build Graph"
                    : adapter === "docker"
                    ? "Inspect Image & Build Graph"
                    : "Import Bundle & Build Graph"}
                </span>
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
