import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Play,
  Pause,
  CaretLeft,
  CaretRight,
  MagnifyingGlass,
  MagnifyingGlassPlus,
  MagnifyingGlassMinus,
  CornersOut,
  X,
  Path,
  Crosshair,
  Flame,
  Broadcast,
  GitBranch,
  Graph,
  Table,
  Eye,
  EyeSlash,
  GlobeHemisphereWest,
  HardDrives,
  Browsers,
  TerminalWindow,
  LockKeyOpen,
  Skull,
  GearSix,
  Eraser,
  Cube,
  FileCode,
  PlugsConnected,
  Stack,
  UserCircle,
  CloudArrowUp,
  ArrowCounterClockwise,
  Sparkle,
  PaperPlaneRight,
  type Icon as PhosphorIcon,
} from "@phosphor-icons/react";
import { animate, stagger } from "animejs";
import { apiFetch } from "../utils/api";
import { ForensicGraph, GraphNode } from "../types";
import {
  BoundaryDomain,
  LayoutMode,
  Pos,
  computeFitCamera,
  computeNodePositions,
  getNodeBoundaryDomain,
  isExfilTargetNode,
  isInternalTargetNode,
  stageAccent,
  trimBezierToNodeRims,
} from "../utils/graphLayout";
import { prefersReducedMotion, tacticalSpring } from "../utils/motion";

type LensMode = "none" | "attack_path" | "choke" | "eradicate" | "blast";

function getNodeIcon(node: GraphNode): PhosphorIcon {
  const lower = node.label.toLowerCase();
  if (node.is_crown_jewel) return Skull;
  if (node.is_grouped_attempts) return Stack;
  if (node.node_type === "PersistenceUnit") return GearSix;
  if (node.node_type === "AntiForensicEvent") return Eraser;
  if (node.node_type === "Container") return Cube;
  if (node.node_type === "FileArtifact") return node.is_choke_point ? LockKeyOpen : FileCode;
  if (node.node_type === "ExternalIP") {
    if (isExfilTargetNode(node)) return CloudArrowUp;
    return isInternalTargetNode(node) ? HardDrives : GlobeHemisphereWest;
  }
  if (node.stage === "Exfiltration" && /curl|exfil|scp/.test(lower)) return CloudArrowUp;
  if (node.node_type === "WebEndpoint" || lower.startsWith("web ")) return Browsers;
  if (node.node_type === "UserAccount") return UserCircle;
  if (node.stage === "Privilege Escalation" || /pkexec|sudo/.test(lower)) return LockKeyOpen;
  if (lower.includes("ssh") || node.stage === "Lateral Movement") return PlugsConnected;
  if (/\b(getent|nmap|whoami|id)\b/.test(lower)) return MagnifyingGlass;
  return TerminalWindow;
}

const STAGE_GUIDE: Record<string, string> = {
  "Initial Access": "Entry point where attacker first reached or probed the server.",
  "Post-Exploit": "Shells, payloads, or enumeration run after entry.",
  "Privilege Escalation": "Transition or attempt to acquire root (UID 0) or higher local user privileges.",
  "Lateral Movement": "Pivot or connection attempt toward another internal host.",
  "Exfiltration": "Database staging, chunked base64 encoding, or outbound data transfer.",
  "Persistence": "Service, cron job, or SSH key planted to survive reboot.",
  "Covering Tracks": "Log truncation or shell history tampering indicator.",
};

const BOUNDARY_OPTIONS: Array<{
  id: BoundaryDomain;
  label: string;
  contourTitle: string;
  color: string;
  tip: string;
}> = [
  { id: "ingress", label: "Ingress", contourTitle: "EXTERNAL INGRESS", color: "#E5484D", tip: "External attacker IP & initial entry point" },
  { id: "workload", label: "Workload", contourTitle: "WORKLOAD RUNTIME", color: "#38BDF8", tip: "Dropped webshells, shells & post-exploit enum" },
  { id: "privilege", label: "Privilege", contourTitle: "PRIVILEGE BOUNDARY", color: "#F76808", tip: "Privilege transitions, sudo pivots & lateral scope" },
  { id: "persistence", label: "Persistence", contourTitle: "PERSISTENCE & EVASION", color: "#A855F7", tip: "Cron jobs, systemd backdoors & log tampering" },
  { id: "exfil", label: "Exfil", contourTitle: "OUTBOUND EXFILTRATION", color: "#F43F5E", tip: "Data dump, base64 chunking & external transfer" },
];

const ARTIFACT_BOUNDARY_OPTIONS: typeof BOUNDARY_OPTIONS = [
  { id: "ingress", label: "Entry", contourTitle: "FILE ENTRY / TRIGGER", color: "#38BDF8", tip: "Binary entry point, .init_array, DllMain, or script trigger" },
  { id: "workload", label: "Libs / Unpack", contourTitle: "LIBS & DECODE", color: "#64748B", tip: "Linked libraries, dependency DLLs, packers, Base64/XOR decoding" },
  { id: "privilege", label: "Functions", contourTitle: "CORE FUNCTIONS & APIS", color: "#F59E0B", tip: "Real functions, call graph, execution APIs & raw syscalls" },
  { id: "persistence", label: "Capabilities", contourTitle: "PERSISTENCE & EVASION", color: "#A855F7", tip: "Registry Run, cron, systemd, anti-debug & evasion" },
  { id: "exfil", label: "Targets / Net", contourTitle: "NETWORK & FILE TARGETS", color: "#F43F5E", tip: "Grouped domains, IPs (risk-tiered) & sensitive OS paths" },
];

type ReFilterMode = "all" | "high" | "libs" | "network" | "files" | "functions";
const RE_FILTER_OPTIONS: Array<{ id: ReFilterMode; label: string }> = [
  { id: "all", label: "All" },
  { id: "high", label: "High Signal" },
  { id: "libs", label: "Libs" },
  { id: "network", label: "Network" },
  { id: "files", label: "Files" },
  { id: "functions", label: "Functions" },
];

function isMilestoneEdgeLabel(label: string): boolean {
  const upper = label.toUpperCase();
  if (upper.startsWith("SPAWN") || upper.startsWith("TRIED_") || upper.startsWith("EXEC_ERR") || upper.startsWith("ROOT_SESSION") || upper.startsWith("DISCOVERED")) {
    return false;
  }
  return true;
}

interface Props {
  graph: ForensicGraph;
  selectedNodeId: string | null;
  highlightedNodeIds: string[];
  highlightedEdgeIds: string[];
  onSelectNode: (node: GraphNode | null) => void;
  onRunQuery: (query: string) => void;
  onOpenIOCTable: () => void;
  onOpenCollector: () => void;
}

export const AttackGraphCanvas: React.FC<Props> = ({
  graph,
  selectedNodeId,
  highlightedNodeIds,
  highlightedEdgeIds,
  onSelectNode,
  onRunQuery,
  onOpenIOCTable,
  onOpenCollector,
}) => {
  const isArtifactMode = graph.collection_mode === "static-artifact-analysis";
  const [layoutMode, setLayoutMode] = useState<LayoutMode>("dag");
  const [showNoise, setShowNoise] = useState(false);
  const [reFilter, setReFilter] = useState<ReFilterMode>("all");
  const [expandedClusters, setExpandedClusters] = useState<Record<string, boolean>>({});
  const [minRelevance, setMinRelevance] = useState<number>(isArtifactMode ? 0 : (graph.noise_threshold || 0.75));
  const [queryText, setQueryText] = useState("");
  const [activeLens, setActiveLens] = useState<LensMode>("none");
  const [activeBoundary, setActiveBoundary] = useState<BoundaryDomain | null>(null);
  const [lockedBoundary, setLockedBoundary] = useState<BoundaryDomain | null>(null);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);
  const [hoveredNode, setHoveredNode] = useState<GraphNode | null>(null);
  const [spread, setSpread] = useState<number>(1.0);
  const [nodeOffsets, setNodeOffsets] = useState<Record<string, Pos>>({});
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState<Pos>({ x: 0, y: 0 });
  const [timelineIdx, setTimelineIdx] = useState<number>(-1);
  const [playing, setPlaying] = useState(false);
  const [playbackSpeed, setPlaybackSpeed] = useState<0.5 | 1 | 2>(1);
  const [traceCompleteMsg, setTraceCompleteMsg] = useState(false);
  const [copilotOpen, setCopilotOpen] = useState(false);
  const [copilotQuestion, setCopilotQuestion] = useState("");
  const [copilotLoading, setCopilotLoading] = useState(false);
  const [copilotError, setCopilotError] = useState("");
  const [copilotResult, setCopilotResult] = useState<{
    answer: string;
    mode: string;
    cited_node_ids: string[];
    citations: Array<{ node_id: string; label: string; stage: string; source: string; sha256: string }>;
    next_pivots: string[];
  } | null>(null);
  const dragRef = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(null);
  const dragNodeRef = useRef<{ id: string; startX: number; startY: number; origOffset: Pos; moved: boolean } | null>(null);
  const radarDragRef = useRef<boolean>(false);
  const spacePanRef = useRef<boolean>(false);
  const [isPanning, setIsPanning] = useState(false);
  const [isSpacePan, setIsSpacePan] = useState(false);
  const [ingestionReports, setIngestionReports] = useState<Array<Record<string, any>>>([]);
  const [discoverMsg, setDiscoverMsg] = useState<string | null>(null);
  const [discoverBusy, setDiscoverBusy] = useState(false);
  const zoomRef = useRef<number>(zoom);
  zoomRef.current = zoom;
  const suppressClickIdRef = useRef<string | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const rippleRef = useRef<SVGCircleElement | null>(null);
  const rippleRef2 = useRef<SVGCircleElement | null>(null);
  const tracerLayerRef = useRef<SVGGElement | null>(null);
  const tooltipRef = useRef<HTMLDivElement | null>(null);
  const prevCaseRef = useRef<string>(graph.case_id);

  useEffect(() => {
    setActiveLens("none");
    setActiveBoundary(null);
    setLockedBoundary(null);
    setHoveredEdgeId(null);
    setQueryText("");
    setTimelineIdx(-1);
    setPlaying(false);
    setTraceCompleteMsg(false);
    setDiscoverMsg(null);
    setIngestionReports([]);
    setReFilter("all");
    setExpandedClusters({});
    setMinRelevance(graph.collection_mode === "static-artifact-analysis" ? 0 : (graph.noise_threshold ?? 0.75));
  }, [graph.case_id, graph.noise_threshold, graph.collection_mode]);

  useEffect(() => {
    let active = true;
    if (graph.collection_mode === "static-artifact-analysis") {
      setIngestionReports([]);
      return;
    }
    const acctReports = (graph as any).accounting?.ingestion_reports;
    if (Array.isArray(acctReports) && acctReports.length > 0) {
      setIngestionReports(acctReports);
      return;
    }
    apiFetch(`/api/cases/${graph.case_id}/ingestion-report`)
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (active && d && Array.isArray(d.reports)) {
          setIngestionReports(d.reports);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [graph.case_id]);

  const handleRetryDiscovery = async () => {
    const firstRep = ingestionReports[0];
    const qSamples: Array<{ raw_line?: string }> = firstRep?.quarantined_samples || [];
    const sampleText = qSamples.map((q) => q.raw_line || "").filter(Boolean).join("\n");
    if (!sampleText) {
      setDiscoverMsg("No quarantined raw lines available to discover.");
      return;
    }
    setDiscoverBusy(true);
    setDiscoverMsg(null);
    try {
      const r = await apiFetch("/api/parsers/discover", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: firstRep?.filename || "unknown.log", sample_text: sampleText }),
      });
      const d = await r.json();
      if (d.registered) {
        setDiscoverMsg(`Registered parser ${d.parser?.parser_id || ""} (${d.detected_format}). Re-upload log to apply.`);
      } else {
        setDiscoverMsg(`Discovery (${d.detected_format}): ${d.validation?.errors?.join("; ") || d.meta?.error || "could not validate pattern"}`);
      }
    } catch (err) {
      setDiscoverMsg(err instanceof Error ? err.message : "Discovery request failed");
    } finally {
      setDiscoverBusy(false);
    }
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "/" && document.activeElement?.tagName !== "INPUT" && document.activeElement?.tagName !== "TEXTAREA") {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (e.code === "Space" && document.activeElement?.tagName !== "INPUT" && document.activeElement?.tagName !== "TEXTAREA") {
        e.preventDefault();
        spacePanRef.current = true;
        setIsSpacePan(true);
      } else if (e.key === "Escape") {
        setLockedBoundary(null);
        setActiveBoundary(null);
      }
    };
    const onKeyUp = (e: KeyboardEvent) => {
      if (e.code === "Space") {
        spacePanRef.current = false;
        setIsSpacePan(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("keyup", onKeyUp);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("keyup", onKeyUp);
    };
  }, []);

  useEffect(() => {
    if (!playing || graph.timeline.length === 0) return;
    if (timelineIdx >= graph.timeline.length - 1) {
      setTraceCompleteMsg(true);
      const finishTimer = window.setTimeout(() => {
        setPlaying(false);
        setTraceCompleteMsg(false);
        setTimelineIdx(-1);
      }, Math.round(1600 / playbackSpeed));
      return () => window.clearTimeout(finishTimer);
    }
    setTraceCompleteMsg(false);
    const stepTimer = window.setTimeout(() => {
      setTimelineIdx((prev) => (prev < 0 ? 0 : Math.min(graph.timeline.length - 1, prev + 1)));
    }, Math.round(1150 / playbackSpeed));
    return () => window.clearTimeout(stepTimer);
  }, [playing, timelineIdx, graph.timeline.length, playbackSpeed]);

  const clusterChildCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const n of graph.nodes) {
      const cp = typeof n.metadata?.cluster_parent === "string" ? n.metadata.cluster_parent : "";
      if (cp) counts[cp] = (counts[cp] || 0) + 1;
    }
    return counts;
  }, [graph.nodes]);

  const clusterRoots = useMemo(
    () => graph.nodes.filter((n) => Boolean(n.metadata?.is_cluster_root) && (clusterChildCounts[n.id] || 0) > 0),
    [graph.nodes, clusterChildCounts]
  );

  const visibleNodes = useMemo(() => {
    return graph.nodes.filter((n) => {
      if (isArtifactMode) {
        const cp = typeof n.metadata?.cluster_parent === "string" ? n.metadata.cluster_parent : "";
        if (cp && !expandedClusters[cp]) return false;
        if (reFilter === "all") return true;
        if (reFilter === "high") {
          const tier = typeof n.metadata?.risk_tier === "string" ? n.metadata.risk_tier : "";
          return tier === "high" || tier === "info" || n.is_choke_point || n.is_crown_jewel || n.id === "art:entry";
        }
        const rf = typeof n.metadata?.re_filter === "string" ? n.metadata.re_filter : "";
        if (reFilter === "libs") return rf === "libs" || rf === "decode" || Boolean(n.metadata?.is_cluster_root) || n.id === "art:entry";
        return rf === reFilter || n.id === "art:entry";
      }
      return showNoise ? true : !n.is_noise && n.relevance >= minRelevance;
    });
  }, [graph.nodes, isArtifactMode, expandedClusters, reFilter, showNoise, minRelevance]);
  const visibleNodeById = useMemo(() => new Map(visibleNodes.map((n) => [n.id, n])), [visibleNodes]);
  const visibleIdSet = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const layoutGraph = useMemo<ForensicGraph>(() => {
    if (!isArtifactMode) return graph;
    return {
      ...graph,
      nodes: visibleNodes,
      edges: graph.edges.filter((e) => visibleIdSet.has(e.source) && visibleIdSet.has(e.target)),
      timeline: graph.timeline.filter((t) => visibleIdSet.has(t.node_id)),
    };
  }, [graph, isArtifactMode, visibleNodes, visibleIdSet]);

  const basePositions = useMemo(
    () => computeNodePositions(layoutGraph, layoutMode, showNoise),
    [layoutGraph, layoutMode, showNoise]
  );

  const targetPositions = useMemo(() => {
    const out: Record<string, Pos> = {};
    for (const [id, p] of Object.entries(basePositions)) {
      out[id] = {
        x: 696 + (p.x - 696) * spread,
        y: p.y,
      };
    }
    return out;
  }, [basePositions, spread]);

  const [positions, setPositions] = useState<Record<string, Pos>>(() => targetPositions);
  const posRef = useRef<Record<string, Pos>>(targetPositions);

  const renderedPositions = useMemo(() => {
    const out: Record<string, Pos> = {};
    for (const [id, p] of Object.entries(positions)) {
      const off = nodeOffsets[id];
      out[id] = off ? { x: p.x + off.x, y: p.y + off.y } : p;
    }
    return out;
  }, [positions, nodeOffsets]);

  const fitCamera = useMemo(
    () => computeFitCamera(basePositions, visibleNodes.map((n) => n.id)),
    [basePositions, visibleNodes]
  );

  useEffect(() => {
    setSpread(1.0);
    setNodeOffsets({});
    setCopilotResult(null);
    setCopilotError("");
    const initVisible = graph.nodes.filter((n) => {
      if (graph.collection_mode === "static-artifact-analysis") {
        const cp = typeof n.metadata?.cluster_parent === "string" ? n.metadata.cluster_parent : "";
        return !cp;
      }
      return showNoise ? true : !n.is_noise && n.relevance >= minRelevance;
    });
    const initIds = new Set(initVisible.map((n) => n.id));
    const initGraph =
      graph.collection_mode === "static-artifact-analysis"
        ? {
            ...graph,
            nodes: initVisible,
            edges: graph.edges.filter((e) => initIds.has(e.source) && initIds.has(e.target)),
            timeline: graph.timeline.filter((t) => initIds.has(t.node_id)),
          }
        : graph;
    const fit = computeFitCamera(
      computeNodePositions(initGraph, layoutMode, showNoise),
      initVisible.map((n) => n.id)
    );
    setZoom(fit.zoom);
    setPan(fit.pan);
  }, [graph.case_id]);

  useEffect(() => {
    const isNewCase = prevCaseRef.current !== graph.case_id;
    prevCaseRef.current = graph.case_id;

    if (isNewCase || dragNodeRef.current || prefersReducedMotion()) {
      posRef.current = targetPositions;
      setPositions(targetPositions);
      return;
    }

    const fromPos: Record<string, Pos> = { ...posRef.current };
    const proxy = { t: 0 };
    const anim = animate(proxy, {
      t: 1,
      duration: 280,
      ease: "outExpo",
      onUpdate: () => {
        const next: Record<string, Pos> = {};
        for (const id of Object.keys(targetPositions)) {
          const to = targetPositions[id];
          const from = fromPos[id] || to;
          next[id] = {
            x: from.x + (to.x - from.x) * proxy.t,
            y: from.y + (to.y - from.y) * proxy.t,
          };
        }
        posRef.current = next;
        setPositions(next);
      },
    });
    return () => {
      anim.pause();
    };
  }, [targetPositions, graph.case_id]);

  // Staggered spring entrance + progressive edge draw when case changes
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || prefersReducedMotion()) return;

    const cleanups: Array<() => void> = [];
    const nodeInners = Array.from(svgEl.querySelectorAll(".witcher-node-inner")).slice(0, 24);
    if (nodeInners.length > 0) {
      const a = animate(nodeInners, {
        scale: [0.35, 1],
        opacity: [0, 1],
        duration: 520,
        delay: stagger(60),
        ease: tacticalSpring(220, 18),
      });
      cleanups.push(() => {
        a.pause();
        nodeInners.forEach((el) => {
          const s = (el as SVGElement).style;
          s.opacity = "1";
          s.transform = "";
        });
      });
    }

    const halos = Array.from(svgEl.querySelectorAll(".witcher-threat-halo"));
    if (halos.length > 0) {
      const h = animate(halos, {
        scale: [0.94, 1.09],
        opacity: [0.55, 0.95],
        duration: 1700,
        alternate: true,
        loop: true,
        ease: "inOutSine",
      });
      cleanups.push(() => h.pause());
    }

    return () => cleanups.forEach((fn) => fn());
  }, [graph.case_id, visibleNodes.length]);

  // Continuous traveling light packets along attack edges
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || prefersReducedMotion()) return;

    const packetCircles = Array.from(svgEl.querySelectorAll<SVGCircleElement>("[data-edge-packet]"));
    if (packetCircles.length === 0) return;

    const proxy = { p: 0 };
    const anim = animate(proxy, {
      p: 1,
      duration: 2400,
      loop: true,
      ease: "linear",
      onUpdate: () => {
        packetCircles.forEach((circle, idx) => {
          const eid = circle.getAttribute("data-edge-packet");
          if (!eid) return;
          const pathEl = svgEl.querySelector<SVGPathElement>(`[data-edge-path="${CSS.escape(eid)}"]`);
          if (!pathEl || typeof pathEl.getTotalLength !== "function") return;
          const len = pathEl.getTotalLength();
          if (!len || len <= 1) return;
          const rawT = (proxy.p + idx * 0.19) % 1;
          const easedT = rawT < 0.5 ? 2 * rawT * rawT : 1 - Math.pow(-2 * rawT + 2, 2) / 2;
          const pt = pathEl.getPointAtLength(len * easedT);
          circle.setAttribute("cx", pt.x.toFixed(1));
          circle.setAttribute("cy", pt.y.toFixed(1));
          const fade = Math.sin(rawT * Math.PI);
          circle.setAttribute("fill-opacity", (fade * 0.95).toFixed(2));
        });
      },
    });
    return () => {
      anim.pause();
    };
  }, [graph.case_id, graph.edges.length, layoutMode, showNoise]);

  const storyLine = useMemo(() => {
    const byId = new Map(graph.nodes.map((n) => [n.id, n]));
    const labels: string[] = [];
    for (const ev of graph.timeline) {
      const node = byId.get(ev.node_id);
      if (node && !node.is_grouped_attempts && !labels.includes(node.label)) {
        labels.push(node.label);
      }
    }
    if (labels.length > 0) {
      const impact =
        graph.nodes.find((n) => !n.is_noise && n.is_crown_jewel) ||
        graph.nodes.find((n) => !n.is_noise && n.trust_zone === "04_impact");
      const tail = impact ? impact.label : labels[labels.length - 1];
      const chain =
        labels.length > 4
          ? [...labels.slice(0, 3), "...", tail]
          : impact && !labels.includes(impact.label)
          ? [...labels, impact.label]
          : labels;
      return chain.join(" -> ");
    }
    return graph.narrative || "";
  }, [graph.narrative, graph.timeline, graph.nodes]);

  const eradicateNodes = useMemo(
    () =>
      graph.nodes.filter(
        (n) => !n.is_noise && (n.stage === "Persistence" || n.stage === "Covering Tracks")
      ),
    [graph.nodes]
  );

  const localSearchIds = useMemo(() => {
    const q = queryText.trim().toLowerCase();
    if (!q) return [];
    return visibleNodes
      .filter((n) => {
        const ttp = [...n.ttp.mitre, ...n.ttp.owasp, ...n.ttp.nist].join(" ").toLowerCase();
        const ev = n.evidence.map((e) => `${e.source} ${e.snippet}`).join(" ").toLowerCase();
        return (
          n.label.toLowerCase().includes(q) ||
          n.subtitle.toLowerCase().includes(q) ||
          n.host.toLowerCase().includes(q) ||
          n.stage.toLowerCase().includes(q) ||
          ttp.includes(q) ||
          ev.includes(q)
        );
      })
      .map((n) => n.id);
  }, [queryText, visibleNodes]);

  const lensNodeIds = useMemo(() => {
    if (activeLens === "attack_path") return highlightedNodeIds;
    if (activeLens === "choke") return graph.choke_points;
    if (activeLens === "eradicate") return eradicateNodes.map((n) => n.id);
    if (activeLens === "blast") return graph.blast_radius_node_ids;
    return highlightedNodeIds;
  }, [activeLens, highlightedNodeIds, graph.choke_points, eradicateNodes, graph.blast_radius_node_ids]);

  const copilotCitedIds = copilotOpen && copilotResult ? copilotResult.cited_node_ids : [];

  const effectiveHighlightIds = useMemo(() => {
    if (queryText.trim()) return localSearchIds;
    if (copilotCitedIds.length > 0) return copilotCitedIds;
    return lensNodeIds;
  }, [queryText, localSearchIds, copilotCitedIds, lensNodeIds]);

  const activeTimelineNodeId =
    timelineIdx >= 0 && timelineIdx < graph.timeline.length
      ? graph.timeline[timelineIdx].node_id
      : null;

  // Double sonar ripple, gentle spring pop, and incoming edge tracer on focus / Chronicle step
  useEffect(() => {
    const focusId = activeTimelineNodeId || selectedNodeId;
    if (!focusId || prefersReducedMotion()) return;
    const cleanups: Array<() => void> = [];

    if (rippleRef.current) {
      const rAnim = animate(rippleRef.current, {
        r: [30, 74],
        opacity: [0.9, 0],
        duration: 640,
        ease: "outExpo",
      });
      cleanups.push(() => rAnim.pause());
    }
    if (rippleRef2.current) {
      const rAnim2 = animate(rippleRef2.current, {
        r: [30, 74],
        opacity: [0.75, 0],
        duration: 640,
        delay: 130,
        ease: "outExpo",
      });
      cleanups.push(() => rAnim2.pause());
    }

    const svgEl = svgRef.current;
    if (svgEl) {
      const inner = svgEl.querySelector(`[data-node-inner="${CSS.escape(focusId)}"]`);
      if (inner) {
        const sAnim = animate(inner, {
          scale: [1.11, 1],
          duration: 420,
          ease: tacticalSpring(240, 16),
        });
        cleanups.push(() => sAnim.pause());
      }

      if (activeTimelineNodeId) {
        const tracerLayer = tracerLayerRef.current;
        const allowed = new Set(
          graph.timeline.slice(0, timelineIdx + 1).map((t) => t.node_id)
        );
        const incomingEdges = graph.edges.filter(
          (e) => e.is_attack_path && e.target === activeTimelineNodeId && allowed.has(e.source)
        );
        const duration = Math.round(520 / playbackSpeed);

        incomingEdges.forEach((edge) => {
          const basePath = svgEl.querySelector<SVGPathElement>(
            `[data-edge-path="${CSS.escape(edge.id)}"]`
          );
          const drawOverlay = svgEl.querySelector<SVGPathElement>(
            `[data-edge-draw="${CSS.escape(edge.id)}"]`
          );
          if (!basePath || typeof basePath.getTotalLength !== "function") return;
          const len = basePath.getTotalLength();
          if (!len || len <= 1) return;

          if (drawOverlay) {
            drawOverlay.setAttribute("stroke-dasharray", String(len));
            drawOverlay.setAttribute("stroke-dashoffset", String(len));
            drawOverlay.setAttribute("opacity", "0.92");
          }

          let tracerCircle: SVGCircleElement | null = null;
          if (tracerLayer) {
            tracerCircle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
            tracerCircle.setAttribute("r", "4.5");
            tracerCircle.setAttribute("fill", "#FFFFFF");
            tracerCircle.setAttribute("stroke", "#F76808");
            tracerCircle.setAttribute("stroke-width", "2");
            tracerCircle.setAttribute("filter", "url(#glowPacket)");
            tracerLayer.appendChild(tracerCircle);
          }

          const proxy = { p: 0 };
          const eAnim = animate(proxy, {
            p: 1,
            duration,
            ease: "outCubic",
            onUpdate: () => {
              const pt = basePath.getPointAtLength(len * proxy.p);
              if (tracerCircle) {
                tracerCircle.setAttribute("cx", pt.x.toFixed(1));
                tracerCircle.setAttribute("cy", pt.y.toFixed(1));
              }
              if (drawOverlay) {
                drawOverlay.setAttribute("stroke-dashoffset", String(len * (1 - proxy.p)));
              }
            },
            onComplete: () => {
              if (drawOverlay) drawOverlay.setAttribute("opacity", "0");
              if (tracerCircle) tracerCircle.remove();
            },
          });
          cleanups.push(() => {
            eAnim.pause();
            if (drawOverlay) drawOverlay.setAttribute("opacity", "0");
            if (tracerCircle) tracerCircle.remove();
          });
        });
      }
    }
    return () => cleanups.forEach((fn) => fn());
  }, [selectedNodeId, activeTimelineNodeId, timelineIdx, playbackSpeed, graph.edges, graph.timeline]);

  useEffect(() => {
    if (!hoveredNode || !tooltipRef.current || prefersReducedMotion()) return;
    const anim = animate(tooltipRef.current, {
      opacity: [0, 1],
      translateY: [5, 0],
      duration: 140,
      ease: "outQuad",
    });
    return () => {
      anim.pause();
    };
  }, [hoveredNode?.id]);

  const boundaryFilter = activeBoundary ?? lockedBoundary;
  const hasHighlight =
    queryText.trim().length > 0 ||
    activeLens !== "none" ||
    highlightedNodeIds.length > 0 ||
    copilotCitedIds.length > 0 ||
    activeTimelineNodeId !== null ||
    boundaryFilter !== null;

  async function askCopilot(qOverride?: string) {
    const q = (qOverride ?? copilotQuestion).trim() || "Summarize root compromise path and containment actions.";
    if (qOverride) setCopilotQuestion(qOverride);
    setCopilotLoading(true);
    setCopilotError("");
    try {
      const res = await apiFetch(`/api/cases/${encodeURIComponent(graph.case_id)}/ask`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question: q, focus_node_id: selectedNodeId }),
      });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const data = await res.json();
      setCopilotResult(data);
    } catch (err) {
      setCopilotError(err instanceof Error ? err.message : String(err));
    } finally {
      setCopilotLoading(false);
    }
  }

  const isNodeFocused = (nodeId: string): boolean => {
    if (!hasHighlight) return true;
    if (activeTimelineNodeId) {
      const activePos = graph.timeline.findIndex((t) => t.node_id === activeTimelineNodeId);
      const allowed = new Set(graph.timeline.slice(0, activePos + 1).map((t) => t.node_id));
      return allowed.has(nodeId);
    }
    if (boundaryFilter !== null) {
      const nd = visibleNodeById.get(nodeId);
      const matchesBoundary = nd ? getNodeBoundaryDomain(nd) === boundaryFilter : false;
      if (!matchesBoundary) return false;
      if (queryText.trim().length > 0 || activeLens !== "none" || highlightedNodeIds.length > 0) {
        return effectiveHighlightIds.includes(nodeId);
      }
      return true;
    }
    return effectiveHighlightIds.includes(nodeId);
  };

  function toggleLens(lens: LensMode) {
    const next = activeLens === lens ? "none" : lens;
    setActiveLens(next);
    if (next === "attack_path") {
      onRunQuery("shortest_path_to_root");
    } else if (next === "none") {
      onRunQuery("");
    }
  }

  const chokeNodeLabel = graph.nodes.find((n) => graph.choke_points.includes(n.id))?.label;

  const boundaryCounts = useMemo(() => {
    const counts: Record<BoundaryDomain, number> = {
      ingress: 0,
      workload: 0,
      privilege: 0,
      persistence: 0,
      exfil: 0,
    };
    visibleNodes.forEach((n) => {
      if (!n.is_noise) counts[getNodeBoundaryDomain(n)] += 1;
    });
    return counts;
  }, [visibleNodes]);

  const boundaryContour = useMemo(() => {
    if (boundaryFilter === null) return null;
    const opts = graph.collection_mode === "static-artifact-analysis" ? ARTIFACT_BOUNDARY_OPTIONS : BOUNDARY_OPTIONS;
    const meta = opts.find((b) => b.id === boundaryFilter);
    if (!meta) return null;
    const matching = visibleNodes.filter((n) => !n.is_noise && getNodeBoundaryDomain(n) === boundaryFilter && renderedPositions[n.id]);
    if (matching.length === 0) return null;
    const xs = matching.map((n) => renderedPositions[n.id].x);
    const ys = matching.map((n) => renderedPositions[n.id].y);
    const minX = Math.min(...xs) - 82;
    const maxX = Math.max(...xs) + 82;
    const minY = Math.min(...ys) - 72;
    const maxY = Math.max(...ys) + 80;
    return {
      x: minX,
      y: minY,
      width: Math.max(180, maxX - minX),
      height: Math.max(160, maxY - minY),
      meta,
    };
  }, [boundaryFilter, renderedPositions, visibleNodes]);

  const isLayoutCustomized =
    spread !== 1.0 ||
    Object.keys(nodeOffsets).length > 0 ||
    Math.abs(zoom - fitCamera.zoom) > 0.02 ||
    Math.abs(pan.x - fitCamera.pan.x) > 8 ||
    Math.abs(pan.y - fitCamera.pan.y) > 8;

  const handleResetLayout = () => {
    setSpread(1.0);
    setNodeOffsets({});
    setZoom(fitCamera.zoom);
    setPan(fitCamera.pan);
  };

  const clampPan = (x: number, y: number, z: number): Pos => {
    const maxX = Math.max(1200, 1500 * z * spread);
    const maxY = Math.max(600, 750 * z);
    return {
      x: Math.min(maxX, Math.max(-maxX, x)),
      y: Math.min(maxY, Math.max(-maxY, y)),
    };
  };

  const getBaseFitScale = (): number => {
    const rect = canvasRef.current?.getBoundingClientRect();
    if (!rect || rect.width <= 0 || rect.height <= 0) return 1;
    return Math.max(0.25, Math.min(rect.width / 1392, rect.height / 780));
  };

  const getGraphScale = (): number => {
    return Math.max(0.25, getBaseFitScale() * zoomRef.current);
  };

  useEffect(() => {
    const handleWindowMove = (e: PointerEvent) => {
      if (dragNodeRef.current) {
        const dxPx = e.clientX - dragNodeRef.current.startX;
        const dyPx = e.clientY - dragNodeRef.current.startY;
        if (Math.hypot(dxPx, dyPx) > 4) {
          dragNodeRef.current.moved = true;
          suppressClickIdRef.current = dragNodeRef.current.id;
        }
        const sc = getGraphScale();
        const id = dragNodeRef.current.id;
        const nextOff: Pos = {
          x: dragNodeRef.current.origOffset.x + dxPx / sc,
          y: dragNodeRef.current.origOffset.y + dyPx / sc,
        };
        setNodeOffsets((prev) => ({ ...prev, [id]: nextOff }));
        return;
      }
      if (!dragRef.current) return;
      const baseScale = getBaseFitScale();
      const nextX = dragRef.current.origX + (e.clientX - dragRef.current.startX) / baseScale;
      const nextY = dragRef.current.origY + (e.clientY - dragRef.current.startY) / baseScale;
      setPan(clampPan(nextX, nextY, zoomRef.current));
    };

    const handleWindowUp = () => {
      if (dragRef.current) {
        dragRef.current = null;
        setIsPanning(false);
      }
      radarDragRef.current = false;
      if (dragNodeRef.current) {
        const moved = dragNodeRef.current.moved;
        const did = dragNodeRef.current.id;
        dragNodeRef.current = null;
        if (moved) {
          window.setTimeout(() => {
            if (suppressClickIdRef.current === did) suppressClickIdRef.current = null;
          }, 60);
        }
      }
    };

    window.addEventListener("pointermove", handleWindowMove);
    window.addEventListener("pointerup", handleWindowUp);
    window.addEventListener("pointercancel", handleWindowUp);
    return () => {
      window.removeEventListener("pointermove", handleWindowMove);
      window.removeEventListener("pointerup", handleWindowUp);
      window.removeEventListener("pointercancel", handleWindowUp);
    };
  }, [spread]);

  return (
    <div
      ref={canvasRef}
      className={`relative flex-1 bg-[#090C11] overflow-hidden select-none touch-none ${
        isPanning ? "cursor-grabbing" : "cursor-grab"
      }`}
      onPointerDown={(e) => {
        const forceCanvasPan = e.button === 1 || e.shiftKey || spacePanRef.current;
        if (!forceCanvasPan && (e.target as HTMLElement).closest("[data-interactive='true']")) return;
        // Allow pan if Space/Shift/Middle-click even over nodes, while keeping UI HUD buttons safe
        if ((e.target as HTMLElement).closest("[data-hud='true']")) return;
        e.preventDefault();
        dragRef.current = { startX: e.clientX, startY: e.clientY, origX: pan.x, origY: pan.y };
        setIsPanning(true);
      }}
      onDoubleClick={(e) => {
        if ((e.target as HTMLElement).closest("[data-interactive='true']")) return;
        setZoom(fitCamera.zoom);
        setPan(fitCamera.pan);
      }}
      onWheel={(e) => {
        const baseScale = getBaseFitScale();
        // Horizontal two-finger trackpad pan or Shift+Scroll pans instead of zooming
        if (!e.ctrlKey && (Math.abs(e.deltaX) > Math.abs(e.deltaY) || e.shiftKey)) {
          setPan((p) =>
            clampPan(p.x - e.deltaX / baseScale, p.y - (e.shiftKey ? e.deltaY : 0) / baseScale, zoomRef.current)
          );
          return;
        }
        const delta = e.deltaY < 0 ? 0.1 : -0.1;
        setZoom((z) => {
          const nextZ = Math.min(2.5, Math.max(0.35, Number((z + delta).toFixed(2))));
          setPan((p) => clampPan(p.x, p.y, nextZ));
          return nextZ;
        });
      }}
    >

      {/* Responsive Top Overlay Header (prevents overlap when Inspector Drawer is open) */}
      <div className="absolute top-3.5 left-3.5 right-3.5 z-20 flex flex-wrap items-start justify-between gap-2 pointer-events-none">
      {/* Left-Floating Investigation HUD (Real-Time Search + Analytical Lenses) */}
      <div
        data-interactive="true"
        data-hud="true"
        className={`pointer-events-auto w-full bg-[#0E121A]/95 border border-[#242D40] rounded-lg p-2.5 space-y-2 transition-all ${
          copilotOpen ? "max-w-[460px]" : "max-w-[370px]"
        }`}
      >
        <div className="flex items-center gap-2 bg-[#090C11] border border-[#2A354D] rounded-sm px-2.5 py-1.5">
          <MagnifyingGlass weight="duotone" className="w-3.5 h-3.5 text-sky-400 shrink-0" />
          <input
            ref={searchInputRef}
            value={queryText}
            onChange={(e) => setQueryText(e.target.value)}
            className="w-full bg-transparent text-[11px] font-mono-tech text-slate-200 focus:outline-none"
            placeholder="Filter IP, PID, T1548, or snippet (press /)"
          />
          {queryText.trim() && (
            <>
              <span className="font-mono-tech text-[10px] text-sky-300 shrink-0">
                {localSearchIds.length} matched
              </span>
              <button
                onClick={() => setQueryText("")}
                className="text-slate-400 hover:text-slate-200 shrink-0"
                title="Clear search"
              >
                <X weight="bold" className="w-3.5 h-3.5" />
              </button>
            </>
          )}
        </div>

        <div className="flex flex-wrap gap-1.5 text-[10px]">
          {isArtifactMode ? (
            <>
              {RE_FILTER_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  onClick={() => setReFilter(opt.id)}
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-sm border transition font-mono-tech ${
                    reFilter === opt.id
                      ? "bg-sky-950/70 border-sky-400 text-sky-100 font-semibold"
                      : "bg-[#141A26] border-[#242D40] text-slate-300 hover:border-sky-500/60"
                  }`}
                >
                  <span>{opt.label}</span>
                </button>
              ))}
              {clusterRoots.map((root) => {
                const isOpen = Boolean(expandedClusters[root.id]);
                const cnt = clusterChildCounts[root.id] || 0;
                const cleanName = root.label.replace(/^Lib:\s*/i, "").split(" (")[0].trim().slice(0, 16);
                return (
                  <button
                    key={root.id}
                    onClick={() => setExpandedClusters((prev) => ({ ...prev, [root.id]: !isOpen }))}
                    className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-sm border transition font-mono-tech ${
                      isOpen
                        ? "bg-emerald-950/70 border-emerald-400 text-emerald-100 font-semibold"
                        : "bg-[#141A26] border-emerald-800/70 text-emerald-300 hover:border-emerald-400"
                    }`}
                    title={String(root.metadata?.cluster_label || root.label)}
                  >
                    <span>{isOpen ? `- ${cleanName}` : `+ ${cleanName} (${cnt})`}</span>
                  </button>
                );
              })}
              <button
                onClick={() => setCopilotOpen((v) => !v)}
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-sm border transition ${
                  copilotOpen
                    ? "bg-violet-950/70 border-violet-400 text-violet-100 font-semibold"
                    : "bg-[#141A26] border-[#242D40] text-slate-300 hover:border-violet-400/60"
                }`}
                title="Open Evidence-Grounded Forensic AI Copilot"
              >
                <Sparkle weight="duotone" className="w-3 h-3 text-violet-300" />
                <span>Copilot</span>
              </button>
            </>
          ) : (
            <>
              <button
                onClick={() => toggleLens("attack_path")}
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-sm border transition ${
                  activeLens === "attack_path"
                    ? "bg-[#E5484D]/25 border-[#E5484D] text-red-100 font-semibold"
                    : "bg-[#141A26] border-[#242D40] text-slate-300 hover:border-[#E5484D]/60"
                }`}
                title="Attack Path: Highlight shortest causal path from external entry to root"
              >
                <Path weight="duotone" className="w-3 h-3 text-red-400" />
                <span>Path</span>
              </button>
              <button
                onClick={() => toggleLens("choke")}
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-sm border transition ${
                  activeLens === "choke"
                    ? "bg-[#F76808]/25 border-[#F76808] text-orange-100 font-semibold"
                    : "bg-[#141A26] border-[#242D40] text-slate-300 hover:border-[#F76808]/60"
                }`}
                title="Choke Points: Isolate critical cut-vertex nodes to sever attack chain"
              >
                <Crosshair weight="duotone" className="w-3 h-3 text-orange-400" />
                <span>Choke ({graph.choke_points.length})</span>
              </button>
              <button
                onClick={() => toggleLens("eradicate")}
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-sm border transition ${
                  activeLens === "eradicate"
                    ? "bg-purple-950/70 border-purple-400 text-purple-100 font-semibold"
                    : "bg-[#141A26] border-[#242D40] text-slate-300 hover:border-purple-400/60"
                }`}
                title="Eradicate: Show all persistence and covering-tracks artifacts to remove"
              >
                <Flame weight="duotone" className="w-3 h-3 text-purple-400" />
                <span>Eradicate ({eradicateNodes.length})</span>
              </button>
              <button
                onClick={() => toggleLens("blast")}
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-sm border transition ${
                  activeLens === "blast"
                    ? "bg-sky-950/70 border-sky-400 text-sky-100 font-semibold"
                    : "bg-[#141A26] border-[#242D40] text-slate-300 hover:border-sky-400/60"
                }`}
                title="Blast Radius: Highlight compromised accounts and host impact assets"
              >
                <Broadcast weight="duotone" className="w-3 h-3 text-sky-400" />
                <span>Blast ({graph.blast_radius_node_ids.length})</span>
              </button>
              <button
                onClick={() => setCopilotOpen((v) => !v)}
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-sm border transition ${
                  copilotOpen
                    ? "bg-violet-950/70 border-violet-400 text-violet-100 font-semibold"
                    : "bg-[#141A26] border-[#242D40] text-slate-300 hover:border-violet-400/60"
                }`}
                title="Open Evidence-Grounded Forensic AI Copilot"
              >
                <Sparkle weight="duotone" className="w-3 h-3 text-violet-300" />
                <span>Copilot</span>
              </button>
            </>
          )}
        </div>

        {activeLens === "attack_path" && (
          <div className="px-2 py-1 rounded-sm bg-[#E5484D]/10 border border-[#E5484D]/40 font-mono-tech text-[10px] text-red-200">
            {highlightedNodeIds.length > 0
              ? `Tracing ${highlightedNodeIds.length} causal hops from initial entry to deepest impact.`
              : "No end-to-end compromise path isolated; inspect top signal nodes."}
          </div>
        )}
        {activeLens === "choke" && chokeNodeLabel && (
          <div className="px-2 py-1 rounded-sm bg-[#F76808]/10 border border-[#F76808]/40 font-mono-tech text-[10px] text-orange-200">
            Remediate <span className="font-semibold">{chokeNodeLabel}</span> to break downstream escalation.
          </div>
        )}
        {activeLens === "eradicate" && (
          <div
            className={`px-2 py-1 rounded-sm font-mono-tech text-[10px] border ${
              eradicateNodes.length > 0
                ? "bg-purple-950/40 border-purple-500/40 text-purple-200"
                : "bg-emerald-950/35 border-emerald-500/40 text-emerald-200"
            }`}
          >
            {eradicateNodes.length > 0
              ? `Remove all ${eradicateNodes.length} persistence or log-tamper artifacts before closing case.`
              : "No persistence units or log-tamper artifacts detected in this telemetry window."}
          </div>
        )}
        {activeLens === "blast" && (
          <div className="px-2 py-1 rounded-sm bg-sky-950/40 border border-sky-500/40 font-mono-tech text-[10px] text-sky-200">
            Scope impact across {graph.blast_radius_node_ids.length} downstream assets and privilege boundaries.
          </div>
        )}
        {copilotOpen && (
          <div className="mt-1.5 rounded-lg bg-[#090D16] border border-violet-500/35 p-2.5 space-y-2 shadow-xl">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold text-violet-200">
                <Sparkle weight="duotone" className="w-3.5 h-3.5 text-violet-300" />
                <span>Forensic AI Copilot</span>
              </span>
              <div className="flex items-center gap-1.5">
                {copilotResult && (
                  <span className="px-1.5 py-0.5 rounded bg-white/[0.06] font-mono-tech text-[9px] text-slate-400">
                    {copilotResult.mode}
                  </span>
                )}
                <button
                  type="button"
                  onClick={() => setCopilotOpen(false)}
                  className="text-slate-400 hover:text-slate-200"
                  title="Close Copilot"
                >
                  <X weight="bold" className="w-3 h-3" />
                </button>
              </div>
            </div>
            <div className="flex flex-wrap gap-1">
              {[
                "Explain root path & choke point",
                "Verify exfiltration scope",
                "What evidence is missing?",
              ].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  disabled={copilotLoading}
                  onClick={() => askCopilot(preset)}
                  className="px-2 py-0.5 rounded-full bg-white/[0.04] hover:bg-violet-500/20 border border-white/[0.08] text-[9.5px] text-slate-300 hover:text-violet-100 transition cursor-pointer"
                >
                  {preset}
                </button>
              ))}
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                askCopilot();
              }}
              className="flex items-center gap-1.5"
            >
              <input
                value={copilotQuestion}
                onChange={(e) => setCopilotQuestion(e.target.value)}
                placeholder="Ask grounded DFIR question..."
                className="flex-1 px-2.5 py-1.5 rounded-md bg-[#0E131D] border border-white/[0.1] focus:border-violet-400 focus:outline-none text-[11px] text-slate-100"
              />
              <button
                type="submit"
                disabled={copilotLoading}
                className="px-2.5 py-1.5 rounded-md bg-violet-600 hover:bg-violet-500 disabled:opacity-50 text-white inline-flex items-center justify-center transition cursor-pointer"
                title="Ask Copilot"
              >
                <PaperPlaneRight weight="duotone" className="w-3.5 h-3.5" />
              </button>
            </form>
            {copilotError && (
              <div className="text-[10px] font-mono-tech text-red-300">{copilotError}</div>
            )}
            {copilotLoading && (
              <div className="text-[10px] font-mono-tech text-violet-300">Analyzing graph &amp; evidence...</div>
            )}
            {copilotResult && !copilotLoading && (
              <div className="space-y-2 pt-1.5 border-t border-white/[0.06] max-h-72 overflow-y-auto pr-1 [scrollbar-color:rgba(148,163,184,0.28)_transparent] [scrollbar-width:thin]">
                <p className="text-[11px] text-slate-200 leading-relaxed">{copilotResult.answer}</p>
                {copilotResult.citations.length > 0 && (
                  <div className="flex flex-wrap gap-1 pt-0.5">
                    {copilotResult.citations.map((cit) => (
                      <button
                        key={cit.node_id}
                        type="button"
                        onClick={() => {
                          const found = graph.nodes.find((n) => n.id === cit.node_id) || null;
                          if (found) onSelectNode(found);
                        }}
                        title={`${cit.stage} (${cit.source})`}
                        className="px-1.5 py-0.5 rounded bg-sky-500/15 hover:bg-sky-500/25 border border-sky-400/30 font-mono-tech text-[9.5px] text-sky-200 transition cursor-pointer"
                      >
                        {cit.label}
                      </button>
                    ))}
                  </div>
                )}
                {copilotResult.next_pivots.length > 0 && (
                  <div className="p-2 rounded bg-white/[0.03] border border-white/[0.06] space-y-0.5">
                    <div className="text-[9.5px] font-mono-tech uppercase text-amber-300">Next Pivots</div>
                    {copilotResult.next_pivots.slice(0, 2).map((pv, i) => (
                      <div key={i} className="text-[10px] text-slate-400 leading-snug">
                        - {pv}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Top-Right Layout Switcher + Noise & AI Relevance Controls */}
      <div
        data-interactive="true"
        data-hud="true"
        className="pointer-events-auto flex items-center gap-2 shrink-0"
      >
        <div className="flex bg-[#0E121A] border border-[#242D40] rounded overflow-hidden text-[11px]">
          {(
            [
              ["dag", "DAG Flow", GitBranch, "Open left-to-right causal attack topology without column walls"],
              ["force", "Force", Graph, "Switch to radial Force-directed topology"],
            ] as const
          ).map(([mode, label, Icon, tip]) => (
            <button
              key={mode}
              onClick={() => {
                setLayoutMode(mode);
                setNodeOffsets({});
                setSpread(1.0);
                const nextPos = computeNodePositions(graph, mode, showNoise);
                const fit = computeFitCamera(nextPos, visibleNodes.map((n) => n.id));
                setZoom(fit.zoom);
                setPan(fit.pan);
              }}
              title={tip}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 transition ${
                layoutMode === mode
                  ? "bg-[#1A2336] text-slate-100 font-medium"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Icon weight="duotone" className="w-3.5 h-3.5" />
              <span>{label}</span>
            </button>
          ))}
          <button
            onClick={onOpenIOCTable}
            title="Open Extracted IOCs & Chronology Table"
            className="inline-flex items-center gap-1.5 px-2.5 py-1 transition text-slate-400 hover:text-slate-200 border-l border-[#242D40]"
          >
            <Table weight="duotone" className="w-3.5 h-3.5" />
            <span>IOCs</span>
          </button>
        </div>
        {!isArtifactMode && (
          <>
            <button
              onClick={() => setShowNoise((s) => !s)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded border font-mono-tech text-[11px] transition ${
                showNoise
                  ? "bg-sky-950/70 border-sky-400 text-sky-200"
                  : "bg-[#131823] border-[#242D40] text-slate-400 hover:text-slate-200"
              }`}
              title={showNoise ? "Hide low-relevance background noise" : `Show ${graph.noise_count} suppressed background noise events`}
            >
              {showNoise ? <Eye weight="duotone" className="w-3.5 h-3.5" /> : <EyeSlash weight="duotone" className="w-3.5 h-3.5" />}
              <span>{showNoise ? "Noise On" : `${graph.noise_count}`}</span>
            </button>
            <select
              value={minRelevance}
              onChange={(e) => setMinRelevance(Number(e.target.value))}
              className="px-2 py-1 rounded bg-[#131823] border border-[#0369A1] font-mono-tech text-[11px] text-sky-300"
              title="Adjust minimum AI relevance threshold"
            >
              <option value={0.5}>AI &gt;= 0.50</option>
              <option value={0.75}>AI &gt;= 0.75</option>
              <option value={0.9}>AI &gt;= 0.90</option>
            </select>
          </>
        )}
      </div>
      </div>

      {/* Unified Story lives inside Chronicle Timeline dock below */}

      {/* Helpful Empty State Card when 0 signal nodes match */}
      {visibleNodes.length === 0 && (
        <div
          data-interactive="true"
          className="absolute inset-0 z-10 flex items-center justify-center pointer-events-none"
        >
          <div className="pointer-events-auto w-full max-w-lg bg-[#0E121A]/95 border border-[#242D40] rounded p-5 text-center space-y-3 shadow-2xl">
            <div className="text-sm font-semibold text-slate-100">No Correlated Attack Path Found</div>
            <div className="text-xs text-slate-400 leading-relaxed">
              Scanned events matched routine baseline or fell below threshold AI &gt;= {minRelevance.toFixed(2)}.
            </div>
            <div className="grid grid-cols-3 gap-2 font-mono-tech text-[11px]">
              <div className="p-2 rounded-sm bg-[#090C11] border border-[#1C2333] text-slate-300">
                {graph.stream_stats?.total_lines ?? graph.nodes.length} Lines
              </div>
              <div className="p-2 rounded-sm bg-[#090C11] border border-[#1C2333] text-slate-300">
                {graph.noise_count} Noise
              </div>
              <div className="p-2 rounded-sm bg-[#090C11] border border-[#1C2333] text-slate-300">
                0 Signals
              </div>
            </div>
            {ingestionReports.length > 0 && (
              <div className="text-left bg-[#090C11] border border-[#1C2333] rounded-sm p-3 space-y-1.5 font-mono-tech text-[11px]">
                {ingestionReports.slice(0, 2).map((rep, i) => (
                  <div key={i} className="space-y-1">
                    <div className="flex items-center justify-between gap-2 text-slate-300">
                      <span className="truncate font-semibold">{rep.filename}</span>
                      <span className="px-1.5 py-0.5 rounded bg-[#141A26] border border-[#263147] text-[10px] text-amber-300 shrink-0">
                        {rep.detected_format} · {rep.status}
                      </span>
                    </div>
                    <div className="text-[10px] text-slate-400">
                      Parsed {rep.parsed_records || 0}/{rep.total_records || 0} (partial {rep.partial_records || 0}, unparsed {rep.unparsed_records || 0})
                      {rep.ai_discovery_used ? ` · AI: ${rep.ai_provider}:${rep.ai_model}` : ""}
                    </div>
                    {rep.validation_status && rep.validation_status !== "not_required" && rep.validation_status !== "passed" && (
                      <div className="text-[10px] text-rose-300 break-words">Validation: {rep.validation_status}</div>
                    )}
                    {Array.isArray(rep.quarantined_samples) && rep.quarantined_samples[0]?.raw_line && (
                      <div className="text-[10px] text-slate-500 bg-[#0D1118] border border-[#1A2232] rounded p-1.5 truncate">
                        Quarantined: {rep.quarantined_samples[0].raw_line}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
            {discoverMsg && (
              <div className="text-[11px] font-mono-tech text-sky-300 bg-sky-950/30 border border-sky-800/50 rounded-sm p-2 text-left break-words">
                {discoverMsg}
              </div>
            )}
            <div className="flex flex-wrap items-center justify-center gap-2 pt-1 text-xs">
              <button
                onClick={() => setShowNoise(true)}
                className="px-3 py-1.5 rounded-sm bg-sky-700 hover:bg-sky-600 text-white font-semibold"
              >
                Inspect {graph.noise_count} Noise
              </button>
              <button
                onClick={() => setMinRelevance(0.5)}
                className="px-3 py-1.5 rounded-sm bg-[#141A26] border border-[#2A354D] hover:border-sky-400 text-slate-200"
              >
                Lower Cutoff (0.50)
              </button>
              {ingestionReports.some((r) => (r.quarantined_samples || []).length > 0) && (
                <button
                  disabled={discoverBusy}
                  onClick={handleRetryDiscovery}
                  className="px-3 py-1.5 rounded-sm bg-amber-900/40 border border-amber-700/60 hover:border-amber-400 text-amber-200 font-semibold disabled:opacity-50"
                >
                  {discoverBusy ? "Discovering..." : "Retry AI Discovery"}
                </button>
              )}
              <button
                onClick={onOpenCollector}
                className="px-3 py-1.5 rounded-sm bg-[#141A26] border border-[#242D40] text-slate-400 hover:text-slate-200"
              >
                Check Formats
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Interactive SVG Graph Canvas */}
      <svg
        ref={svgRef}
        viewBox="0 0 1392 780"
        className={`w-full h-full select-none ${
          isPanning || isSpacePan ? "cursor-grabbing" : "cursor-grab"
        }`}
      >
        <defs>
          <pattern id="witcherDotGrid" width="24" height="24" patternUnits="userSpaceOnUse">
            <circle cx="1" cy="1" r="0.9" fill="#1E293B" fillOpacity="0.65" />
          </pattern>
          <filter id="glowPacket" x="-80%" y="-80%" width="260%" height="260%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <radialGradient id="haloRed" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#E5484D" stopOpacity="0.38" />
            <stop offset="100%" stopColor="#E5484D" stopOpacity="0" />
          </radialGradient>
          <radialGradient id="haloAmb" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#F76808" stopOpacity="0.35" />
            <stop offset="100%" stopColor="#F76808" stopOpacity="0" />
          </radialGradient>
          <radialGradient id="haloPur" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#A855F7" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#A855F7" stopOpacity="0" />
          </radialGradient>
          <marker id="arrowRed" markerWidth="8" markerHeight="7" refX="7" refY="3.5" orient="auto">
            <polygon points="0 0, 8 3.5, 0 7" fill="#E5484D" />
          </marker>
          <marker id="arrowAmb" markerWidth="8" markerHeight="7" refX="7" refY="3.5" orient="auto">
            <polygon points="0 0, 8 3.5, 0 7" fill="#F76808" />
          </marker>
          <marker id="arrowPur" markerWidth="8" markerHeight="7" refX="7" refY="3.5" orient="auto">
            <polygon points="0 0, 8 3.5, 0 7" fill="#A855F7" />
          </marker>
          <marker id="arrowBlu" markerWidth="8" markerHeight="7" refX="7" refY="3.5" orient="auto">
            <polygon points="0 0, 8 3.5, 0 7" fill="#38BDF8" />
          </marker>
          <marker id="arrowExfil" markerWidth="8" markerHeight="7" refX="7" refY="3.5" orient="auto">
            <polygon points="0 0, 8 3.5, 0 7" fill="#F43F5E" />
          </marker>
        </defs>

        <g transform={`translate(${696 + pan.x}, ${390 + pan.y}) scale(${zoom}) translate(-696, -390)`}>
          {/* Borderless Obsidian Dot Matrix */}
          <rect x={-1800} y={-800} width={5200} height={2400} fill="url(#witcherDotGrid)" pointerEvents="none" />

          {/* On-Demand Soft Organic Contour when a Boundary Lens Pill is active */}
          {boundaryContour && (
            <g pointerEvents="none">
              <rect
                x={boundaryContour.x}
                y={boundaryContour.y}
                width={boundaryContour.width}
                height={boundaryContour.height}
                rx={20}
                fill={boundaryContour.meta.color}
                fillOpacity={0.055}
                stroke={boundaryContour.meta.color}
                strokeOpacity={0.45}
                strokeWidth={1.3}
                strokeDasharray="6 4"
              />
              <g transform={`translate(${boundaryContour.x + 14}, ${boundaryContour.y - 11})`}>
                <rect
                  width={boundaryContour.meta.contourTitle.length * 6.8 + 18}
                  height={20}
                  rx={10}
                  fill="#0E131D"
                  stroke={boundaryContour.meta.color}
                  strokeOpacity={0.7}
                />
                <circle cx={10} cy={10} r={3} fill={boundaryContour.meta.color} />
                <text
                  x={19}
                  y={13.5}
                  fill="#F8FAFC"
                  fontSize={9}
                  fontWeight={600}
                  fontFamily="JetBrains Mono, monospace"
                  letterSpacing={0.8}
                >
                  {boundaryContour.meta.contourTitle}
                </text>
              </g>
            </g>
          )}

          {/* Curved Weighted Attack Edges Trimmed to Node Perimeters */}
          {graph.edges.map((edge) => {
            if (!visibleIdSet.has(edge.source) || !visibleIdSet.has(edge.target)) return null;
            const p1 = renderedPositions[edge.source];
            const p2 = renderedPositions[edge.target];
            if (!p1 || !p2) return null;

            const bez = trimBezierToNodeRims(p1, p2, visibleNodeById.get(edge.source), visibleNodeById.get(edge.target));
            const d = `M ${bez.sx} ${bez.sy} C ${bez.c1x} ${bez.c1y}, ${bez.c2x} ${bez.c2y}, ${bez.ex} ${bez.ey}`;
            const dimmed =
              hasHighlight &&
              !highlightedEdgeIds.includes(edge.id) &&
              !(isNodeFocused(edge.source) && isNodeFocused(edge.target));

            let stroke = "#38BDF8";
            let marker = "url(#arrowBlu)";
            if (edge.label.includes("EXFIL")) {
              stroke = "#F43F5E";
              marker = "url(#arrowExfil)";
            } else if (edge.label.includes("RCE") || edge.label.includes("SQLI") || edge.label.includes("EUID")) {
              stroke = "#E5484D";
              marker = "url(#arrowRed)";
            } else if (edge.label.includes("SPAWN") || edge.label.includes("ESCAL") || edge.label.includes("SUDO") || edge.label.includes("CAP")) {
              stroke = "#F76808";
              marker = "url(#arrowAmb)";
            } else if (edge.label.includes("PERSIST")) {
              stroke = "#A855F7";
              marker = "url(#arrowPur)";
            }

            const showPill =
              edge.is_attack_path &&
              (isMilestoneEdgeLabel(edge.label) ||
                hoveredEdgeId === edge.id ||
                (activeLens === "attack_path" && highlightedEdgeIds.includes(edge.id)) ||
                selectedNodeId === edge.source ||
                selectedNodeId === edge.target);

            return (
              <g
                key={edge.id}
                opacity={dimmed ? 0.14 : 1}
                className="witcher-fade-edge"
                onMouseEnter={() => setHoveredEdgeId(edge.id)}
                onMouseLeave={() => setHoveredEdgeId(null)}
              >
                <path d={d} stroke="transparent" strokeWidth={14} fill="none" className="cursor-pointer" />
                <path
                  data-edge-path={edge.is_attack_path ? edge.id : undefined}
                  d={d}
                  stroke={edge.is_attack_path ? stroke : "#475569"}
                  strokeWidth={hoveredEdgeId === edge.id ? 3.4 : edge.is_attack_path ? 2.4 : 1.2}
                  fill="none"
                  className={edge.is_attack_path ? "attack-edge-anim" : ""}
                  markerEnd={edge.is_attack_path ? marker : undefined}
                />
                {edge.is_attack_path && (
                  <path
                    data-edge-draw={edge.id}
                    d={d}
                    stroke="#FFFFFF"
                    strokeWidth={3}
                    fill="none"
                    opacity={0}
                    pointerEvents="none"
                  />
                )}
                {edge.is_attack_path && !dimmed && activeTimelineNodeId === null && (
                  <circle
                    data-edge-packet={edge.id}
                    r={3.2}
                    fill={stroke}
                    filter="url(#glowPacket)"
                    cx={bez.sx}
                    cy={bez.sy}
                    fillOpacity={0}
                  />
                )}
                {showPill && (() => {
                  const pillText = edge.label.slice(0, 22);
                  const pillW = Math.max(66, pillText.length * 5.8 + 14);
                  return (
                    <g transform={`translate(${bez.midX}, ${bez.midY})`} pointerEvents="none">
                      <rect
                        x={-pillW / 2}
                        y={-9}
                        width={pillW}
                        height={17}
                        rx={8}
                        fill="#0B0F17"
                        fillOpacity={0.94}
                        stroke={stroke}
                        strokeOpacity={hoveredEdgeId === edge.id ? 0.95 : 0.55}
                      />
                      <text
                        y={2.8}
                        fill="#E2E8F0"
                        fontSize={8.5}
                        fontFamily="JetBrains Mono, monospace"
                        textAnchor="middle"
                      >
                        {pillText}
                      </text>
                    </g>
                  );
                })()}
              </g>
            );
          })}

          {/* Collapsed Noise Cluster Bubble when noise hidden and canvas non-empty */}
          {!showNoise && graph.noise_count > 0 && visibleNodes.length > 0 && (
            <g
              data-interactive="true"
              transform={layoutMode === "dag" ? "translate(696, 610)" : "translate(465, 595)"}
              className="cursor-pointer"
              opacity={0.7}
              onClick={() => setShowNoise(true)}
            >
              <circle
                r={30}
                fill="rgba(30, 41, 59, 0.45)"
                stroke="#475569"
                strokeWidth={1.2}
                strokeDasharray="4 3"
              />
              <title>Click to expand {graph.noise_count} filtered noise events</title>
              <text
                y={-2}
                fill="#CBD5E1"
                fontSize={12}
                fontWeight={700}
                fontFamily="JetBrains Mono, monospace"
                textAnchor="middle"
              >
                +{graph.noise_count}
              </text>
              <text
                y={12}
                fill="#64748B"
                fontSize={8.5}
                fontFamily="JetBrains Mono, monospace"
                textAnchor="middle"
              >
                NOISE
              </text>
            </g>
          )}

          {/* Semantic Geometric Node Glyphs + Halos + Compass Micro-Badges */}
          {visibleNodes.map((node) => {
            const p = renderedPositions[node.id];
            if (!p) return null;
            const style = stageAccent(node);
            const focused = isNodeFocused(node.id);
            const isSelected = selectedNodeId === node.id;

            return (
              <g
                key={node.id}
                data-interactive="true"
                transform={`translate(${p.x}, ${p.y})`}
                opacity={focused ? 1 : 0.16}
                className="cursor-grab active:cursor-grabbing witcher-fade-node"
                onPointerDown={(e) => {
                  if (e.button === 1 || e.shiftKey || spacePanRef.current) return;
                  e.stopPropagation();
                  dragNodeRef.current = {
                    id: node.id,
                    startX: e.clientX,
                    startY: e.clientY,
                    origOffset: nodeOffsets[node.id] || { x: 0, y: 0 },
                    moved: false,
                  };
                }}
                onMouseEnter={() => {
                  if (!dragNodeRef.current) setHoveredNode(node);
                }}
                onMouseLeave={() => setHoveredNode(null)}
                onClick={() => {
                  if (suppressClickIdRef.current === node.id) {
                    suppressClickIdRef.current = null;
                    return;
                  }
                  onSelectNode(node);
                }}
              >
                {activeTimelineNodeId === node.id && (
                  <circle
                    r={52}
                    fill="none"
                    stroke={style.stroke}
                    strokeWidth={1.6}
                    className="witcher-beacon-ring"
                    pointerEvents="none"
                  />
                )}
                {/* Threat Halo */}
                <g
                  data-node-inner={node.id}
                  className="witcher-node-inner"
                  style={{ transformOrigin: "0px 0px" }}
                >
                {node.is_crown_jewel && (
                  <circle
                    r={66}
                    fill="url(#haloRed)"
                    className="witcher-threat-halo"
                    style={{ transformOrigin: "0px 0px" }}
                  />
                )}
                {node.is_choke_point && (
                  <circle
                    r={60}
                    fill="url(#haloAmb)"
                    className="witcher-threat-halo"
                    style={{ transformOrigin: "0px 0px" }}
                  />
                )}
                {node.node_type === "PersistenceUnit" && <circle r={48} fill="url(#haloPur)" />}
                {isSelected && (
                  <circle
                    r={48}
                    fill="none"
                    stroke="#F8FAFC"
                    strokeWidth={1.5}
                    strokeDasharray="4 3"
                  />
                )}

                {/* Shape by Entity Type */}
                {node.node_type === "ExternalIP" ? (
                  <polygon
                    points="0,-34 30,-17 30,17 0,34 -30,17 -30,-17"
                    fill={style.fill}
                    stroke={style.stroke}
                    strokeWidth={2.2}
                    strokeDasharray={isInternalTargetNode(node) ? "5 3" : undefined}
                  />
                ) : node.node_type === "PersistenceUnit" ? (
                  <polygon
                    points="0,-34 34,0 0,34 -34,0"
                    fill={style.fill}
                    stroke={style.stroke}
                    strokeWidth={2.2}
                  />
                ) : (
                  <>
                    <circle
                      r={node.is_crown_jewel ? 38 : node.is_choke_point ? 36 : 31}
                      fill={style.fill}
                      stroke={style.stroke}
                      strokeWidth={node.is_crown_jewel || node.is_choke_point ? 2.6 : 2}
                    />
                    {(node.is_crown_jewel || node.is_choke_point) && (
                      <circle
                        r={node.is_crown_jewel ? 45 : 42}
                        fill="none"
                        stroke={style.stroke}
                        strokeWidth={1}
                        strokeDasharray={node.is_choke_point ? "4 3" : undefined}
                        opacity={0.75}
                      />
                    )}
                  </>
                )}

                {/* Centered Semantic Icon */}
                {(() => {
                  const NodeIcon = getNodeIcon(node);
                  const isDiamond = node.node_type === "PersistenceUnit";
                  const iconSize = isDiamond ? 24 : 28;
                  const half = iconSize / 2;
                  return (
                    <g transform={`translate(${-half}, ${-half})`} pointerEvents="none">
                      <NodeIcon size={iconSize} weight="duotone" color={style.text} />
                    </g>
                  );
                })()}

                {/* NW Choke Point / Crown Jewel / Grouped Count Callout */}
                {node.is_grouped_attempts && !node.is_choke_point && !node.is_crown_jewel && (
                  <g transform="translate(-44, -49)">
                    <rect width={36} height={16} rx={3} fill="#1E293B" stroke={style.stroke} />
                    <text
                      x={18}
                      y={11}
                      fill={style.text}
                      fontSize={8.5}
                      fontWeight={700}
                      fontFamily="JetBrains Mono, monospace"
                      textAnchor="middle"
                    >
                      x{node.attempt_count || 1}
                    </text>
                  </g>
                )}
                {node.is_choke_point && (
                  <g transform="translate(-56, -50)">
                    <rect width={64} height={16} rx={3} fill="#9A3412" stroke="#F76808" />
                    <text
                      x={32}
                      y={11}
                      fill="#FFEDD5"
                      fontSize={8.5}
                      fontWeight={700}
                      fontFamily="JetBrains Mono, monospace"
                      textAnchor="middle"
                    >
                      CHOKE PT
                    </text>
                  </g>
                )}
                {node.is_crown_jewel && (
                  <g transform="translate(-54, -52)">
                    <rect width={46} height={16} rx={3} fill="#991B1B" stroke="#E5484D" />
                    <text
                      x={23}
                      y={11}
                      fill="#FEE2E2"
                      fontSize={8.5}
                      fontWeight={700}
                      fontFamily="JetBrains Mono, monospace"
                      textAnchor="middle"
                    >
                      OWNED
                    </text>
                  </g>
                )}

                {/* NE Relevance Pill + Contained Indicator */}
                <g transform="translate(22, -48)">
                  <rect width={32} height={15} rx={7} fill="#0E121A" stroke={node.triage_status === "contained" ? "#10B981" : style.stroke} />
                  <text
                    x={16}
                    y={10.5}
                    fill={node.triage_status === "contained" ? "#6EE7B7" : style.text}
                    fontSize={8.5}
                    fontFamily="JetBrains Mono, monospace"
                    textAnchor="middle"
                  >
                    {node.triage_status === "contained" ? "OK" : `${Math.round(node.relevance * 100)}%`}
                  </text>
                </g>

                {/* Concise Node Label with dark stroke halo so edges never obscure text */}
                <text
                  y={52}
                  fill="#F8FAFC"
                  stroke="#090C11"
                  strokeWidth={6}
                  strokeLinejoin="round"
                  paintOrder="stroke"
                  fontSize={11.5}
                  fontWeight={600}
                  fontFamily="JetBrains Mono, monospace"
                  textAnchor="middle"
                >
                  {node.label.slice(0, 26)}
                </text>
                </g>
              </g>
            );
          })}

          {/* Tracer Light Layer for Chronicle Step Transitions */}
          <g ref={tracerLayerRef} pointerEvents="none" />

          {/* Double Expanding Sonar Ripple Rings */}
          {(activeTimelineNodeId || selectedNodeId) && renderedPositions[activeTimelineNodeId || selectedNodeId || ""] && (
            <>
              <circle
                ref={rippleRef}
                cx={renderedPositions[activeTimelineNodeId || selectedNodeId || ""].x}
                cy={renderedPositions[activeTimelineNodeId || selectedNodeId || ""].y}
                r={30}
                fill="none"
                stroke="#38BDF8"
                strokeWidth={2.4}
                opacity={0}
                pointerEvents="none"
              />
              <circle
                ref={rippleRef2}
                cx={renderedPositions[activeTimelineNodeId || selectedNodeId || ""].x}
                cy={renderedPositions[activeTimelineNodeId || selectedNodeId || ""].y}
                r={30}
                fill="none"
                stroke="#F8FAFC"
                strokeWidth={1.6}
                opacity={0}
                pointerEvents="none"
              />
            </>
          )}
        </g>
      </svg>

      {/* Adaptive Compact Hover Tooltip mapped cleanly to rendered DOM pixels */}
      {hoveredNode && renderedPositions[hoveredNode.id] && (() => {
        const rect = canvasRef.current?.getBoundingClientRect();
        const svgW = rect?.width || 1392;
        const svgH = rect?.height || 780;
        const fitScale = Math.min(svgW / 1392, svgH / 780);
        const offX = (svgW - 1392 * fitScale) / 2;
        const offY = (svgH - 780 * fitScale) / 2;
        const gx = (renderedPositions[hoveredNode.id].x - 696) * zoom + 696 + pan.x;
        const gy = (renderedPositions[hoveredNode.id].y - 390) * zoom + 390 + pan.y;
        const domX = offX + gx * fitScale;
        const domY = offY + gy * fitScale;
        const tipW = 256;
        const flipLeft = domX > svgW * 0.4;
        const tipLeft = flipLeft
          ? Math.max(16, domX - tipW - 56)
          : Math.min(svgW - tipW - 16, domX + 56);
        const tipTop =
          domY > svgH * 0.55
            ? Math.max(64, domY - 145)
            : Math.min(svgH - 220, Math.max(64, domY - 30));
        return (
          <div
            ref={tooltipRef}
            className="pointer-events-none absolute z-30 w-64 bg-[#121722]/96 border border-[#F76808]/70 rounded p-2.5 shadow-xl text-xs space-y-1.5"
            style={{ left: tipLeft, top: tipTop }}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-semibold text-orange-300 truncate">{hoveredNode.stage}</span>
              <span className="font-mono-tech text-[11px] text-emerald-400 shrink-0">
                Rel {Math.round(hoveredNode.relevance * 100)}%
              </span>
            </div>
            <div className="text-[11px] text-slate-300 leading-snug line-clamp-2">{hoveredNode.ai_rationale}</div>
            {STAGE_GUIDE[hoveredNode.stage] && (
              <div className="text-[10px] text-sky-300/90 border-t border-[#1C2333] pt-1">
                {STAGE_GUIDE[hoveredNode.stage]}
              </div>
            )}
            <div className="flex flex-wrap gap-1 font-mono-tech text-[9px]">
              {hoveredNode.ttp.mitre.slice(0, 2).map((m) => (
                <span key={m} className="px-1.5 py-0.5 rounded-sm bg-[#182030] border border-[#2A354D]">
                  {m}
                </span>
              ))}
              {hoveredNode.ttp.owasp.slice(0, 1).map((o) => (
                <span key={o} className="px-1.5 py-0.5 rounded-sm bg-[#182030] border border-[#2A354D]">
                  {o}
                </span>
              ))}
              {hoveredNode.ttp.nist.slice(0, 1).map((n) => (
                <span key={n} className="px-1.5 py-0.5 rounded-sm bg-[#182030] border border-[#2A354D]">
                  NIST {n}
                </span>
              ))}
            </div>
          </div>
        );
      })()}

      {/* Floating 5-Dot Boundary Bar + Spread Slider + Reset Layout */}
      <div
        data-interactive="true"
        data-hud="true"
        className="absolute left-3.5 right-52 bottom-[92px] z-20 flex flex-wrap items-center justify-between gap-2 pointer-events-none"
      >
        <div className="pointer-events-auto inline-flex flex-wrap items-center gap-1.5 px-2.5 py-1.5 rounded-full bg-[#0E131D]/92 backdrop-blur-sm border border-white/[0.08] shadow-lg text-[11px] font-mono-tech">
          <span className="text-[9.5px] uppercase tracking-wider text-slate-500 px-1.5">
            {graph.collection_mode === "static-artifact-analysis" ? "Stage" : "Boundary"}
          </span>
          {(graph.collection_mode === "static-artifact-analysis" ? ARTIFACT_BOUNDARY_OPTIONS : BOUNDARY_OPTIONS).map((b) => {
            const cnt = boundaryCounts[b.id];
            const isLocked = lockedBoundary === b.id;
            const isHovered = activeBoundary === b.id;
            return (
              <button
                key={b.id}
                type="button"
                disabled={cnt === 0}
                title={b.tip}
                onMouseEnter={() => cnt > 0 && setActiveBoundary(b.id)}
                onMouseLeave={() => setActiveBoundary(null)}
                onClick={() => setLockedBoundary((prev) => (prev === b.id ? null : b.id))}
                className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border transition cursor-pointer disabled:opacity-35 disabled:cursor-default ${
                  isLocked || isHovered
                    ? "bg-white/[0.09] text-slate-100"
                    : "bg-transparent border-transparent text-slate-400 hover:text-slate-200 hover:bg-white/[0.04]"
                }`}
                style={{
                  borderColor: isLocked || isHovered ? b.color : "transparent",
                  boxShadow: isLocked ? `0 0 10px ${b.color}33` : undefined,
                }}
              >
                <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: b.color }} />
                <span>{b.label}</span>
                {cnt > 0 && <span className="text-[9.5px] text-slate-500">{cnt}</span>}
              </button>
            );
          })}
          {lockedBoundary && (
            <button
              type="button"
              onClick={() => {
                setLockedBoundary(null);
                setActiveBoundary(null);
              }}
              className="ml-0.5 px-1.5 py-0.5 rounded-full text-[10px] text-slate-400 hover:text-slate-100 bg-white/[0.05]"
              title="Clear Boundary filter (Esc)"
            >
              Clear
            </button>
          )}
        </div>

        <div className="pointer-events-auto inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-[#0E131D]/92 backdrop-blur-sm border border-white/[0.08] shadow-lg text-[10.5px] font-mono-tech text-slate-300">
          <span className="text-slate-500 uppercase tracking-wider text-[9.5px]">Spread</span>
          <input
            type="range"
            min={0.85}
            max={1.85}
            step={0.05}
            value={spread}
            onChange={(e) => setSpread(Number(e.target.value))}
            title="Drag slider to widen path spacing or drag individual nodes directly"
            className="w-20 accent-sky-400 cursor-pointer"
          />
          <span className="w-8 text-right text-sky-300">{spread.toFixed(1)}x</span>
          <button
            type="button"
            onClick={handleResetLayout}
            disabled={!isLayoutCustomized}
            title="Reset dragged nodes, spread width, and camera zoom back to clean fit"
            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full border transition ${
              isLayoutCustomized
                ? "border-amber-500/60 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25 cursor-pointer"
                : "border-white/[0.06] text-slate-600 cursor-default"
            }`}
          >
            <ArrowCounterClockwise weight="bold" className="w-3 h-3" />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {/* Unified Bottom Chronicle Timeline + Milestone Stepper Dock */}
      <div
        data-interactive="true"
        data-hud="true"
        className="absolute left-3.5 right-52 bottom-3.5 z-20 bg-[#0E131D]/95 backdrop-blur-sm border border-white/[0.08] rounded-xl px-3.5 py-2.5 flex flex-col gap-2.5 shadow-2xl"
      >
        <div className="flex items-center justify-between gap-3 text-[11px] font-mono-tech text-slate-400">
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              onClick={() => {
                if (playing) {
                  setPlaying(false);
                } else {
                  setTraceCompleteMsg(false);
                  if (timelineIdx < 0 || timelineIdx >= graph.timeline.length - 1) {
                    setTimelineIdx(0);
                  }
                  setPlaying(true);
                }
              }}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-[#EA580C] hover:bg-[#F97316] text-white font-semibold transition"
              title="Play chronological attack sequence"
            >
              {playing ? <Pause weight="fill" className="w-3 h-3" /> : <Play weight="fill" className="w-3 h-3" />}
              <span>{playing ? "Pause" : "Play"}</span>
            </button>
            <button
              onClick={() => {
                setPlaying(false);
                setTraceCompleteMsg(false);
                setTimelineIdx((prev) => Math.max(0, prev <= 0 ? 0 : prev - 1));
              }}
              disabled={graph.timeline.length === 0}
              className="p-1.5 rounded-lg bg-[#151C2B] hover:bg-[#1B2336] text-slate-300 disabled:opacity-40 transition"
              title="Previous event"
            >
              <CaretLeft weight="bold" className="w-3 h-3" />
            </button>
            <button
              onClick={() => {
                setPlaying(false);
                setTraceCompleteMsg(false);
                setTimelineIdx((prev) => Math.min(graph.timeline.length - 1, prev + 1));
              }}
              disabled={graph.timeline.length === 0}
              className="p-1.5 rounded-lg bg-[#151C2B] hover:bg-[#1B2336] text-slate-300 disabled:opacity-40 transition"
              title="Next event"
            >
              <CaretRight weight="bold" className="w-3 h-3" />
            </button>
            <button
              onClick={() => setPlaybackSpeed((s) => (s === 1 ? 2 : s === 2 ? 0.5 : 1))}
              className="px-2 py-1 rounded-lg bg-[#151C2B] hover:bg-[#1B2336] text-slate-300 text-[10px] transition"
              title="Cycle Chronicle playback speed"
            >
              {playbackSpeed}x
            </button>
            {timelineIdx >= 0 && (
              <button
                onClick={() => {
                  setPlaying(false);
                  setTraceCompleteMsg(false);
                  setTimelineIdx(-1);
                }}
                className="px-2 py-1 rounded-lg bg-[#151C2B] hover:bg-[#1B2336] text-slate-300 text-[10px] transition"
                title="Show full attack graph"
              >
                All
              </button>
            )}
          </div>

          <span className="text-amber-300/95 truncate text-center flex-1" title={storyLine}>
            {traceCompleteMsg
              ? "Trace complete - returning to full attack graph"
              : activeTimelineNodeId
              ? `[${graph.timeline[timelineIdx]?.stage}] ${graph.timeline[timelineIdx]?.title} (${graph.timeline[timelineIdx]?.timestamp})`
              : storyLine || "Chronicle ready"}
          </span>

          <span className="px-2 py-0.5 rounded-md bg-white/[0.04] text-slate-300 shrink-0 text-[10px]">
            {activeTimelineNodeId
              ? `${timelineIdx + 1} / ${graph.timeline.length}`
              : `${graph.timeline.length} events`}
          </span>
        </div>

        {/* Custom Smooth Milestone Stepper Track */}
        <div className="relative h-4 flex items-center px-1.5">
          <div className="relative w-full h-1 rounded-full bg-white/[0.09]">
            <div
              className="h-full rounded-full transition-[width] duration-500 ease-out"
              style={{
                width:
                  timelineIdx >= 0 && graph.timeline.length > 1
                    ? `${(timelineIdx / (graph.timeline.length - 1)) * 100}%`
                    : timelineIdx === 0
                    ? "100%"
                    : "0%",
                background: "linear-gradient(90deg, #E5484D, #F76808, #38BDF8, #818CF8)",
                boxShadow: timelineIdx >= 0 ? "0 0 10px rgba(247, 104, 8, 0.45)" : "none",
              }}
            />
            {graph.timeline.map((ev, idx) => {
              const pct = graph.timeline.length <= 1 ? 50 : (idx / (graph.timeline.length - 1)) * 100;
              const visited = timelineIdx >= 0 && idx <= timelineIdx;
              const isCurrent = idx === timelineIdx;
              const evNode = graph.nodes.find((n) => n.id === ev.node_id);
              const dotColor = evNode ? stageAccent(evNode).stroke : "#F76808";
              return (
                <button
                  key={`${ev.node_id}-${idx}`}
                  type="button"
                  onClick={() => {
                    setPlaying(false);
                    setTraceCompleteMsg(false);
                    setTimelineIdx(idx);
                  }}
                  title={`${ev.timestamp} - ${ev.title} (${ev.stage})`}
                  className={`absolute top-1/2 -translate-x-1/2 -translate-y-1/2 rounded-full transition-all duration-200 cursor-pointer ${
                    isCurrent
                      ? "w-3.5 h-3.5 bg-slate-100 scale-110"
                      : visited
                      ? "w-2.5 h-2.5 hover:scale-125"
                      : "w-2.5 h-2.5 bg-[#1E293B] border border-slate-600 hover:border-slate-200 hover:scale-125"
                  }`}
                  style={{
                    left: `${pct}%`,
                    backgroundColor: isCurrent ? "#F8FAFC" : visited ? dotColor : "#1E293B",
                    border: isCurrent ? `3px solid ${dotColor}` : visited ? "2px solid #0E131D" : undefined,
                    boxShadow: isCurrent ? "0 0 0 4px rgba(247, 104, 8, 0.25)" : undefined,
                  }}
                />
              );
            })}
          </div>
        </div>
      </div>

      {/* Bottom-Right Radar Minimap & Zoom Controls (Click or Drag Radar to Pan) */}
      <div
        data-interactive="true"
        data-hud="true"
        className="absolute right-3.5 bottom-3.5 w-44 h-15 z-20 bg-[#0E121A]/95 border border-[#242D40] rounded px-2.5 py-1.5 flex flex-col justify-between"
      >
        <div className="flex items-center justify-between text-[10px] font-mono-tech text-slate-400">
          <span>RADAR</span>
          <div className="flex items-center gap-1">
            <button
              onClick={() =>
                setZoom((z) => {
                  const nextZ = Math.max(0.35, Number((z - 0.12).toFixed(2)));
                  setPan((p) => clampPan(p.x, p.y, nextZ));
                  return nextZ;
                })
              }
              title="Zoom Out"
            >
              <MagnifyingGlassMinus weight="duotone" className="w-3.5 h-3.5 hover:text-slate-200" />
            </button>
            <span>{Math.round(zoom * 100)}%</span>
            <button
              onClick={() =>
                setZoom((z) => {
                  const nextZ = Math.min(2.5, Number((z + 0.12).toFixed(2)));
                  setPan((p) => clampPan(p.x, p.y, nextZ));
                  return nextZ;
                })
              }
              title="Zoom In"
            >
              <MagnifyingGlassPlus weight="duotone" className="w-3.5 h-3.5 hover:text-slate-200" />
            </button>
            <button
              onClick={handleResetLayout}
              title="Reset nodes, spread & fit camera"
            >
              <CornersOut weight="duotone" className="w-3.5 h-3.5 hover:text-slate-200" />
            </button>
          </div>
        </div>
        {(() => {
          const pts = visibleNodes.map((n) => renderedPositions[n.id]).filter((p): p is Pos => Boolean(p));
          const minX = pts.length ? Math.min(...pts.map((p) => p.x)) - 40 : 0;
          const maxX = pts.length ? Math.max(...pts.map((p) => p.x)) + 40 : 1392;
          const minY = pts.length ? Math.min(...pts.map((p) => p.y)) - 40 : 0;
          const maxY = pts.length ? Math.max(...pts.map((p) => p.y)) + 40 : 780;
          const spanX = Math.max(400, maxX - minX);
          const spanY = Math.max(250, maxY - minY);
          const jumpToRadarPoint = (clientX: number, clientY: number, rect: DOMRect) => {
            const relX = Math.min(1, Math.max(0, (clientX - rect.left) / rect.width));
            const relY = Math.min(1, Math.max(0, (clientY - rect.top) / rect.height));
            const worldX = minX + relX * spanX;
            const worldY = minY + relY * spanY;
            // Solve viewBox center (696, 390) = 696 + pan.x + (worldX - 696) * zoom
            const targetPanX = (696 - worldX) * zoom;
            const targetPanY = (390 - worldY) * zoom;
            setPan(clampPan(targetPanX, targetPanY, zoom));
          };
          // Compute current visible viewport rectangle in world coordinates
          const vwLeft = 696 + (0 - 696 - pan.x) / zoom;
          const vwTop = 390 + (0 - 390 - pan.y) / zoom;
          const vwWidth = 1392 / zoom;
          const vwHeight = 780 / zoom;
          const rx = ((vwLeft - minX) / spanX) * 142 + 4;
          const ry = ((vwTop - minY) / spanY) * 22 + 3;
          const rw = Math.max(8, (vwWidth / spanX) * 142);
          const rh = Math.max(6, (vwHeight / spanY) * 22);
          return (
            <svg
              viewBox="0 0 150 28"
              className="w-full h-7 bg-[#090C11] border border-[#1C2333] rounded-sm cursor-crosshair"
              onPointerDown={(e) => {
                e.stopPropagation();
                radarDragRef.current = true;
                jumpToRadarPoint(e.clientX, e.clientY, e.currentTarget.getBoundingClientRect());
              }}
              onPointerMove={(e) => {
                if (!radarDragRef.current) return;
                e.stopPropagation();
                jumpToRadarPoint(e.clientX, e.clientY, e.currentTarget.getBoundingClientRect());
              }}
            >
              <title>Click or drag minimap to pan zoomed view</title>
              {visibleNodes.map((n) => {
                const pos = renderedPositions[n.id];
                if (!pos) return null;
                return (
                  <circle
                    key={n.id}
                    cx={((pos.x - minX) / spanX) * 142 + 4}
                    cy={((pos.y - minY) / spanY) * 22 + 3}
                    r={n.is_crown_jewel ? 2.5 : 1.8}
                    fill={stageAccent(n).stroke}
                  />
                );
              })}
              <rect
                x={Math.max(1, Math.min(148 - rw, rx))}
                y={Math.max(1, Math.min(26 - rh, ry))}
                width={Math.min(148, rw)}
                height={Math.min(26, rh)}
                fill="rgba(56, 189, 248, 0.14)"
                stroke="#38BDF8"
                strokeWidth={0.9}
                rx={1.5}
                pointerEvents="none"
              />
            </svg>
          );
        })()}
      </div>
    </div>
  );
};
