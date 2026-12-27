import { ForensicGraph, GraphEdge, GraphNode } from "../types";

export type LayoutMode = "dag" | "force";
export type BoundaryDomain = "ingress" | "workload" | "privilege" | "persistence" | "exfil";

export interface Pos {
  x: number;
  y: number;
}

export interface CameraView {
  zoom: number;
  pan: Pos;
}

export interface TrimmedBezier {
  sx: number;
  sy: number;
  c1x: number;
  c1y: number;
  c2x: number;
  c2y: number;
  ex: number;
  ey: number;
  midX: number;
  midY: number;
}

const STAGE_RANK: Record<string, number> = {
  "Initial Access": 1,
  "Post-Exploit": 2,
  "Privilege Escalation": 3,
  "Lateral Movement": 4,
  "Exfiltration": 5,
  "Persistence": 6,
  "Covering Tracks": 7,
  "Routine Noise": 99,
};

export function getNodeBoundaryDomain(node: GraphNode): BoundaryDomain {
  if (node.stage === "Initial Access") return "ingress";
  if (node.stage === "Exfiltration") return "exfil";
  if (node.stage === "Persistence" || node.stage === "Covering Tracks") return "persistence";
  if (node.stage === "Privilege Escalation" || node.stage === "Lateral Movement") return "privilege";
  return "workload";
}

export function resolveCollisions(
  positions: Record<string, Pos>,
  ids: string[],
  minXDist = 220,
  minYDist = 138,
  maxWorldX = 3200,
  maxWorldY = 980
): void {
  for (let iter = 0; iter < 50; iter++) {
    let moved = false;
    for (let i = 0; i < ids.length; i++) {
      for (let j = i + 1; j < ids.length; j++) {
        const a = positions[ids[i]];
        const b = positions[ids[j]];
        if (!a || !b) continue;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const overlapX = minXDist - Math.abs(dx);
        const overlapY = minYDist - Math.abs(dy);
        if (overlapX > 0 && overlapY > 0) {
          moved = true;
          if (overlapY <= overlapX || Math.abs(dx) < 35) {
            const signY = dy >= 0 ? 1 : -1;
            a.y -= signY * (overlapY * 0.52);
            b.y += signY * (overlapY * 0.52);
          } else {
            const signX = dx >= 0 ? 1 : -1;
            a.x -= signX * (overlapX * 0.52);
            b.x += signX * (overlapX * 0.52);
          }
          a.x = Math.min(maxWorldX, Math.max(80, a.x));
          b.x = Math.min(maxWorldX, Math.max(80, b.x));
          a.y = Math.min(maxWorldY, Math.max(90, a.y));
          b.y = Math.min(maxWorldY, Math.max(90, b.y));
        }
      }
    }
    if (!moved) break;
  }
}

export function computeNodePositions(
  graph: ForensicGraph,
  mode: LayoutMode,
  showNoise: boolean
): Record<string, Pos> {
  const visible = graph.nodes.filter((n) => (showNoise ? true : !n.is_noise));
  const signalNodes = visible.filter((n) => !n.is_noise);
  const noiseNodes = visible.filter((n) => n.is_noise);
  const positions: Record<string, Pos> = {};

  const timelineOrder = new Map(graph.timeline.map((t, i) => [t.node_id, i]));
  const orderedSignal = [...signalNodes].sort((a, b) => {
    const ta = timelineOrder.get(a.id);
    const tb = timelineOrder.get(b.id);
    if (ta !== undefined && tb !== undefined) return ta - tb;
    return (STAGE_RANK[a.stage] ?? 50) - (STAGE_RANK[b.stage] ?? 50);
  });

  if (mode === "dag" && orderedSignal.length > 0) {
    const nodeById = new Map(orderedSignal.map((n) => [n.id, n]));
    const attackEdges = graph.edges.filter(
      (e) => e.is_attack_path && nodeById.has(e.source) && nodeById.has(e.target) && e.source !== e.target
    );
    const parentsOf = new Map<string, string[]>();
    orderedSignal.forEach((n) => parentsOf.set(n.id, []));
    attackEdges.forEach((e) => parentsOf.get(e.target)?.push(e.source));

    const depth: Record<string, number> = {};
    orderedSignal.forEach((n) => {
      if ((parentsOf.get(n.id)?.length || 0) === 0) {
        depth[n.id] = n.stage === "Initial Access" && n.node_type === "ExternalIP" ? 0 : 1;
      } else {
        depth[n.id] = 1;
      }
    });

    const maxRelax = orderedSignal.length + 2;
    for (let pass = 0; pass < maxRelax; pass++) {
      let changed = false;
      for (const e of attackEdges) {
        const nextD = Math.min(maxRelax, (depth[e.source] ?? 0) + 1);
        if (nextD > (depth[e.target] ?? 0)) {
          depth[e.target] = nextD;
          changed = true;
        }
      }
      if (!changed) break;
    }

    // Separate post-root persistence & exfiltration sequentially right of root so edges never loop backwards
    const crownOrPrivDepths = orderedSignal
      .filter((n) => n.is_crown_jewel || n.stage === "Privilege Escalation")
      .map((n) => depth[n.id] ?? 0);
    const rootDepth = crownOrPrivDepths.length > 0 ? Math.max(...crownOrPrivDepths) : 0;

    let maxExfilProcDepth = rootDepth + 1;
    orderedSignal.forEach((n) => {
      if (n.stage === "Persistence" || n.stage === "Covering Tracks") {
        depth[n.id] = Math.max(depth[n.id] ?? 0, rootDepth + 1);
      } else if (n.stage === "Exfiltration" && n.node_type !== "ExternalIP") {
        const baseEx = Math.max(depth[n.id] ?? 0, rootDepth + 1);
        const low = n.label.toLowerCase();
        if (low.includes("curl") || low.includes("wget") || low.includes("scp")) {
          depth[n.id] = baseEx + 2;
        } else if (low.includes("split") || low.includes("base64")) {
          depth[n.id] = baseEx + 1;
        } else {
          depth[n.id] = baseEx;
        }
        maxExfilProcDepth = Math.max(maxExfilProcDepth, depth[n.id]);
      }
    });
    // Place external Exfiltration sink strictly one step past the last exfil transfer command
    orderedSignal.forEach((n) => {
      if (n.stage === "Exfiltration" && n.node_type === "ExternalIP") {
        depth[n.id] = Math.max(maxExfilProcDepth + 1, depth[n.id] ?? 0);
      }
    });

    const uniqueDepths = Array.from(new Set(orderedSignal.map((n) => depth[n.id] ?? 0))).sort((a, b) => a - b);
    const layerMap = new Map(uniqueDepths.map((d, idx) => [d, idx]));

    const byLayer: GraphNode[][] = Array.from({ length: uniqueDepths.length }, () => []);
    orderedSignal.forEach((n) => {
      const l = layerMap.get(depth[n.id] ?? 0) ?? 0;
      byLayer[l].push(n);
    });

    const crownLayer = Math.max(
      0,
      ...orderedSignal.filter((n) => n.is_crown_jewel).map((n) => layerMap.get(depth[n.id] ?? 0) ?? 0)
    );

    const isArtifact = graph.collection_mode === "static-artifact-analysis";
    const layerGap = isArtifact ? 270 : (uniqueDepths.length <= 5 ? 240 : 210);
    const totalSpan = Math.max(1, uniqueDepths.length - 1) * layerGap;
    const startX = Math.max(110, 696 - totalSpan / 2);

    byLayer.forEach((layerNodes, layerIdx) => {
      const baseX = uniqueDepths.length === 1 ? 696 : startX + layerIdx * layerGap;
      layerNodes.sort((a, b) => {
        const aDom = getNodeBoundaryDomain(a);
        const bDom = getNodeBoundaryDomain(b);
        if (layerIdx > crownLayer && crownLayer > 0) {
          const trackRank = (dom: BoundaryDomain) => (dom === "persistence" ? 0 : dom === "exfil" ? 2 : 1);
          const tr = trackRank(aDom) - trackRank(bDom);
          if (tr !== 0) return tr;
        }
        const aParents = (parentsOf.get(a.id) || []).map((pid) => positions[pid]?.y).filter((v): v is number => v !== undefined);
        const bParents = (parentsOf.get(b.id) || []).map((pid) => positions[pid]?.y).filter((v): v is number => v !== undefined);
        const aBar = aParents.length ? aParents.reduce((s, v) => s + v, 0) / aParents.length : 350;
        const bBar = bParents.length ? bParents.reduce((s, v) => s + v, 0) / bParents.length : 350;
        if (Math.abs(aBar - bBar) > 4) return aBar - bBar;
        return (STAGE_RANK[a.stage] ?? 50) - (STAGE_RANK[b.stage] ?? 50);
      });

      const count = layerNodes.length;
      if (isArtifact && count > 4) {
        // Split crowded artifact columns (e.g. 7+ grouped domains) into 2 clean sub-columns
        const half = Math.ceil(count / 2);
        layerNodes.forEach((n, idx) => {
          const subCol = idx < half ? 0 : 1;
          const rowIdx = idx < half ? idx : idx - half;
          const rowTotal = idx < half ? half : count - half;
          const x = baseX + subCol * 225;
          const spanY = Math.max(200, (rowTotal - 1) * 165);
          const y = 360 - spanY / 2 + rowIdx * (spanY / Math.max(1, rowTotal - 1));
          positions[n.id] = { x, y };
        });
      } else {
        layerNodes.forEach((n, idx) => {
          let y = 355;
          const dom = getNodeBoundaryDomain(n);
          if (!isArtifact && layerIdx > crownLayer && crownLayer > 0 && (dom === "persistence" || dom === "exfil")) {
            const sameDom = layerNodes.filter((m) => getNodeBoundaryDomain(m) === dom);
            const localIdx = sameDom.indexOf(n);
            const localCount = sameDom.length;
            if (dom === "persistence") {
              y = localCount === 1 ? 225 : 175 + (localIdx * 130) / Math.max(localCount - 1, 1);
            } else {
              y = localCount === 1 ? 475 : 430 + (localIdx * 135) / Math.max(localCount - 1, 1);
            }
          } else if (count > 1) {
            const spanY = isArtifact ? Math.max(240, (count - 1) * 155) : 300;
            y = 355 - spanY / 2 + (idx * spanY) / Math.max(count - 1, 1);
          }
          positions[n.id] = { x: baseX, y };
        });
      }
    });

    resolveCollisions(positions, orderedSignal.map((s) => s.id), isArtifact ? 195 : 175, isArtifact ? 140 : 130, 3400, 1020);
  } else {
    const n = orderedSignal.length;
    orderedSignal.forEach((node, i) => {
      const frac = n <= 1 ? 0.5 : i / (n - 1);
      positions[node.id] = {
        x: 150 + frac * 1100,
        y: 360 + (i % 2 === 0 ? -95 : 95),
      };
    });

    const attackEdges: GraphEdge[] = graph.edges.filter(
      (e) => e.is_attack_path && positions[e.source] && positions[e.target]
    );
    for (let iter = 0; iter < 70; iter++) {
      const forces: Record<string, Pos> = {};
      orderedSignal.forEach((node) => {
        forces[node.id] = { x: 0, y: 0 };
      });
      for (let i = 0; i < n; i++) {
        for (let j = i + 1; j < n; j++) {
          const idA = orderedSignal[i].id;
          const idB = orderedSignal[j].id;
          const dx = positions[idB].x - positions[idA].x;
          const dy = positions[idB].y - positions[idA].y;
          const dist = Math.hypot(dx, dy) || 1;
          if (dist < 260) {
            const push = ((260 - dist) / dist) * 14;
            forces[idA].x -= dx * push * 0.04;
            forces[idA].y -= dy * push * 0.04;
            forces[idB].x += dx * push * 0.04;
            forces[idB].y += dy * push * 0.04;
          }
        }
      }
      attackEdges.forEach((edge) => {
        const a = positions[edge.source];
        const b = positions[edge.target];
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.hypot(dx, dy) || 1;
        const pull = (dist - 230) * 0.05;
        forces[edge.source].x += (dx / dist) * pull;
        forces[edge.source].y += (dy / dist) * pull;
        forces[edge.target].x -= (dx / dist) * pull;
        forces[edge.target].y -= (dy / dist) * pull;
      });
      orderedSignal.forEach((node) => {
        positions[node.id].x = Math.min(1320, Math.max(95, positions[node.id].x + forces[node.id].x));
        positions[node.id].y = Math.min(565, Math.max(165, positions[node.id].y + forces[node.id].y));
      });
    }
    resolveCollisions(positions, orderedSignal.map((s) => s.id), 195, 150, 1450);
  }

  noiseNodes.forEach((n, idx) => {
    positions[n.id] = { x: 240 + idx * 240, y: 615 };
  });

  return positions;
}

export function computeFitCamera(positions: Record<string, Pos>, visibleIds: string[]): CameraView {
  const pts = visibleIds.map((id) => positions[id]).filter((p): p is Pos => Boolean(p));
  if (pts.length === 0) return { zoom: 1, pan: { x: 0, y: 0 } };
  const minX = Math.min(...pts.map((p) => p.x)) - 95;
  const maxX = Math.max(...pts.map((p) => p.x)) + 95;
  const minY = Math.min(...pts.map((p) => p.y)) - 85;
  const maxY = Math.max(...pts.map((p) => p.y)) + 100;
  const spanX = Math.max(300, maxX - minX);
  const spanY = Math.max(240, maxY - minY);
  const availW = 1280;
  const availH = 510;
  const zoom = Math.min(1.05, Math.max(0.45, Number(Math.min(availW / spanX, availH / spanY).toFixed(2))));
  const cx = (minX + maxX) / 2;
  const cy = (minY + maxY) / 2;
  return {
    zoom,
    pan: {
      x: (696 - cx) * zoom,
      y: (360 - cy) * zoom,
    },
  };
}

function getNodeRimRadius(node: GraphNode | undefined, angleRad: number, gap: number): number {
  if (!node) return 32 + gap;
  if (node.node_type === "PersistenceUnit") {
    const denom = Math.abs(Math.cos(angleRad)) + Math.abs(Math.sin(angleRad)) || 1;
    return 34 / denom + gap;
  }
  if (node.node_type === "ExternalIP") {
    return 32 + gap;
  }
  const base = node.is_crown_jewel ? 45 : node.is_choke_point ? 42 : 31;
  return base + gap;
}

export function trimBezierToNodeRims(
  p1: Pos,
  p2: Pos,
  srcNode: GraphNode | undefined,
  dstNode: GraphNode | undefined
): TrimmedBezier {
  const rawDx = p2.x - p1.x;
  const rawDy = p2.y - p1.y;
  const spanX = Math.abs(rawDx);
  const sameTrackArc = spanX > 520 && Math.abs(rawDy) < 42 ? (p1.y <= 360 ? -55 : 55) : 0;

  // Smooth horizontal-first Bezier handles with natural slope so arrowheads never point sideways
  const handleDx = rawDx >= 0 ? Math.max(48, spanX * 0.44) : -Math.max(55, spanX * 0.44);
  const rawC1x = p1.x + handleDx;
  const rawC1y = p1.y + rawDy * 0.12 + sameTrackArc;
  const rawC2x = p2.x - handleDx;
  const rawC2y = p2.y - rawDy * 0.12 + sameTrackArc;

  const outDx = rawC1x - p1.x || rawDx || 1;
  const outDy = rawC1y - p1.y || rawDy;
  const outLen = Math.hypot(outDx, outDy) || 1;
  const rStart = getNodeRimRadius(srcNode, Math.atan2(outDy, outDx), 4);
  const sx = p1.x + (outDx / outLen) * rStart;
  const sy = p1.y + (outDy / outLen) * rStart;

  const inDx = p2.x - rawC2x || rawDx || 1;
  const inDy = p2.y - rawC2y || rawDy;
  const inLen = Math.hypot(inDx, inDy) || 1;
  const rEnd = getNodeRimRadius(dstNode, Math.atan2(inDy, inDx), 6);
  const ex = p2.x - (inDx / inLen) * rEnd;
  const ey = p2.y - (inDy / inLen) * rEnd;

  const tDx = (ex - sx) * 0.44;
  const c1x = rawDx >= 0 ? sx + Math.max(24, tDx) : sx + tDx;
  const c1y = sy + (ey - sy) * 0.08 + sameTrackArc * 0.85;
  const c2x = rawDx >= 0 ? ex - Math.max(24, tDx) : ex - tDx;
  const c2y = ey - (ey - sy) * 0.08 + sameTrackArc * 0.85;
  const midX = 0.125 * sx + 0.375 * c1x + 0.375 * c2x + 0.125 * ex;
  const midY = 0.125 * sy + 0.375 * c1y + 0.375 * c2y + 0.125 * ey;

  return { sx, sy, c1x, c1y, c2x, c2y, ex, ey, midX, midY };
}

export function isExfilTargetNode(node: GraphNode): boolean {
  return node.node_type === "ExternalIP" && node.stage === "Exfiltration";
}

export function isInternalTargetNode(node: GraphNode): boolean {
  return (
    node.node_type === "ExternalIP" &&
    node.stage !== "Exfiltration" &&
    (node.stage === "Lateral Movement" ||
      /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(node.label))
  );
}

export function stageAccent(node: GraphNode): { stroke: string; fill: string; text: string } {
  if (node.is_noise) return { stroke: "#475569", fill: "#111622", text: "#94A3B8" };
  const tier = typeof node.metadata?.risk_tier === "string" ? node.metadata.risk_tier : "";
  if (tier === "low" || tier === "noise") {
    return { stroke: "#64748B", fill: "#111827", text: "#CBD5E1" };
  }
  if (tier === "medium") {
    return { stroke: "#F59E0B", fill: "#1F170B", text: "#FDE68A" };
  }
  if (tier === "high") {
    return { stroke: "#F43F5E", fill: "#26101B", text: "#FDA4AF" };
  }
  if (tier === "info") {
    return { stroke: "#38BDF8", fill: "#101926", text: "#BAE6FD" };
  }
  if (node.stage === "Exfiltration") {
    return { stroke: "#F43F5E", fill: "#26101B", text: "#FDA4AF" };
  }
  if (isInternalTargetNode(node)) {
    return { stroke: "#818CF8", fill: "#13172B", text: "#C7D2FE" };
  }
  if (node.is_crown_jewel || node.node_type === "ExternalIP") {
    return { stroke: "#E5484D", fill: "#231016", text: "#FECACA" };
  }
  if (node.is_choke_point || node.stage === "Privilege Escalation" || node.node_type === "WebEndpoint") {
    return { stroke: "#F76808", fill: "#1E1510", text: "#FED7AA" };
  }
  if (node.node_type === "PersistenceUnit") {
    return { stroke: "#A855F7", fill: "#191226", text: "#E9D5FF" };
  }
  return { stroke: "#38BDF8", fill: "#101926", text: "#BAE6FD" };
}
