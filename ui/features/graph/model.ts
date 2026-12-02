import Graph from "graphology";
import forceAtlas2 from "graphology-layout-forceatlas2";
import type { GraphData, GraphNode } from "../../lib/types";

/**
 * Colores por tipo de entidad (o por papel: subdominio, registrador, autoridad certificadora), apagados para el fondo
 * oscuro. Un tipo sin color propio usa `DEFAULT_NODE`: añadir tipos no obliga a tocar el grafo.
 */
export const KIND_COLORS: Record<string, string> = {
  domain: "#c9c6c1",
  subdomain: "#8f9a86",
  ip: "#7c8fa6",
  organization: "#b08a4e",
  registrar: "#c47a52",
  netblock: "#5f7f8a",
  asn: "#8a7aa6",
  certificate: "#6f9a8f",
  certificate_authority: "#a6875f",
  email: "#9a7f9a",
  breach: "#a65f5f",
  document: "#7f8f6a",
  malware: "#c0444b",
};
export const DEFAULT_NODE = "#8e8c88";

/** Categoría visual del nodo: su papel si lo tiene, si no su tipo. */
export function nodeCategory(node: Pick<GraphNode, "kind" | "role">): string {
  return node.role ?? node.kind;
}

export function nodeColor(category: string): string {
  return KIND_COLORS[category] ?? DEFAULT_NODE;
}
export const EDGE_OBSERVED = "#3a3b40";
export const EDGE_CORROBORATED = "#8e8c88";
export const EDGE_INFERRED = "#7f74a8";
export const EDGE_DISPUTED = "#a6875f";

/** Estados de relación que se pueden filtrar en el mapa. */
export const EDGE_STATUSES = [
  "observed",
  "corroborated",
  "analyst_verified",
  "inferred",
  "disputed",
] as const;

/** Posición inicial determinista a partir del id (misma vista entre recargas). */
function seed(id: string): [number, number] {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) {
    h ^= id.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const angle = ((h >>> 0) % 3600) / 10;
  const radius = (((h >>> 12) % 1000) / 1000) * 100 + 1;
  return [Math.cos(angle) * radius, Math.sin(angle) * radius];
}

export type Positions = Record<string, [number, number]>;

function edgeColor(status: string): string {
  if (status === "disputed") return EDGE_DISPUTED;
  if (status === "inferred") return EDGE_INFERRED;
  if (status === "corroborated" || status === "analyst_verified") return EDGE_CORROBORATED;
  return EDGE_OBSERVED;
}

/**
 * Construye el grafo. Con `previous`, los nodos que ya tenían posición la conservan y solo se
 * colocan los nuevos (junto a un vecino ya colocado): expandir un nodo no reordena el mapa.
 */
export function buildGraph(
  data: GraphData,
  previous: Positions = {},
  options: { layout?: boolean } = {},
): Graph {
  // Multigrafo: entre dos entidades puede haber varias relaciones de tipos distintos.
  const graph = new Graph({ multi: true, type: "directed" });
  for (const node of data.nodes) {
    const known = previous[node.id];
    const [x, y] = known ?? seed(node.id);
    const category = nodeCategory(node);
    graph.addNode(node.id, {
      label: node.label,
      kind: node.kind,
      category,
      key: node.key,
      sources: node.sources,
      confidence: node.confidence,
      firstSeen: node.firstSeen,
      lastSeen: node.lastSeen,
      x,
      y,
      fixed: known !== undefined,
      baseColor: nodeColor(category),
      color: nodeColor(category),
      size: 4,
    });
  }
  for (const edge of data.edges) {
    if (!graph.hasNode(edge.source) || !graph.hasNode(edge.target)) continue;
    const corroborated = edge.status === "corroborated" || edge.status === "analyst_verified";
    graph.addEdgeWithKey(edge.id, edge.source, edge.target, {
      kind: edge.kind,
      status: edge.status,
      sources: edge.sources,
      confidence: edge.confidence,
      ruleId: edge.ruleId,
      firstSeen: edge.firstSeen,
      lastSeen: edge.lastSeen,
      baseColor: edgeColor(edge.status),
      color: edgeColor(edge.status),
      baseSize: corroborated ? 1.6 : 0.8,
      size: corroborated ? 1.6 : 0.8,
    });
  }
  // Tamaño según grado: los nodos con más relaciones destacan.
  graph.forEachNode((node) => {
    graph.setNodeAttribute(node, "size", 3 + Math.min(14, Math.sqrt(graph.degree(node)) * 2));
  });

  const fresh = graph.filterNodes((_, attrs) => !attrs.fixed);
  // Los nodos nuevos empiezan junto a un vecino ya colocado.
  for (const node of fresh) {
    const anchor = graph.neighbors(node).find((n) => graph.getNodeAttribute(n, "fixed"));
    if (anchor) {
      const [dx, dy] = seed(node);
      graph.setNodeAttribute(node, "x", graph.getNodeAttribute(anchor, "x") + dx / 20);
      graph.setNodeAttribute(node, "y", graph.getNodeAttribute(anchor, "y") + dy / 20);
    }
  }
  if (options.layout ?? true) {
    applyLayout(graph);
  }
  return graph;
}

/** ¿Hay nodos sin colocar? (los conocidos llegan con `fixed`). */
export function needsLayout(graph: Graph): boolean {
  return graph.order > 1 && graph.someNode((_, attrs) => !attrs.fixed);
}

/**
 * ForceAtlas2 sobre los nodos nuevos (los que ya tenían posición quedan fijos). Bloquea: con
 * grafos grandes la interfaz lo ejecuta en un worker (`layout.worker.ts`).
 */
export function applyLayout(graph: Graph): void {
  if (needsLayout(graph)) {
    const fresh = graph.filterNodes((_, attrs) => !attrs.fixed).length;
    const incremental = fresh < graph.order;
    forceAtlas2.assign(graph, {
      iterations: incremental ? 100 : graph.order > 2000 ? 80 : 200,
      settings: { ...forceAtlas2.inferSettings(graph), barnesHutOptimize: graph.order > 500 },
    });
  }
  graph.forEachNode((node) => graph.setNodeAttribute(node, "fixed", false));
}

/** Nodos a partir de los cuales la disposición se calcula en un worker. */
export const WORKER_LAYOUT_MIN_NODES = 300;

export function positionsOf(graph: Graph): Positions {
  const positions: Positions = {};
  graph.forEachNode((node, attrs) => {
    positions[node] = [attrs.x as number, attrs.y as number];
  });
  return positions;
}

/** Nodos a `depth` saltos o menos de `start`, sin tener en cuenta la dirección. */
export function neighborhood(graph: Graph, start: string, depth: number): Set<string> {
  const seen = new Set<string>([start]);
  let frontier = [start];
  for (let level = 0; level < depth && frontier.length > 0; level++) {
    const next: string[] = [];
    for (const node of frontier) {
      for (const neighbor of graph.neighbors(node)) {
        if (!seen.has(neighbor)) {
          seen.add(neighbor);
          next.push(neighbor);
        }
      }
    }
    frontier = next;
  }
  return seen;
}

/**
 * Camino más corto (en saltos, sin tener en cuenta la dirección) entre dos nodos, solo por
 * los nodos que `allowed` acepta. Devuelve los nodos y las aristas, o `null` si no hay camino.
 */
export function shortestPath(
  graph: Graph,
  from: string,
  to: string,
  allowed: (node: string) => boolean = () => true,
): { nodes: string[]; edges: string[] } | null {
  if (!graph.hasNode(from) || !graph.hasNode(to)) return null;
  const previous = new Map<string, string | null>([[from, null]]);
  const queue = [from];
  while (queue.length > 0) {
    const node = queue.shift() as string;
    if (node === to) break;
    for (const neighbor of graph.neighbors(node)) {
      if (previous.has(neighbor) || !allowed(neighbor)) continue;
      previous.set(neighbor, node);
      queue.push(neighbor);
    }
  }
  if (!previous.has(to)) return null;
  const nodes: string[] = [];
  for (let node: string | null = to; node !== null; node = previous.get(node) ?? null) {
    nodes.unshift(node);
  }
  const edges: string[] = [];
  for (let i = 1; i < nodes.length; i++) {
    const a = nodes[i - 1] as string;
    const b = nodes[i] as string;
    const edge = graph.edges(a, b)[0] ?? graph.edges(b, a)[0];
    if (edge) edges.push(edge);
  }
  return { nodes, edges };
}

// ── Exportación ─────────────────────────────────────────────────────────────────────────

interface Visible {
  nodes: Set<string>;
  edges: Set<string>;
}

/** Nodos y aristas visibles con su procedencia, en JSON. */
export function toJson(graph: Graph, visible: Visible, meta: Record<string, string>): string {
  const nodes = [...visible.nodes].map((id) => {
    const a = graph.getNodeAttributes(id);
    return {
      id,
      key: a.key,
      kind: a.kind,
      category: a.category,
      label: a.label,
      confidence: a.confidence,
      sources: a.sources,
      firstSeen: a.firstSeen,
      lastSeen: a.lastSeen,
      position: { x: a.x, y: a.y },
    };
  });
  const edges = [...visible.edges].map((id) => {
    const a = graph.getEdgeAttributes(id);
    return {
      id,
      source: graph.source(id),
      target: graph.target(id),
      kind: a.kind,
      status: a.status,
      confidence: a.confidence,
      ruleId: a.ruleId ?? null,
      sources: a.sources,
      firstSeen: a.firstSeen,
      lastSeen: a.lastSeen,
    };
  });
  return JSON.stringify({ format: "gh0st-graph", version: 1, ...meta, nodes, edges }, null, 2);
}

function xml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/** GraphML (Gephi, yEd, Cytoscape…) con los atributos de nodos y aristas. */
export function toGraphMl(graph: Graph, visible: Visible): string {
  const nodeKeys = [
    ["label", "string"],
    ["kind", "string"],
    ["key", "string"],
    ["confidence", "double"],
    ["sources", "string"],
    ["firstSeen", "string"],
    ["lastSeen", "string"],
    ["x", "double"],
    ["y", "double"],
  ] as const;
  const edgeKeys = [
    ["kind", "string"],
    ["status", "string"],
    ["confidence", "double"],
    ["ruleId", "string"],
    ["sources", "string"],
    ["firstSeen", "string"],
    ["lastSeen", "string"],
  ] as const;
  const value = (v: unknown) => (Array.isArray(v) ? v.join(", ") : v);
  const lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
    ...nodeKeys.map(
      ([k, t]) => `  <key id="n_${k}" for="node" attr.name="${k}" attr.type="${t}"/>`,
    ),
    ...edgeKeys.map(
      ([k, t]) => `  <key id="e_${k}" for="edge" attr.name="${k}" attr.type="${t}"/>`,
    ),
    '  <graph id="G" edgedefault="directed">',
  ];
  for (const id of visible.nodes) {
    const a = graph.getNodeAttributes(id);
    lines.push(`    <node id="${xml(id)}">`);
    for (const [k] of nodeKeys) {
      const v = value(a[k]);
      if (v !== null && v !== undefined) lines.push(`      <data key="n_${k}">${xml(v)}</data>`);
    }
    lines.push("    </node>");
  }
  for (const id of visible.edges) {
    const a = graph.getEdgeAttributes(id);
    lines.push(
      `    <edge id="${xml(id)}" source="${xml(graph.source(id))}" target="${xml(graph.target(id))}">`,
    );
    for (const [k] of edgeKeys) {
      const v = value(a[k]);
      if (v !== null && v !== undefined) lines.push(`      <data key="e_${k}">${xml(v)}</data>`);
    }
    lines.push("    </edge>");
  }
  lines.push("  </graph>", "</graphml>");
  return lines.join("\n");
}
