import type Graph from "graphology";
import { neighborhood, type Positions } from "./model";

/** Filtros del mapa. Se guardan en las vistas. */
export interface GraphFilters {
  /** Categorías de nodo ocultas (tipo o papel). */
  hiddenCategories: string[];
  /** Estados de relación ocultos. */
  hiddenStatuses: string[];
  /** Confianza mínima de las relaciones (0–1). */
  minConfidence: number;
  /** Mostrar solo la vecindad de un nodo. */
  focus: { node: string; depth: number } | null;
}

export const DEFAULT_FILTERS: GraphFilters = {
  hiddenCategories: [],
  hiddenStatuses: [],
  minConfidence: 0,
  focus: null,
};

export interface Visible {
  nodes: Set<string>;
  edges: Set<string>;
}

/**
 * Lo que se ve con los filtros. Un nodo que tenía relaciones y se queda sin ninguna visible
 * se oculta (no aporta nada suelto); los nodos sin relaciones (entradas aún sin investigar)
 * se ven siempre que pase el filtro de categoría.
 */
export function visibleElements(graph: Graph, filters: GraphFilters): Visible {
  const inFocus =
    filters.focus && graph.hasNode(filters.focus.node)
      ? neighborhood(graph, filters.focus.node, filters.focus.depth)
      : null;
  const hiddenCategories = new Set(filters.hiddenCategories);
  const hiddenStatuses = new Set(filters.hiddenStatuses);

  const candidates = new Set<string>();
  graph.forEachNode((node, attrs) => {
    if (hiddenCategories.has(attrs.category as string)) return;
    if (inFocus && !inFocus.has(node)) return;
    candidates.add(node);
  });

  const edges = new Set<string>();
  const connected = new Set<string>();
  graph.forEachEdge((edge, attrs, source, target) => {
    if (!candidates.has(source) || !candidates.has(target)) return;
    if (hiddenStatuses.has(attrs.status as string)) return;
    if (((attrs.confidence as number | null) ?? 0) < filters.minConfidence) return;
    edges.add(edge);
    connected.add(source);
    connected.add(target);
  });

  const nodes = new Set<string>();
  for (const node of candidates) {
    if (connected.has(node) || graph.degree(node) === 0 || node === filters.focus?.node) {
      nodes.add(node);
    }
  }
  return { nodes, edges };
}

/** Estado completo de una vista guardada. */
export interface SavedViewState {
  version: 1;
  filters: GraphFilters;
  positions: Positions;
  camera: { x: number; y: number; ratio: number; angle: number } | null;
}

/** Lee el estado de una vista; tolera vistas de versiones anteriores o incompletas. */
export function parseViewState(json: string): SavedViewState | null {
  try {
    const value = JSON.parse(json) as Partial<SavedViewState>;
    if (typeof value !== "object" || value === null) return null;
    const filters = { ...DEFAULT_FILTERS, ...(value.filters ?? {}) };
    return {
      version: 1,
      filters: {
        hiddenCategories: Array.isArray(filters.hiddenCategories)
          ? filters.hiddenCategories.map(String)
          : [],
        hiddenStatuses: Array.isArray(filters.hiddenStatuses)
          ? filters.hiddenStatuses.map(String)
          : [],
        minConfidence: Math.min(1, Math.max(0, Number(filters.minConfidence) || 0)),
        focus:
          filters.focus && typeof filters.focus.node === "string"
            ? { node: filters.focus.node, depth: Math.max(1, Number(filters.focus.depth) || 1) }
            : null,
      },
      positions: value.positions && typeof value.positions === "object" ? value.positions : {},
      camera: value.camera ?? null,
    };
  } catch {
    return null;
  }
}
