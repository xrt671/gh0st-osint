import { themeColor } from "../../app/theme";
import { entityToken } from "../../lib/categories";

/**
 * Colores del grafo. El lienzo (WebGL) necesita valores concretos, así que se leen de los
 * tokens del tema aplicado (`ui/styles/index.css`) y se vuelven a leer al cambiar de tema. La
 * leyenda usa los mismos tokens como variables CSS: nunca hay dos fuentes de color.
 */

/** Token de cada estado de relación: el mismo color que su insignia (StatusBadge). */
const EDGE_TOKENS: Record<string, string> = {
  observed: "--graph-edge",
  corroborated: "--success",
  analyst_verified: "--info",
  inferred: "--inferred",
  disputed: "--warning",
  refuted: "--danger",
};

export function edgeToken(status: string): string {
  return EDGE_TOKENS[status] ?? "--graph-edge";
}

/** Valor CSS para pintar en el DOM (leyendas) el color de una categoría o estado. */
export const cssVar = (token: string) => `var(${token})`;

export interface GraphPalette {
  node: (category: string) => string;
  edge: (status: string) => string;
  selected: string;
  path: string;
  dimNode: string;
  dimEdge: string;
  background: string;
  label: string;
  labelBackground: string;
}

/** Sin tema aplicado (pruebas): un gris neutro, suficiente para construir el grafo. */
const FALLBACK = "#8a919c";

export function readGraphPalette(): GraphPalette {
  const cache = new Map<string, string>();
  const read = (token: string) => {
    let value = cache.get(token);
    if (value === undefined) {
      value = themeColor(token, FALLBACK);
      cache.set(token, value);
    }
    return value;
  };
  return {
    node: (category) => read(entityToken(category)),
    edge: (status) => read(edgeToken(status)),
    selected: read("--accent-ink"),
    path: read("--graph-path"),
    dimNode: read("--graph-dim-node"),
    dimEdge: read("--graph-dim-edge"),
    background: read("--graph-bg"),
    label: read("--graph-label"),
    labelBackground: read("--graph-label-bg"),
  };
}
