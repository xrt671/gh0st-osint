/// <reference lib="webworker" />
// Disposición ForceAtlas2 fuera del hilo de la interfaz: recibe la estructura del grafo (con
// las posiciones conocidas marcadas como fijas) y devuelve las posiciones finales.
import Graph from "graphology";
import type { SerializedGraph } from "graphology-types";
import { applyLayout, type Positions, positionsOf } from "./model";

self.onmessage = (event: MessageEvent<{ id: number; graph: SerializedGraph }>) => {
  const graph = Graph.from(event.data.graph);
  applyLayout(graph);
  const positions: Positions = positionsOf(graph);
  self.postMessage({ id: event.data.id, positions });
};
