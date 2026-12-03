import type Graph from "graphology";
import {
  forwardRef,
  type MutableRefObject,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from "react";
import type Sigma from "sigma";
import { useResolvedTheme } from "../../app/useResolvedTheme";
import { useI18n } from "../../i18n";
import type { GraphData } from "../../lib/types";
import type { GraphFilters, Visible } from "./filters";
import { visibleElements } from "./filters";
import {
  applyLayout,
  buildGraph,
  needsLayout,
  type Positions,
  positionsOf,
  WORKER_LAYOUT_MIN_NODES,
} from "./model";
import { type GraphPalette, readGraphPalette } from "./palette";

export interface CameraSnapshot {
  x: number;
  y: number;
  ratio: number;
  angle: number;
}

/** Operaciones del mapa que necesita el panel (exportar, centrar, guardar la vista). */
export interface GraphHandle {
  /** PNG del mapa tal como se ve, en base64 (sin el prefijo `data:`). */
  exportPng(): Promise<string | null>;
  focusNode(node: string): void;
  camera(): CameraSnapshot | null;
  setCamera(camera: CameraSnapshot): void;
  positions(): Positions;
}

interface Props {
  data: GraphData;
  /** Cambia para recolocar todo el mapa desde cero. */
  layoutVersion: number;
  /** Cambia para reconstruir con `positions` (p. ej. al cargar una vista guardada). */
  revision: number;
  /** Posiciones conocidas: se conservan al recargar el grafo (p. ej. tras expandir un nodo). */
  positions: MutableRefObject<Positions>;
  /** Cámara que se aplica al crear el renderizador (vista guardada). */
  pendingCamera: MutableRefObject<CameraSnapshot | null>;
  filters: GraphFilters;
  selected: string | null;
  selectedEdge: string | null;
  path: { nodes: string[]; edges: string[] } | null;
  onSelect: (node: string | null) => void;
  onSelectEdge: (edge: string | null) => void;
  /** Se llama con el grafo construido y lo que se ve con los filtros. */
  onVisible?: (graph: Graph, visible: Visible) => void;
  /** No hay WebGL (o falló el renderizador). */
  onUnavailable?: () => void;
}

export const GraphView = forwardRef<GraphHandle, Props>(function GraphView(
  {
    data,
    layoutVersion,
    revision,
    positions,
    pendingCamera,
    filters,
    selected,
    selectedEdge,
    path,
    onSelect,
    onSelectEdge,
    onVisible,
    onUnavailable,
  },
  ref,
) {
  const { t } = useI18n();
  const container = useRef<HTMLDivElement>(null);
  const [renderer, setRenderer] = useState<Sigma | null>(null);
  const [hovered, setHovered] = useState<string | null>(null);
  const callbacks = useRef({ onSelect, onSelectEdge, onUnavailable });
  callbacks.current = { onSelect, onSelectEdge, onUnavailable };
  const lastLayout = useRef(layoutVersion);
  const theme = useResolvedTheme();
  // Colores del tema aplicado. Se leen en un efecto: `ThemeSync` ya ha fijado el tema.
  const [palette, setPalette] = useState<GraphPalette | null>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: `theme` obliga a releer los tokens.
  useEffect(() => {
    setPalette(readGraphPalette());
  }, [theme]);
  // Cámara al recrear el renderizador por un cambio de tema: el mapa no se mueve.
  const keptCamera = useRef<{ graph: Graph; camera: CameraSnapshot } | null>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: `revision` fuerza la reconstrucción.
  const graph = useMemo(() => {
    // «Reorganizar» parte de cero; si no, se conservan las posiciones conocidas.
    const relayout = lastLayout.current !== layoutVersion;
    lastLayout.current = layoutVersion;
    return buildGraph(data, relayout ? {} : positions.current, { layout: false });
  }, [data, layoutVersion, revision, positions]);

  // Grafo ya colocado. Con muchos nodos, ForceAtlas2 corre en un worker y la interfaz no se
  // bloquea; con pocos (o sin workers, como en las pruebas), aquí mismo.
  const [laidOut, setLaidOut] = useState<Graph | null>(null);
  useEffect(() => {
    const done = () => {
      positions.current = positionsOf(graph);
      setLaidOut(graph);
    };
    if (
      !needsLayout(graph) ||
      graph.order < WORKER_LAYOUT_MIN_NODES ||
      typeof Worker === "undefined"
    ) {
      applyLayout(graph);
      done();
      return;
    }
    let cancelled = false;
    const worker = new Worker(new URL("./layout.worker.ts", import.meta.url), { type: "module" });
    worker.onmessage = (event: MessageEvent<{ positions: Positions }>) => {
      if (cancelled) return;
      for (const [node, [x, y]] of Object.entries(event.data.positions)) {
        if (graph.hasNode(node)) graph.mergeNodeAttributes(node, { x, y, fixed: false });
      }
      worker.terminate();
      done();
    };
    worker.onerror = () => {
      if (cancelled) return;
      worker.terminate();
      applyLayout(graph);
      done();
    };
    worker.postMessage({ id: 1, graph: graph.export() });
    return () => {
      cancelled = true;
      worker.terminate();
    };
  }, [graph, positions]);

  const visible = useMemo(() => visibleElements(graph, filters), [graph, filters]);

  useEffect(() => {
    onVisible?.(graph, visible);
  }, [graph, visible, onVisible]);

  useEffect(() => {
    const element = container.current;
    if (!element || laidOut !== graph || !palette) return;
    let instance: Sigma | null = null;
    let disposed = false;
    // Sigma se carga bajo demanda: usa WebGL y solo hace falta al mostrar el grafo.
    void import("sigma")
      .then(({ default: SigmaRenderer, DEFAULT_STYLES }) => {
        if (disposed) return;
        instance = new SigmaRenderer(graph, element, {
          // En grafos pequeños se rotulan todos los nodos; en grandes, solo los que destacan.
          settings: {
            allowInvalidContainer: true,
            labelDensity: 0.6,
            itemSizesReference: "screen",
            labelRenderedSizeThreshold: graph.order <= 200 ? 0 : 6,
            enableEdgeEvents: true,
            enableNodeDrag: true,
          },
          // `styles` sustituye a los estilos por defecto: se combinan para conservar las
          // asociaciones con los atributos (x, y, size, color, label).
          styles: {
            nodes: [
              DEFAULT_STYLES.nodes,
              {
                labelColor: palette.label,
                labelFont: "Inter Variable, system-ui, sans-serif",
                labelSize: 11,
                backdropColor: palette.labelBackground,
                backdropShadowColor: "rgba(0, 0, 0, 0.25)",
              },
              // Seleccionado, en la ruta o vecino del nodo bajo el ratón: rótulo siempre visible.
              { labelVisibility: { attribute: "labelVisibility", defaultValue: "auto" } },
            ],
            edges: DEFAULT_STYLES.edges,
          },
        });
        instance.on("clickNode", ({ node }) => callbacks.current.onSelect(node));
        instance.on("clickEdge", ({ edge }) => callbacks.current.onSelectEdge(edge));
        instance.on("clickStage", () => {
          callbacks.current.onSelect(null);
          callbacks.current.onSelectEdge(null);
        });
        instance.on("enterNode", ({ node }) => setHovered(node));
        instance.on("leaveNode", () => setHovered(null));
        const kept = keptCamera.current?.graph === graph ? keptCamera.current.camera : null;
        const camera = pendingCamera.current ?? kept;
        if (camera) {
          instance.getCamera().setState(camera);
          pendingCamera.current = null;
        }
        keptCamera.current = null;
        setRenderer(instance);
      })
      .catch(() => {
        if (!disposed) callbacks.current.onUnavailable?.();
      });
    return () => {
      disposed = true;
      if (instance) keptCamera.current = { graph, camera: { ...instance.getCamera().getState() } };
      instance?.kill();
      setRenderer(null);
    };
  }, [graph, laidOut, pendingCamera, palette]);

  // Filtros, selección, ruta y vecinos del nodo bajo el ratón, sin reconstruir el grafo.
  useEffect(() => {
    if (!renderer || !palette) return;
    const pathNodes = new Set(path?.nodes ?? []);
    const pathEdges = new Set(path?.edges ?? []);
    const hover = hovered && visible.nodes.has(hovered) ? hovered : null;
    const near = hover ? new Set([hover, ...graph.neighbors(hover)]) : null;
    const shown: string[] = [];
    const hidden: string[] = [];
    graph.forEachNode((node, attrs) => {
      (visible.nodes.has(node) ? shown : hidden).push(node);
      const color =
        node === selected
          ? palette.selected
          : pathNodes.has(node)
            ? palette.path
            : near && !near.has(node)
              ? palette.dimNode
              : palette.node(attrs.category as string);
      graph.mergeNodeAttributes(node, {
        color,
        labelVisibility:
          node === selected || pathNodes.has(node) || (near?.has(node) ?? false)
            ? "visible"
            : "auto",
      });
    });
    renderer.setNodesState(shown, { isHidden: false });
    renderer.setNodesState(hidden, { isHidden: true });

    const shownEdges: string[] = [];
    const hiddenEdges: string[] = [];
    graph.forEachEdge((edge, attrs, source, target) => {
      (visible.edges.has(edge) ? shownEdges : hiddenEdges).push(edge);
      const highlighted = edge === selectedEdge || pathEdges.has(edge);
      const dimmed = near && source !== hover && target !== hover;
      graph.mergeEdgeAttributes(edge, {
        color: highlighted
          ? edge === selectedEdge
            ? palette.selected
            : palette.path
          : dimmed
            ? palette.dimEdge
            : palette.edge(attrs.status as string),
        size: highlighted ? 2.5 : (attrs.baseSize as number),
      });
    });
    renderer.setEdgesState(shownEdges, { isHidden: false });
    renderer.setEdgesState(hiddenEdges, { isHidden: true });
  }, [renderer, graph, visible, selected, selectedEdge, path, hovered, palette]);

  useImperativeHandle(
    ref,
    () => ({
      exportPng: () =>
        new Promise<string | null>((resolve) => {
          const element = container.current;
          if (!renderer || !element) {
            resolve(null);
            return;
          }
          // WebGL no conserva el búfer: se copia justo después de dibujar.
          renderer.once("afterRender", () => {
            const layers = [...element.querySelectorAll("canvas")];
            const first = layers[0];
            if (!first) {
              resolve(null);
              return;
            }
            const out = document.createElement("canvas");
            out.width = first.width;
            out.height = first.height;
            const ctx = out.getContext("2d");
            if (!ctx) {
              resolve(null);
              return;
            }
            ctx.fillStyle = palette?.background ?? readGraphPalette().background;
            ctx.fillRect(0, 0, out.width, out.height);
            for (const layer of layers) ctx.drawImage(layer, 0, 0, out.width, out.height);
            resolve(out.toDataURL("image/png").split(",")[1] ?? null);
          });
          renderer.refresh();
        }),
      focusNode: (node) => {
        const display = renderer?.getNodeDisplayData(node);
        if (!renderer || !display) return;
        void renderer
          .getCamera()
          .animate({ x: display.x, y: display.y, ratio: 0.4 }, { duration: 400 });
      },
      camera: () => (renderer ? { ...renderer.getCamera().getState() } : null),
      setCamera: (camera) => {
        renderer?.getCamera().setState(camera);
      },
      positions: () => positionsOf(graph),
    }),
    [renderer, graph, palette],
  );

  return (
    <div className="relative h-full w-full bg-graph-bg">
      <div ref={container} className="h-full w-full" data-testid="graph-canvas" />
      {laidOut !== graph && (
        <p
          role="status"
          className="absolute inset-0 flex items-center justify-center text-[13px] text-text-muted"
        >
          {t("graph.layingOut", { count: graph.order })}
        </p>
      )}
    </div>
  );
});
