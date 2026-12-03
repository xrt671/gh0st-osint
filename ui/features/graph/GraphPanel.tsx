import type Graph from "graphology";
import { Download, RefreshCw, Save, Search, SlidersHorizontal, Trash2 } from "lucide-react";
import { useCallback, useMemo, useRef, useState } from "react";
import { useUiStore } from "../../app/ui-store";
import { commands } from "../../bindings";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { hasKey, useI18n } from "../../i18n";
import { entityToken } from "../../lib/categories";
import { call } from "../../lib/engine";
import { useErrorMessage } from "../../lib/errors";
import {
  GRAPH_MAX_EDGES,
  useDeleteGraphView,
  useGraph,
  useGraphViews,
  useSaveGraphView,
} from "../../lib/queries";
import type { GraphExportFormat } from "../../lib/types";
import { DEFAULT_FILTERS, type GraphFilters, parseViewState, type Visible } from "./filters";
import { GraphSidePanel } from "./GraphSidePanel";
import { type CameraSnapshot, type GraphHandle, GraphView } from "./GraphView";
import { EDGE_STATUSES, type Positions, shortestPath, toGraphMl, toJson } from "./model";
import { cssVar, edgeToken } from "./palette";

type Path = { from: string; to: string; nodes: string[]; edges: string[] } | null;

/**
 * Mapa interactivo de una investigación. Lo usan la página y la ventana independiente
 * (`readOnly`: sin lanzar módulos, guardar vistas ni tomar decisiones).
 */
export function GraphPanel({
  investigationId,
  readOnly = false,
}: {
  investigationId: string;
  readOnly?: boolean;
}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const graphQuery = useGraph(investigationId);
  const selection = useUiStore((s) => s.selection);
  const select = useUiStore((s) => s.select);
  const [layoutVersion, setLayoutVersion] = useState(0);
  const [revision, setRevision] = useState(0);
  const pendingCamera = useRef<CameraSnapshot | null>(null);
  const [filters, setFilters] = useState<GraphFilters>(DEFAULT_FILTERS);
  const [showFilters, setShowFilters] = useState(false);
  const [selectedEdge, setSelectedEdge] = useState<string | null>(null);
  const [pathFrom, setPathFrom] = useState<string | null>(null);
  const [path, setPath] = useState<Path>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [notice, setNotice] = useState<{ tone: "success" | "error"; text: string } | null>(null);
  const positions = useRef<Positions>({});
  const view = useRef<GraphHandle>(null);
  const current = useRef<{ graph: Graph; visible: Visible } | null>(null);
  const [counts, setCounts] = useState({ nodes: 0, edges: 0 });

  const selected = selection?.investigationId === investigationId ? selection.entityId : null;

  const onVisible = useCallback((graph: Graph, visible: Visible) => {
    current.current = { graph, visible };
    setCounts({ nodes: visible.nodes.size, edges: visible.edges.size });
  }, []);

  const onSelect = useCallback(
    (node: string | null) => {
      setSelectedEdge(null);
      if (node && pathFrom && node !== pathFrom && current.current) {
        const { graph, visible } = current.current;
        const found = shortestPath(graph, pathFrom, node, (n) => visible.nodes.has(n));
        setPath(
          found
            ? { from: pathFrom, to: node, ...found }
            : { from: pathFrom, to: node, nodes: [], edges: [] },
        );
        setPathFrom(null);
      }
      select(node ? { investigationId, entityId: node } : null);
    },
    [investigationId, pathFrom, select],
  );

  const onSelectEdge = useCallback(
    (edge: string | null) => {
      setSelectedEdge(edge);
      if (edge) select(null);
    },
    [select],
  );

  const data = graphQuery.data;
  const categories = useMemo(() => {
    const present = new Set<string>();
    for (const node of data?.nodes ?? []) present.add(node.role ?? node.kind);
    return [...present].sort();
  }, [data]);

  if (graphQuery.isPending) return <p className="p-6 text-text-muted">{t("common.loading")}</p>;
  if (graphQuery.isError)
    return (
      <div className="p-6">
        <Notice tone="error">{message(graphQuery.error)}</Notice>
      </div>
    );
  if (!data || data.nodes.length === 0) {
    return <p className="p-6 text-[13px] text-text-muted">{t("graph.empty")}</p>;
  }

  const activeFilters =
    filters.hiddenCategories.length +
    filters.hiddenStatuses.length +
    (filters.minConfidence > 0 ? 1 : 0) +
    (filters.focus ? 1 : 0);

  const toggle = (list: "hiddenCategories" | "hiddenStatuses", value: string) =>
    setFilters((f) => ({
      ...f,
      [list]: f[list].includes(value) ? f[list].filter((v) => v !== value) : [...f[list], value],
    }));

  const exportAs = async (format: GraphExportFormat) => {
    setNotice(null);
    let content: string | null = null;
    if (format === "png") content = (await view.current?.exportPng()) ?? null;
    else if (current.current) {
      const { graph, visible } = current.current;
      content =
        format === "json"
          ? toJson(graph, visible, { investigationId, exportedAt: new Date().toISOString() })
          : toGraphMl(graph, visible);
    }
    if (!content) {
      setNotice({ tone: "error", text: t("graph.export.failed") });
      return;
    }
    try {
      const saved = await call(
        commands.exportGraph(format, "mapa", content, t("graph.export.title")),
      );
      if (saved) setNotice({ tone: "success", text: t("graph.export.done", { path: saved }) });
    } catch (error) {
      setNotice({ tone: "error", text: message(error as never) });
    }
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-border px-3 py-2 text-[12px] text-text-muted">
        <span>
          {t("graph.visibleCounts", {
            nodes: counts.nodes,
            totalNodes: data.nodes.length,
            edges: counts.edges,
            totalEdges: data.edges.length,
          })}
        </span>
        <SearchBox
          labels={data.nodes}
          onPick={(id) => {
            onSelect(id);
            view.current?.focusNode(id);
          }}
        />
        <Button
          size="sm"
          variant={showFilters ? "secondary" : "ghost"}
          aria-expanded={showFilters}
          icon={<SlidersHorizontal aria-hidden className="size-3.5" />}
          onClick={() => setShowFilters((v) => !v)}
        >
          {activeFilters > 0
            ? t("graph.filters.active", { count: activeFilters })
            : t("graph.filters.title")}
        </Button>
        <ViewsControl
          investigationId={investigationId}
          readOnly={readOnly}
          onLoad={(state) => {
            positions.current = { ...positions.current, ...state.positions };
            pendingCamera.current = state.camera;
            setFilters(state.filters);
            setPath(null);
            setRevision((v) => v + 1);
          }}
          snapshot={() =>
            JSON.stringify({
              version: 1,
              filters,
              positions: view.current?.positions() ?? positions.current,
              camera: view.current?.camera() ?? null,
            })
          }
          onNotice={setNotice}
        />
        <ExportMenu onExport={exportAs} disabled={unavailable} />
        <Button
          size="sm"
          variant="ghost"
          className="ml-auto"
          icon={<RefreshCw aria-hidden className="size-3.5" />}
          onClick={() => {
            positions.current = {};
            setLayoutVersion((v) => v + 1);
          }}
        >
          {t("graph.relayout")}
        </Button>
      </div>

      {showFilters && (
        <div className="space-y-2 border-b border-border px-3 py-2 text-[12px]">
          <fieldset className="flex flex-wrap items-center gap-1.5">
            <legend className="mr-2 inline text-text-muted">{t("graph.filters.categories")}</legend>
            {categories.map((category) => {
              const key = `graph.category.${category}`;
              const hidden = filters.hiddenCategories.includes(category);
              return (
                <button
                  key={category}
                  type="button"
                  aria-pressed={!hidden}
                  onClick={() => toggle("hiddenCategories", category)}
                  className={`flex items-center gap-1.5 rounded border px-1.5 py-0.5 transition-colors ${
                    hidden
                      ? "border-border text-text-muted line-through opacity-70"
                      : "border-border-strong bg-surface-1 hover:bg-surface-2"
                  }`}
                >
                  <span
                    aria-hidden
                    className="size-2.5 rounded-full"
                    style={{ background: cssVar(entityToken(category)) }}
                  />
                  {hasKey(key) ? t(key) : category}
                </button>
              );
            })}
          </fieldset>
          <fieldset className="flex flex-wrap items-center gap-1.5">
            <legend className="mr-2 inline text-text-muted">{t("graph.filters.statuses")}</legend>
            {EDGE_STATUSES.map((status) => {
              const hidden = filters.hiddenStatuses.includes(status);
              return (
                <button
                  key={status}
                  type="button"
                  aria-pressed={!hidden}
                  onClick={() => toggle("hiddenStatuses", status)}
                  className={`flex items-center gap-1.5 rounded border px-1.5 py-0.5 transition-colors ${
                    hidden
                      ? "border-border text-text-muted line-through opacity-70"
                      : "border-border-strong bg-surface-1 hover:bg-surface-2"
                  }`}
                >
                  {/* Las inferencias, también discontinuas en la leyenda: no solo por color. */}
                  <span
                    aria-hidden
                    className={`w-4 ${status === "inferred" ? "border-t-2 border-dashed" : "h-0.5"}`}
                    style={
                      status === "inferred"
                        ? { borderColor: cssVar(edgeToken(status)) }
                        : { background: cssVar(edgeToken(status)) }
                    }
                  />
                  {t(`status.${status}`)}
                </button>
              );
            })}
          </fieldset>
          <div className="flex flex-wrap items-center gap-3">
            <label className="flex items-center gap-2">
              <span className="text-text-muted">
                {t("graph.filters.confidence", {
                  value: `${Math.round(filters.minConfidence * 100)}%`,
                })}
              </span>
              <input
                type="range"
                min={0}
                max={100}
                step={5}
                value={Math.round(filters.minConfidence * 100)}
                onChange={(e) =>
                  setFilters((f) => ({ ...f, minConfidence: Number(e.target.value) / 100 }))
                }
                className="w-40"
              />
            </label>
            {activeFilters > 0 && (
              <Button size="sm" variant="ghost" onClick={() => setFilters(DEFAULT_FILTERS)}>
                {t("graph.filters.reset")}
              </Button>
            )}
          </div>
        </div>
      )}

      {data.truncated && (
        <p className="border-b border-border px-4 py-1.5 text-[12px] text-text-muted">
          {t("graph.truncated", { count: GRAPH_MAX_EDGES })}
        </p>
      )}
      {notice && (
        <div className="border-b border-border px-3 py-2">
          <Notice tone={notice.tone}>{notice.text}</Notice>
        </div>
      )}

      <div className="relative min-h-0 flex-1 bg-graph-bg">
        {unavailable ? (
          <p className="p-6 text-[13px] text-text-muted">{t("graph.unavailable")}</p>
        ) : (
          <GraphView
            ref={view}
            data={data}
            layoutVersion={layoutVersion}
            revision={revision}
            positions={positions}
            pendingCamera={pendingCamera}
            filters={filters}
            selected={selected}
            selectedEdge={selectedEdge}
            path={path}
            onSelect={onSelect}
            onSelectEdge={onSelectEdge}
            onVisible={onVisible}
            onUnavailable={() => setUnavailable(true)}
          />
        )}
        <GraphSidePanel
          investigationId={investigationId}
          readOnly={readOnly}
          data={data}
          selected={selected}
          selectedEdge={selectedEdge}
          filters={filters}
          pathFrom={pathFrom}
          path={path}
          onFocus={(focus) => setFilters((f) => ({ ...f, focus }))}
          onCenter={(node) => view.current?.focusNode(node)}
          onPathFrom={setPathFrom}
          onClearPath={() => setPath(null)}
          onSelectNode={(node) => onSelect(node)}
          onCloseEdge={() => setSelectedEdge(null)}
          onCloseNode={() => select(null)}
        />
      </div>
    </div>
  );
}

/** Buscar una entidad del mapa por su nombre. */
function SearchBox({
  labels,
  onPick,
}: {
  labels: { id: string; label: string; kind: string }[];
  onPick: (id: string) => void;
}) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (q.length < 2) return [];
    return labels.filter((n) => n.label.toLowerCase().includes(q)).slice(0, 8);
  }, [labels, query]);

  return (
    <div className="relative">
      <label className="flex h-7 items-center gap-1.5 rounded border border-border bg-field px-2">
        <Search aria-hidden className="size-3.5" />
        <input
          aria-label={t("graph.search.label")}
          placeholder={t("graph.search.placeholder")}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className="w-44 bg-transparent text-[12px] text-text outline-none placeholder:text-text-muted/70"
        />
      </label>
      {query.trim().length >= 2 && (
        <ul className="absolute top-8 left-0 z-20 w-72 rounded border border-border bg-surface-1 py-1 shadow-dialog">
          {matches.length === 0 && (
            <li className="px-2 py-1 text-text-muted">{t("graph.search.none")}</li>
          )}
          {matches.map((n) => (
            <li key={n.id}>
              <button
                type="button"
                onClick={() => {
                  onPick(n.id);
                  setQuery("");
                }}
                className="block w-full truncate px-2 py-1 text-left font-mono text-text hover:bg-surface-2"
              >
                {n.label}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** Vistas guardadas en la investigación: filtros, posiciones y cámara. */
function ViewsControl({
  investigationId,
  readOnly,
  onLoad,
  snapshot,
  onNotice,
}: {
  investigationId: string;
  readOnly: boolean;
  onLoad: (state: NonNullable<ReturnType<typeof parseViewState>>) => void;
  snapshot: () => string;
  onNotice: (notice: { tone: "success" | "error"; text: string } | null) => void;
}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const views = useGraphViews(investigationId);
  const save = useSaveGraphView(investigationId);
  const remove = useDeleteGraphView(investigationId);
  const [current, setCurrent] = useState("");
  const [naming, setNaming] = useState(false);
  const [name, setName] = useState("");

  const load = (id: string) => {
    setCurrent(id);
    const record = views.data?.find((v) => v.id === id);
    const state = record && parseViewState(record.state);
    if (state) onLoad(state);
  };

  return (
    <div className="flex items-center gap-1">
      <select
        aria-label={t("graph.views.label")}
        value={current}
        onChange={(e) => load(e.target.value)}
        className="h-7 max-w-40 rounded border border-border bg-field px-1.5 text-[12px] text-text"
      >
        <option value="">{t("graph.views.none")}</option>
        {(views.data ?? []).map((v) => (
          <option key={v.id} value={v.id}>
            {v.name}
          </option>
        ))}
      </select>
      {!readOnly && current && (
        <Button
          size="sm"
          variant="ghost"
          aria-label={t("graph.views.delete")}
          title={t("graph.views.delete")}
          icon={<Trash2 aria-hidden className="size-3.5" />}
          onClick={() =>
            remove.mutate(current, {
              onSuccess: () => setCurrent(""),
              onError: (e) => onNotice({ tone: "error", text: message(e) }),
            })
          }
        />
      )}
      {!readOnly &&
        (naming ? (
          <form
            className="flex items-center gap-1"
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate(
                { name, state: snapshot() },
                {
                  onSuccess: (saved) => {
                    setNaming(false);
                    setName("");
                    setCurrent(saved.id);
                    onNotice({
                      tone: "success",
                      text: t("graph.views.saved", { name: saved.name }),
                    });
                  },
                  onError: (error) => onNotice({ tone: "error", text: message(error) }),
                },
              );
            }}
          >
            <input
              // biome-ignore lint/a11y/noAutofocus: el campo aparece al pulsar «Guardar vista»
              autoFocus
              aria-label={t("graph.views.name")}
              placeholder={t("graph.views.name")}
              value={name}
              maxLength={120}
              onChange={(e) => setName(e.target.value)}
              className="h-7 w-36 rounded border border-border bg-field px-2 text-[12px] text-text outline-none"
            />
            <Button size="sm" type="submit" disabled={!name.trim() || save.isPending}>
              {t("graph.views.confirm")}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setNaming(false)}>
              {t("common.cancel")}
            </Button>
          </form>
        ) : (
          <Button
            size="sm"
            variant="ghost"
            icon={<Save aria-hidden className="size-3.5" />}
            onClick={() => {
              setName(views.data?.find((v) => v.id === current)?.name ?? "");
              setNaming(true);
            }}
          >
            {t("graph.views.save")}
          </Button>
        ))}
    </div>
  );
}

function ExportMenu({
  onExport,
  disabled,
}: {
  onExport: (format: GraphExportFormat) => void;
  disabled: boolean;
}) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const formats: GraphExportFormat[] = ["png", "json", "graphml"];
  return (
    <div className="relative">
      <Button
        size="sm"
        variant="ghost"
        aria-expanded={open}
        icon={<Download aria-hidden className="size-3.5" />}
        onClick={() => setOpen((v) => !v)}
      >
        {t("graph.export.label")}
      </Button>
      {open && (
        <ul className="absolute top-8 left-0 z-20 w-56 rounded border border-border bg-surface-1 py-1 shadow-dialog">
          {formats.map((format) => (
            <li key={format}>
              <button
                type="button"
                disabled={format === "png" && disabled}
                onClick={() => {
                  setOpen(false);
                  onExport(format);
                }}
                className="block w-full px-2 py-1 text-left text-text hover:bg-surface-2 disabled:opacity-50"
              >
                {t(`graph.export.${format}`)}
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
