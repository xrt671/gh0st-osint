import { Crosshair, Network, Play, Route, X } from "lucide-react";
import { useState } from "react";
import { SECTIONS } from "../../app/sections";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { StatusBadge } from "../../components/StatusBadge";
import { hasKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useExpansionJob } from "../../lib/job";
import { useExpansions } from "../../lib/queries";
import type { ExpansionModule, ExpansionOption, GraphData } from "../../lib/types";
import { JobProgress } from "../domain/JobProgress";
import { ExplanationPanel, useRuleName, useVerb } from "../inference/RelationshipExplanation";
import type { GraphFilters } from "./filters";

/** Nombre de producto de cada módulo (como en la navegación; no se traduce). */
const MODULE_SECTION: Record<ExpansionModule, string> = {
  domain: "domain",
  ip: "ip",
  certificate: "certificate",
  email: "email",
  organization: "organization",
  threat: "threat",
};

function moduleLabel(module: ExpansionModule): string {
  return SECTIONS.find((s) => s.id === MODULE_SECTION[module])?.label ?? module;
}

interface Props {
  investigationId: string;
  readOnly: boolean;
  data: GraphData;
  selected: string | null;
  selectedEdge: string | null;
  filters: GraphFilters;
  pathFrom: string | null;
  path: { from: string; to: string; nodes: string[]; edges: string[] } | null;
  onFocus: (focus: GraphFilters["focus"]) => void;
  onCenter: (node: string) => void;
  onPathFrom: (node: string | null) => void;
  onClearPath: () => void;
  onSelectNode: (node: string) => void;
  onCloseEdge: () => void;
  onCloseNode: () => void;
}

/** Acciones sobre lo seleccionado en el mapa, superpuestas al lienzo. */
export function GraphSidePanel(props: Props) {
  const { data, selected, selectedEdge, path } = props;
  const node = selected ? data.nodes.find((n) => n.id === selected) : undefined;
  const edge = selectedEdge ? data.edges.find((e) => e.id === selectedEdge) : undefined;
  if (!node && !edge && !path) return null;

  return (
    <aside className="absolute top-2 right-2 z-10 max-h-[calc(100%-1rem)] w-80 space-y-3 overflow-y-auto rounded-md border border-border bg-surface-1/95 p-3 text-[12px] shadow-dialog backdrop-blur">
      {path && <PathSection {...props} path={path} />}
      {node && <NodeSection {...props} node={node} />}
      {edge && <EdgeSection {...props} edge={edge} />}
    </aside>
  );
}

function labelOf(data: GraphData, id: string): string {
  return data.nodes.find((n) => n.id === id)?.label ?? id;
}

function NodeSection({
  investigationId,
  readOnly,
  node,
  filters,
  pathFrom,
  onFocus,
  onCenter,
  onPathFrom,
  onCloseNode,
}: Props & { node: GraphData["nodes"][number] }) {
  const { t } = useI18n();
  const kindKey = `kind.${node.kind}`;
  const focused = filters.focus?.node === node.id;

  return (
    <section className="space-y-2.5">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-[11px] uppercase tracking-wider text-text-muted">
            {hasKey(kindKey) ? t(kindKey) : node.kind}
          </p>
          <p className="break-all font-mono text-[13px]">{node.label}</p>
        </div>
        <button
          type="button"
          aria-label={t("inspector.clear")}
          title={t("inspector.clear")}
          onClick={onCloseNode}
          className="rounded p-0.5 text-text-muted hover:bg-surface-2 hover:text-text"
        >
          <X aria-hidden className="size-3.5" />
        </button>
      </div>
      <div className="flex flex-wrap gap-1">
        <Button
          size="sm"
          icon={<Crosshair aria-hidden className="size-3.5" />}
          onClick={() => onCenter(node.id)}
        >
          {t("graph.node.center")}
        </Button>
        {focused ? (
          <Button size="sm" onClick={() => onFocus(null)}>
            {t("graph.node.unfocus")}
          </Button>
        ) : (
          <label className="flex items-center gap-1">
            <span className="sr-only">{t("graph.node.focus")}</span>
            <select
              aria-label={t("graph.node.focus")}
              value=""
              onChange={(e) => onFocus({ node: node.id, depth: Number(e.target.value) })}
              className="h-7 rounded border border-border bg-surface-2 px-1.5 text-[12px] text-text"
            >
              <option value="" disabled>
                {t("graph.node.focus")}
              </option>
              {[1, 2, 3].map((depth) => (
                <option key={depth} value={depth}>
                  {t("graph.node.depth", { depth })}
                </option>
              ))}
            </select>
          </label>
        )}
        {pathFrom === node.id ? (
          <Button size="sm" variant="ghost" onClick={() => onPathFrom(null)}>
            {t("common.cancel")}
          </Button>
        ) : (
          <Button
            size="sm"
            icon={<Route aria-hidden className="size-3.5" />}
            onClick={() => onPathFrom(node.id)}
          >
            {t("graph.node.path")}
          </Button>
        )}
      </div>
      {pathFrom === node.id && (
        <p className="text-[11px] text-text-muted">{t("graph.node.pathHint")}</p>
      )}
      {readOnly ? (
        <p className="text-[11px] text-text-muted">{t("graph.expand.readOnly")}</p>
      ) : (
        <ExpandSection key={node.id} investigationId={investigationId} entityId={node.id} />
      )}
    </section>
  );
}

/** Lanzar desde el nodo los módulos que acepta su tipo de entidad. */
function ExpandSection({
  investigationId,
  entityId,
}: {
  investigationId: string;
  entityId: string;
}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const options = useExpansions(investigationId, entityId);
  const job = useExpansionJob(investigationId);
  const [running, setRunning] = useState<ExpansionOption | null>(null);

  return (
    <div className="space-y-2 border-t border-border pt-2.5">
      <h4 className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
        <Network aria-hidden className="size-3.5" />
        {t("graph.expand.title")}
      </h4>
      {options.isError && <Notice tone="error">{message(options.error)}</Notice>}
      {options.data?.length === 0 && (
        <p className="text-[11px] text-text-muted">{t("graph.expand.none")}</p>
      )}
      {options.data && options.data.length > 0 && (
        <>
          <ul className="space-y-1">
            {options.data.map((option) => (
              <li key={option.module} className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <p>{moduleLabel(option.module)}</p>
                  <p className="text-[11px] text-text-muted">
                    {option.blocked
                      ? t(`graph.expand.blocked.${option.blocked}`)
                      : t("graph.expand.steps", { count: option.steps.length })}
                  </p>
                </div>
                <Button
                  size="sm"
                  aria-label={t("graph.expand.run", { module: moduleLabel(option.module) })}
                  icon={<Play aria-hidden className="size-3.5" />}
                  disabled={option.blocked !== null || job.state.running}
                  onClick={() => {
                    setRunning(option);
                    void job.start(entityId, option);
                  }}
                >
                  {t("graph.expand.go")}
                </Button>
              </li>
            ))}
          </ul>
          <p className="text-[11px] text-text-muted">{t("graph.expand.note")}</p>
        </>
      )}
      {running && (
        <div className="space-y-1.5">
          <JobProgress state={job.state} steps={running.steps} />
          {job.state.running && (
            <Button size="sm" variant="ghost" onClick={job.cancel}>
              {t("common.cancel")}
            </Button>
          )}
          {job.state.error && <Notice tone="error">{message(job.state.error)}</Notice>}
        </div>
      )}
    </div>
  );
}

function EdgeSection({
  investigationId,
  readOnly,
  data,
  edge,
  onCloseEdge,
  onSelectNode,
}: Props & { edge: GraphData["edges"][number] }) {
  const { t } = useI18n();
  const verb = useVerb();
  const ruleName = useRuleName();
  return (
    <section className="space-y-2">
      <div className="flex items-start justify-between gap-2">
        <p className="text-[11px] uppercase tracking-wider text-text-muted">
          {t("graph.edge.title")}
        </p>
        <button
          type="button"
          aria-label={t("inspector.clear")}
          onClick={onCloseEdge}
          className="rounded p-0.5 text-text-muted hover:bg-surface-2 hover:text-text"
        >
          <X aria-hidden className="size-3.5" />
        </button>
      </div>
      <p className="break-words">
        <button
          type="button"
          onClick={() => onSelectNode(edge.source)}
          className="font-mono hover:underline"
        >
          {labelOf(data, edge.source)}
        </button>{" "}
        <span className="text-text-muted">{verb(edge.kind)}</span>{" "}
        <button
          type="button"
          onClick={() => onSelectNode(edge.target)}
          className="font-mono hover:underline"
        >
          {labelOf(data, edge.target)}
        </button>
      </p>
      <div className="flex flex-wrap items-center gap-2 text-[11px] text-text-muted">
        <StatusBadge status={edge.status} confidence={edge.confidence} />
        <span>
          {edge.ruleId
            ? t("inspector.rule", { rule: ruleName(edge.ruleId) })
            : t("graph.edge.sources", { value: edge.sources.join(", ") || "—" })}
        </span>
      </div>
      <div className="border-t border-border pt-2">
        <ExplanationPanel
          investigationId={investigationId}
          relationshipId={edge.id}
          readOnly={readOnly}
        />
      </div>
    </section>
  );
}

function PathSection({
  data,
  path,
  onClearPath,
  onSelectNode,
}: Props & { path: NonNullable<Props["path"]> }) {
  const { t } = useI18n();
  return (
    <section className="space-y-1.5 border-b border-border pb-2.5">
      <div className="flex items-center justify-between gap-2">
        <h4 className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
          <Route aria-hidden className="size-3.5" />
          {path.nodes.length > 0
            ? t("graph.path.title", { count: path.edges.length })
            : t("graph.path.titleNone")}
        </h4>
        <Button size="sm" variant="ghost" onClick={onClearPath}>
          {t("graph.path.clear")}
        </Button>
      </div>
      {path.nodes.length === 0 ? (
        <p className="text-[11px] text-text-muted">
          {t("graph.path.none", { from: labelOf(data, path.from), to: labelOf(data, path.to) })}
        </p>
      ) : (
        <ol className="space-y-0.5">
          {path.nodes.map((id, index) => (
            <li key={id} className="flex items-baseline gap-1.5">
              <span className="w-4 text-right font-mono text-[10px] text-text-muted">{index}</span>
              <button
                type="button"
                onClick={() => onSelectNode(id)}
                className="truncate font-mono hover:underline"
              >
                {labelOf(data, id)}
              </button>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
