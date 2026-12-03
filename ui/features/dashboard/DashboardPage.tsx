import { Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight, Boxes, Database, FolderOpen, Plus, Sparkles, Waypoints } from "lucide-react";
import type { ReactNode } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { useUiStore } from "../../app/ui-store";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { OpsecBadge } from "../../components/OpsecBadge";
import { type MessageKey, useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { CATEGORIES, CATEGORY_CLASSES, entityFamily, nodeCategory } from "../../lib/categories";
import { useErrorMessage } from "../../lib/errors";
import {
  GRAPH_MAX_EDGES,
  useGraph,
  useInferenceOverview,
  useInvestigationStats,
  useInvestigations,
} from "../../lib/queries";
import type { GraphData } from "../../lib/types";
import { Breakdown, type Segment } from "./Breakdown";

const SECTION = SECTIONS[0];
const RECENT = 5;

/** Estados de una relación, de lo observado a lo refutado, con su color de estado. */
const EVIDENCE: { status: string; swatch: string }[] = [
  { status: "observed", swatch: "bg-cat-neutral" },
  { status: "corroborated", swatch: "bg-success" },
  { status: "analyst_verified", swatch: "bg-info" },
  { status: "inferred", swatch: "bg-inferred" },
  { status: "disputed", swatch: "bg-warning" },
  { status: "refuted", swatch: "bg-danger" },
];

export function DashboardPage() {
  const { t, formatDateTime, formatNumber } = useI18n();
  const message = useErrorMessage();
  const navigate = useNavigate();
  const setActive = useUiStore((s) => s.setActiveInvestigation);
  const list = useInvestigations();
  const recent = list.data?.slice(0, RECENT) ?? [];
  const active = useActiveInvestigation();
  const stats = useInvestigationStats(active?.id ?? null).data?.stats;
  const inferences = useInferenceOverview(active?.id ?? null).data?.items;
  const pending = inferences?.filter((i) => i.status === "inferred").length;
  const show = (value: number | undefined) => (value == null ? "—" : formatNumber(value));

  return (
    <div className="mx-auto max-w-6xl px-10 py-10">
      <PageHeader
        section={SECTION}
        actions={
          <Button
            variant="primary"
            icon={<Plus aria-hidden className="size-4" />}
            onClick={() => void navigate({ to: "/investigations/new" })}
          >
            {t("inv.list.new")}
          </Button>
        }
      />

      <dl className="mb-6 grid grid-cols-5 gap-3">
        <Tile icon={<FolderOpen className="size-4 text-accent-ink" />} label="dash.investigations">
          <dd className="mt-2 font-mono text-[26px] leading-none">{show(list.data?.length)}</dd>
        </Tile>
        <ActiveTile
          icon={<Boxes className="size-4" />}
          label="dash.entities"
          value={show(stats?.entities)}
          active={Boolean(active)}
        />
        <ActiveTile
          icon={<Waypoints className="size-4" />}
          label="dash.relationships"
          value={show(stats?.relationships)}
          active={Boolean(active)}
        />
        <ActiveTile
          icon={<Database className="size-4" />}
          label="dash.sources"
          value={show(stats?.sources)}
          active={Boolean(active)}
        />
        <Tile icon={<Sparkles className="size-4 text-inferred" />} label="dash.findings">
          {active ? (
            <>
              <dd className="mt-2 font-mono text-[26px] leading-none">
                {show(inferences?.length)}
              </dd>
              <dd className="mt-1.5 truncate text-[11px] text-text-muted">
                {t("dash.inferencesPending", { count: pending ?? 0 })}
              </dd>
            </>
          ) : (
            <dd className="mt-2.5 text-[12px] text-text-muted">{t("dash.noActive")}</dd>
          )}
        </Tile>
      </dl>

      {active ? (
        <ActiveBreakdowns investigationId={active.id} />
      ) : (
        <p className="panel mb-8 px-5 py-6 text-[13px] text-text-muted">{t("dash.openToSee")}</p>
      )}

      <section>
        <div className="mb-3 flex items-baseline justify-between">
          <h2 className="text-[11px] font-semibold uppercase tracking-[0.16em] text-text-muted">
            {t("dash.recent")}
          </h2>
          {recent.length > 0 && (
            <Link
              to="/investigations"
              className="flex items-center gap-1 text-[12px] text-text-muted hover:text-accent-ink"
            >
              {t("dash.viewAll")}
              <ArrowRight aria-hidden className="size-3" />
            </Link>
          )}
        </div>
        {list.isError && <Notice tone="error">{message(list.error)}</Notice>}
        {list.isSuccess && recent.length === 0 && (
          <p className="rounded-md border border-dashed border-border-strong px-6 py-10 text-center text-[13px] text-text-muted">
            {t("dash.empty")}
          </p>
        )}
        {recent.length > 0 && (
          <ul className="panel divide-y divide-border overflow-hidden">
            {recent.map((investigation) => (
              <li key={investigation.id}>
                <Link
                  to="/investigations/$investigationId"
                  params={{ investigationId: investigation.id }}
                  onClick={() => setActive(investigation.id)}
                  className="group flex items-center gap-4 px-4 py-3 transition-colors hover:bg-surface-2"
                >
                  <span
                    aria-hidden
                    className={`h-8 w-[3px] shrink-0 rounded-full ${
                      investigation.id === active?.id ? "bg-accent" : "bg-border-strong"
                    }`}
                  />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium group-hover:text-accent-ink">
                      {investigation.name}
                    </span>
                    <span className="block truncate text-[12px] text-text-muted">
                      {investigation.objective}
                    </span>
                  </span>
                  <OpsecBadge profile={investigation.opsecProfile} />
                  <span className="w-40 text-right text-[12px] text-text-muted">
                    {formatDateTime(investigation.lastOpenedAt ?? investigation.updatedAt)}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function Tile({
  icon,
  label,
  children,
}: {
  icon: ReactNode;
  label: MessageKey;
  children: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <div className="panel px-4 py-3.5">
      <dt className="flex items-center gap-2 text-[12px] text-text-muted" title={t(label)}>
        <span aria-hidden className="shrink-0 text-text-muted">
          {icon}
        </span>
        <span className="truncate">{t(label)}</span>
      </dt>
      {children}
    </div>
  );
}

function ActiveTile({
  icon,
  label,
  value,
  active,
}: {
  icon: ReactNode;
  label: MessageKey;
  value: string;
  active: boolean;
}) {
  const { t } = useI18n();
  return (
    <Tile icon={icon} label={label}>
      {active ? (
        <>
          <dd className="mt-2 font-mono text-[26px] leading-none">{value}</dd>
          <dd className="mt-1.5 truncate text-[11px] text-text-muted">{t("dash.activeOnly")}</dd>
        </>
      ) : (
        <dd className="mt-2.5 text-[12px] text-text-muted">{t("dash.noActive")}</dd>
      )}
    </Tile>
  );
}

/** Composición por categoría y estado de la evidencia de la investigación activa. */
function ActiveBreakdowns({ investigationId }: { investigationId: string }) {
  const { t, formatNumber } = useI18n();
  const message = useErrorMessage();
  const graph = useGraph(investigationId);

  if (graph.isError) {
    return (
      <div className="mb-8">
        <Notice tone="error">{message(graph.error)}</Notice>
      </div>
    );
  }
  const data = graph.data;
  const composition = data ? compositionOf(data, t) : [];
  const evidence = data ? evidenceOf(data, t) : [];

  return (
    <div className="mb-8">
      <div className="grid grid-cols-2 gap-3">
        <Panel title={t("dash.composition")} hint={t("dash.compositionHint")}>
          {data && data.nodes.length === 0 ? (
            <p className="text-[13px] text-text-muted">{t("dash.noEntities")}</p>
          ) : (
            data && <Breakdown segments={composition} label={t("dash.composition")} />
          )}
        </Panel>
        <Panel title={t("dash.evidence")} hint={t("dash.evidenceHint")}>
          {data && data.edges.length === 0 ? (
            <p className="text-[13px] text-text-muted">{t("dash.noRelationships")}</p>
          ) : (
            data && <Breakdown segments={evidence} label={t("dash.evidence")} />
          )}
        </Panel>
      </div>
      {data?.truncated && (
        <p className="mt-2 text-[11px] text-text-muted">
          {t("dash.truncated", { count: formatNumber(GRAPH_MAX_EDGES) })}
        </p>
      )}
    </div>
  );
}

function Panel({ title, hint, children }: { title: string; hint: string; children: ReactNode }) {
  return (
    <section className="panel px-5 py-4">
      <h2 className="text-[13px] font-semibold">{title}</h2>
      <p className="mb-4 text-[12px] text-text-muted">{hint}</p>
      {children}
    </section>
  );
}

type T = ReturnType<typeof useI18n>["t"];

function compositionOf(data: GraphData, t: T): Segment[] {
  const counts = new Map<string, number>();
  for (const node of data.nodes) {
    const family = entityFamily(nodeCategory(node)) ?? "other";
    counts.set(family, (counts.get(family) ?? 0) + 1);
  }
  const segments: Segment[] = CATEGORIES.map((category) => ({
    id: category,
    label: t(`category.${category}`),
    count: counts.get(category) ?? 0,
    swatch: CATEGORY_CLASSES[category].bg,
  }));
  segments.push({
    id: "other",
    label: t("category.other"),
    count: counts.get("other") ?? 0,
    swatch: "bg-cat-neutral",
  });
  return segments;
}

function evidenceOf(data: GraphData, t: T): Segment[] {
  const counts = new Map<string, number>();
  for (const edge of data.edges) counts.set(edge.status, (counts.get(edge.status) ?? 0) + 1);
  return EVIDENCE.map(({ status, swatch }) => ({
    id: status,
    label: t(`status.${status}` as MessageKey),
    count: counts.get(status) ?? 0,
    swatch,
  }));
}
