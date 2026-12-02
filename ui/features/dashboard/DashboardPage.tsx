import { Link, useNavigate } from "@tanstack/react-router";
import { Plus } from "lucide-react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { useUiStore } from "../../app/ui-store";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { OpsecBadge } from "../../components/OpsecBadge";
import { type MessageKey, useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { useErrorMessage } from "../../lib/errors";
import { useInferenceOverview, useInvestigationStats, useInvestigations } from "../../lib/queries";

const SECTION = SECTIONS[0];
const RECENT = 5;

export function DashboardPage() {
  const { t, formatDateTime } = useI18n();
  const message = useErrorMessage();
  const navigate = useNavigate();
  const setActive = useUiStore((s) => s.setActiveInvestigation);
  const list = useInvestigations();
  const recent = list.data?.slice(0, RECENT) ?? [];
  const active = useActiveInvestigation();
  const stats = useInvestigationStats(active?.id ?? null).data?.stats;
  const inferences = useInferenceOverview(active?.id ?? null).data?.items;
  const pending = inferences?.filter((i) => i.status === "inferred").length;
  const activeTiles: [MessageKey, number | undefined][] = [
    ["dash.entities", stats?.entities],
    ["dash.sources", stats?.sources],
  ];

  return (
    <div className="mx-auto max-w-5xl px-10 py-10">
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

      <dl className="mb-8 grid grid-cols-4 gap-px overflow-hidden rounded-md border border-border bg-border">
        <div className="bg-surface-1 px-5 py-4">
          <dt className="text-[12px] text-text-muted">{t("dash.investigations")}</dt>
          <dd className="mt-1 font-mono text-2xl">{list.data?.length ?? "—"}</dd>
        </div>
        {activeTiles.map(([label, value]) => (
          <div key={label} className="bg-surface-1 px-5 py-4">
            <dt className="text-[12px] text-text-muted">{t(label)}</dt>
            {active ? (
              <>
                <dd className="mt-1 font-mono text-2xl">{value ?? "—"}</dd>
                <dd className="truncate text-[11px] text-text-muted">{t("dash.activeOnly")}</dd>
              </>
            ) : (
              <dd className="mt-2 text-[12px] text-text-muted">{t("dash.noActive")}</dd>
            )}
          </div>
        ))}
        <div className="bg-surface-1 px-5 py-4">
          <dt className="text-[12px] text-text-muted">{t("dash.findings")}</dt>
          {active ? (
            <>
              <dd className="mt-1 font-mono text-2xl">{inferences?.length ?? "—"}</dd>
              <dd className="truncate text-[11px] text-text-muted">
                {t("dash.inferencesPending", { count: pending ?? 0 })}
              </dd>
            </>
          ) : (
            <dd className="mt-2 text-[12px] text-text-muted">{t("dash.noActive")}</dd>
          )}
        </div>
      </dl>

      <section>
        <div className="mb-3 flex items-baseline justify-between">
          <h2 className="text-[11px] font-medium uppercase tracking-[0.16em] text-text-muted">
            {t("dash.recent")}
          </h2>
          {recent.length > 0 && (
            <Link to="/investigations" className="text-[12px] text-text-muted hover:text-text">
              {t("dash.viewAll")}
            </Link>
          )}
        </div>
        {list.isError && <Notice tone="error">{message(list.error)}</Notice>}
        {list.isSuccess && recent.length === 0 && (
          <p className="rounded-md border border-dashed border-border px-6 py-10 text-center text-[13px] text-text-muted">
            {t("dash.empty")}
          </p>
        )}
        <ul className="space-y-2">
          {recent.map((investigation) => (
            <li key={investigation.id}>
              <Link
                to="/investigations/$investigationId"
                params={{ investigationId: investigation.id }}
                onClick={() => setActive(investigation.id)}
                className="flex items-center gap-4 rounded-md border border-border bg-surface-1 px-4 py-3 hover:border-text-muted/40"
              >
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium">{investigation.name}</span>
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
      </section>
    </div>
  );
}
