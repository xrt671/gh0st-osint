import { Link, useNavigate, useParams } from "@tanstack/react-router";
import { ArrowLeft, Copy, Download, Pencil, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { useUiStore } from "../../app/ui-store";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { OpsecBadge } from "../../components/OpsecBadge";
import { type MessageKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useInvestigation, useUpdateInvestigation } from "../../lib/queries";
import type { InvestigationDetail } from "../../lib/types";
import { InferenceTab } from "../inference/InferenceTab";
import { ActivityTab } from "./ActivityTab";
import { InvestigationForm } from "./InvestigationForm";
import { NotesTab } from "./NotesTab";
import { useInvestigationActions } from "./useInvestigationActions";

type Tab = "overview" | "notes" | "inference" | "activity";

export function InvestigationDetailPage() {
  const { investigationId } = useParams({ from: "/investigations/$investigationId" });
  const { t } = useI18n();
  const message = useErrorMessage();
  const navigate = useNavigate();
  const setActive = useUiStore((s) => s.setActiveInvestigation);
  const detail = useInvestigation(investigationId);
  const actions = useInvestigationActions({
    afterDelete: () => void navigate({ to: "/investigations" }),
  });
  const [tab, setTab] = useState<Tab>("overview");
  const [editing, setEditing] = useState(false);

  useEffect(() => {
    if (detail.data) setActive(investigationId);
  }, [detail.data, investigationId, setActive]);

  if (detail.isPending) {
    return <p className="px-10 py-10 text-text-muted">{t("common.loading")}</p>;
  }
  if (detail.isError) {
    return (
      <div className="mx-auto max-w-4xl space-y-4 px-10 py-10">
        <BackLink />
        <Notice tone="error">{message(detail.error)}</Notice>
      </div>
    );
  }

  const { meta, stats } = detail.data;
  const target = { id: meta.id, name: meta.name };

  return (
    <div className="mx-auto max-w-4xl px-10 py-8">
      <BackLink />

      <header className="mt-4 mb-6 flex items-start gap-4">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-3">
            <h1 className="truncate text-xl font-semibold">{meta.name}</h1>
            <OpsecBadge profile={meta.opsecProfile} />
          </div>
          <p className="mt-1 whitespace-pre-line text-text-muted">{meta.objective}</p>
        </div>
        <div className="flex shrink-0 gap-1.5">
          <Button size="sm" icon={<Pencil className="size-3.5" />} onClick={() => setEditing(true)}>
            {t("common.edit")}
          </Button>
          <Button
            size="sm"
            icon={<Copy className="size-3.5" />}
            onClick={() => actions.duplicate(target)}
          >
            {t("inv.action.duplicate")}
          </Button>
          <Button
            size="sm"
            icon={<Download className="size-3.5" />}
            onClick={() => actions.exportInvestigation(target)}
            disabled={actions.exporting}
          >
            {t("inv.action.export")}
          </Button>
          <Button
            size="sm"
            variant="danger"
            icon={<Trash2 className="size-3.5" />}
            onClick={() => actions.remove(target)}
          >
            {t("inv.action.delete")}
          </Button>
        </div>
      </header>

      <div className="mb-4 space-y-2">{actions.elements}</div>

      {editing ? (
        <EditPanel detail={detail.data} onClose={() => setEditing(false)} />
      ) : (
        <>
          <div role="tablist" className="mb-6 flex gap-1 border-b border-border">
            <TabButton
              id="overview"
              current={tab}
              onSelect={setTab}
              label="inv.detail.tab.overview"
            />
            <TabButton
              id="notes"
              current={tab}
              onSelect={setTab}
              label="inv.detail.tab.notes"
              count={stats.notes}
            />
            <TabButton
              id="inference"
              current={tab}
              onSelect={setTab}
              label="inv.detail.tab.inference"
            />
            <TabButton
              id="activity"
              current={tab}
              onSelect={setTab}
              label="inv.detail.tab.activity"
              count={stats.activityEntries}
            />
          </div>
          <div role="tabpanel">
            {tab === "overview" && <Overview detail={detail.data} />}
            {tab === "notes" && <NotesTab investigationId={meta.id} />}
            {tab === "inference" && <InferenceTab investigationId={meta.id} />}
            {tab === "activity" && <ActivityTab investigationId={meta.id} />}
          </div>
        </>
      )}
    </div>
  );
}

function BackLink() {
  return (
    <Link
      to="/investigations"
      className="inline-flex items-center gap-1 text-[12px] text-text-muted hover:text-text"
    >
      <ArrowLeft aria-hidden className="size-3.5" />
      Investigations
    </Link>
  );
}

function TabButton({
  id,
  current,
  onSelect,
  label,
  count,
}: {
  id: Tab;
  current: Tab;
  onSelect: (tab: Tab) => void;
  label: MessageKey;
  count?: number;
}) {
  const { t } = useI18n();
  const selected = id === current;
  return (
    <button
      type="button"
      role="tab"
      aria-selected={selected}
      onClick={() => onSelect(id)}
      className={`-mb-px border-b-2 px-3 py-2 text-[13px] ${
        selected
          ? "border-accent font-medium text-text"
          : "border-transparent text-text-muted hover:text-text"
      }`}
    >
      {t(label)}
      {count !== undefined && (
        <span className="ml-1.5 font-mono text-[11px] text-text-muted">{count}</span>
      )}
    </button>
  );
}

function Overview({ detail }: { detail: InvestigationDetail }) {
  const { t, formatDateTime, formatBytes } = useI18n();
  const { meta, stats } = detail;
  const counters: [MessageKey, number][] = [
    ["inv.detail.stat.entities", stats.entities],
    ["inv.detail.stat.relationships", stats.relationships],
    ["inv.detail.stat.observations", stats.observations],
    ["inv.detail.stat.sources", stats.sources],
    ["inv.detail.stat.notes", stats.notes],
    ["inv.detail.stat.activity", stats.activityEntries],
  ];
  const metadata: [MessageKey, string][] = [
    ["inv.detail.meta.id", meta.id],
    ["inv.detail.meta.created", formatDateTime(meta.createdAt)],
    ["inv.detail.meta.updated", formatDateTime(meta.updatedAt)],
    ["inv.detail.meta.createdWith", `GH0ST ${meta.createdWith}`],
    ["inv.detail.meta.file", detail.filePath],
    ["inv.detail.meta.size", formatBytes(detail.fileSizeBytes)],
  ];

  return (
    <div className="space-y-6">
      <section>
        <p className="whitespace-pre-line text-[13px] leading-relaxed">
          {meta.description || (
            <span className="text-text-muted">{t("inv.detail.noDescription")}</span>
          )}
        </p>
      </section>

      <section>
        <h2 className="mb-2 text-[11px] font-medium uppercase tracking-[0.16em] text-text-muted">
          {t("inv.detail.stats")}
        </h2>
        <dl className="grid grid-cols-3 gap-px overflow-hidden rounded-md border border-border bg-border">
          {counters.map(([label, value]) => (
            <div key={label} className="bg-surface-1 px-4 py-3">
              <dt className="text-[12px] text-text-muted">{t(label)}</dt>
              <dd className="mt-1 font-mono text-lg">{value}</dd>
            </div>
          ))}
        </dl>
        {stats.entities === 0 && (
          <p className="mt-2 text-[12px] text-text-muted">{t("inv.detail.collectionPending")}</p>
        )}
      </section>

      <section>
        <h2 className="mb-2 text-[11px] font-medium uppercase tracking-[0.16em] text-text-muted">
          {t("inv.detail.metadata")}
        </h2>
        <dl className="grid grid-cols-[140px_1fr] gap-x-4 gap-y-2 text-[13px]">
          {metadata.map(([label, value]) => (
            <div key={label} className="contents">
              <dt className="text-text-muted">{t(label)}</dt>
              <dd className="break-all font-mono text-[12px] leading-5">{value}</dd>
            </div>
          ))}
        </dl>
      </section>
    </div>
  );
}

function EditPanel({ detail, onClose }: { detail: InvestigationDetail; onClose: () => void }) {
  const { t } = useI18n();
  const update = useUpdateInvestigation(detail.meta.id);
  const { name, objective, description, opsecProfile } = detail.meta;

  return (
    <section className="rounded-md border border-border bg-surface-1 p-5">
      <h2 className="mb-4 text-[14px] font-semibold">{t("inv.detail.editTitle")}</h2>
      <InvestigationForm
        initial={{ name, objective, description, opsecProfile }}
        submitLabel={t("common.save")}
        submittingLabel={t("common.saving")}
        submitting={update.isPending}
        error={update.error}
        onCancel={onClose}
        onSubmit={(values) => update.mutate(values, { onSuccess: onClose })}
      />
    </section>
  );
}
