import { Link, useNavigate } from "@tanstack/react-router";
import { Copy, Download, FileWarning, FolderOpen, Plus, Trash2, Upload } from "lucide-react";
import { useState } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { useUiStore } from "../../app/ui-store";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { OpsecBadge } from "../../components/OpsecBadge";
import { useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useImportInvestigation, useInvestigations } from "../../lib/queries";
import type { InvestigationSummary } from "../../lib/types";
import { useInvestigationActions } from "./useInvestigationActions";

const SECTION = SECTIONS[2];

export function InvestigationsPage() {
  const { t } = useI18n();
  const message = useErrorMessage();
  const navigate = useNavigate();
  const setActive = useUiStore((s) => s.setActiveInvestigation);
  const list = useInvestigations();
  const importer = useImportInvestigation();
  const actions = useInvestigationActions();
  const [imported, setImported] = useState<string | null>(null);

  const runImport = () => {
    setImported(null);
    importer.mutate(
      { dialogTitle: t("inv.dialog.import") },
      { onSuccess: (summary) => summary && setImported(summary.name) },
    );
  };

  return (
    <div className="mx-auto max-w-6xl px-10 py-10">
      <PageHeader
        section={SECTION}
        actions={
          <>
            <Button
              icon={<Upload aria-hidden className="size-4" />}
              onClick={runImport}
              disabled={importer.isPending}
            >
              {importer.isPending ? t("inv.list.importing") : t("inv.list.import")}
            </Button>
            <Button
              variant="primary"
              icon={<Plus aria-hidden className="size-4" />}
              onClick={() => void navigate({ to: "/investigations/new" })}
            >
              {t("inv.list.new")}
            </Button>
          </>
        }
      />

      <div className="mb-4 space-y-2">
        {imported && <Notice tone="success">{t("inv.list.imported", { name: imported })}</Notice>}
        {importer.error && <Notice tone="error">{message(importer.error)}</Notice>}
        {actions.elements}
      </div>

      {list.isPending && <p className="text-text-muted">{t("common.loading")}</p>}
      {list.isError && <Notice tone="error">{message(list.error)}</Notice>}
      {list.data?.length === 0 && (
        <div className="rounded-md border border-dashed border-border px-6 py-12 text-center">
          <p className="font-medium">{t("inv.list.empty")}</p>
          <p className="mt-1 text-[13px] text-text-muted">{t("inv.list.emptyHint")}</p>
        </div>
      )}

      {list.data && list.data.length > 0 && (
        <div className="overflow-hidden rounded-md border border-border">
          <table className="w-full text-[13px]">
            <thead className="bg-surface-1 text-left text-[11px] uppercase tracking-wider text-text-muted">
              <tr>
                <th className="px-4 py-2.5 font-medium">{t("inv.list.col.name")}</th>
                <th className="px-4 py-2.5 font-medium">{t("inv.list.col.opsec")}</th>
                <th className="px-4 py-2.5 font-medium">{t("inv.list.col.updated")}</th>
                <th className="px-4 py-2.5 font-medium">{t("inv.list.col.opened")}</th>
                <th className="px-4 py-2.5 text-right font-medium">{t("inv.list.col.actions")}</th>
              </tr>
            </thead>
            <tbody>
              {list.data.map((investigation) => (
                <Row
                  key={investigation.id}
                  investigation={investigation}
                  onOpen={() => setActive(investigation.id)}
                  actions={actions}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function Row({
  investigation,
  onOpen,
  actions,
}: {
  investigation: InvestigationSummary;
  onOpen: () => void;
  actions: ReturnType<typeof useInvestigationActions>;
}) {
  const { t, formatDateTime } = useI18n();
  const target = { id: investigation.id, name: investigation.name };
  const missing = investigation.fileMissing;

  return (
    <tr className="border-t border-border hover:bg-surface-1/60">
      <td className="max-w-md px-4 py-3">
        {missing ? (
          <span className="font-medium text-text-muted">{investigation.name}</span>
        ) : (
          <Link
            to="/investigations/$investigationId"
            params={{ investigationId: investigation.id }}
            onClick={onOpen}
            className="font-medium hover:underline"
          >
            {investigation.name}
          </Link>
        )}
        <p className="mt-0.5 truncate text-[12px] text-text-muted">{investigation.objective}</p>
        {missing && (
          <p className="mt-1 flex items-center gap-1 text-[12px] text-text">
            <FileWarning aria-hidden className="size-3.5 text-accent-hover" />
            {t("inv.list.fileMissing")}
          </p>
        )}
      </td>
      <td className="px-4 py-3">
        <OpsecBadge profile={investigation.opsecProfile} />
      </td>
      <td className="px-4 py-3 whitespace-nowrap text-text-muted">
        {formatDateTime(investigation.updatedAt)}
      </td>
      <td className="px-4 py-3 whitespace-nowrap text-text-muted">
        {formatDateTime(investigation.lastOpenedAt)}
      </td>
      <td className="px-4 py-3">
        <div className="flex justify-end gap-1">
          {!missing && (
            <>
              <Link
                to="/investigations/$investigationId"
                params={{ investigationId: investigation.id }}
                onClick={onOpen}
                aria-label={`${t("inv.action.open")}: ${investigation.name}`}
                title={t("inv.action.open")}
                className="flex size-7 items-center justify-center rounded text-text-muted hover:bg-surface-2 hover:text-text"
              >
                <FolderOpen aria-hidden className="size-4" />
              </Link>
              <IconAction
                label={t("inv.action.duplicate")}
                name={investigation.name}
                onClick={() => actions.duplicate(target)}
              >
                <Copy aria-hidden className="size-4" />
              </IconAction>
              <IconAction
                label={t("inv.action.export")}
                name={investigation.name}
                onClick={() => actions.exportInvestigation(target)}
                disabled={actions.exporting}
              >
                <Download aria-hidden className="size-4" />
              </IconAction>
            </>
          )}
          <IconAction
            label={t("inv.action.delete")}
            name={investigation.name}
            onClick={() => actions.remove(target)}
          >
            <Trash2 aria-hidden className="size-4" />
          </IconAction>
        </div>
      </td>
    </tr>
  );
}

function IconAction({
  label,
  name,
  onClick,
  disabled,
  children,
}: {
  label: string;
  name: string;
  onClick: () => void;
  disabled?: boolean;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={`${label}: ${name}`}
      title={label}
      onClick={onClick}
      disabled={disabled}
      className="flex size-7 items-center justify-center rounded text-text-muted hover:bg-surface-2 hover:text-text disabled:opacity-40"
    >
      {children}
    </button>
  );
}
