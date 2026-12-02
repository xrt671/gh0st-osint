import { useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Channel } from "@tauri-apps/api/core";
import { FileSearch } from "lucide-react";
import { useState } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { commands } from "../../bindings";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { hasKey, useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { call, type EngineError } from "../../lib/engine";
import { useErrorMessage } from "../../lib/errors";
import { keys, useMetadataDocuments } from "../../lib/queries";
import type { InvestigationSummary, MetadataFileResult, MetadataProgress } from "../../lib/types";
import { MetadataResults } from "./MetadataResults";

const SECTION = SECTIONS.find((s) => s.id === "metadata") ?? SECTIONS[0];

export function MetadataPage() {
  const { t } = useI18n();
  const active = useActiveInvestigation();

  return (
    <div className="px-8 py-8">
      <PageHeader section={SECTION} />
      {active ? (
        <Workspace key={active.id} investigation={active} />
      ) : (
        <div className="max-w-md">
          <Notice tone="info">
            {t("metadata.needInvestigation")}{" "}
            <Link to="/investigations" className="underline">
              {t("domain.goInvestigations")}
            </Link>
          </Notice>
        </div>
      )}
    </div>
  );
}

function Workspace({ investigation }: { investigation: InvestigationSummary }) {
  const { t, formatDateTime } = useI18n();
  const message = useErrorMessage();
  const client = useQueryClient();
  const documents = useMetadataDocuments(investigation.id);
  const [viewing, setViewing] = useState<string | null>(null);
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<MetadataProgress | null>(null);
  const [results, setResults] = useState<MetadataFileResult[] | null>(null);
  const [error, setError] = useState<EngineError | null>(null);

  const analyze = async () => {
    setRunning(true);
    setError(null);
    setProgress(null);
    const channel = new Channel<MetadataProgress>();
    channel.onmessage = setProgress;
    try {
      const batch = await call(
        commands.analyzeMetadataFiles(investigation.id, t("metadata.dialogTitle"), channel),
      );
      if (batch) {
        setResults(batch);
        const first = batch.find((r) => r.sha256);
        if (first?.sha256) setViewing(first.sha256);
      }
    } catch (e) {
      setError(e as EngineError);
    } finally {
      setRunning(false);
      setProgress(null);
      void client.invalidateQueries({ queryKey: keys.investigation(investigation.id) });
    }
  };

  return (
    <div className="grid grid-cols-[320px_1fr] gap-8">
      <aside className="space-y-5">
        <section className="space-y-3">
          <p className="text-[12px] leading-relaxed text-text-muted">{t("metadata.privacy")}</p>
          <Button onClick={() => void analyze()} disabled={running}>
            <FileSearch aria-hidden className="size-4" />
            {running ? t("metadata.analyzing") : t("metadata.choose")}
          </Button>
          <p className="text-[11px] text-text-muted">{t("metadata.formats")}</p>
          {running && progress && (
            <p role="status" className="text-[12px]">
              {t("metadata.progress", {
                current: progress.index + 1,
                total: progress.total,
                name: progress.name,
              })}
            </p>
          )}
          {error && <Notice tone="error">{message(error)}</Notice>}
          {results && <BatchResults results={results} onOpen={setViewing} />}
        </section>

        <section>
          <h3 className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("metadata.documents")}
          </h3>
          {documents.data?.length === 0 && (
            <p className="text-[12px] text-text-muted">{t("metadata.noDocuments")}</p>
          )}
          <ul className="space-y-1">
            {documents.data?.map((doc) => (
              <li key={doc.entityId}>
                <button
                  type="button"
                  onClick={() => setViewing(doc.canonical)}
                  className={`w-full rounded px-2 py-1.5 text-left hover:bg-surface-1 ${
                    viewing === doc.canonical ? "bg-surface-1" : ""
                  }`}
                >
                  <span className="block truncate text-[12px]">{doc.value}</span>
                  <span className="block text-[11px] text-text-muted">
                    {formatDateTime(doc.lastRunAt)}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      </aside>

      <section className="min-w-0">
        {viewing ? (
          <MetadataResults investigationId={investigation.id} sha256={viewing} />
        ) : (
          <p className="text-[13px] text-text-muted">{t("metadata.empty")}</p>
        )}
      </section>
    </div>
  );
}

function BatchResults({
  results,
  onOpen,
}: {
  results: MetadataFileResult[];
  onOpen: (sha256: string) => void;
}) {
  const { t } = useI18n();
  const failed = results.filter((r) => r.error).length;
  return (
    <div className="rounded border border-border">
      <p className="border-b border-border px-3 py-2 text-[12px]">
        {t("metadata.batch", { done: results.length - failed, failed })}
      </p>
      <ul className="max-h-60 overflow-auto">
        {results.map((result, index) => {
          const errorKey = `metadata.error.${result.error}`;
          const statusKey = `domain.status.${result.status}`;
          return (
            // biome-ignore lint/suspicious/noArrayIndexKey: un lote puede repetir nombres.
            <li key={index} className="px-3 py-1.5 text-[12px]">
              {result.sha256 ? (
                <button
                  type="button"
                  onClick={() => result.sha256 && onOpen(result.sha256)}
                  className="w-full text-left hover:underline"
                >
                  <span className="block truncate">{result.name}</span>
                  <span className="block text-[11px] text-text-muted">
                    {hasKey(statusKey) ? t(statusKey) : result.status}
                  </span>
                </button>
              ) : (
                <>
                  <span className="block truncate">{result.name}</span>
                  <span className="block text-[11px] text-accent-hover">
                    {hasKey(errorKey) ? t(errorKey) : result.error}
                  </span>
                </>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}
