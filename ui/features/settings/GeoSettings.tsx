import { Download, FileUp } from "lucide-react";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useDownloadGeo, useGeoStatus, useImportGeo } from "../../lib/queries";

/** Estado, descarga e importación de la base de geolocalización local (DB-IP Lite). */
export function GeoSettings() {
  const { t, formatDateTime, formatBytes } = useI18n();
  const message = useErrorMessage();
  const status = useGeoStatus();
  const download = useDownloadGeo();
  const importDb = useImportGeo();
  const busy = download.isPending || importDb.isPending;
  const data = status.data;
  const error = download.error ?? importDb.error;
  const done = (download.isSuccess || (importDb.isSuccess && importDb.data)) && !busy;

  return (
    <div className="space-y-3 px-5 py-4 text-[13px]">
      <p className="text-[12px] text-text-muted">{t("settings.geo.hint")}</p>

      {data?.installed ? (
        <dl className="grid grid-cols-[120px_1fr] gap-x-4 gap-y-1.5">
          <dt className="text-text-muted">{t("settings.geo.database")}</dt>
          <dd className="font-mono text-[12px]">
            {data.databaseType}
            {data.origin && (
              <span className="ml-2 font-sans text-text-muted">
                (
                {t(
                  data.origin === "import"
                    ? "settings.geo.origin.import"
                    : "settings.geo.origin.download",
                )}
                )
              </span>
            )}
          </dd>
          <dt className="text-text-muted">{t("settings.geo.build")}</dt>
          <dd>{formatDateTime(data.buildDate)}</dd>
          <dt className="text-text-muted">{t("settings.geo.installed")}</dt>
          <dd>{formatDateTime(data.installedAt)}</dd>
          <dt className="text-text-muted">{t("settings.geo.size")}</dt>
          <dd>{formatBytes(data.sizeBytes)}</dd>
        </dl>
      ) : (
        <p>{t("settings.geo.notInstalled")}</p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="primary"
          size="sm"
          disabled={busy}
          icon={<Download aria-hidden className="size-3.5" />}
          onClick={() => download.mutate()}
        >
          {download.isPending
            ? t("settings.geo.downloading")
            : data?.installed
              ? t("settings.geo.update")
              : t("settings.geo.download")}
        </Button>
        <Button
          variant="secondary"
          size="sm"
          disabled={busy}
          icon={<FileUp aria-hidden className="size-3.5" />}
          onClick={() => importDb.mutate(t("settings.geo.importTitle"))}
        >
          {t("settings.geo.import")}
        </Button>
      </div>
      <p className="text-[11px] text-text-muted">{t("settings.geo.downloadHint")}</p>

      {error && (
        <Notice tone="error">
          {message(error)}
          {error.message && message(error) !== error.message && (
            <span className="mt-1 block font-mono text-[11px]">{error.message}</span>
          )}
        </Notice>
      )}
      {done && <Notice tone="info">{t("settings.geo.done")}</Notice>}

      {data && (
        <p className="text-[11px] text-text-muted">
          {data.attribution} · <span className="font-mono">{data.attributionUrl}</span>
        </p>
      )}
    </div>
  );
}
