import { Download, RefreshCw } from "lucide-react";
import { useUiStore } from "../../app/ui-store";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useEngineInfo } from "../../lib/engine";
import { useErrorMessage } from "../../lib/errors";
import { useCheckForUpdate, useInstallUpdate } from "../../lib/queries";

/**
 * Versión instalada y actualizaciones. Por defecto GH0ST comprueba al arrancar (desactivable
 * aquí) y siempre se puede comprobar a mano. Instalar requiere confirmación y el paquete se
 * verifica con la firma antes de instalarse.
 */
export function UpdateSettings() {
  const { t, formatDateTime } = useI18n();
  const message = useErrorMessage();
  const engine = useEngineInfo();
  const check = useCheckForUpdate();
  const install = useInstallUpdate();
  const info = engine.data;
  const update = useUiStore((s) => s.availableUpdate);
  const autoUpdateCheck = useUiStore((s) => s.autoUpdateCheck);
  const setAutoUpdateCheck = useUiStore((s) => s.setAutoUpdateCheck);
  const busy = check.isPending || install.isPending;
  const error = check.error ?? install.error;

  return (
    <div className="space-y-3 px-5 py-4 text-[13px]">
      <dl className="grid grid-cols-[120px_1fr] gap-x-4 gap-y-1.5">
        <dt className="text-text-muted">{t("settings.update.version")}</dt>
        <dd className="font-mono text-[12px]">{info?.version ?? "—"}</dd>
      </dl>

      {info && !info.updaterEnabled ? (
        <p className="text-[12px] text-text-muted">
          {t(
            info.updaterBlock === "unpackaged"
              ? "settings.update.unpackaged"
              : "settings.update.managed",
          )}
        </p>
      ) : (
        <>
          <label className="flex cursor-pointer items-start gap-2.5">
            <input
              type="checkbox"
              checked={autoUpdateCheck}
              onChange={(e) => setAutoUpdateCheck(e.target.checked)}
              className="mt-0.5"
            />
            <span>{t("settings.update.auto")}</span>
          </label>
          <p className="text-[12px] text-text-muted">{t("settings.update.hint")}</p>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              disabled={busy || !info}
              icon={<RefreshCw aria-hidden className="size-3.5" />}
              onClick={() => check.mutate()}
            >
              {check.isPending ? t("settings.update.checking") : t("settings.update.check")}
            </Button>
          </div>

          {check.isSuccess && check.data === null && (
            <Notice tone="success">{t("settings.update.upToDate")}</Notice>
          )}
          {update && (
            <div className="space-y-2 rounded border border-border bg-bg px-4 py-3">
              <p>
                {t("settings.update.available", { version: update.version })}
                {update.date && (
                  <span className="ml-2 text-text-muted">{formatDateTime(update.date)}</span>
                )}
              </p>
              {update.notes && (
                <pre className="max-h-40 overflow-auto whitespace-pre-wrap font-sans text-[12px] text-text-muted">
                  {update.notes}
                </pre>
              )}
              <Button
                variant="primary"
                size="sm"
                disabled={busy}
                icon={<Download aria-hidden className="size-3.5" />}
                onClick={() => install.mutate()}
              >
                {install.isPending ? t("settings.update.installing") : t("settings.update.install")}
              </Button>
              <p className="text-[11px] text-text-muted">{t("settings.update.installHint")}</p>
            </div>
          )}
        </>
      )}

      {error && <Notice tone="error">{message(error)}</Notice>}
    </div>
  );
}
