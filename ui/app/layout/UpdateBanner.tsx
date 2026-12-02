import { useRouterState } from "@tanstack/react-router";
import { Download, X } from "lucide-react";
import { useEffect } from "react";
import { Button } from "../../components/Button";
import { useI18n } from "../../i18n";
import { useEngineInfo } from "../../lib/engine";
import { useErrorMessage } from "../../lib/errors";
import { useCheckForUpdate, useInstallUpdate } from "../../lib/queries";
import { useUiStore } from "../ui-store";

/**
 * Comprueba una vez por arranque si hay versión nueva (si el usuario no lo ha desactivado en
 * Settings) y, si la hay, muestra un aviso. Instalar siempre requiere pulsar el botón.
 * Un fallo de la comprobación automática no se muestra: se reintenta en el siguiente arranque.
 */
export function UpdateBanner() {
  const { t } = useI18n();
  const message = useErrorMessage();
  const engine = useEngineInfo();
  const check = useCheckForUpdate();
  const install = useInstallUpdate();
  const autoUpdateCheck = useUiStore((s) => s.autoUpdateCheck);
  const update = useUiStore((s) => s.availableUpdate);
  const dismissed = useUiStore((s) => s.updateBannerDismissed);
  const dismiss = useUiStore((s) => s.dismissUpdateBanner);
  const onSettings = useRouterState({ select: (s) => s.location.pathname === "/settings" });
  const updaterEnabled = engine.data?.updaterEnabled === true;
  const { mutate } = check;

  useEffect(() => {
    if (!updaterEnabled || !autoUpdateCheck) return;
    const ui = useUiStore.getState();
    if (ui.startupUpdateChecked) return;
    useUiStore.setState({ startupUpdateChecked: true });
    mutate();
  }, [updaterEnabled, autoUpdateCheck, mutate]);

  // En Settings la sección Actualizaciones ya muestra la versión y el botón.
  if (!update || dismissed || !updaterEnabled || onSettings) return null;

  return (
    <div
      role="status"
      className="flex flex-wrap items-center gap-3 border-border border-b bg-surface-1 px-5 py-2 text-[13px]"
    >
      <Download aria-hidden className="size-4 shrink-0 text-text-muted" />
      <span className="min-w-0 flex-1">
        {t("update.banner", { version: update.version })}
        {install.error && <span className="ml-2 text-accent-hover">{message(install.error)}</span>}
      </span>
      <Button
        variant="primary"
        size="sm"
        disabled={install.isPending}
        onClick={() => install.mutate()}
      >
        {install.isPending ? t("settings.update.installing") : t("settings.update.install")}
      </Button>
      <button
        type="button"
        aria-label={t("update.later")}
        title={t("update.later")}
        disabled={install.isPending}
        onClick={dismiss}
        className="rounded p-1 text-text-muted hover:bg-surface-2 hover:text-text"
      >
        <X aria-hidden className="size-4" />
      </button>
    </div>
  );
}
