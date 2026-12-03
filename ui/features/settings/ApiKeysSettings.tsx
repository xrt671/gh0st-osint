import { KeyRound, Trash2 } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { hasKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useApiKeys, useDeleteApiKey, useSetApiKey } from "../../lib/queries";
import type { ApiKeyStatus } from "../../lib/types";

/**
 * Claves de API guardadas en el llavero del sistema. La interfaz nunca recibe el valor: solo
 * si está configurada. Escribir una clave la sustituye.
 */
export function ApiKeysSettings() {
  const { t } = useI18n();
  const message = useErrorMessage();
  const keys = useApiKeys();

  return (
    <div className="space-y-3 px-5 py-4 text-[13px]">
      <p className="text-[12px] text-text-muted">{t("settings.apiKeys.hint")}</p>
      {keys.isError && <Notice tone="error">{message(keys.error)}</Notice>}
      {keys.data?.map((status) => (
        <ApiKeyRow key={status.key} status={status} />
      ))}
    </div>
  );
}

function ApiKeyRow({ status }: { status: ApiKeyStatus }) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const save = useSetApiKey();
  const remove = useDeleteApiKey();
  const [value, setValue] = useState("");
  const [saved, setSaved] = useState(false);
  const nameKey = `settings.apiKeys.${status.key}`;
  const hintKey = `settings.apiKeys.${status.key}.hint`;
  const inputId = `api-key-${status.key}`;
  const busy = save.isPending || remove.isPending;
  const error = save.error ?? remove.error;

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!value.trim() || busy) return;
    setSaved(false);
    save.mutate(
      { key: status.key, value },
      {
        onSuccess: () => {
          setValue("");
          setSaved(true);
        },
      },
    );
  };

  return (
    <form onSubmit={submit} className="space-y-2" noValidate>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <label htmlFor={inputId} className="font-medium">
          {hasKey(nameKey) ? t(nameKey) : status.key}
        </label>
        <span className="flex items-center gap-1.5 text-[12px] text-text-muted">
          <KeyRound aria-hidden className="size-3.5" />
          {status.configured ? t("settings.apiKeys.configured") : t("settings.apiKeys.missing")}
        </span>
      </div>
      {hasKey(hintKey) && <p className="text-[12px] text-text-muted">{t(hintKey)}</p>}
      {status.error && <Notice tone="error">{t("settings.apiKeys.storeError")}</Notice>}
      <div className="flex gap-2">
        <input
          id={inputId}
          type="password"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          autoComplete="off"
          spellCheck={false}
          placeholder={
            status.configured ? t("settings.apiKeys.replace") : t("settings.apiKeys.placeholder")
          }
          className="h-8 min-w-0 flex-1 rounded border border-border bg-field px-2 font-mono text-[12px] outline-none focus:border-text-muted focus:ring-2 focus:ring-text-muted/15"
        />
        <Button type="submit" variant="primary" size="sm" disabled={busy || !value.trim()}>
          {t("common.save")}
        </Button>
        {status.configured && (
          <Button
            variant="ghost"
            size="sm"
            disabled={busy}
            icon={<Trash2 aria-hidden className="size-3.5" />}
            onClick={() => {
              setSaved(false);
              remove.mutate(status.key);
            }}
          >
            {t("common.delete")}
          </Button>
        )}
      </div>
      {saved && !error && <Notice tone="success">{t("settings.apiKeys.saved")}</Notice>}
      {error && <Notice tone="error">{message(error)}</Notice>}
    </form>
  );
}
