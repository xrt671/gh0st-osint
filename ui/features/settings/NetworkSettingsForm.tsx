import { type FormEvent, useEffect, useState } from "react";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { fieldError, useErrorMessage } from "../../lib/errors";
import { useNetworkSettings, useSaveNetworkSettings } from "../../lib/queries";
import type { NetworkSettings } from "../../lib/types";

const PROVIDERS = ["cloudflare", "quad9", "google"] as const;

export function NetworkSettingsForm() {
  const { t } = useI18n();
  const message = useErrorMessage();
  const current = useNetworkSettings();
  const save = useSaveNetworkSettings();
  const [draft, setDraft] = useState<NetworkSettings | null>(null);

  useEffect(() => {
    if (current.data && !draft) setDraft(current.data);
  }, [current.data, draft]);

  if (current.isError) {
    return (
      <div className="px-5 py-4">
        <Notice tone="error">{message(current.error)}</Notice>
      </div>
    );
  }
  if (!draft) return <p className="px-5 py-4 text-[13px] text-text-muted">{t("common.loading")}</p>;

  const proxyError = fieldError(save.error, "proxyUrl");
  const submit = (event: FormEvent) => {
    event.preventDefault();
    save.mutate({ ...draft, proxyUrl: draft.proxyUrl?.trim() || null }, { onSuccess: setDraft });
  };

  return (
    <form onSubmit={submit} className="space-y-4 px-5 py-4">
      <div className="flex items-start justify-between gap-6">
        <div>
          <label htmlFor="doh" className="text-[13px] font-medium">
            {t("settings.doh")}
          </label>
          <p className="mt-0.5 text-[12px] text-text-muted">{t("settings.doh.hint")}</p>
        </div>
        <select
          id="doh"
          value={draft.dohProvider}
          onChange={(e) =>
            setDraft({ ...draft, dohProvider: e.target.value as NetworkSettings["dohProvider"] })
          }
          className="h-8 rounded border border-border bg-field px-2 text-[13px] outline-none focus:border-text-muted focus:ring-2 focus:ring-text-muted/15"
        >
          {PROVIDERS.map((p) => (
            <option key={p} value={p}>
              {t(`settings.doh.${p}`)}
            </option>
          ))}
        </select>
      </div>

      <div className="space-y-1.5">
        <label htmlFor="proxy" className="text-[13px] font-medium">
          {t("settings.proxy")}
        </label>
        <input
          id="proxy"
          value={draft.proxyUrl ?? ""}
          onChange={(e) => setDraft({ ...draft, proxyUrl: e.target.value })}
          placeholder={t("settings.proxy.placeholder")}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={Boolean(proxyError)}
          className={`h-9 w-full rounded border bg-field px-3 font-mono text-[13px] outline-none focus:border-text-muted focus:ring-2 focus:ring-text-muted/15 ${
            proxyError ? "border-danger" : "border-border"
          }`}
        />
        <p className="text-[12px] text-text-muted">{t("settings.proxy.hint")}</p>
        {proxyError && (
          <p role="alert" className="text-[12px]">
            {message(proxyError)}
          </p>
        )}
      </div>

      {save.isSuccess && <Notice tone="success">{t("settings.networkSaved")}</Notice>}
      {save.error && !proxyError && <Notice tone="error">{message(save.error)}</Notice>}

      <div className="flex justify-end">
        <Button type="submit" variant="primary" disabled={save.isPending}>
          {t("settings.saveNetwork")}
        </Button>
      </div>
    </form>
  );
}
