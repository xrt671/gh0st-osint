import { KeyRound, Pencil, Plus, Trash2, X } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Button } from "../../components/Button";
import { TextField } from "../../components/Field";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { fieldError, useErrorMessage } from "../../lib/errors";
import {
  useCustomSources,
  useDeleteCustomSource,
  useDeleteCustomSourceKey,
  useSaveCustomSource,
  useSetCustomSourceKey,
} from "../../lib/queries";
import type {
  CustomAuth,
  CustomSource,
  CustomSourceStatus,
  IndicatorKind,
  Reliability,
} from "../../lib/types";

const KINDS: readonly IndicatorKind[] = ["ip", "domain", "hash"];
const RELIABILITY: readonly Reliability[] = ["A", "B", "C", "D", "E", "F"];
const AUTH_KINDS: readonly CustomAuth["kind"][] = ["none", "header", "bearer", "query"];
const MAX_FIELDS = 20;

const SELECT =
  "h-8 rounded border border-border bg-field px-2 text-[13px] outline-none focus:border-text-muted focus:ring-2 focus:ring-text-muted/15";
const INPUT =
  "h-8 min-w-0 rounded border border-border bg-field px-2 font-mono text-[12px] outline-none focus:border-text-muted focus:ring-2 focus:ring-text-muted/15";

function emptySource(): CustomSource {
  return {
    id: null,
    name: "",
    urlTemplate: "https://",
    kinds: ["ip"],
    auth: { kind: "header", name: "x-apikey" },
    reliability: "F",
    fields: [],
  };
}

/**
 * Fuentes personalizadas: cualquier API HTTPS que devuelva JSON se puede consultar desde
 * Threat Intelligence. La clave va al llavero del sistema; la interfaz nunca la recibe.
 */
export function CustomSourcesSettings() {
  const { t } = useI18n();
  const message = useErrorMessage();
  const sources = useCustomSources();
  const [editing, setEditing] = useState<CustomSource | null>(null);

  return (
    <div className="space-y-4 px-5 py-4 text-[13px]">
      <p className="text-[12px] text-text-muted">{t("settings.custom.hint")}</p>
      {sources.isError && <Notice tone="error">{message(sources.error)}</Notice>}
      {sources.data?.length === 0 && !editing && (
        <p className="text-[12px] text-text-muted">{t("settings.custom.empty")}</p>
      )}
      <ul className="space-y-3">
        {sources.data?.map((status) =>
          editing?.id === status.source.id ? null : (
            <SourceRow
              key={status.source.id}
              status={status}
              onEdit={() => setEditing(status.source)}
            />
          ),
        )}
      </ul>
      {editing ? (
        <SourceForm key={editing.id ?? "new"} initial={editing} onDone={() => setEditing(null)} />
      ) : (
        <Button
          size="sm"
          icon={<Plus aria-hidden className="size-3.5" />}
          onClick={() => setEditing(emptySource())}
        >
          {t("settings.custom.add")}
        </Button>
      )}
    </div>
  );
}

function SourceRow({ status, onEdit }: { status: CustomSourceStatus; onEdit: () => void }) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const remove = useDeleteCustomSource();
  const { source } = status;
  const id = source.id ?? 0;
  const [confirming, setConfirming] = useState(false);

  return (
    <li className="space-y-2 rounded border border-border px-3 py-2.5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="font-medium">{source.name}</span>
        <span className="flex gap-1.5">
          <Button
            variant="ghost"
            size="sm"
            icon={<Pencil aria-hidden className="size-3.5" />}
            onClick={onEdit}
          >
            {t("settings.custom.edit")}
          </Button>
          {confirming ? (
            <>
              <Button
                variant="primary"
                size="sm"
                disabled={remove.isPending}
                onClick={() => remove.mutate(id)}
              >
                {t("settings.custom.confirmDelete")}
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setConfirming(false)}>
                {t("common.cancel")}
              </Button>
            </>
          ) : (
            <Button
              variant="ghost"
              size="sm"
              icon={<Trash2 aria-hidden className="size-3.5" />}
              onClick={() => setConfirming(true)}
            >
              {t("common.delete")}
            </Button>
          )}
        </span>
      </div>
      <p className="break-all font-mono text-[11px] text-text-muted">{source.urlTemplate}</p>
      <p className="text-[11px] text-text-muted">
        {source.kinds.map((k) => t(`threat.kind.${k}`)).join(" · ")} ·{" "}
        {t("settings.custom.reliabilityShort", { value: source.reliability })} ·{" "}
        {t("settings.custom.fieldCount", { count: source.fields.length })}
      </p>
      {source.auth.kind !== "none" && <KeyForm id={id} configured={status.keyConfigured} />}
      {remove.error && <Notice tone="error">{message(remove.error)}</Notice>}
    </li>
  );
}

function KeyForm({ id, configured }: { id: number; configured: boolean }) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const save = useSetCustomSourceKey();
  const remove = useDeleteCustomSourceKey();
  const [value, setValue] = useState("");
  const busy = save.isPending || remove.isPending;
  const error = save.error ?? remove.error;
  const inputId = `custom-key-${id}`;

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!value.trim() || busy) return;
    save.mutate({ id, value }, { onSuccess: () => setValue("") });
  };

  return (
    <form onSubmit={submit} className="space-y-1.5" noValidate>
      <label htmlFor={inputId} className="flex items-center gap-1.5 text-[12px] text-text-muted">
        <KeyRound aria-hidden className="size-3.5" />
        {configured ? t("settings.apiKeys.configured") : t("settings.apiKeys.missing")}
      </label>
      <div className="flex gap-2">
        <input
          id={inputId}
          type="password"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          autoComplete="off"
          spellCheck={false}
          placeholder={
            configured ? t("settings.apiKeys.replace") : t("settings.apiKeys.placeholder")
          }
          className={`${INPUT} flex-1`}
        />
        <Button type="submit" variant="primary" size="sm" disabled={busy || !value.trim()}>
          {t("common.save")}
        </Button>
        {configured && (
          <Button variant="ghost" size="sm" disabled={busy} onClick={() => remove.mutate(id)}>
            {t("settings.custom.deleteKey")}
          </Button>
        )}
      </div>
      {error && <Notice tone="error">{message(error)}</Notice>}
    </form>
  );
}

function SourceForm({ initial, onDone }: { initial: CustomSource; onDone: () => void }) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const save = useSaveCustomSource();
  const [draft, setDraft] = useState<CustomSource>(initial);
  const set = (patch: Partial<CustomSource>) => setDraft((d) => ({ ...d, ...patch }));
  const error = save.error;
  const errorFor = (field: string) => (fieldError(error, field) ? message(error) : null);
  const otherError =
    error && !["name", "urlTemplate", "kinds", "auth", "fields"].some((f) => fieldError(error, f));

  const setAuthKind = (kind: CustomAuth["kind"]) => {
    const auth: CustomAuth =
      kind === "header"
        ? { kind, name: "x-apikey" }
        : kind === "query"
          ? { kind, param: "key" }
          : { kind };
    set({ auth });
  };
  const toggleKind = (kind: IndicatorKind, on: boolean) =>
    set({ kinds: on ? [...draft.kinds, kind] : draft.kinds.filter((k) => k !== kind) });
  const setField = (index: number, patch: Partial<{ label: string; pointer: string }>) =>
    set({ fields: draft.fields.map((f, i) => (i === index ? { ...f, ...patch } : f)) });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (save.isPending) return;
    save.mutate(draft, { onSuccess: onDone });
  };

  return (
    <form
      onSubmit={submit}
      className="space-y-4 rounded border border-border px-4 py-3"
      noValidate
      aria-label={draft.id === null ? t("settings.custom.add") : t("settings.custom.edit")}
    >
      <TextField
        label={t("settings.custom.name")}
        value={draft.name}
        onChange={(name) => set({ name })}
        maxLength={60}
        placeholder="urlscan.io"
        error={errorFor("name")}
        autoFocus
      />
      <TextField
        label={t("settings.custom.url")}
        value={draft.urlTemplate}
        onChange={(urlTemplate) => set({ urlTemplate })}
        maxLength={1000}
        placeholder="https://api.example.com/v1/{kind}/{indicator}"
        hint={t("settings.custom.url.hint")}
        error={errorFor("urlTemplate")}
      />

      <fieldset className="space-y-1.5">
        <legend className="mb-1 text-[13px] font-medium">{t("settings.custom.kinds")}</legend>
        <div className="flex gap-4">
          {KINDS.map((kind) => (
            <label key={kind} className="flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={draft.kinds.includes(kind)}
                onChange={(e) => toggleKind(kind, e.target.checked)}
              />
              {t(`threat.kind.${kind}`)}
            </label>
          ))}
        </div>
        {errorFor("kinds") && <p className="text-[12px]">{errorFor("kinds")}</p>}
      </fieldset>

      <div className="space-y-1.5">
        <label htmlFor="custom-auth" className="text-[13px] font-medium">
          {t("settings.custom.auth")}
        </label>
        <div className="flex flex-wrap gap-2">
          <select
            id="custom-auth"
            value={draft.auth.kind}
            onChange={(e) => setAuthKind(e.target.value as CustomAuth["kind"])}
            className={SELECT}
          >
            {AUTH_KINDS.map((kind) => (
              <option key={kind} value={kind}>
                {t(`settings.custom.auth.${kind}`)}
              </option>
            ))}
          </select>
          {draft.auth.kind === "header" && (
            <input
              aria-label={t("settings.custom.auth.headerName")}
              value={draft.auth.name}
              maxLength={64}
              onChange={(e) => set({ auth: { kind: "header", name: e.target.value } })}
              className={`${INPUT} w-48`}
            />
          )}
          {draft.auth.kind === "query" && (
            <input
              aria-label={t("settings.custom.auth.queryParam")}
              value={draft.auth.param}
              maxLength={64}
              onChange={(e) => set({ auth: { kind: "query", param: e.target.value } })}
              className={`${INPUT} w-48`}
            />
          )}
        </div>
        <p className="text-[12px] text-text-muted">
          {errorFor("auth") ?? t("settings.custom.auth.hint")}
        </p>
      </div>

      <div className="space-y-1.5">
        <label htmlFor="custom-reliability" className="text-[13px] font-medium">
          {t("settings.custom.reliability")}
        </label>
        <select
          id="custom-reliability"
          value={draft.reliability}
          onChange={(e) => set({ reliability: e.target.value as Reliability })}
          className={`${SELECT} block`}
        >
          {RELIABILITY.map((r) => (
            <option key={r} value={r}>
              {t(`settings.custom.reliability.${r}`)}
            </option>
          ))}
        </select>
      </div>

      <fieldset className="space-y-2">
        <legend className="mb-1 text-[13px] font-medium">{t("settings.custom.fields")}</legend>
        <p className="text-[12px] text-text-muted">{t("settings.custom.fields.hint")}</p>
        {draft.fields.map((field, index) => (
          // biome-ignore lint/suspicious/noArrayIndexKey: filas editables sin identificador propio
          <div key={index} className="flex gap-2">
            <input
              aria-label={t("settings.custom.fieldLabel")}
              placeholder={t("settings.custom.fieldLabel")}
              value={field.label}
              maxLength={60}
              onChange={(e) => setField(index, { label: e.target.value })}
              className={`${INPUT} w-40 font-sans`}
            />
            <input
              aria-label={t("settings.custom.fieldPointer")}
              placeholder="/data/attributes/reputation"
              value={field.pointer}
              maxLength={300}
              onChange={(e) => setField(index, { pointer: e.target.value })}
              className={`${INPUT} flex-1`}
            />
            <Button
              variant="ghost"
              size="sm"
              aria-label={t("settings.custom.removeField")}
              icon={<X aria-hidden className="size-3.5" />}
              onClick={() => set({ fields: draft.fields.filter((_, i) => i !== index) })}
            />
          </div>
        ))}
        {draft.fields.length < MAX_FIELDS && (
          <Button
            size="sm"
            variant="ghost"
            icon={<Plus aria-hidden className="size-3.5" />}
            onClick={() => set({ fields: [...draft.fields, { label: "", pointer: "/" }] })}
          >
            {t("settings.custom.addField")}
          </Button>
        )}
        {errorFor("fields") && <p className="text-[12px]">{errorFor("fields")}</p>}
      </fieldset>

      <p className="text-[11px] text-text-muted">{t("settings.custom.privacy")}</p>
      {otherError && <Notice tone="error">{message(error)}</Notice>}
      <div className="flex gap-2">
        <Button type="submit" variant="primary" size="sm" disabled={save.isPending}>
          {t("common.save")}
        </Button>
        <Button variant="ghost" size="sm" onClick={onDone}>
          {t("common.cancel")}
        </Button>
      </div>
    </form>
  );
}
