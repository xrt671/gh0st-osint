import { type FormEvent, useState } from "react";
import { Button } from "../../components/Button";
import { TextArea, TextField } from "../../components/Field";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { fieldError, useErrorMessage } from "../../lib/errors";
import type { NewInvestigation, OpsecProfile } from "../../lib/types";

/** Límites de `ghost-core` (investigation.rs). El motor vuelve a validarlos. */
export const LIMITS = { name: 120, objective: 500, description: 5_000, note: 20_000 } as const;

const PROFILES: OpsecProfile[] = ["strict", "standard", "active"];

type Field = "name" | "objective";

interface Props {
  initial: NewInvestigation;
  submitLabel: string;
  submittingLabel: string;
  submitting: boolean;
  error: unknown;
  onSubmit: (values: NewInvestigation) => void;
  onCancel?: () => void;
}

export function InvestigationForm(props: Props) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const [values, setValues] = useState<NewInvestigation>(props.initial);
  const [touched, setTouched] = useState(false);

  const set = <K extends keyof NewInvestigation>(key: K, value: NewInvestigation[K]) =>
    setValues((v) => ({ ...v, [key]: value }));

  const localError = (field: Field) =>
    touched && !values[field].trim() ? t("error.field.empty") : null;
  const serverError = (field: string) => {
    const error = fieldError(props.error, field);
    return error ? message(error) : null;
  };
  const errorFor = (field: Field) => localError(field) ?? serverError(field);

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    setTouched(true);
    if (!values.name.trim() || !values.objective.trim()) return;
    props.onSubmit(values);
  };

  const generalError =
    props.error && !fieldError(props.error, "name") && !fieldError(props.error, "objective")
      ? message(props.error)
      : null;

  return (
    <form onSubmit={onSubmit} className="space-y-5" noValidate>
      <TextField
        label={t("inv.field.name")}
        value={values.name}
        onChange={(v) => set("name", v)}
        maxLength={LIMITS.name}
        placeholder={t("inv.placeholder.name")}
        error={errorFor("name")}
        autoFocus
      />
      <TextArea
        label={t("inv.field.objective")}
        value={values.objective}
        onChange={(v) => set("objective", v)}
        maxLength={LIMITS.objective}
        placeholder={t("inv.placeholder.objective")}
        error={errorFor("objective")}
        rows={3}
      />
      <TextArea
        label={t("inv.field.description")}
        value={values.description}
        onChange={(v) => set("description", v)}
        maxLength={LIMITS.description}
        placeholder={t("inv.placeholder.description")}
        error={serverError("description")}
        optional
        rows={5}
      />

      <fieldset className="space-y-2">
        <legend className="mb-1.5 text-[13px] font-medium">{t("inv.field.opsec")}</legend>
        {PROFILES.map((profile) => (
          <label
            key={profile}
            className={`flex cursor-pointer gap-3 rounded border px-3 py-2.5 ${
              values.opsecProfile === profile
                ? "border-text-muted/60 bg-surface-2"
                : "border-border hover:border-text-muted/30"
            }`}
          >
            <input
              type="radio"
              name="opsec"
              value={profile}
              checked={values.opsecProfile === profile}
              onChange={() => set("opsecProfile", profile)}
              className="mt-1 accent-[var(--color-accent)]"
            />
            <span>
              <span className="block text-[13px] font-medium">{t(`opsec.${profile}`)}</span>
              <span className="block text-[12px] text-text-muted">
                {t(`opsec.${profile}.description`)}
              </span>
            </span>
          </label>
        ))}
      </fieldset>

      {generalError && <Notice tone="error">{generalError}</Notice>}

      <div className="flex justify-end gap-2">
        {props.onCancel && (
          <Button variant="ghost" onClick={props.onCancel}>
            {t("common.cancel")}
          </Button>
        )}
        <Button type="submit" variant="primary" disabled={props.submitting}>
          {props.submitting ? props.submittingLabel : props.submitLabel}
        </Button>
      </div>
    </form>
  );
}
