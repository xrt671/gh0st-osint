import { Link } from "@tanstack/react-router";
import { Ban, KeyRound, Search, ShieldAlert } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { type MessageKey, useI18n } from "../../i18n";
import { fieldError, useErrorMessage } from "../../lib/errors";
import { allows, STEP_CLASS } from "../../lib/opsec";
import type { EmailRequest, OpsecProfile, SourceClass } from "../../lib/types";

const OPTIONAL_STEPS = ["mail_dns", "dkim", "breaches"] as const;
type OptionalStep = (typeof OPTIONAL_STEPS)[number];

const REQUEST_KEY = {
  mail_dns: "mailDns",
  dkim: "dkim",
  breaches: "breaches",
} as const satisfies Record<OptionalStep, keyof EmailRequest>;

const CLASS_LABEL: Record<SourceClass, MessageKey> = {
  local: "domain.class.local",
  third_party_passive: "domain.class.third_party_passive",
  target_indirect: "domain.class.target_indirect",
  target_direct: "domain.class.target_direct",
};

/** Pasos pedidos que el perfil OPSEC permite (el motor vuelve a comprobarlo). */
export function effectiveRequest(profile: OpsecProfile, request: EmailRequest): EmailRequest {
  const ok = (step: OptionalStep) =>
    request[REQUEST_KEY[step]] && allows(profile, STEP_CLASS[step]);
  return { mailDns: ok("mail_dns"), dkim: ok("dkim"), breaches: ok("breaches") };
}

interface Props {
  profile: OpsecProfile;
  request: EmailRequest;
  onRequestChange: (request: EmailRequest) => void;
  hibpConfigured: boolean;
  running: boolean;
  error: unknown;
  prefill: string | null;
  onRun: (target: string) => void;
  onCancel: () => void;
}

export function EmailForm({
  profile,
  request,
  onRequestChange,
  hibpConfigured,
  running,
  error,
  prefill,
  onRun,
  onCancel,
}: Props) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const [target, setTarget] = useState("");
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    input.current?.focus();
  }, []);
  useEffect(() => {
    if (prefill) setTarget(prefill);
  }, [prefill]);

  const isEmail = target.includes("@");
  const effective = effectiveRequest(profile, request);
  const nothingSelected = !isEmail && !effective.mailDns && !effective.dkim;
  const targetError = fieldError(error, "email") ?? fieldError(error, "domain");

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!target.trim() || nothingSelected || running) return;
    onRun(target.trim());
  };

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      <div className="space-y-1.5">
        <label htmlFor="email-target" className="text-[13px] font-medium">
          {t("email.input")}
        </label>
        <input
          id="email-target"
          ref={input}
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          placeholder={t("email.placeholder")}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={Boolean(targetError)}
          className={`h-9 w-full rounded border bg-bg px-3 font-mono text-[13px] outline-none focus:border-text-muted/60 ${
            targetError ? "border-accent-hover" : "border-border"
          }`}
        />
        <p className="text-[11px] text-text-muted">{t("email.input.hint")}</p>
        {targetError && (
          <p role="alert" className="text-[12px]">
            {message(targetError)}
          </p>
        )}
      </div>

      <fieldset className="space-y-1.5">
        <legend className="mb-1 text-[13px] font-medium">{t("domain.sources")}</legend>
        <p className="flex items-center gap-1 rounded border border-border px-2.5 py-2 text-[12px] text-text-muted">
          <ShieldAlert aria-hidden className="size-3 shrink-0" />
          {t("email.step.email_address.always")}
        </p>
        {OPTIONAL_STEPS.map((step) => {
          const cls = STEP_CLASS[step];
          const blocked = !allows(profile, cls);
          const key = REQUEST_KEY[step];
          const noKey = step === "breaches" && !hibpConfigured;
          const disabled = blocked || noKey || running;
          return (
            <label
              key={step}
              className={`flex gap-2.5 rounded border border-border px-2.5 py-2 ${
                blocked || noKey ? "opacity-60" : "cursor-pointer hover:border-text-muted/40"
              }`}
            >
              <input
                type="checkbox"
                checked={!blocked && !noKey && request[key]}
                disabled={disabled}
                onChange={(e) => onRequestChange({ ...request, [key]: e.target.checked })}
                className="mt-0.5 accent-[var(--color-accent)]"
              />
              <span className="min-w-0">
                <span className="block text-[13px]">{t(`domain.step.${step}`)}</span>
                <span className="block text-[11px] text-text-muted">
                  {t(`email.step.${step}.hint`)}
                </span>
                <span className="mt-0.5 flex items-center gap-1 text-[11px] text-text-muted">
                  {blocked ? (
                    <>
                      <Ban aria-hidden className="size-3 text-accent-hover" />
                      {t("domain.blocked", { profile: t(`opsec.${profile}`) })}
                    </>
                  ) : (
                    <>
                      <ShieldAlert aria-hidden className="size-3" />
                      {t(CLASS_LABEL[cls])}
                    </>
                  )}
                </span>
                {noKey && (
                  <span className="mt-0.5 flex items-center gap-1 text-[11px]">
                    <KeyRound aria-hidden className="size-3" />
                    {t("email.hibpMissing")}{" "}
                    <Link to="/settings" className="underline">
                      {t("email.hibpConfigure")}
                    </Link>
                  </span>
                )}
              </span>
            </label>
          );
        })}
      </fieldset>

      {error && !targetError ? <Notice tone="error">{message(error)}</Notice> : null}

      <div className="flex gap-2">
        <Button
          type="submit"
          variant="primary"
          disabled={running || !target.trim() || nothingSelected}
          icon={<Search aria-hidden className="size-4" />}
          className="flex-1 justify-center"
        >
          {running ? t("domain.running") : t("domain.run")}
        </Button>
        {running && (
          <Button variant="secondary" onClick={onCancel}>
            {t("domain.cancel")}
          </Button>
        )}
      </div>
    </form>
  );
}
