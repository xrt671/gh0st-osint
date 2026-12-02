import { Ban, Search, ShieldAlert } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { fieldError, useErrorMessage } from "../../lib/errors";
import { DOMAIN_STEPS } from "../../lib/job";
import { allows, STEP_CLASS } from "../../lib/opsec";
import type { DomainRequest, OpsecProfile, Step } from "../../lib/types";

const REQUEST_KEY: Partial<Record<Step, keyof DomainRequest>> = {
  dns: "dns",
  registration: "registration",
  certificate_transparency: "certificateTransparency",
};

interface Props {
  profile: OpsecProfile;
  running: boolean;
  error: unknown;
  onRun: (domain: string, request: DomainRequest) => void;
  onCancel: () => void;
}

export function DomainForm({ profile, running, error, onRun, onCancel }: Props) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const [domain, setDomain] = useState("");
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    input.current?.focus();
  }, []);
  const [request, setRequest] = useState<DomainRequest>({
    dns: true,
    registration: true,
    certificateTransparency: true,
  });

  const effective: DomainRequest = {
    dns: request.dns && allows(profile, STEP_CLASS.dns),
    registration: request.registration && allows(profile, STEP_CLASS.registration),
    certificateTransparency:
      request.certificateTransparency && allows(profile, STEP_CLASS.certificate_transparency),
  };
  const nothingSelected = !Object.values(effective).some(Boolean);
  const domainError = fieldError(error, "domain");

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!domain.trim() || nothingSelected || running) return;
    onRun(domain.trim(), effective);
  };

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      <div className="space-y-1.5">
        <label htmlFor="domain-input" className="text-[13px] font-medium">
          {t("domain.input")}
        </label>
        <input
          id="domain-input"
          ref={input}
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          placeholder={t("domain.placeholder")}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={Boolean(domainError)}
          className={`h-9 w-full rounded border bg-bg px-3 font-mono text-[13px] outline-none focus:border-text-muted/60 ${
            domainError ? "border-accent-hover" : "border-border"
          }`}
        />
        {domainError && (
          <p role="alert" className="text-[12px]">
            {message(domainError)}
          </p>
        )}
      </div>

      <fieldset className="space-y-1.5">
        <legend className="mb-1 text-[13px] font-medium">{t("domain.sources")}</legend>
        {DOMAIN_STEPS.map((step) => {
          const cls = STEP_CLASS[step];
          const blocked = !allows(profile, cls);
          return (
            <label
              key={step}
              className={`flex gap-2.5 rounded border border-border px-2.5 py-2 ${
                blocked ? "opacity-60" : "cursor-pointer hover:border-text-muted/40"
              }`}
            >
              <input
                type="checkbox"
                checked={!blocked && request[REQUEST_KEY[step] as keyof DomainRequest]}
                disabled={blocked || running}
                onChange={(e) =>
                  setRequest((r) => ({
                    ...r,
                    [REQUEST_KEY[step] as keyof DomainRequest]: e.target.checked,
                  }))
                }
                className="mt-0.5 accent-[var(--color-accent)]"
              />
              <span className="min-w-0">
                <span className="block text-[13px]">{t(`domain.step.${step}`)}</span>
                <span className="block text-[11px] text-text-muted">
                  {t(`domain.step.${step}.hint`)}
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
                      {t(
                        `domain.class.${cls === "target_indirect" ? "target_indirect" : "third_party_passive"}`,
                      )}
                    </>
                  )}
                </span>
              </span>
            </label>
          );
        })}
      </fieldset>

      {error && !domainError ? <Notice tone="error">{message(error)}</Notice> : null}

      <div className="flex gap-2">
        <Button
          type="submit"
          variant="primary"
          disabled={running || !domain.trim() || nothingSelected}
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
