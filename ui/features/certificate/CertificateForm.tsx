import { Ban, Search, ShieldAlert } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { type MessageKey, useI18n } from "../../i18n";
import { fieldError, useErrorMessage } from "../../lib/errors";
import { CERTIFICATE_STEPS } from "../../lib/job";
import { allows, STEP_CLASS } from "../../lib/opsec";
import type { CertificateRequest, OpsecProfile, SourceClass } from "../../lib/types";

type CertificateStep = (typeof CERTIFICATE_STEPS)[number];

const REQUEST_KEY = {
  certificate_transparency: "certificateTransparency",
  tls: "tls",
} as const satisfies Record<CertificateStep, keyof CertificateRequest>;

const CLASS_LABEL: Record<SourceClass, MessageKey> = {
  local: "domain.class.local",
  third_party_passive: "domain.class.third_party_passive",
  target_indirect: "domain.class.target_indirect",
  target_direct: "domain.class.target_direct",
};

/** Pasos pedidos que el perfil OPSEC permite (el motor vuelve a comprobarlo). */
export function effectiveRequest(
  profile: OpsecProfile,
  request: CertificateRequest,
): CertificateRequest {
  const ok = (step: CertificateStep) =>
    request[REQUEST_KEY[step]] && allows(profile, STEP_CLASS[step]);
  return {
    ...request,
    certificateTransparency: ok("certificate_transparency"),
    tls: ok("tls"),
  };
}

interface Props {
  profile: OpsecProfile;
  request: CertificateRequest;
  onRequestChange: (request: CertificateRequest) => void;
  running: boolean;
  error: unknown;
  /** Dominio que hay que mostrar en el campo (p. ej. al elegirlo de una lista). */
  prefill: string | null;
  onRun: (domain: string) => void;
  onCancel: () => void;
}

export function CertificateForm({
  profile,
  request,
  onRequestChange,
  running,
  error,
  prefill,
  onRun,
  onCancel,
}: Props) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const [domain, setDomain] = useState("");
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    input.current?.focus();
  }, []);
  useEffect(() => {
    if (prefill) setDomain(prefill);
  }, [prefill]);

  const effective = effectiveRequest(profile, request);
  const nothingSelected = !effective.certificateTransparency && !effective.tls;
  const domainError = fieldError(error, "domain");
  const portError = fieldError(error, "port");
  const portValid = Number.isInteger(request.port) && request.port >= 1 && request.port <= 65535;

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!domain.trim() || nothingSelected || running || (effective.tls && !portValid)) return;
    onRun(domain.trim());
  };

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      <div className="space-y-1.5">
        <label htmlFor="cert-domain" className="text-[13px] font-medium">
          {t("cert.input")}
        </label>
        <input
          id="cert-domain"
          ref={input}
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          placeholder={t("cert.placeholder")}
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
        {CERTIFICATE_STEPS.map((step) => {
          const cls = STEP_CLASS[step];
          const blocked = !allows(profile, cls);
          const key = REQUEST_KEY[step];
          const checked = !blocked && request[key];
          return (
            <div
              key={step}
              className={`rounded border border-border px-2.5 py-2 ${blocked ? "opacity-60" : "hover:border-text-muted/40"}`}
            >
              <label className={`flex gap-2.5 ${blocked ? "" : "cursor-pointer"}`}>
                <input
                  type="checkbox"
                  checked={checked}
                  disabled={blocked || running}
                  onChange={(e) => onRequestChange({ ...request, [key]: e.target.checked })}
                  className="mt-0.5 accent-[var(--color-accent)]"
                />
                <span className="min-w-0">
                  <span className="block text-[13px]">{t(`domain.step.${step}`)}</span>
                  <span className="block text-[11px] text-text-muted">
                    {t(`cert.step.${step}.hint`)}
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
                </span>
              </label>
              {step === "certificate_transparency" && checked && (
                <label className="mt-2 ml-6 flex cursor-pointer items-center gap-2 text-[12px]">
                  <input
                    type="checkbox"
                    checked={request.includeSubdomains}
                    disabled={running}
                    onChange={(e) =>
                      onRequestChange({ ...request, includeSubdomains: e.target.checked })
                    }
                    className="accent-[var(--color-accent)]"
                  />
                  {t("cert.includeSubdomains")}
                </label>
              )}
              {step === "tls" && checked && (
                <div className="mt-2 ml-6 flex items-center gap-2 text-[12px]">
                  <label htmlFor="cert-port">{t("cert.port")}</label>
                  <input
                    id="cert-port"
                    type="number"
                    min={1}
                    max={65535}
                    value={Number.isNaN(request.port) ? "" : request.port}
                    disabled={running}
                    aria-invalid={!portValid || Boolean(portError)}
                    onChange={(e) =>
                      onRequestChange({ ...request, port: Number.parseInt(e.target.value, 10) })
                    }
                    className={`h-7 w-24 rounded border bg-bg px-2 font-mono text-[12px] outline-none ${
                      portValid && !portError ? "border-border" : "border-accent-hover"
                    }`}
                  />
                </div>
              )}
            </div>
          );
        })}
        {portError && (
          <p role="alert" className="text-[12px]">
            {message(portError)}
          </p>
        )}
      </fieldset>

      {error && !domainError && !portError ? <Notice tone="error">{message(error)}</Notice> : null}

      <div className="flex gap-2">
        <Button
          type="submit"
          variant="primary"
          disabled={running || !domain.trim() || nothingSelected || (effective.tls && !portValid)}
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
