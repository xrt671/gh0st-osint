import { Link } from "@tanstack/react-router";
import { Ban, Search, ShieldAlert } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { fieldError, useErrorMessage } from "../../lib/errors";
import { IP_STEPS } from "../../lib/job";
import { allows, STEP_CLASS } from "../../lib/opsec";
import type { IpRequest, OpsecProfile } from "../../lib/types";

type IpStep = (typeof IP_STEPS)[number];

const REQUEST_KEY: Record<IpStep, keyof IpRequest> = {
  registration: "registration",
  asn: "asn",
  reverse_dns: "reverseDns",
  geolocation: "geolocation",
};

/** Pasos pedidos que el perfil OPSEC permite (el motor vuelve a comprobarlo). */
export function effectiveRequest(profile: OpsecProfile, request: IpRequest): IpRequest {
  const ok = (step: IpStep) => request[REQUEST_KEY[step]] && allows(profile, STEP_CLASS[step]);
  return {
    registration: ok("registration"),
    asn: ok("asn"),
    reverseDns: ok("reverse_dns"),
    geolocation: ok("geolocation"),
  };
}

interface Props {
  profile: OpsecProfile;
  request: IpRequest;
  onRequestChange: (request: IpRequest) => void;
  geoInstalled: boolean;
  running: boolean;
  error: unknown;
  /** IP que hay que mostrar en el campo (p. ej. al elegir una de la lista). */
  prefill: string | null;
  onRun: (ip: string) => void;
  onCancel: () => void;
}

export function IpForm({
  profile,
  request,
  onRequestChange,
  geoInstalled,
  running,
  error,
  prefill,
  onRun,
  onCancel,
}: Props) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const [ip, setIp] = useState("");
  const input = useRef<HTMLInputElement>(null);
  useEffect(() => {
    input.current?.focus();
  }, []);
  useEffect(() => {
    if (prefill) setIp(prefill);
  }, [prefill]);

  const effective = effectiveRequest(profile, request);
  const nothingSelected = !Object.values(effective).some(Boolean);
  const ipError = fieldError(error, "ip");

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!ip.trim() || nothingSelected || running) return;
    onRun(ip.trim());
  };

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      <div className="space-y-1.5">
        <label htmlFor="ip-input" className="text-[13px] font-medium">
          {t("ip.input")}
        </label>
        <input
          id="ip-input"
          ref={input}
          value={ip}
          onChange={(e) => setIp(e.target.value)}
          placeholder={t("ip.placeholder")}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={Boolean(ipError)}
          className={`h-9 w-full rounded border bg-bg px-3 font-mono text-[13px] outline-none focus:border-text-muted/60 ${
            ipError ? "border-accent-hover" : "border-border"
          }`}
        />
        {ipError && (
          <p role="alert" className="text-[12px]">
            {message(ipError)}
          </p>
        )}
      </div>

      <fieldset className="space-y-1.5">
        <legend className="mb-1 text-[13px] font-medium">{t("domain.sources")}</legend>
        {IP_STEPS.map((step) => {
          const cls = STEP_CLASS[step];
          const blocked = !allows(profile, cls);
          const key = REQUEST_KEY[step];
          return (
            <label
              key={step}
              className={`flex gap-2.5 rounded border border-border px-2.5 py-2 ${
                blocked ? "opacity-60" : "cursor-pointer hover:border-text-muted/40"
              }`}
            >
              <input
                type="checkbox"
                checked={!blocked && request[key]}
                disabled={blocked || running}
                onChange={(e) => onRequestChange({ ...request, [key]: e.target.checked })}
                className="mt-0.5 accent-[var(--color-accent)]"
              />
              <span className="min-w-0">
                <span className="block text-[13px]">{t(`domain.step.${step}`)}</span>
                <span className="block text-[11px] text-text-muted">
                  {t(`ip.step.${step}.hint`)}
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
                        cls === "local"
                          ? "domain.class.local"
                          : cls === "target_indirect"
                            ? "domain.class.target_indirect"
                            : "domain.class.third_party_passive",
                      )}
                    </>
                  )}
                </span>
                {step === "geolocation" && !geoInstalled && (
                  <span className="mt-0.5 block text-[11px]">
                    {t("ip.geoMissing")}{" "}
                    <Link to="/settings" className="underline">
                      {t("ip.geoInstall")}
                    </Link>
                  </span>
                )}
              </span>
            </label>
          );
        })}
      </fieldset>

      {error && !ipError ? <Notice tone="error">{message(error)}</Notice> : null}

      <div className="flex gap-2">
        <Button
          type="submit"
          variant="primary"
          disabled={running || !ip.trim() || nothingSelected}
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
