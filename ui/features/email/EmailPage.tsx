import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { EMAIL_STEPS, useEmailJob } from "../../lib/job";
import { useApiKeys, useEmailTargets, useInvestigatedDomains } from "../../lib/queries";
import type { EmailRequest, InvestigationSummary } from "../../lib/types";
import { JobProgress } from "../domain/JobProgress";
import { EmailForm, effectiveRequest } from "./EmailForm";
import { EmailResults } from "./EmailResults";
import { PasswordCheck } from "./PasswordCheck";

const SECTION = SECTIONS.find((s) => s.id === "email") ?? SECTIONS[5];

export function EmailPage() {
  const { t } = useI18n();
  const active = useActiveInvestigation();

  return (
    <div className="px-8 py-8">
      <PageHeader section={SECTION} />
      {active ? (
        <Workspace key={active.id} investigation={active} />
      ) : (
        <div className="max-w-md space-y-5">
          <Notice tone="info">
            {t("email.needInvestigation")}{" "}
            <Link to="/investigations" className="underline">
              {t("domain.goInvestigations")}
            </Link>
          </Notice>
          <PasswordCheck />
        </div>
      )}
    </div>
  );
}

function Workspace({ investigation }: { investigation: InvestigationSummary }) {
  const { t, formatDateTime } = useI18n();
  const job = useEmailJob(investigation.id);
  const history = useEmailTargets(investigation.id);
  const domains = useInvestigatedDomains(investigation.id);
  const apiKeys = useApiKeys();
  const hibpConfigured =
    apiKeys.data?.some((k) => k.key === "hibp_api_key" && k.configured) ?? false;
  const [viewing, setViewing] = useState<string | null>(null);
  const [prefill, setPrefill] = useState<string | null>(null);
  const [request, setRequest] = useState<EmailRequest>({
    mailDns: true,
    dkim: true,
    breaches: true,
  });
  const started = job.state.running || job.state.status !== null;
  const analysed = new Set((history.data ?? []).map((h) => h.value));
  const steps = job.state.target?.includes("@") === false ? EMAIL_STEPS.slice(1, 3) : EMAIL_STEPS;

  const run = async (target: string) => {
    const effective = effectiveRequest(investigation.opsecProfile, request);
    const result = await job.start(target, {
      ...effective,
      breaches: effective.breaches && hibpConfigured,
    });
    if (result) setViewing(result);
  };

  return (
    <div className="grid grid-cols-[320px_1fr] gap-8">
      <aside className="space-y-5">
        <EmailForm
          profile={investigation.opsecProfile}
          request={request}
          onRequestChange={setRequest}
          hibpConfigured={hibpConfigured}
          running={job.state.running}
          error={job.state.error}
          prefill={prefill}
          onCancel={job.cancel}
          onRun={(target) => void run(target)}
        />
        {started && <JobProgress state={job.state} steps={steps} />}

        <section>
          <h3 className="mb-1 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("email.domains")}
          </h3>
          <p className="mb-2 text-[11px] text-text-muted">{t("email.domains.hint")}</p>
          {domains.data?.length === 0 && (
            <p className="text-[12px] text-text-muted">{t("cert.known.empty")}</p>
          )}
          <ul className="space-y-1">
            {domains.data?.map((target) => (
              <li
                key={target.entityId}
                className={`flex items-center gap-2 rounded px-2 py-1.5 hover:bg-surface-1 ${
                  viewing === target.value ? "bg-surface-1" : ""
                }`}
              >
                <button
                  type="button"
                  onClick={() => setViewing(target.value)}
                  className="min-w-0 flex-1 truncate text-left font-mono text-[12px]"
                >
                  {target.value}
                </button>
                {analysed.has(target.value) ? (
                  <span className="shrink-0 text-[11px] text-text-muted">
                    {t("ip.candidates.investigated")}
                  </span>
                ) : (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={job.state.running}
                    onClick={() => {
                      setPrefill(target.value);
                      void run(target.value);
                    }}
                  >
                    {t("ip.candidates.run")}
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </section>

        <section>
          <h3 className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("email.history")}
          </h3>
          {history.data?.length === 0 && (
            <p className="text-[12px] text-text-muted">{t("email.noHistory")}</p>
          )}
          <ul className="space-y-1">
            {history.data?.map((target) => (
              <li key={target.entityId}>
                <button
                  type="button"
                  onClick={() => setViewing(target.value)}
                  className={`w-full rounded px-2 py-1.5 text-left hover:bg-surface-1 ${
                    viewing === target.value ? "bg-surface-1" : ""
                  }`}
                >
                  <span className="block truncate font-mono text-[12px]">{target.value}</span>
                  <span className="block text-[11px] text-text-muted">
                    {formatDateTime(target.lastRunAt)}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </section>

        <PasswordCheck />
      </aside>

      <section className="min-w-0">
        {viewing ? <EmailResults investigationId={investigation.id} target={viewing} /> : null}
      </section>
    </div>
  );
}
