import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { CERTIFICATE_STEPS, useCertificateJob } from "../../lib/job";
import { useCertificateTargets, useInvestigatedDomains } from "../../lib/queries";
import type { CertificateRequest, InvestigationSummary } from "../../lib/types";
import { JobProgress } from "../domain/JobProgress";
import { CertificateForm, effectiveRequest } from "./CertificateForm";
import { CertificateResults } from "./CertificateResults";

const SECTION = SECTIONS.find((s) => s.id === "certificate") ?? SECTIONS[6];

export function CertificatePage() {
  const { t } = useI18n();
  const active = useActiveInvestigation();

  return (
    <div className="px-8 py-8">
      <PageHeader section={SECTION} />
      {active ? (
        <Workspace key={active.id} investigation={active} />
      ) : (
        <Notice tone="info">
          {t("cert.needInvestigation")}{" "}
          <Link to="/investigations" className="underline">
            {t("domain.goInvestigations")}
          </Link>
        </Notice>
      )}
    </div>
  );
}

function Workspace({ investigation }: { investigation: InvestigationSummary }) {
  const { t, formatDateTime } = useI18n();
  const job = useCertificateJob(investigation.id);
  const history = useCertificateTargets(investigation.id);
  const domains = useInvestigatedDomains(investigation.id);
  const [viewing, setViewing] = useState<string | null>(null);
  const [prefill, setPrefill] = useState<string | null>(null);
  const [request, setRequest] = useState<CertificateRequest>({
    certificateTransparency: true,
    includeSubdomains: false,
    tls: true,
    port: 443,
  });
  const started = job.state.running || job.state.status !== null;
  const analysed = new Set((history.data ?? []).map((h) => h.value));

  const run = async (domain: string) => {
    const target = await job.start(domain, effectiveRequest(investigation.opsecProfile, request));
    if (target) setViewing(target);
  };

  return (
    <div className="grid grid-cols-[320px_1fr] gap-8">
      <aside className="space-y-5">
        <CertificateForm
          profile={investigation.opsecProfile}
          request={request}
          onRequestChange={setRequest}
          running={job.state.running}
          error={job.state.error}
          prefill={prefill}
          onCancel={job.cancel}
          onRun={(domain) => void run(domain)}
        />
        {started && <JobProgress state={job.state} steps={CERTIFICATE_STEPS} />}

        <section>
          <h3 className="mb-1 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("cert.known")}
          </h3>
          <p className="mb-2 text-[11px] text-text-muted">{t("cert.known.hint")}</p>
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
            {t("cert.history")}
          </h3>
          {history.data?.length === 0 && (
            <p className="text-[12px] text-text-muted">{t("cert.noHistory")}</p>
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
      </aside>

      <section className="min-w-0">
        {viewing ? (
          <CertificateResults investigationId={investigation.id} domain={viewing} />
        ) : null}
      </section>
    </div>
  );
}
