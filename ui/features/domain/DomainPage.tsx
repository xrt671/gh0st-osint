import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { DOMAIN_STEPS, useDomainJob } from "../../lib/job";
import { useInvestigatedDomains } from "../../lib/queries";
import type { InvestigationSummary } from "../../lib/types";
import { DomainForm } from "./DomainForm";
import { DomainResults } from "./DomainResults";
import { JobProgress } from "./JobProgress";

const SECTION = SECTIONS[3];

export function DomainPage() {
  const { t } = useI18n();
  const active = useActiveInvestigation();

  return (
    <div className="px-8 py-8">
      <PageHeader section={SECTION} />
      {active ? (
        <Workspace key={active.id} investigation={active} />
      ) : (
        <Notice tone="info">
          {t("domain.needInvestigation")}{" "}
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
  const job = useDomainJob(investigation.id);
  const history = useInvestigatedDomains(investigation.id);
  const [viewing, setViewing] = useState<string | null>(null);
  const started = job.state.running || job.state.status !== null;

  return (
    <div className="grid grid-cols-[300px_1fr] gap-8">
      <aside className="space-y-5">
        <DomainForm
          profile={investigation.opsecProfile}
          running={job.state.running}
          error={job.state.error}
          onCancel={job.cancel}
          onRun={async (domain, request) => {
            const target = await job.start(domain, request);
            if (target) setViewing(target);
          }}
        />
        {started && <JobProgress state={job.state} steps={DOMAIN_STEPS} />}

        <section>
          <h3 className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("domain.history")}
          </h3>
          {history.data?.length === 0 && (
            <p className="text-[12px] text-text-muted">{t("domain.noHistory")}</p>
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
        {viewing ? <DomainResults investigationId={investigation.id} domain={viewing} /> : null}
      </section>
    </div>
  );
}
