import { Link } from "@tanstack/react-router";
import { useRef, useState } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { hasKey, useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { IP_STEPS, useIpJob } from "../../lib/job";
import { useGeoStatus, useInvestigatedIps, useIpCandidates } from "../../lib/queries";
import type { InvestigationSummary, IpCandidate, IpRequest } from "../../lib/types";
import { JobProgress } from "../domain/JobProgress";
import { effectiveRequest, IpForm } from "./IpForm";
import { IpResults } from "./IpResults";

const SECTION = SECTIONS.find((s) => s.id === "ip") ?? SECTIONS[4];

export function IpPage() {
  const { t } = useI18n();
  const active = useActiveInvestigation();

  return (
    <div className="px-8 py-8">
      <PageHeader section={SECTION} />
      {active ? (
        <Workspace key={active.id} investigation={active} />
      ) : (
        <Notice tone="info">
          {t("ip.needInvestigation")}{" "}
          <Link to="/investigations" className="underline">
            {t("domain.goInvestigations")}
          </Link>
        </Notice>
      )}
    </div>
  );
}

interface Batch {
  current: number;
  total: number;
}

function Workspace({ investigation }: { investigation: InvestigationSummary }) {
  const { t, formatDateTime } = useI18n();
  const job = useIpJob(investigation.id);
  const history = useInvestigatedIps(investigation.id);
  const candidates = useIpCandidates(investigation.id);
  const geo = useGeoStatus();
  const [viewing, setViewing] = useState<string | null>(null);
  const [prefill, setPrefill] = useState<string | null>(null);
  const [request, setRequest] = useState<IpRequest>({
    registration: true,
    asn: true,
    reverseDns: true,
    geolocation: true,
  });
  const [batch, setBatch] = useState<Batch | null>(null);
  const stopBatch = useRef(false);
  const started = job.state.running || job.state.status !== null;
  const effective = effectiveRequest(investigation.opsecProfile, request);

  const runOne = async (ip: string) => {
    const target = await job.start(ip, effective);
    if (target) setViewing(target);
    return target;
  };

  /** Investiga en serie las IPs públicas aún no investigadas (una tarea cada vez). */
  const runPending = async (pending: IpCandidate[]) => {
    stopBatch.current = false;
    for (const [index, candidate] of pending.entries()) {
      if (stopBatch.current) break;
      setBatch({ current: index + 1, total: pending.length });
      setPrefill(candidate.value);
      await runOne(candidate.value);
    }
    setBatch(null);
  };

  const pending = (candidates.data ?? []).filter((c) => c.scope === "public" && c.runs === 0);

  return (
    <div className="grid grid-cols-[320px_1fr] gap-8">
      <aside className="space-y-5">
        <IpForm
          profile={investigation.opsecProfile}
          request={request}
          onRequestChange={setRequest}
          geoInstalled={geo.data?.installed ?? false}
          running={job.state.running}
          error={job.state.error}
          prefill={prefill}
          onCancel={() => {
            stopBatch.current = true;
            job.cancel();
          }}
          onRun={(ip) => void runOne(ip)}
        />
        {batch && (
          <div className="flex items-center justify-between rounded border border-border px-3 py-2 text-[12px]">
            <span>{t("ip.batch.progress", { current: batch.current, total: batch.total })}</span>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                stopBatch.current = true;
              }}
            >
              {t("ip.batch.stop")}
            </Button>
          </div>
        )}
        {started && <JobProgress state={job.state} steps={IP_STEPS} />}

        <section>
          <h3 className="mb-1 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("ip.candidates")}
          </h3>
          <p className="mb-2 text-[11px] text-text-muted">{t("ip.candidates.hint")}</p>
          {pending.length > 0 && (
            <Button
              size="sm"
              variant="secondary"
              className="mb-2 w-full justify-center"
              disabled={job.state.running || batch !== null}
              onClick={() => void runPending(pending)}
            >
              {t("ip.candidates.runAll", { count: pending.length })}
            </Button>
          )}
          {candidates.data?.length === 0 && (
            <p className="text-[12px] text-text-muted">{t("ip.candidates.empty")}</p>
          )}
          <ul className="space-y-1">
            {candidates.data?.map((candidate) => (
              <CandidateRow
                key={candidate.entityId}
                candidate={candidate}
                selected={viewing === candidate.value}
                disabled={job.state.running || batch !== null}
                onView={() => setViewing(candidate.value)}
                onRun={() => {
                  setPrefill(candidate.value);
                  void runOne(candidate.value);
                }}
              />
            ))}
          </ul>
        </section>

        <section>
          <h3 className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("ip.history")}
          </h3>
          {history.data?.length === 0 && (
            <p className="text-[12px] text-text-muted">{t("ip.noHistory")}</p>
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
        {viewing ? <IpResults investigationId={investigation.id} ip={viewing} /> : null}
      </section>
    </div>
  );
}

function CandidateRow({
  candidate,
  selected,
  disabled,
  onView,
  onRun,
}: {
  candidate: IpCandidate;
  selected: boolean;
  disabled: boolean;
  onView: () => void;
  onRun: () => void;
}) {
  const { t } = useI18n();
  const isPublic = candidate.scope === "public";
  const scopeKey = `ip.scope.${candidate.scope}`;
  const extra = candidate.domainCount - candidate.domains.length;

  return (
    <li
      className={`flex items-start gap-2 rounded px-2 py-1.5 hover:bg-surface-1 ${selected ? "bg-surface-1" : ""}`}
    >
      <button type="button" onClick={onView} className="min-w-0 flex-1 text-left">
        <span className="block truncate font-mono text-[12px]">{candidate.value}</span>
        <span className="block truncate text-[11px] text-text-muted">
          {candidate.domains.join(", ")}
          {extra > 0 && ` ${t("ip.candidates.more", { count: extra })}`}
        </span>
        {!isPublic && (
          <span className="block text-[11px] text-text-muted" title={t("ip.scope.notInvestigable")}>
            {hasKey(scopeKey) ? t(scopeKey) : candidate.scope} · {t("ip.scope.notInvestigable")}
          </span>
        )}
      </button>
      {isPublic &&
        (candidate.runs > 0 ? (
          <span className="shrink-0 pt-0.5 text-[11px] text-text-muted">
            {t("ip.candidates.investigated")}
          </span>
        ) : (
          <Button size="sm" variant="ghost" disabled={disabled} onClick={onRun}>
            {t("ip.candidates.run")}
          </Button>
        ))}
    </li>
  );
}
