import { useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ShieldAlert } from "lucide-react";
import { type FormEvent, useMemo, useState } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { commands } from "../../bindings";
import { Button } from "../../components/Button";
import { TextField } from "../../components/Field";
import { Notice } from "../../components/Notice";
import { hasKey, type MessageKey, useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { call } from "../../lib/engine";
import { fieldError, useErrorMessage } from "../../lib/errors";
import { THREAT_STEPS, useThreatJob } from "../../lib/job";
import { keys, useApiKeys, useCustomSources, useThreatTargets } from "../../lib/queries";
import type { InvestigationSummary, ThreatListItem, ThreatRequest } from "../../lib/types";
import { JobProgress } from "../domain/JobProgress";
import { ThreatResults, VerdictBadge } from "./ThreatResults";
import { worstVerdict } from "./verdict";

const SECTION = SECTIONS.find((s) => s.id === "threat") ?? SECTIONS[0];

type SourceId = Exclude<keyof ThreatRequest, "custom">;

/** Fuentes en el orden en que se muestran, con la clave que necesitan (si alguna). */
type IndicatorKind = "ip" | "domain" | "hash";

const SOURCES: { id: SourceId; key: string | null; kinds: readonly IndicatorKind[] }[] = [
  { id: "virustotal", key: "virustotal_api_key", kinds: ["ip", "domain", "hash"] },
  { id: "abusech", key: "abusech_auth_key", kinds: ["ip", "domain", "hash"] },
  { id: "abuseipdb", key: "abuseipdb_api_key", kinds: ["ip"] },
  { id: "otx", key: null, kinds: ["ip", "domain", "hash"] },
  { id: "greynoise", key: null, kinds: ["ip"] },
  { id: "internetdb", key: null, kinds: ["ip"] },
  { id: "tor", key: null, kinds: ["ip"] },
];

const MAX_INDICATOR = 300;

export function ThreatPage() {
  const { t } = useI18n();
  const active = useActiveInvestigation();
  return (
    <div className="px-8 py-8">
      <PageHeader section={SECTION} />
      {active ? (
        <Workspace key={active.id} investigation={active} />
      ) : (
        <div className="max-w-md">
          <Notice tone="info">
            {t("threat.needInvestigation")}{" "}
            <Link to="/investigations" className="underline">
              {t("domain.goInvestigations")}
            </Link>
          </Notice>
        </div>
      )}
    </div>
  );
}

function Workspace({ investigation }: { investigation: InvestigationSummary }) {
  const { t, formatDateTime } = useI18n();
  const message = useErrorMessage();
  const client = useQueryClient();
  const job = useThreatJob(investigation.id);
  const targets = useThreatTargets(investigation.id);
  const apiKeys = useApiKeys();
  const [indicator, setIndicator] = useState("");
  const [filter, setFilter] = useState("");
  const [viewing, setViewing] = useState<string | null>(null);
  const [chosen, setChosen] = useState<Partial<Record<SourceId, boolean>>>({});
  const customSources = useCustomSources();
  const [chosenCustom, setChosenCustom] = useState<Record<number, boolean>>({});
  const started = job.state.running || job.state.status !== null;

  const configured = (key: string | null) =>
    key === null || (apiKeys.data?.some((k) => k.key === key && k.configured) ?? false);
  // Por defecto, todas las fuentes disponibles; las de clave solo si está configurada.
  const custom = (customSources.data ?? []).flatMap(({ source, keyConfigured }) => {
    const ready = source.auth.kind === "none" || keyConfigured;
    return source.id !== null ? [{ id: source.id, source, ready }] : [];
  });
  const request: ThreatRequest & { custom: number[] } = {
    ...(Object.fromEntries(
      SOURCES.map((s) => [s.id, configured(s.key) && (chosen[s.id] ?? true)]),
    ) as Omit<ThreatRequest, "custom">),
    custom: custom.filter((c) => c.ready && (chosenCustom[c.id] ?? true)).map((c) => c.id),
  };
  const anySource = SOURCES.some((s) => request[s.id] === true) || request.custom.length > 0;

  /** Consulta el indicador y muestra su resultado. */
  const lookup = async (value: string) => {
    const target = await job.start(value, request);
    if (target === null) return;
    const list = await client.fetchQuery({
      queryKey: keys.threatTargets(investigation.id),
      queryFn: () => call(commands.listThreatTargets(investigation.id)),
    });
    const found = list.find((i) => i.canonical === target);
    if (found) setViewing(found.entityId);
  };
  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    if (indicator.trim()) void lookup(indicator.trim());
  };

  const visible = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    const items = targets.data ?? [];
    return needle
      ? items.filter((i) => i.value.toLowerCase().includes(needle) || i.canonical.includes(needle))
      : items;
  }, [targets.data, filter]);

  return (
    <div className="grid grid-cols-[360px_1fr] gap-8">
      <aside className="space-y-5">
        <form onSubmit={onSubmit} className="space-y-3">
          <TextField
            label={t("threat.indicator")}
            value={indicator}
            onChange={setIndicator}
            maxLength={MAX_INDICATOR}
            placeholder={t("threat.indicator.placeholder")}
            hint={t("threat.indicator.hint")}
            error={
              job.state.error && fieldError(job.state.error, "indicator")
                ? message(job.state.error)
                : null
            }
          />
          <fieldset className="space-y-1.5">
            <legend className="mb-1 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
              {t("threat.sources")}
            </legend>
            {SOURCES.map((source) => {
              const ready = configured(source.key);
              return (
                <label key={source.id} className="flex items-start gap-2 text-[13px]">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    disabled={!ready}
                    checked={request[source.id] === true}
                    onChange={(e) => setChosen({ ...chosen, [source.id]: e.target.checked })}
                  />
                  <span className={ready ? "" : "text-text-muted"}>
                    <span className="block">
                      {t(`threat.source.${source.id}`)}
                      <span className="ml-1.5 text-[11px] text-text-muted">
                        {source.kinds.map((k) => t(`threat.kind.${k}`)).join(" · ")}
                      </span>
                    </span>
                    <span className="block text-[11px] text-text-muted">
                      {t(`threat.source.${source.id}.hint`)}
                    </span>
                    {!ready && (
                      <span className="block text-[11px]">
                        {t("threat.source.needsKey")}{" "}
                        <Link to="/settings" className="underline">
                          {t("threat.source.configure")}
                        </Link>
                      </span>
                    )}
                  </span>
                </label>
              );
            })}
            {custom.length > 0 && (
              <p className="pt-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
                {t("threat.customSources")}
              </p>
            )}
            {custom.map(({ id, source, ready }) => (
              <label key={`custom-${id}`} className="flex items-start gap-2 text-[13px]">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  disabled={!ready}
                  checked={request.custom.includes(id)}
                  onChange={(e) => setChosenCustom({ ...chosenCustom, [id]: e.target.checked })}
                />
                <span className={ready ? "" : "text-text-muted"}>
                  <span className="block">
                    {source.name}
                    <span className="ml-1.5 text-[11px] text-text-muted">
                      {source.kinds.map((k) => t(`threat.kind.${k}`)).join(" · ")}
                    </span>
                  </span>
                  <span className="block break-all font-mono text-[11px] text-text-muted">
                    {source.urlTemplate}
                  </span>
                  {!ready && (
                    <span className="block text-[11px]">
                      {t("threat.source.needsKey")}{" "}
                      <Link to="/settings" className="underline">
                        {t("threat.source.configure")}
                      </Link>
                    </span>
                  )}
                </span>
              </label>
            ))}
            <p className="pt-1 text-[11px] text-text-muted">
              <Link to="/settings" className="underline">
                {t("threat.customSources.add")}
              </Link>
            </p>
          </fieldset>
          <Button type="submit" disabled={job.state.running || !indicator.trim() || !anySource}>
            <ShieldAlert aria-hidden className="size-4" />
            {job.state.running ? t("threat.running") : t("threat.run")}
          </Button>
          {job.state.error && !fieldError(job.state.error, "indicator") && (
            <Notice tone="error">{message(job.state.error)}</Notice>
          )}
          <p className="text-[11px] text-text-muted">{t("threat.privacy")}</p>
        </form>

        {started && <JobProgress state={job.state} steps={THREAT_STEPS} />}

        <section>
          <h3 className="mb-1 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("threat.known")}
          </h3>
          <p className="mb-2 text-[11px] text-text-muted">{t("threat.known.hint")}</p>
          {(targets.data?.length ?? 0) > 8 && (
            <input
              type="search"
              aria-label={t("threat.filter")}
              placeholder={t("threat.filter")}
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              className="mb-2 w-full rounded border border-border bg-field px-2 py-1 text-[12px] outline-none focus:border-text-muted focus:ring-2 focus:ring-text-muted/15"
            />
          )}
          {targets.data?.length === 0 && (
            <p className="text-[12px] text-text-muted">{t("threat.known.empty")}</p>
          )}
          <ul className="max-h-[460px] space-y-1 overflow-auto">
            {visible.map((item) => (
              <TargetRow
                key={item.entityId}
                item={item}
                selected={viewing === item.entityId}
                running={job.state.running || !anySource}
                onOpen={() => setViewing(item.entityId)}
                onRun={() => void lookup(item.canonical)}
                lastRun={item.lastRunAt ? formatDateTime(item.lastRunAt) : null}
              />
            ))}
          </ul>
        </section>
      </aside>

      <section className="min-w-0">
        {viewing ? (
          <ThreatResults
            investigationId={investigation.id}
            entityId={viewing}
            running={job.state.running}
            onRerun={(canonical) => void lookup(canonical)}
          />
        ) : (
          <p className="text-[13px] text-text-muted">{t("threat.empty")}</p>
        )}
      </section>
    </div>
  );
}

function TargetRow({
  item,
  selected,
  running,
  onOpen,
  onRun,
  lastRun,
}: {
  item: ThreatListItem;
  selected: boolean;
  running: boolean;
  onOpen: () => void;
  onRun: () => void;
  lastRun: string | null;
}) {
  const { t } = useI18n();
  const worst = worstVerdict(item.verdicts);
  return (
    <li
      className={`flex items-center gap-2 rounded px-2 py-1.5 hover:bg-surface-1 ${
        selected ? "bg-surface-1" : ""
      }`}
    >
      <button type="button" onClick={onOpen} className="min-w-0 flex-1 text-left">
        <span className="block truncate font-mono text-[12px]">{item.value}</span>
        <span className="block text-[11px] text-text-muted">
          {hasKey(`kind.${item.kind}`) ? t(`kind.${item.kind}` as MessageKey) : item.kind}
          {lastRun && ` · ${lastRun}`}
        </span>
      </button>
      {worst && <VerdictBadge verdict={worst} />}
      {!lastRun && (
        <Button size="sm" variant="ghost" disabled={running} onClick={onRun}>
          {t("threat.check")}
        </Button>
      )}
    </li>
  );
}
