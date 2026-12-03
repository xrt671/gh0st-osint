import { useMemo, useState } from "react";
import { useUiStore } from "../../app/ui-store";
import { Notice } from "../../components/Notice";
import { StatusBadge } from "../../components/StatusBadge";
import { hasKey, type MessageKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useDomainView } from "../../lib/queries";
import type { FactView, RunView } from "../../lib/types";

type Tab = "dns" | "registration" | "subdomains" | "runs";
const SUBDOMAIN_PAGE = 500;

export function DomainResults({
  investigationId,
  domain,
}: {
  investigationId: string;
  domain: string;
}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const view = useDomainView(investigationId, domain);
  const select = useUiStore((s) => s.select);
  const [tab, setTab] = useState<Tab>("dns");

  if (view.isPending) return <p className="text-text-muted">{t("common.loading")}</p>;
  if (view.isError) return <Notice tone="error">{message(view.error)}</Notice>;

  const data = view.data;
  if (!data.domain) return <p className="text-text-muted">{t("domain.notInvestigated")}</p>;
  const domainEntity = data.domain;

  const tabs: [Tab, MessageKey, number][] = [
    ["dns", "domain.tab.dns", data.dns.length],
    ["registration", "domain.tab.registration", data.registration.length],
    ["subdomains", "domain.tab.subdomains", data.subdomains.length],
    ["runs", "domain.tab.runs", data.runs.length],
  ];
  const open = (entityId: string | null) => entityId && select({ investigationId, entityId });

  return (
    <div>
      <button
        type="button"
        onClick={() => open(domainEntity.id)}
        className="mb-4 font-mono text-lg font-semibold hover:underline"
      >
        {domainEntity.value}
      </button>

      <div role="tablist" className="mb-4 flex gap-1 border-b border-border">
        {tabs.map(([id, label, count]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className={`-mb-px border-b-2 px-3 py-2 text-[13px] ${
              tab === id
                ? "border-accent font-medium text-text"
                : "border-transparent text-text-muted hover:text-text"
            }`}
          >
            {t(label)}
            <span className="ml-1.5 font-mono text-[11px] text-text-muted">{count}</span>
          </button>
        ))}
      </div>

      <div role="tabpanel">
        {tab === "dns" && (
          <FactsTable facts={data.dns} empty="domain.empty.dns" onOpen={open} showCurrent />
        )}
        {tab === "registration" && (
          <>
            {data.registrable && data.registrable.id !== domainEntity.id && (
              <p className="mb-3 text-[12px] text-text-muted">
                {t("domain.registrableNote", { domain: data.registrable.value })}
              </p>
            )}
            <FactsTable facts={data.registration} empty="domain.empty.registration" onOpen={open} />
          </>
        )}
        {tab === "subdomains" && <Subdomains facts={data.subdomains} onOpen={open} />}
        {tab === "runs" && <Runs runs={data.runs} />}
      </div>
    </div>
  );
}

export function predicateLabel(t: ReturnType<typeof useI18n>["t"], predicate: string) {
  const key = `predicate.${predicate}`;
  return hasKey(key) ? t(key) : predicate;
}

export function qualifier(json: string, name: string): unknown {
  try {
    return (JSON.parse(json) as Record<string, unknown>)[name];
  } catch {
    return undefined;
  }
}

export function FactsTable({
  facts,
  empty,
  onOpen,
  showCurrent = false,
}: {
  facts: FactView[];
  empty: MessageKey;
  onOpen: (entityId: string | null) => void;
  showCurrent?: boolean;
}) {
  const { t, formatDateTime } = useI18n();
  if (facts.length === 0) return <p className="text-[13px] text-text-muted">{t(empty)}</p>;

  return (
    <table className="w-full text-[13px]">
      <thead className="text-left text-[11px] uppercase tracking-wider text-text-muted">
        <tr className="border-b border-border">
          <th className="py-2 pr-3 font-medium">{t("domain.col.type")}</th>
          <th className="py-2 pr-3 font-medium">{t("domain.col.value")}</th>
          <th className="py-2 pr-3 font-medium">{t("domain.col.status")}</th>
          <th className="py-2 pr-3 font-medium">{t("domain.col.sources")}</th>
          <th className="py-2 font-medium">{t("domain.col.lastSeen")}</th>
        </tr>
      </thead>
      <tbody>
        {facts.map((fact) => {
          const preference = qualifier(fact.qualifiers, "preference");
          return (
            <tr
              key={`${fact.predicate}:${fact.value}`}
              className={`border-b border-border/60 align-top ${fact.objectEntityId ? "cursor-pointer hover:bg-surface-1" : ""}`}
              onClick={() => onOpen(fact.objectEntityId)}
            >
              <td className="py-2 pr-3 whitespace-nowrap text-text-muted">
                {predicateLabel(t, fact.predicate)}
              </td>
              <td className="py-2 pr-3 font-mono text-[12px] break-all">
                {typeof preference === "number" && (
                  <span className="mr-2 text-text-muted">{preference}</span>
                )}
                {fact.objectEntityId ? (
                  <button type="button" className="text-left hover:underline">
                    {fact.value}
                  </button>
                ) : (
                  fact.value
                )}
                {showCurrent && !fact.current && (
                  <span className="ml-2 font-sans text-[11px] text-text-muted italic">
                    {t("domain.notCurrent")}
                  </span>
                )}
              </td>
              <td className="py-2 pr-3">
                <StatusBadge status={fact.status} confidence={fact.confidence} />
              </td>
              <td className="py-2 pr-3 text-[12px] text-text-muted">{fact.sources.join(" · ")}</td>
              <td className="py-2 text-[12px] whitespace-nowrap text-text-muted">
                {formatDateTime(fact.lastSeen)}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function Subdomains({ facts, onOpen }: { facts: FactView[]; onOpen: (id: string | null) => void }) {
  const { t, formatDateTime } = useI18n();
  const [filter, setFilter] = useState("");
  const filtered = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return needle ? facts.filter((f) => f.value.toLowerCase().includes(needle)) : facts;
  }, [facts, filter]);
  const shown = filtered.slice(0, SUBDOMAIN_PAGE);

  if (facts.length === 0)
    return <p className="text-[13px] text-text-muted">{t("domain.empty.subdomains")}</p>;

  return (
    <div className="space-y-3">
      <p className="text-[12px] text-text-muted">{t("domain.ctNote")}</p>
      <div className="flex items-center gap-3">
        <input
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder={t("domain.filter")}
          aria-label={t("domain.filter")}
          className="h-8 w-72 rounded border border-border bg-field px-3 font-mono text-[12px] outline-none focus:border-text-muted focus:ring-2 focus:ring-text-muted/15"
        />
        <span className="text-[12px] text-text-muted">
          {t("domain.showing", { shown: shown.length, total: filtered.length })}
        </span>
      </div>
      <table className="w-full text-[13px]">
        <thead className="text-left text-[11px] uppercase tracking-wider text-text-muted">
          <tr className="border-b border-border">
            <th className="py-2 pr-3 font-medium">{t("domain.tab.subdomains")}</th>
            <th className="py-2 pr-3 font-medium">{t("domain.col.certificates")}</th>
            <th className="py-2 pr-3 font-medium">{t("domain.col.firstCert")}</th>
            <th className="py-2 font-medium">{t("domain.col.sources")}</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((fact) => {
            const certs = qualifier(fact.qualifiers, "certificates");
            const first = qualifier(fact.qualifiers, "firstNotBefore");
            return (
              <tr
                key={fact.value}
                className="cursor-pointer border-b border-border/60 hover:bg-surface-1"
                onClick={() => onOpen(fact.objectEntityId)}
              >
                <td className="py-1.5 pr-3 font-mono text-[12px] break-all">
                  <button type="button" className="text-left hover:underline">
                    {fact.value}
                  </button>
                </td>
                <td className="py-1.5 pr-3 font-mono text-[12px] text-text-muted">
                  {typeof certs === "number" ? certs : "—"}
                </td>
                <td className="py-1.5 pr-3 text-[12px] text-text-muted">
                  {typeof first === "string" ? formatDateTime(first) : "—"}
                </td>
                <td className="py-1.5 text-[12px] text-text-muted">{fact.sources.join(" · ")}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function Runs({ runs }: { runs: RunView[] }) {
  const { t, formatDateTime } = useI18n();
  if (runs.length === 0)
    return <p className="text-[13px] text-text-muted">{t("domain.empty.runs")}</p>;
  return (
    <table className="w-full text-[13px]">
      <thead className="text-left text-[11px] uppercase tracking-wider text-text-muted">
        <tr className="border-b border-border">
          <th className="py-2 pr-3 font-medium">{t("domain.col.date")}</th>
          <th className="py-2 pr-3 font-medium">{t("domain.col.result")}</th>
          <th className="py-2 pr-3 font-medium">OPSEC</th>
          <th className="py-2 font-medium">{t("domain.col.observations")}</th>
        </tr>
      </thead>
      <tbody>
        {runs.map((run) => {
          const statusKey = `domain.status.${run.status}`;
          const opsecKey = `opsec.${run.opsecProfile}`;
          return (
            <tr key={run.id} className="border-b border-border/60">
              <td className="py-2 pr-3 whitespace-nowrap">{formatDateTime(run.startedAt)}</td>
              <td className="py-2 pr-3">{hasKey(statusKey) ? t(statusKey) : run.status}</td>
              <td className="py-2 pr-3 text-text-muted">
                {hasKey(opsecKey) ? t(opsecKey) : run.opsecProfile}
              </td>
              <td className="py-2 font-mono text-[12px]">{run.observations}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
