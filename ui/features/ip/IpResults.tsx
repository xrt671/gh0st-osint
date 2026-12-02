import type { ReactNode } from "react";
import { useUiStore } from "../../app/ui-store";
import { Notice } from "../../components/Notice";
import { StatusBadge } from "../../components/StatusBadge";
import { hasKey, type MessageKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useGeoStatus, useIpView } from "../../lib/queries";
import type { FactView, LinkedEntityView } from "../../lib/types";
import { predicateLabel, qualifier, Runs } from "../domain/DomainResults";

/** Nombre del país en el idioma de la interfaz a partir del código ISO. */
function countryName(code: string, lang: string): string {
  try {
    const name = new Intl.DisplayNames([lang], { type: "region" }).of(code);
    return name && name !== code ? `${name} (${code})` : code;
  } catch {
    return code;
  }
}

export function IpResults({ investigationId, ip }: { investigationId: string; ip: string }) {
  const { t, lang } = useI18n();
  const message = useErrorMessage();
  const view = useIpView(investigationId, ip);
  const geo = useGeoStatus();
  const select = useUiStore((s) => s.select);

  if (view.isPending) return <p className="text-text-muted">{t("common.loading")}</p>;
  if (view.isError) return <Notice tone="error">{message(view.error)}</Notice>;
  const data = view.data;
  const open = (entityId: string | null) => entityId && select({ investigationId, entityId });
  const scopeKey = `ip.scope.${data.scope}`;

  if (!data.ip) {
    return (
      <div>
        <h2 className="mb-2 font-mono text-lg font-semibold">{ip}</h2>
        <p className="text-text-muted">{t("ip.notInvestigated")}</p>
      </div>
    );
  }
  const ipEntity = data.ip;
  const withCountries = (facts: FactView[]) =>
    facts.map((f) =>
      f.predicate.endsWith(".country") ? { ...f, value: countryName(f.value, lang) } : f,
    );

  return (
    <div className="space-y-6">
      <div className="flex items-baseline gap-3">
        <button
          type="button"
          onClick={() => open(ipEntity.id)}
          className="font-mono text-lg font-semibold hover:underline"
        >
          {ipEntity.value}
        </button>
        <span className="text-[12px] text-text-muted">
          {hasKey(scopeKey) ? t(scopeKey) : data.scope}
        </span>
      </div>

      <Card title="ip.section.network" empty="ip.empty.network" count={data.netblocks.length}>
        {data.netblocks.map((block) => (
          <Linked
            key={block.link.objectEntityId ?? block.link.value}
            item={{ ...block, details: withCountries(block.details) }}
            onOpen={open}
          />
        ))}
      </Card>

      <Card title="ip.section.asn" empty="ip.empty.asn" count={data.asns.length}>
        {data.asns.map((asn) => (
          <Linked
            key={asn.link.objectEntityId ?? asn.link.value}
            item={{ ...asn, details: withCountries(asn.details) }}
            onOpen={open}
          />
        ))}
      </Card>

      <Card title="ip.section.reverse" empty="ip.empty.reverse" count={data.reverseDns.length}>
        <ul className="space-y-1.5">
          {data.reverseDns.map((fact) => {
            const confirmed = qualifier(fact.qualifiers, "forwardConfirmed") === true;
            return (
              <li key={fact.value} className="flex flex-wrap items-center gap-3 text-[13px]">
                <button
                  type="button"
                  onClick={() => open(fact.objectEntityId)}
                  className="font-mono text-[12px] hover:underline"
                >
                  {fact.value}
                </button>
                <span className="text-[12px] text-text-muted">
                  {t(confirmed ? "ip.ptr.confirmed" : "ip.ptr.unconfirmed")}
                </span>
                <StatusBadge status={fact.status} confidence={fact.confidence} />
              </li>
            );
          })}
        </ul>
      </Card>

      <Card title="ip.section.geo" empty="ip.empty.geo" count={data.geolocation.length}>
        <p className="mb-2 text-[12px] text-text-muted">{t("ip.geo.approximate")}</p>
        <DetailList facts={withCountries(data.geolocation)} onOpen={open} />
        {geo.data && (
          <p className="mt-2 text-[11px] text-text-muted">
            {geo.data.attribution} · <span className="font-mono">{geo.data.attributionUrl}</span>
          </p>
        )}
      </Card>

      <Card title="ip.section.domains" empty="ip.empty.domains" count={data.domains.length}>
        <ul className="flex flex-wrap gap-x-4 gap-y-1">
          {data.domains.map((fact) => (
            <li key={fact.value} className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => open(fact.objectEntityId)}
                className="font-mono text-[12px] hover:underline"
              >
                {fact.value}
              </button>
              <span className="text-[11px] text-text-muted">{fact.sources.join(" · ")}</span>
            </li>
          ))}
        </ul>
      </Card>

      <Card title="ip.section.runs" empty="domain.empty.runs" count={data.runs.length}>
        <Runs runs={data.runs} />
      </Card>
    </div>
  );
}

function Card({
  title,
  empty,
  count,
  children,
}: {
  title: MessageKey;
  empty: MessageKey;
  count: number;
  children: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <section>
      <h3 className="mb-2 border-b border-border pb-1.5 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
        {t(title)}
        <span className="ml-1.5 font-mono">{count}</span>
      </h3>
      {count === 0 ? <p className="text-[13px] text-text-muted">{t(empty)}</p> : children}
    </section>
  );
}

function Linked({
  item,
  onOpen,
}: {
  item: LinkedEntityView;
  onOpen: (entityId: string | null) => void;
}) {
  const { link, details } = item;
  return (
    <div className="mb-4 last:mb-0">
      <div className="mb-1.5 flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={() => onOpen(link.objectEntityId)}
          className="font-mono text-[14px] font-medium hover:underline"
        >
          {link.value}
        </button>
        <StatusBadge status={link.status} confidence={link.confidence} />
        <span className="text-[12px] text-text-muted">{link.sources.join(" · ")}</span>
      </div>
      {details.length > 0 && <DetailList facts={details} onOpen={onOpen} />}
    </div>
  );
}

/**
 * Datos de una entidad en formato dato → valor (más compacto que la tabla de dominios). La
 * fuente y la fecha se muestran en pequeño bajo cada valor; el estado, si el dato es una
 * relación.
 */
function DetailList({
  facts,
  onOpen,
}: {
  facts: FactView[];
  onOpen: (entityId: string | null) => void;
}) {
  const { t, formatDateTime } = useI18n();
  return (
    <dl className="grid grid-cols-[minmax(120px,180px)_1fr] gap-x-4 border-l border-border pl-3 text-[13px]">
      {facts.map((fact) => (
        <div key={`${fact.predicate}:${fact.value}`} className="contents">
          <dt className="py-1 text-text-muted">{predicateLabel(t, fact.predicate)}</dt>
          <dd className="min-w-0 py-1">
            <span className="flex flex-wrap items-center gap-2">
              {fact.objectEntityId ? (
                <button
                  type="button"
                  onClick={() => onOpen(fact.objectEntityId)}
                  className="break-words text-left hover:underline"
                >
                  {fact.value}
                </button>
              ) : (
                <span className="break-words">{fact.value}</span>
              )}
              {fact.status && <StatusBadge status={fact.status} confidence={fact.confidence} />}
            </span>
            <span className="block text-[11px] text-text-muted">
              {fact.sources.join(" · ")} · {formatDateTime(fact.lastSeen)}
            </span>
          </dd>
        </div>
      ))}
    </dl>
  );
}
