import {
  Ban,
  CircleDashed,
  CircleX,
  Clock,
  Eye,
  ScrollText,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import { type ReactNode, useMemo, useState } from "react";
import { useUiStore } from "../../app/ui-store";
import { Notice } from "../../components/Notice";
import { hasKey, type MessageKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useCertificateView } from "../../lib/queries";
import type { CertificateSummary, FactView } from "../../lib/types";
import { qualifier, Runs } from "../domain/DomainResults";

const DAY = 86_400_000;
const EXPIRING_DAYS = 30;
const VISIBLE_NAMES = 6;

export type CertStatus =
  | { kind: "revoked" }
  | { kind: "expired" }
  | { kind: "notYetValid" }
  | { kind: "expiring"; days: number }
  | { kind: "valid"; days: number };

/** Estado de un certificado en `now`: revocado y caducado mandan sobre la vigencia. */
export function certStatus(cert: CertificateSummary, now = Date.now()): CertStatus | null {
  if (cert.revoked) return { kind: "revoked" };
  if (!cert.notAfter) return null;
  const end = Date.parse(cert.notAfter);
  const start = cert.notBefore ? Date.parse(cert.notBefore) : Number.NaN;
  if (Number.isNaN(end)) return null;
  if (end < now) return { kind: "expired" };
  if (!Number.isNaN(start) && start > now) return { kind: "notYetValid" };
  const days = Math.floor((end - now) / DAY);
  return days <= EXPIRING_DAYS ? { kind: "expiring", days } : { kind: "valid", days };
}

const STATUS_ICON = {
  revoked: Ban,
  expired: CircleX,
  notYetValid: CircleDashed,
  expiring: Clock,
  valid: ShieldCheck,
} as const;

/** Estado con icono y texto (nunca solo color). */
function StatusChip({ status }: { status: CertStatus | null }) {
  const { t } = useI18n();
  if (!status) return null;
  const Icon = STATUS_ICON[status.kind];
  const label =
    status.kind === "expiring"
      ? t("cert.status.expiring", { days: status.days })
      : t(`cert.status.${status.kind}`);
  const strong = status.kind !== "valid";
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-px text-[11px] ${
        strong ? "border-accent-hover/70 text-text" : "border-border text-text-muted"
      }`}
    >
      <Icon aria-hidden className={`size-3 ${strong ? "text-accent-hover" : ""}`} />
      {label}
    </span>
  );
}

function useDate() {
  const { lang } = useI18n();
  return useMemo(() => {
    const format = new Intl.DateTimeFormat(lang, { dateStyle: "medium" });
    return (iso: string | null | undefined) => {
      if (!iso) return "—";
      const time = Date.parse(iso);
      return Number.isNaN(time) ? iso : format.format(time);
    };
  }, [lang]);
}

function latest(facts: FactView[], predicate: string): FactView | undefined {
  return facts
    .filter((f) => f.predicate === predicate)
    .sort((a, b) => b.lastSeen.localeCompare(a.lastSeen))[0];
}

export function CertificateResults({
  investigationId,
  domain,
}: {
  investigationId: string;
  domain: string;
}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const view = useCertificateView(investigationId, domain);
  const select = useUiStore((s) => s.select);
  const [onlyTarget, setOnlyTarget] = useState(true);

  if (view.isPending) return <p className="text-text-muted">{t("common.loading")}</p>;
  if (view.isError) return <Notice tone="error">{message(view.error)}</Notice>;
  const data = view.data;
  const open = (entityId: string | null | undefined) =>
    entityId && select({ investigationId, entityId });

  if (!data.domain && data.certificates.length === 0) {
    return (
      <div>
        <h2 className="mb-2 font-mono text-lg font-semibold">{domain}</h2>
        <p className="text-text-muted">{t("cert.notInvestigated")}</p>
      </div>
    );
  }

  const now = Date.now();
  const statuses = data.certificates.map((c) => certStatus(c, now));
  const count = (kind: CertStatus["kind"]) => statuses.filter((s) => s?.kind === kind).length;
  const issuers = new Map<string, number>();
  for (const cert of data.certificates) {
    const name = cert.issuerOrg ?? "—";
    issuers.set(name, (issuers.get(name) ?? 0) + 1);
  }
  const anyCoversTarget = data.certificates.some((c) => c.coversTarget);
  const filtering = onlyTarget && anyCoversTarget;
  const shown = filtering ? data.certificates.filter((c) => c.coversTarget) : data.certificates;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-baseline gap-3">
        {data.domain ? (
          <button
            type="button"
            onClick={() => open(data.domain?.id)}
            className="font-mono text-lg font-semibold hover:underline"
          >
            {data.domain.value}
          </button>
        ) : (
          <h2 className="font-mono text-lg font-semibold">{domain}</h2>
        )}
      </div>

      {data.certificates.length > 0 && (
        <div className="flex flex-wrap gap-x-5 gap-y-2 rounded-md border border-border bg-surface-1 px-4 py-3 text-[12px]">
          <Stat icon={ShieldCheck} text={t("cert.summary.valid", { count: count("valid") })} />
          <Stat
            icon={Clock}
            strong={count("expiring") > 0}
            text={t("cert.summary.expiring", { count: count("expiring") })}
          />
          <Stat icon={CircleX} text={t("cert.summary.expired", { count: count("expired") })} />
          <Stat
            icon={Ban}
            strong={count("revoked") > 0}
            text={t("cert.summary.revoked", { count: count("revoked") })}
          />
          <span className="text-text-muted">
            {t("cert.summary.issuers")}:{" "}
            {[...issuers.entries()]
              .sort((a, b) => b[1] - a[1])
              .map(([name, n]) => `${name} (${n})`)
              .join(" · ")}
          </span>
        </div>
      )}

      <Card title="cert.section.tls" empty="cert.empty.tls" count={data.tls.chain.length}>
        <TlsPanel
          facts={data.tls.facts}
          chain={data.tls.chain}
          ctSeen={data.certificates.some((c) => c.inCt)}
          onOpen={open}
        />
      </Card>

      <Card
        title="cert.section.certificates"
        empty="cert.empty.certificates"
        count={data.certificates.length}
      >
        {anyCoversTarget && data.certificates.some((c) => !c.coversTarget) && (
          <label className="mb-3 flex cursor-pointer items-center gap-2 text-[12px]">
            <input
              type="checkbox"
              checked={onlyTarget}
              onChange={(e) => setOnlyTarget(e.target.checked)}
              className="accent-[var(--color-accent)]"
            />
            {t("cert.filter.target", { domain: data.domain?.value ?? domain })}
          </label>
        )}
        {data.truncated && (
          <p className="mb-2 text-[12px] text-text-muted">{t("cert.truncated")}</p>
        )}
        <ul className="space-y-3">
          {shown.map((cert) => (
            <li key={cert.entityId}>
              <CertificateCard cert={cert} now={now} onOpen={open} />
            </li>
          ))}
        </ul>
      </Card>

      <Card
        title="cert.section.related"
        empty="cert.empty.related"
        count={data.relatedDomains.length}
      >
        <p className="mb-2 text-[12px] text-text-muted">{t("cert.related.hint")}</p>
        <ul className="flex flex-wrap gap-x-4 gap-y-1">
          {data.relatedDomains.map((related) => (
            <li key={related.entityId} className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => open(related.entityId)}
                className="font-mono text-[12px] hover:underline"
              >
                {related.value}
              </button>
              <span className="text-[11px] text-text-muted">
                {t("cert.related.count", { count: related.certificates })}
              </span>
            </li>
          ))}
        </ul>
      </Card>

      <Card title="cert.section.runs" empty="domain.empty.runs" count={data.runs.length}>
        <Runs runs={data.runs} />
      </Card>
    </div>
  );
}

function Stat({
  icon: Icon,
  text,
  strong = false,
}: {
  icon: typeof Clock;
  text: string;
  strong?: boolean;
}) {
  return (
    <span className={`flex items-center gap-1.5 ${strong ? "text-text" : "text-text-muted"}`}>
      <Icon aria-hidden className={`size-3.5 ${strong ? "text-accent-hover" : ""}`} />
      {text}
    </span>
  );
}

function TlsPanel({
  facts,
  chain,
  ctSeen,
  onOpen,
}: {
  facts: FactView[];
  chain: CertificateSummary[];
  ctSeen: boolean;
  onOpen: (entityId: string | null | undefined) => void;
}) {
  const { t, formatDateTime } = useI18n();
  const date = useDate();
  const verification = latest(facts, "tls.verification");
  const protocol = latest(facts, "tls.protocol");
  const cipher = latest(facts, "tls.cipher");
  const code = verification?.value ?? "";
  const trusted = code === "trusted";
  const reasonKey = `cert.tls.reason.${code}`;
  const ip = verification ? qualifier(verification.qualifiers, "ip") : undefined;
  const port = verification ? qualifier(verification.qualifiers, "port") : undefined;
  const store = verification ? qualifier(verification.qualifiers, "trustStore") : undefined;
  const leaf = chain[0];

  return (
    <div className="space-y-3 text-[13px]">
      {verification && (
        <div className="flex flex-wrap items-center gap-3">
          <span
            className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[12px] ${
              trusted ? "border-border" : "border-accent-hover/70"
            }`}
          >
            {trusted ? (
              <ShieldCheck aria-hidden className="size-3.5" />
            ) : (
              <ShieldX aria-hidden className="size-3.5 text-accent-hover" />
            )}
            {trusted ? t("cert.tls.trusted") : t("cert.tls.untrusted")}
            {!trusted && hasKey(reasonKey) && <span>· {t(reasonKey)}</span>}
          </span>
          {typeof ip === "string" && (
            <span className="font-mono text-[12px] text-text-muted">
              {t("cert.tls.endpoint", { ip, port: String(port ?? "") })}
            </span>
          )}
          <span className="text-[11px] text-text-muted">
            {formatDateTime(verification.lastSeen)}
          </span>
        </div>
      )}
      <dl className="grid grid-cols-[minmax(120px,160px)_1fr] gap-x-4 gap-y-1">
        {protocol && (
          <>
            <dt className="text-text-muted">{t("cert.tls.protocol")}</dt>
            <dd className="font-mono text-[12px]">{protocol.value}</dd>
          </>
        )}
        {cipher && (
          <>
            <dt className="text-text-muted">{t("cert.tls.cipher")}</dt>
            <dd className="font-mono text-[12px]">{cipher.value}</dd>
          </>
        )}
      </dl>
      {leaf && !leaf.inCt && ctSeen && (
        <Notice tone="info">
          <strong>{t("cert.notInCt")}.</strong> {t("cert.notInCt.hint")}
        </Notice>
      )}
      <div>
        <h4 className="mb-1.5 text-[12px] text-text-muted">{t("cert.tls.chain")}</h4>
        <ol className="space-y-1.5 border-l border-border pl-3">
          {chain.map((cert, index) => (
            <li key={cert.entityId} className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
              <span className="font-mono text-[11px] text-text-muted">{index}</span>
              <button
                type="button"
                onClick={() => onOpen(cert.entityId)}
                className="text-left hover:underline"
              >
                {cert.label}
              </button>
              <span className="text-[12px] text-text-muted">
                {cert.issuerOrg ?? cert.issuer ?? ""}
              </span>
              <span className="text-[12px] text-text-muted">
                {date(cert.notBefore)} → {date(cert.notAfter)}
              </span>
              <StatusChip status={certStatus(cert)} />
              {index === 0 && (
                <span className="text-[11px] text-text-muted">
                  {cert.inCt ? t("cert.inCt") : t("cert.notInCt")}
                </span>
              )}
            </li>
          ))}
        </ol>
      </div>
      {typeof store === "string" && (
        <p className="text-[11px] text-text-muted">{t("cert.tls.store", { store })}</p>
      )}
    </div>
  );
}

function CertificateCard({
  cert,
  now,
  onOpen,
}: {
  cert: CertificateSummary;
  now: number;
  onOpen: (entityId: string | null | undefined) => void;
}) {
  const { t } = useI18n();
  const date = useDate();
  const [allNames, setAllNames] = useState(false);
  const [details, setDetails] = useState(false);
  const names = allNames ? cert.names : cert.names.slice(0, VISIBLE_NAMES);
  const validationKey = `cert.validation.${cert.validation ?? ""}`;
  const kindKey = `cert.kind.${cert.kind ?? ""}`;

  return (
    <article className="rounded-md border border-border px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <button
          type="button"
          onClick={() => onOpen(cert.entityId)}
          className="text-left text-[14px] font-medium hover:underline"
        >
          {cert.label}
        </button>
        <StatusChip status={certStatus(cert, now)} />
        {cert.served && (
          <span className="inline-flex items-center gap-1 text-[11px] text-text-muted">
            <Eye aria-hidden className="size-3" />
            {t("cert.served")}
          </span>
        )}
        {cert.validation && hasKey(validationKey) && (
          <span className="text-[11px] text-text-muted">{t(validationKey)}</span>
        )}
      </div>
      <dl className="mt-1.5 grid grid-cols-[minmax(110px,150px)_1fr] gap-x-4 gap-y-0.5 text-[12px]">
        <dt className="text-text-muted">{t("cert.field.issuerOrg")}</dt>
        <dd>
          <EntityLink id={cert.issuerOrgId} label={cert.issuerOrg ?? "—"} onOpen={onOpen} />
        </dd>
        {cert.subjectOrg && (
          <>
            <dt className="text-text-muted">{t("cert.field.subjectOrg")}</dt>
            <dd>
              <EntityLink id={cert.subjectOrgId} label={cert.subjectOrg} onOpen={onOpen} />
            </dd>
          </>
        )}
        <dt className="text-text-muted">{t("cert.field.validity")}</dt>
        <dd>
          {date(cert.notBefore)} → {date(cert.notAfter)}
        </dd>
        <dt className="text-text-muted">{t("cert.field.key")}</dt>
        <dd className="font-mono text-[11px]">
          {cert.publicKey ?? "—"} · {cert.signatureAlgorithm ?? "—"}
        </dd>
        <dt className="text-text-muted">{t("cert.field.names", { count: cert.names.length })}</dt>
        <dd className="min-w-0">
          <span className="font-mono text-[11px] break-words">{names.join(", ")}</span>
          {cert.names.length > VISIBLE_NAMES && (
            <button
              type="button"
              onClick={() => setAllNames((v) => !v)}
              className="ml-2 text-[11px] text-text-muted underline"
            >
              {allNames ? t("cert.names.less") : t("cert.names.more", { count: cert.names.length })}
            </button>
          )}
        </dd>
      </dl>
      <button
        type="button"
        onClick={() => setDetails((v) => !v)}
        aria-expanded={details}
        className="mt-1.5 inline-flex items-center gap-1 text-[11px] text-text-muted hover:text-text"
      >
        <ScrollText aria-hidden className="size-3" />
        SHA-256 <span className="font-mono">{cert.sha256.slice(0, 16)}…</span>
      </button>
      {details && (
        <dl className="mt-1.5 grid grid-cols-[minmax(110px,150px)_1fr] gap-x-4 gap-y-0.5 border-l border-border pl-3 text-[12px]">
          <Detail label={t("cert.field.subject")} value={cert.subject} />
          <Detail label={t("cert.field.issuer")} value={cert.issuer} />
          <Detail label={t("cert.field.serial")} value={cert.serial} mono />
          <Detail label="SHA-256" value={cert.sha256} mono />
          <Detail label="SHA-1" value={cert.sha1} mono />
          <Detail
            label={t("cert.field.kind")}
            value={cert.kind && hasKey(kindKey) ? t(kindKey) : cert.kind}
          />
          <Detail label={t("cert.field.sources")} value={cert.sources.join(" · ")} />
        </dl>
      )}
    </article>
  );
}

function Detail({
  label,
  value,
  mono = false,
}: {
  label: string;
  value: string | null | undefined;
  mono?: boolean;
}) {
  if (!value) return null;
  return (
    <>
      <dt className="text-text-muted">{label}</dt>
      <dd className={`break-all ${mono ? "font-mono text-[11px]" : ""}`}>{value}</dd>
    </>
  );
}

function EntityLink({
  id,
  label,
  onOpen,
}: {
  id: string | null;
  label: string;
  onOpen: (entityId: string | null | undefined) => void;
}) {
  if (!id) return <span>{label}</span>;
  return (
    <button type="button" onClick={() => onOpen(id)} className="text-left hover:underline">
      {label}
    </button>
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
