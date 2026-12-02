import { type LucideIcon, ShieldAlert, ShieldCheck, ShieldQuestion, ShieldX } from "lucide-react";
import type { ReactNode } from "react";
import { useUiStore } from "../../app/ui-store";
import { Notice } from "../../components/Notice";
import { hasKey, type MessageKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useEmailView } from "../../lib/queries";
import type { BreachView, FactView } from "../../lib/types";
import { qualifier, Runs } from "../domain/DomainResults";

/** Valoración de un control de correo: siempre icono + texto, nunca solo color. */
export type Grade = "good" | "weak" | "bad" | "info";

const GRADE_ICON: Record<Grade, LucideIcon> = {
  good: ShieldCheck,
  weak: ShieldAlert,
  bad: ShieldX,
  info: ShieldQuestion,
};

/** Hechos más recientes de un predicado (puede haber varios registros a la vez). */
export function current(facts: FactView[], predicate: string): FactView[] {
  const matching = facts.filter((f) => f.predicate === predicate);
  // biome-ignore lint/complexity/useMathMinMax: ISO-8601 strings, Math.max would coerce to NaN.
  const last = matching.reduce((max, f) => (f.lastSeen > max ? f.lastSeen : max), "");
  return matching.filter((f) => f.lastSeen === last);
}

const present = (fact: FactView | undefined) =>
  fact !== undefined && qualifier(fact.qualifiers, "present") !== false;

/** Valoración del SPF según su `all` (RFC 7208). */
export function spfGrade(facts: FactView[]): { grade: Grade; key: MessageKey } {
  const records = current(facts, "mail.spf").filter((f) => present(f));
  if (records.length === 0) return { grade: "bad", key: "email.spf.missing" };
  if (records.length > 1) return { grade: "bad", key: "email.spf.multiple" };
  const all = qualifier(records[0]?.qualifiers ?? "{}", "all");
  switch (all) {
    case "-all":
      return { grade: "good", key: "email.spf.fail" };
    case "~all":
      return { grade: "weak", key: "email.spf.softfail" };
    case "+all":
      return { grade: "bad", key: "email.spf.pass" };
    case "?all":
      return { grade: "weak", key: "email.spf.neutral" };
    default:
      return { grade: "info", key: "email.spf.noAll" };
  }
}

/** Valoración de la política DMARC (`p=`). */
export function dmarcGrade(facts: FactView[]): { grade: Grade; key: MessageKey } {
  const record = current(facts, "mail.dmarc").find((f) => present(f));
  if (!record) return { grade: "bad", key: "email.dmarc.missing" };
  const p = String(qualifier(record.qualifiers, "p") ?? "").toLowerCase();
  if (p === "reject") return { grade: "good", key: "email.dmarc.reject" };
  if (p === "quarantine") return { grade: "good", key: "email.dmarc.quarantine" };
  if (p === "none") return { grade: "weak", key: "email.dmarc.none" };
  return { grade: "bad", key: "email.dmarc.invalid" };
}

function GradeChip({ grade, label }: { grade: Grade; label: string }) {
  const Icon = GRADE_ICON[grade];
  const strong = grade === "bad" || grade === "weak";
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-px text-[11px] ${
        grade === "bad" ? "border-accent-hover/70 text-text" : "border-border text-text-muted"
      }`}
    >
      <Icon aria-hidden className={`size-3 ${strong ? "text-accent-hover" : ""}`} />
      {label}
    </span>
  );
}

export function EmailResults({
  investigationId,
  target,
}: {
  investigationId: string;
  target: string;
}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const view = useEmailView(investigationId, target);
  const select = useUiStore((s) => s.select);

  if (view.isPending) return <p className="text-text-muted">{t("common.loading")}</p>;
  if (view.isError) return <Notice tone="error">{message(view.error)}</Notice>;
  const data = view.data;
  const open = (entityId: string | null | undefined) =>
    entityId && select({ investigationId, entityId });
  const isEmail = target.includes("@");

  if (!data.target) {
    return (
      <div>
        <h2 className="mb-2 font-mono text-lg font-semibold">{target}</h2>
        <p className="text-text-muted">{t("email.notInvestigated")}</p>
      </div>
    );
  }

  const categories = data.address.filter((f) => f.predicate === "email.category");
  const tag = data.address.find((f) => f.predicate === "email.tag");
  const mailChecked = data.mail.some(
    (f) => f.predicate === "mail.spf" || f.predicate === "mail.dmarc",
  );
  const dkimChecked = data.mail.some((f) => f.predicate === "mail.dkim");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-baseline gap-3">
        <button
          type="button"
          onClick={() => open(data.target?.id)}
          className="font-mono text-lg font-semibold hover:underline"
        >
          {data.target.value}
        </button>
        {isEmail && data.domain && (
          <button
            type="button"
            onClick={() => open(data.domain?.id)}
            className="font-mono text-[12px] text-text-muted hover:underline"
          >
            @{data.domain.value}
          </button>
        )}
      </div>

      {isEmail && (
        <Card title="email.section.address">
          <div className="flex flex-wrap items-center gap-2 text-[13px]">
            {categories.length === 0 && (
              <span className="text-text-muted">{t("email.category.personal")}</span>
            )}
            {categories.map((c) => {
              const key = `email.category.${c.value}`;
              return (
                <GradeChip key={c.value} grade="info" label={hasKey(key) ? t(key) : c.value} />
              );
            })}
            {tag && (
              <span className="text-[12px] text-text-muted">
                {t("email.tag", { tag: tag.value })}
              </span>
            )}
          </div>
        </Card>
      )}

      <Card title="email.section.posture">
        {!mailChecked ? (
          <p className="text-[13px] text-text-muted">{t("email.empty.posture")}</p>
        ) : (
          <Posture mx={data.mx} mail={data.mail} onOpen={open} />
        )}
      </Card>

      <Card title="email.section.dkim">
        {!dkimChecked ? (
          <p className="text-[13px] text-text-muted">{t("email.empty.dkim")}</p>
        ) : (
          <Dkim mail={data.mail} onOpen={open} />
        )}
      </Card>

      {isEmail && (
        <Card title="email.section.breaches">
          <Breaches check={data.breachCheck} breaches={data.breaches} onOpen={open} />
        </Card>
      )}

      <Card title="email.section.runs">
        <Runs runs={data.runs} />
      </Card>
    </div>
  );
}

function Row({
  label,
  status,
  children,
}: {
  label: string;
  status?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="grid grid-cols-[minmax(90px,120px)_1fr] gap-x-4 border-b border-border/60 py-2 last:border-0">
      <dt className="text-[13px] text-text-muted">{label}</dt>
      <dd className="min-w-0 space-y-1 text-[13px]">
        {status}
        {children}
      </dd>
    </div>
  );
}

function Posture({
  mx,
  mail,
  onOpen,
}: {
  mx: FactView[];
  mail: FactView[];
  onOpen: (id: string | null | undefined) => void;
}) {
  const { t } = useI18n();
  const spf = spfGrade(mail);
  const dmarc = dmarcGrade(mail);
  const spfRecord = current(mail, "mail.spf").find((f) => present(f));
  const dmarcRecord = current(mail, "mail.dmarc").find((f) => present(f));
  const includes = current(mail, "mail.spf_include");
  const lookups = Number(qualifier(spfRecord?.qualifiers ?? "{}", "lookups") ?? 0);
  const inherited = qualifier(dmarcRecord?.qualifiers ?? "{}", "inheritedFrom");
  const rua = qualifier(dmarcRecord?.qualifiers ?? "{}", "rua");
  const sortedMx = [...mx].sort(
    (a, b) =>
      Number(qualifier(a.qualifiers, "preference") ?? 0) -
      Number(qualifier(b.qualifiers, "preference") ?? 0),
  );
  const nullMx = mx.some((f) => f.value === ".");

  const simple = (predicate: string, label: MessageKey) => {
    const fact = current(mail, predicate)[0];
    return (
      <Row label={t(label)}>
        {present(fact) ? (
          <span className="break-all font-mono text-[11px]">{fact?.value}</span>
        ) : (
          <span className="text-text-muted">{t("email.absent")}</span>
        )}
      </Row>
    );
  };

  return (
    <dl>
      <Row
        label="MX"
        status={
          mx.length === 0 ? (
            <GradeChip grade="info" label={t("email.mx.none")} />
          ) : nullMx ? (
            <GradeChip grade="info" label={t("email.mx.null")} />
          ) : null
        }
      >
        <ul className="space-y-0.5">
          {sortedMx
            .filter((f) => f.value !== ".")
            .map((f) => (
              <li key={f.value} className="flex items-center gap-2">
                <span className="w-8 font-mono text-[11px] text-text-muted">
                  {String(qualifier(f.qualifiers, "preference") ?? "")}
                </span>
                <button
                  type="button"
                  onClick={() => onOpen(f.objectEntityId)}
                  className="font-mono text-[12px] hover:underline"
                >
                  {f.value}
                </button>
              </li>
            ))}
        </ul>
      </Row>
      <Row label="SPF" status={<GradeChip grade={spf.grade} label={t(spf.key)} />}>
        {spfRecord && <p className="break-all font-mono text-[11px]">{spfRecord.value}</p>}
        {includes.length > 0 && (
          <p className="flex flex-wrap gap-x-3 gap-y-0.5 text-[12px]">
            <span className="text-text-muted">{t("email.spf.includes")}</span>
            {includes.map((f) => (
              <button
                key={f.value}
                type="button"
                onClick={() => onOpen(f.objectEntityId)}
                className="font-mono text-[11px] hover:underline"
              >
                {f.value}
              </button>
            ))}
          </p>
        )}
        {lookups > 10 && (
          <GradeChip grade="bad" label={t("email.spf.tooManyLookups", { count: lookups })} />
        )}
      </Row>
      <Row label="DMARC" status={<GradeChip grade={dmarc.grade} label={t(dmarc.key)} />}>
        {dmarcRecord && <p className="break-all font-mono text-[11px]">{dmarcRecord.value}</p>}
        {typeof inherited === "string" && (
          <p className="text-[12px] text-text-muted">
            {t("email.dmarc.inherited", { domain: inherited })}
          </p>
        )}
        {Array.isArray(rua) && rua.length > 0 && (
          <p className="text-[12px] text-text-muted">
            {t("email.dmarc.reports")}: <span className="font-mono">{rua.join(", ")}</span>
          </p>
        )}
      </Row>
      {simple("mail.mta_sts", "email.mtaSts")}
      {simple("mail.tls_rpt", "email.tlsRpt")}
      {simple("mail.bimi", "email.bimi")}
    </dl>
  );
}

function Dkim({
  mail,
  onOpen,
}: {
  mail: FactView[];
  onOpen: (id: string | null | undefined) => void;
}) {
  const { t } = useI18n();
  const found = current(mail, "mail.dkim").filter((f) => present(f));
  const delegated = current(mail, "mail.dkim_delegated");
  if (found.length === 0) {
    return (
      <div className="space-y-1 text-[13px]">
        <GradeChip grade="info" label={t("email.dkim.none")} />
        <p className="text-[12px] text-text-muted">{t("email.dkim.noneHint")}</p>
      </div>
    );
  }
  return (
    <ul className="space-y-1.5 text-[13px]">
      {found.map((f) => {
        const bits = qualifier(f.qualifiers, "bits");
        const keyType = String(qualifier(f.qualifiers, "keyType") ?? "rsa");
        const revoked = qualifier(f.qualifiers, "revoked") === true;
        const target = qualifier(f.qualifiers, "target");
        const provider = delegated.find((d) => qualifier(d.qualifiers, "selector") === f.value);
        return (
          <li key={f.value} className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
            <span className="font-mono text-[12px] font-medium">{f.value}</span>
            <span className="font-mono text-[11px] text-text-muted">
              {keyType.toUpperCase()}
              {typeof bits === "number" ? ` ~${bits}` : ""}
            </span>
            {typeof bits === "number" && bits < 2048 && keyType === "rsa" && (
              <GradeChip grade="weak" label={t("email.dkim.short")} />
            )}
            {revoked && <GradeChip grade="info" label={t("email.dkim.revoked")} />}
            {typeof target === "string" && (
              <span className="text-[12px] text-text-muted">
                {t("email.dkim.delegated")}{" "}
                <button
                  type="button"
                  onClick={() => onOpen(provider?.objectEntityId)}
                  className="font-mono text-[11px] hover:underline"
                >
                  {target}
                </button>
              </span>
            )}
          </li>
        );
      })}
    </ul>
  );
}

function Breaches({
  check,
  breaches,
  onOpen,
}: {
  check: FactView | null;
  breaches: BreachView[];
  onOpen: (id: string | null | undefined) => void;
}) {
  const { t, formatDateTime } = useI18n();
  if (!check) return <p className="text-[13px] text-text-muted">{t("email.empty.breaches")}</p>;
  return (
    <div className="space-y-3 text-[13px]">
      <p className="flex flex-wrap items-center gap-2">
        {breaches.length === 0 ? (
          <GradeChip grade="good" label={t("email.breaches.none")} />
        ) : (
          <GradeChip grade="bad" label={t("email.breaches.found", { count: breaches.length })} />
        )}
        <span className="text-[11px] text-text-muted">
          {check.sources.join(" · ")} · {formatDateTime(check.lastSeen)}
        </span>
      </p>
      <p className="text-[11px] text-text-muted">{t("email.breaches.scope")}</p>
      <ul className="space-y-2">
        {breaches.map((b) => (
          <li key={b.entityId} className="rounded-md border border-border px-3 py-2">
            <div className="flex flex-wrap items-baseline gap-x-3">
              <button
                type="button"
                onClick={() => onOpen(b.entityId)}
                className="font-medium hover:underline"
              >
                {b.name}
              </button>
              {b.date && <span className="text-[12px] text-text-muted">{b.date}</span>}
              {b.domain && (
                <button
                  type="button"
                  onClick={() => onOpen(b.domainEntityId)}
                  className="font-mono text-[11px] text-text-muted hover:underline"
                >
                  {b.domain}
                </button>
              )}
              {b.verified === false && (
                <span className="text-[11px] text-text-muted">
                  {t("email.breaches.unverified")}
                </span>
              )}
            </div>
            {b.dataClasses.length > 0 && (
              <p className="mt-1 text-[12px]">
                <span className="text-text-muted">{t("email.breaches.dataClasses")}: </span>
                {b.dataClasses.join(", ")}
              </p>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Card({ title, children }: { title: MessageKey; children: ReactNode }) {
  const { t } = useI18n();
  return (
    <section>
      <h3 className="mb-2 border-b border-border pb-1.5 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
        {t(title)}
      </h3>
      {children}
    </section>
  );
}
