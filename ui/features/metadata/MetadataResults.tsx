import {
  AtSign,
  Fingerprint,
  HardDrive,
  Link2,
  type LucideIcon,
  MapPin,
  Server,
  User,
  UserRound,
} from "lucide-react";
import type { ReactNode } from "react";
import { useUiStore } from "../../app/ui-store";
import { Notice } from "../../components/Notice";
import { hasKey, type MessageKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useMetadataView } from "../../lib/queries";
import type { FactView } from "../../lib/types";
import { qualifier, Runs } from "../domain/DomainResults";

/** Papeles de los metadatos, en el orden en que se muestran en el resumen. */
export const ROLES = [
  "author",
  "last_editor",
  "person",
  "organization",
  "software",
  "created",
  "modified",
  "title",
  "subject",
  "keywords",
  "device",
  "serial",
  "template",
  "external_link",
] as const;

/** Icono de cada tipo de hallazgo: siempre acompañado de su etiqueta. */
const FINDING_ICON: Record<string, LucideIcon> = {
  person: User,
  email: AtSign,
  username: UserRound,
  local_path: HardDrive,
  network_path: Server,
  url: Link2,
  location: MapPin,
  serial: Fingerprint,
};

const NON_FIELD = new Set([
  "metadata.gps",
  "metadata.mentions_email",
  "metadata.mentions_domain",
  "metadata.mentions_ip",
]);

function str(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

/** Hechos agrupados por papel (`metadata.author` → `author`). */
export function byRole(facts: FactView[]): Map<string, FactView[]> {
  const groups = new Map<string, FactView[]>();
  for (const fact of facts) {
    const role = fact.predicate.replace(/^metadata\./, "");
    if (!(ROLES as readonly string[]).includes(role)) continue;
    groups.set(role, [...(groups.get(role) ?? []), fact]);
  }
  return groups;
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
        {title}
      </h3>
      {children}
    </section>
  );
}

export function MetadataResults({
  investigationId,
  sha256,
}: {
  investigationId: string;
  sha256: string;
}) {
  const { t, formatBytes } = useI18n();
  const message = useErrorMessage();
  const view = useMetadataView(investigationId, sha256);
  const select = useUiStore((s) => s.select);

  if (view.isPending) return <p className="text-text-muted">{t("common.loading")}</p>;
  if (view.isError) return <Notice tone="error">{message(view.error)}</Notice>;
  const data = view.data;
  if (!data.document) return <p className="text-text-muted">{t("metadata.notAnalyzed")}</p>;

  const open = (entityId: string | null | undefined) =>
    entityId && select({ investigationId, entityId });
  const file = (predicate: string) => data.file.filter((f) => f.predicate === predicate);
  const one = (predicate: string) => file(predicate)[0]?.value;
  const names = file("file.name").map((f) => f.value);
  const size = Number(one("file.size"));
  const properties = file("file.property");
  const roles = byRole(data.metadata);
  // Personas primero; después rutas, contactos, ubicación y equipos (orden de FINDING_ICON).
  const order = Object.keys(FINDING_ICON);
  const findings = data.metadata
    .filter((f) => f.predicate.startsWith("metadata.finding."))
    .sort(
      (a, b) =>
        order.indexOf(a.predicate.slice(17)) - order.indexOf(b.predicate.slice(17)) ||
        a.value.localeCompare(b.value),
    );
  const gps = data.metadata.find((f) => f.predicate === "metadata.gps");
  const mentions = data.metadata.filter((f) => f.predicate.startsWith("metadata.mentions_"));
  const fields = data.metadata.filter(
    (f) => !NON_FIELD.has(f.predicate) && !f.predicate.startsWith("metadata.finding."),
  );
  const documentId = data.document.id;

  return (
    <div className="space-y-6">
      <div>
        <button
          type="button"
          onClick={() => open(documentId)}
          className="text-left text-lg font-semibold hover:underline"
        >
          {names[0] ?? data.document.value}
        </button>
        {names.length > 1 && (
          <p className="text-[12px] text-text-muted">
            {t("metadata.otherNames", { names: names.slice(1).join(", ") })}
          </p>
        )}
        <p className="mt-1 text-[12px] text-text-muted">
          {[one("file.format")?.toUpperCase(), Number.isFinite(size) ? formatBytes(size) : null]
            .filter(Boolean)
            .join(" · ")}
          {one("file.media_type") && (
            <span className="ml-2 font-mono text-[11px]">{one("file.media_type")}</span>
          )}
        </p>
      </div>

      <Section title={t("metadata.section.hashes")}>
        <dl className="grid grid-cols-[80px_1fr] gap-x-3 gap-y-1 text-[12px]">
          {(["md5", "sha1", "sha256"] as const).map((algo) => (
            <div key={algo} className="contents">
              <dt className="text-text-muted">{t(`metadata.hash.${algo}`)}</dt>
              <dd className="select-all break-all font-mono">{one(`file.${algo}`) ?? "—"}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-2 text-[11px] text-text-muted">{t("metadata.hashes.hint")}</p>
      </Section>

      {properties.length > 0 && (
        <Section title={t("metadata.section.format")}>
          <ul className="space-y-1 text-[13px]">
            {properties.map((p) => {
              const key = String(qualifier(p.qualifiers, "key") ?? "");
              const labelKey = `metadata.property.${key}`;
              return (
                <li key={`${key}:${p.value}`}>
                  <span className="text-text-muted">{hasKey(labelKey) ? t(labelKey) : key}:</span>{" "}
                  {p.value === "true" ? t("metadata.yes") : p.value}
                </li>
              );
            })}
          </ul>
        </Section>
      )}

      <Section title={t("metadata.section.findings")}>
        {findings.length === 0 ? (
          <p className="text-[13px] text-text-muted">{t("metadata.findings.none")}</p>
        ) : (
          <ul className="space-y-1.5">
            {findings.map((f) => {
              const kind = f.predicate.replace("metadata.finding.", "");
              const Icon = FINDING_ICON[kind] ?? User;
              const labelKey = `metadata.finding.${kind}`;
              return (
                <li key={`${kind}:${f.value}`} className="flex items-start gap-2 text-[13px]">
                  <Icon aria-hidden className="mt-0.5 size-3.5 shrink-0 text-accent-hover" />
                  <span className="shrink-0 text-text-muted">
                    {hasKey(labelKey) ? t(labelKey) : kind}
                  </span>
                  <span className="min-w-0 break-all font-mono text-[12px]">{f.value}</span>
                  <span className="ml-auto shrink-0 font-mono text-[10px] text-text-muted">
                    {str(qualifier(f.qualifiers, "key"))}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </Section>

      {mentions.length > 0 && (
        <Section title={t("metadata.section.mentions")}>
          <div className="flex flex-wrap gap-2">
            {mentions.map((m) => (
              <button
                key={`${m.predicate}:${m.value}`}
                type="button"
                onClick={() => open(m.objectEntityId)}
                className="rounded border border-border px-2 py-0.5 font-mono text-[12px] hover:bg-surface-1"
              >
                {m.value}
              </button>
            ))}
          </div>
        </Section>
      )}

      <Section title={t("metadata.section.summary")}>
        {roles.size === 0 && !gps ? (
          <p className="text-[13px] text-text-muted">{t("metadata.summary.none")}</p>
        ) : (
          <dl className="grid grid-cols-[150px_1fr] gap-x-4 gap-y-2 text-[13px]">
            {ROLES.filter((r) => roles.has(r)).map((role) => (
              <div key={role} className="contents">
                <dt className="text-text-muted">{t(`metadata.role.${role}` as MessageKey)}</dt>
                <dd className="min-w-0 space-y-0.5">
                  {(roles.get(role) ?? []).map((f) => (
                    <div key={f.value} className="flex items-baseline gap-2">
                      {f.objectEntityId ? (
                        <button
                          type="button"
                          onClick={() => open(f.objectEntityId)}
                          className="break-all text-left hover:underline"
                        >
                          {f.value}
                        </button>
                      ) : (
                        <span className="break-all">
                          {str(qualifier(f.qualifiers, "normalized")) ?? f.value}
                        </span>
                      )}
                      <span className="shrink-0 font-mono text-[10px] text-text-muted">
                        {str(qualifier(f.qualifiers, "key"))}
                      </span>
                    </div>
                  ))}
                </dd>
              </div>
            ))}
            {gps && (
              <div className="contents">
                <dt className="text-text-muted">{t("metadata.gps")}</dt>
                <dd>
                  <span className="select-all font-mono">{gps.value}</span>
                  {typeof qualifier(gps.qualifiers, "altitude") === "number" && (
                    <span className="ml-2 text-text-muted">
                      {t("metadata.altitude", {
                        meters: Math.round(qualifier(gps.qualifiers, "altitude") as number),
                      })}
                    </span>
                  )}
                  <p className="text-[11px] text-text-muted">{t("metadata.gps.hint")}</p>
                </dd>
              </div>
            )}
          </dl>
        )}
      </Section>

      <details>
        <summary className="cursor-pointer text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
          {t("metadata.section.fields", { count: fields.length })}
        </summary>
        <table className="mt-2 w-full text-[12px]">
          <thead className="text-left text-[11px] uppercase tracking-wider text-text-muted">
            <tr className="border-b border-border">
              <th className="py-2 pr-3 font-medium">{t("metadata.col.field")}</th>
              <th className="py-2 pr-3 font-medium">{t("domain.col.value")}</th>
              <th className="py-2 font-medium">{t("metadata.col.block")}</th>
            </tr>
          </thead>
          <tbody>
            {fields.map((f) => (
              <tr
                key={`${f.predicate}:${f.value}:${f.qualifiers}`}
                className="border-b border-border/60 align-top"
              >
                <td className="py-1.5 pr-3 font-mono text-text-muted">
                  {str(qualifier(f.qualifiers, "key")) ?? f.predicate}
                </td>
                <td className="py-1.5 pr-3 break-all">{f.value}</td>
                <td className="py-1.5 font-mono text-[11px] text-text-muted">
                  {str(qualifier(f.qualifiers, "segment"))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>

      <Section title={t("email.section.runs")}>
        <Runs runs={data.runs} />
      </Section>
    </div>
  );
}
