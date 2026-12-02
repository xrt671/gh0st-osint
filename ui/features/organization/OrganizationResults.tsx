import { CircleCheck, CircleX } from "lucide-react";
import type { ReactNode } from "react";
import { useUiStore } from "../../app/ui-store";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { hasKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useOrganizationView } from "../../lib/queries";
import type { FactView, RelationshipView } from "../../lib/types";
import { qualifier, Runs } from "../domain/DomainResults";

/** Relaciones de estructura: se muestran aparte, no como activos. */
const STRUCTURE = new Set(["subsidiary_of", "ultimately_controlled_by"]);

const SOCIAL_LABEL: Record<string, string> = {
  x: "X",
  linkedin: "LinkedIn",
  facebook: "Facebook",
  instagram: "Instagram",
  youtube: "YouTube",
  github: "GitHub",
};

function str(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

/** Activos agrupados por tipo de relación. */
export function groupAssets(relationships: RelationshipView[]): Map<string, RelationshipView[]> {
  const groups = new Map<string, RelationshipView[]>();
  for (const r of relationships) {
    if (STRUCTURE.has(r.kind)) continue;
    groups.set(r.kind, [...(groups.get(r.kind) ?? []), r]);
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

function Rows({ children }: { children: ReactNode }) {
  return <dl className="grid grid-cols-[170px_1fr] gap-x-4 gap-y-1.5 text-[13px]">{children}</dl>;
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="contents">
      <dt className="text-text-muted">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

function Status({ ok, label }: { ok: boolean; label: string }) {
  const Icon = ok ? CircleCheck : CircleX;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-px text-[11px] ${
        ok ? "border-border text-text-muted" : "border-accent-hover/70 text-text"
      }`}
    >
      <Icon aria-hidden className={`size-3 ${ok ? "" : "text-accent-hover"}`} />
      {label}
    </span>
  );
}

export function OrganizationResults({
  investigationId,
  entityId,
  running,
  onOpenOrganization,
  onInvestigate,
}: {
  investigationId: string;
  entityId: string;
  running: boolean;
  onOpenOrganization: (entityId: string) => void;
  onInvestigate: (lei: string, name: string) => void;
}) {
  const { t, formatDateTime } = useI18n();
  const message = useErrorMessage();
  const view = useOrganizationView(investigationId, entityId);
  const select = useUiStore((s) => s.select);

  if (view.isPending) return <p className="text-text-muted">{t("common.loading")}</p>;
  if (view.isError) return <Notice tone="error">{message(view.error)}</Notice>;
  const data = view.data;
  const open = (id: string | null | undefined) => id && select({ investigationId, entityId: id });
  const all = (predicate: string) => data.facts.filter((f) => f.predicate === predicate);
  const one = (predicate: string) => all(predicate)[0];
  const values = (predicate: string) => all(predicate).map((f) => f.value);

  const lei = one("org.lei")?.value;
  const entityStatus = one("org.entity_status")?.value;
  const leiStatus = one("org.lei_status")?.value;
  const registeredAs = one("org.registered_as");
  const hasRegistry = all("org.legal_name").length > 0;
  const hasProfile = all("org.wikidata").length > 0;
  const parents = all("org.parent");
  const ultimate = all("org.ultimate_parent");
  const assets = groupAssets(data.relationships);

  const orgLink = (fact: FactView) => (
    <span className="inline-flex flex-wrap items-baseline gap-2">
      <button
        type="button"
        onClick={() => fact.objectEntityId && onOpenOrganization(fact.objectEntityId)}
        className="text-left hover:underline"
      >
        {fact.value}
      </button>
      {str(qualifier(fact.qualifiers, "lei")) && (
        <span className="font-mono text-[11px] text-text-muted">
          {str(qualifier(fact.qualifiers, "lei"))}
        </span>
      )}
      <span className="text-[11px] text-text-muted">{fact.sources.join(", ")}</span>
    </span>
  );

  return (
    <div className="space-y-6">
      <div>
        <button
          type="button"
          onClick={() => open(data.organization.id)}
          className="text-left text-lg font-semibold hover:underline"
        >
          {data.organization.value}
        </button>
        <div className="mt-1 flex flex-wrap items-center gap-2">
          {lei && <span className="select-all font-mono text-[12px] text-text-muted">{lei}</span>}
          {entityStatus && (
            <Status
              ok={entityStatus === "ACTIVE"}
              label={entityStatus === "ACTIVE" ? t("org.active") : t("org.inactive")}
            />
          )}
          {leiStatus && (
            <Status ok={leiStatus === "ISSUED"} label={t("org.leiStatus", { status: leiStatus })} />
          )}
        </div>
        {one("org.description") && (
          <p className="mt-2 text-[13px] text-text-muted">{one("org.description")?.value}</p>
        )}
        {!lei && data.runs.length === 0 && (
          <p className="mt-2 text-[13px] text-text-muted">{t("org.notInvestigated")}</p>
        )}
      </div>

      {hasRegistry && (
        <Section title={t("org.section.registry")}>
          <Rows>
            <Row label={t("org.legalName")}>{one("org.legal_name")?.value}</Row>
            {all("org.other_name").length > 0 && (
              <Row label={t("org.otherNames")}>{values("org.other_name").join(" · ")}</Row>
            )}
            {registeredAs && (
              <Row label={t("org.registeredAs")}>
                <span className="select-all font-mono">{registeredAs.value}</span>
                {str(qualifier(registeredAs.qualifiers, "authority")) && (
                  <span className="ml-2 text-[11px] text-text-muted">
                    {t("org.authority", {
                      code: str(qualifier(registeredAs.qualifiers, "authority")) ?? "",
                    })}
                  </span>
                )}
              </Row>
            )}
            {one("org.jurisdiction") && (
              <Row label={t("org.jurisdiction")}>{one("org.jurisdiction")?.value}</Row>
            )}
            {one("org.legal_form") && (
              <Row label={t("org.legalForm")}>
                <span className="font-mono">{one("org.legal_form")?.value}</span>
                <span className="ml-2 text-[11px] text-text-muted">{t("org.legalForm.hint")}</span>
              </Row>
            )}
            {one("org.legal_address") && (
              <Row label={t("org.legalAddress")}>{one("org.legal_address")?.value}</Row>
            )}
            {one("org.headquarters_address") &&
              one("org.headquarters_address")?.value !== one("org.legal_address")?.value && (
                <Row label={t("org.hqAddress")}>{one("org.headquarters_address")?.value}</Row>
              )}
            {one("org.lei_registered") && (
              <Row label={t("org.leiRegistered")}>
                {formatDateTime(one("org.lei_registered")?.value)}
              </Row>
            )}
          </Rows>
        </Section>
      )}

      {hasProfile && (
        <Section title={t("org.section.profile")}>
          <Rows>
            {all("org.website").length > 0 && (
              <Row label={t("org.website")}>
                <span className="flex flex-wrap gap-2">
                  {all("org.website").map((f) => (
                    <button
                      key={f.value}
                      type="button"
                      onClick={() => open(f.objectEntityId)}
                      className="rounded border border-border px-2 py-0.5 font-mono text-[12px] hover:bg-surface-1"
                    >
                      {f.value}
                    </button>
                  ))}
                </span>
              </Row>
            )}
            {all("org.industry").length > 0 && (
              <Row label={t("org.industry")}>{values("org.industry").join(" · ")}</Row>
            )}
            {one("org.inception") && (
              <Row label={t("org.inception")}>{one("org.inception")?.value}</Row>
            )}
            {all("org.headquarters").length > 0 && (
              <Row label={t("org.headquarters")}>{values("org.headquarters").join(" · ")}</Row>
            )}
            {all("org.country_name").length > 0 && (
              <Row label={t("org.country")}>{values("org.country_name").join(" · ")}</Row>
            )}
            {all("org.listing").length > 0 && (
              <Row label={t("org.listing")}>{values("org.listing").join(" · ")}</Row>
            )}
            {all("org.social").length > 0 && (
              <Row label={t("org.social")}>
                <ul className="space-y-0.5">
                  {all("org.social").map((f) => {
                    const platform = String(qualifier(f.qualifiers, "platform") ?? "");
                    return (
                      <li key={f.value}>
                        <span className="text-text-muted">
                          {SOCIAL_LABEL[platform] ?? platform}
                        </span>{" "}
                        <span className="select-all font-mono text-[12px]">
                          {str(qualifier(f.qualifiers, "handle")) ?? f.value}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              </Row>
            )}
            <Row label="Wikidata">
              <span className="font-mono text-[12px]">{one("org.wikidata")?.value}</span>
            </Row>
          </Rows>
          <p className="mt-2 text-[11px] text-text-muted">{t("org.profile.hint")}</p>
        </Section>
      )}

      {(parents.length > 0 || ultimate.length > 0 || data.subsidiaries.length > 0) && (
        <Section title={t("org.section.structure")}>
          <Rows>
            {parents.length > 0 && (
              <Row label={t("org.parent")}>
                <ul className="space-y-0.5">
                  {parents.map((f) => (
                    <li key={f.value}>{orgLink(f)}</li>
                  ))}
                </ul>
              </Row>
            )}
            {ultimate.length > 0 && (
              <Row label={t("org.ultimateParent")}>
                <ul className="space-y-0.5">
                  {ultimate.map((f) => (
                    <li key={f.value}>{orgLink(f)}</li>
                  ))}
                </ul>
              </Row>
            )}
          </Rows>
          {data.subsidiaries.length > 0 && (
            <div className="mt-3">
              <p className="mb-1 text-[12px] text-text-muted">
                {t("org.subsidiaries", { count: data.subsidiaries.length })}
              </p>
              <ul className="max-h-80 divide-y divide-border/60 overflow-auto rounded border border-border">
                {data.subsidiaries.map((f) => {
                  const childLei = str(qualifier(f.qualifiers, "lei"));
                  return (
                    <li
                      key={f.objectEntityId ?? f.value}
                      className="flex items-center gap-2 px-3 py-1.5"
                    >
                      <div className="min-w-0 flex-1 text-[13px]">{orgLink(f)}</div>
                      {childLei && (
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={running}
                          onClick={() => onInvestigate(childLei, f.value)}
                        >
                          {t("ip.candidates.run")}
                        </Button>
                      )}
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </Section>
      )}

      <Section title={t("org.section.assets")}>
        {assets.size === 0 ? (
          <p className="text-[13px] text-text-muted">{t("org.assets.none")}</p>
        ) : (
          <div className="space-y-3">
            {[...assets.entries()].map(([kind, items]) => {
              const key = `relationship.${kind}`;
              return (
                <div key={kind}>
                  <p className="mb-1 text-[12px] text-text-muted">
                    {hasKey(key) ? t(key) : kind} · {items.length}
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {items.map((r) => {
                      const kindKey = `kind.${r.counterpartKind}`;
                      return (
                        <button
                          key={r.id}
                          type="button"
                          onClick={() => open(r.counterpartEntityId)}
                          title={hasKey(kindKey) ? t(kindKey) : r.counterpartKind}
                          className="rounded border border-border px-2 py-0.5 font-mono text-[12px] hover:bg-surface-1"
                        >
                          {r.counterpart}
                        </button>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        )}
        <p className="mt-2 text-[11px] text-text-muted">{t("org.assets.hint")}</p>
      </Section>

      <Section title={t("email.section.runs")}>
        <Runs runs={data.runs} />
      </Section>
    </div>
  );
}
