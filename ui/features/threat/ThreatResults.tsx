import { RefreshCw } from "lucide-react";
import type { ReactNode } from "react";
import { useUiStore } from "../../app/ui-store";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { hasKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useThreatView } from "../../lib/queries";
import type { FactView } from "../../lib/types";
import { qualifier, Runs } from "../domain/DomainResults";
import { defang, latestBySource, VERDICT_STYLE, type Verdict, worstVerdict } from "./verdict";

function str(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

function num(value: unknown): number | null {
  return typeof value === "number" ? value : null;
}

function list(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

/** Hechos de las fuentes personalizadas (`threat.custom.<id>` y `.response`), por fuente. */
function customGroups(facts: readonly FactView[]) {
  const groups = new Map<
    string,
    { id: string; name: string; found: boolean; at: string; fields: Map<string, string[]> }
  >();
  const group = (id: string, fact: FactView) => {
    let g = groups.get(id);
    if (!g) {
      const name = str(qualifier(fact.qualifiers, "source")) ?? fact.sources[0] ?? id;
      g = { id, name, found: false, at: "", fields: new Map() };
      groups.set(id, g);
    }
    return g;
  };
  for (const fact of facts) {
    const response = /^threat\.custom\.(\d+)\.response$/.exec(fact.predicate);
    if (response) {
      const g = group(response[1] ?? "", fact);
      // La consulta más reciente decide si la fuente conocía el indicador.
      if (fact.lastSeen > g.at) {
        g.at = fact.lastSeen;
        g.found = fact.value === "found";
      }
      continue;
    }
    const field = /^threat\.custom\.(\d+)$/.exec(fact.predicate);
    if (field && fact.current) {
      const g = group(field[1] ?? "", fact);
      const label = str(qualifier(fact.qualifiers, "field")) ?? "";
      const value = str(qualifier(fact.qualifiers, "value")) ?? fact.value;
      g.fields.set(label, [...(g.fields.get(label) ?? []), value]);
    }
  }
  return [...groups.values()]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((g) => ({ ...g, fields: [...g.fields.entries()] }));
}

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  const { t } = useI18n();
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded border px-1.5 py-px text-[11px] ${VERDICT_STYLE[verdict]}`}
    >
      {t(`threat.verdict.${verdict}`)}
    </span>
  );
}

function Section({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
        {title}
      </h3>
      {children}
      {hint && <p className="mt-2 text-[11px] text-text-muted">{hint}</p>}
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

function Chips({ values, mono = true }: { values: readonly string[]; mono?: boolean }) {
  return (
    <span className="flex flex-wrap gap-1.5">
      {values.map((v) => (
        <span
          key={v}
          className={`rounded border border-border px-1.5 py-px text-[12px] ${mono ? "font-mono" : ""}`}
        >
          {v}
        </span>
      ))}
    </span>
  );
}

export function ThreatResults({
  investigationId,
  entityId,
  running,
  onRerun,
}: {
  investigationId: string;
  entityId: string;
  running: boolean;
  onRerun: (canonical: string) => void;
}) {
  const { t, formatDateTime } = useI18n();
  const message = useErrorMessage();
  const view = useThreatView(investigationId, entityId);
  const select = useUiStore((s) => s.select);

  if (view.isPending) return <p className="text-text-muted">{t("common.loading")}</p>;
  if (view.isError) return <Notice tone="error">{message(view.error)}</Notice>;
  const data = view.data;
  const open = (id: string | null | undefined) => id && select({ investigationId, entityId: id });
  const all = (predicate: string) => data.facts.filter((f) => f.predicate === predicate);
  const one = (predicate: string): FactView | undefined => all(predicate)[0];
  const values = (predicate: string) => all(predicate).map((f) => f.value);
  const q = (fact: FactView | undefined, name: string) =>
    fact ? qualifier(fact.qualifiers, name) : undefined;

  const verdicts = latestBySource(data.facts);
  const overall = worstVerdict(verdicts.map((v) => v.verdict));
  const families = data.relationships.filter((r) => r.kind === "associated_with");
  const files = data.relationships.filter((r) => r.kind === "hash_of");
  const kindKey = `kind.${data.indicator.kind}`;

  const vt = one("threat.vt.detections");
  const abuseipdb = one("threat.abuseipdb.score");
  const urlhaus = one("threat.urlhaus.urls");
  const greynoise = one("threat.greynoise.classification");
  const tor = one("threat.tor.exit_node");
  const pulses = one("threat.otx.pulses");
  const custom = customGroups(data.facts);
  const shodan = ["port", "tag", "cpe", "vuln", "hostname"].some(
    (k) => all(`threat.shodan.${k}`).length > 0,
  );

  return (
    <div className="space-y-6">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <button
            type="button"
            onClick={() => open(data.indicator.id)}
            className="break-words text-left font-mono text-lg font-semibold hover:underline"
          >
            {data.indicator.value}
          </button>
          <p className="mt-1 text-[12px] text-text-muted">
            {hasKey(kindKey) ? t(kindKey) : data.indicator.kind}
            {data.canonical !== data.indicator.value && (
              <span className="ml-2 select-all break-all font-mono">{data.canonical}</span>
            )}
          </p>
        </div>
        <Button
          size="sm"
          variant="ghost"
          disabled={running}
          onClick={() => onRerun(data.canonical)}
        >
          <RefreshCw aria-hidden className="size-3.5" />
          {t("threat.rerun")}
        </Button>
      </div>

      {data.runs.length === 0 ? (
        <p className="text-[13px] text-text-muted">{t("threat.notChecked")}</p>
      ) : (
        <Section title={t("threat.section.assessment")} hint={t("threat.assessment.hint")}>
          {overall && (
            <p className="mb-3 flex items-center gap-2 text-[13px]">
              <VerdictBadge verdict={overall} />
              <span className="text-text-muted">{t("threat.assessment.overall")}</span>
            </p>
          )}
          <ul className="divide-y divide-border/60 rounded border border-border">
            {verdicts.map((v) => (
              <li key={v.source} className="px-3 py-2 text-[13px]">
                <div className="flex items-center gap-3">
                  <span className="min-w-0 flex-1 truncate">{v.source}</span>
                  <span className="text-[11px] text-text-muted">{formatDateTime(v.lastSeen)}</span>
                  <VerdictBadge verdict={v.verdict} />
                </div>
                {v.reason && (
                  <p className="mt-0.5 break-words text-[12px] text-text-muted">{v.reason}</p>
                )}
              </li>
            ))}
          </ul>
        </Section>
      )}

      {(families.length > 0 || files.length > 0 || all("threat.tag").length > 0) && (
        <Section title={t("threat.section.context")}>
          <Rows>
            {families.length > 0 && (
              <Row label={t("threat.malware")}>
                <span className="flex flex-wrap gap-1.5">
                  {families.map((r) => (
                    <button
                      key={r.id}
                      type="button"
                      onClick={() => open(r.counterpartEntityId)}
                      className="rounded border border-accent-hover/70 px-2 py-0.5 text-[12px] hover:bg-surface-1"
                    >
                      {r.counterpart}
                    </button>
                  ))}
                </span>
              </Row>
            )}
            {files.length > 0 && (
              <Row label={t("threat.file")}>
                {files.map((r) => (
                  <button
                    key={r.id}
                    type="button"
                    onClick={() => open(r.counterpartEntityId)}
                    className="block font-mono text-[12px] hover:underline"
                  >
                    {r.counterpart}
                  </button>
                ))}
              </Row>
            )}
            {all("threat.tag").length > 0 && (
              <Row label={t("threat.tags")}>
                <Chips values={values("threat.tag")} />
              </Row>
            )}
          </Rows>
        </Section>
      )}

      {vt && (
        <Section title="VirusTotal">
          <Rows>
            <Row label={t("threat.vt.detections")}>
              {t("threat.vt.detectionsValue", {
                malicious: num(q(vt, "malicious")) ?? 0,
                suspicious: num(q(vt, "suspicious")) ?? 0,
                total: vt.value.split("/")[1] ?? "?",
              })}
              {str(q(vt, "analyzedAt")) && (
                <span className="ml-2 text-[11px] text-text-muted">
                  {formatDateTime(str(q(vt, "analyzedAt")))}
                </span>
              )}
            </Row>
            {list(q(vt, "engines")).length > 0 && (
              <Row label={t("threat.vt.engines")}>
                <ul className="space-y-0.5 text-[12px]">
                  {list(q(vt, "engines")).map((e) => (
                    <li key={e} className="font-mono">
                      {e}
                    </li>
                  ))}
                </ul>
              </Row>
            )}
            {one("threat.vt.reputation") && (
              <Row label={t("threat.vt.reputation")}>{one("threat.vt.reputation")?.value}</Row>
            )}
            {one("threat.vt.label") && (
              <Row label={t("threat.vt.label")}>
                <span className="font-mono">{one("threat.vt.label")?.value}</span>
              </Row>
            )}
            {one("threat.vt.file_type") && (
              <Row label={t("threat.vt.fileType")}>{one("threat.vt.file_type")?.value}</Row>
            )}
            {one("threat.vt.file_name") && (
              <Row label={t("threat.vt.fileName")}>
                <span className="font-mono">{one("threat.vt.file_name")?.value}</span>
              </Row>
            )}
            {one("threat.vt.first_submission") && (
              <Row label={t("threat.vt.firstSubmission")}>
                {formatDateTime(one("threat.vt.first_submission")?.value)}
              </Row>
            )}
            {all("threat.vt.category").length > 0 && (
              <Row label={t("threat.vt.categories")}>
                <Chips values={values("threat.vt.category")} mono={false} />
              </Row>
            )}
          </Rows>
        </Section>
      )}

      {(urlhaus || all("threat.threatfox.ioc").length > 0 || one("threat.bazaar.sample")) && (
        <Section title="abuse.ch" hint={t("threat.abusech.hint")}>
          <div className="space-y-4">
            {urlhaus && (
              <Rows>
                <Row label={t("threat.urlhaus.urls")}>
                  {t("threat.urlhaus.urlsValue", {
                    count: urlhaus.value,
                    online: num(q(urlhaus, "online")) ?? 0,
                  })}
                </Row>
                {all("threat.urlhaus.blocklist").length > 0 && (
                  <Row label={t("threat.urlhaus.blocklists")}>
                    <Chips values={values("threat.urlhaus.blocklist")} />
                  </Row>
                )}
                {all("threat.urlhaus.url").length > 0 && (
                  <Row label={t("threat.urlhaus.recent")}>
                    <ul className="space-y-1 text-[12px]">
                      {all("threat.urlhaus.url").map((f) => (
                        <li key={f.value}>
                          <span className="select-all break-all font-mono">{defang(f.value)}</span>
                          <span className="ml-2 text-[11px] text-text-muted">
                            {[str(q(f, "status")), str(q(f, "threat")), str(q(f, "dateAdded"))]
                              .filter(Boolean)
                              .join(" · ")}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </Row>
                )}
              </Rows>
            )}
            {all("threat.threatfox.ioc").length > 0 && (
              <table className="w-full text-[12px]">
                <thead className="text-left text-[11px] uppercase tracking-wider text-text-muted">
                  <tr className="border-b border-border">
                    <th className="py-1.5 pr-3 font-medium">ThreatFox</th>
                    <th className="py-1.5 pr-3 font-medium">{t("threat.malware")}</th>
                    <th className="py-1.5 pr-3 font-medium">{t("threat.confidence")}</th>
                    <th className="py-1.5 font-medium">{t("threat.firstSeen")}</th>
                  </tr>
                </thead>
                <tbody>
                  {all("threat.threatfox.ioc").map((f) => (
                    <tr key={`${f.value}:${str(q(f, "id"))}`} className="border-b border-border/50">
                      <td className="py-1.5 pr-3">
                        {f.value}
                        <span className="block break-all font-mono text-[11px] text-text-muted">
                          {defang(str(q(f, "ioc")) ?? "")}
                        </span>
                      </td>
                      <td className="py-1.5 pr-3">{str(q(f, "malware"))}</td>
                      <td className="py-1.5 pr-3">{num(q(f, "confidence")) ?? "—"} %</td>
                      <td className="py-1.5">{str(q(f, "firstSeen"))}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {one("threat.bazaar.sample") && (
              <Rows>
                <Row label="MalwareBazaar">
                  {t("threat.bazaar.sample", {
                    type: one("threat.bazaar.sample")?.value ?? "",
                  })}
                </Row>
                {str(q(one("threat.bazaar.sample"), "fileName")) && (
                  <Row label={t("threat.vt.fileName")}>
                    <span className="font-mono">
                      {str(q(one("threat.bazaar.sample"), "fileName"))}
                    </span>
                  </Row>
                )}
                {str(q(one("threat.bazaar.sample"), "signature")) && (
                  <Row label={t("threat.bazaar.signature")}>
                    {str(q(one("threat.bazaar.sample"), "signature"))}
                  </Row>
                )}
                {str(q(one("threat.bazaar.sample"), "firstSeen")) && (
                  <Row label={t("threat.firstSeen")}>
                    {str(q(one("threat.bazaar.sample"), "firstSeen"))}
                  </Row>
                )}
              </Rows>
            )}
          </div>
        </Section>
      )}

      {abuseipdb && (
        <Section title="AbuseIPDB" hint={t("threat.abuseipdb.hint")}>
          <Rows>
            <Row label={t("threat.abuseipdb.score")}>
              {abuseipdb.value}/100
              <span className="ml-2 text-[12px] text-text-muted">
                {t("threat.abuseipdb.reports", {
                  reports: num(q(abuseipdb, "reports")) ?? 0,
                  users: num(q(abuseipdb, "distinctUsers")) ?? 0,
                })}
              </span>
            </Row>
            {str(q(abuseipdb, "lastReportedAt")) && (
              <Row label={t("threat.abuseipdb.lastReported")}>
                {formatDateTime(str(q(abuseipdb, "lastReportedAt")))}
              </Row>
            )}
            {one("threat.abuseipdb.usage") && (
              <Row label={t("threat.abuseipdb.usage")}>{one("threat.abuseipdb.usage")?.value}</Row>
            )}
          </Rows>
        </Section>
      )}

      {pulses && (
        <Section title="AlienVault OTX" hint={t("threat.otx.hint")}>
          <Rows>
            <Row label={t("threat.otx.pulses")}>{pulses.value}</Row>
            {all("threat.otx.validation").length > 0 && (
              <Row label={t("threat.otx.validation")}>
                <ul className="space-y-0.5 text-[12px]">
                  {values("threat.otx.validation").map((v) => (
                    <li key={v}>{v}</li>
                  ))}
                </ul>
              </Row>
            )}
            {all("threat.otx.pulse").length > 0 && (
              <Row label={t("threat.otx.recent")}>
                <ul className="space-y-0.5 text-[12px]">
                  {all("threat.otx.pulse").map((f) => (
                    <li key={f.value}>
                      <span className="select-all font-mono">{f.value}</span>
                      <span className="ml-2 text-[11px] text-text-muted">
                        {[
                          str(q(f, "modified"))?.slice(0, 10),
                          str(q(f, "tlp")) && `TLP ${str(q(f, "tlp"))}`,
                          list(q(f, "attackIds")).join(" "),
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                      </span>
                    </li>
                  ))}
                </ul>
              </Row>
            )}
          </Rows>
        </Section>
      )}

      {(greynoise || one("threat.greynoise.noise")) && (
        <Section title="GreyNoise">
          <Rows>
            <Row label={t("threat.greynoise.noise")}>
              {one("threat.greynoise.noise")?.value === "true"
                ? t("threat.greynoise.scanning")
                : t("threat.greynoise.notScanning")}
            </Row>
            {greynoise && (
              <Row label={t("threat.greynoise.classification")}>
                {greynoise.value}
                {str(q(greynoise, "lastSeen")) && (
                  <span className="ml-2 text-[11px] text-text-muted">
                    {t("threat.lastSeen", { date: str(q(greynoise, "lastSeen")) ?? "" })}
                  </span>
                )}
              </Row>
            )}
            {one("threat.greynoise.service") && (
              <Row label={t("threat.greynoise.service")}>
                {one("threat.greynoise.service")?.value}
              </Row>
            )}
          </Rows>
        </Section>
      )}

      {shodan && (
        <Section title="Shodan InternetDB" hint={t("threat.shodan.hint")}>
          <Rows>
            {all("threat.shodan.port").length > 0 && (
              <Row label={t("threat.shodan.ports")}>
                <Chips
                  values={values("threat.shodan.port").sort((a, b) => Number(a) - Number(b))}
                />
              </Row>
            )}
            {all("threat.shodan.tag").length > 0 && (
              <Row label={t("threat.tags")}>
                <Chips values={values("threat.shodan.tag")} />
              </Row>
            )}
            {all("threat.shodan.vuln").length > 0 && (
              <Row label={t("threat.shodan.vulns")}>
                <Chips values={values("threat.shodan.vuln")} />
                <span className="mt-1 block text-[11px] text-text-muted">
                  {t("threat.shodan.vulns.hint")}
                </span>
              </Row>
            )}
            {all("threat.shodan.cpe").length > 0 && (
              <Row label="CPE">
                <ul className="space-y-0.5 font-mono text-[12px]">
                  {values("threat.shodan.cpe").map((v) => (
                    <li key={v}>{v}</li>
                  ))}
                </ul>
              </Row>
            )}
            {all("threat.shodan.hostname").length > 0 && (
              <Row label={t("threat.shodan.hostnames")}>
                <Chips values={values("threat.shodan.hostname")} />
              </Row>
            )}
          </Rows>
        </Section>
      )}

      {tor && (
        <Section title="Tor">
          <p className="text-[13px]">
            {tor.value === "true" ? t("threat.tor.exit") : t("threat.tor.notExit")}
          </p>
          {tor.value === "true" && (
            <p className="mt-1 text-[11px] text-text-muted">{t("threat.tor.hint")}</p>
          )}
        </Section>
      )}

      {custom.map((group) => (
        <Section key={group.id} title={group.name} hint={t("threat.custom.hint")}>
          <Rows>
            <Row label={t("threat.custom.response")}>
              {group.found ? t("threat.custom.found") : t("threat.custom.notFound")}
            </Row>
            {group.fields.map(([label, fieldValues]) => (
              <Row key={label} label={label}>
                {fieldValues.length > 1 ? (
                  <Chips values={fieldValues} />
                ) : (
                  <span className="break-all font-mono text-[12px]">{fieldValues[0]}</span>
                )}
              </Row>
            ))}
          </Rows>
        </Section>
      ))}

      <Section title={t("email.section.runs")}>
        <Runs runs={data.runs} />
      </Section>
    </div>
  );
}
