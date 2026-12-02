import { useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Search } from "lucide-react";
import { type FormEvent, useState } from "react";
import { PageHeader } from "../../app/SectionPage";
import { SECTIONS } from "../../app/sections";
import { commands } from "../../bindings";
import { Button } from "../../components/Button";
import { TextField } from "../../components/Field";
import { Notice } from "../../components/Notice";
import { useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { call } from "../../lib/engine";
import { fieldError, useErrorMessage } from "../../lib/errors";
import { ORGANIZATION_STEPS, useOrganizationJob } from "../../lib/job";
import { keys, useOrganizations, useSearchOrganizations } from "../../lib/queries";
import type {
  InvestigationSummary,
  OrganizationCandidate,
  OrganizationRequest,
} from "../../lib/types";
import { JobProgress } from "../domain/JobProgress";
import { OrganizationResults } from "./OrganizationResults";

const SECTION = SECTIONS.find((s) => s.id === "organization") ?? SECTIONS[0];

export function OrganizationPage() {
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
            {t("org.needInvestigation")}{" "}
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
  const job = useOrganizationJob(investigation.id);
  const search = useSearchOrganizations();
  const organizations = useOrganizations(investigation.id);
  const [query, setQuery] = useState("");
  const [viewing, setViewing] = useState<string | null>(null);
  const [request, setRequest] = useState<OrganizationRequest>({ gleif: true, wikidata: true });
  const started = job.state.running || job.state.status !== null;

  const runSearch = (value: string) => {
    if (value.trim()) search.mutate(value.trim());
  };
  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    runSearch(query);
  };

  /** Investiga por LEI y muestra la organización resultante. */
  const investigate = async (lei: string, name: string) => {
    const done = await job.start(lei, name, request);
    if (done === null) return;
    const list = await client.fetchQuery({
      queryKey: keys.organizations(investigation.id),
      queryFn: () => call(commands.listOrganizations(investigation.id)),
    });
    const found = list.find((o) => o.lei === lei);
    if (found) setViewing(found.entityId);
  };

  return (
    <div className="grid grid-cols-[340px_1fr] gap-8">
      <aside className="space-y-5">
        <form onSubmit={onSubmit} className="space-y-3">
          <TextField
            label={t("org.query")}
            value={query}
            onChange={setQuery}
            maxLength={200}
            placeholder={t("org.query.placeholder")}
            hint={t("org.query.hint")}
            error={search.error && fieldError(search.error, "query") ? message(search.error) : null}
          />
          <fieldset className="space-y-1.5">
            {(["gleif", "wikidata"] as const).map((source) => (
              <label key={source} className="flex items-start gap-2 text-[13px]">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={request[source]}
                  onChange={(e) => setRequest({ ...request, [source]: e.target.checked })}
                />
                <span>
                  <span className="block">{t(`org.source.${source}`)}</span>
                  <span className="block text-[11px] text-text-muted">
                    {t(`org.source.${source}.hint`)}
                  </span>
                </span>
              </label>
            ))}
          </fieldset>
          <Button type="submit" disabled={search.isPending || query.trim().length < 2}>
            <Search aria-hidden className="size-4" />
            {search.isPending ? t("org.searching") : t("org.search")}
          </Button>
          {search.error && !fieldError(search.error, "query") && (
            <Notice tone="error">{message(search.error)}</Notice>
          )}
          {job.state.error && <Notice tone="error">{message(job.state.error)}</Notice>}
        </form>

        {search.data && (
          <Candidates
            candidates={search.data}
            running={job.state.running}
            disabled={!request.gleif && !request.wikidata}
            onInvestigate={(c) => void investigate(c.lei, c.legalName)}
          />
        )}

        {started && <JobProgress state={job.state} steps={ORGANIZATION_STEPS} />}

        <section>
          <h3 className="mb-1 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("org.known")}
          </h3>
          <p className="mb-2 text-[11px] text-text-muted">{t("org.known.hint")}</p>
          {organizations.data?.length === 0 && (
            <p className="text-[12px] text-text-muted">{t("org.known.empty")}</p>
          )}
          <ul className="max-h-[420px] space-y-1 overflow-auto">
            {organizations.data?.map((org) => (
              <li
                key={org.entityId}
                className={`flex items-center gap-2 rounded px-2 py-1.5 hover:bg-surface-1 ${
                  viewing === org.entityId ? "bg-surface-1" : ""
                }`}
              >
                <button
                  type="button"
                  onClick={() => setViewing(org.entityId)}
                  className="min-w-0 flex-1 text-left"
                >
                  <span className="block truncate text-[12px]">{org.name}</span>
                  <span className="block text-[11px] text-text-muted">
                    {org.lastRunAt
                      ? formatDateTime(org.lastRunAt)
                      : t("org.relationships", { count: org.relationships })}
                  </span>
                </button>
                {!org.lastRunAt && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={job.state.running}
                    onClick={() => {
                      if (org.lei) {
                        void investigate(org.lei, org.name);
                      } else {
                        setQuery(org.name);
                        runSearch(org.name);
                      }
                    }}
                  >
                    {org.lei ? t("ip.candidates.run") : t("org.search.short")}
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </section>
      </aside>

      <section className="min-w-0">
        {viewing ? (
          <OrganizationResults
            investigationId={investigation.id}
            entityId={viewing}
            running={job.state.running}
            onOpenOrganization={setViewing}
            onInvestigate={(lei, name) => void investigate(lei, name)}
          />
        ) : (
          <p className="text-[13px] text-text-muted">{t("org.empty")}</p>
        )}
      </section>
    </div>
  );
}

function Candidates({
  candidates,
  running,
  disabled,
  onInvestigate,
}: {
  candidates: OrganizationCandidate[];
  running: boolean;
  disabled: boolean;
  onInvestigate: (candidate: OrganizationCandidate) => void;
}) {
  const { t } = useI18n();
  if (candidates.length === 0) {
    return <p className="text-[12px] text-text-muted">{t("org.candidates.none")}</p>;
  }
  return (
    <section className="rounded border border-border">
      <h3 className="border-b border-border px-3 py-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
        {t("org.candidates", { count: candidates.length })}
      </h3>
      <ul className="max-h-80 divide-y divide-border overflow-auto">
        {candidates.map((c) => (
          <li key={c.lei} className="flex items-start gap-2 px-3 py-2">
            <div className="min-w-0 flex-1">
              <p className="text-[12px]">{c.legalName}</p>
              <p className="font-mono text-[11px] text-text-muted">{c.lei}</p>
              <p className="text-[11px] text-text-muted">
                {[c.city, c.country, c.registeredAs].filter(Boolean).join(" · ")}
                {c.entityStatus === "INACTIVE" && ` · ${t("org.inactive")}`}
                {c.leiStatus && c.leiStatus !== "ISSUED" && ` · LEI ${c.leiStatus}`}
              </p>
            </div>
            <Button size="sm" disabled={running || disabled} onClick={() => onInvestigate(c)}>
              {t("ip.candidates.run")}
            </Button>
          </li>
        ))}
      </ul>
    </section>
  );
}
