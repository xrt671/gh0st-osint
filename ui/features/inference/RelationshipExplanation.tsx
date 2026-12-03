import { useState } from "react";
import { useUiStore } from "../../app/ui-store";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { StatusBadge } from "../../components/StatusBadge";
import { hasKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useRelationshipExplanation, useSetRelationshipStatus } from "../../lib/queries";
import type { AnalystDecision, RelationshipExplanation } from "../../lib/types";

/** Estados que solo fija el analista (el recálculo automático no los cambia). */
const ANALYST_STATUSES = ["analyst_verified", "disputed", "refuted"];
const DECISION_STATUS: Record<Exclude<AnalystDecision, "automatic">, string> = {
  verified: "analyst_verified",
  disputed: "disputed",
  refuted: "refuted",
};
const MAX_REASON = 1000;

export function percent(value: number | null | undefined): string {
  return value == null ? "—" : `${Math.round(value * 100)}%`;
}

/** Nombre traducido de una regla (o su identificador). */
export function useRuleName() {
  const { t } = useI18n();
  return (rule: string) => {
    const key = `rule.${rule}.name`;
    return hasKey(key) ? t(key) : rule;
  };
}

/** Verbo de un tipo de relación o de un predicado. */
export function useVerb() {
  const { t } = useI18n();
  return (code: string) => {
    for (const key of [`relationship.${code}`, `predicate.${code}`]) {
      if (hasKey(key)) return t(key);
    }
    return code;
  };
}

/**
 * Por qué existe una relación: las observaciones que la sostienen (hecho) o las reglas y
 * premisas de las que se deduce (inferencia), con la decisión del analista.
 */
export function ExplanationPanel({
  investigationId,
  relationshipId,
  readOnly = false,
}: {
  investigationId: string;
  relationshipId: string;
  readOnly?: boolean;
}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const explanation = useRelationshipExplanation(investigationId, relationshipId);

  if (explanation.isPending) {
    return <p className="text-[12px] text-text-muted">{t("common.loading")}</p>;
  }
  if (explanation.isError) {
    return <Notice tone="error">{message(explanation.error)}</Notice>;
  }
  const data = explanation.data;
  return (
    <div className="space-y-3">
      {data.ruleId ? (
        <Derivations data={data} investigationId={investigationId} />
      ) : (
        <Observations data={data} />
      )}
      {readOnly ? (
        <p className="text-[11px] text-text-muted">{t("inference.decision.readOnly")}</p>
      ) : (
        <DecisionBar
          investigationId={investigationId}
          relationshipId={relationshipId}
          status={data.status}
        />
      )}
    </div>
  );
}

function Derivations({
  data,
  investigationId,
}: {
  data: RelationshipExplanation;
  investigationId: string;
}) {
  const { t } = useI18n();
  const ruleName = useRuleName();
  const verb = useVerb();
  const select = useUiStore((s) => s.select);

  if (data.derivations.length === 0) {
    return <p className="text-[12px] text-text-muted">{t("inference.explanation.none")}</p>;
  }
  return (
    <section className="space-y-2">
      <h4 className="text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
        {t("inference.explanation.derivations")}
      </h4>
      <ol className="space-y-2">
        {data.derivations.map((d, index) => {
          const descriptionKey = `rule.${d.ruleId}.description`;
          // La descripción de la regla solo en su primera derivación.
          const firstOfRule = data.derivations.findIndex((o) => o.ruleId === d.ruleId) === index;
          const weakest = Math.min(...d.premises.map((p) => p.confidence ?? 0), 1);
          return (
            <li
              key={[d.ruleId, ...d.premises.map((p) => p.relationshipId ?? p.observationId)].join()}
              className="rounded border border-dashed border-border px-2.5 py-2 text-[12px]"
            >
              <p className="font-medium">{ruleName(d.ruleId)}</p>
              {firstOfRule && hasKey(descriptionKey) && (
                <p className="mt-0.5 text-[11px] text-text-muted">{t(descriptionKey)}</p>
              )}
              <ul className="mt-1.5 space-y-1">
                {d.premises.map((p) => (
                  <li
                    key={p.relationshipId ?? p.observationId}
                    className="rounded bg-surface-2/60 px-2 py-1"
                  >
                    <p className="break-words">
                      <EntityButton
                        label={p.subject}
                        onClick={() => select({ investigationId, entityId: p.subjectId })}
                      />{" "}
                      <span className="text-text-muted">{verb(p.predicate)}</span>{" "}
                      {p.objectId ? (
                        <EntityButton
                          label={p.object}
                          onClick={() =>
                            p.objectId && select({ investigationId, entityId: p.objectId })
                          }
                        />
                      ) : (
                        <span className="font-mono">{p.object}</span>
                      )}
                    </p>
                    <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[11px] text-text-muted">
                      {p.status ? (
                        <StatusBadge status={p.status} confidence={p.confidence} />
                      ) : (
                        <span>
                          {p.source ?? "—"} · {percent(p.confidence)}
                        </span>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
              <p className="mt-1.5 font-mono text-[11px] text-text-muted">
                {t("inference.explanation.formula", {
                  weight: (d.weight ?? 0).toFixed(2),
                  min: percent(weakest),
                  value: percent(d.confidence),
                })}
              </p>
            </li>
          );
        })}
      </ol>
      {data.kind === "controlled_by" && (
        <p className="text-[11px] text-text-muted">{t("inference.explanation.registrable")}</p>
      )}
    </section>
  );
}

function Observations({ data }: { data: RelationshipExplanation }) {
  const { t, formatDateTime } = useI18n();
  const verb = useVerb();
  return (
    <section className="space-y-1.5">
      <h4 className="text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
        {t("inference.explanation.observed")}
      </h4>
      {data.observations.length === 0 ? (
        <p className="text-[12px] text-text-muted">{t("inference.explanation.noObservations")}</p>
      ) : (
        <ul className="space-y-1">
          {data.observations.map((o) => (
            <li key={o.observationId} className="rounded bg-surface-2/60 px-2 py-1 text-[11px]">
              <p className="text-text">
                {o.source ?? "—"} · {verb(o.predicate)}
              </p>
              <p className="text-text-muted">
                {formatDateTime(o.observedAt)} ·{" "}
                {t("inspector.reliability", { value: o.reliability ?? "F" })} ·{" "}
                {t("inspector.credibility", { value: o.credibility })}
              </p>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function EntityButton({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button type="button" onClick={onClick} className="break-all font-mono hover:underline">
      {label}
    </button>
  );
}

/** Verificar, disputar o refutar la relación, o devolverla al cálculo automático. */
function DecisionBar({
  investigationId,
  relationshipId,
  status,
}: {
  investigationId: string;
  relationshipId: string;
  status: string;
}) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const decide = useSetRelationshipStatus(investigationId);
  const [reason, setReason] = useState("");
  const decided = ANALYST_STATUSES.includes(status);

  const submit = (decision: AnalystDecision) =>
    decide.mutate(
      { relationshipId, decision, reason: reason.trim() || null },
      { onSuccess: () => setReason("") },
    );

  return (
    <section className="space-y-1.5 border-t border-border pt-2.5">
      <h4 className="text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
        {t("inference.decision.title")}
      </h4>
      <p className="text-[11px] text-text-muted">{t("inference.decision.note")}</p>
      <input
        aria-label={t("inference.decision.reason")}
        placeholder={t("inference.decision.reason")}
        value={reason}
        maxLength={MAX_REASON}
        onChange={(e) => setReason(e.target.value)}
        className="h-7 w-full rounded border border-border bg-field px-2 text-[12px] outline-none placeholder:text-text-muted/70 focus:border-text-muted focus:ring-2 focus:ring-text-muted/15"
      />
      <div className="flex flex-wrap gap-1">
        {(Object.keys(DECISION_STATUS) as (keyof typeof DECISION_STATUS)[]).map((decision) => (
          <Button
            key={decision}
            size="sm"
            variant={decision === "refuted" ? "danger" : "secondary"}
            disabled={decide.isPending || status === DECISION_STATUS[decision]}
            aria-pressed={status === DECISION_STATUS[decision]}
            onClick={() => submit(decision)}
          >
            {t(`inference.decision.${decision}`)}
          </Button>
        ))}
        {decided && (
          <Button
            size="sm"
            variant="ghost"
            disabled={decide.isPending}
            onClick={() => submit("automatic")}
          >
            {t("inference.decision.automatic")}
          </Button>
        )}
      </div>
      {decide.isError && <Notice tone="error">{message(decide.error)}</Notice>}
    </section>
  );
}
