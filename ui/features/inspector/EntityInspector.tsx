import { FileSearch, X } from "lucide-react";
import { useState } from "react";
import { useUiStore } from "../../app/ui-store";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { StatusBadge } from "../../components/StatusBadge";
import { hasKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useEntityProvenance } from "../../lib/queries";
import type { ObservationView, RelationshipView } from "../../lib/types";
import { ExplanationPanel, useRuleName } from "../inference/RelationshipExplanation";
import { ArtifactModal } from "./ArtifactModal";

/** Procedencia completa de la entidad seleccionada: relaciones y observaciones. */
export function EntityInspector({
  investigationId,
  entityId,
  readOnly = false,
}: {
  investigationId: string;
  entityId: string;
  /** Ventana independiente del grafo: sin decisiones del analista. */
  readOnly?: boolean;
}) {
  const { t, formatDateTime } = useI18n();
  const message = useErrorMessage();
  const select = useUiStore((s) => s.select);
  const provenance = useEntityProvenance(investigationId, entityId);
  const [artifact, setArtifact] = useState<string | null>(null);

  if (provenance.isPending) {
    return <p className="p-4 text-[13px] text-text-muted">{t("inspector.loading")}</p>;
  }
  if (provenance.isError) {
    return (
      <div className="p-4">
        <Notice tone="error">{message(provenance.error)}</Notice>
      </div>
    );
  }

  const { entity, relationships, observations, truncated } = provenance.data;
  const kindKey = `kind.${entity.kind}`;

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="border-b border-border px-4 py-3">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <p className="text-[11px] uppercase tracking-wider text-text-muted">
              {hasKey(kindKey) ? t(kindKey) : entity.kind}
            </p>
            <p className="mt-0.5 break-all font-mono text-[13px]">{entity.value}</p>
          </div>
          <button
            type="button"
            aria-label={t("inspector.clear")}
            title={t("inspector.clear")}
            onClick={() => select(null)}
            className="rounded p-1 text-text-muted hover:bg-surface-2 hover:text-text"
          >
            <X aria-hidden className="size-4" />
          </button>
        </div>
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[11px] text-text-muted">
          <dt>{t("inspector.firstSeen")}</dt>
          <dd>{formatDateTime(entity.firstSeen)}</dd>
          <dt>{t("inspector.lastSeen")}</dt>
          <dd>{formatDateTime(entity.lastSeen)}</dd>
        </dl>
      </div>

      <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-4 py-3">
        <section>
          <h3 className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("inspector.relationships", { count: relationships.length })}
          </h3>
          <ul className="space-y-1.5">
            {relationships.map((r) => (
              <RelationshipItem
                key={r.id}
                relationship={r}
                investigationId={investigationId}
                readOnly={readOnly}
              />
            ))}
          </ul>
        </section>

        <section>
          <h3 className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("inspector.observations", { count: observations.length })}
          </h3>
          {truncated && (
            <p className="mb-2 text-[11px] text-text-muted">{t("inspector.truncated")}</p>
          )}
          <ul className="space-y-2">
            {observations.map((o) => (
              <ObservationItem key={o.id} observation={o} onViewRaw={setArtifact} />
            ))}
          </ul>
        </section>
      </div>

      {artifact && (
        <ArtifactModal
          investigationId={investigationId}
          artifactId={artifact}
          onClose={() => setArtifact(null)}
        />
      )}
    </div>
  );
}

function RelationshipItem({
  relationship: r,
  investigationId,
  readOnly,
}: {
  relationship: RelationshipView;
  investigationId: string;
  readOnly: boolean;
}) {
  const { t } = useI18n();
  const ruleName = useRuleName();
  const select = useUiStore((s) => s.select);
  const [open, setOpen] = useState(false);
  const kindKey = `relationship.${r.kind}`;
  const verb = hasKey(kindKey) ? t(kindKey) : r.kind;
  return (
    <li className="rounded border border-border bg-bg px-2.5 py-1.5 text-[12px]">
      <div className="flex items-center justify-between gap-2">
        <span className={`text-text-muted ${r.status === "refuted" ? "line-through" : ""}`}>
          {r.direction === "out" ? verb : `← ${verb}`}
        </span>
        <StatusBadge status={r.status} confidence={r.confidence} />
      </div>
      <button
        type="button"
        onClick={() => select({ investigationId, entityId: r.counterpartEntityId })}
        className="mt-0.5 block break-all text-left font-mono hover:underline"
      >
        {r.counterpart}
      </button>
      <div className="mt-0.5 flex items-baseline justify-between gap-2 text-[11px] text-text-muted">
        <span>
          {r.ruleId
            ? `${t("inspector.rule", { rule: ruleName(r.ruleId) })} · ${t("inspector.premises", { count: r.support })}`
            : t("inspector.support", { count: r.support })}
        </span>
        <button
          type="button"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
          className="shrink-0 underline-offset-2 hover:text-text hover:underline"
        >
          {open ? t("inspector.hideWhy") : t("inspector.why")}
        </button>
      </div>
      {open && (
        <div className="mt-2 border-t border-border pt-2">
          <ExplanationPanel
            investigationId={investigationId}
            relationshipId={r.id}
            readOnly={readOnly}
          />
        </div>
      )}
    </li>
  );
}

function ObservationItem({
  observation: o,
  onViewRaw,
}: {
  observation: ObservationView;
  onViewRaw: (artifact: string) => void;
}) {
  const { t, formatDateTime } = useI18n();
  const predicateKey = `predicate.${o.predicate}`;
  const transformations = parseList(o.transformations);
  return (
    <li className="rounded border border-border px-2.5 py-2 text-[12px]">
      <p>
        <span className="text-text-muted">
          {hasKey(predicateKey) ? t(predicateKey) : o.predicate}
        </span>{" "}
        <span className="break-all font-mono">
          {o.role === "object" ? `← ${o.counterpart}` : o.counterpart}
        </span>
      </p>
      <div className="mt-1 space-y-0.5 text-[11px] text-text-muted">
        <p>
          {o.sourceName ?? o.sourceId ?? "—"} · {formatDateTime(o.observedAt)}
        </p>
        <p>
          {t("inspector.reliability", { value: o.sourceReliability ?? "F" })} ·{" "}
          {t("inspector.credibility", { value: o.credibility })}
        </p>
        <p className="font-mono">{t("inspector.method", { value: o.method })}</p>
        {transformations.length > 0 && (
          <p className="font-mono">
            {t("inspector.transformations", { value: transformations.join(" → ") })}
          </p>
        )}
      </div>
      {o.artifactId && (
        <Button
          size="sm"
          variant="ghost"
          className="mt-1 -ml-2"
          icon={<FileSearch aria-hidden className="size-3.5" />}
          onClick={() => o.artifactId && onViewRaw(o.artifactId)}
        >
          {t("inspector.viewRaw")}
        </Button>
      )}
    </li>
  );
}

function parseList(json: string): string[] {
  try {
    const value: unknown = JSON.parse(json);
    return Array.isArray(value) ? value.map(String) : [];
  } catch {
    return [];
  }
}
