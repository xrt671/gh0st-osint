import { ChevronDown, ChevronRight, RefreshCw } from "lucide-react";
import { useState } from "react";
import { useUiStore } from "../../app/ui-store";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { StatusBadge } from "../../components/StatusBadge";
import { hasKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useInferenceOverview, useRunInference } from "../../lib/queries";
import type { InferenceOverview } from "../../lib/types";
import { ExplanationPanel, useRuleName, useVerb } from "./RelationshipExplanation";

type Item = InferenceOverview["items"][number];

/** Reglas del motor de inferencia y relaciones inferidas de la investigación. */
export function InferenceTab({ investigationId }: { investigationId: string }) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const ruleName = useRuleName();
  const overview = useInferenceOverview(investigationId);
  const run = useRunInference(investigationId);
  const [rule, setRule] = useState("");

  if (overview.isPending) {
    return <p className="text-[13px] text-text-muted">{t("common.loading")}</p>;
  }
  if (overview.isError) {
    return <Notice tone="error">{message(overview.error)}</Notice>;
  }
  const { rules, items, truncated } = overview.data;
  const shown = rule ? items.filter((i) => i.ruleId === rule) : items;

  return (
    <div className="space-y-6">
      <div className="flex items-start gap-4">
        <p className="flex-1 text-[13px] text-text-muted">{t("inference.intro")}</p>
        <Button
          size="sm"
          icon={<RefreshCw aria-hidden className="size-3.5" />}
          onClick={() => run.mutate()}
          disabled={run.isPending}
        >
          {run.isPending ? t("inference.running") : t("inference.run")}
        </Button>
      </div>
      {run.data && (
        <Notice tone="success">
          {t("inference.result", {
            added: run.data.added,
            removed: run.data.removed,
            total: run.data.total,
          })}
        </Notice>
      )}
      {run.isError && <Notice tone="error">{message(run.error)}</Notice>}

      <section>
        <h3 className="mb-2 text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
          {t("inference.rules")}
        </h3>
        <table className="w-full text-left text-[12px]">
          <thead className="text-[11px] text-text-muted">
            <tr className="border-b border-border">
              <th className="py-1.5 pr-3 font-normal">{t("inference.rule.name")}</th>
              <th className="py-1.5 pr-3 font-normal">{t("inference.rule.produces")}</th>
              <th className="py-1.5 pr-3 text-right font-normal">{t("inference.rule.weight")}</th>
              <th className="py-1.5 text-right font-normal">{t("inference.rule.count")}</th>
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => {
              const description = `rule.${r.id}.description`;
              return (
                <tr key={r.id} className="border-b border-border/60 align-top">
                  <td className="py-2 pr-3">
                    <p>{ruleName(r.id)}</p>
                    {hasKey(description) && (
                      <p className="mt-0.5 text-[11px] text-text-muted">{t(description)}</p>
                    )}
                  </td>
                  <td className="py-2 pr-3 whitespace-nowrap text-text-muted">
                    <Verb code={r.produces} />
                  </td>
                  <td className="py-2 pr-3 text-right font-mono">{(r.weight ?? 0).toFixed(2)}</td>
                  <td className="py-2 text-right font-mono">{r.count}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>

      <section>
        <div className="mb-2 flex items-center justify-between gap-3">
          <h3 className="text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
            {t("inference.items", { count: shown.length })}
          </h3>
          {items.length > 0 && (
            <select
              aria-label={t("inference.filter.label")}
              value={rule}
              onChange={(e) => setRule(e.target.value)}
              className="h-7 rounded border border-border bg-field px-2 text-[12px]"
            >
              <option value="">{t("inference.filter.all")}</option>
              {rules
                .filter((r) => r.count > 0)
                .map((r) => (
                  <option key={r.id} value={r.id}>
                    {ruleName(r.id)} ({r.count})
                  </option>
                ))}
            </select>
          )}
        </div>
        {items.length === 0 ? (
          <p className="text-[13px] text-text-muted">{t("inference.empty")}</p>
        ) : (
          <ul className="divide-y divide-border rounded-md border border-border">
            {shown.map((item) => (
              <InferenceRow key={item.id} item={item} investigationId={investigationId} />
            ))}
          </ul>
        )}
        {truncated && (
          <p className="mt-2 text-[12px] text-text-muted">{t("inference.truncated")}</p>
        )}
      </section>
    </div>
  );
}

function Verb({ code }: { code: string }) {
  const verb = useVerb();
  return <>{verb(code)}</>;
}

function InferenceRow({ item, investigationId }: { item: Item; investigationId: string }) {
  const { t } = useI18n();
  const ruleName = useRuleName();
  const select = useUiStore((s) => s.select);
  const [open, setOpen] = useState(false);
  const Chevron = open ? ChevronDown : ChevronRight;

  return (
    <li className="px-3 py-2 text-[13px]">
      <div className="flex items-start gap-2">
        <button
          type="button"
          aria-expanded={open}
          aria-label={open ? t("inspector.hideWhy") : t("inspector.why")}
          title={open ? t("inspector.hideWhy") : t("inspector.why")}
          onClick={() => setOpen((v) => !v)}
          className="mt-0.5 rounded p-0.5 text-text-muted hover:bg-surface-2 hover:text-text"
        >
          <Chevron aria-hidden className="size-3.5" />
        </button>
        <div className="min-w-0 flex-1">
          <p className="break-words">
            <button
              type="button"
              onClick={() => select({ investigationId, entityId: item.from.id })}
              className="font-mono hover:underline"
            >
              {item.from.value}
            </button>{" "}
            <span className="text-text-muted">
              <Verb code={item.kind} />
            </span>{" "}
            <button
              type="button"
              onClick={() => select({ investigationId, entityId: item.to.id })}
              className="font-mono hover:underline"
            >
              {item.to.value}
            </button>
          </p>
          <p className="mt-0.5 text-[11px] text-text-muted">
            {ruleName(item.ruleId)}
            {item.derivations > 1 &&
              ` · ${t("inference.derivations", { count: item.derivations })}`}
            {item.status === "inferred" && ` · ${t("inference.notDecided")}`}
          </p>
        </div>
        <StatusBadge status={item.status} confidence={item.confidence} />
      </div>
      {open && (
        <div className="mt-2 ml-6">
          <ExplanationPanel investigationId={investigationId} relationshipId={item.id} />
        </div>
      )}
    </li>
  );
}
