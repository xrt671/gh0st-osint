import { ShieldCheck } from "lucide-react";
import { Button } from "../../components/Button";
import { Notice } from "../../components/Notice";
import { hasKey, useI18n } from "../../i18n";
import { useErrorMessage } from "../../lib/errors";
import { useActivity, useVerifyActivity } from "../../lib/queries";
import type { ActivityEntry } from "../../lib/types";

export function ActivityTab({ investigationId }: { investigationId: string }) {
  const { t } = useI18n();
  const message = useErrorMessage();
  const activity = useActivity(investigationId);
  const verify = useVerifyActivity(investigationId);
  const entries = activity.data?.pages.flat() ?? [];

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3">
        <Button
          size="sm"
          icon={<ShieldCheck aria-hidden className="size-3.5" />}
          onClick={() => verify.mutate()}
          disabled={verify.isPending}
        >
          {verify.isPending ? t("activity.verifying") : t("activity.verify")}
        </Button>
      </div>
      {verify.data?.status === "valid" && (
        <Notice tone="success">{t("activity.valid", { entries: verify.data.entries })}</Notice>
      )}
      {verify.data?.status === "broken" && (
        <Notice tone="error">
          {t("activity.broken", {
            seq: verify.data.seq,
            reason: t(`activity.break.${verify.data.reason}`),
          })}
        </Notice>
      )}
      {verify.error && <Notice tone="error">{message(verify.error)}</Notice>}
      {activity.isError && <Notice tone="error">{message(activity.error)}</Notice>}
      {activity.isSuccess && entries.length === 0 && (
        <p className="text-[13px] text-text-muted">{t("activity.empty")}</p>
      )}

      <ol className="divide-y divide-border rounded-md border border-border">
        {entries.map((entry) => (
          <Entry key={entry.seq} entry={entry} />
        ))}
      </ol>

      {activity.hasNextPage && (
        <Button
          size="sm"
          variant="ghost"
          onClick={() => void activity.fetchNextPage()}
          disabled={activity.isFetchingNextPage}
        >
          {t("common.loadMore")}
        </Button>
      )}
    </div>
  );
}

function Entry({ entry }: { entry: ActivityEntry }) {
  const { t, formatDateTime } = useI18n();
  const actionKey = `activity.action.${entry.action}`;
  const actorKey = `activity.actor.${entry.actor}`;
  const summary = summarize(entry, t);

  return (
    <li className="grid grid-cols-[52px_150px_1fr_auto] items-baseline gap-3 px-4 py-2.5 text-[13px]">
      <span className="font-mono text-[11px] text-text-muted">#{entry.seq}</span>
      <span className="text-[12px] text-text-muted">{formatDateTime(entry.ts)}</span>
      <span className="min-w-0">
        <span>{hasKey(actionKey) ? t(actionKey) : entry.action}</span>
        {summary && <span className="ml-2 text-[12px] text-text-muted">{summary}</span>}
      </span>
      <span className="flex items-baseline gap-3">
        <span className="text-[12px] text-text-muted">
          {hasKey(actorKey) ? t(actorKey) : entry.actor}
        </span>
        <span
          title={`${t("activity.hashTitle")}: ${entry.hash}`}
          className="font-mono text-[11px] text-text-muted"
        >
          {entry.hash.slice(0, 10)}
        </span>
      </span>
    </li>
  );
}

type Translate = ReturnType<typeof useI18n>["t"];

/** Traduce un código (`status.refuted`, `relationship.controlled_by`) si hay texto para él. */
function label(t: Translate, prefix: string, code: unknown): string {
  const key = `${prefix}.${String(code)}`;
  return hasKey(key) ? t(key) : String(code);
}

/** Resumen legible del detalle JSON de una entrada (nombres y cambios de campos). */
function summarize(entry: ActivityEntry, t: Translate): string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(entry.details);
  } catch {
    return "";
  }
  if (typeof parsed !== "object" || parsed === null) return "";
  const details = parsed as Record<string, unknown>;
  if (entry.action === "inference.updated") {
    return t("activity.inference", {
      added: Number(details.added ?? 0),
      removed: Number(details.removed ?? 0),
      total: Number(details.total ?? 0),
    });
  }
  if (entry.action === "relationship.status_changed") {
    const change = (details.status ?? {}) as { from?: unknown; to?: unknown };
    return [
      `${String(details.subject)} ${label(t, "relationship", details.kind)} ${String(details.object)}`,
      `${label(t, "status", change.from)} → ${label(t, "status", change.to)}`,
      typeof details.reason === "string" ? details.reason : "",
    ]
      .filter(Boolean)
      .join(" · ");
  }
  const parts: string[] = [];
  for (const [key, value] of Object.entries(details)) {
    if (typeof value === "string") parts.push(value);
    else if (value && typeof value === "object" && "to" in value) {
      parts.push(`${key}: ${String((value as { to: unknown }).to)}`);
    } else if (value && typeof value === "object" && "changed" in value) {
      parts.push(key);
    }
  }
  return parts.join(" · ");
}
