import { Ban, CircleCheck, CircleDashed, CircleX, Loader, RefreshCw } from "lucide-react";
import { hasKey, useI18n } from "../../i18n";
import type { JobState, StepPhase, StepState } from "../../lib/job";
import type { Step } from "../../lib/types";

const ICON: Record<StepPhase, typeof Loader> = {
  waiting: CircleDashed,
  running: Loader,
  fallback: RefreshCw,
  done: CircleCheck,
  failed: CircleX,
  skipped: Ban,
  cancelled: Ban,
};

/** Progreso en vivo de cada paso, con avisos y errores visibles. */
export function JobProgress({ state, steps }: { state: JobState; steps: readonly Step[] }) {
  const { t } = useI18n();
  const status = state.running ? "running" : state.status;

  return (
    <section aria-live="polite" className="rounded-md border border-border bg-surface-1">
      <div className="flex items-center justify-between border-b border-border px-3 py-2">
        <h3 className="text-[11px] font-medium uppercase tracking-[0.14em] text-text-muted">
          {t("domain.progress.title")}
        </h3>
        {status && <span className="text-[12px]">{t(`domain.status.${status}`)}</span>}
      </div>
      <ol className="divide-y divide-border">
        {steps.map((step) => (
          <StepRow key={step} step={step} state={state.steps[step]} />
        ))}
      </ol>
    </section>
  );
}

function StepRow({ step, state }: { step: Step; state: StepState }) {
  const { t } = useI18n();
  const Icon = ICON[state.phase];
  const errorKey = `sourceError.${state.code ?? ""}`;

  let detail: string;
  switch (state.phase) {
    case "running":
      detail = t("domain.progress.running", { source: state.source ?? "" });
      break;
    case "fallback":
      detail = t("domain.progress.fallback", {
        from: state.fallbackFrom ?? "",
        to: state.source ?? "",
      });
      break;
    case "done":
      detail = t("domain.progress.done", {
        source: state.source ?? "",
        observations: state.observations ?? 0,
        entities: state.newEntities ?? 0,
      });
      break;
    case "failed":
      detail = t("domain.progress.failed", {
        source: state.source ?? "",
        message: hasKey(errorKey) ? t(errorKey) : (state.message ?? ""),
      });
      break;
    case "skipped": {
      const profileKey = `opsec.${state.message ?? ""}`;
      const reasonKey = `domain.skip.${state.code ?? ""}`;
      detail =
        state.code === "opsec_blocked" && hasKey(profileKey)
          ? t("domain.blocked", { profile: t(profileKey) })
          : hasKey(reasonKey)
            ? t(reasonKey)
            : t("domain.progress.skipped");
      break;
    }
    case "cancelled":
      detail = t("domain.progress.cancelled");
      break;
    default:
      detail = t("domain.progress.waiting");
  }

  return (
    <li className="px-3 py-2 text-[12px]">
      <div className="flex items-start gap-2">
        <Icon
          aria-hidden
          className={`mt-0.5 size-3.5 shrink-0 ${state.phase === "running" || state.phase === "fallback" ? "animate-spin text-text" : state.phase === "failed" ? "text-accent-hover" : "text-text-muted"}`}
        />
        <div className="min-w-0">
          <p className="font-medium">{t(`domain.step.${step}`)}</p>
          <p className="break-words text-text-muted">{detail}</p>
          {state.phase === "failed" && state.message && (
            <p className="mt-0.5 break-words font-mono text-[11px] text-text-muted">
              {state.message}
            </p>
          )}
          {state.warnings.map((w) => (
            <p key={w} className="mt-0.5 break-words text-[11px] text-text">
              <span aria-hidden className="mr-1 text-accent-hover">
                ▲
              </span>
              {w}
            </p>
          ))}
          {state.notes.map((n) => (
            <p key={n} className="mt-0.5 break-words text-[11px] text-text-muted">
              {n}
            </p>
          ))}
        </div>
      </div>
    </li>
  );
}
