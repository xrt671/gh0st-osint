import { MousePointerClick } from "lucide-react";
import { EntityInspector } from "../../features/inspector/EntityInspector";
import { useI18n } from "../../i18n";
import { useUiStore } from "../ui-store";

/** Panel lateral de detalle: procedencia de la entidad seleccionada. */
export function Inspector({ readOnly = false }: { readOnly?: boolean }) {
  const { t } = useI18n();
  const selection = useUiStore((s) => s.selection);

  return (
    <aside
      aria-label={t("shell.inspector")}
      className="flex w-80 shrink-0 flex-col border-l border-border bg-surface-1"
    >
      <h2 className="flex h-10 shrink-0 items-center border-b border-border px-4 text-[11px] font-medium uppercase tracking-[0.18em] text-text-muted">
        {t("shell.inspector")}
      </h2>
      {selection ? (
        <EntityInspector
          key={selection.entityId}
          investigationId={selection.investigationId}
          entityId={selection.entityId}
          readOnly={readOnly}
        />
      ) : (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 px-8 text-center text-[13px] text-text-muted">
          <MousePointerClick aria-hidden className="size-5" strokeWidth={1.5} />
          <p>{t("shell.inspectorEmpty")}</p>
        </div>
      )}
    </aside>
  );
}
