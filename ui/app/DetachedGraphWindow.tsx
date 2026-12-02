import { GraphPanel } from "../features/graph/GraphPanel";
import { useI18n } from "../i18n";
import { useActiveInvestigation } from "../lib/active";
import { Inspector } from "./layout/Inspector";
import { StatusBar } from "./layout/StatusBar";

/**
 * Ventana independiente del grafo (etiqueta `graph`). Sigue a la investigación activa de la
 * ventana principal: la preferencia se comparte por almacenamiento local.
 */
export function DetachedGraphWindow() {
  const { t } = useI18n();
  const active = useActiveInvestigation();
  return (
    <div className="flex h-full flex-col">
      <header className="flex h-10 shrink-0 items-center gap-2 border-b border-border bg-surface-1 px-4">
        <span aria-hidden className="size-2 rounded-full bg-accent" />
        <span className="text-[13px] text-text-muted">
          {t("shell.detachedGraph")}
          {active && <span className="ml-2 text-text">· {active.name}</span>}
        </span>
      </header>
      <div className="flex min-h-0 flex-1">
        <main className="min-w-0 flex-1">
          {active ? (
            <GraphPanel investigationId={active.id} readOnly />
          ) : (
            <p className="p-6 text-[13px] text-text-muted">{t("graph.needInvestigation")}</p>
          )}
        </main>
        <Inspector readOnly />
      </div>
      <StatusBar />
    </div>
  );
}
