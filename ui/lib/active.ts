import { useEffect } from "react";
import { useUiStore } from "../app/ui-store";
import { useInvestigations } from "./queries";
import type { InvestigationSummary } from "./types";

/**
 * Investigación activa (la última abierta). Si ya no existe en el catálogo, se olvida.
 */
export function useActiveInvestigation(): InvestigationSummary | null {
  const activeId = useUiStore((s) => s.activeInvestigationId);
  const setActive = useUiStore((s) => s.setActiveInvestigation);
  const { data } = useInvestigations();
  const active = activeId ? (data?.find((i) => i.id === activeId) ?? null) : null;

  useEffect(() => {
    if (activeId && data && !active) setActive(null);
  }, [activeId, data, active, setActive]);

  return active;
}
