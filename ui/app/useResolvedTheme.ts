import { useEffect, useState } from "react";
import { onSystemThemeChange, type ResolvedTheme, resolveTheme } from "./theme";
import { useUiStore } from "./ui-store";

/** Tema que se ve ahora (claro u oscuro), también cuando la preferencia es «Sistema». */
export function useResolvedTheme(): ResolvedTheme {
  const preference = useUiStore((s) => s.theme);
  const [system, setSystem] = useState(0);
  useEffect(() => {
    if (preference !== "system") return;
    return onSystemThemeChange(() => setSystem((n) => n + 1));
  }, [preference]);
  // `system` solo fuerza a recalcular cuando cambia el tema del sistema.
  void system;
  return resolveTheme(preference);
}
