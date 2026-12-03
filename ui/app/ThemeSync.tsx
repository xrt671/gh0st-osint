import { useEffect, useRef } from "react";
import { commands } from "../bindings";
import { applyTheme, onSystemThemeChange, resolveTheme } from "./theme";
import { useUiStore } from "./ui-store";

/**
 * Mantiene el tema aplicado: al cambiar la preferencia (en esta ventana o, por `localStorage`,
 * en otra) y, con «Sistema», al cambiar el tema del sistema.
 *
 * `syncNative`: la ventana principal comunica además la preferencia al lado nativo, que tiñe la
 * barra de título y el fondo de todas las ventanas y la recuerda para el siguiente arranque.
 */
export function ThemeSync({ syncNative }: { syncNative: boolean }) {
  const preference = useUiStore((s) => s.theme);
  const first = useRef(true);

  useEffect(() => {
    // El primer pintado ya lo fijó `theme-init.js`: solo se anima un cambio posterior.
    applyTheme(resolveTheme(preference), !first.current);
    first.current = false;
    if (syncNative) void commands.setAppearance(preference).catch(() => {});
    if (preference !== "system") return;
    return onSystemThemeChange(() => {
      applyTheme(resolveTheme("system"), true);
      // El fondo nativo de «Sistema» depende del tema del sistema.
      if (syncNative) void commands.setAppearance("system").catch(() => {});
    });
  }, [preference, syncNative]);

  return null;
}
