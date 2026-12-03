/**
 * Temas de la interfaz. Los colores viven en `ui/styles/index.css`; aquí solo se decide cuál se
 * aplica. `public/theme-init.js` hace lo mismo antes del primer pintado (sin React) para que no
 * se vea el tema equivocado al arrancar: si cambia el formato, deben cambiar los dos.
 */

export const THEME_PREFERENCES = ["light", "dark", "system"] as const;
export type ThemePreference = (typeof THEME_PREFERENCES)[number];
export type ResolvedTheme = "light" | "dark";

/** Sin preferencia guardada se mantiene el aspecto de siempre: oscuro. */
export const DEFAULT_THEME: ThemePreference = "dark";

const DARK_QUERY = "(prefers-color-scheme: dark)";

export function isThemePreference(value: unknown): value is ThemePreference {
  return typeof value === "string" && (THEME_PREFERENCES as readonly string[]).includes(value);
}

export function systemTheme(): ResolvedTheme {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return "dark";
  return window.matchMedia(DARK_QUERY).matches ? "dark" : "light";
}

export function resolveTheme(preference: ThemePreference): ResolvedTheme {
  return preference === "system" ? systemTheme() : preference;
}

/** Avisa cuando cambia el tema del sistema. Devuelve la función para dejar de escuchar. */
export function onSystemThemeChange(listener: () => void): () => void {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return () => {};
  const query = window.matchMedia(DARK_QUERY);
  query.addEventListener("change", listener);
  return () => query.removeEventListener("change", listener);
}

/**
 * Aplica el tema al documento. Con `animate`, los colores se funden durante el cambio (la clase
 * se retira al terminar para no ralentizar el resto de transiciones).
 */
export function applyTheme(theme: ResolvedTheme, animate: boolean): void {
  const root = document.documentElement;
  if (root.dataset.theme === theme) return;
  if (animate) {
    root.classList.add("theme-transition");
    window.setTimeout(() => root.classList.remove("theme-transition"), 220);
  }
  root.dataset.theme = theme;
  root.style.colorScheme = theme;
}

/** Valor de un token de color del tema aplicado (p. ej. `--cat-domain`). */
export function themeColor(token: string, fallback: string): string {
  if (typeof document === "undefined") return fallback;
  const value = getComputedStyle(document.documentElement).getPropertyValue(token).trim();
  return value || fallback;
}
