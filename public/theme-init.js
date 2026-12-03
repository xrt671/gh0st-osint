// Fija el tema antes del primer pintado, para que nunca se vea el tema equivocado al arrancar.
// Es un archivo aparte (no un <script> en línea) porque la CSP solo permite scripts propios.
// Lee la misma preferencia que guarda la interfaz (`ghost.ui` en localStorage, ui/app/theme.ts).
(() => {
  let preference = "dark";
  try {
    const stored = JSON.parse(localStorage.getItem("ghost.ui") || "null");
    const theme = stored?.state?.theme;
    if (theme === "light" || theme === "dark" || theme === "system") preference = theme;
  } catch {
    // Preferencias ilegibles: tema por defecto.
  }
  const theme =
    preference === "system"
      ? window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light"
      : preference;
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
})();
