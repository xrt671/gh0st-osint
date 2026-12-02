import { defineConfig, devices } from "@playwright/test";

/**
 * Pruebas E2E de la interfaz en Chromium (el motor de WebView2) con el IPC de Tauri simulado
 * (`e2e/mock-tauri.ts`). Cubren lo que jsdom no puede: WebGL del grafo, workers, CSP, carga
 * diferida de las secciones y el flujo completo entre páginas.
 */
export default defineConfig({
  testDir: "e2e",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? "github" : "list",
  use: {
    baseURL: "http://localhost:1420",
    trace: "retain-on-failure",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } },
    },
  ],
  webServer: {
    // Build de producción servido con la CSP de Tauri: lo más parecido a la app real.
    command: "npm run build && npx vite preview",
    url: "http://localhost:1420",
    reuseExistingServer: !process.env.CI,
    timeout: 120_000,
  },
});
