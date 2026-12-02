import { readFileSync } from "node:fs";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// Tauri espera un puerto fijo y no debe ocultar errores de compilación de Rust.
const host = process.env.TAURI_DEV_HOST;

/** CSP de producción declarada en Tauri: `vite preview` la aplica para las pruebas E2E. */
function productionCsp(): string {
  const conf = JSON.parse(readFileSync("src-tauri/tauri.conf.json", "utf8")) as {
    app: { security: { csp: Record<string, string> } };
  };
  return Object.entries(conf.app.security.csp)
    .map(([directive, value]) => `${directive} ${value}`)
    .join("; ");
}

export default defineConfig({
  plugins: [react(), tailwindcss()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    ...(host ? { hmr: { protocol: "ws", host, port: 1421 } } : {}),
    watch: { ignored: ["**/src-tauri/**", "**/crates/**", "**/target/**"] },
  },
  preview: {
    port: 1420,
    strictPort: true,
    headers: { "Content-Security-Policy": productionCsp() },
  },
  envPrefix: ["VITE_", "TAURI_ENV_"],
  build: {
    // WebView2 (Chromium) en Windows, WebKitGTK en Linux.
    target: process.env.TAURI_ENV_PLATFORM === "windows" ? "chrome120" : "safari16",
    minify: process.env.TAURI_ENV_DEBUG ? false : "oxc",
    sourcemap: Boolean(process.env.TAURI_ENV_DEBUG),
    rolldownOptions: {
      output: {
        // React y TanStack en su propio fragmento: cambian poco y no se mezclan con la app.
        // Las páginas y las bibliotecas del grafo (sigma, graphology) se cargan bajo demanda.
        codeSplitting: {
          groups: [
            {
              name: "vendor",
              test: /node_modules[/](react|react-dom|scheduler|@tanstack|zustand)[/]/,
            },
          ],
        },
      },
    },
  },
  test: {
    environment: "jsdom",
    include: ["ui/**/*.test.{ts,tsx}"],
  },
});
