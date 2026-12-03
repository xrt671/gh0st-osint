import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { lazy, StrictMode, Suspense, useEffect } from "react";
import { createRoot } from "react-dom/client";
import { createAppRouter } from "./app/router";
import { ThemeSync } from "./app/ThemeSync";
import { UI_STORE_KEY, useUiStore } from "./app/ui-store";
import "./styles/index.css";

// La ventana independiente del grafo carga sus bibliotecas solo cuando se abre.
const DetachedGraphWindow = lazy(() =>
  import("./app/DetachedGraphWindow").then((m) => ({ default: m.DetachedGraphWindow })),
);

const container = document.getElementById("root");
if (!container) {
  throw new Error("No se encontró el elemento #root");
}

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { refetchOnWindowFocus: false, retry: 1 },
  },
});

// Las preferencias se comparten entre ventanas por localStorage; el evento `storage` llega a
// las demás ventanas cuando una cambia (p. ej. el idioma).
window.addEventListener("storage", (event) => {
  if (event.key === UI_STORE_KEY) void useUiStore.persist.rehydrate();
});

function DocumentLanguage() {
  const language = useUiStore((s) => s.language);
  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);
  return null;
}

// Todas las ventanas cargan index.html; la etiqueta decide qué vista mostrar
// (src-tauri/src/commands/windows.rs).
const windowLabel = getCurrentWindow().label;

createRoot(container).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <DocumentLanguage />
      <ThemeSync syncNative={windowLabel === "main"} />
      {windowLabel === "graph" ? (
        <Suspense fallback={null}>
          <DetachedGraphWindow />
        </Suspense>
      ) : (
        <RouterProvider router={createAppRouter()} />
      )}
    </QueryClientProvider>
  </StrictMode>,
);
