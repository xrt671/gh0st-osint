import { Outlet, useNavigate } from "@tanstack/react-router";
import { useEffect, useMemo } from "react";
import { useI18n } from "../../i18n";
import { openViewWindow } from "../../lib/engine";
import { CommandPalette } from "../CommandPalette";
import type { PaletteCommand } from "../commands";
import { SECTIONS } from "../sections";
import { useUiStore } from "../ui-store";
import { Inspector } from "./Inspector";
import { Sidebar } from "./Sidebar";
import { StatusBar } from "./StatusBar";
import { TopBar } from "./TopBar";
import { UpdateBanner } from "./UpdateBanner";

export function AppShell() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { inspectorOpen, paletteOpen, setPaletteOpen, toggleSidebar, toggleInspector } =
    useUiStore();

  useGlobalShortcuts();

  const commands = useMemo<PaletteCommand[]>(
    () => [
      ...SECTIONS.map((section) => ({
        id: `go:${section.id}`,
        label: section.label,
        group: t("palette.group.goTo"),
        keywords: section.keywords,
        run: () => void navigate({ to: section.path }),
      })),
      {
        id: "investigation:new",
        label: t("palette.newInvestigation"),
        group: t("palette.group.investigation"),
        keywords: ["new", "create", "crear"],
        run: () => void navigate({ to: "/investigations/new" }),
      },
      {
        id: "window:graph",
        label: t("palette.openGraphWindow"),
        group: t("palette.group.window"),
        keywords: ["graph", "grafo", "detach"],
        run: () => void openViewWindow("graph"),
      },
      {
        id: "toggle:sidebar",
        label: t("palette.toggleSidebar"),
        group: t("palette.group.view"),
        shortcut: "Ctrl B",
        run: toggleSidebar,
      },
      {
        id: "toggle:inspector",
        label: t("palette.toggleInspector"),
        group: t("palette.group.view"),
        shortcut: "Ctrl I",
        run: toggleInspector,
      },
    ],
    [navigate, toggleSidebar, toggleInspector, t],
  );

  return (
    <div className="flex h-full flex-col">
      <div className="flex min-h-0 flex-1">
        <Sidebar />
        <div className="flex min-w-0 flex-1 flex-col">
          <TopBar />
          <UpdateBanner />
          <div className="flex min-h-0 flex-1">
            <main className="min-w-0 flex-1 overflow-y-auto">
              <Outlet />
            </main>
            {inspectorOpen && <Inspector />}
          </div>
        </div>
      </div>
      <StatusBar />
      {paletteOpen && <CommandPalette commands={commands} onClose={() => setPaletteOpen(false)} />}
    </div>
  );
}

/** Ctrl+K paleta · Ctrl+B barra lateral · Ctrl+I inspector. */
function useGlobalShortcuts() {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey) return;
      const ui = useUiStore.getState();
      switch (event.key.toLowerCase()) {
        case "k":
          event.preventDefault();
          ui.setPaletteOpen(!ui.paletteOpen);
          break;
        case "b":
          event.preventDefault();
          ui.toggleSidebar();
          break;
        case "i":
          event.preventDefault();
          ui.toggleInspector();
          break;
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);
}
