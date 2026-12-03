import { create } from "zustand";
import { persist } from "zustand/middleware";
import { DEFAULT_LANGUAGE, type Language } from "../i18n/languages";
import type { UpdateInfo } from "../lib/types";
import { DEFAULT_THEME, type ThemePreference } from "./theme";

/**
 * Estado de la interfaz. Solo preferencias de presentación y la investigación activa
 * (su identificador): nunca datos de investigación.
 */
interface UiState {
  sidebarCollapsed: boolean;
  inspectorOpen: boolean;
  paletteOpen: boolean;
  language: Language;
  /** Tema de la interfaz: claro, oscuro o el del sistema. */
  theme: ThemePreference;
  activeInvestigationId: string | null;
  /** Buscar actualizaciones al arrancar (por el proxy de Settings). Activado por defecto. */
  autoUpdateCheck: boolean;
  /** Ya se hizo la comprobación de este arranque (no se persiste). */
  startupUpdateChecked: boolean;
  /** Versión nueva encontrada, pendiente de instalar (no se persiste). */
  availableUpdate: UpdateInfo | null;
  /** El usuario cerró el aviso de actualización en esta sesión (no se persiste). */
  updateBannerDismissed: boolean;
  /** Entidad mostrada en el inspector (no se persiste). */
  selection: { investigationId: string; entityId: string } | null;
  select: (selection: { investigationId: string; entityId: string } | null) => void;
  toggleSidebar: () => void;
  toggleInspector: () => void;
  setPaletteOpen: (open: boolean) => void;
  setLanguage: (language: Language) => void;
  setTheme: (theme: ThemePreference) => void;
  setActiveInvestigation: (id: string | null) => void;
  setAutoUpdateCheck: (enabled: boolean) => void;
  setAvailableUpdate: (update: UpdateInfo | null) => void;
  dismissUpdateBanner: () => void;
}

export const UI_STORE_KEY = "ghost.ui";

export const useUiStore = create<UiState>()(
  persist(
    (set) => ({
      sidebarCollapsed: false,
      inspectorOpen: true,
      paletteOpen: false,
      language: DEFAULT_LANGUAGE,
      theme: DEFAULT_THEME,
      activeInvestigationId: null,
      autoUpdateCheck: true,
      startupUpdateChecked: false,
      availableUpdate: null,
      updateBannerDismissed: false,
      selection: null,
      select: (selection) =>
        set((s) => ({ selection, inspectorOpen: selection ? true : s.inspectorOpen })),
      toggleSidebar: () => set((s) => ({ sidebarCollapsed: !s.sidebarCollapsed })),
      toggleInspector: () => set((s) => ({ inspectorOpen: !s.inspectorOpen })),
      setPaletteOpen: (paletteOpen) => set({ paletteOpen }),
      setLanguage: (language) => set({ language }),
      setTheme: (theme) => set({ theme }),
      setAutoUpdateCheck: (autoUpdateCheck) => set({ autoUpdateCheck }),
      setAvailableUpdate: (availableUpdate) => set({ availableUpdate }),
      dismissUpdateBanner: () => set({ updateBannerDismissed: true }),
      setActiveInvestigation: (activeInvestigationId) =>
        set((s) => ({
          activeInvestigationId,
          selection: s.selection?.investigationId === activeInvestigationId ? s.selection : null,
        })),
    }),
    {
      name: UI_STORE_KEY,
      partialize: ({
        sidebarCollapsed,
        inspectorOpen,
        language,
        theme,
        activeInvestigationId,
        autoUpdateCheck,
      }) => ({
        sidebarCollapsed,
        inspectorOpen,
        language,
        theme,
        activeInvestigationId,
        autoUpdateCheck,
      }),
    },
  ),
);
