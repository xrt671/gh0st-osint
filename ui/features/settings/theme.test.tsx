import { act, cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type MockCommands, mockCommands, renderApp } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));

const { useUiStore } = await import("../../app/ui-store");
const { ThemeSync } = await import("../../app/ThemeSync");
const { resolveTheme, isThemePreference } = await import("../../app/theme");

/** Tema del sistema simulado (jsdom no implementa `matchMedia`). */
let systemDark = true;
const listeners = new Set<() => void>();
function setSystemTheme(dark: boolean) {
  systemDark = dark;
  for (const listener of listeners) listener();
}

beforeEach(() => {
  Object.assign(commands, mockCommands());
  systemDark = true;
  listeners.clear();
  window.matchMedia = vi.fn((query: string) => ({
    get matches() {
      return query.includes("dark") ? systemDark : !systemDark;
    },
    media: query,
    addEventListener: (_: string, listener: () => void) => listeners.add(listener),
    removeEventListener: (_: string, listener: () => void) => listeners.delete(listener),
  })) as unknown as typeof window.matchMedia;
  delete document.documentElement.dataset.theme;
  useUiStore.setState({ language: "es", activeInvestigationId: null, theme: "dark" });
});

afterEach(cleanup);

describe("temas", () => {
  it("resuelve «Sistema» con el tema del sistema", () => {
    expect(resolveTheme("light")).toBe("light");
    expect(resolveTheme("dark")).toBe("dark");
    expect(resolveTheme("system")).toBe("dark");
    systemDark = false;
    expect(resolveTheme("system")).toBe("light");
    expect(isThemePreference("sepia")).toBe(false);
  });

  it("el selector cambia el tema al momento, lo guarda y avisa al lado nativo", async () => {
    const user = userEvent.setup();
    render(<ThemeSync syncNative />);
    await renderApp("/settings");
    expect(document.documentElement.dataset.theme).toBe("dark");

    await user.click(await screen.findByRole("radio", { name: /Claro/ }));
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(useUiStore.getState().theme).toBe("light");
    expect(JSON.parse(localStorage.getItem("ghost.ui") ?? "{}").state.theme).toBe("light");
    expect(commands.setAppearance).toHaveBeenLastCalledWith("light");
    expect(screen.getByRole("radio", { name: /Claro/ })).toHaveProperty("checked", true);
  });

  it("con «Sistema» sigue los cambios del tema del sistema", async () => {
    const user = userEvent.setup();
    render(<ThemeSync syncNative />);
    await renderApp("/settings");
    await user.click(await screen.findByRole("radio", { name: /Sistema/ }));
    expect(document.documentElement.dataset.theme).toBe("dark");

    setSystemTheme(false);
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(commands.setAppearance).toHaveBeenLastCalledWith("system");
  });

  it("una ventana secundaria aplica el tema sin llamar al lado nativo", () => {
    render(<ThemeSync syncNative={false} />);
    act(() => useUiStore.setState({ theme: "light" }));
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(commands.setAppearance).not.toHaveBeenCalled();
  });
});
