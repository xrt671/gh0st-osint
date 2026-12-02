import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type MockCommands, mockCommands, renderApp } from "../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../bindings", () => ({ commands }));

const { useUiStore } = await import("./ui-store");

beforeEach(() => {
  Object.assign(commands, mockCommands());
  useUiStore.setState({
    sidebarCollapsed: false,
    inspectorOpen: true,
    paletteOpen: false,
    language: "es",
    activeInvestigationId: null,
  });
});

afterEach(cleanup);

describe("shell de la aplicación", () => {
  it("muestra las 13 secciones en la navegación", async () => {
    await renderApp("/");
    const nav = screen.getByRole("navigation", { name: "Navegación principal" });
    expect(within(nav).getAllByRole("link")).toHaveLength(13);
  });

  it("navega a una sección", async () => {
    const user = userEvent.setup();
    const router = await renderApp("/");
    await user.click(screen.getByRole("link", { name: "Reports" }));
    expect(await screen.findByRole("heading", { name: "Reports" })).toBeTruthy();
    expect(screen.queryByText(/No implementado/)).toBeNull();
    expect(router.state.location.pathname).toBe("/reports");
  });

  it("abre la paleta con Ctrl+K y navega con el teclado", async () => {
    const user = userEvent.setup();
    const router = await renderApp("/");
    await user.keyboard("{Control>}k{/Control}");
    const input = await screen.findByRole("combobox", { name: "Buscar comando o sección" });
    await user.type(input, "certif");
    await user.keyboard("{Enter}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(router.state.location.pathname).toBe("/certificate");
  });

  it("alterna el inspector con Ctrl+I", async () => {
    const user = userEvent.setup();
    await renderApp("/");
    expect(screen.getByRole("complementary", { name: "Inspector" })).toBeTruthy();
    await user.keyboard("{Control>}i{/Control}");
    expect(screen.queryByRole("complementary", { name: "Inspector" })).toBeNull();
  });

  it("pide al motor abrir el grafo en una ventana independiente", async () => {
    const user = userEvent.setup();
    await renderApp("/graph");
    await user.click(await screen.findByRole("button", { name: /ventana independiente/ }));
    expect(commands.openViewWindow).toHaveBeenCalledWith("graph");
  });

  it("muestra el error del motor en la barra de estado sin ocultarlo", async () => {
    commands.appInfo.mockReturnValue(
      Promise.resolve({
        status: "error",
        error: {
          code: "internal",
          message: "No se pudo resolver el directorio de datos",
          field: null,
          reason: null,
        },
      }) as never,
    );
    await renderApp("/");
    const alerts = await screen.findAllByRole("alert");
    expect(alerts.some((a) => a.textContent?.includes("No se pudo resolver"))).toBe(true);
  });

  it("cambia todo el texto de la interfaz al elegir otro idioma", async () => {
    const user = userEvent.setup();
    await renderApp("/settings");
    await user.selectOptions(await screen.findByLabelText("Idioma de la interfaz"), "en");
    expect(await screen.findByRole("navigation", { name: "Main navigation" })).toBeTruthy();
    expect(screen.getByLabelText("Interface language")).toBeTruthy();
    // Los nombres de sección no se traducen.
    expect(screen.getByRole("link", { name: "Domain Intelligence" })).toBeTruthy();
  });
});
