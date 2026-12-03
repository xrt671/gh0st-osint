import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { appInfo, type MockCommands, mockCommands, ok, renderApp } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));

const { useUiStore } = await import("../../app/ui-store");

beforeEach(() => {
  Object.assign(commands, mockCommands());
  useUiStore.setState({
    language: "es",
    activeInvestigationId: null,
    paletteOpen: false,
    autoUpdateCheck: false,
    startupUpdateChecked: false,
    availableUpdate: null,
    updateBannerDismissed: false,
  });
});

afterEach(cleanup);

describe("actualizaciones", () => {
  it("con la comprobación al iniciar desactivada no consulta hasta que el usuario lo pide", async () => {
    const user = userEvent.setup();
    await renderApp("/settings");
    const button = await screen.findByRole("button", { name: "Buscar actualizaciones" });
    expect(commands.checkForUpdate).not.toHaveBeenCalled();
    await user.click(button);
    expect(await screen.findByText("Tienes la última versión.")).toBeTruthy();
    expect(commands.checkForUpdate).toHaveBeenCalledTimes(1);
    expect(commands.installUpdate).not.toHaveBeenCalled();
  });

  it("muestra la versión nueva y la instala solo al confirmarlo", async () => {
    const user = userEvent.setup();
    commands.checkForUpdate.mockReturnValue(
      ok({
        currentVersion: "0.1.0",
        version: "0.2.0",
        date: "2026-12-01T10:00:00Z",
        notes: "Correcciones.",
      }),
    );
    await renderApp("/settings");
    await user.click(await screen.findByRole("button", { name: "Buscar actualizaciones" }));
    expect(await screen.findByText("Versión 0.2.0 disponible.")).toBeTruthy();
    expect(screen.getByText("Correcciones.")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Instalar y reiniciar" }));
    expect(commands.installUpdate).toHaveBeenCalledTimes(1);
  });

  it("al arrancar comprueba una sola vez y avisa de la versión nueva", async () => {
    const user = userEvent.setup();
    useUiStore.setState({ autoUpdateCheck: true });
    commands.checkForUpdate.mockReturnValue(
      ok({ currentVersion: "0.1.0", version: "0.2.0", date: null, notes: null }),
    );
    await renderApp("/");
    expect(await screen.findByText("GH0ST 0.2.0 está disponible.")).toBeTruthy();
    expect(commands.checkForUpdate).toHaveBeenCalledTimes(1);
    expect(commands.installUpdate).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Instalar y reiniciar" }));
    expect(commands.installUpdate).toHaveBeenCalledTimes(1);
  });

  it("el aviso se puede cerrar y la opción se desactiva en Settings", async () => {
    const user = userEvent.setup();
    useUiStore.setState({ autoUpdateCheck: true });
    commands.checkForUpdate.mockReturnValue(
      ok({ currentVersion: "0.1.0", version: "0.2.0", date: null, notes: null }),
    );
    const router = await renderApp("/");
    await user.click(await screen.findByRole("button", { name: "Más tarde" }));
    expect(screen.queryByText("GH0ST 0.2.0 está disponible.")).toBeNull();
    await router.navigate({ to: "/settings" });
    // Settings sigue mostrando la versión encontrada.
    expect(await screen.findByText("Versión 0.2.0 disponible.")).toBeTruthy();
    const toggle = screen.getByRole("checkbox", {
      name: "Buscar actualizaciones al iniciar GH0ST",
    });
    expect((toggle as HTMLInputElement).checked).toBe(true);
    await user.click(toggle);
    expect(useUiStore.getState().autoUpdateCheck).toBe(false);
  });

  it("un fallo de la comprobación automática no muestra error", async () => {
    useUiStore.setState({ autoUpdateCheck: true });
    commands.checkForUpdate.mockReturnValue(
      Promise.resolve({
        status: "error",
        error: { code: "update", message: "sin red", field: null, reason: null, detail: null },
      }) as never,
    );
    await renderApp("/");
    await vi.waitFor(() => expect(commands.checkForUpdate).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("en paquetes de distribuciones remite al gestor de paquetes", async () => {
    commands.appInfo.mockReturnValue(
      ok({ ...appInfo, updaterEnabled: false, updaterBlock: "managed" }),
    );
    await renderApp("/settings");
    expect(await screen.findByText(/se actualiza con el gestor de paquetes/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Buscar actualizaciones" })).toBeNull();
    expect(commands.checkForUpdate).not.toHaveBeenCalled();
  });

  it("si se ejecuta otra copia, dice cuál y no da la actualización por instalada", async () => {
    const user = userEvent.setup();
    commands.checkForUpdate.mockReturnValue(
      ok({ currentVersion: "0.1.0", version: "0.2.0", date: null, notes: null }),
    );
    commands.installUpdate.mockReturnValue(
      Promise.resolve({
        status: "error",
        error: {
          code: "update_other_copy",
          message: "x",
          field: null,
          reason: null,
          detail: "/home/ana/gh0st/target/release/gh0st",
        },
      }) as never,
    );
    await renderApp("/settings");
    await user.click(await screen.findByRole("button", { name: "Buscar actualizaciones" }));
    await user.click(await screen.findByRole("button", { name: "Instalar y reiniciar" }));
    expect(
      await screen.findByText(
        /se está ejecutando desde \/home\/ana\/gh0st\/target\/release\/gh0st/,
      ),
    ).toBeTruthy();
    expect(screen.getByText("Versión 0.2.0 disponible.")).toBeTruthy();
  });

  it("una copia sin instalador oficial no se actualiza sola", async () => {
    commands.appInfo.mockReturnValue(
      ok({ ...appInfo, updaterEnabled: false, updaterBlock: "unpackaged" }),
    );
    await renderApp("/settings");
    expect(await screen.findByText(/no viene de un instalador oficial/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Buscar actualizaciones" })).toBeNull();
    expect(commands.checkForUpdate).not.toHaveBeenCalled();
  });
});
