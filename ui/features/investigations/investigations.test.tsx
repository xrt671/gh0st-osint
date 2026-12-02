import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { detail, type MockCommands, mockCommands, ok, renderApp, summary } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));

const { useUiStore } = await import("../../app/ui-store");

beforeEach(() => {
  Object.assign(commands, mockCommands());
  useUiStore.setState({ language: "es", activeInvestigationId: null, paletteOpen: false });
});

afterEach(cleanup);

describe("nueva investigación", () => {
  it("valida los campos obligatorios sin llamar al motor", async () => {
    const user = userEvent.setup();
    await renderApp("/investigations/new");
    await user.click(await screen.findByRole("button", { name: "Crear investigación" }));
    expect(screen.getAllByText("Este campo es obligatorio.")).toHaveLength(2);
    expect(commands.createInvestigation).not.toHaveBeenCalled();
  });

  it("crea la investigación, la activa y abre su detalle", async () => {
    const user = userEvent.setup();
    const created = summary({ name: "ACME" });
    commands.createInvestigation.mockReturnValue(ok(created));
    commands.listInvestigations.mockReturnValue(ok([created]));
    const router = await renderApp("/investigations/new");

    await user.type(await screen.findByLabelText("Nombre"), "ACME");
    await user.type(screen.getByLabelText("Objetivo"), "Mapear infraestructura");
    await user.click(screen.getByLabelText(/Estricto/));
    await user.click(screen.getByRole("button", { name: "Crear investigación" }));

    expect(commands.createInvestigation).toHaveBeenCalledWith({
      name: "ACME",
      objective: "Mapear infraestructura",
      description: "",
      opsecProfile: "strict",
    });
    expect(await screen.findByRole("heading", { name: "ACME" })).toBeTruthy();
    expect(router.state.location.pathname).toBe(`/investigations/${created.id}`);
    expect(useUiStore.getState().activeInvestigationId).toBe(created.id);
  });

  it("muestra el error de validación del motor junto al campo", async () => {
    const user = userEvent.setup();
    commands.createInvestigation.mockReturnValue(
      Promise.resolve({
        status: "error",
        error: { code: "invalid_input", message: "x", field: "name", reason: "too_long" },
      }) as never,
    );
    await renderApp("/investigations/new");
    await user.type(await screen.findByLabelText("Nombre"), "ACME");
    await user.type(screen.getByLabelText("Objetivo"), "Objetivo");
    await user.click(screen.getByRole("button", { name: "Crear investigación" }));
    expect(await screen.findByText("Supera la longitud máxima.")).toBeTruthy();
  });
});

describe("listado de investigaciones", () => {
  it("indica las investigaciones cuyo archivo falta", async () => {
    commands.listInvestigations.mockReturnValue(ok([summary({ fileMissing: true })]));
    await renderApp("/investigations");
    expect(await screen.findByText("Archivo no encontrado")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Exportar/ })).toBeNull();
  });

  it("solo elimina tras escribir el nombre exacto", async () => {
    const user = userEvent.setup();
    const investigation = summary({ name: "ACME" });
    commands.listInvestigations.mockReturnValue(ok([investigation]));
    await renderApp("/investigations");

    await user.click(await screen.findByRole("button", { name: "Eliminar: ACME" }));
    const confirm = screen.getByRole("button", { name: "Eliminar definitivamente" });
    expect(confirm.hasAttribute("disabled")).toBe(true);

    await user.type(screen.getByLabelText(/Escribe el nombre/), "ACM");
    expect(confirm.hasAttribute("disabled")).toBe(true);
    await user.type(screen.getByLabelText(/Escribe el nombre/), "E");
    await user.click(confirm);
    expect(commands.deleteInvestigation).toHaveBeenCalledWith(investigation.id);
  });

  it("la cancelación del diálogo de exportación no muestra ningún mensaje", async () => {
    const user = userEvent.setup();
    commands.listInvestigations.mockReturnValue(ok([summary()]));
    commands.exportInvestigation.mockReturnValue(ok(null));
    await renderApp("/investigations");
    await user.click(await screen.findByRole("button", { name: "Exportar: ACME" }));
    expect(commands.exportInvestigation).toHaveBeenCalled();
    expect(screen.queryByRole("status")).toBeNull();
  });
});

describe("detalle de investigación", () => {
  it("muestra metadatos y contadores reales", async () => {
    commands.getInvestigation.mockReturnValue(ok(detail()));
    await renderApp(`/investigations/${summary().id}`);
    expect(await screen.findByRole("heading", { name: "ACME" })).toBeTruthy();
    expect(screen.getByText("Entradas de actividad")).toBeTruthy();
    expect(screen.getByText(/Todavía no hay datos/)).toBeTruthy();
  });

  it("verifica la integridad del historial", async () => {
    const user = userEvent.setup();
    commands.verifyActivity.mockReturnValue(
      ok({ status: "broken", seq: 3, reason: "hash_mismatch" }) as never,
    );
    await renderApp(`/investigations/${summary().id}`);
    await user.click(await screen.findByRole("tab", { name: /Actividad/ }));
    await user.click(screen.getByRole("button", { name: "Verificar integridad" }));
    expect(
      await screen.findByText(
        "Historial alterado a partir de la entrada #3 (contenido modificado).",
      ),
    ).toBeTruthy();
  });

  it("informa si la investigación no existe", async () => {
    commands.getInvestigation.mockReturnValue(
      Promise.resolve({
        status: "error",
        error: { code: "not_found", message: "x", field: null, reason: null },
      }) as never,
    );
    await renderApp(`/investigations/${summary().id}`);
    expect(await screen.findByText("No existe o ha sido eliminada.")).toBeTruthy();
  });
});
