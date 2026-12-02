import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CustomSource } from "../../lib/types";
import { type MockCommands, mockCommands, ok, renderApp } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));

const { useUiStore } = await import("../../app/ui-store");

const saved: CustomSource = {
  id: 1,
  name: "Mi API",
  urlTemplate: "https://api.example.com/v1/{indicator}",
  kinds: ["ip"],
  auth: { kind: "header", name: "x-apikey" },
  reliability: "F",
  fields: [{ label: "score", pointer: "/data/score" }],
};

beforeEach(() => {
  Object.assign(commands, mockCommands());
  useUiStore.setState({
    language: "es",
    activeInvestigationId: null,
    paletteOpen: false,
    autoUpdateCheck: false,
  });
});

afterEach(cleanup);

describe("fuentes personalizadas", () => {
  it("da de alta una fuente con sus campos", async () => {
    const user = userEvent.setup();
    commands.saveCustomSource.mockReturnValue(ok(saved));
    await renderApp("/settings");
    await user.click(await screen.findByRole("button", { name: "Añadir fuente" }));
    const form = within(screen.getByRole("form", { name: "Añadir fuente" }));

    await user.type(form.getByLabelText("Nombre"), "Mi API");
    const url = form.getByLabelText("URL de la API");
    await user.clear(url);
    // user-event interpreta las llaves: se escriben duplicadas.
    await user.type(url, "https://api.example.com/v1/{{indicator}");
    await user.click(form.getByRole("button", { name: "Añadir campo" }));
    await user.type(form.getByLabelText("Nombre del campo"), "score");
    await user.type(form.getByLabelText("JSON Pointer"), "data/score");
    await user.click(form.getByRole("button", { name: "Guardar" }));

    expect(commands.saveCustomSource).toHaveBeenCalledWith({
      id: null,
      name: "Mi API",
      urlTemplate: "https://api.example.com/v1/{indicator}",
      kinds: ["ip"],
      auth: { kind: "header", name: "x-apikey" },
      reliability: "F",
      fields: [{ label: "score", pointer: "/data/score" }],
    });
  });

  it("muestra el error de validación en su campo", async () => {
    const user = userEvent.setup();
    commands.saveCustomSource.mockReturnValue(
      Promise.resolve({
        status: "error",
        error: {
          code: "invalid_input",
          message: "URL no válida",
          field: "urlTemplate",
          reason: "invalid_url_template",
        },
      }),
    );
    await renderApp("/settings");
    await user.click(await screen.findByRole("button", { name: "Añadir fuente" }));
    const form = within(screen.getByRole("form", { name: "Añadir fuente" }));
    await user.type(form.getByLabelText("Nombre"), "X");
    await user.click(form.getByRole("button", { name: "Guardar" }));
    expect(await screen.findByText(/La URL debe empezar por https:\/\//)).toBeTruthy();
  });

  it("guarda la clave aparte y nunca la muestra", async () => {
    const user = userEvent.setup();
    commands.listCustomSources.mockReturnValue(ok([{ source: saved, keyConfigured: false }]));
    await renderApp("/settings");
    const item = (await screen.findByText("Mi API")).closest("li") as HTMLElement;
    const key = within(item).getByPlaceholderText("Pega la clave");
    await user.type(key, "s3cr3t");
    const row = key.closest("form") as HTMLElement;
    await user.click(within(row).getByRole("button", { name: "Guardar" }));
    expect(commands.setCustomSourceKey).toHaveBeenCalledWith(1, "s3cr3t");
    expect((key as HTMLInputElement).value).toBe("");
  });
});
