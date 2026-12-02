import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { JobEvent, ReportSummary } from "../../lib/types";
import { type MockCommands, mockCommands, ok, renderApp, summary } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage: (event: JobEvent) => void = () => undefined;
  },
}));

const { useUiStore } = await import("../../app/ui-store");
const investigation = summary({ name: "ACME" });

const SUMMARY: ReportSummary = {
  targets: 2,
  facts: 14,
  relationships: 31,
  runs: 3,
  sources: 6,
  threats: 1,
  decisions: 1,
  notes: 2,
  evidence: 9,
};

beforeEach(() => {
  Object.assign(commands, mockCommands());
  commands.listInvestigations.mockReturnValue(ok([investigation]));
  commands.previewReport.mockReturnValue(ok(SUMMARY));
  useUiStore.setState({
    language: "es",
    activeInvestigationId: investigation.id,
    selection: null,
    paletteOpen: false,
  });
});

afterEach(cleanup);

describe("informes", () => {
  it("muestra lo que incluirá y lo recalcula al cambiar las opciones", async () => {
    const user = userEvent.setup();
    await renderApp("/reports");
    expect(await screen.findByText("31")).toBeTruthy();
    expect(commands.previewReport).toHaveBeenLastCalledWith(
      investigation.id,
      expect.objectContaining({ includeBreaches: false, includeInferred: true }),
    );
    await user.click(screen.getByLabelText(/Exposición en filtraciones/));
    expect(commands.previewReport).toHaveBeenLastCalledWith(
      investigation.id,
      expect.objectContaining({ includeBreaches: true }),
    );
  });

  it("exporta con clasificación, conclusiones y los textos del idioma elegido", async () => {
    const user = userEvent.setup();
    commands.exportReport.mockReturnValue(ok("C:/informes/acme.pdf"));
    await renderApp("/reports");
    expect(await screen.findByDisplayValue("Informe: ACME")).toBeTruthy();
    await user.selectOptions(screen.getByLabelText("Clasificación (TLP)"), "red");
    await user.selectOptions(screen.getByLabelText("Idioma del informe"), "en");
    await user.type(screen.getByLabelText(/Conclusiones del analista/), "Sin hallazgos críticos.");
    await user.click(screen.getByLabelText("Ocultar parcialmente las direcciones de correo"));
    await user.click(screen.getByRole("button", { name: "Exportar PDF" }));

    expect(await screen.findByText(/Informe guardado en C:\/informes\/acme\.pdf/)).toBeTruthy();
    const [id, request, title] = commands.exportReport.mock.calls[0] ?? [];
    expect(id).toBe(investigation.id);
    expect(title).toBe("Guardar informe");
    expect(request).toMatchObject({
      format: "pdf",
      title: "Informe: ACME",
      author: null,
      classification: "red",
      conclusions: "Sin hallazgos críticos.",
      language: "en",
      redactEmails: true,
    });
    // Textos del informe en inglés, más los nombres de los módulos.
    expect(request?.labels["report.section.summary"]).toBe("Executive summary");
    expect(request?.labels["kind.domain"]).toBeTruthy();
    expect(request?.labels["module.domain"]).toBe("Domain Intelligence");
    expect(request?.labels["shell.nav"]).toBeUndefined();
  });

  it("muestra el error si no se puede generar", async () => {
    const user = userEvent.setup();
    commands.exportReport.mockReturnValue(
      Promise.resolve({
        status: "error",
        error: {
          code: "internal",
          message: "No se pudo generar el informe",
          field: null,
          reason: null,
        },
      }),
    );
    await renderApp("/reports");
    await user.click(await screen.findByRole("button", { name: "Exportar HTML" }));
    expect(await screen.findByRole("alert")).toBeTruthy();
  });
});
