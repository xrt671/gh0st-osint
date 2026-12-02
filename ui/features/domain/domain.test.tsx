import { cleanup, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DomainView, JobEvent } from "../../lib/types";
import { type MockCommands, mockCommands, ok, renderApp, summary } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));

/** El canal de Tauri necesita el runtime nativo; en los tests basta con su `onmessage`. */
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage: (event: JobEvent) => void = () => undefined;
  },
}));

const { useUiStore } = await import("../../app/ui-store");

const investigation = summary({ name: "ACME" });

function viewWithCorroboratedNs(): DomainView {
  const fact = {
    predicate: "dns.ns",
    value: "ns1.example.net",
    objectEntityId: "e-ns",
    firstSeen: "2026-12-01T10:00:00.000Z",
    lastSeen: "2026-12-01T10:00:00.000Z",
    observations: 2,
    sources: ["DNS (DNS sobre HTTPS)", "RDAP (registro del dominio)"],
    qualifiers: '{"ttl":300}',
    current: true,
    status: "corroborated",
    confidence: 0.95,
  };
  return {
    domain: {
      id: "e-domain",
      kind: "domain",
      value: "example.com",
      firstSeen: fact.firstSeen,
      lastSeen: fact.lastSeen,
    },
    registrable: null,
    dns: [fact],
    registration: [],
    subdomains: [],
    runs: [],
  };
}

beforeEach(() => {
  Object.assign(commands, mockCommands());
  commands.listInvestigations.mockReturnValue(ok([investigation]));
  useUiStore.setState({
    language: "es",
    activeInvestigationId: investigation.id,
    selection: null,
    paletteOpen: false,
  });
});

afterEach(cleanup);

describe("Domain Intelligence", () => {
  it("pide abrir una investigación si no hay ninguna activa", async () => {
    useUiStore.setState({ activeInvestigationId: null });
    await renderApp("/domain");
    expect(await screen.findByText(/Abre o crea una investigación/)).toBeTruthy();
  });

  it("deshabilita el DNS con el perfil OPSEC estricto", async () => {
    commands.listInvestigations.mockReturnValue(
      ok([{ ...investigation, opsecProfile: "strict" as const }]),
    );
    await renderApp("/domain");
    const dns = await screen.findByRole("checkbox", { name: /^DNS/ });
    expect(dns.hasAttribute("disabled")).toBe(true);
    expect(screen.getByText(/Bloqueada por el perfil OPSEC Estricto/)).toBeTruthy();
  });

  it("ejecuta la investigación, muestra el progreso y los resultados con su estado", async () => {
    const user = userEvent.setup();
    commands.runDomainLookup.mockImplementation(
      (
        _id: string,
        _domain: string,
        _request: unknown,
        channel: { onmessage: (e: JobEvent) => void },
      ) => {
        const emit = channel.onmessage;
        emit({ type: "started", jobId: "j1", runId: "r1", target: "example.com" });
        emit({ type: "step_started", step: "dns", source: "DNS (DNS sobre HTTPS)" });
        emit({
          type: "step_finished",
          step: "dns",
          source: "DNS (DNS sobre HTTPS)",
          stats: { observations: 9, newEntities: 6, relationships: 6 },
          warnings: [],
          notes: [],
        });
        emit({
          type: "step_failed",
          step: "registration",
          source: "WHOIS (registro del dominio)",
          code: "timeout",
          message: "tiempo de espera agotado",
        });
        emit({ type: "finished", status: "partial" });
        commands.getDomainView.mockReturnValue(ok(viewWithCorroboratedNs()));
        return ok({
          jobId: "j1",
          runId: "r1",
          target: "example.com",
          status: "partial",
          steps: [],
        });
      },
    );

    await renderApp("/domain");
    await user.type(await screen.findByLabelText("Dominio"), "Example.COM");
    await user.click(screen.getByRole("button", { name: "Investigar" }));

    expect(commands.runDomainLookup).toHaveBeenCalledWith(
      investigation.id,
      "Example.COM",
      { dns: true, registration: true, certificateTransparency: true },
      expect.anything(),
    );
    expect(await screen.findByText("Completada con incidencias")).toBeTruthy();
    expect(screen.getByText(/9 observaciones, 6 entidades nuevas/)).toBeTruthy();
    expect(
      screen.getByText(/WHOIS \(registro del dominio\): tiempo de espera agotado/),
    ).toBeTruthy();

    // Resultado: el NS aparece como relación corroborada por dos fuentes.
    expect(await screen.findByText("ns1.example.net")).toBeTruthy();
    expect(screen.getByText("Corroborada")).toBeTruthy();

    // Seleccionar el valor abre su procedencia en el inspector.
    commands.getEntityProvenance.mockReturnValue(
      ok({
        entity: {
          id: "e-ns",
          kind: "domain",
          value: "ns1.example.net",
          firstSeen: "",
          lastSeen: "",
        },
        relationships: [],
        observations: [],
        truncated: false,
      }),
    );
    await user.click(screen.getByText("ns1.example.net"));
    await waitFor(() =>
      expect(commands.getEntityProvenance).toHaveBeenCalledWith(investigation.id, "e-ns"),
    );
  });

  it("muestra junto al campo por qué el dominio no es válido", async () => {
    const user = userEvent.setup();
    commands.runDomainLookup.mockReturnValue(
      Promise.resolve({
        status: "error",
        error: { code: "invalid_input", message: "x", field: "domain", reason: "is_ip_address" },
      }),
    );
    await renderApp("/domain");
    await user.type(await screen.findByLabelText("Dominio"), "192.0.2.1");
    await user.click(screen.getByRole("button", { name: "Investigar" }));
    expect(await screen.findByText(/Es una dirección IP, no un dominio/)).toBeTruthy();
  });
});
