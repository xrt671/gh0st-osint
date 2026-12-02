import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { FactView, MetadataView } from "../../lib/types";
import { type MockCommands, mockCommands, ok, renderApp, summary } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage: (event: unknown) => void = () => undefined;
  },
}));

const { useUiStore } = await import("../../app/ui-store");
const { byRole } = await import("./MetadataResults");

const investigation = summary({ name: "ACME" });
const T = "2026-12-01T10:00:00.000Z";
const SHA = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

function fact(
  predicate: string,
  value: string,
  qualifiers: object = {},
  extra: Partial<FactView> = {},
): FactView {
  return {
    predicate,
    value,
    objectEntityId: null,
    firstSeen: T,
    lastSeen: T,
    observations: 1,
    sources: ["Metadatos del archivo (local)"],
    qualifiers: JSON.stringify(qualifiers),
    current: true,
    status: null,
    confidence: null,
    ...extra,
  };
}

function view(): MetadataView {
  return {
    document: {
      id: "doc1",
      kind: "document",
      value: "informe.docx · ba7816bf8f01",
      firstSeen: T,
      lastSeen: T,
    },
    file: [
      fact("file.name", "informe.docx"),
      fact("file.size", "20480"),
      fact("file.format", "docx"),
      fact("file.sha256", SHA),
      fact("file.md5", "900150983cd24fb0d6963f7d28e17f72"),
    ],
    metadata: [
      fact("metadata.author", "Ana García", { key: "core.creator" }),
      fact("metadata.created", "2024-01-02T03:04:05Z", {
        key: "core.created",
        normalized: "2024-01-02T03:04:05Z",
      }),
      fact(
        "metadata.organization",
        "ACME S.A.",
        { key: "app.Company" },
        { objectEntityId: "org1" },
      ),
      fact("metadata.field", "7", { key: "core.revision", segment: "docProps/core.xml" }),
      fact("metadata.finding.username", "jdoe", { kind: "username", key: "rels.attachedTemplate" }),
      fact("metadata.gps", "40.416800, -3.703800", {
        latitude: 40.4168,
        longitude: -3.7038,
        altitude: 650.4,
      }),
      fact("metadata.mentions_domain", "intranet.example.com", {}, { objectEntityId: "d1" }),
    ],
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

describe("Metadata Analysis", () => {
  it("agrupa los hechos por papel e ignora los que no lo son", () => {
    const groups = byRole(view().metadata);
    expect([...groups.keys()]).toEqual(["author", "created", "organization"]);
  });

  it("elige archivos con el diálogo del sistema y muestra resumen, hallazgos y hashes", async () => {
    const user = userEvent.setup();
    commands.analyzeMetadataFiles.mockImplementation(() => {
      commands.getMetadataView.mockReturnValue(ok(view()));
      return ok([
        { name: "informe.docx", sha256: SHA, status: "ok" as const, error: null },
        { name: "roto.pdf", sha256: null, status: null, error: "unreadable" },
      ]);
    });
    await renderApp("/metadata");
    await user.click(await screen.findByRole("button", { name: "Elegir archivos…" }));

    expect(commands.analyzeMetadataFiles).toHaveBeenCalledWith(
      investigation.id,
      "Archivos para analizar",
      expect.anything(),
    );
    expect(await screen.findByText("1 analizados · 1 con error")).toBeTruthy();
    expect(screen.getByText("No se pudo leer el archivo")).toBeTruthy();
    // En el resumen y en la tabla de todos los campos.
    expect((await screen.findAllByText("Ana García")).length).toBe(2);
    expect(screen.getByRole("button", { name: "ACME S.A." })).toBeTruthy();
    expect(screen.getByText("Usuario del sistema")).toBeTruthy();
    expect(screen.getByText("jdoe")).toBeTruthy();
    expect(screen.getByText("40.416800, -3.703800")).toBeTruthy();
    expect(screen.getByText("650 m de altitud")).toBeTruthy();
    expect(screen.getByText(SHA)).toBeTruthy();
    expect(screen.getByRole("button", { name: "intranet.example.com" })).toBeTruthy();
  });

  it("sin investigación activa pide abrir una", async () => {
    useUiStore.setState({ activeInvestigationId: null });
    commands.listInvestigations.mockReturnValue(ok([]));
    await renderApp("/metadata");
    expect(
      await screen.findByText(/Abre o crea una investigación para analizar archivos/),
    ).toBeTruthy();
  });
});
