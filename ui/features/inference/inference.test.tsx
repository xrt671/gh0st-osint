import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  ActivityEntry,
  EntityProvenance,
  InferenceOverview,
  JobEvent,
  RelationshipExplanation,
} from "../../lib/types";
import { detail, type MockCommands, mockCommands, ok, renderApp, summary } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage: (event: JobEvent) => void = () => undefined;
  },
}));

const { useUiStore } = await import("../../app/ui-store");

const investigation = summary({ name: "Grupo" });
const T = "2026-12-01T10:00:00.000Z";

function entity(id: string, kind: string, value: string) {
  return { id, kind, value, firstSeen: T, lastSeen: T };
}

const DOMAIN = entity("d1", "domain", "movistar.es");
const CHILD = entity("o1", "organization", "TELEFONICA DE ESPANA SAU");
const PARENT = entity("o2", "organization", "TELEFONICA SA");

function overview(): InferenceOverview {
  return {
    rules: [
      { id: "domain.certificate_subject", produces: "controlled_by", weight: 0.75, count: 1 },
      { id: "domain.group_asset", produces: "group_asset_of", weight: 0.85, count: 1 },
      { id: "org.similar_name", produces: "same_as", weight: 0.6, count: 0 },
    ],
    items: [
      {
        id: "r-control",
        kind: "controlled_by",
        status: "inferred",
        confidence: 0.6,
        ruleId: "domain.certificate_subject",
        derivations: 2,
        from: DOMAIN,
        to: CHILD,
      },
      {
        id: "r-group",
        kind: "group_asset_of",
        status: "analyst_verified",
        confidence: 0.51,
        ruleId: "domain.group_asset",
        derivations: 1,
        from: DOMAIN,
        to: PARENT,
      },
    ],
    truncated: false,
  };
}

function explanation(): RelationshipExplanation {
  return {
    id: "r-group",
    kind: "group_asset_of",
    status: "inferred",
    confidence: 0.51,
    ruleId: "domain.group_asset",
    from: DOMAIN,
    to: PARENT,
    firstSeen: T,
    lastSeen: T,
    observations: [],
    derivations: [
      {
        ruleId: "domain.group_asset",
        weight: 0.85,
        confidence: 0.51,
        computedAt: T,
        premises: [
          {
            relationshipId: "r-control",
            observationId: null,
            subject: "movistar.es",
            subjectId: "d1",
            predicate: "controlled_by",
            object: "TELEFONICA DE ESPANA SAU",
            objectId: "o1",
            status: "inferred",
            confidence: 0.6,
            source: null,
          },
          {
            relationshipId: "r-parent",
            observationId: null,
            subject: "TELEFONICA DE ESPANA SAU",
            subjectId: "o1",
            predicate: "subsidiary_of",
            object: "TELEFONICA SA",
            objectId: "o2",
            status: "observed",
            confidence: 0.81,
            source: null,
          },
        ],
      },
    ],
  };
}

beforeEach(() => {
  Object.assign(commands, mockCommands());
  commands.listInvestigations.mockReturnValue(ok([investigation]));
  commands.getInvestigation.mockReturnValue(ok(detail(investigation)));
  commands.getInferenceOverview.mockReturnValue(ok(overview()));
  commands.explainRelationship.mockReturnValue(ok(explanation()));
  useUiStore.setState({
    language: "es",
    activeInvestigationId: investigation.id,
    selection: null,
    paletteOpen: false,
  });
});

afterEach(cleanup);

describe("pestaña de inferencias", () => {
  it("lista reglas e inferencias y explica cada una con sus premisas", async () => {
    const user = userEvent.setup();
    await renderApp(`/investigations/${investigation.id}`);
    await user.click(await screen.findByRole("tab", { name: /Inferencias/ }));

    expect(await screen.findByText("Certificado a su nombre")).toBeTruthy();
    expect(screen.getByText("Relaciones inferidas (2)")).toBeTruthy();
    expect(screen.getByText(/2 derivaciones · Pendiente de revisión/)).toBeTruthy();

    // Filtrar por regla.
    await user.selectOptions(screen.getByLabelText("Filtrar por regla"), "domain.group_asset");
    expect(screen.getByText("Relaciones inferidas (1)")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: "¿Por qué?" }));
    expect(await screen.findByText("Cómo se ha deducido")).toBeTruthy();
    expect(commands.explainRelationship).toHaveBeenCalledWith(investigation.id, "r-group");
    expect(screen.getByText("filial de")).toBeTruthy();
    expect(
      screen.getByText("0.85 (peso de la regla) × 60% (premisa más débil) = 51%"),
    ).toBeTruthy();
  });

  it("registra la decisión del analista con su motivo", async () => {
    const user = userEvent.setup();
    await renderApp(`/investigations/${investigation.id}`);
    await user.click(await screen.findByRole("tab", { name: /Inferencias/ }));
    const rows = await screen.findAllByRole("button", { name: "¿Por qué?" });
    await user.click(rows[1] as HTMLElement);
    await screen.findByText("Cómo se ha deducido");

    await user.type(
      screen.getByLabelText("Motivo (opcional, queda en el historial)"),
      "Vendida en 2025",
    );
    await user.click(screen.getByRole("button", { name: "Refutar" }));
    expect(commands.setRelationshipStatus).toHaveBeenCalledWith(
      investigation.id,
      "r-group",
      "refuted",
      "Vendida en 2025",
    );
    // «Volver al cálculo automático» solo aparece con una decisión del analista.
    expect(screen.queryByRole("button", { name: "Volver al cálculo automático" })).toBeNull();
  });

  it("recalcula a petición y muestra el resultado", async () => {
    const user = userEvent.setup();
    commands.runInference.mockReturnValue(ok({ added: 3, removed: 1, total: 7 }));
    await renderApp(`/investigations/${investigation.id}`);
    await user.click(await screen.findByRole("tab", { name: /Inferencias/ }));
    await user.click(await screen.findByRole("button", { name: "Recalcular" }));
    expect(await screen.findByText("3 nuevas, 1 retiradas, 7 en total.")).toBeTruthy();
  });

  it("explica que no hay inferencias", async () => {
    const user = userEvent.setup();
    commands.getInferenceOverview.mockReturnValue(
      ok({ rules: overview().rules, items: [], truncated: false }),
    );
    await renderApp(`/investigations/${investigation.id}`);
    await user.click(await screen.findByRole("tab", { name: /Inferencias/ }));
    expect(await screen.findByText(/Aún no hay inferencias/)).toBeTruthy();
  });
});

describe("historial", () => {
  it("resume decisiones y recálculos de forma legible", async () => {
    const user = userEvent.setup();
    const entry = (seq: number, actor: string, action: string, details: object) => ({
      seq,
      ts: T,
      actor,
      action,
      targetKind: null,
      targetId: null,
      details: JSON.stringify(details),
      hash: `${seq}`.repeat(64).slice(0, 64),
    });
    commands.listActivity.mockReturnValue(
      ok<ActivityEntry[]>([
        entry(2, "analyst", "relationship.status_changed", {
          kind: "controlled_by",
          object: "Cloudflare, Inc.",
          reason: "Confirmado en su web",
          status: { from: "inferred", to: "analyst_verified" },
          subject: "cloudflare.com",
        }),
        entry(1, "system", "inference.updated", { added: 3, removed: 1, total: 8 }),
      ]),
    );
    await renderApp(`/investigations/${investigation.id}`);
    await user.click(await screen.findByRole("tab", { name: /Actividad/ }));
    expect(
      await screen.findByText(
        "cloudflare.com controlado por Cloudflare, Inc. · Inferida → Verificada · Confirmado en su web",
      ),
    ).toBeTruthy();
    expect(screen.getByText("+3 · −1 · 8 en total")).toBeTruthy();
  });
});

describe("inspector", () => {
  it("indica la regla de una relación inferida y la explica", async () => {
    const user = userEvent.setup();
    const provenance: EntityProvenance = {
      entity: DOMAIN,
      relationships: [
        {
          id: "r-group",
          kind: "group_asset_of",
          direction: "out",
          counterpart: "TELEFONICA SA",
          counterpartEntityId: "o2",
          counterpartKind: "organization",
          status: "inferred",
          confidence: 0.51,
          firstSeen: T,
          lastSeen: T,
          support: 2,
          ruleId: "domain.group_asset",
        },
      ],
      observations: [],
      truncated: false,
    };
    commands.getEntityProvenance.mockReturnValue(ok(provenance));
    useUiStore.setState({ selection: { investigationId: investigation.id, entityId: "d1" } });
    await renderApp("/");

    const inspector = within(await screen.findByRole("complementary", { name: "Inspector" }));
    expect(
      await inspector.findByText("Regla: Activo del grupo · 2 premisas la sostienen"),
    ).toBeTruthy();
    await user.click(inspector.getByRole("button", { name: "¿Por qué?" }));
    expect(await inspector.findByText("Cómo se ha deducido")).toBeTruthy();
    expect(inspector.getByRole("button", { name: "Verificar" })).toBeTruthy();
  });
});
