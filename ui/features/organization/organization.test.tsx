import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { FactView, JobEvent, OrganizationView, RelationshipView } from "../../lib/types";
import { type MockCommands, mockCommands, ok, renderApp, summary } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage: (event: JobEvent) => void = () => undefined;
  },
}));

const { useUiStore } = await import("../../app/ui-store");
const { groupAssets } = await import("./OrganizationResults");

const investigation = summary({ name: "ACME" });
const T = "2026-12-01T10:00:00.000Z";
const LEI = "549300EEJH4FEPDBBR25";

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
    sources: ["GLEIF (registro LEI)"],
    qualifiers: JSON.stringify(qualifiers),
    current: true,
    status: null,
    confidence: null,
    ...extra,
  };
}

function relationship(
  kind: string,
  counterpart: string,
  counterpartKind: string,
): RelationshipView {
  return {
    id: `${kind}:${counterpart}`,
    kind,
    direction: "in",
    counterpart,
    counterpartEntityId: counterpart,
    counterpartKind,
    status: "observed",
    confidence: 0.8,
    firstSeen: T,
    lastSeen: T,
    support: 1,
    ruleId: null,
  };
}

function view(): OrganizationView {
  return {
    organization: {
      id: "o1",
      kind: "organization",
      value: "TELEFONICA SA",
      firstSeen: T,
      lastSeen: T,
    },
    facts: [
      fact("org.lei", LEI),
      fact("org.legal_name", "TELEFONICA SA"),
      fact("org.registered_as", "A28015865", { authority: "RA000535" }),
      fact("org.entity_status", "ACTIVE"),
      fact("org.lei_status", "ISSUED"),
      fact("org.legal_address", "GRAN VIA 28, 28013 MADRID, ES"),
      fact("org.wikidata", "Q160229", {}, { sources: ["Wikidata"] }),
      fact(
        "org.website",
        "telefonica.com",
        { url: "https://www.telefonica.com/" },
        { objectEntityId: "d1" },
      ),
      fact("org.listing", "Bolsa de Madrid: TEF"),
      fact("org.social", "x:telefonica", { platform: "x", handle: "telefonica" }),
    ],
    subsidiaries: [
      fact(
        "org.parent",
        "ACENS TECHNOLOGIES SL",
        { lei: "549300MT8R722T08SG41" },
        { objectEntityId: "o2" },
      ),
    ],
    relationships: [
      relationship("subsidiary_of", "ACENS TECHNOLOGIES SL", "organization"),
      relationship("issued_to", "telefonica.com · 1a2b3c4d5e6f", "certificate"),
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

describe("Organization Intelligence", () => {
  it("separa la estructura del grupo de los activos", () => {
    const groups = groupAssets(view().relationships);
    expect([...groups.keys()]).toEqual(["issued_to"]);
  });

  it("busca en GLEIF, investiga un candidato y muestra registro, perfil, filiales y activos", async () => {
    const user = userEvent.setup();
    commands.searchOrganizations.mockReturnValue(
      ok([
        {
          lei: LEI,
          legalName: "TELEFONICA SA",
          otherNames: [],
          country: "ES",
          city: "MADRID",
          legalForm: "5RDO",
          registeredAs: "A28015865",
          entityStatus: "ACTIVE",
          leiStatus: "ISSUED",
        },
      ]),
    );
    commands.runOrganizationLookup.mockImplementation(() => {
      commands.listOrganizations.mockReturnValue(
        ok([{ entityId: "o1", name: "TELEFONICA SA", lei: LEI, lastRunAt: T, relationships: 2 }]),
      );
      commands.getOrganizationView.mockReturnValue(ok(view()));
      return ok({ jobId: "j", runId: "r", target: "telefonica sa", status: "ok", steps: [] });
    });
    await renderApp("/organization");
    await user.type(await screen.findByLabelText("Nombre o LEI"), "Telefonica");
    await user.click(screen.getByRole("button", { name: "Buscar en GLEIF" }));
    expect(commands.searchOrganizations).toHaveBeenCalledWith("Telefonica");
    await user.click(await screen.findByRole("button", { name: "Investigar" }));

    expect(commands.runOrganizationLookup).toHaveBeenCalledWith(
      investigation.id,
      LEI,
      "TELEFONICA SA",
      { gleif: true, wikidata: true },
      expect.anything(),
    );
    expect(await screen.findByText("A28015865")).toBeTruthy();
    expect(screen.getByText("GRAN VIA 28, 28013 MADRID, ES")).toBeTruthy();
    expect(screen.getByRole("button", { name: "telefonica.com" })).toBeTruthy();
    expect(screen.getByText("Bolsa de Madrid: TEF")).toBeTruthy();
    expect(screen.getByText("Filiales (1)")).toBeTruthy();
    expect(screen.getByRole("button", { name: "ACENS TECHNOLOGIES SL" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "telefonica.com · 1a2b3c4d5e6f" })).toBeTruthy();
    expect(screen.getByText("Activa")).toBeTruthy();
  });

  it("rechaza búsquedas demasiado cortas sin llamar al motor", async () => {
    const user = userEvent.setup();
    await renderApp("/organization");
    await user.type(await screen.findByLabelText("Nombre o LEI"), "a");
    expect(screen.getByRole("button", { name: "Buscar en GLEIF" }).hasAttribute("disabled")).toBe(
      true,
    );
    expect(commands.searchOrganizations).not.toHaveBeenCalled();
  });
});
