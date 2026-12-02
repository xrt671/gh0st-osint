import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  CustomAuth,
  CustomSource,
  FactView,
  JobEvent,
  RelationshipView,
  ThreatView,
} from "../../lib/types";
import { type MockCommands, mockCommands, ok, renderApp, summary } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage: (event: JobEvent) => void = () => undefined;
  },
}));

const { useUiStore } = await import("../../app/ui-store");
const { defang, latestBySource, worstVerdict } = await import("./verdict");

const investigation = summary({ name: "ACME" });
const T1 = "2026-11-01T10:00:00.000Z";
const T2 = "2026-12-01T10:00:00.000Z";

function fact(
  predicate: string,
  value: string,
  sources: string[],
  qualifiers: object = {},
  lastSeen = T2,
): FactView {
  return {
    predicate,
    value,
    objectEntityId: null,
    firstSeen: T1,
    lastSeen,
    observations: 1,
    sources,
    qualifiers: JSON.stringify(qualifiers),
    current: true,
    status: null,
    confidence: null,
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
    direction: "out",
    counterpart,
    counterpartEntityId: counterpart,
    counterpartKind,
    status: "observed",
    confidence: 0.7,
    firstSeen: T2,
    lastSeen: T2,
    support: 1,
    ruleId: null,
  };
}

function customSource(id: number, name: string, auth: CustomAuth): CustomSource {
  return {
    id,
    name,
    urlTemplate: "https://api.example.com/{indicator}",
    kinds: ["ip", "domain"],
    auth,
    reliability: "F",
    fields: [],
  };
}

function view(): ThreatView {
  return {
    indicator: { id: "e1", kind: "ip", value: "198.51.100.7", firstSeen: T2, lastSeen: T2 },
    canonical: "198.51.100.7",
    facts: [
      fact("threat.verdict", "malicious", ["abuse.ch"], { reason: "ThreatFox: 1 indicadores" }),
      fact("threat.verdict", "no_reports", ["GreyNoise Community"], {
        reason: "GreyNoise no la ha visto escaneando",
      }),
      fact("threat.abuseipdb.score", "87", ["AbuseIPDB"], { reports: 120, distinctUsers: 30 }),
      fact("threat.urlhaus.urls", "1", ["abuse.ch"], { online: 1 }),
      fact("threat.urlhaus.url", "http://198.51.100.7/a.exe", ["abuse.ch"], {
        status: "online",
        threat: "malware_download",
      }),
      fact("threat.threatfox.ioc", "Botnet C&C", ["abuse.ch"], {
        ioc: "198.51.100.7:443",
        malware: "Cobalt Strike",
        confidence: 100,
      }),
      fact("threat.shodan.port", "443", ["Shodan InternetDB"]),
      fact("threat.shodan.vuln", "CVE-2023-38408", ["Shodan InternetDB"]),
      fact("threat.tor.exit_node", "false", ["Tor Project (nodos de salida)"]),
      fact("threat.custom.1.response", "found", ["Mi API"], { source: "Mi API" }),
      fact("threat.custom.1", "riesgo: alto", ["Mi API"], {
        source: "Mi API",
        field: "riesgo",
        value: "alto",
      }),
    ],
    relationships: [relationship("associated_with", "Cobalt Strike", "malware")],
    runs: [
      {
        id: "r1",
        module: "threat",
        status: "ok",
        startedAt: T2,
        finishedAt: T2,
        opsecProfile: "strict",
        summary: null,
        observations: 9,
      },
    ],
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

describe("veredictos", () => {
  it("toma el veredicto más reciente de cada fuente y el más grave en conjunto", () => {
    const facts = [
      fact("threat.verdict", "malicious", ["VirusTotal"], {}, T1),
      fact("threat.verdict", "no_reports", ["VirusTotal", "OTX"], {}, T2),
      fact("threat.verdict", "low", ["AbuseIPDB"], { reason: "3/100" }, T1),
    ];
    const latest = latestBySource(facts);
    expect(latest.map((v) => [v.source, v.verdict])).toEqual([
      ["AbuseIPDB", "low"],
      ["OTX", "no_reports"],
      ["VirusTotal", "no_reports"],
    ]);
    // Motivo solo si el hecho es de una única fuente.
    expect(latest[0]?.reason).toBe("3/100");
    expect(latest[1]?.reason).toBeNull();
    expect(worstVerdict(latest.map((v) => v.verdict))).toBe("low");
    expect(worstVerdict([])).toBeNull();
  });

  it("desactiva las URLs", () => {
    expect(defang("https://evil.example/x.exe")).toBe("hxxps://evil[.]example/x[.]exe");
  });
});

describe("Threat Intelligence", () => {
  it("consulta solo las fuentes disponibles y muestra la valoración por fuente", async () => {
    const user = userEvent.setup();
    commands.getApiKeys.mockReturnValue(
      ok([
        { key: "hibp_api_key", configured: false, error: null },
        { key: "virustotal_api_key", configured: false, error: null },
        { key: "abuseipdb_api_key", configured: true, error: null },
        { key: "abusech_auth_key", configured: true, error: null },
      ]),
    );
    commands.listCustomSources.mockReturnValue(
      ok([
        { source: customSource(1, "Mi API", { kind: "none" }), keyConfigured: false },
        { source: customSource(2, "Con clave", { kind: "bearer" }), keyConfigured: false },
      ]),
    );
    commands.runThreatLookup.mockImplementation(() => {
      commands.listThreatTargets.mockReturnValue(
        ok([
          {
            entityId: "e1",
            kind: "ip",
            value: "198.51.100.7",
            canonical: "198.51.100.7",
            lastRunAt: T2,
            verdicts: ["malicious", "no_reports"],
          },
        ]),
      );
      commands.getThreatView.mockReturnValue(ok(view()));
      return ok({ jobId: "j", runId: "r", target: "198.51.100.7", status: "ok", steps: [] });
    });
    await renderApp("/threat");

    // VirusTotal sin clave: desactivado y con enlace a Settings.
    const vt = await screen.findByRole("checkbox", { name: /VirusTotal/ });
    expect(vt.hasAttribute("disabled")).toBe(true);
    // Fuente personalizada sin clave configurada: desactivada; la que no la necesita, activa.
    const keyed = await screen.findByRole("checkbox", { name: /Con clave/ });
    expect(keyed.hasAttribute("disabled")).toBe(true);
    expect((screen.getByRole("checkbox", { name: /Mi API/ }) as HTMLInputElement).checked).toBe(
      true,
    );
    await user.type(screen.getByLabelText("Indicador"), "198.51.100.7");
    await user.click(screen.getByRole("button", { name: "Consultar reputación" }));

    expect(commands.runThreatLookup).toHaveBeenCalledWith(
      investigation.id,
      "198.51.100.7",
      {
        virustotal: false,
        abusech: true,
        abuseipdb: true,
        otx: true,
        greynoise: true,
        internetdb: true,
        tor: true,
        custom: [1],
      },
      expect.anything(),
    );
    const assessment = (await screen.findByText("Valoración por fuente")).closest("section");
    expect(assessment).toBeTruthy();
    const scope = within(assessment as HTMLElement);
    expect(scope.getAllByText("Malicioso").length).toBeGreaterThan(0);
    expect(scope.getByText("abuse.ch")).toBeTruthy();
    expect(scope.getByText(/ThreatFox: 1 indicadores/)).toBeTruthy();
    // URL desactivada, nunca como enlace.
    expect(screen.getByText("hxxp://198[.]51[.]100[.]7/a[.]exe")).toBeTruthy();
    expect(screen.queryByRole("link", { name: /a\.exe/ })).toBeNull();
    expect(screen.getByRole("button", { name: "Cobalt Strike" })).toBeTruthy();
    expect(screen.getByText("87/100")).toBeTruthy();
    expect(screen.getByText("CVE-2023-38408")).toBeTruthy();
    expect(screen.getByText("No es un nodo de salida de Tor.")).toBeTruthy();
    // Campos de la fuente personalizada, en su propia sección.
    const customSection = screen.getByRole("heading", { name: "Mi API" }).closest("section");
    const custom = within(customSection as HTMLElement);
    expect(custom.getByText("La fuente devolvió datos")).toBeTruthy();
    expect(custom.getByText("riesgo")).toBeTruthy();
    expect(custom.getByText("alto")).toBeTruthy();
  });

  it("muestra el error de un indicador no válido en el campo", async () => {
    const user = userEvent.setup();
    commands.runThreatLookup.mockReturnValue(
      Promise.resolve({
        status: "error",
        error: {
          code: "invalid_input",
          message: "hash no válido",
          field: "indicator",
          reason: "invalid_hash",
        },
      }),
    );
    await renderApp("/threat");
    await user.type(await screen.findByLabelText("Indicador"), "md5:zz");
    await user.click(screen.getByRole("button", { name: "Consultar reputación" }));
    expect(await screen.findByText(/Hash no válido/)).toBeTruthy();
  });
});
