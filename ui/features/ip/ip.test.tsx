import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { IpCandidate, IpView, JobEvent } from "../../lib/types";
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
const T = "2026-12-01T10:00:00.000Z";

function fact(
  predicate: string,
  value: string,
  extra: Partial<IpView["geolocation"][number]> = {},
) {
  return {
    predicate,
    value,
    objectEntityId: null,
    firstSeen: T,
    lastSeen: T,
    observations: 1,
    sources: ["RDAP (registro de la IP)"],
    qualifiers: "{}",
    current: true,
    status: null,
    confidence: null,
    ...extra,
  };
}

function googleView(): IpView {
  return {
    ip: { id: "e-ip", kind: "ip", value: "8.8.8.8", firstSeen: T, lastSeen: T },
    scope: "public",
    netblocks: [
      {
        link: fact("rir.netblock", "8.8.8.0/24", {
          objectEntityId: "e-block",
          status: "corroborated",
          confidence: 0.95,
          sources: ["RDAP (registro de la IP)", "Team Cymru IP-to-ASN"],
        }),
        details: [fact("rir.name", "GOGL"), fact("rir.country", "US")],
      },
    ],
    asns: [
      {
        link: fact("bgp.origin", "AS15169", {
          objectEntityId: "e-as",
          status: "observed",
          confidence: 0.72,
        }),
        details: [fact("asn.holder", "Google LLC", { objectEntityId: "e-org" })],
      },
    ],
    reverseDns: [
      fact("dns.ptr", "dns.google", {
        objectEntityId: "e-ptr",
        qualifiers: '{"forwardConfirmed":true}',
        status: "observed",
        confidence: 0.85,
      }),
    ],
    geolocation: [fact("geo.city", "Mountain View", { sources: ["DB-IP Lite (local)"] })],
    domains: [fact("dns.a", "dns.google", { objectEntityId: "e-ptr", sources: ["DNS"] })],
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

describe("IP Intelligence", () => {
  it("avisa de que falta la base de geolocalización y bloquea el DNS inverso en perfil estricto", async () => {
    commands.listInvestigations.mockReturnValue(
      ok([{ ...investigation, opsecProfile: "strict" as const }]),
    );
    await renderApp("/ip");
    expect(await screen.findByText("No hay base de geolocalización instalada.")).toBeTruthy();
    const reverse = screen.getByRole("checkbox", { name: /^DNS inverso/ });
    expect(reverse.hasAttribute("disabled")).toBe(true);
    expect(
      screen.getByRole("checkbox", { name: /^Geolocalización/ }).hasAttribute("disabled"),
    ).toBe(false);
  });

  it("investiga una IP y muestra red, AS, PTR confirmado y dominios relacionados", async () => {
    const user = userEvent.setup();
    commands.runIpLookup.mockImplementation(
      (_id: string, _ip: string, _req: unknown, channel: { onmessage: (e: JobEvent) => void }) => {
        channel.onmessage({ type: "started", jobId: "j1", runId: "r1", target: "8.8.8.8" });
        channel.onmessage({
          type: "step_skipped",
          step: "geolocation",
          reason: { kind: "geo_database_missing" },
        });
        channel.onmessage({ type: "finished", status: "partial" });
        commands.getIpView.mockReturnValue(ok(googleView()));
        return ok({ jobId: "j1", runId: "r1", target: "8.8.8.8", status: "partial", steps: [] });
      },
    );
    await renderApp("/ip");
    await user.type(await screen.findByLabelText("Dirección IP"), " 8.8.8.8 ");
    await user.click(screen.getByRole("button", { name: "Investigar" }));

    expect(commands.runIpLookup).toHaveBeenCalledWith(
      investigation.id,
      "8.8.8.8",
      { registration: true, asn: true, reverseDns: true, geolocation: true },
      expect.anything(),
    );
    expect(
      await screen.findByText("Sin base de geolocalización: instálala en Settings"),
    ).toBeTruthy();
    expect(await screen.findByText("8.8.8.0/24")).toBeTruthy();
    expect(screen.getByText("Corroborada")).toBeTruthy();
    expect(screen.getByText("AS15169")).toBeTruthy();
    expect(screen.getByText("Confirmado (FCrDNS)")).toBeTruthy();
    expect(screen.getAllByText("dns.google").length).toBe(2);
    expect(screen.getByText(/Estados Unidos \(US\)/)).toBeTruthy();
  });

  it("lista las IPs de los dominios e investiga solo las públicas", async () => {
    const user = userEvent.setup();
    const candidates: IpCandidate[] = [
      {
        entityId: "a",
        value: "8.8.8.8",
        scope: "public",
        domains: ["dns.google"],
        domainCount: 1,
        runs: 0,
        lastRunAt: null,
      },
      {
        entityId: "b",
        value: "10.0.0.1",
        scope: "private",
        domains: ["intranet.example.com"],
        domainCount: 1,
        runs: 0,
        lastRunAt: null,
      },
    ];
    commands.listIpCandidates.mockReturnValue(ok(candidates));
    commands.runIpLookup.mockImplementation(() =>
      ok({ jobId: "j", runId: "r", target: "8.8.8.8", status: "ok", steps: [] }),
    );
    await renderApp("/ip");
    expect(await screen.findByText(/Privada · No se investiga/)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Investigar pendientes (1)" }));
    expect(commands.runIpLookup).toHaveBeenCalledTimes(1);
    expect(commands.runIpLookup.mock.calls[0]?.[1]).toBe("8.8.8.8");
  });

  it("explica por qué no se investiga una dirección privada", async () => {
    const user = userEvent.setup();
    commands.runIpLookup.mockReturnValue(
      Promise.resolve({
        status: "error",
        error: { code: "invalid_input", message: "x", field: "ip", reason: "non_public_ip" },
      }),
    );
    await renderApp("/ip");
    await user.type(await screen.findByLabelText("Dirección IP"), "192.168.1.1");
    await user.click(screen.getByRole("button", { name: "Investigar" }));
    expect(await screen.findByText(/No es una dirección pública/)).toBeTruthy();
  });
});
