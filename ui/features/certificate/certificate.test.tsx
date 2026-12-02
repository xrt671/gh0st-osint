import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CertificateSummary, CertificateView, JobEvent } from "../../lib/types";
import { type MockCommands, mockCommands, ok, renderApp, summary } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage: (event: JobEvent) => void = () => undefined;
  },
}));

const { useUiStore } = await import("../../app/ui-store");
const { certStatus } = await import("./CertificateResults");

const investigation = summary({ name: "ACME" });
const T = "2026-12-01T10:00:00.000Z";
const DAY = 86_400_000;

function cert(extra: Partial<CertificateSummary> = {}): CertificateSummary {
  return {
    entityId: "c1",
    sha256: "a".repeat(64),
    label: "example.com · aaaaaaaaaaaa",
    subject: "CN=example.com",
    issuer: "C=GB, O=Sectigo Limited, CN=Sectigo OV R36",
    issuerOrg: "Sectigo Limited",
    issuerOrgId: "org-ca",
    subjectOrg: "Internet Corporation For Assigned Names and Numbers",
    subjectOrgId: "org-icann",
    serial: "531e16",
    notBefore: new Date(Date.now() - 100 * DAY).toISOString(),
    notAfter: new Date(Date.now() + 200 * DAY).toISOString(),
    publicKey: "RSA 2048",
    signatureAlgorithm: "sha256WithRSAEncryption",
    validation: "ov",
    kind: "leaf",
    sha1: "b".repeat(40),
    revoked: false,
    names: ["example.com", "example.org", "www.example.com"],
    coversTarget: true,
    served: false,
    inCt: true,
    sources: ["CertSpotter (Certificate Transparency)"],
    firstSeen: T,
    lastSeen: T,
    ...extra,
  };
}

function fact(predicate: string, value: string, qualifiers = "{}") {
  return {
    predicate,
    value,
    objectEntityId: null,
    firstSeen: T,
    lastSeen: T,
    observations: 1,
    sources: ["Handshake TLS (contacto directo)"],
    qualifiers,
    current: true,
    status: null,
    confidence: null,
  };
}

function exampleView(): CertificateView {
  const served = cert({
    entityId: "c2",
    label: "example.com · bbbbbbbbbbbb",
    served: true,
    inCt: false,
    sha256: "b".repeat(64),
  });
  return {
    domain: { id: "d1", kind: "domain", value: "example.com", firstSeen: T, lastSeen: T },
    certificates: [
      cert(),
      served,
      cert({
        entityId: "c3",
        sha256: "c".repeat(64),
        label: "api.example.com · cccccccccccc",
        coversTarget: false,
        notAfter: new Date(Date.now() + 10 * DAY).toISOString(),
        names: ["api.example.com"],
      }),
    ],
    truncated: false,
    relatedDomains: [{ entityId: "d2", value: "example.org", certificates: 1 }],
    tls: {
      facts: [
        fact(
          "tls.verification",
          "name_mismatch",
          '{"ip":"192.0.2.10","port":443,"trustStore":"Mozilla CA (webpki-root-certs)"}',
        ),
        fact("tls.protocol", "TLSv1.3"),
      ],
      chain: [served],
    },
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

describe("certStatus", () => {
  it("prioriza revocado y caducado y avisa de la caducidad próxima", () => {
    const now = Date.parse("2026-12-01T00:00:00Z");
    expect(certStatus(cert({ revoked: true }), now)?.kind).toBe("revoked");
    expect(certStatus(cert({ notAfter: "2026-11-30T00:00:00Z" }), now)?.kind).toBe("expired");
    expect(certStatus(cert({ notAfter: "2026-12-11T00:00:00Z" }), now)).toEqual({
      kind: "expiring",
      days: 10,
    });
    expect(
      certStatus(cert({ notBefore: "2027-01-01T00:00:00Z", notAfter: "2028-01-01T00:00:00Z" }), now)
        ?.kind,
    ).toBe("notYetValid");
    expect(certStatus(cert({ notAfter: null }), now)).toBeNull();
  });
});

describe("Certificate Intelligence", () => {
  it("bloquea el handshake TLS con el perfil estándar", async () => {
    await renderApp("/certificate");
    const tls = await screen.findByRole("checkbox", { name: /^Handshake TLS/ });
    expect(tls.hasAttribute("disabled")).toBe(true);
    expect(
      screen.getByRole("checkbox", { name: /^Certificate Transparency/ }).hasAttribute("disabled"),
    ).toBe(false);
  });

  it("analiza un dominio y muestra inventario, servidor y dominios relacionados", async () => {
    const user = userEvent.setup();
    commands.listInvestigations.mockReturnValue(
      ok([{ ...investigation, opsecProfile: "active" as const }]),
    );
    commands.runCertificateLookup.mockImplementation(
      (_id: string, _d: string, _r: unknown, channel: { onmessage: (e: JobEvent) => void }) => {
        channel.onmessage({ type: "started", jobId: "j1", runId: "r1", target: "example.com" });
        channel.onmessage({ type: "finished", status: "ok" });
        commands.getCertificateView.mockReturnValue(ok(exampleView()));
        return ok({ jobId: "j1", runId: "r1", target: "example.com", status: "ok", steps: [] });
      },
    );
    await renderApp("/certificate");
    await user.type(await screen.findByLabelText("Dominio"), "Example.com");
    await user.click(screen.getByRole("checkbox", { name: /Incluir los certificados/ }));
    await user.click(screen.getByRole("button", { name: "Investigar" }));

    expect(commands.runCertificateLookup).toHaveBeenCalledWith(
      investigation.id,
      "Example.com",
      { certificateTransparency: true, includeSubdomains: true, tls: true, port: 443 },
      expect.anything(),
    );
    expect(await screen.findByText(/el certificado no cubre este nombre/)).toBeTruthy();
    expect(screen.getByText("192.0.2.10, puerto 443")).toBeTruthy();
    expect(screen.getByText(/No visto en CT\./)).toBeTruthy();
    expect(screen.getByText("Presentado por el servidor")).toBeTruthy();
    expect(screen.getAllByText("OV · organización").length).toBe(2);
    expect(screen.getAllByText("Sectigo Limited").length).toBeGreaterThan(0);
    // El certificado que solo cubre un subdominio se oculta hasta quitar el filtro.
    expect(screen.queryByText("api.example.com · cccccccccccc")).toBeNull();
    await user.click(screen.getByRole("checkbox", { name: /Solo los que cubren example.com/ }));
    expect(screen.getByText("api.example.com · cccccccccccc")).toBeTruthy();
    expect(screen.getByText(/^Caduca en (9|10) días$/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "example.org" })).toBeTruthy();
  });

  it("muestra el error del puerto", async () => {
    const user = userEvent.setup();
    commands.listInvestigations.mockReturnValue(
      ok([{ ...investigation, opsecProfile: "active" as const }]),
    );
    await renderApp("/certificate");
    const port = await screen.findByLabelText("Puerto");
    await user.clear(port);
    await user.type(await screen.findByLabelText("Dominio"), "example.com");
    expect(screen.getByRole("button", { name: "Investigar" }).hasAttribute("disabled")).toBe(true);
  });
});
