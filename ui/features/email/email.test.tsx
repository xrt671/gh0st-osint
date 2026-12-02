import { cleanup, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { EmailView, FactView, JobEvent } from "../../lib/types";
import { type MockCommands, mockCommands, ok, renderApp, summary } from "../../test/render";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage: (event: JobEvent) => void = () => undefined;
  },
}));

const { useUiStore } = await import("../../app/ui-store");
const { spfGrade, dmarcGrade } = await import("./EmailResults");

const investigation = summary({ name: "ACME" });
const T = "2026-12-01T10:00:00.000Z";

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
    sources: ["DNS (DNS sobre HTTPS)"],
    qualifiers: JSON.stringify(qualifiers),
    current: true,
    status: null,
    confidence: null,
    ...extra,
  };
}

function anaView(): EmailView {
  return {
    target: { id: "e1", kind: "email", value: "info+web@example.com", firstSeen: T, lastSeen: T },
    domain: { id: "d1", kind: "domain", value: "example.com", firstSeen: T, lastSeen: T },
    address: [fact("email.category", "role"), fact("email.tag", "web")],
    mx: [fact("dns.mx", "mx.example.net", { preference: 10 }, { objectEntityId: "mx1" })],
    mail: [
      fact("mail.spf", "v=spf1 include:_spf.google.com ~all", {
        present: true,
        all: "~all",
        lookups: 1,
      }),
      fact("mail.spf_include", "_spf.google.com", {}, { objectEntityId: "g1" }),
      fact("mail.dmarc", "v=DMARC1; p=none", {
        present: true,
        p: "none",
        rua: ["mailto:d@example.com"],
      }),
      fact("mail.mta_sts", "none", { present: false }),
      fact("mail.dkim", "google", { present: true, keyType: "rsa", bits: 1024 }),
    ],
    breachCheck: fact("breach.count", "1", {}, { sources: ["Have I Been Pwned"] }),
    breaches: [
      {
        entityId: "b1",
        name: "Adobe",
        date: "2013-10-04",
        added: null,
        pwnCount: "152445165",
        verified: true,
        dataClasses: ["Email addresses", "Passwords"],
        domain: "adobe.com",
        domainEntityId: "d2",
        link: fact("breach.exposed_in", "Adobe"),
      },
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

describe("valoración de la configuración de correo", () => {
  it("SPF y DMARC", () => {
    expect(spfGrade([]).key).toBe("email.spf.missing");
    expect(spfGrade([fact("mail.spf", "none", { present: false })]).grade).toBe("bad");
    expect(spfGrade([fact("mail.spf", "v=spf1 -all", { present: true, all: "-all" })]).grade).toBe(
      "good",
    );
    expect(spfGrade([fact("mail.spf", "v=spf1 +all", { present: true, all: "+all" })]).grade).toBe(
      "bad",
    );
    expect(
      dmarcGrade([fact("mail.dmarc", "v=DMARC1; p=reject", { present: true, p: "reject" })]).grade,
    ).toBe("good");
    expect(
      dmarcGrade([fact("mail.dmarc", "v=DMARC1; p=none", { present: true, p: "none" })]).grade,
    ).toBe("weak");
    // El dato más reciente manda: un SPF publicado después de una ausencia.
    const old = fact("mail.spf", "none", { present: false }, { lastSeen: "2026-01-01T00:00:00Z" });
    const now = fact("mail.spf", "v=spf1 -all", { present: true, all: "-all" });
    expect(spfGrade([old, now]).grade).toBe("good");
  });
});

describe("Email Intelligence", () => {
  it("sin clave de HIBP, las filtraciones se desactivan con enlace a Settings", async () => {
    await renderApp("/email");
    const breaches = await screen.findByRole("checkbox", { name: /^Filtraciones \(HIBP\)/ });
    expect(breaches.hasAttribute("disabled")).toBe(true);
    expect(screen.getByText("Requiere una clave de API de Have I Been Pwned.")).toBeTruthy();
  });

  it("investiga una dirección y muestra categoría, postura y filtraciones", async () => {
    const user = userEvent.setup();
    commands.getApiKeys.mockReturnValue(
      ok([{ key: "hibp_api_key", configured: true, error: null }]),
    );
    commands.runEmailLookup.mockImplementation(
      (_id: string, _t: string, _r: unknown, channel: { onmessage: (e: JobEvent) => void }) => {
        channel.onmessage({
          type: "started",
          jobId: "j",
          runId: "r",
          target: "info+web@example.com",
        });
        channel.onmessage({ type: "finished", status: "ok" });
        commands.getEmailView.mockReturnValue(ok(anaView()));
        return ok({
          jobId: "j",
          runId: "r",
          target: "info+web@example.com",
          status: "ok",
          steps: [],
        });
      },
    );
    await renderApp("/email");
    await user.type(
      await screen.findByLabelText("Dirección de correo o dominio"),
      "Info+Web@Example.com",
    );
    await user.click(screen.getByRole("button", { name: "Investigar" }));

    expect(commands.runEmailLookup).toHaveBeenCalledWith(
      investigation.id,
      "Info+Web@Example.com",
      { mailDns: true, dkim: true, breaches: true },
      expect.anything(),
    );
    expect(await screen.findByText("Buzón de función")).toBeTruthy();
    expect(screen.getByText("Subdirección: +web")).toBeTruthy();
    expect(screen.getByText("~all: solo marca a los no autorizados")).toBeTruthy();
    expect(screen.getByText("p=none: solo supervisa")).toBeTruthy();
    expect(screen.getByRole("button", { name: "_spf.google.com" })).toBeTruthy();
    expect(screen.getByText("Clave corta")).toBeTruthy();
    expect(screen.getByText("Aparece en 1 filtraciones")).toBeTruthy();
    expect(screen.getByText(/Email addresses, Passwords/)).toBeTruthy();
  });

  it("comprueba una contraseña sin dejarla en el campo", async () => {
    const user = userEvent.setup();
    commands.checkPwnedPassword.mockReturnValue(ok({ count: 52373976 }));
    await renderApp("/email");
    // Espera a la investigación activa: antes se muestra la versión sin investigación.
    await screen.findByLabelText("Dirección de correo o dominio");
    const field = screen.getByLabelText("Contraseña");
    await user.type(field, "password");
    await user.click(screen.getByRole("button", { name: "Comprobar" }));
    expect((field as HTMLInputElement).value).toBe("");
    expect(await screen.findByText(/Aparece 52.373.976 veces/)).toBeTruthy();
    expect(commands.checkPwnedPassword).toHaveBeenCalledWith("password");
  });
});

describe("Settings · claves de API", () => {
  it("guarda una clave sin volver a mostrarla", async () => {
    const user = userEvent.setup();
    commands.setApiKey.mockReturnValue(
      ok([{ key: "hibp_api_key", configured: true, error: null }]),
    );
    await renderApp("/settings");
    const section = (await screen.findByText("Claves de API")).closest("section") as HTMLElement;
    expect(within(section).getByText("No configurada")).toBeTruthy();
    const input = within(section).getByLabelText("Have I Been Pwned");
    await user.type(input, "abc123");
    await user.click(within(section).getByRole("button", { name: "Guardar" }));
    expect(commands.setApiKey).toHaveBeenCalledWith("hibp_api_key", "abc123");
    expect(await within(section).findByText("Configurada")).toBeTruthy();
    expect((input as HTMLInputElement).value).toBe("");
  });
});
