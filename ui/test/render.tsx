import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import { vi } from "vitest";
import type { AppInfo_Serialize as AppInfo } from "../bindings";
import type {
  ActivityEntry,
  CertificateView,
  CustomSourceStatus,
  DomainView,
  EmailView,
  ExpansionOption,
  GraphData,
  GraphViewRecord,
  InferenceOverview,
  InvestigatedTarget,
  InvestigationDetail,
  InvestigationSummary,
  IpCandidate,
  IpView,
  MetadataFileResult,
  MetadataView,
  OrganizationCandidate,
  OrganizationListItem,
  ReportSummary,
  ThreatListItem,
  UpdateInfo,
} from "../lib/types";

export function emptyEmailView(): EmailView {
  return {
    target: null,
    domain: null,
    address: [],
    mx: [],
    mail: [],
    breachCheck: null,
    breaches: [],
    runs: [],
  };
}

export function emptyCertificateView(): CertificateView {
  return {
    domain: null,
    certificates: [],
    truncated: false,
    relatedDomains: [],
    tls: { facts: [], chain: [] },
    runs: [],
  };
}

export function emptyIpView(ip = "8.8.8.8"): IpView {
  return {
    ip: null,
    scope: ip.startsWith("10.") ? "private" : "public",
    netblocks: [],
    asns: [],
    reverseDns: [],
    geolocation: [],
    domains: [],
    runs: [],
  };
}

export const geoNotInstalled = {
  installed: false,
  databaseType: null,
  buildDate: null,
  installedAt: null,
  origin: null,
  release: null,
  sizeBytes: null,
  attribution: "IP Geolocation by DB-IP",
  attributionUrl: "https://db-ip.com",
};

export function emptyDomainView(): DomainView {
  return { domain: null, registrable: null, dns: [], registration: [], subdomains: [], runs: [] };
}

/**
 * Sustituto de `ui/bindings.ts` para los tests: cada comando es un `vi.fn` que devuelve
 * `{ status: "ok", data }` por defecto. Los tests ajustan las respuestas que necesitan.
 */
export const ok = <T,>(data: T) => Promise.resolve({ status: "ok" as const, data });

export const appInfo: AppInfo = {
  name: "GH0ST",
  version: "0.1.0",
  buildProfile: "debug",
  os: "windows",
  arch: "x86_64",
  dataDir: "C:/data",
  logDir: "C:/logs",
  updaterEnabled: true,
  updaterBlock: null,
};

export function summary(overrides: Partial<InvestigationSummary> = {}): InvestigationSummary {
  return {
    id: "0192f3c4-0000-7000-8000-000000000001",
    name: "ACME",
    objective: "Mapear infraestructura",
    opsecProfile: "standard",
    createdAt: "2026-11-30T10:00:00.000Z",
    updatedAt: "2026-11-30T10:00:00.000Z",
    lastOpenedAt: null,
    fileMissing: false,
    ...overrides,
  };
}

export function detail(s: InvestigationSummary = summary()): InvestigationDetail {
  return {
    meta: {
      id: s.id,
      name: s.name,
      objective: s.objective,
      description: "",
      opsecProfile: s.opsecProfile,
      createdAt: s.createdAt,
      updatedAt: s.updatedAt,
      createdWith: "0.1.0",
    },
    stats: {
      entities: 0,
      relationships: 0,
      observations: 0,
      sources: 0,
      notes: 0,
      activityEntries: 1,
    },
    filePath: `C:/data/investigations/${s.id}.gh0st`,
    fileSizeBytes: 4096,
  };
}

export function mockCommands() {
  return {
    appInfo: vi.fn(() => ok(appInfo)),
    setAppearance: vi.fn(() => ok(null)),
    setLanguage: vi.fn(() => ok(null)),
    openViewWindow: vi.fn(() => ok(null)),
    listInvestigations: vi.fn(() => ok<InvestigationSummary[]>([])),
    createInvestigation: vi.fn(() => ok(summary())),
    getInvestigation: vi.fn(() => ok(detail())),
    updateInvestigation: vi.fn(() => ok(detail().meta)),
    duplicateInvestigation: vi.fn(() => ok(summary())),
    exportInvestigation: vi.fn(() => ok<string | null>(null)),
    importInvestigation: vi.fn(() => ok<InvestigationSummary | null>(null)),
    deleteInvestigation: vi.fn(() => ok(null)),
    listNotes: vi.fn(() => ok([])),
    addNote: vi.fn(),
    updateNote: vi.fn(),
    deleteNote: vi.fn(),
    listActivity: vi.fn(() => ok<ActivityEntry[]>([])),
    verifyActivity: vi.fn(() => ok({ status: "valid" as const, entries: 1 })),
    runDomainLookup: vi.fn(),
    cancelJob: vi.fn(() => Promise.resolve(true)),
    getDomainView: vi.fn(() => ok(emptyDomainView())),
    listInvestigatedDomains: vi.fn(() => ok<InvestigatedTarget[]>([])),
    getEntityProvenance: vi.fn(),
    getArtifact: vi.fn(),
    getGraph: vi.fn(() => ok<GraphData>({ nodes: [], edges: [], truncated: false })),
    getNetworkSettings: vi.fn(() => ok({ dohProvider: "cloudflare" as const, proxyUrl: null })),
    setNetworkSettings: vi.fn(),
    runIpLookup: vi.fn(),
    getIpView: vi.fn((_id: string, ip: string) => ok(emptyIpView(ip))),
    listIpCandidates: vi.fn(() => ok<IpCandidate[]>([])),
    listInvestigatedIps: vi.fn(() => ok<InvestigatedTarget[]>([])),
    getGeoDbStatus: vi.fn(() => Promise.resolve(geoNotInstalled)),
    downloadGeoDb: vi.fn(),
    importGeoDb: vi.fn(),
    runCertificateLookup: vi.fn(),
    getCertificateView: vi.fn(() => ok(emptyCertificateView())),
    listCertificateTargets: vi.fn(() => ok<InvestigatedTarget[]>([])),
    runEmailLookup: vi.fn(),
    getEmailView: vi.fn(() => ok(emptyEmailView())),
    listEmailTargets: vi.fn(() => ok<InvestigatedTarget[]>([])),
    checkPwnedPassword: vi.fn(),
    getApiKeys: vi.fn(() => ok([{ key: "hibp_api_key", configured: false, error: null }])),
    setApiKey: vi.fn(),
    deleteApiKey: vi.fn(),
    analyzeMetadataFiles: vi.fn(() => ok<MetadataFileResult[] | null>(null)),
    getMetadataView: vi.fn(() =>
      ok({ document: null, file: [], metadata: [], runs: [] } as MetadataView),
    ),
    listMetadataDocuments: vi.fn(() => ok<InvestigatedTarget[]>([])),
    searchOrganizations: vi.fn(() => ok<OrganizationCandidate[]>([])),
    runOrganizationLookup: vi.fn(),
    listOrganizations: vi.fn(() => ok<OrganizationListItem[]>([])),
    getOrganizationView: vi.fn(),
    runThreatLookup: vi.fn(),
    listThreatTargets: vi.fn(() => ok<ThreatListItem[]>([])),
    getThreatView: vi.fn(),
    listCustomSources: vi.fn(() => ok<CustomSourceStatus[]>([])),
    saveCustomSource: vi.fn(),
    deleteCustomSource: vi.fn(() => ok(null)),
    setCustomSourceKey: vi.fn(() => ok(null)),
    deleteCustomSourceKey: vi.fn(() => ok(null)),
    runInference: vi.fn(() => ok({ added: 0, removed: 0, total: 0 })),
    getInferenceOverview: vi.fn(() =>
      ok<InferenceOverview>({ rules: [], items: [], truncated: false }),
    ),
    explainRelationship: vi.fn(),
    setRelationshipStatus: vi.fn(() => ok(null)),
    previewReport: vi.fn(() =>
      ok<ReportSummary>({
        targets: 0,
        facts: 0,
        relationships: 0,
        runs: 0,
        sources: 0,
        threats: 0,
        decisions: 0,
        notes: 0,
        evidence: 0,
      }),
    ),
    exportReport: vi.fn(),
    checkForUpdate: vi.fn(() => ok<UpdateInfo | null>(null)),
    installUpdate: vi.fn(() => ok(null)),
    listExpansions: vi.fn(() => ok<ExpansionOption[]>([])),
    expandEntity: vi.fn(),
    listGraphViews: vi.fn(() => ok<GraphViewRecord[]>([])),
    saveGraphView: vi.fn(),
    deleteGraphView: vi.fn(() => ok(null)),
    exportGraph: vi.fn((_format: string, _fileName: string, _content: string, _title: string) =>
      ok<string | null>(null),
    ),
  };
}

export type MockCommands = ReturnType<typeof mockCommands>;

export async function renderApp(path: string) {
  const { createAppRouter } = await import("../app/router");
  const router = createAppRouter(createMemoryHistory({ initialEntries: [path] }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  await screen.findByRole("navigation");
  return router;
}
