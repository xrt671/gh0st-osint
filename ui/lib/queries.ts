import {
  type QueryClient,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { useUiStore } from "../app/ui-store";
import { commands, type InvestigationPatch_Deserialize } from "../bindings";
import { call, type EngineError } from "./engine";
import type {
  ActivityEntry,
  AnalystDecision,
  ApiKeyStatus,
  ArtifactView,
  CertificateView,
  ChainStatus,
  CustomSource,
  CustomSourceStatus,
  DomainView,
  EmailView,
  EntityProvenance,
  ExpansionOption,
  GeoDbStatus,
  GraphData,
  GraphViewRecord,
  InferenceOverview,
  InferenceStats,
  InvestigatedTarget,
  InvestigationDetail,
  InvestigationSummary,
  IpCandidate,
  IpView,
  MetadataView,
  NetworkSettings,
  NewInvestigation,
  Note,
  OrganizationCandidate,
  OrganizationListItem,
  OrganizationView,
  PasswordExposure,
  RelationshipExplanation,
  ReportOptions,
  ReportSummary,
  ThreatListItem,
  ThreatView,
  UpdateInfo,
} from "./types";

/** Claves de caché. Toda mutación invalida las que puede haber cambiado. */
export const keys = {
  investigations: ["investigations"] as const,
  investigation: (id: string) => ["investigation", id] as const,
  notes: (id: string) => ["investigation", id, "notes"] as const,
  activity: (id: string) => ["investigation", id, "activity"] as const,
  investigatedDomains: (id: string) => ["investigation", id, "domains"] as const,
  domainView: (id: string, domain: string) => ["investigation", id, "domain", domain] as const,
  provenance: (id: string, entity: string) => ["investigation", id, "entity", entity] as const,
  artifact: (id: string, artifact: string) => ["investigation", id, "artifact", artifact] as const,
  graph: (id: string) => ["investigation", id, "graph"] as const,
  investigatedIps: (id: string) => ["investigation", id, "ips"] as const,
  ipCandidates: (id: string) => ["investigation", id, "ipCandidates"] as const,
  ipView: (id: string, ip: string) => ["investigation", id, "ip", ip] as const,
  certificateTargets: (id: string) => ["investigation", id, "certificateTargets"] as const,
  certificateView: (id: string, domain: string) =>
    ["investigation", id, "certificate", domain] as const,
  emailTargets: (id: string) => ["investigation", id, "emailTargets"] as const,
  emailView: (id: string, target: string) => ["investigation", id, "email", target] as const,
  metadataDocuments: (id: string) => ["investigation", id, "metadataDocuments"] as const,
  metadataView: (id: string, sha256: string) => ["investigation", id, "metadata", sha256] as const,
  organizations: (id: string) => ["investigation", id, "organizations"] as const,
  organizationView: (id: string, entityId: string) =>
    ["investigation", id, "organization", entityId] as const,
  threatTargets: (id: string) => ["investigation", id, "threat-targets"] as const,
  threatView: (id: string, entityId: string) => ["investigation", id, "threat", entityId] as const,
  expansions: (id: string, entity: string) => ["investigation", id, "expansions", entity] as const,
  reportPreview: (id: string, options: ReportOptions) =>
    ["investigation", id, "report-preview", options] as const,
  graphViews: (id: string) => ["investigation", id, "graph-views"] as const,
  inference: (id: string) => ["investigation", id, "inference"] as const,
  explanation: (id: string, relationship: string) =>
    ["investigation", id, "explanation", relationship] as const,
  apiKeys: ["settings", "apiKeys"] as const,
  customSources: ["settings", "customSources"] as const,
  geoStatus: ["settings", "geo"] as const,
  networkSettings: ["settings", "network"] as const,
};

// ── Domain Intelligence y procedencia ───────────────────────────────────────────────────

export function useInvestigatedDomains(id: string | null) {
  return useQuery<InvestigatedTarget[], EngineError>({
    queryKey: keys.investigatedDomains(id ?? ""),
    queryFn: () => call(commands.listInvestigatedDomains(id ?? "")),
    enabled: id !== null,
  });
}

export function useDomainView(id: string, domain: string | null) {
  return useQuery<DomainView, EngineError>({
    queryKey: keys.domainView(id, domain ?? ""),
    queryFn: () => call(commands.getDomainView(id, domain ?? "")),
    enabled: domain !== null,
  });
}

export function useEntityProvenance(id: string, entity: string) {
  return useQuery<EntityProvenance, EngineError>({
    queryKey: keys.provenance(id, entity),
    queryFn: () => call(commands.getEntityProvenance(id, entity)),
  });
}

export function useArtifact(id: string, artifact: string) {
  return useQuery<ArtifactView, EngineError>({
    queryKey: keys.artifact(id, artifact),
    queryFn: () => call(commands.getArtifact(id, artifact)),
    staleTime: Number.POSITIVE_INFINITY,
  });
}

// ── IP Intelligence y geolocalización ──────────────────────────────────────────────────

export function useInvestigatedIps(id: string) {
  return useQuery<InvestigatedTarget[], EngineError>({
    queryKey: keys.investigatedIps(id),
    queryFn: () => call(commands.listInvestigatedIps(id)),
  });
}

export function useIpCandidates(id: string) {
  return useQuery<IpCandidate[], EngineError>({
    queryKey: keys.ipCandidates(id),
    queryFn: () => call(commands.listIpCandidates(id)),
  });
}

export function useIpView(id: string, ip: string | null) {
  return useQuery<IpView, EngineError>({
    queryKey: keys.ipView(id, ip ?? ""),
    queryFn: () => call(commands.getIpView(id, ip ?? "")),
    enabled: ip !== null,
  });
}

// ── Certificate Intelligence ─────────────────────────────────────────────────────────────

export function useCertificateTargets(id: string) {
  return useQuery<InvestigatedTarget[], EngineError>({
    queryKey: keys.certificateTargets(id),
    queryFn: () => call(commands.listCertificateTargets(id)),
  });
}

export function useCertificateView(id: string, domain: string | null) {
  return useQuery<CertificateView, EngineError>({
    queryKey: keys.certificateView(id, domain ?? ""),
    queryFn: () => call(commands.getCertificateView(id, domain ?? "")),
    enabled: domain !== null,
  });
}

// ── Metadata Analysis ─────────────────────────────────────────────────────────────────────

export function useMetadataDocuments(id: string) {
  return useQuery<InvestigatedTarget[], EngineError>({
    queryKey: keys.metadataDocuments(id),
    queryFn: () => call(commands.listMetadataDocuments(id)),
  });
}

export function useMetadataView(id: string, sha256: string | null) {
  return useQuery<MetadataView, EngineError>({
    queryKey: keys.metadataView(id, sha256 ?? ""),
    queryFn: () => call(commands.getMetadataView(id, sha256 ?? "")),
    enabled: sha256 !== null,
  });
}

// ── Organization Intelligence ─────────────────────────────────────────────────────────────

export function useOrganizations(id: string) {
  return useQuery<OrganizationListItem[], EngineError>({
    queryKey: keys.organizations(id),
    queryFn: () => call(commands.listOrganizations(id)),
  });
}

export function useOrganizationView(id: string, entityId: string | null) {
  return useQuery<OrganizationView, EngineError>({
    queryKey: keys.organizationView(id, entityId ?? ""),
    queryFn: () => call(commands.getOrganizationView(id, entityId ?? "")),
    enabled: entityId !== null,
  });
}

/** Búsqueda en GLEIF: no se cachea ni se guarda. */
export function useSearchOrganizations() {
  return useMutation<OrganizationCandidate[], EngineError, string>({
    mutationFn: (query) => call(commands.searchOrganizations(query)),
  });
}

// ── Threat Intelligence ───────────────────────────────────────────────────────────────────

export function useThreatTargets(id: string) {
  return useQuery<ThreatListItem[], EngineError>({
    queryKey: keys.threatTargets(id),
    queryFn: () => call(commands.listThreatTargets(id)),
  });
}

export function useThreatView(id: string, entityId: string | null) {
  return useQuery<ThreatView, EngineError>({
    queryKey: keys.threatView(id, entityId ?? ""),
    queryFn: () => call(commands.getThreatView(id, entityId ?? "")),
    enabled: entityId !== null,
  });
}

// ── Email Intelligence y claves de API ───────────────────────────────────────────────────

export function useEmailTargets(id: string) {
  return useQuery<InvestigatedTarget[], EngineError>({
    queryKey: keys.emailTargets(id),
    queryFn: () => call(commands.listEmailTargets(id)),
  });
}

export function useEmailView(id: string, target: string | null) {
  return useQuery<EmailView, EngineError>({
    queryKey: keys.emailView(id, target ?? ""),
    queryFn: () => call(commands.getEmailView(id, target ?? "")),
    enabled: target !== null,
  });
}

/** Comprobación por k-anonymity. No se cachea: el resultado no se guarda en ningún sitio. */
export function useCheckPassword() {
  return useMutation<PasswordExposure, EngineError, string>({
    mutationFn: (password) => call(commands.checkPwnedPassword(password)),
  });
}

export function useApiKeys() {
  return useQuery<ApiKeyStatus[], EngineError>({
    queryKey: keys.apiKeys,
    queryFn: () => call(commands.getApiKeys()),
  });
}

export function useSetApiKey() {
  const client = useQueryClient();
  return useMutation<ApiKeyStatus[], EngineError, { key: string; value: string }>({
    mutationFn: ({ key, value }) => call(commands.setApiKey(key, value)),
    onSuccess: (status) => client.setQueryData(keys.apiKeys, status),
  });
}

export function useDeleteApiKey() {
  const client = useQueryClient();
  return useMutation<ApiKeyStatus[], EngineError, string>({
    mutationFn: (key) => call(commands.deleteApiKey(key)),
    onSuccess: (status) => client.setQueryData(keys.apiKeys, status),
  });
}

export function useCustomSources() {
  return useQuery<CustomSourceStatus[], EngineError>({
    queryKey: keys.customSources,
    queryFn: () => call(commands.listCustomSources()),
  });
}

/** Mutaciones de fuentes personalizadas: al terminar, se vuelve a leer la lista. */
function useCustomSourceMutation<T, V>(fn: (vars: V) => Promise<T>) {
  const client = useQueryClient();
  return useMutation<T, EngineError, V>({
    mutationFn: fn,
    onSuccess: () => client.invalidateQueries({ queryKey: keys.customSources }),
  });
}

export function useSaveCustomSource() {
  return useCustomSourceMutation((source: CustomSource) => call(commands.saveCustomSource(source)));
}

export function useDeleteCustomSource() {
  return useCustomSourceMutation((id: number) => call(commands.deleteCustomSource(id)));
}

export function useSetCustomSourceKey() {
  return useCustomSourceMutation(({ id, value }: { id: number; value: string }) =>
    call(commands.setCustomSourceKey(id, value)),
  );
}

export function useDeleteCustomSourceKey() {
  return useCustomSourceMutation((id: number) => call(commands.deleteCustomSourceKey(id)));
}

export function useGeoStatus() {
  return useQuery<GeoDbStatus, EngineError>({
    queryKey: keys.geoStatus,
    queryFn: async () => (await commands.getGeoDbStatus()) as GeoDbStatus,
  });
}

export function useDownloadGeo() {
  const client = useQueryClient();
  return useMutation<GeoDbStatus, EngineError, void>({
    mutationFn: () => call(commands.downloadGeoDb()),
    onSuccess: (status) => client.setQueryData(keys.geoStatus, status),
  });
}

export function useImportGeo() {
  const client = useQueryClient();
  return useMutation<GeoDbStatus | null, EngineError, string>({
    mutationFn: (dialogTitle) => call(commands.importGeoDb(dialogTitle)),
    onSuccess: (status) => {
      if (status) client.setQueryData(keys.geoStatus, status);
    },
  });
}

export const GRAPH_MAX_EDGES = 5_000;

export function useGraph(id: string) {
  return useQuery<GraphData, EngineError>({
    queryKey: keys.graph(id),
    queryFn: () => call(commands.getGraph(id, GRAPH_MAX_EDGES)),
  });
}

/** Detalle sin registrar la apertura (para paneles que solo leen contadores). */
export function useInvestigationStats(id: string | null) {
  return useQuery<InvestigationDetail, EngineError>({
    queryKey: [...keys.investigation(id ?? ""), "stats"],
    queryFn: () => call(commands.getInvestigation(id ?? "", false)),
    enabled: id !== null,
  });
}

export function useNetworkSettings() {
  return useQuery<NetworkSettings, EngineError>({
    queryKey: keys.networkSettings,
    queryFn: () => call(commands.getNetworkSettings()),
  });
}

export function useSaveNetworkSettings() {
  const client = useQueryClient();
  return useMutation<NetworkSettings, EngineError, NetworkSettings>({
    mutationFn: (settings) => call(commands.setNetworkSettings(settings)),
    onSuccess: (saved) => client.setQueryData(keys.networkSettings, saved),
  });
}

const ACTIVITY_PAGE = 50;

function invalidateInvestigation(client: QueryClient, id: string) {
  void client.invalidateQueries({ queryKey: keys.investigations });
  void client.invalidateQueries({ queryKey: keys.investigation(id) });
}

// ── Consultas ───────────────────────────────────────────────────────────────────────────

export function useInvestigations() {
  return useQuery<InvestigationSummary[], EngineError>({
    queryKey: keys.investigations,
    queryFn: () => call(commands.listInvestigations()),
  });
}

/** Detalle de una investigación. Al abrirla registra la fecha de apertura en el catálogo. */
export function useInvestigation(id: string) {
  const client = useQueryClient();
  return useQuery<InvestigationDetail, EngineError>({
    queryKey: keys.investigation(id),
    queryFn: async () => {
      const detail = await call(commands.getInvestigation(id, true));
      void client.invalidateQueries({ queryKey: keys.investigations });
      return detail;
    },
    retry: false,
  });
}

export function useNotes(id: string) {
  return useQuery<Note[], EngineError>({
    queryKey: keys.notes(id),
    queryFn: () => call(commands.listNotes(id)),
  });
}

export function useActivity(id: string) {
  return useInfiniteQuery<ActivityEntry[], EngineError>({
    queryKey: keys.activity(id),
    initialPageParam: null,
    queryFn: ({ pageParam }) =>
      call(commands.listActivity(id, pageParam as number | null, ACTIVITY_PAGE)),
    getNextPageParam: (last) =>
      last.length < ACTIVITY_PAGE ? undefined : (last[last.length - 1]?.seq ?? undefined),
  });
}

// ── Mutaciones ──────────────────────────────────────────────────────────────────────────

export function useCreateInvestigation() {
  const client = useQueryClient();
  return useMutation<InvestigationSummary, EngineError, NewInvestigation>({
    mutationFn: (input) => call(commands.createInvestigation(input)),
    onSuccess: () => client.invalidateQueries({ queryKey: keys.investigations }),
  });
}

export function useUpdateInvestigation(id: string) {
  const client = useQueryClient();
  return useMutation<unknown, EngineError, InvestigationPatch_Deserialize>({
    mutationFn: (patch) => call(commands.updateInvestigation(id, patch)),
    onSuccess: () => {
      invalidateInvestigation(client, id);
      void client.invalidateQueries({ queryKey: keys.activity(id) });
    },
  });
}

export function useDuplicateInvestigation() {
  const client = useQueryClient();
  return useMutation<InvestigationSummary, EngineError, { id: string; name: string }>({
    mutationFn: ({ id, name }) => call(commands.duplicateInvestigation(id, name)),
    onSuccess: () => client.invalidateQueries({ queryKey: keys.investigations }),
  });
}

export function useExportInvestigation() {
  const client = useQueryClient();
  return useMutation<string | null, EngineError, { id: string; dialogTitle: string }>({
    mutationFn: ({ id, dialogTitle }) => call(commands.exportInvestigation(id, dialogTitle)),
    onSuccess: (_path, { id }) => {
      invalidateInvestigation(client, id);
      void client.invalidateQueries({ queryKey: keys.activity(id) });
    },
  });
}

export function useImportInvestigation() {
  const client = useQueryClient();
  return useMutation<InvestigationSummary | null, EngineError, { dialogTitle: string }>({
    mutationFn: ({ dialogTitle }) => call(commands.importInvestigation(dialogTitle)),
    onSuccess: () => client.invalidateQueries({ queryKey: keys.investigations }),
  });
}

export function useDeleteInvestigation() {
  const client = useQueryClient();
  return useMutation<null, EngineError, string>({
    mutationFn: (id) => call(commands.deleteInvestigation(id)),
    onSuccess: (_data, id) => {
      client.removeQueries({ queryKey: keys.investigation(id) });
      void client.invalidateQueries({ queryKey: keys.investigations });
    },
  });
}

function useNoteMutation<V>(id: string, fn: (vars: V) => Promise<unknown>) {
  const client = useQueryClient();
  return useMutation<unknown, EngineError, V>({
    mutationFn: fn,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: keys.notes(id) });
      void client.invalidateQueries({ queryKey: keys.activity(id) });
      void client.invalidateQueries({ queryKey: keys.investigation(id) });
    },
  });
}

export function useAddNote(id: string) {
  return useNoteMutation(id, (body: string) => call(commands.addNote(id, body)));
}

export function useUpdateNote(id: string) {
  return useNoteMutation(id, ({ noteId, body }: { noteId: string; body: string }) =>
    call(commands.updateNote(id, noteId, body)),
  );
}

export function useDeleteNote(id: string) {
  return useNoteMutation(id, (noteId: string) => call(commands.deleteNote(id, noteId)));
}

export function useVerifyActivity(id: string) {
  return useMutation<ChainStatus, EngineError, void>({
    mutationFn: () => call(commands.verifyActivity(id)),
  });
}

// ── Motor de inferencia y decisiones del analista ──────────────────────────────────────

export function useInferenceOverview(id: string | null) {
  return useQuery<InferenceOverview, EngineError>({
    queryKey: keys.inference(id ?? ""),
    queryFn: () => call(commands.getInferenceOverview(id ?? "")),
    enabled: id !== null,
  });
}

export function useRelationshipExplanation(id: string, relationship: string | null) {
  return useQuery<RelationshipExplanation, EngineError>({
    queryKey: keys.explanation(id, relationship ?? ""),
    queryFn: () => call(commands.explainRelationship(id, relationship ?? "")),
    enabled: relationship !== null,
  });
}

/** Lo que cambia una inferencia o una decisión: grafo, vistas, historial… todo lo de la investigación. */
function invalidateEvidence(client: QueryClient, id: string) {
  void client.invalidateQueries({ queryKey: ["investigation", id] });
}

export function useRunInference(id: string) {
  const client = useQueryClient();
  return useMutation<InferenceStats, EngineError, void>({
    mutationFn: () => call(commands.runInference(id)),
    onSuccess: () => invalidateEvidence(client, id),
  });
}

export interface RelationshipDecision {
  relationshipId: string;
  decision: AnalystDecision;
  reason: string | null;
}

export function useSetRelationshipStatus(id: string) {
  const client = useQueryClient();
  return useMutation<null, EngineError, RelationshipDecision>({
    mutationFn: ({ relationshipId, decision, reason }) =>
      call(commands.setRelationshipStatus(id, relationshipId, decision, reason)),
    onSuccess: () => invalidateEvidence(client, id),
  });
}

// ── Mapa interactivo ────────────────────────────────────────────────────────────────────

/** Módulos que se pueden lanzar sobre una entidad del mapa. */
export function useExpansions(id: string, entity: string | null, enabled = true) {
  return useQuery<ExpansionOption[], EngineError>({
    queryKey: keys.expansions(id, entity ?? ""),
    queryFn: () => call(commands.listExpansions(id, entity ?? "")),
    enabled: enabled && entity !== null,
  });
}

export function useGraphViews(id: string) {
  return useQuery<GraphViewRecord[], EngineError>({
    queryKey: keys.graphViews(id),
    queryFn: () => call(commands.listGraphViews(id)),
  });
}

export function useSaveGraphView(id: string) {
  const client = useQueryClient();
  return useMutation<GraphViewRecord, EngineError, { name: string; state: string }>({
    mutationFn: ({ name, state }) => call(commands.saveGraphView(id, name, state)),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: keys.graphViews(id) });
      void client.invalidateQueries({ queryKey: keys.activity(id) });
    },
  });
}

export function useDeleteGraphView(id: string) {
  const client = useQueryClient();
  return useMutation<null, EngineError, string>({
    mutationFn: (view) => call(commands.deleteGraphView(id, view)),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: keys.graphViews(id) });
      void client.invalidateQueries({ queryKey: keys.activity(id) });
    },
  });
}

// ── Informes ────────────────────────────────────────────────────────────────────────────

/** Qué incluirá el informe con estas opciones. */
export function useReportPreview(id: string, options: ReportOptions) {
  return useQuery<ReportSummary, EngineError>({
    queryKey: keys.reportPreview(id, options),
    queryFn: () => call(commands.previewReport(id, options)),
    placeholderData: (previous) => previous,
  });
}

/** Comprueba si hay una versión nueva. Solo se llama cuando el usuario lo pide. */
export function useCheckForUpdate() {
  return useMutation<UpdateInfo | null, EngineError, void>({
    mutationFn: () => call(commands.checkForUpdate()),
    onSuccess: (update) => useUiStore.getState().setAvailableUpdate(update),
  });
}

/** Descarga, verifica e instala la actualización comprobada; después GH0ST se reinicia. */
export function useInstallUpdate() {
  return useMutation<null, EngineError, void>({
    mutationFn: () => call(commands.installUpdate()),
  });
}
