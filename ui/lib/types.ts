/**
 * Alias de los tipos que el motor devuelve. tauri-specta genera variantes `_Serialize`
 * (lo que envía Rust) y `_Deserialize` (lo que acepta); la UI recibe siempre `_Serialize`.
 */
import type {
  ActivityEntry_Serialize,
  ApiKeyStatus_Serialize,
  AppError_Serialize,
  BreachView_Serialize,
  CertificateSummary_Serialize,
  CertificateView_Serialize,
  DomainView_Serialize,
  EmailView_Serialize,
  EntityProvenance_Serialize,
  ExpansionOption_Serialize,
  FactView_Serialize,
  GeoDbStatus_Serialize,
  GraphData_Serialize,
  GraphEdge_Serialize,
  GraphNode_Serialize,
  InvestigationSummary_Serialize,
  IpCandidate_Serialize,
  IpView_Serialize,
  LinkedEntityView_Serialize,
  MetadataFileResult_Serialize,
  MetadataView_Serialize,
  NetworkSettings_Serialize,
  ObservationView_Serialize,
  OrganizationCandidate_Serialize,
  OrganizationListItem_Serialize,
  OrganizationView_Serialize,
  RelationshipExplanation_Serialize,
  RelationshipView_Serialize,
  RunView_Serialize,
  ThreatListItem_Serialize,
  ThreatView_Serialize,
} from "../bindings";

export type {
  AnalystDecision,
  ArtifactView,
  CertificateRequest,
  ChainStatus,
  Classification,
  CustomAuth,
  CustomField,
  DomainRequest,
  EmailRequest,
  EntitySummary,
  ExpansionModule,
  GraphExportFormat,
  GraphViewRecord,
  IndicatorKind,
  InferenceOverview,
  InferenceStats,
  InvestigatedTarget,
  InvestigationDetail,
  InvestigationMeta,
  InvestigationStats,
  IpRequest,
  JobEvent,
  JobSummary,
  MetadataProgress,
  NewInvestigation,
  Note,
  OpsecProfile,
  OrganizationRequest,
  PasswordExposure,
  Reliability,
  ReportFormat,
  ReportSummary,
  RunStatus,
  SourceClass,
  Step,
  ThreatRequest,
} from "../bindings";

export type ActivityEntry = ActivityEntry_Serialize;
export type AppError = AppError_Serialize;
export type InvestigationSummary = InvestigationSummary_Serialize;
export type DomainView = DomainView_Serialize;
export type FactView = FactView_Serialize;
export type GraphData = GraphData_Serialize;
export type GeoDbStatus = GeoDbStatus_Serialize;
export type IpView = IpView_Serialize;
export type CertificateView = CertificateView_Serialize;
export type EmailView = EmailView_Serialize;
export type BreachView = BreachView_Serialize;
export type ApiKeyStatus = ApiKeyStatus_Serialize;
export type CertificateSummary = CertificateSummary_Serialize;
export type IpCandidate = IpCandidate_Serialize;
export type LinkedEntityView = LinkedEntityView_Serialize;
export type GraphNode = GraphNode_Serialize;
export type RunView = RunView_Serialize;
export type EntityProvenance = EntityProvenance_Serialize;
export type ObservationView = ObservationView_Serialize;
export type NetworkSettings = NetworkSettings_Serialize;
export type MetadataView = MetadataView_Serialize;
export type MetadataFileResult = MetadataFileResult_Serialize;
export type OrganizationCandidate = OrganizationCandidate_Serialize;
export type OrganizationListItem = OrganizationListItem_Serialize;
export type OrganizationView = OrganizationView_Serialize;
export type ThreatListItem = ThreatListItem_Serialize;
export type ThreatView = ThreatView_Serialize;
export type RelationshipExplanation = RelationshipExplanation_Serialize;
export type RelationshipView = RelationshipView_Serialize;
export type GraphEdge = GraphEdge_Serialize;
export type ExpansionOption = ExpansionOption_Serialize;
export type ReportOptions = import("../bindings").ReportOptions_Serialize;
export type UpdateInfo = import("../bindings").UpdateInfo_Serialize;
export type CustomSource = import("../bindings").CustomSource_Serialize;
export type CustomSourceStatus = import("../bindings").CustomSourceStatus_Serialize;
