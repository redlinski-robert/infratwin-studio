import { loadManualSourceOrder } from '../utils/manualSources';
import type {
  AccessStatus,
  ActorArchetype,
  ActorCreatePayload,
  ActorDefinitionItem,
  AiAssistRequest,
  AiAssistResult,
  AiResolveManualRequest,
  AiResolveManualResult,
  AnalysisReport,
  ApplicationEnvironmentView,
  ApplicationItem,
  ApplyManualAiUpdates,
  AttackPathAnalysisRequest,
  AttackPathAnalysisResult,
  AttackSimulationRequest,
  AttackSimulationResult,
  BehavioralCatalogResponse,
  BehavioralExecutePayload,
  BehavioralExecuteResponse,
  BehavioralLibraryClonePayload,
  BehavioralLibraryScope,
  BehavioralScenarioCreatePayload,
  BehavioralScenarioItem,
  BehaviorFlowCreatePayload,
  BehaviorFlowItem,
  BehaviorFlowKind,
  BehaviorFlowPreviewPayload,
  BehaviorFlowPreviewResponse,
  SignalCreatePayload,
  SignalDefinitionItem,
  SignalKind,
  SignalPreviewResponse,
  SimulationEventCatalogMetaResponse,
  SimulationEventCreatePayload,
  SimulationEventDomain,
  SimulationEventEvaluatePayload,
  SimulationEventEvaluationResponse,
  SimulationEventItem,
  SimulationEventKind,
  SimulationEventSeverity,
  SimulationEventSupportStatus,
  CriterionDefinitionItem,
  SingleAttackPathEvaluateRequest,
  SinglePathEvaluationResult,
  ThreatAssessmentAttackPathsRequest,
  AuditChainVerifyReport,
  AuditLogEntry,
  BuiltinLayersRegistryResponse,
  BuiltinOverlaysRegistryResponse,
  BuiltinPresetsRegistryResponse,
  BuiltinWorkspacesRegistryResponse,
  EffectiveSettingsResponse,
  SettingScope,
  SimulationBoundaryPolicy,
  SimulationScopeMode,
  SimulationVisualizeResponse,
  WorkspacePreferencesResponse,
  BulkManualAiResolveResponse,
  ComponentBehavioralBindingsResponse,
  ComponentSubtreeResponse,
  ComponentTypeDef,
  DeploymentItem,
  DeploymentStageItem,
  DiffResult,
  DimensionMembershipItem,
  DiscoveryInput,
  DiscoveryInventoryChange,
  DiscoveryInventoryRelationshipChange,
  DiscoveryProbeRequest,
  DiscoveryProbeResult,
  EventCorrelationResponse,
  EventExplorerItem,
  EventExplorerMeta,
  EventExplorerQueryParams,
  EventExplorerResponse,
  ExperimentCAiSwarmResponse,
  FailurePropagationModelsResponse,
  FailureSimulationCompareRequest,
  FailureSimulationCompareResult,
  FailureSimulationRequest,
  FailureSimulationResult,
  HierarchyProjectTree,
  IacEvaluateResult,
  IacExportFormat,
  IacExportResult,
  IacExportScopeType,
  IacGenerationMode,
  IacImportFormat,
  IacImportResult,
  ImpactResult,
  InfraModel,
  LayerDefinitionItem,
  LayoutAlgorithm,
  LocationItem,
  ManualHealthCheckResponse,
  ManualListResponse,
  ManualRecordItem,
  MisconfigCatalogItem,
  MisconfigurationCreatePayload,
  MisconfigurationListResponse,
  MisconfigurationRecord,
  MisconfigurationUpdatePayload,
  ModelVulnerabilityMatchResponse,
  NamedEntity,
  OverlayDefinitionItem,
  Position,
  ProjectMember,
  ProjectRole,
  ProjectedGraph,
  ProxmoxComparison,
  ProxmoxInventoryLink,
  ProxmoxObservation,
  RelationshipTypeDef,
  ResourceGroupItem,
  RuntimeStackItem,
  SecretMeta,
  SecurityCatalogResponse,
  SecurityControlInstanceItem,
  SecurityDiffResponse,
  SecurityEvidenceItem,
  SecurityReportItem,
  SecurityVerificationTestItem,
  SecurityZoneItem,
  SnapshotSummary,
  SystemItem,
  TechnologyCatalogResponse,
  CaseStudyDetail,
  CaseValidationReport,
  TemplateFull,
  TemplateSummary,
  ThreatAssessmentDetail,
  ThreatAssessmentHeader,
  ThreatDiagramPayload,
  TrustBoundaryItem,
  TwinEntity,
  TwinSecurityContextResponse,
  UserAccount,
  UserViewPreferenceItem,
  ViewDefinitionItem,
  ViewLayoutEntryItem,
  ViewLayoutResponse,
  VulnerabilityCreatePayload,
  VulnerabilityItem,
  VulnerabilityListResponse,
  VulnerabilitySyncPayload,
  VulnerabilitySyncRun,
  WhatIfSimulationResponse,
} from '../types/infratwin';
import type {
  RetryStormComparisonResult,
  RetryStormParams,
} from '../features/playground/types';
import type {
  ActorPopulationV2,
  BlueprintGraphSpec,
  CurveSpec,
  CustomExpressionSpec,
  NamedNoiseSource,
  PlaygroundScenarioV2,
  PlaygroundV2Result,
  RadarSpectrum,
} from '../features/playground/typesV2';

const SESSION_TOKEN_KEY = 'infratwin_session_token';

export function getStoredSessionToken(): string | null {
  try {
    return sessionStorage.getItem(SESSION_TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredSessionToken(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(SESSION_TOKEN_KEY, token);
    else sessionStorage.removeItem(SESSION_TOKEN_KEY);
  } catch {
    // ignore storage errors
  }
}

function authHeaders(withJson: boolean): Record<string, string> {
  const headers: Record<string, string> = {};
  if (withJson) headers['Content-Type'] = 'application/json';
  const token = getStoredSessionToken();
  if (token) headers['Authorization'] = `Bearer ${token}`;
  try {
    const locale = localStorage.getItem('infratwin_locale');
    if (locale === 'en' || locale === 'pl') {
      headers['Accept-Language'] = locale;
    }
  } catch {
    // ignore storage errors
  }
  return headers;
}

function proxmoxObservationsPath(twinId: string, scopeId: string) {
  return `/discovery/twins/${encodeURIComponent(twinId)}/proxmox/${encodeURIComponent(scopeId)}/observations`;
}

export class ApiRequestError extends Error {
  status: number;
  retryAfterSeconds?: number;

  constructor(message: string, status: number, retryAfterSeconds?: number) {
    super(message);
    this.name = 'ApiRequestError';
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

async function request<T>(
  path: string,
  method = 'GET',
  body?: unknown,
  options?: AbortSignal | { signal?: AbortSignal; keepalive?: boolean }
): Promise<T> {
  const signal = options instanceof AbortSignal ? options : options?.signal;
  const keepalive = options instanceof AbortSignal ? undefined : options?.keepalive;
  const res = await fetch('/api/v1' + path, {
    method,
    headers: authHeaders(body !== undefined),
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
    keepalive,
  });
  if (!res.ok) {
    let errData: { detail?: unknown } = { detail: res.statusText };
    try {
      errData = await res.json();
    } catch {
      // ignore non-JSON error
    }
    const detail = errData.detail;
    const retryHeader = res.headers.get('Retry-After');
    const parsedRetry = retryHeader ? Number(retryHeader) : NaN;
    const retryAfterSeconds = Number.isFinite(parsedRetry) && parsedRetry > 0 ? parsedRetry : undefined;
    throw new ApiRequestError(
      typeof detail === 'string' ? detail : JSON.stringify(detail),
      res.status,
      retryAfterSeconds
    );
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

async function requestText(path: string, method = 'GET', body?: unknown): Promise<string> {
  const res = await fetch('/api/v1' + path, {
    method,
    headers: authHeaders(body !== undefined),
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(await res.text());
  }
  return await res.text();
}

type LayerDefinitionPayload = Pick<LayerDefinitionItem, 'name' | 'description' | 'layer_kind' | 'parent_group_id' | 'rules'>;
type LayerMembership = { id: string; layer_id: string; component_uid: string; mode: 'include' | 'exclude' };

export const api = {
  // Hierarchy
  getHierarchyTree: () => request<HierarchyProjectTree[]>('/hierarchy/tree'),
  listProjects: () => request<NamedEntity[]>('/projects'),
  createProject: (name: string, description = '') =>
    request<NamedEntity>('/projects', 'POST', { name, description }),
  updateProject: (id: string, name: string, description = '') =>
    request<NamedEntity>(`/projects/${id}`, 'PUT', { name, description }),
  deleteProject: (id: string) => request<void>(`/projects/${id}`, 'DELETE'),

  listProjectTwins: (projectId: string) =>
    request<TwinEntity[]>(`/projects/${projectId}/twins`),
  createProjectTwin: (projectId: string, name: string) =>
    request<TwinEntity>(`/projects/${projectId}/twins`, 'POST', { name }),

  listProjectIdentities: (projectId: string) =>
    request<unknown[]>(`/projects/${projectId}/identities`),
  checkIdentityCollisions: (
    projectId: string,
    payload: { target_twin_id?: string | null; model: InfraModel }
  ) => request<unknown>(`/projects/${projectId}/identities/check-collisions`, 'POST', payload),
  getProjectMigrationDryRun: (projectId: string) =>
    request<unknown>(`/projects/${projectId}/migration/dry-run`),
  runProjectMigrationBackfill: (projectId: string) =>
    request<unknown>(`/projects/${projectId}/migration/backfill`, 'POST'),

  renameTwin: (id: string, name: string) =>
    request<TwinEntity>(`/twins/${id}`, 'PUT', { name }),
  deleteTwin: (id: string) => request<void>(`/twins/${id}`, 'DELETE'),

  // Registry
  listComponentTypes: () => request<ComponentTypeDef[]>('/registry/components'),
  registerComponentType: (payload: unknown) =>
    request<ComponentTypeDef>('/registry/components', 'POST', payload),
  listRelationshipTypes: () => request<RelationshipTypeDef[]>('/registry/relationships'),
  listTypeMisconfigs: (typeKey: string) =>
    request<MisconfigCatalogItem[]>(`/registry/misconfigs/${encodeURIComponent(typeKey)}`),
  getTechnologyCatalog: () =>
    request<TechnologyCatalogResponse>('/registry/technology-catalog'),
  resolveTechnologyStack: (payload: {
    type_key: string;
    product_version?: string | null;
    enabled_roles?: string[];
    include_optional?: boolean;
  }) =>
    request<{
      product_key: string;
      product_version?: string | null;
      profile_status: 'complete' | 'incomplete';
      incomplete_reason?: string | null;
      catalog_version: number;
      items: RuntimeStackItem[];
      conditional_notes: string[];
      capabilities: string[];
      additional_child_types: string[];
    }>('/registry/technology-stack/resolve', 'POST', payload),

  // Model & Serialization
  getModel: (twinId: string) =>
    request<TwinEntity & { model: InfraModel }>(`/twins/${twinId}/model`),
  saveModel: (twinId: string, model: InfraModel, expectedRevision: number) =>
    request<TwinEntity>(`/twins/${twinId}/model`, 'PUT', {
      ...model,
      expected_revision: expectedRevision,
    }),
  exportModelYaml: (model: InfraModel) => requestText('/models/export-yaml', 'POST', model),
  parseYamlModel: (yaml: string) => request<InfraModel>('/models/parse-yaml', 'POST', { yaml }),

  // Clone, Snapshots, Diff
  cloneTwin: (twinId: string, name: string) =>
    request<TwinEntity>(`/twins/${twinId}/clone`, 'POST', { name }),
  listSnapshots: (twinId: string) => request<SnapshotSummary[]>(`/twins/${twinId}/snapshots`),
  createSnapshot: (twinId: string, name: string) =>
    request<SnapshotSummary>(`/twins/${twinId}/snapshots`, 'POST', { name }),
  getSnapshot: (twinId: string, snapshotId: string) =>
    request<InfraModel>(`/twins/${twinId}/snapshots/${snapshotId}`),
  diffModels: (base: InfraModel, target: InfraModel) =>
    request<DiffResult>('/models/diff', 'POST', { base, target }),

  // Analysis & Graph
  analyzeModel: (model: InfraModel) => request<AnalysisReport>('/analysis', 'POST', model),
  getProjectedGraph: (twinId: string) => request<ProjectedGraph>(`/twins/${twinId}/graph`),
  getComponentImpact: (twinId: string, componentId: string, maxDepth = 6) =>
    request<ImpactResult>(
      `/twins/${twinId}/components/${encodeURIComponent(componentId)}/impact?max_depth=${maxDepth}`
    ),
  getComponentSubtree: (twinId: string, componentId: string) =>
    request<ComponentSubtreeResponse>(
      `/twins/${twinId}/components/${encodeURIComponent(componentId)}/subtree`
    ),
  migrateTwinBlueprints: (twinId: string) =>
    request<
      TwinEntity & {
        migration: {
          parents_migrated: number;
          components_created: number;
          relationships_created: number;
        };
        model: InfraModel;
      }
    >(`/twins/${twinId}/migrate-blueprints`, 'POST'),

  // Templates & Historical Case Studies
  listTemplates: () => request<TemplateSummary[]>('/templates'),
  getTemplate: (key: string) => request<TemplateFull>(`/templates/${encodeURIComponent(key)}`),
  getCaseStudy: (caseId: string) =>
    request<CaseStudyDetail>(`/case-studies/${encodeURIComponent(caseId)}`),
  validateCaseStudy: (
    caseId: string,
    payload: { include_sensitivity?: boolean; verify_determinism?: boolean } = {
      include_sensitivity: true,
      verify_determinism: false,
    }
  ) =>
    request<CaseValidationReport>(
      `/case-studies/${encodeURIComponent(caseId)}/validate`,
      'POST',
      payload
    ),

  // Vulnerability Database & Model Scanner
  listVulnerabilities: (params?: {
    product_key?: string;
    severity?: string;
    cisa_kev?: boolean;
    q?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.product_key) qs.set('product_key', params.product_key);
    if (params?.severity) qs.set('severity', params.severity);
    if (params?.cisa_kev !== undefined) qs.set('cisa_kev', String(params.cisa_kev));
    if (params?.q) qs.set('q', params.q);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request<VulnerabilityListResponse>(`/vulnerabilities${suffix}`);
  },
  addVulnerability: (payload: VulnerabilityCreatePayload) =>
    request<VulnerabilityItem>('/vulnerabilities', 'POST', payload),
  deleteVulnerability: (cveId: string) =>
    request<void>(`/vulnerabilities/${encodeURIComponent(cveId)}`, 'DELETE'),
  syncVulnerabilities: (payload: VulnerabilitySyncPayload) =>
    request<VulnerabilitySyncRun>('/vulnerabilities/sync', 'POST', payload),
  matchModelVulnerabilities: (model: InfraModel) =>
    request<ModelVulnerabilityMatchResponse>('/vulnerabilities/match', 'POST', model),

  // Attack & Failure Simulations
  runAttackSimulation: (payload: AttackSimulationRequest) =>
    request<AttackSimulationResult>('/simulations/attack', 'POST', payload),
  listAttackPathCriteria: () =>
    request<{ domain: string; count: number; criteria: CriterionDefinitionItem[] }>(
      '/simulations/attack-paths/criteria'
    ),
  runAttackPathAnalysis: (payload: AttackPathAnalysisRequest) =>
    request<AttackPathAnalysisResult>('/simulations/attack-paths', 'POST', payload),
  evaluateSingleAttackPath: (payload: SingleAttackPathEvaluateRequest) =>
    request<SinglePathEvaluationResult>('/simulations/attack-paths/evaluate', 'POST', payload),
  listFailurePropagationModels: () =>
    request<FailurePropagationModelsResponse>('/simulations/failure/models'),
  runFailureSimulation: (payload: FailureSimulationRequest) =>
    request<FailureSimulationResult>('/simulations/failure', 'POST', payload),
  compareFailureSimulations: (payload: FailureSimulationCompareRequest) =>
    request<FailureSimulationCompareResult>('/simulations/failure/compare', 'POST', payload),

  // IaC Import, Compatibility Evaluation & Export (Docker Compose, Kubernetes, Terraform, Native Component Config)
  importIac: (payload: {
    format: IacImportFormat;
    content: string;
    include_networks?: boolean;
    project_id?: string | null;
  }) => request<IacImportResult>('/iac/import', 'POST', payload),
  evaluateIac: (payload: {
    model: InfraModel;
    format: IacExportFormat;
    scope_type?: IacExportScopeType;
    scope_id?: string | null;
    component_id?: string | null;
    component_ids?: string[] | null;
    project_id?: string | null;
  }) => request<IacEvaluateResult>('/iac/evaluate', 'POST', payload),
  exportIac: (payload: {
    model: InfraModel;
    format: IacExportFormat;
    component_id?: string | null;
    mode?: IacGenerationMode;
    scope_type?: IacExportScopeType;
    scope_id?: string | null;
    component_ids?: string[] | null;
    project_id?: string | null;
  }) => request<IacExportResult>('/iac/export', 'POST', payload),

  // System Discovery & Non-Destructive Sync
  probeDiscovery: (payload: DiscoveryProbeRequest) =>
    request<DiscoveryProbeResult>('/discovery/probe', 'POST', payload),
  captureProxmoxObservation: (twinId: string, scopeId: string, input: DiscoveryInput) =>
    request<ProxmoxObservation>(proxmoxObservationsPath(twinId, scopeId), 'POST', input),
  getProxmoxObservations: (twinId: string, scopeId: string, observationId?: string) => {
    const path = proxmoxObservationsPath(twinId, scopeId);
    return request<ProxmoxComparison>(observationId ? `${path}?observation_id=${encodeURIComponent(observationId)}` : path);
  },
  applyDiscoveryInventory: (
    componentId: string,
    model: InfraModel,
    changes: DiscoveryInventoryChange[],
    relationshipChanges: DiscoveryInventoryRelationshipChange[] = [],
    proxmoxLinks: ProxmoxInventoryLink[] = [],
  ) =>
    request<InfraModel>('/discovery/apply-inventory', 'POST', {
      component_id: componentId,
      model,
      changes,
      relationship_changes: relationshipChanges,
      proxmox_links: proxmoxLinks,
    }),

  // AI Infrastructure Architect Assistant
  runAiAssist: (payload: AiAssistRequest) =>
    request<AiAssistResult>('/ai/assist', 'POST', payload),
  resolveManualWithAi: (payload: AiResolveManualRequest) =>
    request<AiResolveManualResult>('/ai/resolve-manual', 'POST', { ...payload, source_order: loadManualSourceOrder() }),

  // Misconfigurations Database
  listMisconfigurations: (params?: {
    product_key?: string;
    severity?: string;
    area?: string;
    only_custom?: boolean;
    q?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.product_key) qs.set('product_key', params.product_key);
    if (params?.severity) qs.set('severity', params.severity);
    if (params?.area) qs.set('area', params.area);
    if (params?.only_custom) qs.set('only_custom', 'true');
    if (params?.q) qs.set('q', params.q);
    if (params?.limit) qs.set('limit', String(params.limit));
    const qstr = qs.toString();
    return request<MisconfigurationListResponse>(`/misconfigurations${qstr ? `?${qstr}` : ''}`);
  },
  createMisconfiguration: (payload: MisconfigurationCreatePayload) =>
    request<MisconfigurationRecord>('/misconfigurations', 'POST', payload),
  updateMisconfiguration: (code: string, payload: MisconfigurationUpdatePayload) =>
    request<MisconfigurationRecord>(`/misconfigurations/${encodeURIComponent(code)}`, 'PUT', payload),
  resetMisconfiguration: (code: string) =>
    request<MisconfigurationRecord>(`/misconfigurations/${encodeURIComponent(code)}/reset`, 'POST'),
  deleteMisconfiguration: (code: string) =>
    request<void>(`/misconfigurations/${encodeURIComponent(code)}`, 'DELETE'),

  // Security & Threat Modeling
  getSecurityCatalog: (params?: { stride?: string; scope_kind?: string }) => {
    const qs = new URLSearchParams();
    if (params?.stride) qs.set('stride', params.stride);
    if (params?.scope_kind) qs.set('scope_kind', params.scope_kind);
    const qstr = qs.toString();
    return request<SecurityCatalogResponse>(`/security/catalog${qstr ? `?${qstr}` : ''}`);
  },
  reloadSecurityCatalog: () =>
    request<{ catalog_version: string; checksum_sha256: string; threats: number; controls: number; rules: number }>(
      '/security/catalog/reload',
      'POST'
    ),
  createCustomThreat: (payload: Record<string, unknown>) =>
    request<{ id: string }>('/security/catalog/threats', 'POST', payload),
  listThreatAssessments: (twinId: string) =>
    request<ThreatAssessmentHeader[]>(`/twins/${twinId}/security/assessments`),
  runThreatAssessment: (
    twinId: string,
    payload?: {
      snapshot_id?: string | null;
      include_internal_resources?: boolean;
      component_ids?: string[] | null;
      boundary_id?: string | null;
      created_by?: string;
    }
  ) => request<ThreatAssessmentDetail>(`/twins/${twinId}/security/assessments`, 'POST', payload ?? {}),
  getThreatAssessment: (twinId: string, assessmentId: string) =>
    request<ThreatAssessmentDetail>(`/twins/${twinId}/security/assessments/${assessmentId}`),
  getThreatDiagram: (twinId: string, assessmentId: string, includeInternal = true) =>
    request<ThreatDiagramPayload>(
      `/twins/${twinId}/security/assessments/${assessmentId}/diagram?include_internal_resources=${includeInternal ? 'true' : 'false'}`
    ),
  analyzeThreatAssessmentAttackPaths: (
    twinId: string,
    assessmentId: string,
    payload: ThreatAssessmentAttackPathsRequest
  ) =>
    request<AttackPathAnalysisResult>(
      `/twins/${twinId}/security/assessments/${assessmentId}/attack-paths`,
      'POST',
      payload
    ),
  diffThreatAssessments: (twinId: string, baseId: string, targetId: string) =>
    request<SecurityDiffResponse>(`/twins/${twinId}/security/assessments/${baseId}/diff/${targetId}`),
  simulateSecurityControls: (
    twinId: string,
    assessmentId: string,
    overrides: { control_id: string; scope_kind: string; target_id?: string | null; status?: string; effectiveness?: number }[]
  ) =>
    request<WhatIfSimulationResponse>(`/twins/${twinId}/security/assessments/${assessmentId}/simulate-controls`, 'POST', {
      overrides,
    }),
  createManualThreatFinding: (twinId: string, payload: Record<string, unknown>) =>
    request<{ id: string; code: string; assessment_id: string }>(`/twins/${twinId}/security/findings`, 'POST', payload),
  triageThreatFinding: (
    twinId: string,
    findingId: string,
    payload: { status: string; likelihood?: number; impact?: number; triage_note?: string; updated_by?: string }
  ) => request<Record<string, unknown>>(`/twins/${twinId}/security/findings/${findingId}`, 'PUT', payload),
  deleteThreatFinding: (twinId: string, findingId: string) =>
    request<void>(`/twins/${twinId}/security/findings/${findingId}`, 'DELETE'),
  aiExplainFinding: (
    twinId: string,
    findingId: string,
    payload?: { provider?: string; api_key?: string | null; base_url?: string | null; llm_model?: string | null }
  ) =>
    request<{ finding_id: string; code: string; provider: string; interpretation: string; advisory_only: boolean }>(
      `/twins/${twinId}/security/findings/${findingId}/ai-explain`,
      'POST',
      payload ?? { provider: 'local' }
    ),
  listTrustBoundaries: (twinId: string) =>
    request<TrustBoundaryItem[]>(`/twins/${twinId}/security/boundaries`),
  createTrustBoundary: (twinId: string, payload: Record<string, unknown>) =>
    request<TrustBoundaryItem>(`/twins/${twinId}/security/boundaries`, 'POST', payload),
  deleteTrustBoundary: (twinId: string, boundaryId: string) =>
    request<void>(`/twins/${twinId}/security/boundaries/${boundaryId}`, 'DELETE'),
  listSecurityControls: (twinId: string) =>
    request<SecurityControlInstanceItem[]>(`/twins/${twinId}/security/controls`),
  createSecurityControl: (twinId: string, payload: Record<string, unknown>) =>
    request<{ id: string; code: string }>(`/twins/${twinId}/security/controls`, 'POST', payload),
  updateSecurityControl: (twinId: string, instanceId: string, payload: Record<string, unknown>) =>
    request<Record<string, unknown>>(`/twins/${twinId}/security/controls/${instanceId}`, 'PUT', payload),
  deleteSecurityControl: (twinId: string, instanceId: string) =>
    request<void>(`/twins/${twinId}/security/controls/${instanceId}`, 'DELETE'),
  updateSecurityRecommendation: (twinId: string, recId: string, payload: { status: string; priority?: string }) =>
    request<Record<string, unknown>>(`/twins/${twinId}/security/recommendations/${recId}`, 'PUT', payload),
  createSecurityEvidence: (twinId: string, payload: Record<string, unknown>) =>
    request<SecurityEvidenceItem>(`/twins/${twinId}/security/evidences`, 'POST', payload),
  deleteSecurityEvidence: (twinId: string, evidenceId: string) =>
    request<void>(`/twins/${twinId}/security/evidences/${evidenceId}`, 'DELETE'),
  createVerificationTest: (twinId: string, payload: Record<string, unknown>) =>
    request<SecurityVerificationTestItem>(`/twins/${twinId}/security/verification-tests`, 'POST', payload),
  updateVerificationTest: (
    twinId: string,
    testId: string,
    payload: { status: string; result_notes?: string; executed_by?: string }
  ) => request<SecurityVerificationTestItem>(`/twins/${twinId}/security/verification-tests/${testId}`, 'PUT', payload),
  deleteVerificationTest: (twinId: string, testId: string) =>
    request<void>(`/twins/${twinId}/security/verification-tests/${testId}`, 'DELETE'),
  listSecurityReports: (twinId: string) =>
    request<SecurityReportItem[]>(`/twins/${twinId}/security/reports`),
  generateSecurityReport: (twinId: string, payload: Record<string, unknown>) =>
    request<SecurityReportItem>(`/twins/${twinId}/security/reports`, 'POST', payload),
  getSecurityReport: (twinId: string, reportId: string) =>
    request<SecurityReportItem>(`/twins/${twinId}/security/reports/${reportId}`),
  deleteSecurityReport: (twinId: string, reportId: string) =>
    request<void>(`/twins/${twinId}/security/reports/${reportId}`, 'DELETE'),

  // Documentation Manuals Database (Baza manuali)
  listManuals: (params?: {
    target_kind?: string;
    category?: string;
    health_status?: string;
    only_custom?: boolean;
    q?: string;
  }) => {
    const qs = new URLSearchParams();
    if (params?.target_kind && params.target_kind !== 'all') qs.set('target_kind', params.target_kind);
    if (params?.category && params.category !== 'all') qs.set('category', params.category);
    if (params?.health_status && params.health_status !== 'all') qs.set('health_status', params.health_status);
    if (params?.only_custom) qs.set('only_custom', 'true');
    if (params?.q) qs.set('q', params.q);
    const qstr = qs.toString();
    return request<ManualListResponse>(`/manuals${qstr ? `?${qstr}` : ''}`);
  },
  syncManualsCatalog: () =>
    request<{ inserted: number; updated_defaults: number }>('/manuals/sync-catalog', 'POST'),
  updateManual: (manualId: string, docUrl: string, notes?: string) =>
    request<ManualRecordItem>(`/manuals/${encodeURIComponent(manualId)}`, 'PUT', {
      doc_url: docUrl,
      notes,
    }),
  resetManual: (manualId: string) =>
    request<ManualRecordItem>(`/manuals/${encodeURIComponent(manualId)}/reset`, 'POST'),
  checkManualsHealth: (payload: { manual_ids?: string[] | null; limit?: number }) =>
    request<ManualHealthCheckResponse>('/manuals/check-health', 'POST', payload),
  bulkResolveManualsWithAi: (payload: {
    manual_ids?: string[] | null;
    higher_priority_only?: boolean;
    provider: string;
    api_key?: string | null;
    base_url?: string | null;
    llm_model?: string | null;
    dry_run?: boolean;
    limit?: number;
  }) => request<BulkManualAiResolveResponse>('/manuals/bulk-ai-resolve', 'POST', { ...payload, source_order: loadManualSourceOrder() }),
  applyManualAiUpdates: (payload: ApplyManualAiUpdates) =>
    request<BulkManualAiResolveResponse>('/manuals/apply-ai-updates', 'POST', payload),

  // SEC-01: Access, Auth, Secrets Vault, Audit Log & Secret-safe Export
  exportModelJson: (twinId: string) => request<InfraModel>(`/twins/${twinId}/model/export-json`),
  getAccessStatus: (projectId?: string) =>
    request<AccessStatus>(
      projectId ? `/access/status?project_id=${encodeURIComponent(projectId)}` : '/access/status'
    ),
  login: (username: string, password: string) =>
    request<{ access_token: string; token_type: string; expires_at: string; user: AccessStatus['actor'] }>(
      '/auth/login',
      'POST',
      { username, password }
    ),
  logout: () => request<{ status: string }>('/auth/logout', 'POST'),
  listUsers: () => request<UserAccount[]>('/auth/users'),
  createUser: (payload: { username: string; display_name: string; password: string; global_role: 'admin' | 'member' }) =>
    request<UserAccount>('/auth/users', 'POST', payload),
  listProjectMembers: (projectId: string) =>
    request<ProjectMember[]>(`/projects/${projectId}/members`),
  upsertProjectMember: (projectId: string, userId: string, role: ProjectRole) =>
    request<ProjectMember>(`/projects/${projectId}/members`, 'PUT', { user_id: userId, role }),
  removeProjectMember: (projectId: string, userId: string) =>
    request<void>(`/projects/${projectId}/members/${userId}`, 'DELETE'),
  listSecrets: (projectId?: string) =>
    request<SecretMeta[]>(projectId ? `/secrets?project_id=${encodeURIComponent(projectId)}` : '/secrets'),
  createSecret: (payload: {
    name: string;
    kind: SecretMeta['kind'];
    project_id: string | null;
    description: string;
    value: string;
  }) => request<SecretMeta>('/secrets', 'POST', payload),
  rotateSecret: (secretId: string, value: string, description?: string) =>
    request<SecretMeta>(`/secrets/${secretId}/rotate`, 'PUT', { value, description }),
  deleteSecret: (secretId: string) => request<void>(`/secrets/${secretId}`, 'DELETE'),
  listAuditLogs: (params?: { project_id?: string; action?: string; outcome?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.project_id) qs.set('project_id', params.project_id);
    if (params?.action) qs.set('action', params.action);
    if (params?.outcome) qs.set('outcome', params.outcome);
    if (params?.limit) qs.set('limit', String(params.limit));
    const qstr = qs.toString();
    return request<AuditLogEntry[]>(`/audit-logs${qstr ? `?${qstr}` : ''}`);
  },
  verifyAuditChain: () => request<AuditChainVerifyReport>('/audit-logs/verify'),

  // LOG-03 (INFRA-29): Event Explorer (Technical, Security, Audit)
  getEventExplorerMeta: () => request<EventExplorerMeta>('/events/meta'),
  listEvents: (params?: EventExplorerQueryParams, options?: { signal?: AbortSignal }) => {
    const qs = new URLSearchParams();
    if (params?.tab) qs.set('tab', params.tab);
    if (params?.from_time) qs.set('from_time', params.from_time);
    if (params?.to_time) qs.set('to_time', params.to_time);
    if (params?.level) qs.set('level', params.level);
    if (params?.category) qs.set('category', params.category);
    if (params?.outcome) qs.set('outcome', params.outcome);
    if (params?.action) qs.set('action', params.action);
    if (params?.actor_id) qs.set('actor_id', params.actor_id);
    if (params?.actor_type) qs.set('actor_type', params.actor_type);
    if (params?.project_id) qs.set('project_id', params.project_id);
    if (params?.component_id) qs.set('component_id', params.component_id);
    if (params?.snapshot_id) qs.set('snapshot_id', params.snapshot_id);
    if (params?.change_id) qs.set('change_id', params.change_id);
    if (params?.correlation_id) qs.set('correlation_id', params.correlation_id);
    if (params?.q) qs.set('q', params.q);
    if (params?.order) qs.set('order', params.order);
    if (params?.limit) qs.set('limit', String(params.limit));
    if (params?.cursor) qs.set('cursor', params.cursor);
    const qstr = qs.toString();
    return request<EventExplorerResponse>(`/events${qstr ? `?${qstr}` : ''}`, 'GET', undefined, options?.signal);
  },
  getEventDetail: (eventId: string, options?: { signal?: AbortSignal }) =>
    request<EventExplorerItem>(`/events/${encodeURIComponent(eventId)}`, 'GET', undefined, options?.signal),
  getCorrelatedEvents: (correlationId: string, limit = 200, options?: { signal?: AbortSignal }) =>
    request<EventCorrelationResponse>(
      `/events/correlations/${encodeURIComponent(correlationId)}?limit=${encodeURIComponent(String(limit))}`,
      'GET',
      undefined,
      options?.signal
    ),
  exportEvents: (format: 'json' | 'csv', params?: EventExplorerQueryParams) => {
    const qs = new URLSearchParams();
    qs.set('format', format);
    if (params?.tab) qs.set('tab', params.tab);
    if (params?.from_time) qs.set('from_time', params.from_time);
    if (params?.to_time) qs.set('to_time', params.to_time);
    if (params?.level) qs.set('level', params.level);
    if (params?.category) qs.set('category', params.category);
    if (params?.outcome) qs.set('outcome', params.outcome);
    if (params?.action) qs.set('action', params.action);
    if (params?.actor_id) qs.set('actor_id', params.actor_id);
    if (params?.actor_type) qs.set('actor_type', params.actor_type);
    if (params?.project_id) qs.set('project_id', params.project_id);
    if (params?.component_id) qs.set('component_id', params.component_id);
    if (params?.snapshot_id) qs.set('snapshot_id', params.snapshot_id);
    if (params?.change_id) qs.set('change_id', params.change_id);
    if (params?.correlation_id) qs.set('correlation_id', params.correlation_id);
    if (params?.q) qs.set('q', params.q);
    if (params?.order) qs.set('order', params.order);
    if (params?.limit) qs.set('limit', String(params.limit));
    return requestText(`/events/export?${qs.toString()}`);
  },

  // DOM-02 & DOM-03: Logical Organization, Dimensions & 3-valued SecurityContext
  listDeploymentStages: (projectId: string, includeDefaults = false) =>
    request<DeploymentStageItem[]>(
      `/projects/${projectId}/deployment-stages${includeDefaults ? '?include_defaults=true' : ''}`
    ),
  seedDeploymentStages: (projectId: string) =>
    request<DeploymentStageItem[]>(`/projects/${projectId}/deployment-stages/seed-defaults`, 'POST'),
  listSystems: (projectId: string) => request<SystemItem[]>(`/projects/${projectId}/systems`),
  listApplications: (projectId: string) => request<ApplicationItem[]>(`/projects/${projectId}/applications`),
  listDeployments: (projectId: string) => request<DeploymentItem[]>(`/projects/${projectId}/deployments`),
  listApplicationEnvironments: (projectId: string) =>
    request<ApplicationEnvironmentView[]>(`/projects/${projectId}/application-environments`),
  listLocations: (projectId: string) => request<LocationItem[]>(`/projects/${projectId}/locations`),
  listResourceGroups: (projectId: string) => request<ResourceGroupItem[]>(`/projects/${projectId}/resource-groups`),
  listSecurityZones: (projectId: string) => request<SecurityZoneItem[]>(`/projects/${projectId}/security-zones`),
  listDimensionMemberships: (projectId: string) =>
    request<DimensionMembershipItem[]>(`/projects/${projectId}/dimension-memberships`),
  getTwinSecurityContext: (twinId: string) =>
    request<TwinSecurityContextResponse>(`/twins/${twinId}/security-context`),

  // VIEW-MS-A: Presentation Layout (revision-free) & View/Layer/Overlay/Preference APIs
  saveTwinLayout: (
    twinId: string,
    positions: Record<string, Position>,
    options?: { keepalive?: boolean }
  ) =>
    request<{ twin_id: string; project_id: string; revision: number; updated_count: number }>(
      `/twins/${twinId}/layout`,
      'PUT',
      { positions },
      options
    ),
  listLayers: (projectId: string) => request<LayerDefinitionItem[]>(`/projects/${projectId}/layers`),
  createLayer: (projectId: string, payload: LayerDefinitionPayload & Pick<LayerDefinitionItem, 'key' | 'scope'>) =>
    request<LayerDefinitionItem>(`/projects/${projectId}/layers`, 'POST', payload),
  updateLayer: (projectId: string, layerId: string, payload: LayerDefinitionPayload) =>
    request<LayerDefinitionItem>(`/projects/${projectId}/layers/${layerId}`, 'PUT', payload),
  listLayerMemberships: (projectId: string, layerId: string) =>
    request<LayerMembership[]>(`/projects/${projectId}/layers/${layerId}/memberships`),
  setLayerMembership: (projectId: string, layerId: string, componentUid: string, mode: LayerMembership['mode']) =>
    request<LayerMembership>(
      `/projects/${projectId}/layers/${layerId}/memberships`, 'POST', { component_uid: componentUid, mode }
    ),
  deleteLayerMembership: (projectId: string, layerId: string, componentUid: string) =>
    request<void>(`/projects/${projectId}/layers/${layerId}/memberships/${encodeURIComponent(componentUid)}`, 'DELETE'),
  listOverlays: (projectId: string) => request<OverlayDefinitionItem[]>(`/projects/${projectId}/overlays`),
  listViews: (projectId: string) => request<ViewDefinitionItem[]>(`/projects/${projectId}/views`),
  getViewDetail: (projectId: string, viewId: string) =>
    request<ViewDefinitionItem>(`/projects/${projectId}/views/${viewId}`),
  createView: (
    projectId: string,
    payload: {
      key: string;
      name: string;
      twin_id?: string | null;
      view_mode?: 'live' | 'snapshot' | 'simulation' | 'comparison';
      perspective?:
        | 'architecture'
        | 'environment'
        | 'location'
        | 'security'
        | 'cloud'
        | 'business'
        | 'ownership'
        | 'custom';
      scope?: 'private' | 'project' | 'org';
      snapshot_id?: string | null;
      simulation_run_id?: string | null;
      description?: string;
      config?: Record<string, unknown>;
      is_default?: boolean;
    }
  ) => request<ViewDefinitionItem>(`/projects/${projectId}/views`, 'POST', payload),
  updateView: (
    projectId: string,
    viewId: string,
    payload: {
      expected_view_version: number;
      name: string;
      view_mode?: 'live' | 'snapshot' | 'simulation' | 'comparison';
      perspective?:
        | 'architecture'
        | 'environment'
        | 'location'
        | 'security'
        | 'cloud'
        | 'business'
        | 'ownership'
        | 'custom';
      scope?: 'private' | 'project' | 'org' | null;
      snapshot_id?: string | null;
      simulation_run_id?: string | null;
      description?: string;
      config?: Record<string, unknown>;
      is_default?: boolean;
    }
  ) => request<ViewDefinitionItem>(`/projects/${projectId}/views/${viewId}`, 'PUT', payload),
  deleteView: (projectId: string, viewId: string) =>
    request<void>(`/projects/${projectId}/views/${viewId}`, 'DELETE'),
  duplicateView: (
    projectId: string,
    viewId: string,
    payload: { key?: string; name?: string; scope?: 'private' | 'project' | 'org' } = {}
  ) =>
    request<ViewDefinitionItem>(
      `/projects/${projectId}/views/${viewId}/duplicate`,
      'POST',
      payload
    ),
  shareView: (
    projectId: string,
    viewId: string,
    payload: { expected_view_version: number; scope: 'private' | 'project' | 'org' }
  ) =>
    request<ViewDefinitionItem>(
      `/projects/${projectId}/views/${viewId}/share`,
      'POST',
      payload
    ),
  setDefaultView: (projectId: string, viewId: string) =>
    request<UserViewPreferenceItem>(
      `/projects/${projectId}/views/${viewId}/set-default`,
      'POST'
    ),
  exportView: (projectId: string, viewId: string) =>
    request<{
      schema_version: string;
      view?: Record<string, unknown>;
      views: Record<string, unknown>[];
      layers: Record<string, unknown>[];
      overlays: Record<string, unknown>[];
    }>(`/projects/${projectId}/views/${viewId}/export`),
  importViewBundle: (
    projectId: string,
    payload: {
      schema_version: '1.0';
      views: Record<string, unknown>[];
      layers?: Record<string, unknown>[];
      overlays?: Record<string, unknown>[];
    }
  ) =>
    request<{
      layers_created: number;
      overlays_created: number;
      views_created: number;
    }>(`/projects/${projectId}/views/import`, 'POST', payload),
  getViewLayout: (projectId: string, viewId: string) =>
    request<ViewLayoutResponse>(
      `/projects/${projectId}/views/${viewId}/layout`
    ),
  saveViewLayout: (projectId: string, viewId: string, entries: ViewLayoutEntryItem[]) =>
    request<ViewLayoutResponse>(
      `/projects/${projectId}/views/${viewId}/layout`,
      'PUT',
      { entries }
    ),
  patchViewLayout: (
    projectId: string,
    viewId: string,
    payload: {
      entries?: {
        component_uid: string;
        x?: number;
        y?: number;
        width?: number | null;
        height?: number | null;
        collapsed?: boolean;
        locked?: boolean;
        expected_layout_version?: number;
      }[];
      remove_component_uids?: string[];
      camera?: { x: number; y: number; zoom: number };
      layout_algorithm?: LayoutAlgorithm;
    }
  ) =>
    request<ViewLayoutResponse>(
      `/projects/${projectId}/views/${viewId}/layout`,
      'PATCH',
      payload
    ),
  resetViewLayout: (projectId: string, viewId: string) =>
    request<void>(`/projects/${projectId}/views/${viewId}/layout`, 'DELETE'),
  getViewPreferences: (projectId: string) =>
    request<UserViewPreferenceItem>(`/projects/${projectId}/view-preferences`),
  saveViewPreferences: (projectId: string, payload: Omit<UserViewPreferenceItem, 'id' | 'project_id' | 'user_id'>) =>
    request<UserViewPreferenceItem>(`/projects/${projectId}/view-preferences`, 'PUT', payload),

  // VIEW-MS-B: Built-in 11 Layers Registry, Clone & Server-side Visibility Resolver
  getBuiltinLayers: () => request<BuiltinLayersRegistryResponse>('/views/builtin-layers'),
  cloneBuiltinLayer: (
    projectId: string,
    builtinKey: string,
    payload: { key?: string; name?: string; scope?: 'private' | 'project' | 'org' } = {}
  ) => request<LayerDefinitionItem>(`/projects/${projectId}/layers/clone-builtin/${encodeURIComponent(builtinKey)}`, 'POST', payload),
  resolveTwinVisibility: (projectId: string, twinId: string, payload: Record<string, unknown>) =>
    request<Record<string, unknown>>(`/projects/${projectId}/twins/${twinId}/visibility/resolve`, 'POST', payload),

  // VIEW-MS-C1: Built-in 21 Analytical Overlays Registry, Clone & Server-side Evaluator
  getBuiltinOverlays: () => request<BuiltinOverlaysRegistryResponse>('/views/builtin-overlays'),
  cloneBuiltinOverlay: (
    projectId: string,
    builtinKey: string,
    payload: { key?: string; name?: string; scope?: 'private' | 'project' | 'org' } = {}
  ) =>
    request<OverlayDefinitionItem>(
      `/projects/${projectId}/overlays/clone-builtin/${encodeURIComponent(builtinKey)}`,
      'POST',
      payload
    ),
  evaluateTwinOverlay: (projectId: string, twinId: string, overlayKey: string) =>
    request<Record<string, unknown>>(`/projects/${projectId}/twins/${twinId}/overlays/evaluate`, 'POST', {
      overlay_key: overlayKey,
    }),

  // VIEW-MS-C2: Built-in 11 View Presets & Multidimensional Simulation Visualization Contract
  getBuiltinPresets: () => request<BuiltinPresetsRegistryResponse>('/views/builtin-presets'),
  cloneBuiltinPreset: (
    projectId: string,
    builtinKey: string,
    payload: { key?: string; name?: string; twin_id?: string | null; scope?: 'private' | 'project' | 'org' } = {}
  ) =>
    request<ViewDefinitionItem>(
      `/projects/${projectId}/views/clone-builtin/${encodeURIComponent(builtinKey)}`,
      'POST',
      payload
    ),
  visualizeTwinSimulation: (
    projectId: string,
    twinId: string,
    payload: {
      simulation_kind: 'attack' | 'failure';
      scope_mode?: SimulationScopeMode;
      confirmed_view_scope?: boolean;
      boundary_policy?: SimulationBoundaryPolicy;
      visible_component_ids?: string[];
      visibility_by_component_id?: Record<string, 'visible' | 'ghost' | 'hidden'>;
      snapshot_id?: string | null;
      expected_revision?: number | null;
      expected_snapshot_id?: string | null;
      include_raw_result?: boolean;
      entry_component_ids?: string[];
      attack_profile?: 'opportunistic' | 'ransomware' | 'apt_data_exfiltration' | 'supply_chain_insider';
      attacker_skill?: 'low' | 'medium' | 'high' | 'nation_state';
      failed_component_ids?: string[];
      failure_mode?: 'crash_outage' | 'hardware_destruction' | 'degradation_50pct' | 'network_partition' | 'data_corruption';
      duration_hours?: number | null;
      ha_works?: boolean | null;
      failover_works?: boolean;
      replication_works?: boolean | null;
    }
  ) =>
    request<SimulationVisualizeResponse>(
      `/projects/${projectId}/twins/${twinId}/simulations/visualize`,
      'POST',
      payload
    ),

  // INFRA-329: Role-Based Workspaces
  getBuiltinWorkspaces: () => request<BuiltinWorkspacesRegistryResponse>('/workspaces/builtin'),
  getWorkspacePreferences: (projectId?: string) => {
    const qs = projectId ? `?project_id=${encodeURIComponent(projectId)}` : '';
    return request<WorkspacePreferencesResponse>(`/workspaces/preferences${qs}`);
  },
  updateWorkspacePreferences: (payload: {
    preferred_professional_role?: string | null;
    global_workspace_key?: string | null;
    restore_last_workspace?: boolean;
    last_used_workspace_key?: string | null;
    project_id?: string | null;
    project_workspace_key?: string | null;
    clear_project_workspace?: boolean;
    clear_global_workspace?: boolean;
    org_default_workspace_key?: string | null;
  }) => request<WorkspacePreferencesResponse>('/workspaces/preferences', 'PUT', payload),

  // INFRA-390: Central 7-Scope Settings Architecture
  getEffectiveSettings: (params?: {
    project_id?: string;
    workspace_key?: string;
    simulation_id?: string;
    snapshot_id?: string;
  }) => {
    const sp = new URLSearchParams();
    if (params?.project_id) sp.set('project_id', params.project_id);
    if (params?.workspace_key) sp.set('workspace_key', params.workspace_key);
    if (params?.simulation_id) sp.set('simulation_id', params.simulation_id);
    if (params?.snapshot_id) sp.set('snapshot_id', params.snapshot_id);
    const qs = sp.toString() ? `?${sp.toString()}` : '';
    return request<EffectiveSettingsResponse>(`/settings/effective${qs}`);
  },
  upsertSettingEntry: (payload: {
    scope: SettingScope;
    scope_id?: string;
    key: string;
    value: unknown;
  }) => request<Record<string, unknown>>('/settings/entries', 'PUT', payload),
  deleteSettingEntry: (params: { scope: SettingScope; scope_id?: string; key: string }) => {
    const sp = new URLSearchParams({
      scope: params.scope,
      scope_id: params.scope_id ?? 'global',
      key: params.key,
    });
    return request<void>(`/settings/entries?${sp.toString()}`, 'DELETE');
  },
  pinSnapshotSettings: (snapshotId: string, projectId?: string) => {
    const qs = projectId ? `?project_id=${encodeURIComponent(projectId)}` : '';
    return request<{ snapshot_id: string; pinned_settings_count: number }>(
      `/settings/snapshots/${encodeURIComponent(snapshotId)}/pin${qs}`,
      'POST'
    );
  },

  // ADR-016: Behavioral Actor Simulation (BAS) persistent libraries & scenarios
  listSignals: (
    projectId: string,
    params?: { scope?: BehavioralLibraryScope; kind?: SignalKind; q?: string; include_builtin?: boolean }
  ) => {
    const sp = new URLSearchParams();
    if (params?.scope) sp.set('scope', params.scope);
    if (params?.kind) sp.set('kind', params.kind);
    if (params?.q) sp.set('q', params.q);
    if (params?.include_builtin !== undefined) sp.set('include_builtin', String(params.include_builtin));
    const qs = sp.toString() ? `?${sp.toString()}` : '';
    return request<SignalDefinitionItem[]>(`/projects/${projectId}/signals${qs}`);
  },
  createSignal: (projectId: string, payload: SignalCreatePayload) =>
    request<SignalDefinitionItem>(`/projects/${projectId}/signals`, 'POST', payload),
  updateSignal: (projectId: string, signalId: string, payload: Partial<SignalCreatePayload>) =>
    request<SignalDefinitionItem>(`/projects/${projectId}/signals/${encodeURIComponent(signalId)}`, 'PATCH', payload),
  deleteSignal: (projectId: string, signalId: string) =>
    request<void>(`/projects/${projectId}/signals/${encodeURIComponent(signalId)}`, 'DELETE'),
  cloneSignal: (projectId: string, signalId: string, payload: BehavioralLibraryClonePayload = {}) =>
    request<SignalDefinitionItem>(
      `/projects/${projectId}/signals/${encodeURIComponent(signalId)}/clone`,
      'POST',
      payload
    ),

  listBehaviorFlows: (
    projectId: string,
    params?: { scope?: BehavioralLibraryScope; flow_kind?: BehaviorFlowKind; q?: string; include_builtin?: boolean }
  ) => {
    const sp = new URLSearchParams();
    if (params?.scope) sp.set('scope', params.scope);
    if (params?.flow_kind) sp.set('flow_kind', params.flow_kind);
    if (params?.q) sp.set('q', params.q);
    if (params?.include_builtin !== undefined) sp.set('include_builtin', String(params.include_builtin));
    const qs = sp.toString() ? `?${sp.toString()}` : '';
    return request<BehaviorFlowItem[]>(`/projects/${projectId}/behavior-flows${qs}`);
  },
  createBehaviorFlow: (projectId: string, payload: BehaviorFlowCreatePayload) =>
    request<BehaviorFlowItem>(`/projects/${projectId}/behavior-flows`, 'POST', payload),
  updateBehaviorFlow: (projectId: string, flowId: string, payload: Partial<BehaviorFlowCreatePayload>) =>
    request<BehaviorFlowItem>(`/projects/${projectId}/behavior-flows/${encodeURIComponent(flowId)}`, 'PATCH', payload),
  deleteBehaviorFlow: (projectId: string, flowId: string) =>
    request<void>(`/projects/${projectId}/behavior-flows/${encodeURIComponent(flowId)}`, 'DELETE'),
  cloneBehaviorFlow: (projectId: string, flowId: string, payload: BehavioralLibraryClonePayload = {}) =>
    request<BehaviorFlowItem>(
      `/projects/${projectId}/behavior-flows/${encodeURIComponent(flowId)}/clone`,
      'POST',
      payload
    ),
  previewBehaviorFlow: (projectId: string, payload: BehaviorFlowPreviewPayload) =>
    request<BehaviorFlowPreviewResponse>(
      `/projects/${projectId}/behavior-flows/evaluate-preview`,
      'POST',
      payload
    ),

  listActors: (
    projectId: string,
    params?: { scope?: BehavioralLibraryScope; archetype?: ActorArchetype; q?: string; include_builtin?: boolean }
  ) => {
    const sp = new URLSearchParams();
    if (params?.scope) sp.set('scope', params.scope);
    if (params?.archetype) sp.set('archetype', params.archetype);
    if (params?.q) sp.set('q', params.q);
    if (params?.include_builtin !== undefined) sp.set('include_builtin', String(params.include_builtin));
    const qs = sp.toString() ? `?${sp.toString()}` : '';
    return request<ActorDefinitionItem[]>(`/projects/${projectId}/actors${qs}`);
  },
  createActor: (projectId: string, payload: ActorCreatePayload) =>
    request<ActorDefinitionItem>(`/projects/${projectId}/actors`, 'POST', payload),
  updateActor: (projectId: string, actorId: string, payload: Partial<ActorCreatePayload>) =>
    request<ActorDefinitionItem>(`/projects/${projectId}/actors/${encodeURIComponent(actorId)}`, 'PATCH', payload),
  deleteActor: (projectId: string, actorId: string) =>
    request<void>(`/projects/${projectId}/actors/${encodeURIComponent(actorId)}`, 'DELETE'),
  cloneActor: (projectId: string, actorId: string, payload: BehavioralLibraryClonePayload = {}) =>
    request<ActorDefinitionItem>(
      `/projects/${projectId}/actors/${encodeURIComponent(actorId)}/clone`,
      'POST',
      payload
    ),

  listBehavioralScenarios: (projectId: string) =>
    request<BehavioralScenarioItem[]>(`/projects/${projectId}/behavioral-scenarios`),
  createBehavioralScenario: (projectId: string, payload: BehavioralScenarioCreatePayload) =>
    request<BehavioralScenarioItem>(`/projects/${projectId}/behavioral-scenarios`, 'POST', payload),
  updateBehavioralScenario: (
    projectId: string,
    scenarioId: string,
    payload: Partial<BehavioralScenarioCreatePayload>
  ) =>
    request<BehavioralScenarioItem>(
      `/projects/${projectId}/behavioral-scenarios/${encodeURIComponent(scenarioId)}`,
      'PATCH',
      payload
    ),
  deleteBehavioralScenario: (projectId: string, scenarioId: string) =>
    request<void>(`/projects/${projectId}/behavioral-scenarios/${encodeURIComponent(scenarioId)}`, 'DELETE'),

  // ADR-016 Phase 2: BAS Catalog, Signal Preview & Execution Engine
  getBehavioralCatalog: (projectId: string) =>
    request<BehavioralCatalogResponse>(`/projects/${projectId}/behavioral/catalog`),
  previewSignal: (
    projectId: string,
    signalId: string,
    payload: {
      steps?: number;
      dt_sec?: number;
      seed?: number;
      consumer_id?: string;
      spec_override?: Record<string, unknown>;
      sharing_mode_override?: 'shared_signal' | 'independent_stream';
    } = {}
  ) =>
    request<SignalPreviewResponse>(
      `/projects/${projectId}/signals/${encodeURIComponent(signalId)}/preview`,
      'POST',
      payload
    ),
  executeBehavioralSimulation: (projectId: string, payload: BehavioralExecutePayload) =>
    request<BehavioralExecuteResponse>(
      `/projects/${projectId}/simulations/behavioral/execute`,
      'POST',
      payload
    ),
  runExperimentCAiSwarm: (projectId: string, seed = 42, durationSec = 120) =>
    request<ExperimentCAiSwarmResponse>(
      `/projects/${projectId}/simulations/behavioral/experiments/ai-swarm-cascade?seed=${seed}&duration_sec=${durationSec}`,
      'POST'
    ),
  getComponentBehavioralBindings: (
    projectId: string,
    componentId: string,
    componentUid?: string | null
  ) => {
    const qs = componentUid ? `?component_uid=${encodeURIComponent(componentUid)}` : '';
    return request<ComponentBehavioralBindingsResponse>(
      `/projects/${projectId}/components/${encodeURIComponent(componentId)}/behavioral-bindings${qs}`
    );
  },

  // Modular Simulation Events / Disruptions Library
  listSimulationEvents: (
    projectId: string,
    params?: {
      scope?: BehavioralLibraryScope;
      domain?: SimulationEventDomain;
      event_kind?: SimulationEventKind;
      severity?: SimulationEventSeverity;
      simulation_support?: SimulationEventSupportStatus;
      q?: string;
    }
  ) => {
    const sp = new URLSearchParams();
    if (params?.scope) sp.set('scope', params.scope);
    if (params?.domain) sp.set('domain', params.domain);
    if (params?.event_kind) sp.set('event_kind', params.event_kind);
    if (params?.severity) sp.set('severity', params.severity);
    if (params?.simulation_support) sp.set('simulation_support', params.simulation_support);
    if (params?.q) sp.set('q', params.q);
    const qs = sp.toString() ? `?${sp.toString()}` : '';
    return request<SimulationEventItem[]>(`/projects/${projectId}/simulation-events${qs}`);
  },
  getSimulationEventsCatalogMeta: (projectId: string) =>
    request<SimulationEventCatalogMetaResponse>(`/projects/${projectId}/simulation-events/catalog-meta`),
  getSimulationEvent: (projectId: string, eventId: string) =>
    request<SimulationEventItem>(`/projects/${projectId}/simulation-events/${encodeURIComponent(eventId)}`),
  createSimulationEvent: (projectId: string, payload: SimulationEventCreatePayload) =>
    request<SimulationEventItem>(`/projects/${projectId}/simulation-events`, 'POST', payload),
  updateSimulationEvent: (
    projectId: string,
    eventId: string,
    payload: Partial<SimulationEventCreatePayload>
  ) =>
    request<SimulationEventItem>(
      `/projects/${projectId}/simulation-events/${encodeURIComponent(eventId)}`,
      'PATCH',
      payload
    ),
  deleteSimulationEvent: (projectId: string, eventId: string) =>
    request<void>(`/projects/${projectId}/simulation-events/${encodeURIComponent(eventId)}`, 'DELETE'),
  cloneSimulationEvent: (
    projectId: string,
    eventId: string,
    payload: BehavioralLibraryClonePayload = {}
  ) =>
    request<SimulationEventItem>(
      `/projects/${projectId}/simulation-events/${encodeURIComponent(eventId)}/clone`,
      'POST',
      payload
    ),
  evaluateSimulationEvent: (
    projectId: string,
    eventId: string,
    payload: SimulationEventEvaluatePayload = {}
  ) =>
    request<SimulationEventEvaluationResponse>(
      `/projects/${projectId}/simulation-events/${encodeURIComponent(eventId)}/evaluate`,
      'POST',
      payload
    ),

  // Experimental Simulation Playground V2 (DO NOT MERGE)
  playgroundRunRetryStorm: (params?: Partial<RetryStormParams>) =>
    request<RetryStormComparisonResult>('/playground/experiments/retry-storm', 'POST', params ?? {}),
  playgroundV2Catalog: () => request<Record<string, unknown>>('/playground/v2/catalog'),
  playgroundV2EvaluateFunction: (payload: {
    spec: CustomExpressionSpec;
    seed?: number;
    sample_arg?: string | null;
    sample_min?: number;
    sample_max?: number;
    sample_steps?: number;
  }) => request<Record<string, unknown>>('/playground/v2/functions/evaluate', 'POST', payload),
  playgroundV2EvaluateCurve: (payload: { curve: CurveSpec; t_min?: number; t_max?: number; steps?: number }) =>
    request<{ curve_id: string; series: { t: number; value: number }[] }>('/playground/v2/curves/evaluate', 'POST', payload),
  playgroundV2ValidateBlueprint: (blueprint: BlueprintGraphSpec) =>
    request<Record<string, unknown>>('/playground/v2/blueprints/validate', 'POST', blueprint),
  playgroundV2EvaluateBlueprint: (payload: {
    blueprint: BlueprintGraphSpec;
    context?: Record<string, unknown>;
    custom_functions?: CustomExpressionSpec[];
    curves?: CurveSpec[];
    noise_library?: NamedNoiseSource[];
  }) => request<Record<string, unknown>>('/playground/v2/blueprints/evaluate', 'POST', payload),
  playgroundV2PreviewNoise: (source: NamedNoiseSource, steps = 120, consumerId = 'preview') =>
    request<Record<string, unknown>>('/playground/v2/noise/library/preview', 'POST', {
      source,
      steps,
      consumer_id: consumerId,
    }),
  playgroundV2PreviewRadar: (population: ActorPopulationV2, seed = 42) =>
    request<RadarSpectrum>('/playground/v2/radar/preview', 'POST', { population, seed }),
  playgroundV2Simulate: (scenario: PlaygroundScenarioV2) =>
    request<PlaygroundV2Result>('/playground/v2/simulate', 'POST', scenario),
  playgroundV2RunAdaptiveActors: (seed = 42, durationSec = 120) =>
    request<{ scenario: PlaygroundScenarioV2; result: PlaygroundV2Result }>(
      `/playground/v2/experiments/adaptive-actors?seed=${seed}&duration_sec=${durationSec}`,
      'POST'
    ),
  playgroundV2RunFaultIsolation: (seed = 42, durationSec = 120) =>
    request<{ scenario: PlaygroundScenarioV2; result: PlaygroundV2Result }>(
      `/playground/v2/experiments/fault-isolation?seed=${seed}&duration_sec=${durationSec}`,
      'POST'
    ),
};
