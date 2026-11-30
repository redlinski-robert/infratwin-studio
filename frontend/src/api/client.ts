import { loadManualSourceOrder } from '../utils/manualSources';
import type {
  AccessStatus,
  AiAssistRequest,
  AiAssistResult,
  AiResolveManualRequest,
  AiResolveManualResult,
  AnalysisReport,
  ApplyManualAiUpdates,
  AttackSimulationRequest,
  AttackSimulationResult,
  AuditLogEntry,
  BulkManualAiResolveResponse,
  ComponentSubtreeResponse,
  ComponentTypeDef,
  DiffResult,
  DiscoveryInput,
  DiscoveryInventoryChange,
  DiscoveryInventoryRelationshipChange,
  DiscoveryProbeRequest,
  DiscoveryProbeResult,
  EnvironmentDiffResult,
  FailureSimulationRequest,
  FailureSimulationResult,
  HierarchyProjectTree,
  IacExportFormat,
  IacExportResult,
  IacImportFormat,
  IacImportResult,
  ImpactResult,
  InfraModel,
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
  ProjectMember,
  ProjectRole,
  ProjectedGraph,
  ProxmoxComparison,
  ProxmoxInventoryLink,
  ProxmoxObservation,
  RelationshipTypeDef,
  SecretMeta,
  SecurityCatalogResponse,
  SecurityControlInstanceItem,
  SecurityDiffResponse,
  SecurityEvidenceItem,
  SecurityReportItem,
  SecurityVerificationTestItem,
  SnapshotSummary,
  TemplateFull,
  TemplateSummary,
  ThreatAssessmentDetail,
  ThreatAssessmentHeader,
  ThreatDiagramPayload,
  TrustBoundaryItem,
  TwinEntity,
  UserAccount,
  VulnerabilityCreatePayload,
  VulnerabilityItem,
  VulnerabilityListResponse,
  VulnerabilitySyncPayload,
  VulnerabilitySyncRun,
  WhatIfSimulationResponse,
} from '../types/infratwin';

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
  return headers;
}

function proxmoxObservationsPath(twinId: string, scopeId: string) {
  return `/discovery/twins/${encodeURIComponent(twinId)}/proxmox/${encodeURIComponent(scopeId)}/observations`;
}

async function request<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const res = await fetch('/api/v1' + path, {
    method,
    headers: authHeaders(body !== undefined),
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    let errData: { detail?: unknown } = { detail: res.statusText };
    try {
      errData = await res.json();
    } catch {
      // ignore non-JSON error
    }
    const detail = errData.detail;
    throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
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

export const api = {
  // Hierarchy
  getHierarchyTree: () => request<HierarchyProjectTree[]>('/hierarchy/tree'),
  listProjects: () => request<NamedEntity[]>('/projects'),
  createProject: (name: string, description = '') =>
    request<NamedEntity>('/projects', 'POST', { name, description }),
  updateProject: (id: string, name: string, description = '') =>
    request<NamedEntity>(`/projects/${id}`, 'PUT', { name, description }),
  deleteProject: (id: string) => request<void>(`/projects/${id}`, 'DELETE'),

  listEnvironments: (projectId: string) =>
    request<NamedEntity[]>(`/projects/${projectId}/environments`),
  createEnvironment: (projectId: string, name: string) =>
    request<NamedEntity>(`/projects/${projectId}/environments`, 'POST', { name }),
  renameEnvironment: (id: string, name: string) =>
    request<NamedEntity>(`/environments/${id}`, 'PUT', { name }),
  deleteEnvironment: (id: string) => request<void>(`/environments/${id}`, 'DELETE'),

  listTwins: (envId: string) => request<TwinEntity[]>(`/environments/${envId}/twins`),
  createTwin: (envId: string, name: string) =>
    request<TwinEntity>(`/environments/${envId}/twins`, 'POST', { name }),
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
  diffEnvironments: (baseEnvId: string, targetEnvId: string) =>
    request<EnvironmentDiffResult>(
      `/environments/${encodeURIComponent(baseEnvId)}/diff/${encodeURIComponent(targetEnvId)}`
    ),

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

  // Templates
  listTemplates: () => request<TemplateSummary[]>('/templates'),
  getTemplate: (key: string) => request<TemplateFull>(`/templates/${key}`),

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
  runFailureSimulation: (payload: FailureSimulationRequest) =>
    request<FailureSimulationResult>('/simulations/failure', 'POST', payload),

  // IaC Import & Export (Docker Compose, Kubernetes, Terraform, Native Component Config)
  importIac: (payload: { format: IacImportFormat; content: string; include_networks?: boolean }) =>
    request<IacImportResult>('/iac/import', 'POST', payload),
  exportIac: (payload: { model: InfraModel; format: IacExportFormat; component_id?: string | null }) =>
    request<IacExportResult>('/iac/export', 'POST', payload),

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
    only_broken_or_search?: boolean;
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
  getAccessStatus: () => request<AccessStatus>('/access/status'),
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
};
