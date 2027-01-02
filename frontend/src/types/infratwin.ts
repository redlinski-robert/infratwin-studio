export type PropValue = string | number | boolean;

export type RuntimeSubRole =
  | 'runtime'
  | 'metadata_db'
  | 'crypto'
  | 'plugin'
  | 'extension'
  | 'library'
  | 'operating_system'
  | 'kernel'
  | 'hypervisor'
  | 'container_runtime'
  | 'filesystem'
  | 'system_service'
  | 'driver'
  | 'cluster_manager'
  | 'management_service'
  | 'shell'
  | 'protocol';

export type StackRepresentation = 'embedded' | 'reference';

export type StackRelationKind =
  | 'bundled'
  | 'installed'
  | 'requires'
  | 'runs_on'
  | 'based_on'
  | 'uses';

export type StackOrigin = 'template' | 'manual' | 'discovered' | 'imported';

export type StackPatchLevel = 'up_to_date' | 'minor_lag' | 'outdated' | 'eol' | 'unknown';

export interface RuntimeStackItem {
  id: string;
  key: string;
  product_key?: string;
  name: string;
  role: RuntimeSubRole;
  version: string | null;
  product_version?: string | null;
  catalog_version?: number | null;
  representation?: StackRepresentation;
  component_ref?: string | null;
  component_ref_uid?: string | null;
  relation_kind?: StackRelationKind;
  origin?: StackOrigin;
  required?: boolean;
  enabled: boolean;
  patch_level: StackPatchLevel;
  version_constraint?: string | null;
  capabilities?: string[];
  cve_product?: string;
  port?: number;
  failure_note?: string;
  notes?: string;
}

export interface TechnologyKnownVersion {
  version: string;
  patch_level: StackPatchLevel;
  note?: string;
}

export interface TechnologyCatalogItem {
  product_key: string;
  name: string;
  default_role: RuntimeSubRole;
  category: string;
  standalone_component_type?: string | null;
  cve_product?: string | null;
  default_port?: number | null;
  installable: boolean;
  known_versions: TechnologyKnownVersion[];
  failure_note?: string | null;
}

export interface TechnologyCatalogResponse {
  schema_version: string;
  catalog_version: number;
  roles: Record<string, { label: string; label_en?: string; description?: string }>;
  relation_kinds: Record<string, { label: string; label_en?: string; description?: string }>;
  technologies: TechnologyCatalogItem[];
}

export interface TechnologyStackSpec {
  product_key: string;
  name: string;
  role: RuntimeSubRole;
  relation_kind: StackRelationKind;
  required: boolean;
  enabled: boolean;
  representation: StackRepresentation;
  when_product_version?: string | null;
  version_constraint?: string | null;
  capabilities?: string[];
  cve_product?: string | null;
  port?: number | null;
  failure_note?: string | null;
  notes?: string | null;
}

export interface ComponentRoleExtension {
  key: string;
  label_pl: string;
  label_en: string;
  capabilities: string[];
  additional_child_types: string[];
  additional_stack_items: TechnologyStackSpec[];
}

export interface VersionCompatibilityRule {
  product_version: string;
  stack_product_key: string;
  required_stack_version: string;
  severity: 'error' | 'warning' | 'info';
  message: string;
}

export interface ComponentTechnologyProfile {
  product_key: string;
  catalog_version: number;
  component_type_version: number;
  category?: string | null;
  profile_status: 'complete' | 'incomplete';
  incomplete_reason?: string | null;
  compatible_component_types: string[];
  capabilities: string[];
  requires_host_os: boolean;
  recommended_host_types: string[];
  managed_resources: string[];
  default_stack: TechnologyStackSpec[];
  optional_stack: TechnologyStackSpec[];
  optional_roles: ComponentRoleExtension[];
  version_compatibility_rules: VersionCompatibilityRule[];
}

export type BlueprintPinType = 'message' | 'dlx' | 'policy' | 'data' | 'route' | 'auth';

export type BlueprintPresetKey =
  | 'rabbitmq'
  | 'kafka'
  | 'cache'
  | 'database'
  | 'firewall'
  | 'web_proxy'
  | 'iam'
  | 'observability'
  | 'devops'
  | 'storage'
  | 'ai_analytics'
  | 'application'
  | 'platform'
  | 'generic';

export type BlueprintEditorTab = 'stack' | 'logical' | 'misconfigs' | 'iac' | 'sync' | 'business_flow';

export interface MisconfigCatalogItem {
  code: string;
  product_key?: string;
  title: string;
  severity: SeverityLevel;
  area: string;
  source_ref: string;
  detail: string;
  remediation: string;
  exploit_bonus: number;
  impact_types: string[];
  auto_hint?: string | null;
  doc_url?: string;
  default_doc_url?: string;
  is_custom?: boolean;
  is_builtin?: boolean;
  updated_at?: string | null;
}

export interface MisconfigurationRecord extends MisconfigCatalogItem {
  product_key: string;
  doc_url: string;
  default_doc_url: string;
  is_custom: boolean;
  is_builtin: boolean;
}

export interface MisconfigurationListResponse {
  stats: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    custom_count: number;
    products: string[];
    areas: string[];
  };
  items: MisconfigurationRecord[];
}

export interface MisconfigurationCreatePayload {
  code: string;
  product_key: string;
  title: string;
  severity: SeverityLevel;
  area: string;
  source_ref: string;
  detail: string;
  remediation: string;
  exploit_bonus: number;
  impact_types: string[];
  auto_hint?: string | null;
  doc_url: string;
}

export type MisconfigurationUpdatePayload = Partial<Omit<MisconfigurationCreatePayload, 'code'>>;

export type DiscoveryConnector =
  | 'ansible_facts'
  | 'rabbitmq_api'
  | 'proxmox_api'
  | 'kubernetes_api'
  | 'postgresql_metadata'
  | 'artifactory_api'
  | 'docker_api'
  | 'rest_json';

export interface DiscoveryChangeItem {
  id: string;
  scope:
    | 'property'
    | 'runtime_stack'
    | 'logical_group'
    | 'logical_node'
    | 'logical_wire'
    | 'logical_variable'
    | 'child_component'
    | 'child_relationship'
    | 'inventory_resource'
    | 'inventory_relationship';
  status: 'add' | 'conflict' | 'unchanged';
  label: string;
  field_key: string;
  current_display: string;
  discovered_display: string;
  payload: Record<string, unknown>;
  default_selected: boolean;
  impact_note: string;
}

export interface DiscoveryInput {
  mode: 'live_api' | 'payload';
  endpoint_url?: string | null;
  auth_type?: 'none' | 'basic' | 'bearer' | 'api_key';
  username?: string | null;
  password?: string | null;
  bearer_token?: string | null;
  verify_tls?: boolean;
  payload?: string | null;
}

export interface DiscoveryProbeRequest extends DiscoveryInput {
  component_id?: string | null;
  component_layout?: ComponentNode['layout'];
  component_type_key: string;
  component_type_version: number;
  connector: DiscoveryConnector;
  current_properties: Record<string, unknown>;
  current_runtime_stack: RuntimeStackItem[];
  current_logical_blueprint: LogicalBlueprint | null;
  current_children?: ComponentNode[];
  current_child_relationships?: RelationshipEdge[];
  current_components?: ComponentNode[];
}

export interface DiscoveryProbeResult {
  connector: DiscoveryConnector;
  source_summary: string;
  warnings?: string[];
  stats: {
    total: number;
    added: number;
    conflicts: number;
    unchanged: number;
  };
  changes: DiscoveryChangeItem[];
  discovered_children?: ComponentNode[];
  discovered_relationships?: RelationshipEdge[];
  proxmox_link_targets?: ProxmoxInventoryLinkTarget[];
}

export interface DiscoveryInventoryChange {
  before: ComponentNode | null;
  after: ComponentNode;
}

export interface DiscoveryInventoryRelationshipChange {
  before: RelationshipEdge | null;
  after: RelationshipEdge;
}

export interface ProxmoxInventoryLinkTarget {
  component: ComponentNode;
  parent_name: string | null;
  configuration: string;
}

export interface ProxmoxInventoryLink {
  before: ComponentNode;
  external_id: string;
}

export interface ProxmoxObservation {
  id: string;
  captured_at: string;
  model_revision: number;
  mode: DiscoveryInput['mode'];
  source_host: string | null;
  status: 'ok' | 'partial' | 'failed';
  resource_count: number;
  warnings: string[];
}

export interface ProxmoxComparisonRow {
  resource: string;
  component_id: string | null;
  external_id: string | null;
  field: 'resource' | 'cpu_cores' | 'memory_gb' | 'storage_gb' | 'version';
  desired: number | string | null;
  observed: number | string | null;
  status: 'same' | 'changed' | 'missing' | 'unplanned' | 'conflict';
}

export interface ProxmoxComparison {
  desired_revision: number;
  selected_id: string | null;
  history: ProxmoxObservation[];
  rows: ProxmoxComparisonRow[];
}

export type IacImportFormat =
  | 'auto'
  | 'docker_compose'
  | 'kubernetes'
  | 'terraform'
  | 'rabbitmq_definitions';

export type IacExportFormat = 'docker_compose' | 'kubernetes' | 'terraform' | 'component_config';

export type IacCompatibilityStatus =
  | 'SUPPORTED'
  | 'CONDITIONALLY_SUPPORTED'
  | 'UNSUPPORTED'
  | 'INSUFFICIENT_CONFIGURATION'
  | 'EXTERNAL_DEPENDENCY';

export type IacGenerationMode = 'compatible_only' | 'strict';

export type IacExportScopeType =
  | 'project'
  | 'component'
  | 'group'
  | 'application'
  | 'environment'
  | 'host'
  | 'vm'
  | 'compose_project';

export interface ComponentTypeIacProfile {
  tab_visible: boolean;
  container_capable: boolean;
  import_formats: Exclude<IacImportFormat, 'auto'>[];
  allow_auto_detect: boolean;
  default_import_format: IacImportFormat;
  export_formats: IacExportFormat[];
  default_export_format: IacExportFormat;
  native_config_supported: boolean;
  native_config_label: string | null;
  default_image_repository: string | null;
  image_source_trust: string | null;
}

export interface IacValidationCheck {
  artifact?: string;
  name: string;
  passed: boolean | null;
  status?: string;
  note?: string;
}

export interface IacReportIssue {
  code: string;
  severity?: string;
  component_id?: string | null;
  message: string;
}

export interface IacArtifactValidation {
  syntax_valid: boolean;
  semantic_valid: boolean;
  production_ready: boolean;
  readiness_note: string;
  warnings: IacReportIssue[];
  errors: IacReportIssue[];
  checks: IacValidationCheck[];
}

export interface IacArtifact {
  path: string;
  filename: string;
  format: IacExportFormat;
  language: string;
  boundary_id: string;
  boundary_label: string;
  scope_label?: string;
  component_ids: string[];
  service_count: number;
  content: string;
  validation: IacArtifactValidation;
}

export interface IacReportIncludedItem {
  id: string;
  component_uid?: string | null;
  name: string;
  type_key: string;
  component_class: string;
  deployment_mode: string;
  runtime_environment: string;
  compatibility_status: IacCompatibilityStatus;
  boundary_id: string;
  artifact_path?: string | null;
  image?: string | null;
  image_source?: string | null;
  resource_kind?: string | null;
}

export interface IacReportSkippedItem {
  id: string;
  component_uid?: string | null;
  name: string;
  type_key: string;
  component_class: string;
  deployment_mode: string;
  compatibility_status: IacCompatibilityStatus;
  reasons: string[];
  recommended_formats: string[];
  missing_requirements?: string[];
}

export interface IacExternalDependency {
  edge_id: string;
  source_id: string;
  source_name: string;
  target_id: string;
  target_name: string;
  target_type_key: string;
  target_class: string;
  relationship_type: string;
  dependency_category: string;
  boundary_crossing: boolean;
  reason: string;
}

export interface IacGenerationReport {
  format: IacExportFormat;
  mode: IacGenerationMode;
  status: 'generated' | 'partial' | 'blocked' | 'no_compatible_components';
  generator_version: string;
  scope: {
    scope_type: IacExportScopeType;
    scope_id?: string | null;
    scope_label: string;
    resolved_component_count: number;
    deployment_boundaries: { id: string; component_ids: string[] }[];
  };
  included_components: IacReportIncludedItem[];
  skipped_components: IacReportSkippedItem[];
  requires_configuration: IacReportSkippedItem[];
  external_dependencies: IacExternalDependency[];
  warnings: IacReportIssue[];
  errors: IacReportIssue[];
  artifacts: {
    path: string;
    filename: string;
    format: IacExportFormat;
    language: string;
    boundary_id: string;
    boundary_label: string;
    component_ids: string[];
    service_count: number;
    syntax_valid: boolean;
    semantic_valid: boolean;
  }[];
  validation: {
    syntax_valid: boolean;
    semantic_valid: boolean;
    production_ready: boolean;
    readiness_note: string;
    checks: IacValidationCheck[];
  };
  assumptions: IacReportIssue[];
  compatibility_matrix: Record<string, Record<string, IacCompatibilityStatus>>;
}

export interface IacEvaluateComponent {
  id: string;
  component_uid?: string | null;
  name: string;
  type_key: string;
  product_label: string;
  category: string;
  component_class: string;
  deployment_mode: string;
  deployment_mode_explicit: boolean;
  runtime_environment: string;
  version?: string | null;
  host_id?: string | null;
  host_name?: string | null;
  deployment_boundary_id: string;
  deployment_boundary_label: string;
  status: IacCompatibilityStatus;
  included_in_compatible_only: boolean;
  reasons: string[];
  missing_requirements: string[];
  assumptions: string[];
  warnings: string[];
  recommended_formats: string[];
  resolved_image?: string | null;
  image_source?: string | null;
  terraform_provider?: string | null;
  terraform_resource_type?: string | null;
  kubernetes_kind?: string | null;
  format_matrix: Record<string, IacCompatibilityStatus>;
}

export interface IacEvaluateResult {
  format: IacExportFormat;
  scope: {
    scope_type: IacExportScopeType;
    scope_id?: string | null;
    scope_label: string;
    resolved_component_count: number;
    warnings: string[];
    deployment_boundaries: { id: string; component_ids: string[] }[];
  };
  counts: Record<IacCompatibilityStatus, number>;
  can_generate_strict: boolean;
  can_generate_compatible_only: boolean;
  components: IacEvaluateComponent[];
  external_dependencies: IacExternalDependency[];
  startup_cycles: string[][];
  format_notes?: Record<string, string>;
}

export interface IacImportResult {
  format: string;
  model: InfraModel;
  logical_blueprint?: LogicalBlueprint;
  warnings: string[];
  summary: Record<string, string | number>;
}

export interface IacExportResult {
  format: IacExportFormat;
  mode?: IacGenerationMode;
  status?: 'generated' | 'partial' | 'blocked' | 'no_compatible_components';
  filename: string;
  language: string;
  code: string;
  artifacts?: IacArtifact[];
  report?: IacGenerationReport;
}

export interface BlueprintNode {
  id: string;
  kind: string;
  label: string;
  group: string;
  x: number;
  y: number;
  config: Record<string, PropValue>;
}

export interface BlueprintWire {
  id: string;
  source: string;
  target: string;
  pinType: BlueprintPinType;
  label?: string;
}

export interface BlueprintVariable {
  id: string;
  name: string;
  category: 'vhost' | 'channel' | 'policy' | 'user' | 'security';
  value: PropValue;
  hint?: string;
}

export interface LogicalBlueprint {
  preset: BlueprintPresetKey;
  groups: string[];
  nodes: BlueprintNode[];
  wires: BlueprintWire[];
  variables: BlueprintVariable[];
}

export interface CustomPortConfig {
  id: string;
  type: 'source' | 'target';
  position: 'top' | 'bottom' | 'left' | 'right';
  label: string;
  color?: string;
  preferredRelTypes?: string[];
}

export interface ComponentDependencyGroupProp {
  group_id: string;
  operator: DependencyGroupOperator;
  member_ids: string[];
  minimum_required?: number;
  quorum_size?: number;
  standby_ids?: string[];
  required?: boolean;
  allow_degraded_member?: boolean;
  weight?: number;
}

export interface DependencyGroupHighlightScope {
  consumerId: string;
  groupId: string;
  memberIds: string[];
  standbyIds: string[];
  edgeIds: string[];
}

export type ComponentPropValue =
  | PropValue
  | RuntimeStackItem[]
  | LogicalBlueprint
  | CustomPortConfig[]
  | ComponentDependencyGroupProp[]
  | string[]
  | Record<string, unknown>;

export interface SchemaField {
  type: 'string' | 'integer' | 'number' | 'boolean' | string;
  title?: string;
  description?: string;
  'x-unit'?: string;
  'x-profile'?: string;
  minimum?: number;
  maximum?: number;
  enum?: PropValue[];
  default?: PropValue;
}

export interface JsonSchema {
  type?: string;
  properties: Record<string, SchemaField>;
  required?: string[];
  additionalProperties?: boolean;
}

export interface ComponentVersionSpec {
  version: string;
  label: string;
  lifecycle: 'latest' | 'supported' | 'outdated' | 'eol';
  patch_level: StackPatchLevel;
  eol_date: string | null;
  release_year: number;
  requirements: Record<string, PropValue>;
  min_requirements: Record<string, number>;
  notes: string;
}

export type PresentationScope = 'main_graph' | 'blueprint_only' | 'both';

export interface HierarchyRules {
  allowed_parent_types?: string[];
  allowed_child_types?: string[];
  required_parent_roles?: Record<string, string> | string[];
  role_extensions?: Record<
    string,
    {
      allowed_child_types?: string[];
      capabilities?: string[];
    }
  >;
  default_parent_type?: string;
  group_field?: string;
  default_group?: string;
  propagate_failure_to_parent?: 'none' | 'degraded' | 'failed';
  propagate_vulns_to_parent?: boolean;
  propagate_misconfigs_to_parent?: boolean;
  default_rel_type?: string;
  pin_type?: BlueprintPinType;
  color?: string;
}

export interface ParentRollup {
  component_id: string;
  component_name: string;
  blueprint_domain: string | null;
  direct_child_count: number;
  total_descendant_count: number;
  child_counts_by_type: Record<string, number>;
  propagated_cve_count: number;
  propagated_cve_max_severity: VulnerabilitySeverity | null;
  propagated_cve_sources: string[];
  propagated_misconfig_count: number;
  propagated_misconfig_sources: string[];
  propagated_warning_count: number;
  propagated_error_count: number;
  propagated_health: 'healthy' | 'degraded' | 'failed';
  affected_children: string[];
  cross_blueprint_edge_count: number;
}

export interface VirtualMainEdge {
  id: string;
  source: string;
  source_name: string;
  target: string;
  target_name: string;
  primary_type_key: string;
  type_keys: string[];
  underlying_count: number;
  underlying_edges: {
    id: string;
    source: string;
    source_name: string;
    source_type: string;
    source_internal: boolean;
    target: string;
    target_name: string;
    target_type: string;
    target_internal: boolean;
    type_key: string;
  }[];
}

export interface ComponentSubtreeResponse {
  component: ComponentNode;
  blueprint_domain: string | null;
  hierarchy_rules: HierarchyRules;
  children: ComponentNode[];
  internal_relationships: RelationshipEdge[];
  external_relationships: (RelationshipEdge & {
    direction: 'incoming' | 'outgoing';
    local_component_id: string;
    local_component_name: string;
    remote_component_id: string;
    remote_component_name: string;
    remote_component_type: string;
    remote_parent_id: string | null;
    remote_root_id: string;
    remote_root_name: string;
    is_cross_blueprint: boolean;
  })[];
  rollup: ParentRollup | null;
}

export interface ComponentTypeDef {
  key: string;
  version: number;
  label: string;
  category: string;
  resource_role: 'provider' | 'consumer' | 'logical';
  presentation_scope?: PresentationScope;
  blueprint_domain?: string | null;
  hierarchy_rules?: HierarchyRules;
  schema: JsonSchema;
  versions?: ComponentVersionSpec[];
  doc_url?: string;
  iac_profile?: ComponentTypeIacProfile;
  technology_profile?: ComponentTechnologyProfile;
}

export interface RelationshipTypeDef {
  key: string;
  label: string;
  schema: JsonSchema;
}

export interface ComponentNode {
  id: string;
  component_uid?: string | null;
  name: string;
  type_key: string;
  type_version: number;
  parent_id?: string | null;
  properties: Record<string, ComponentPropValue>;
  layout: { x: number; y: number };
}

export type RelationshipFunctionCategory = 'resilience' | 'security' | 'traffic' | 'data' | 'ops';

export interface RelationshipFunctionItem {
  id: string;
  key: string;
  name: string;
  category: RelationshipFunctionCategory;
  enabled: boolean;
  params: Record<string, PropValue>;
}

export interface RabbitMQRoute {
  kind: 'binding' | 'dead_letter';
  routing_key: string | null;
}

export type EdgePropValue = PropValue | RelationshipFunctionItem[] | RabbitMQRoute[];

export interface Position {
  x: number;
  y: number;
}

export interface RelationshipEdge {
  id: string;
  relationship_uid?: string | null;
  source: string;
  target: string;
  type_key: string;
  properties: Record<string, EdgePropValue>;
}

export interface InfraModel {
  schema_version: '0.1';
  components: ComponentNode[];
  relationships: RelationshipEdge[];
}

export interface NamedEntity {
  id: string;
  name: string;
  description?: string;
}

export interface TwinEntity extends NamedEntity {
  project_id?: string;
  revision: number;
  graph_revision: number;
}

export interface SnapshotSummary extends NamedEntity {
  revision: number;
  created_at: string;
}

export interface MetricSum {
  known_sum: number;
  unknown_count: number;
}

export interface ProviderReport {
  id: string;
  name: string;
  type_key: string;
  capacity: Record<string, number | null>;
  has_declared_capacity?: Record<string, boolean>;
  direct_allocations: Record<string, MetricSum>;
  effective_allocations?: Record<string, MetricSum>;
  rolled_up_through?: Record<string, string[]>;
  utilization_pct: Record<string, number | null>;
  hosted_count: number;
  hosted_names: string[];
  business_process_count?: number;
  business_process_names?: string[];
  aggregate_peak_tps?: number;
}

export interface StorageGrowthItem {
  id: string;
  name: string;
  current_gb: number;
  storage_gb: number | null;
  base_monthly_growth_gb?: number;
  business_monthly_growth_gb?: number;
  monthly_growth_gb: number;
  projected_6m_gb: number;
  projected_12m_gb: number;
  projected_12m_peak_gb?: number;
  months_until_full: number | null;
  deficit_12m_gb?: number;
  estimated_expansion_cost_12m_pln?: number;
  driving_processes?: { id: string; name: string; gb_per_month: number }[];
}

export interface SpofCandidate {
  id: string;
  name: string;
  type_key: string;
  dependent_count: number;
  dependents: string[];
}

export interface CompatibilityIssue {
  severity: 'error' | 'warning' | 'info';
  code: string;
  component_id: string | null;
  message: string;
}

export interface CategoryCost {
  category: string;
  component_count: number;
  monthly_cost_pln: number;
  setup_cost_pln: number;
}

export interface BusinessProcessReport {
  id: string;
  name: string;
  type_key: string;
  type_label: string;
  business_owner: string;
  criticality: string;
  regulatory_regime: string;
  sla_target_pct: number | null;
  monthly_sla_budget_min: number | null;
  rto_target_minutes: number | null;
  rpo_target_minutes: number | null;
  max_tolerable_downtime_hours: number | null;
  supporting_it_count: number;
  supporting_it_names: string[];
  direct_monthly_cost_pln: number;
  allocated_it_monthly_cost_pln: number;
  total_process_monthly_cost_pln: number;
  effective_downtime_per_hour_pln: number;
  team_idle_cost_per_hour_pln: number;
  peak_downtime_per_hour_pln: number;
  peak_multiplier: number;
  avg_tps: number;
  peak_tps: number;
  estimated_monthly_data_gb: number;
  gaps_count: number;
  gaps: string[];
}

export interface AnalysisReport {
  root_provider_capacity: Record<string, MetricSum>;
  unhosted_consumer_demand: Record<string, MetricSum>;
  monthly_cost_pln: MetricSum;
  setup_cost_pln: MetricSum;
  annual_tco_pln: number;
  cost_by_category: CategoryCost[];
  providers: ProviderReport[];
  storage_growth_12m: StorageGrowthItem[];
  business_processes?: BusinessProcessReport[];
  business_summary?: {
    process_count: number;
    total_downtime_per_hour_pln: number;
    total_peak_downtime_per_hour_pln: number;
    total_business_growth_gb_per_month: number;
    total_storage_deficit_12m_gb: number;
    estimated_storage_expansion_cost_12m_pln: number;
  };
  spof_candidates: SpofCandidate[];
  graph_metrics: {
    component_count: number;
    main_component_count?: number;
    internal_resource_count?: number;
    relationship_count: number;
    virtual_main_edge_count?: number;
    provider_count: number;
    consumer_count: number;
    max_hosting_depth: number;
  };
  hierarchy_summary?: {
    main_component_count: number;
    internal_resource_count: number;
    virtual_main_edge_count: number;
    cross_blueprint_edge_count: number;
    domains_present: string[];
  };
  parent_rollups?: Record<string, ParentRollup>;
  virtual_main_edges?: VirtualMainEdge[];
  compatibility_issues: CompatibilityIssue[];
  warnings: string[];
  note: string;
}

export interface DiffChange {
  field: string;
  before: unknown;
  after: unknown;
}

export interface DiffResult {
  summary: {
    components_added: number;
    components_removed: number;
    components_modified: number;
    relationships_added: number;
    relationships_removed: number;
    relationships_modified: number;
  };
  deltas: {
    monthly_cost_pln: number;
    setup_cost_pln: number;
    cpu_cores: number;
    memory_gb: number;
    storage_gb: number;
  };
  components: {
    added: { id: string; name: string; type_key: string; parent_id?: string | null; parent_name?: string | null; is_internal?: boolean }[];
    removed: { id: string; name: string; type_key: string; parent_id?: string | null; parent_name?: string | null; is_internal?: boolean }[];
    modified: { id: string; name: string; type_key: string; parent_id?: string | null; parent_name?: string | null; is_internal?: boolean; changes: DiffChange[] }[];
  };
  relationships: {
    added: {
      id: string;
      source: string;
      source_name?: string;
      source_parent_name?: string | null;
      target: string;
      target_name?: string;
      target_parent_name?: string | null;
      is_cross_blueprint?: boolean;
      type_key: string;
    }[];
    removed: {
      id: string;
      source: string;
      source_name?: string;
      source_parent_name?: string | null;
      target: string;
      target_name?: string;
      target_parent_name?: string | null;
      is_cross_blueprint?: boolean;
      type_key: string;
    }[];
    modified: {
      id: string;
      source: string;
      source_name?: string;
      source_parent_name?: string | null;
      target: string;
      target_name?: string;
      target_parent_name?: string | null;
      is_cross_blueprint?: boolean;
      type_key: string;
      changes: DiffChange[];
    }[];
  };
}

export interface HierarchyProjectTree {
  id: string;
  name: string;
  description: string;
  twins: TwinEntity[];
}

export interface FailureSimPreset {
  case_id: string;
  variant_id: string;
  label: string;
  failed_component_ids: string[];
  failed_domain_ids: string[];
  failure_mode: FailureMode;
  propagation_model: PropagationModelId;
  ha_works: boolean;
  failover_works: boolean;
  replication_works: boolean;
  event_definition_id?: string | null;
  nonce?: number;
}

export interface CaseStudyTemplateMeta {
  case_id: string;
  case_version: string;
  variant_id: string;
  variant_label: string;
  organization: string;
  incident_date: string;
  infrastructure_category: string;
  failure_classification: string[];
  reconstruction_scope: 'full_documented' | 'partial_reconstruction' | 'abstract_reconstruction';
  completeness_status: 'complete' | 'partial' | 'abstract' | 'minimal';
  engine_support_status: 'FULLY_SUPPORTED' | 'PARTIALLY_SUPPORTED' | 'UNSUPPORTED';
  comparability_scope: string;
  variants_count: number;
  sources_count: number;
  assumptions_count: number;
  failure_sim_preset?: FailureSimPreset | null;
}

export interface TemplateSummary {
  key: string;
  name: string;
  description: string;
  category: string;
  component_count: number;
  relationship_count: number;
  case_study_meta?: CaseStudyTemplateMeta;
}

export interface TemplateFull extends TemplateSummary {
  model: InfraModel;
}

export type EmpiricalCheckStatus =
  | 'MATCH'
  | 'PARTIAL_MATCH'
  | 'MISMATCH'
  | 'INSUFFICIENT_DATA'
  | 'UNSUPPORTED'
  | 'NOT_EVALUATED';

export type EmpiricalProvenanceClass = 'OBSERVED' | 'DERIVED' | 'ASSUMED' | 'UNKNOWN';

export interface CaseStudySource {
  id: string;
  title: string;
  url: string;
  publisher: string;
  published_at: string;
  source_type: string;
  document_sections: string[];
  reliability_notes: string;
}

export interface CaseStudyVariantInfo {
  variant_id: string;
  label: string;
  template_key: string;
  incident_date: string;
  comparability_scope: string;
  description?: string;
  component_count: number;
  relationship_count: number;
  failure_sim_preset?: FailureSimPreset | null;
}

export interface CaseStudyDetail {
  metadata: {
    id: string;
    version: string;
    title: string;
    organization: string;
    incident_date: string;
    incident_end_date?: string | null;
    infrastructure_category: string;
    failure_classification: string[];
    reconstruction_scope: string;
    completeness_status: string;
    engine_support_status: string;
    engine_support_notes: string;
    summary: string;
  };
  bundle_digest: string;
  sources: CaseStudySource[];
  assumptions: {
    reconstruction_disclaimer: string;
    topology_simplifications: Array<{
      id: string;
      variant_id?: string | null;
      description: string;
      impact_on_validation: string;
      provenance: { provenance_class: EmpiricalProvenanceClass; confidence_level: string };
    }>;
    property_provenance: Array<{
      variant_id: string;
      target_kind: string;
      target_id: string;
      property_key: string;
      value: unknown;
      provenance: {
        provenance_class: EmpiricalProvenanceClass;
        justification: string;
        confidence_level: string;
      };
    }>;
    unknown_dependencies: Array<{
      id: string;
      variant_id: string;
      description: string;
      affected_components: string[];
      provenance: { provenance_class: EmpiricalProvenanceClass };
    }>;
  };
  variants: CaseStudyVariantInfo[];
  readme_markdown: string;
}

export interface CaseValidationCheckResult {
  check_id: string;
  variant_id: string;
  run_id: string;
  title: string;
  metric_type: string;
  status: EmpiricalCheckStatus;
  reason_code: string;
  rationale: string;
  predicted_value?: unknown;
  observed_value?: unknown;
  unit?: string | null;
  observed_provenance_class?: EmpiricalProvenanceClass | null;
  depends_on_assumptions: boolean;
  comparability_scope: string;
  details?: Record<string, unknown>;
}

export interface CaseValidationReport {
  case_id: string;
  case_version: string;
  title: string;
  organization: string;
  incident_date: string;
  reconstruction_scope: string;
  completeness_status: string;
  engine_support_status: string;
  app_version: string;
  compute_engine_version: string;
  bundle_digest: string;
  report_digest: string;
  executed_at_utc: string;
  source_model_unmutated: boolean;
  deterministic_verified: boolean;
  status_counts: Record<EmpiricalCheckStatus, number>;
  validation_coverage_pct: number;
  hard_regression_gates_passed: boolean;
  runs: Array<{
    run_id: string;
    variant_id: string;
    engine_track: string;
    affected_component_count: number;
    blast_radius_pct: number;
    weighted_blast_radius_pct?: number | null;
    weighted_blast_radius_presence?: string | null;
  }>;
  checks: CaseValidationCheckResult[];
  sensitivity?: {
    methodology_note: string;
    empirically_invariant_check_ids: string[];
    assumption_sensitive_check_ids: string[];
    scenarios: Array<{
      scenario_id: string;
      variant_id: string;
      label: string;
      kind: string;
      affected_component_count: number;
      affected_component_delta: number;
    }>;
  } | null;
}

export interface ImpactEntry {
  id: string;
  name: string;
  type_key: string;
  parent_id?: string | null;
  parent_name?: string | null;
  is_internal?: boolean;
  distance: number;
  paths: string[][];
}

export interface ImpactResult {
  source: 'postgresql';
  component_id: string;
  affected_components: ImpactEntry[];
  dependencies: ImpactEntry[];
}

export interface ProjectedGraph {
  revision: number;
  nodes: { id: string; name: string; type_key: string; type_version: number }[];
  edges: { id: string; source: string; target: string; type_key: string }[];
}

export type Selection = { kind: 'node' | 'edge'; id: string } | null;

export type WorkspaceTab =
  | 'editor'
  | 'inventory'
  | 'security_center'
  | 'attack'
  | 'failure'
  | 'playground'
  | 'events'
  | 'vulnerabilities'
  | 'misconfigurations'
  | 'manuals';

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type VulnerabilitySeverity = SeverityLevel | 'UNKNOWN';

export interface VulnerabilityItem {
  cve_id: string;
  sources: string[];
  title: string;
  description: string;
  product_key: string;
  vendor: string;
  product_name: string;
  affected_versions: string;
  cvss_score: number | null;
  severity: VulnerabilitySeverity;
  attack_vector: string;
  exploit_maturity: string;
  cisa_kev: boolean;
  ransomware_use: boolean;
  cwe_id: string | null;
  impact_types: string[];
  remediation: string;
  references: string[];
  published_at: string | null;
  updated_at: string | null;
  match_reason?: string;
  matched_product_key?: string;
  vulnerability_source?: 'component' | 'embedded_stack';
  stack_item_id?: string | null;
  stack_item_name?: string | null;
  stack_item_role?: string | null;
  stack_product_key?: string | null;
}

export interface VulnerabilitySyncRun {
  id: string;
  started_at: string | null;
  finished_at: string | null;
  status: string;
  sources_requested: string[];
  source_stats: Record<
    string,
    { status: string; fetched: number; upserted: number; error?: string }
  >;
  total_upserted: number;
  errors: string[];
}

export interface VulnerabilityListResponse {
  stats: {
    total: number;
    cisa_kev: number;
    critical: number;
    high: number;
    supported_products: string[];
  };
  items: VulnerabilityItem[];
  recent_syncs: VulnerabilitySyncRun[];
}

export interface VulnerabilityCreatePayload {
  cve_id: string;
  title: string;
  description: string;
  product_key: string;
  vendor: string;
  product_name: string;
  affected_versions: string;
  cvss_score: number | null;
  severity: VulnerabilitySeverity;
  attack_vector: 'NETWORK' | 'ADJACENT' | 'LOCAL' | 'PHYSICAL';
  exploit_maturity: 'kev_active' | 'poc_public' | 'theoretical';
  cisa_kev: boolean;
  ransomware_use: boolean;
  cwe_id?: string | null;
  impact_types: string[];
  remediation: string;
  references: string[];
  published_at?: string | null;
}

export interface VulnerabilitySyncPayload {
  sources: ('CISA_KEV' | 'NVD' | 'OSV')[];
  product_keys?: string[];
  max_per_product?: number;
}

export interface SecurityMisconfiguration {
  id: string;
  component_id: string;
  component_name: string;
  parent_id?: string | null;
  parent_name?: string | null;
  is_internal?: boolean;
  code: string;
  severity: SeverityLevel;
  title: string;
  detail: string;
  exploit_bonus: number;
  impact_types: string[];
}

export interface ComponentVulnMatch {
  component_id: string;
  component_name: string;
  type_key: string;
  parent_id?: string | null;
  parent_name?: string | null;
  is_internal?: boolean;
  version: string | null;
  patch_level: string | null;
  exposed_public: boolean;
  vulnerability_count: number;
  max_cvss: number | null;
  vulnerabilities: VulnerabilityItem[];
  propagated_from_children?: {
    child_count: number;
    cve_count: number;
    cve_max_severity: VulnerabilitySeverity | null;
    cve_sources: string[];
    misconfig_count: number;
    misconfig_sources: string[];
  };
}

export interface ModelVulnerabilityMatchResponse {
  summary: {
    total_matched_cves: number;
    critical_cves: number;
    high_cves: number;
    cisa_kev_cves: number;
    misconfiguration_count: number;
    vulnerable_components: number;
    security_posture_score: number;
  };
  components: ComponentVulnMatch[];
  misconfigurations: SecurityMisconfiguration[];
  parent_rollups?: Record<string, ParentRollup>;
}

export interface DataBreachEntry {
  component_id: string;
  component_name: string;
  data_classification: string;
  data_classification_label: string;
  sensitivity: number;
  total_records: number;
  exposed_records: number;
  records_source: string;
  cost_per_record_pln: number;
  cost_source: string;
  encryption_at_rest: boolean;
  breach_cost_pln: number;
}

export interface LegalPenaltyRegime {
  regime: string;
  name: string;
  affected_components: string[];
  expected_penalty_pln: number;
  max_penalty_pln: number;
  basis: string;
  rationale: string;
  formula?: string;
  severity_factor?: number;
  source?: 'declared' | 'calculated' | 'estimated';
}

export interface CostLedgerEntry {
  id: string;
  order: number;
  category:
    | 'downtime'
    | 'sla'
    | 'data_breach'
    | 'data_loss'
    | 'legal'
    | 'incident_response'
    | 'replacement'
    | 'reputation'
    | 'ransom'
    | string;
  category_label: string;
  component_id: string | null;
  component_name: string;
  title: string;
  formula: string;
  source: 'declared' | 'calculated' | 'estimated' | string;
  amount_pln: number;
  max_amount_pln: number | null;
  running_total_pln: number;
}

export interface LegalPenaltiesSummary {
  total_expected_pln: number;
  total_max_pln: number;
  regimes: LegalPenaltyRegime[];
  obligations: string[];
}

export type AttackProfile =
  | 'opportunistic'
  | 'ransomware'
  | 'apt_data_exfiltration'
  | 'supply_chain_insider';

export type AttackerSkill = 'low' | 'medium' | 'high' | 'nation_state';

export type CostModelKey = 'ponemon_ibm' | 'fair_ale' | 'conservative_direct' | 'worst_case_stress';

export interface CostModelMeta {
  key: CostModelKey;
  name: string;
  short_name: string;
  description: string;
  formula_summary: string;
}

export type AttackPathCriterionCategory =
  | 'topological'
  | 'security'
  | 'consequence'
  | 'economic'
  | 'composite'
  | 'resilience'
  | 'operational';

export type OptimizationDirection = 'minimize' | 'maximize';
export type CriterionAvailabilityStatus = 'available' | 'partially_available' | 'not_evaluated' | 'unavailable';
export type MetricPresence = 'available' | 'unavailable' | 'not_applicable' | 'unknown' | 'not_computed' | 'error';
export type PathValidationStatus = 'model_allowed' | 'conditional' | 'blocked' | 'topological_only';
export type MissingDataPolicy = 'renormalize_available' | 'exclude_incomplete' | 'penalize_missing';

export interface AttackPathMetricValue {
  criterion_id: string;
  value: number | null;
  presence: MetricPresence;
  unit: string;
  evaluation_method: string;
  provider_module: string;
  provenance: string[];
  assumptions: string[];
  warnings: string[];
  unavailable_reason?: string | null;
}

export interface CriterionDefinitionItem {
  id: string;
  name: string;
  name_en: string;
  description: string;
  description_en: string;
  category: AttackPathCriterionCategory;
  unit: string;
  direction: OptimizationDirection;
  supported_domains: string[];
  required_inputs: string[];
  provider_module: string;
  evaluation_method: string;
  methodology: string;
  limitations: string[];
  is_composite: boolean;
  is_expensive: boolean;
  correlation_group?: string | null;
}

export interface CriterionAvailabilityReport {
  criterion_id: string;
  name: string;
  name_en: string;
  description: string;
  description_en: string;
  category: AttackPathCriterionCategory;
  unit: string;
  direction: OptimizationDirection;
  status: CriterionAvailabilityStatus;
  available_count: number;
  total_candidates: number;
  reason?: string | null;
  required_inputs: string[];
  provider_module: string;
  evaluation_method: string;
  methodology: string;
  limitations: string[];
  is_composite: boolean;
  correlation_group?: string | null;
}

export interface ScoreContribution {
  criterion_id: string;
  raw_value: number | null;
  unit: string;
  direction: OptimizationDirection;
  normalized_value: number | null;
  raw_weight: number;
  normalized_weight: number;
  effective_weight: number;
  weighted_contribution: number | null;
  normalization_method: string;
  snapshot_comparable: boolean;
  missing: boolean;
  missing_reason?: string | null;
}

export interface RankedAttackPathEntry {
  path_id: string;
  rank: number;
  criterion_id: string;
  value: number;
  unit: string;
  direction: OptimizationDirection;
  evaluation_status: string;
  evaluation_method: string;
  ranking_mode: 'strict' | 'diverse';
  rationale: string;
  tie_breaker_used?: string | null;
  diversity_similarity_to_higher?: number | null;
  contributions: ScoreContribution[];
}

export interface CriterionRankingResult {
  criterion_id: string;
  criterion_name: string;
  criterion_name_en: string;
  category: AttackPathCriterionCategory;
  direction: OptimizationDirection;
  unit: string;
  availability: CriterionAvailabilityStatus;
  unavailable_reason?: string | null;
  ranking_mode: 'strict' | 'diverse';
  diversity_max_similarity?: number | null;
  top_k_requested: number;
  total_eligible: number;
  excluded_missing_count: number;
  filtered_by_diversity_count: number;
  items: RankedAttackPathEntry[];
  normalization_notes: string[];
  warnings: string[];
  methodology: string;
  limitations: string[];
}

export interface AttackPathStepDetail {
  step_index: number;
  source_id: string | null;
  target_id: string;
  edge_id: string | null;
  edge_type: string;
  stage: string;
  step_status: 'allowed' | 'conditional' | 'blocked';
  step_score?: number | null;
  via_cves: string[];
  via_misconfigs: string[];
  applied_controls: string[];
  blocking_reasons: string[];
  missing_inputs: string[];
  crosses_boundary: boolean;
  rationale: string;
}

export interface AttackPathRegulatoryRegimeDetail {
  regime: string;
  name: string;
  affected_components: string[];
  potential_penalty_pln: number;
  max_penalty_pln: number;
  basis: string;
  rationale: string;
  formula?: string;
}

export interface AttackPathDataBreachDetail {
  component_id: string;
  component_name: string;
  data_classification: string;
  data_classification_label: string;
  total_records: number;
  exposed_records: number;
  records_source: string;
  cost_per_record_pln: number;
  cost_source: string;
  encryption_at_rest: boolean;
  breach_cost_pln: number;
}

export interface AttackPathConsequenceSummary {
  path_node_ids: string[];
  compromised_node_ids?: string[];
  conditional_node_ids?: string[];
  blocked_node_ids?: string[];
  consequence_node_ids: string[];
  disrupted_business_ids: string[];
  data_breach_node_ids: string[];
  dos_only_node_ids: string[];
  protected_by_resilience_ids: string[];
  exposed_records?: number | null;
  estimated_recovery_hours?: number | null;
  scenario_loss_pln?: number | null;
  estimated_scenario_loss_pln?: number | null;
  downtime_cost_pln?: number | null;
  recovery_cost_pln?: number | null;
  data_breach_cost_pln?: number | null;
  reputational_loss_pln?: number | null;
  potential_regulatory_penalty_pln?: number | null;
  potential_regulatory_penalty_max_pln?: number | null;
  cost_model_key?: string | null;
  affected_regimes: string[];
  regulatory_regimes_detail?: AttackPathRegulatoryRegimeDetail[];
  data_breaches_detail?: AttackPathDataBreachDetail[];
}

export interface AttackPathItem {
  id: string;
  snapshot_id?: string | null;
  entry_component_id: string;
  target_component_id: string;
  node_ids: string[];
  node_names: string[];
  node_codes: string[];
  edge_ids: string[];
  edge_types: string[];
  hop_count: number;
  scenario_context: Record<string, unknown>;
  validation_status: PathValidationStatus;
  finding_references: string[];
  control_references: string[];
  metrics: Record<string, AttackPathMetricValue>;
  evaluation_status: string;
  evaluation_method: string;
  evaluation_version: string;
  evaluation_digest: string;
  evidence_references: string[];
  assumptions: string[];
  warnings: string[];
  steps: AttackPathStepDetail[];
  consequences?: AttackPathConsequenceSummary | null;
}

export interface AttackPathSearchMetadata {
  candidate_count: number;
  evaluated_count: number;
  allowed_count: number;
  conditional_count: number;
  blocked_count: number;
  expansions: number;
  search_complete: boolean;
  ranking_scope: 'complete_bounded_search' | 'evaluated_candidates';
  termination_reason: string;
  depth_pruned: boolean;
  slack_pruned: boolean;
  visit_cap_pruned: boolean;
  entry_count: number;
  target_count: number;
  entry_coverage: Record<string, { expansions: number; candidates: number }>;
  wall_time_ms: number;
  candidate_generation_ms: number;
  evaluation_ms: number;
  ranking_ms: number;
  model_version: string;
  methodology_version: string;
  engine_version: string;
  simulation_mode: string;
  evaluated_stages: string[];
  search_options?: AttackPathSearchOptions;
  assumptions: string[];
  warnings: string[];
}

export interface AttackPathAnalysisResult {
  paths: Record<string, AttackPathItem>;
  rankings: Record<string, CriterionRankingResult>;
  criteria_catalog: CriterionAvailabilityReport[];
  custom_weight_summary?: {
    name: string;
    raw_weights: Record<string, number>;
    normalized_weights: Record<string, number>;
    missing_data_policy: MissingDataPolicy;
    min_weight_coverage: number;
    correlation_warnings: string[];
    normalization_notes: string[];
  } | null;
  metadata: AttackPathSearchMetadata;
}

export interface AttackPathSearchOptions {
  max_depth?: number;
  max_expansions?: number;
  max_candidates?: number;
  max_slack_hops?: number;
  max_visits_per_node?: number;
  max_wall_time_ms?: number | null;
  max_memory_mb?: number | null;
  include_blocked?: boolean;
  include_conditional?: boolean;
  diversity_enabled?: boolean;
  diversity_max_similarity?: number;
}

export interface SingleAttackPathEvaluateRequest {
  model: InfraModel;
  node_ids: string[];
  edge_ids: string[];
  edge_types?: string[];
  expected_path_id?: string;
  twin_id?: string | null;
  assessment_id?: string | null;
  snapshot_id?: string | null;
  selected_cve_ids?: string[];
  include_misconfigurations?: boolean;
  attack_profile?: AttackProfile;
  attacker_skill?: AttackerSkill;
  detection_hours?: number | null;
  outage_hours?: number | null;
  cost_model?: CostModelKey;
  simulation_mode?: 'deterministic' | 'legacy_heuristic';
  criteria?: string[];
}

export interface SinglePathEvaluationResult {
  path: AttackPathItem;
  evaluated_stages: string[];
  evaluation_ms: number;
  snapshot_id?: string | null;
  methodology_version: string;
  warnings: string[];
}

export interface CustomWeightConfigInput {
  name: string;
  weights: Record<string, number>;
  missing_data_policy?: MissingDataPolicy;
  min_weight_coverage?: number;
}

export interface AttackPathAnalysisRequest {
  model: InfraModel;
  twin_id?: string | null;
  assessment_id?: string | null;
  snapshot_id?: string | null;
  entry_component_ids?: string[];
  target_component_ids?: string[];
  selected_cve_ids?: string[];
  include_misconfigurations?: boolean;
  attack_profile?: AttackProfile;
  attacker_skill?: AttackerSkill;
  detection_hours?: number | null;
  outage_hours?: number | null;
  cost_model?: CostModelKey;
  simulation_mode?: 'deterministic' | 'legacy_heuristic';
  criteria?: string[];
  top_k?: number;
  custom_weights?: CustomWeightConfigInput | null;
  search_options?: AttackPathSearchOptions;
}

export interface ThreatAssessmentAttackPathsRequest {
  include_internal_resources?: boolean;
  entry_component_ids?: string[];
  target_component_ids?: string[];
  attack_profile?: AttackProfile;
  attacker_skill?: AttackerSkill;
  cost_model?: CostModelKey;
  simulation_mode?: 'deterministic' | 'legacy_heuristic';
  criteria?: string[];
  top_k?: number;
  custom_weights?: CustomWeightConfigInput | null;
  search_options?: AttackPathSearchOptions;
}

export interface AttackSimulationRequest {
  model: InfraModel;
  entry_component_ids: string[];
  selected_cve_ids: string[];
  include_misconfigurations: boolean;
  attack_profile: AttackProfile;
  attacker_skill: AttackerSkill;
  detection_hours?: number | null;
  outage_hours?: number | null;
  max_hops?: number;
  cost_model?: CostModelKey;
  simulation_mode?: 'deterministic' | 'legacy_heuristic';
  include_path_analysis?: boolean;
  twin_id?: string | null;
  assessment_id?: string | null;
  snapshot_id?: string | null;
  target_component_ids?: string[];
  criteria?: string[];
  top_k?: number;
  custom_weights?: CustomWeightConfigInput | null;
  search_options?: AttackPathSearchOptions;
  project_id?: string | null;
  adversarial_actor_id?: string | null;
  include_memory_poisoning?: boolean;
  memory_poisoning_ratio?: number;
  memory_target_component_ids?: string[];
}

export interface AttackEntryPointReport {
  component_id: string;
  component_name: string;
  type_key: string;
  selection_mode: string;
  status: 'breached' | 'blocked';
  probability: number;
  threshold: number;
  via_cves: string[];
  via_misconfigs: string[];
  blocked_by: string[];
  explanation: string;
}

export interface AttackBlockedAttempt {
  stage: string;
  source_id: string | null;
  source_name: string;
  target_id: string;
  target_name: string;
  edge_id: string | null;
  edge_type: string;
  probability: number;
  threshold: number;
  blocked_by: string[];
  explanation: string;
}

export interface AttackKillChainStep {
  step: number;
  outcome: 'breached' | 'blocked';
  stage: string;
  source_id: string | null;
  source_name: string;
  target_id: string;
  target_name: string;
  edge_id: string | null;
  edge_type: string;
  technique: string;
  via_cves: string[];
  via_misconfigs: string[];
  blocked_by: string[];
  success_probability: number;
  explanation: string;
}

export interface AttackCompromisedComponent {
  component_id: string;
  component_name: string;
  type_key: string;
  category: string;
  is_entry: boolean;
  hop: number;
  compromise_probability: number;
  matched_cves: string[];
  misconfigurations: string[];
  exposed_records: number;
  data_classification: string;
  direct_loss_pln: number;
}

export interface AttackSimulationMethodology {
  scope: string;
  algorithm_name: string;
  simulation_mode: string;
  classification: string;
  methodology_version: string;
  max_hops: number;
  entry_selection_mode: string;
  entry_threshold: number;
  lateral_threshold: number;
  cost_model_key: string;
  score_semantics: string;
  is_calibrated_probability: boolean;
  kill_chain_order_note: string;
}

export interface AttackSimulationResult {
  outcome: 'blocked' | 'partial' | 'compromised';
  outcome_label: string;
  attack_profile: AttackProfile;
  attack_profile_label: string;
  attacker_skill: AttackerSkill;
  simulation_semantics?: {
    mode: string;
    classification: string;
    cvss_used_as_probability: boolean;
    compromise_floor_eliminated: boolean;
    dos_separated_from_compromise: boolean;
    heuristic_warning?: string | null;
  };
  methodology?: AttackSimulationMethodology;
  availability_impacts?: {
    component_id: string;
    component_name: string;
    cve_id: string;
    title: string;
    effect_classes?: string[];
    affected_dimensions?: string[];
    security_compromised?: boolean;
    data_exfiltration_triggered?: boolean;
  }[];
  detection_only_skipped?: {
    component_id: string;
    component_name: string;
    cve_id: string;
    simulation_support: string;
    reason?: string | null;
  }[];
  cost_model?: CostModelMeta;
  summary: {
    entry_count: number;
    breached_entry_count: number;
    blocked_entry_count: number;
    blocked_attempts_count: number;
    compromised_count: number;
    disrupted_business_count: number;
    total_exposed_records: number;
    overall_success_probability: number;
    effective_detection_hours: number;
    effective_outage_hours: number;
  };
  entry_points: AttackEntryPointReport[];
  blocked_attempts: AttackBlockedAttempt[];
  financial_impact: {
    downtime_loss_pln: number;
    sla_penalty_pln: number;
    data_breach_cost_pln: number;
    legal_penalty_expected_pln: number;
    legal_penalty_max_pln: number;
    incident_response_cost_pln: number;
    replacement_cost_pln: number;
    reputational_loss_pln: number;
    ransom_risk_pln: number;
    total_expected_loss_pln: number;
    total_min_loss_pln: number;
    total_worst_case_loss_pln: number;
  };
  kill_chain: AttackKillChainStep[];
  compromised_components: AttackCompromisedComponent[];
  data_breaches: DataBreachEntry[];
  legal_penalties: LegalPenaltiesSummary;
  cost_ledger: CostLedgerEntry[];
  recommendations: {
    priority: SeverityLevel;
    component_id: string;
    component_name: string;
    title: string;
    detail: string;
    estimated_risk_reduction_pln: number;
  }[];
  behavioral_actor_context?: AttackBehavioralActorContext | null;
  memory_poisoning_impact?: AttackMemoryPoisoningImpact | null;
  parent_rollups?: Record<string, ParentRollup>;
  attack_path_analysis?: AttackPathAnalysisResult | null;
  graph_overlay: {
    entry_ids: string[];
    breached_entry_ids: string[];
    blocked_entry_ids: string[];
    compromised_ids: string[];
    defended_ids: string[];
    data_breach_ids: string[];
    disrupted_ids?: string[];
    attack_edge_ids: string[];
    blocked_edge_ids: string[];
    parent_compromised_children?: Record<string, string[]>;
  };
}

export type FailureMode =
  | 'crash_outage'
  | 'power_outage'
  | 'hardware_destruction'
  | 'degradation_50pct'
  | 'network_partition'
  | 'data_corruption'
  | 'disk_exhaustion'
  | 'dns_failure'
  | 'iam_outage'
  | 'certificate_expiration';

export type PropagationModelId = 'deterministic_bfs' | 'weighted_cascade' | 'linear_threshold';
export type AggregationMethod = 'maximum' | 'capped_sum' | 'multiplicative_complement';
export type LinearThresholdVariant = 'extended_infrastructure' | 'classic_ltm';
export type WeightNormalizationPolicy = 'none' | 'per_component' | 'per_group';
export type CompatibilityMode = 'standard' | 'legacy_v1';
export type DependencyGroupOperator = 'AND' | 'OR' | 'K_OF_N' | 'QUORUM' | 'ACTIVE_STANDBY';

export interface ComponentThresholdOverride {
  degradation_threshold?: number | null;
  failure_threshold?: number | null;
}

export interface DependencyGroupRuleInput {
  group_id: string;
  consumer_id: string;
  operator: DependencyGroupOperator;
  member_ids: string[];
  minimum_required?: number | null;
  quorum_size?: number | null;
  standby_ids?: string[];
  required?: boolean;
  allow_degraded_member?: boolean;
  weight?: number | null;
}

export interface FailurePropagationParamsInput {
  max_iterations?: number;
  compatibility_mode?: CompatibilityMode;
  source_degradation?: number | null;
  default_dependency_weight?: number | null;
  relation_type_weights?: Record<string, number>;
  edge_weight_overrides?: Record<string, number>;
  failure_threshold?: number | null;
  min_degradation_threshold?: number | null;
  aggregation_method?: AggregationMethod;
  convergence_epsilon?: number;
  degradation_threshold?: number | null;
  component_thresholds?: Record<string, ComponentThresholdOverride>;
  weight_normalization?: WeightNormalizationPolicy;
  ltm_variant?: LinearThresholdVariant;
}

export interface FailurePropagationModelDescriptor {
  id: PropagationModelId;
  name: string;
  version: string;
  short_description: string;
  applicability: string;
  classical_basis: string;
  infratwin_adaptation: string;
  limitations: string[];
  assumptions: string[];
  default_parameters: Record<string, unknown>;
  parameter_schema: Record<string, unknown>;
  supports_partial_degradation: boolean;
  supports_cycles: boolean;
  deterministic: boolean;
}

export interface FailurePropagationModelsResponse {
  default_model_id: PropagationModelId;
  count: number;
  models: FailurePropagationModelDescriptor[];
  default_relation_type_weights: Record<string, number>;
  dependency_operators: DependencyGroupOperator[];
}

export interface FailureSimulationRequest {
  model: InfraModel;
  failed_component_ids: string[];
  failed_domain_ids?: string[];
  failure_mode: FailureMode;
  duration_hours?: number | null;
  ha_works?: boolean;
  failover_works: boolean;
  replication_works?: boolean;
  degraded_impact_pct?: number;
  cost_model?: CostModelKey;
  propagation_model?: PropagationModelId;
  propagation_params?: FailurePropagationParamsInput | null;
  dependency_groups?: DependencyGroupRuleInput[];
  source_degradation?: number | null;
  compatibility_mode?: CompatibilityMode;
  project_id?: string | null;
  disturbance_signal_id?: string | null;
  disturbance_signal_seed?: number;
  disturbance_duration_steps?: number;
  event_definition_id?: string | null;
  event_seed?: number;
  event_monte_carlo_runs?: number;
  event_use_stochastic_duration?: boolean;
}

export interface FailureModelCompareSpec {
  model_id: PropagationModelId;
  label?: string | null;
  params?: FailurePropagationParamsInput | null;
  compatibility_mode?: CompatibilityMode;
}

export interface FailureSimulationCompareRequest {
  model: InfraModel;
  failed_component_ids: string[];
  failed_domain_ids?: string[];
  failure_mode: FailureMode;
  duration_hours?: number | null;
  ha_works?: boolean;
  failover_works: boolean;
  replication_works?: boolean;
  degraded_impact_pct?: number;
  cost_model?: CostModelKey;
  dependency_groups?: DependencyGroupRuleInput[];
  source_degradation?: number | null;
  models: FailureModelCompareSpec[];
  project_id?: string | null;
  disturbance_signal_id?: string | null;
  disturbance_signal_seed?: number;
  disturbance_duration_steps?: number;
  event_definition_id?: string | null;
  event_seed?: number;
  event_monte_carlo_runs?: number;
  event_use_stochastic_duration?: boolean;
}

export type FailureNodeStatus =
  | 'failed_direct'
  | 'failed_cascade'
  | 'degraded'
  | 'protected_failover'
  | 'healthy'
  | 'indeterminate';

export interface FailureContributingDependency {
  component_id: string;
  component_name: string;
  edge_id: string | null;
  relation_type: string;
  source_status: FailureNodeStatus;
  source_degradation: number;
  raw_weight: number;
  effective_weight: number;
  weight_origin: string;
  contribution: number;
  role: string;
  note?: string;
}

export interface FailureDependencyGroupOutcome {
  group_id: string;
  operator: DependencyGroupOperator;
  required: boolean;
  satisfied: boolean;
  degraded_only: boolean;
  usable_count: number;
  healthy_count: number;
  degraded_count: number;
  failed_count: number;
  required_count: number;
  total_count: number;
  member_ids: string[];
  surviving_member_ids: string[];
  failed_member_ids: string[];
  shared_failure_domains: string[];
  impact_contribution: number;
  reason: string;
}

export interface FailureResilienceDetail {
  protected: boolean;
  mechanism: 'ha' | 'failover' | 'replication' | 'none';
  degraded_failover: boolean;
  residual_degradation: number;
  standby_or_replica_ids: string[];
  available_replica_count: number;
  required_quorum: number | null;
  quorum_satisfied: boolean | null;
  shared_failure_domains: string[];
  blocking_reasons: string[];
  assumptions: string[];
  summary: string;
}

export interface FailureThresholdDetail {
  variant: string;
  degradation_threshold: number;
  degradation_threshold_origin: string;
  failure_threshold: number;
  failure_threshold_origin: string;
  total_dependency_impact: number;
  aggregation_method: string | null;
  weight_normalization: string;
  threshold_crossed: 'degradation' | 'failure' | null;
}

export interface FailureComponentExplainability {
  component_id: string;
  component_name: string;
  status: FailureNodeStatus;
  degradation: number;
  state_changed_iteration: number | null;
  primary_reason: string;
  causes: string[];
  contributing_dependencies: FailureContributingDependency[];
  dependency_groups: FailureDependencyGroupOutcome[];
  resilience_evaluation: FailureResilienceDetail | null;
  threshold_evaluation: FailureThresholdDetail | null;
  protection_kind: 'ha' | 'failover' | 'replication' | null;
  in_cycle: boolean;
  initial_dimensions: Record<string, string>;
  final_dimensions: Record<string, string>;
  config_provenance?: Record<string, string>;
}

export interface FailureCausalEdgeRecord {
  edge_id: string;
  source_id: string;
  target_id: string;
  cause_id: string;
  victim_id: string;
  relation_type: string;
  weight: number;
  weight_origin: string;
  impact: number;
  iteration: number;
  role: string;
}

export interface FailureIterationSnapshot {
  iteration: number;
  changed_component_ids: string[];
  active_edge_ids: string[];
  max_degradation_delta: number;
  transitions: {
    component_id: string;
    from_status?: FailureNodeStatus;
    to_status?: FailureNodeStatus;
    degradation?: number;
    reason?: string;
  }[];
}

export interface FailureConvergenceReport {
  converged: boolean;
  termination_status: 'CONVERGED' | 'FIXED_POINT' | 'MAX_ITERATIONS_REACHED' | 'OSCILLATION_DETECTED';
  iterations_executed: number;
  max_iterations: number;
  epsilon: number;
  final_max_delta: number;
  unconverged_component_ids: string[];
  warning: string | null;
}

export interface FailureWarningEntry {
  code: string;
  severity: 'info' | 'warning' | 'error';
  message: string;
  component_id?: string | null;
}

export interface FailureAffectedComponent {
  component_id: string;
  component_name: string;
  type_key: string;
  category: string;
  status: FailureNodeStatus;
  degradation?: number;
  state_changed_iteration?: number | null;
  protection_kind?: 'ha' | 'failover' | 'replication' | null;
  threshold_crossed?: 'none' | 'degradation' | 'failure' | null;
  total_dependency_impact?: number | null;
  dimensions?: Record<string, string>;
  reason: string;
  causes?: string[];
  rto_minutes: number | null;
  rpo_minutes: number | null;
  mttr_hours: number | null;
  backup_status: string;
  lost_records: number;
  downtime_loss_pln: number;
  sla_penalty_pln: number;
  replacement_cost_pln: number;
  data_loss_cost_pln: number;
  total_loss_pln: number;
}

export interface FailureDataLossEvent {
  component_id: string;
  component_name: string;
  backup_status: string;
  permanent_loss: boolean;
  lost_records: number;
  data_loss_cost_pln: number;
}

export interface FailureTimelinePoint {
  hours: number;
  total_loss_pln: number;
  downtime_and_sla_pln: number;
  legal_penalty_pln: number;
}

export interface FailureSimulationResult {
  failure_mode: FailureMode;
  failure_mode_label: string;
  duration_hours: number;
  cost_model?: CostModelMeta;
  ha_works?: boolean;
  failover_works: boolean;
  replication_works?: boolean;
  summary: {
    direct_failed_count: number;
    cascade_failed_count: number;
    degraded_count: number;
    protected_failover_count: number;
    healthy_count: number;
    indeterminate_count?: number;
    lost_records_total: number;
    permanent_data_loss: boolean;
  };
  financial_impact: {
    downtime_loss_pln: number;
    sla_penalty_pln: number;
    replacement_cost_pln: number;
    incident_response_cost_pln: number;
    data_loss_cost_pln: number;
    reputational_loss_pln: number;
    legal_penalty_expected_pln: number;
    legal_penalty_max_pln: number;
    total_expected_loss_pln: number;
    total_worst_case_loss_pln: number;
  };
  affected_components: FailureAffectedComponent[];
  data_loss_events: FailureDataLossEvent[];
  legal_penalties: LegalPenaltiesSummary;
  cost_ledger: CostLedgerEntry[];
  timeline: FailureTimelinePoint[];
  recommendations: {
    priority: SeverityLevel;
    component_id: string;
    component_name: string;
    title: string;
    detail: string;
  }[];
  parent_rollups?: Record<string, ParentRollup>;
  attack_path_analysis?: AttackPathAnalysisResult | null;
  graph_overlay: {
    failed_direct_ids: string[];
    failed_cascade_ids: string[];
    degraded_ids: string[];
    protected_ids: string[];
    indeterminate_ids?: string[];
    cascade_edge_ids: string[];
    degradation_by_id?: Record<string, number>;
    edge_weights_by_id?: Record<string, number>;
    iteration_by_id?: Record<string, number>;
    protection_kind_by_id?: Record<string, 'ha' | 'failover' | 'replication'>;
  };
  propagation_model?: {
    id: PropagationModelId;
    name: string;
    version: string;
    variant: string;
    short_description: string;
    classical_basis: string;
    infratwin_adaptation: string;
    parameters: Record<string, unknown>;
    limitations: string[];
    assumptions: string[];
  };
  initial_state_id?: string;
  direct_failure_sources?: string[];
  component_states?: Record<string, FailureComponentExplainability>;
  causal_graph?: {
    edges: FailureCausalEdgeRecord[];
    cyclic_component_ids: string[];
  };
  iterations?: FailureIterationSnapshot[];
  convergence?: FailureConvergenceReport;
  behavioral_signal_overlay?: FailureBehavioralSignalOverlay | null;
  simulation_event_evaluation?: SimulationEventEvaluationResponse | null;
  metrics?: {
    computation_time_ms: number;
    evaluated_edges_count: number;
    iteration_time_semantics: string;
    simulated_time_ms: number | null;
    estimated_outage_duration_hours: number;
    blast_radius_count: number;
    blast_radius_pct: number;
    weighted_blast_radius_pct?: number | null;
    degradation_weighted_blast_radius_pct?: number | null;
    weighted_blast_radius_state?: string | null;
    avg_degradation: number;
    max_degradation: number;
    affected_business_services_count: number;
    indeterminate_count: number;
  };
  config_provenance?: {
    hierarchy: string[];
    weights: {
      explicit_property_count: number;
      scenario_override_count: number;
      default_count: number;
    };
    thresholds: {
      explicit_property_count: number;
      scenario_override_count: number;
      default_count: number;
    };
    dependency_groups_count: number;
  };
  warnings?: FailureWarningEntry[];
}

export interface FailureCompareMetricRow {
  model_key: string;
  model_id: PropagationModelId;
  label: string;
  version: string;
  variant?: string | null;
  parameters: Record<string, unknown>;
  direct_failed_count: number;
  cascade_failed_count: number;
  degraded_count: number;
  protected_failover_count: number;
  healthy_count: number;
  indeterminate_count: number;
  avg_degradation: number;
  max_degradation: number;
  affected_business_services_count: number;
  blast_radius_count: number;
  blast_radius_pct: number;
  total_expected_loss_pln: number;
  downtime_and_sla_pln: number;
  iterations_count: number;
  computation_time_ms: number;
  evaluated_edges_count: number;
  converged: boolean;
  termination_status: string;
}

export interface FailureCompareComponentStateEntry {
  label: string;
  status: FailureNodeStatus;
  degradation: number;
  primary_reason: string;
  state_changed_iteration: number | null;
  threshold_crossed: string | null;
  total_dependency_impact: number | null;
}

export interface FailureCompareComponentDiff {
  component_id: string;
  component_name: string;
  category: string;
  divergence_kind: 'status_divergence' | 'degradation_divergence';
  max_degradation_spread: number;
  states_by_model: Record<string, FailureCompareComponentStateEntry>;
  explanation: string;
}

export interface FailureSimulationCompareResult {
  initial_state_id: string;
  topology_prep_time_ms: number;
  models_compared: number;
  comparison_table: FailureCompareMetricRow[];
  component_diffs: FailureCompareComponentDiff[];
  divergent_components_count: number;
  total_components_count: number;
  interpretation_note: string;
  comparison_graph_overlay: {
    divergent_ids: string[];
    unanimous_failed_ids: string[];
    unanimous_degraded_ids: string[];
    unanimous_protected_ids: string[];
    unanimous_healthy_ids: string[];
    per_component_summary: Record<
      string,
      {
        classification: string;
        divergence_kind: string | null;
        states_by_model: Record<string, FailureCompareComponentStateEntry>;
        explanation: string;
      }
    >;
  };
  results_by_model: Record<string, FailureSimulationResult>;
}

export type AiProvider = 'local' | 'gemini' | 'openai_compatible';

export type AiUiContextKey =
  | 'editor'
  | 'inventory'
  | 'events'
  | 'vulnerabilities'
  | 'misconfigurations'
  | 'manuals'
  | 'security_center'
  | 'attack'
  | 'failure'
  | 'templates'
  | 'iac'
  | 'analysis'
  | 'diff'
  | 'graph_explorer'
  | 'group_by_host'
  | 'bp_stack'
  | 'bp_logical'
  | 'bp_misconfigs'
  | 'bp_iac'
  | 'bp_sync'
  | 'bp_business_flow';

export interface AiActionItem {
  kind: 'add_component' | 'update_component' | 'delete_component' | 'remove_component' | 'add_relationship' | 'harden' | string;
  target: string;
  summary: string;
}

export interface AiAssistRequest {
  model: InfraModel;
  prompt: string;
  selected_component_id?: string | null;
  active_context?: string | null;
  active_group?: string | null;
  provider: AiProvider;
  api_key?: string | null;
  base_url?: string | null;
  llm_model?: string | null;
}

export interface AiAssistResult {
  provider: AiProvider;
  reply: string;
  actions: AiActionItem[];
  model: InfraModel;
}

export interface AiResolveManualRequest {
  target_kind: 'component' | 'misconfig';
  type_key: string;
  label: string;
  category?: string | null;
  version?: string | null;
  misconfig_code?: string | null;
  misconfig_title?: string | null;
  source_ref?: string | null;
  broken_url?: string | null;
  provider: AiProvider;
  api_key?: string | null;
  base_url?: string | null;
  llm_model?: string | null;
}

export interface ManualSupplementarySource {
  label: string;
  url: string;
}

export interface AiResolveManualResult {
  provider: AiProvider;
  url: string;
  title: string;
  note: string;
  supplementary_sources?: ManualSupplementarySource[];
}

// ================= Security & Threat Modeling Types =================

export type StrideCategory = 'S' | 'T' | 'R' | 'I' | 'D' | 'E';
export type ThreatScopeKind =
  | 'component'
  | 'relationship'
  | 'data_flow'
  | 'trust_boundary'
  | 'architecture_fragment';
export type FindingStatus =
  | 'potential'
  | 'needs_verification'
  | 'confirmed'
  | 'mitigated'
  | 'accepted_risk';
export type ControlStatus =
  | 'implemented'
  | 'partial'
  | 'planned'
  | 'missing'
  | 'unknown'
  | 'not_applicable';
export type ControlScopeKind = 'component' | 'relationship' | 'trust_boundary' | 'twin';
export type TrustBoundaryType =
  | 'internet_dmz'
  | 'app_internal'
  | 'data_restricted'
  | 'management'
  | 'blueprint_isolation'
  | 'custom';
export type RecommendationStatus = 'open' | 'in_progress' | 'verified' | 'dismissed';
export type EvidenceType =
  | 'manual_note'
  | 'config_extract'
  | 'discovery_output'
  | 'ticket_ref'
  | 'audit_artifact';
export type VerificationTestMethod =
  | 'config_audit'
  | 'automated_scan'
  | 'pentest'
  | 'architecture_review'
  | 'gameday';
export type VerificationTestStatus = 'not_run' | 'passed' | 'failed' | 'blocked';
export type ReportExportFormat = 'markdown' | 'html' | 'json' | 'csv';
export type ThreatDiagramView =
  | 'threat_map'
  | 'risk_heatmap'
  | 'dfd'
  | 'attack_path'
  | 'controls_map';

export interface SecurityCatalogMeta {
  version: string;
  checksum_sha256: string;
  loaded_at: string | null;
  threat_count: number;
  control_count: number;
  rule_count: number;
  notes: string;
}

export interface ThreatDefinitionItem {
  id: string;
  version: number;
  catalog_version: string | null;
  stride_category: StrideCategory;
  title: string;
  description: string;
  scope_kinds: ThreatScopeKind[];
  default_likelihood: number;
  default_impact: number;
  mappings: Record<string, string[]>;
  is_custom: boolean;
}

export interface ControlDefinitionItem {
  id: string;
  version: number;
  catalog_version: string | null;
  title: string;
  description: string;
  control_type: string;
  layer: string;
  mitigates_threats: string[];
  mappings: Record<string, string[]>;
  verification_criteria: string[];
  effort_level: 'low' | 'medium' | 'high';
  estimated_cost_pln: number;
  risk_reduction_weight: number;
  is_custom: boolean;
}

export interface ThreatRuleItem {
  id: string;
  version: number;
  catalog_version: string | null;
  threat_id: string;
  scope_kind: ThreatScopeKind;
  title: string;
  description: string;
  enabled: boolean;
  target_selector: Record<string, unknown>;
  required_inputs: { field: string; label?: string }[];
  mitigating_control_ids: string[];
  likelihood_base: number;
  impact_base: number;
  is_custom: boolean;
}

export interface SecurityCatalogResponse {
  catalog: SecurityCatalogMeta;
  stride_labels: Record<StrideCategory, string>;
  threats: ThreatDefinitionItem[];
  controls: ControlDefinitionItem[];
  rules: ThreatRuleItem[];
}

export interface ThreatAssessmentSummaryMetrics {
  total_findings: number;
  active_findings: number;
  internal_resource_findings: number;
  by_status: Record<FindingStatus, number>;
  by_stride: Record<StrideCategory, number>;
  by_severity: Record<SeverityLevel, number>;
  by_scope: Record<string, number>;
  total_inherent_risk: number;
  total_residual_risk: number;
  avg_inherent_risk: number;
  avg_residual_risk: number;
  risk_reduction_pct: number;
  trust_boundary_count: number;
  control_stats: Record<string, number>;
  control_coverage_pct: number;
}

export interface ThreatAssessmentHeader {
  id: string;
  twin_id: string;
  model_revision: number;
  snapshot_id: string | null;
  catalog_version: string;
  catalog_checksum: string;
  engine_version: string;
  input_hash_sha256: string;
  scope: Record<string, unknown>;
  summary: ThreatAssessmentSummaryMetrics;
  created_at: string | null;
  created_by: string;
}

export interface MatchedControlBrief {
  control_id: string;
  code: string;
  title: string;
  status: ControlStatus;
  source: string;
  effectiveness: number;
  risk_reduction_weight: number;
  scope_kind: string;
  target_id: string | null;
}

export interface ThreatFindingItem {
  id: string;
  assessment_id: string;
  code: string;
  stable_fingerprint: string;
  threat_id: string;
  threat_title: string;
  mappings: Record<string, string[]>;
  rule_id: string | null;
  rule_version: number;
  catalog_version: string;
  stride_category: StrideCategory;
  stride_label: string;
  scope_kind: ThreatScopeKind;
  target_component_id: string | null;
  target_component_code: string | null;
  target_component_name: string | null;
  target_relationship_id: string | null;
  target_boundary_id: string | null;
  target_boundary_code: string | null;
  target_boundary_name: string | null;
  affected_component_ids: string[];
  affected_component_codes: string[];
  is_internal_resource: boolean;
  parent_component_id: string | null;
  parent_component_code: string | null;
  parent_component_name: string | null;
  status: FindingStatus;
  status_label: string;
  likelihood: number;
  impact: number;
  inherent_risk_score: number;
  residual_risk_score: number;
  severity: SeverityLevel;
  title: string;
  rationale: string;
  evaluated_inputs: Record<string, unknown>;
  missing_inputs: { field: string; label?: string; reason?: string }[];
  matched_controls: MatchedControlBrief[];
  data_sources: string[];
  triage_note: string;
  triage_updated_by: string | null;
  triage_updated_at: string | null;
  manual_override: boolean;
  ai_interpretation: string | null;
  evidence_count: number;
  verification_test_count: number;
}

export interface SecurityRecommendationItem {
  id: string;
  assessment_id: string;
  code: string;
  title: string;
  rationale: string;
  remediation_steps: string[];
  related_finding_ids: string[];
  related_finding_codes: string[];
  related_threat_ids: string[];
  recommended_control_id: string | null;
  recommended_control_title: string | null;
  target_component_ids: string[];
  target_component_codes: string[];
  priority: SeverityLevel;
  expected_effect: string;
  risk_reduction_pct: number;
  effort_level: string;
  estimated_cost_pln: number;
  verification_criteria: string[];
  status: RecommendationStatus;
  updated_at: string | null;
}

export interface SecurityControlInstanceItem {
  id: string;
  code: string;
  control_id: string;
  control_title: string;
  control_type?: string;
  layer?: string;
  effort_level?: string;
  estimated_cost_pln?: number;
  risk_reduction_weight?: number;
  scope_kind: ControlScopeKind;
  target_id: string | null;
  target_code?: string | null;
  target_name?: string | null;
  status: ControlStatus;
  source: string;
  source_detail: string;
  effectiveness: number;
  notes: string;
  updated_at?: string | null;
}

export interface TrustBoundaryItem {
  id: string;
  code: string;
  name: string;
  boundary_type: TrustBoundaryType;
  zone_key: string | null;
  member_component_ids: string[];
  member_component_codes?: string[];
  description: string;
  auto_derived: boolean;
  finding_codes?: string[];
  controls?: SecurityControlInstanceItem[];
}

export interface SecurityEvidenceItem {
  id: string;
  finding_id: string | null;
  control_instance_id: string | null;
  component_id: string | null;
  component_code?: string | null;
  evidence_type: EvidenceType;
  title: string;
  source: string;
  reference_url: string;
  content_excerpt: string;
  collected_by: string;
  collected_at: string | null;
}

export interface SecurityVerificationTestItem {
  id: string;
  recommendation_id: string | null;
  finding_id: string | null;
  control_instance_id: string | null;
  title: string;
  test_method: VerificationTestMethod;
  expected_result: string;
  status: VerificationTestStatus;
  result_notes: string;
  executed_by: string | null;
  executed_at: string | null;
  created_at: string | null;
}

export interface ThreatAssessmentDetail {
  assessment: ThreatAssessmentHeader;
  component_codes: Record<string, string>;
  boundaries: TrustBoundaryItem[];
  findings: ThreatFindingItem[];
  recommendations: SecurityRecommendationItem[];
  controls: SecurityControlInstanceItem[];
  evidences: SecurityEvidenceItem[];
  verification_tests: SecurityVerificationTestItem[];
}

export interface ThreatDiagramNode {
  id: string;
  code: string;
  name: string;
  type_key: string;
  type_label: string;
  category: string;
  is_internal: boolean;
  parent_id: string | null;
  parent_code: string | null;
  boundary_id: string | null;
  boundary_code: string | null;
  boundary_type: string | null;
  exposed_public: boolean;
  data_classification: string | null;
  layout: { x?: number; y?: number };
  finding_codes: string[];
  child_finding_codes: string[];
  active_finding_count: number;
  confirmed_count: number;
  needs_verification_count: number;
  mitigated_count: number;
  stride_categories: StrideCategory[];
  inherent_risk_max: number;
  residual_risk_max: number;
  inherent_risk_sum: number;
  residual_risk_sum: number;
  risk_severity: SeverityLevel;
  controls: SecurityControlInstanceItem[];
  implemented_controls_count: number;
  missing_controls_count: number;
}

export interface ThreatDiagramEdge {
  id: string;
  source: string;
  target: string;
  source_code: string;
  target_code: string;
  type_key: string;
  crosses_boundary: boolean;
  source_boundary_code: string | null;
  target_boundary_code: string | null;
  cross_blueprint: boolean;
  tls_state: 'encrypted' | 'plaintext' | 'unknown';
  auth_state: 'authenticated' | 'unauthenticated' | 'unknown';
  data_classification: string;
  functions: string[];
  finding_codes: string[];
  active_finding_count: number;
  controls: SecurityControlInstanceItem[];
}

export interface ThreatAttackPath {
  id: string;
  entry_component_id: string;
  entry_code: string;
  target_component_id: string;
  target_code: string;
  target_name: string;
  node_ids: string[];
  node_codes: string[];
  edge_ids: string[];
  hop_count: number;
  finding_codes: string[];
  path_risk_score: number;
  validation_status?: PathValidationStatus | string;
}

export interface ThreatDiagramPayload {
  assessment_id: string;
  model_revision: number;
  catalog_version: string;
  nodes: ThreatDiagramNode[];
  edges: ThreatDiagramEdge[];
  boundaries: TrustBoundaryItem[];
  attack_paths: ThreatAttackPath[];
  attack_path_analysis?: AttackPathAnalysisResult | null;
  mermaid: string;
}

export interface SecurityDiffResponse {
  base: {
    id: string;
    model_revision: number;
    catalog_version: string;
    created_at: string | null;
    summary: ThreatAssessmentSummaryMetrics;
  };
  target: {
    id: string;
    model_revision: number;
    catalog_version: string;
    created_at: string | null;
    summary: ThreatAssessmentSummaryMetrics;
  };
  deltas: {
    total_findings_delta: number;
    active_findings_delta: number;
    residual_risk_delta: number;
    control_coverage_delta: number;
  };
  added_findings: {
    code: string;
    title: string;
    stride_category: StrideCategory;
    status: FindingStatus;
    severity: SeverityLevel;
    residual_risk_score: number;
    scope_kind: string;
  }[];
  removed_findings: {
    code: string;
    title: string;
    stride_category: StrideCategory;
    previous_status: FindingStatus;
    previous_severity: SeverityLevel;
    previous_residual_risk: number;
    scope_kind: string;
  }[];
  changed_findings: {
    code: string;
    title: string;
    stride_category: StrideCategory;
    before_status: FindingStatus;
    after_status: FindingStatus;
    before_severity: SeverityLevel;
    after_severity: SeverityLevel;
    before_residual_risk: number;
    after_residual_risk: number;
    risk_delta: number;
  }[];
  unchanged_count: number;
}

export interface WhatIfSimulationResponse {
  assessment_id: string;
  overrides_applied: {
    control_id: string;
    scope_kind: ControlScopeKind;
    target_id?: string | null;
    status: ControlStatus;
    effectiveness: number;
  }[];
  before_summary: ThreatAssessmentSummaryMetrics;
  after_summary: ThreatAssessmentSummaryMetrics;
  risk_saved_total: number;
  risk_saved_pct: number;
  estimated_cost_pln: number;
  effort_breakdown: Record<string, number>;
  risk_reduction_per_1000_pln: number;
  impacted_findings: {
    code: string;
    title: string;
    before_status: FindingStatus;
    after_status: FindingStatus;
    before_residual_risk: number;
    after_residual_risk: number;
    risk_saved: number;
  }[];
}

export interface SecurityReportItem {
  id: string;
  twin_id: string;
  assessment_id: string;
  title: string;
  environment_name: string;
  model_revision: number;
  export_format: ReportExportFormat;
  sections: string[];
  scope: Record<string, unknown>;
  created_at: string | null;
  content_length: number;
  content?: string;
}

// ================= Documentation Manuals Database =================

export type ManualHealthStatus = 'unchecked' | 'ok' | 'broken' | 'warning' | 'search_fallback';

export interface ManualRecordItem {
  id: string;
  target_kind: 'component' | 'misconfig';
  target_key: string;
  product_key: string;
  label: string;
  category: string;
  doc_url: string;
  default_doc_url: string;
  is_custom: boolean;
  is_search_fallback: boolean;
  source: string;
  health_status: ManualHealthStatus;
  http_status: number | null;
  last_checked_at: string | null;
  notes: string;
  updated_at: string | null;
}

export interface ManualListResponse {
  stats: {
    total: number;
    components: number;
    misconfigs: number;
    custom: number;
    ok: number;
    broken: number;
    search_fallback: number;
    unchecked: number;
    categories: string[];
  };
  items: ManualRecordItem[];
}

export interface ManualHealthCheckResponse {
  summary: {
    checked: number;
    ok: number;
    broken: number;
    warning: number;
    search_fallback: number;
  };
  items: ManualRecordItem[];
}

export interface BulkManualAiResolveResponse {
  dry_run: boolean;
  higher_priority_only?: boolean;
  source_order?: string[] | null;
  provider: AiProvider;
  processed: number;
  updated: number;
  unchanged: number;
  failed: number;
  results: {
    id: string;
    label: string;
    before_url: string;
    after_url: string;
    changed: boolean;
    note: string;
    expected_updated_at?: string;
    supplementary_sources?: ManualSupplementarySource[];
    error: string | null;
  }[];
}

export interface ApplyManualAiUpdates {
  provider: AiProvider;
  higher_priority_only?: boolean;
  source_order?: string[] | null;
  changes: {
    id: string;
    expected_updated_at: string;
    before_url: string;
    after_url: string;
    note: string;
  }[];
}

// SEC-01: Access, RBAC, Encrypted Secrets Vault & Audit Log
export type ProjectRole = 'admin' | 'architect' | 'devops' | 'security_analyst' | 'auditor' | 'viewer';

export interface AccessActor {
  id: string;
  username: string;
  display_name: string;
  global_role: string;
  is_admin: boolean;
}

export interface AccessStatus {
  auth_mode: 'single_user' | 'rbac';
  actor: AccessActor;
  external_master_key_configured: boolean;
  secret_count: number;
  audit_count: number;
  user_count: number;
  roles: ProjectRole[];
  project_role?: ProjectRole | null;
  project_permissions?: string[];
}

export interface SecretMeta {
  id: string;
  secret_ref: string;
  project_id: string | null;
  name: string;
  kind: 'proxmox_token' | 'rabbitmq_credentials' | 'ai_api_key' | 'generic';
  description: string;
  fingerprint: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  last_rotated_at: string | null;
}

export interface AuditLogEntry {
  id: number;
  timestamp: string;
  actor_id: string;
  actor_name: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  project_id: string | null;
  revision: number | null;
  outcome: 'allowed' | 'denied' | 'error';
  details: Record<string, unknown>;
}

export interface UserAccount {
  id: string;
  username: string;
  display_name: string;
  global_role: 'admin' | 'member';
  is_active: boolean;
  created_at: string;
}

export interface ProjectMember {
  project_id: string;
  user_id: string;
  username: string;
  display_name: string;
  role: ProjectRole;
  created_at?: string;
}

// LOG-03 (INFRA-29): Event Explorer (Technical, Security, Audit)
export type EventTab = 'technical' | 'security' | 'audit';
export type EventSortOrder = 'desc' | 'asc';

export interface EventExplorerItem {
  id: number;
  event_id: string;
  schema_version: string;
  timestamp: string;
  tab: EventTab;
  source_store: 'structured_event' | 'audit_log';
  category: string;
  level: string;
  module: string;
  source: string;
  action: string;
  outcome: string;
  duration_ms: number | null;
  correlation_id: string | null;
  parent_event_id: string | null;
  trace_id: string | null;
  span_id: string | null;
  request_id: string | null;
  session_id: string | null;
  operation_id: string | null;
  actor_id: string | null;
  actor_name: string | null;
  actor_role: string | null;
  actor_type: string | null;
  project_id: string | null;
  component_id: string | null;
  change_id: string | null;
  snapshot_id: string | null;
  repository_id: string | null;
  job_id: string | null;
  resource_type: string | null;
  resource_id: string | null;
  revision: number | null;
  chain_seq: number | null;
  event_hash: string | null;
  previous_event_hash: string | null;
  before_ref: Record<string, unknown> | null;
  after_ref: Record<string, unknown> | null;
  error: { type: string; message: string } | null;
  details: Record<string, unknown>;
  offset_ms?: number;
}

export interface EventExplorerResponse {
  tab: EventTab;
  order: EventSortOrder;
  limit: number;
  total_count: number;
  total_count_capped?: boolean;
  has_more: boolean;
  next_cursor: string | null;
  scope_project_ids: string[] | null;
  items: EventExplorerItem[];
}

export interface EventExplorerMeta {
  is_admin: boolean;
  tabs: Record<EventTab, boolean>;
  levels: string[];
  categories: Record<EventTab, string[]>;
  outcomes: Record<EventTab, string[]>;
}

export interface EventCorrelationResponse {
  correlation_id: string;
  total_count: number;
  total_count_capped?: boolean;
  truncated: boolean;
  items: EventExplorerItem[];
}

export interface EventExplorerQueryParams {
  tab?: EventTab;
  from_time?: string;
  to_time?: string;
  level?: string;
  category?: string;
  outcome?: string;
  action?: string;
  actor_id?: string;
  actor_type?: string;
  project_id?: string;
  component_id?: string;
  snapshot_id?: string;
  change_id?: string;
  correlation_id?: string;
  q?: string;
  order?: EventSortOrder;
  limit?: number;
  cursor?: string;
}

export interface EventExplorerPreset {
  tab?: EventTab;
  projectId?: string;
  componentId?: string;
  correlationId?: string;
  q?: string;
  nonce: number;
}

export interface AuditChainVerifyReport {
  valid: boolean;
  checked_count: number;
  first_seq: number | null;
  last_seq: number | null;
  head_hash: string;
  checkpoint_count: number;
  issues: Array<Record<string, unknown>>;
}

// DOM-02: Logical Organization (System, Application, Deployment, DeploymentStage, Application Environment)
export interface DeploymentStageItem {
  id: string;
  project_id: string;
  key: string;
  name: string;
  description: string;
  sort_order: number;
  is_default: boolean;
  created_at?: string;
  updated_at?: string;
}

export interface SystemItem {
  id: string;
  project_id: string;
  name: string;
  description: string;
  owner: string;
  criticality: '' | 'low' | 'medium' | 'high' | 'critical';
  metadata: Record<string, unknown>;
  created_at?: string;
  updated_at?: string;
}

export interface ApplicationItem {
  id: string;
  project_id: string;
  system_id: string | null;
  name: string;
  description: string;
  owner: string;
  criticality: '' | 'low' | 'medium' | 'high' | 'critical';
  metadata: Record<string, unknown>;
  created_at?: string;
  updated_at?: string;
}

export interface DeploymentComponentAssignmentItem {
  id: string;
  component_uid: string;
  canonical_key: string | null;
  component_name: string | null;
  type_key: string | null;
  is_shared: boolean;
  is_k8s_deployment: boolean;
  role: string;
  notes: string;
  created_at?: string;
}

export interface DeploymentItem {
  id: string;
  project_id: string;
  name: string;
  description: string;
  application_id: string;
  application_name: string | null;
  system_id: string | null;
  system_name: string | null;
  stage_id: string | null;
  stage_key: string | null;
  stage_name: string | null;
  location_id: string | null;
  location_name: string | null;
  security_zone_id: string | null;
  security_zone_name: string | null;
  parameters: Record<string, unknown>;
  component_assignments: DeploymentComponentAssignmentItem[];
  unique_component_uids: string[];
  k8s_workloads: DeploymentComponentAssignmentItem[];
  created_at?: string;
  updated_at?: string;
}

export interface ApplicationEnvironmentView {
  scope_kind: 'application_environment';
  application_id: string;
  application_name: string | null;
  system_id: string | null;
  system_name: string | null;
  stage_id: string | null;
  stage_key: string | null;
  stage_name: string | null;
  deployment_count: number;
  deployments: {
    id: string;
    name: string;
    location_name: string | null;
    security_zone_name: string | null;
    component_count: number;
  }[];
  unique_component_uids: string[];
  unique_component_count: number;
  locations: string[];
  security_zones: string[];
}

// DOM-03: Dimensions, Infrastructure Platforms & 3-valued SecurityContext (SEC-01)
export interface LocationItem {
  id: string;
  project_id: string;
  parent_id: string | null;
  key: string;
  name: string;
  location_kind: 'region' | 'availability_zone' | 'data_center' | 'site' | 'cloud_region' | 'edge' | 'custom';
  provider: string;
  description: string;
  metadata: Record<string, unknown>;
}

export interface ResourceGroupItem {
  id: string;
  project_id: string;
  name: string;
  group_kind: 'organizational' | 'team' | 'cost_center' | 'compliance' | 'custom';
  owner: string;
  description: string;
  metadata: Record<string, unknown>;
}

export interface SecurityZoneItem {
  id: string;
  project_id: string;
  key: string;
  name: string;
  zone_kind: 'dmz' | 'internal' | 'restricted' | 'management' | 'custom';
  trust_boundary_type: 'internet_dmz' | 'app_internal' | 'data_restricted' | 'management' | 'custom';
  isolation_status: 'declared' | 'verified_by_evidence' | 'unverified' | 'disputed';
  isolation_evidence_ref: string;
  description: string;
  metadata: Record<string, unknown>;
}

export interface DimensionMembershipItem {
  id: string;
  project_id: string;
  component_uid: string;
  dimension_kind: 'location' | 'resource_group' | 'security_zone';
  dimension_id: string;
  assertion_status: 'declared' | 'observed' | 'verified';
  source: 'manual' | 'discovery' | 'migration' | 'evidence';
}

export interface SecurityAttribute3VL {
  value: unknown;
  state: 'true' | 'false' | 'known' | 'unknown';
  provenance: 'declared' | 'observed' | 'missing';
}

export interface TwinSecurityContextResponse {
  twin_id: string;
  project_id: string;
  semantics: {
    missing_value_policy: string;
    isolation_note: string;
    failure_domain_note: string;
  };
  components: {
    component_id: string;
    component_uid: string | null;
    name: string;
    type_key: string;
    attributes: Record<string, SecurityAttribute3VL>;
    missing_security_fields: string[];
    completeness: 'complete' | 'incomplete';
    security_zones: Record<string, unknown>[];
    trust_boundaries: Record<string, unknown>[];
    locations: Record<string, unknown>[];
    resource_groups: Record<string, unknown>[];
  }[];
  relationships: {
    relationship_id: string;
    source: string;
    target: string;
    type_key: string;
    attributes: Record<string, SecurityAttribute3VL>;
    missing_security_fields: string[];
    completeness: 'complete' | 'incomplete';
  }[];
  unknown_fields_summary: Record<string, number>;
}

// VIEW-MS-A: Layers, Overlays, Views, Layouts & Preferences
export interface LayerDefinitionItem {
  id: string;
  project_id: string;
  parent_group_id: string | null;
  key: string;
  name: string;
  layer_kind: 'static' | 'dynamic' | 'hybrid' | 'group';
  scope: 'private' | 'project' | 'org';
  owner_user_id: string;
  description: string;
  rules: Record<string, unknown>;
  version: number;
  is_builtin: boolean;
}

export interface OverlayDefinitionItem {
  id: string;
  project_id: string;
  key: string;
  name: string;
  source_kind: 'domain_property' | 'security_context' | 'simulation_result' | 'analysis_metric' | 'custom';
  scope: 'private' | 'project' | 'org';
  owner_user_id: string;
  description: string;
  data_binding: Record<string, unknown>;
  visual_mapping: Record<string, unknown>;
  channels: Record<string, unknown>[];
  legend: Record<string, unknown>;
  validation_status: 'draft' | 'valid' | 'deprecated';
  version: number;
  is_builtin: boolean;
}

export interface ViewDefinitionItem {
  id: string;
  project_id: string;
  twin_id: string | null;
  key: string;
  name: string;
  view_mode: 'live' | 'snapshot' | 'simulation' | 'comparison';
  perspective: string;
  scope: 'private' | 'project' | 'org';
  owner_user_id: string;
  snapshot_id: string | null;
  simulation_run_id: string | null;
  description: string;
  config: Record<string, unknown>;
  view_version: number;
  is_default: boolean;
}

export type LayoutAlgorithm =
  | 'manual'
  | 'layered'
  | 'hierarchical'
  | 'grid'
  | 'zone'
  | 'stage'
  | 'location'
  | 'business';

export interface ViewLayoutEntryItem {
  id?: string;
  component_uid: string;
  x: number;
  y: number;
  width?: number | null;
  height?: number | null;
  collapsed: boolean;
  locked: boolean;
  layout_version?: number;
}

export interface ViewLayoutResponse {
  view_id: string;
  project_id: string;
  camera?: { x: number; y: number; zoom: number } | null;
  layout_algorithm?: LayoutAlgorithm;
  entries: ViewLayoutEntryItem[];
}

export interface UserViewPreferenceItem {
  id?: string;
  project_id: string;
  user_id: string;
  default_view_id: string | null;
  ui_mode: 'basic' | 'advanced';
  theme: 'dark' | 'light' | 'high_contrast';
  reduced_motion: boolean;
  preferences: Record<string, unknown>;
}

// VIEW-MS-B: Built-in Layers, Visibility, Lock Layer, Explain & Cross-Layer Connections
export type LayerVisMode = 'visible' | 'ghost' | 'hidden';
export type SoloOthersMode = 'ghost' | 'hidden' | 'ghost_readonly';
export type MultiLayerPolicy = 'union' | 'intersection';
export type MultiLayerLockPolicy = 'any_locked' | 'all_locked';
export type EdgeVisibilityMode =
  | 'all'
  | 'internal'
  | 'cross_layer'
  | 'selected_types'
  | 'selected_components'
  | 'none';

export interface LayerLockState {
  layout: boolean;
  config: boolean;
  edit: boolean;
}

export interface BuiltinLayerDef {
  key: string;
  name: string;
  name_pl: string;
  description: string;
  icon: string;
  color: string;
  order: number;
  default_visibility: LayerVisMode;
  is_builtin: true;
  readonly: true;
  version: number;
  primary_type_keys: string[];
  secondary_type_keys: string[];
  fallback_categories: string[];
  property_triggers: { field: string; equals: unknown }[];
}

export interface BuiltinLayersRegistryResponse {
  version: number;
  schema_version: string;
  default_fallback_layer: string;
  layers: BuiltinLayerDef[];
  primary_type_map: Record<string, string>;
  secondary_type_map: Record<string, string[]>;
  category_map: Record<string, string>;
}

export interface HiddenDependencyItem {
  relationship_id: string;
  relationship_uid?: string | null;
  type_key: string;
  direction: 'incoming' | 'outgoing';
  hidden_component_id: string;
  hidden_component_name: string;
  hidden_component_type: string;
  hidden_layer_keys: string[];
}

export interface MemberLayerExplanation {
  layer_id?: string | null;
  layer_ref?: string;
  layer_key: string;
  layer_name: string;
  layer_name_pl: string;
  role: 'primary' | 'secondary' | 'custom';
  match_source: string;
  configured_mode: LayerVisMode;
  strict_exclude: boolean;
  lock_layout: boolean;
  lock_config: boolean;
  lock_edit: boolean;
}

export interface CustomLayerMembershipInput {
  layer_id: string;
  layer_key: string;
  layer_name: string;
  mode: 'include' | 'exclude';
  scope?: 'private' | 'project' | 'org';
  match_source?: string;
}

export interface ResolvedComponentVisibility {
  component_id: string;
  component_uid?: string | null;
  effective_visibility: LayerVisMode;
  node_opacity: number;
  label_opacity: number;
  temp_revealed: boolean;
  solo_readonly: boolean;
  winning_rule: string;
  reason_code: string;
  reason_text: string;
  member_layers: MemberLayerExplanation[];
  locks: {
    layout_locked: boolean;
    edit_locked: boolean;
    locked_layout_by_layers: string[];
    locked_edit_by_layers: string[];
    lock_note: string;
  };
}

// ================= VIEW-MS-C1: Built-in 21 Analytical Overlays Library =================

export type BuiltinOverlayCategory =
  | 'security'
  | 'availability_resilience'
  | 'performance'
  | 'simulation'
  | 'architecture_finops_dq';

export type BuiltinOverlayAvailability =
  | 'ready'
  | 'requires_analysis'
  | 'requires_simulation'
  | 'requires_security_assessment'
  | 'planned_model';

export interface OverlayLegendItem {
  key: string;
  label: string;
  color: string;
  icon_tag: string;
}

export interface BuiltinOverlayDef {
  key: string;
  name: string;
  name_pl: string;
  description: string;
  category: BuiltinOverlayCategory;
  source_kind: 'domain_property' | 'security_context' | 'simulation_result' | 'analysis_metric' | 'custom';
  icon: string;
  color: string;
  order: number;
  version: number;
  is_builtin: true;
  readonly: true;
  availability_status: BuiltinOverlayAvailability;
  required_data_sources: string[];
  planned_requirement: string | null;
  compatible_models: string[];
  channels: string[];
  unit: string | null;
  unknown_handling: {
    label: string;
    color: string;
    description: string;
  };
  legend: OverlayLegendItem[];
}

export interface BuiltinOverlaysRegistryResponse {
  version: number;
  schema_version: string;
  overlays: BuiltinOverlayDef[];
}

export type OverlayDataOrigin = 'declared' | 'calculated' | 'measured' | 'simulated' | 'unknown';

export type OverlaySeverity =
  | 'ok'
  | 'info'
  | 'warn'
  | 'high'
  | 'crit'
  | 'unknown'
  | 'planned'
  | 'improved'
  | 'regressed';

export interface NodeOverlayEvaluation {
  severity: OverlaySeverity;
  borderColor: string;
  bgTint: string;
  badgeText: string;
  badgeIconTag: string;
  secondaryLabel?: string;
  dataOrigin: OverlayDataOrigin;
  tooltip: string;
  missingFields?: string[];
  isUnknown: boolean;
}

export interface EdgeOverlayEvaluation {
  stroke: string;
  strokeWidth: number;
  strokeDasharray?: string;
  label?: string;
  animated: boolean;
  tooltip?: string;
}

export interface OverlaySummaryMetric {
  label: string;
  value: string;
  tone?: 'ok' | 'info' | 'warn' | 'crit' | 'muted';
}

export interface OverlayEvaluationResult {
  overlay: BuiltinOverlayDef;
  status: 'active' | 'missing_data' | 'planned_unavailable';
  statusMessage: string;
  summaryMetrics: OverlaySummaryMetric[];
  nodes: Map<string, NodeOverlayEvaluation>;
  edges: Map<string, EdgeOverlayEvaluation>;
  unknownCount: number;
}

// ================= VIEW-MS-C2: Built-in 11 View Presets & Simulation Visualization Contract =================

export interface BuiltinPresetDef {
  key: string;
  name: string;
  name_pl: string;
  description: string;
  role: string;
  perspective:
    | 'architecture'
    | 'environment'
    | 'location'
    | 'security'
    | 'cloud'
    | 'business'
    | 'ownership'
    | 'custom';
  view_mode: 'live' | 'snapshot' | 'simulation' | 'comparison';
  icon: string;
  color: string;
  order: number;
  version: number;
  is_builtin: boolean;
  readonly: boolean;
  edge_mode: EdgeVisibilityMode;
  layout_preference: 'manual' | 'group_by_host' | 'layered';
  show_legend: boolean;
  active_overlay_key: string | null;
  layer_visibility: Record<string, LayerVisMode>;
  master_filter: {
    only_warnings: boolean;
    only_with_cves: boolean;
  };
}

export interface BuiltinPresetsRegistryResponse {
  version: number;
  schema_version: string;
  presets: BuiltinPresetDef[];
}

export type SimulationDimension =
  | 'availability'
  | 'confidentiality'
  | 'integrity'
  | 'performance'
  | 'reachability'
  | 'security'
  | 'recoverability';

export type SimulationScopeMode = 'full_model' | 'view_subset';
export type SimulationBoundaryPolicy =
  | 'include_external_dependencies'
  | 'closed_boundary_with_warning';

export interface SimulationDimensions {
  availability: 'operational' | 'degraded' | 'failed' | 'unknown';
  confidentiality: 'intact' | 'at_risk' | 'breached' | 'unknown';
  integrity: 'intact' | 'at_risk' | 'compromised' | 'unknown';
  performance: 'normal' | 'degraded' | 'saturated' | 'unknown';
  reachability: 'reachable' | 'isolated' | 'exposed' | 'unknown';
  security: 'secure' | 'exposed' | 'compromised' | 'blocked' | 'unknown';
  recoverability: 'recoverable' | 'degraded_rto' | 'unrecoverable' | 'unknown';
}

export interface SimulationComponentState {
  component_id: string;
  component_uid: string | null;
  name: string;
  effect_kind: 'root_cause' | 'direct' | 'secondary' | 'mitigated' | 'unaffected';
  dimensions: SimulationDimensions;
  blocking_conditions: string[];
  controls_applied: string[];
  recovery_actions: string[];
  unknown_data: string[];
  assumptions: string[];
}

export interface SimulationRelationshipTrace {
  relationship_id: string;
  relationship_uid: string | null;
  source_id: string;
  target_id: string;
  type_key: string;
  role: 'attack_step' | 'failure_propagation' | 'blocked_path' | 'recovery_link' | 'blast_radius';
  step_index: number | null;
  rule_label: string;
}

export interface SimulationTraceStep {
  step_index: number;
  source_id: string | null;
  target_id: string;
  relationship_id: string | null;
  relationship_uid: string | null;
  transition_rule: string;
  outcome: string;
  effect_kind: 'root_cause' | 'direct' | 'secondary' | 'mitigated';
  dimension_changes: Record<string, string>;
}

export interface SimulationVisualizationOutput {
  schema_version: string;
  simulation_kind: 'attack' | 'failure' | 'impact' | 'custom';
  twin_id: string;
  model_revision: number;
  snapshot_id: string | null;
  domain_signature: string | null;
  scope_mode: SimulationScopeMode;
  boundary_policy: SimulationBoundaryPolicy;
  scope_warnings: string[];
  root_cause_ids: string[];
  affected_ids: string[];
  components: Record<string, SimulationComponentState>;
  relationships: SimulationRelationshipTrace[];
  trace: SimulationTraceStep[];
  assumptions: string[];
  raw_summary: Record<string, unknown>;
}

export interface SimulationFreshnessResult {
  is_stale: boolean;
  stale_result: boolean;
  reason: string | null;
  sim_revision: number;
  current_revision: number;
  sim_snapshot_id?: string | null;
  current_snapshot_id?: string | null;
}

export interface CausalPathEntry {
  target_id: string;
  root_cause_id: string;
  component_ids: string[];
  edge_ids: string[];
  hidden_component_ids: string[];
}

export interface OffViewImpactSummary {
  total_affected_count: number;
  visible_affected_count: number;
  ghost_affected_count: number;
  off_view_affected_count: number;
  off_view_root_cause_count: number;
  hidden_affected_ids: string[];
  ghost_affected_ids: string[];
  hidden_root_cause_ids: string[];
  ghost_root_cause_ids: string[];
  banner_message: string | null;
  causal_paths_by_component_id: Record<string, CausalPathEntry>;
}

export interface SimulationVisualizeResponse {
  twin_id: string;
  project_id: string;
  revision: number;
  simulation: SimulationVisualizationOutput;
  freshness: SimulationFreshnessResult;
  off_view_impact: OffViewImpactSummary;
  raw_result: AttackSimulationResult | FailureSimulationResult | null;
}

// INFRA-329: Role-Based Workspaces (WS-01..05)
export interface WorkspaceConceptDef {
  key: string;
  label: string;
  label_pl: string;
  description: string;
}

export interface BuiltinWorkspaceDef {
  key: string;
  name: string;
  name_pl: string;
  professional_role: string;
  professional_role_pl: string;
  description: string;
  description_pl: string;
  icon: string;
  color: string;
  order: number;
  version: number;
  default_preset_key: string;
  default_overlay_key: string | null;
  default_tab: WorkspaceTab;
  primary_tabs: WorkspaceTab[];
  default_panels: {
    explorer: boolean;
    catalog: boolean;
    properties: boolean;
    layers: boolean;
    overlays: boolean;
    analysis_drawer: boolean;
  };
  quick_actions: string[];
  kpi_metrics: string[];
  reports: string[];
  population_impact_section: boolean;
}

export interface BuiltinWorkspacesRegistryResponse {
  version: number;
  schema_version: string;
  concepts: WorkspaceConceptDef[];
  workspaces: BuiltinWorkspaceDef[];
  rbac_separation_note: string;
}

export interface ResolvedWorkspaceInfo {
  workspace_key: string;
  resolved_by_step: 1 | 2 | 3 | 4 | 5 | 6;
  resolved_by_reason:
    | 'project_explicit'
    | 'last_used'
    | 'user_global'
    | 'professional_role'
    | 'org_default'
    | 'general_fallback';
  workspace: BuiltinWorkspaceDef | null;
  rbac_separation_note: string;
}

export interface WorkspacePreferencesResponse {
  user_id: string;
  access_role: string;
  preferred_professional_role: string | null;
  global_workspace_key: string | null;
  restore_last_workspace: boolean;
  last_used_workspace_key: string | null;
  project_overrides: Record<string, string>;
  org_default_workspace_key: string | null;
  resolved: ResolvedWorkspaceInfo;
  rbac_separation_note: string;
}

// INFRA-182 / INFRA-391: Theme, Palette, Locale & Explorer Perspectives
export type ThemeMode = 'dark' | 'light' | 'high_contrast';
export type ColorblindPalette = 'default' | 'okabe_ito' | 'high_contrast';
export type AppLocale = 'pl' | 'en';
export type UiDensity = 'comfortable' | 'compact';
export type ExplorerPerspective =
  | 'infrastructure'
  | 'types'
  | 'layers'
  | 'locations_zones'
  | 'systems_apps';

export interface FocusScopeEntry {
  kind: 'full_project' | 'component' | 'dependencies' | 'dependents' | 'isolate';
  componentId?: string;
  label: string;
  includedIds?: string[];
  contextualIds?: string[];
}

// INFRA-390: Central 7-Scope Settings Architecture
export type SettingScope =
  | 'system'
  | 'installation'
  | 'user'
  | 'workspace'
  | 'project'
  | 'simulation'
  | 'snapshot';

export interface EffectiveSettingItem {
  key: string;
  section: string;
  label: string;
  label_pl: string;
  description: string;
  description_pl: string;
  value_type: 'enum' | 'bool' | 'int' | 'string';
  allowed_values: string[];
  min_value: number | null;
  max_value: number | null;
  default_value: unknown;
  effective_value: unknown;
  effective_scope: SettingScope | 'default';
  effective_scope_id: string;
  editable_scopes: SettingScope[];
  locked_system: boolean;
  requires_restart: boolean;
  requires_internet: boolean;
  advanced_only: boolean;
  overrides: Record<string, unknown>;
}

export interface EffectiveSettingsResponse {
  scopes: SettingScope[];
  context: {
    user_id: string;
    workspace_key: string | null;
    project_id: string | null;
    simulation_id: string | null;
    snapshot_id: string | null;
  };
  items: EffectiveSettingItem[];
}

// ADR-016: Behavioral Actor Simulation (BAS) persistent libraries
export type BehavioralPersistedScope = 'private' | 'project' | 'org';
export type BehavioralLibraryScope = 'builtin' | BehavioralPersistedScope;
export type BehavioralValidationStatus = 'draft' | 'valid' | 'deprecated';

export type SignalKind = 'noise' | 'curve' | 'expression' | 'distribution';
export type SignalSharingMode = 'shared_signal' | 'independent_stream';

export interface SignalDefinitionItem {
  id: string;
  project_id: string | null;
  key: string;
  name: string;
  name_pl: string;
  description: string;
  kind: SignalKind;
  sharing_mode: SignalSharingMode;
  unit: string;
  scope: BehavioralLibraryScope;
  owner_user_id: string;
  spec: Record<string, unknown>;
  validation_status: BehavioralValidationStatus;
  version: number;
  is_builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface SignalCreatePayload {
  key: string;
  name: string;
  name_pl?: string;
  description?: string;
  kind: SignalKind;
  sharing_mode?: SignalSharingMode;
  unit?: string;
  scope?: BehavioralPersistedScope;
  spec?: Record<string, unknown>;
  validation_status?: BehavioralValidationStatus;
}

export type BehaviorFlowKind =
  | 'bot_workflow'
  | 'ai_agent_policy'
  | 'business_process'
  | 'decision_modifier'
  | 'subgraph'
  | 'event_flow';

export interface BehaviorFlowItem {
  id: string;
  project_id: string | null;
  key: string;
  name: string;
  name_pl: string;
  description: string;
  flow_kind: BehaviorFlowKind;
  scope: BehavioralLibraryScope;
  owner_user_id: string;
  graph: Record<string, unknown>;
  compiled_digest: string;
  validation_status: BehavioralValidationStatus;
  version: number;
  is_builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface BehaviorFlowCreatePayload {
  key: string;
  name: string;
  name_pl?: string;
  description?: string;
  flow_kind: BehaviorFlowKind;
  scope?: BehavioralPersistedScope;
  graph?: Record<string, unknown>;
  validation_status?: BehavioralValidationStatus;
}

export type ActorArchetype = 'human' | 'bot' | 'ai_agent';

export interface ActorDefinitionItem {
  id: string;
  project_id: string | null;
  key: string;
  name: string;
  name_pl: string;
  description: string;
  archetype: ActorArchetype;
  role_tag: string;
  default_instance_count: number;
  scope: BehavioralLibraryScope;
  owner_user_id: string;
  capabilities: Record<string, unknown>;
  archetype_spec: Record<string, unknown>;
  preferences: Record<string, unknown>;
  validation_status: BehavioralValidationStatus;
  version: number;
  is_builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface ActorCreatePayload {
  key: string;
  name: string;
  name_pl?: string;
  description?: string;
  archetype: ActorArchetype;
  role_tag?: string;
  default_instance_count?: number;
  scope?: BehavioralPersistedScope;
  capabilities?: Record<string, unknown>;
  archetype_spec?: Record<string, unknown>;
  preferences?: Record<string, unknown>;
  validation_status?: BehavioralValidationStatus;
}

export interface BehavioralScenarioItem {
  id: string;
  project_id: string | null;
  twin_id: string | null;
  key: string;
  name: string;
  description: string;
  scope: BehavioralPersistedScope;
  owner_user_id: string;
  duration_sec: number;
  dt_sec: number;
  seed: number;
  actor_bindings: Record<string, unknown>[];
  mas_topology: Record<string, unknown>;
  timeline: Record<string, unknown>[];
  version: number;
  created_at: string;
  updated_at: string;
}

export interface BehavioralScenarioCreatePayload {
  key: string;
  name: string;
  description?: string;
  twin_id?: string | null;
  scope?: BehavioralPersistedScope;
  duration_sec?: number;
  dt_sec?: number;
  seed?: number;
  actor_bindings?: Record<string, unknown>[];
  mas_topology?: Record<string, unknown>;
  timeline?: Record<string, unknown>[];
}

export interface BehavioralLibraryClonePayload {
  key?: string;
  name?: string;
  name_pl?: string;
  scope?: BehavioralPersistedScope;
}

// ADR-016 Phase 2: Signal Preview, Flow Block Catalog & BAS Execution Engine contracts
export interface SignalPreviewResponse {
  signal_id: string;
  key: string;
  name: string;
  kind: SignalKind;
  unit: string;
  sharing_mode: SignalSharingMode;
  times: number[];
  values: number[];
  stats: {
    min: number;
    max: number;
    mean: number;
    std: number;
    p10: number;
    p90: number;
  };
}

export type BehaviorFlowPinType = 'exec' | 'number' | 'bool' | 'string';

export type BehaviorFlowBlockCategory =
  | 'control'
  | 'math'
  | 'logic'
  | 'signal'
  | 'bot'
  | 'business'
  | 'ai_mas'
  | 'event';

export interface BehaviorFlowPinMeta {
  name: string;
  pin_type: BehaviorFlowPinType;
  label: string;
}

export interface BehaviorFlowBlockMeta {
  block_type: string;
  category?: BehaviorFlowBlockCategory;
  flow_kinds: BehaviorFlowKind[];
  label: string;
  label_pl: string;
  default_params: Record<string, unknown>;
  inputs?: BehaviorFlowPinMeta[];
  outputs?: BehaviorFlowPinMeta[];
}

export interface BehaviorFlowPreviewPayload {
  flow_kind: BehaviorFlowKind;
  graph: Record<string, unknown>;
  time_sec?: number;
  seed?: number;
  component_metrics?: Record<string, Record<string, number>>;
  event_context?: Record<string, unknown> | null;
}

export interface BehaviorFlowPreviewResponse {
  steps_executed: number;
  total_latency_ms: number;
  called_components: Record<string, number>;
  variables: Record<string, number>;
  node_outputs: Record<string, Record<string, unknown>>;
  visited_node_ids: string[];
  sla_breached: boolean;
  compensated: boolean;
  terminated_by_step_cap: boolean;
  emitted_effects?: Record<string, unknown>[];
  emitted_secondary_events?: {
    event_type: string;
    delay_min: number;
    target_scope?: string;
    description?: string;
  }[];
  event_absorbed?: boolean;
  absorbed_reason?: string | null;
  indeterminate_inputs?: string[];
  grace_delay_min?: number;
}

export interface BehavioralCatalogResponse {
  module: 'behavioral_actor';
  archetypes: {
    archetype: ActorArchetype;
    label: string;
    label_pl: string;
    editor_kind: 'radar' | 'block_flow' | 'mas_policy';
    has_frustration: boolean;
    supports_circuit_breaker?: boolean;
    supports_mas?: boolean;
  }[];
  flow_blocks: BehaviorFlowBlockMeta[];
}

export interface BehavioralFaultWindowInput {
  component_id: string;
  start_sec: number;
  end_sec: number;
  capacity_scale?: number;
  added_latency_ms?: number;
  forced_error_rate_pct?: number;
}

export interface BehavioralActorBindingExecuteInput {
  actor_id: string;
  instance_count?: number;
  target_component_ids?: string[];
  business_flow_id?: string | null;
  enabled?: boolean;
}

export interface BehavioralExecutePayload {
  scenario_id?: string | null;
  twin_id?: string | null;
  model?: InfraModel | null;
  duration_sec?: number;
  dt_sec?: number;
  seed?: number;
  actor_bindings?: BehavioralActorBindingExecuteInput[];
  fault_windows?: BehavioralFaultWindowInput[];
  persist_execution?: boolean;
}

export interface ActorRunSummaryItem {
  actor_id: string;
  actor_key: string;
  name: string;
  archetype: ActorArchetype;
  instance_count: number;
  internal_execution_strategy: 'discrete_instances' | 'internal_bucket_aggregation';
  total_emitted: number;
  total_succeeded: number;
  total_failed: number;
  total_retried: number;
  total_circuit_blocked: number;
  total_fallback_routed: number;
  total_dead_letter: number;
  total_abandoned: number;
  has_frustration: boolean;
  avg_frustration: number | null;
  max_frustration: number | null;
  circuit_breaker_enabled: boolean;
  circuit_breaker_trips: number;
  circuit_breaker_recoveries: number;
  final_circuit_state: 'disabled' | 'closed' | 'open' | 'half_open';
  llm_calls: number;
  tool_calls: number;
  tokens_consumed: number;
  budget_exhausted_tasks: number;
  final_state_distribution: Record<string, number>;
}

export interface BusinessProcessSummaryItem {
  flow_id: string;
  flow_key: string;
  name: string;
  sla_target_ms: number | null;
  executions: number;
  completed: number;
  compensated: number;
  sla_met_count: number;
  sla_met_pct: number | null;
  avg_duration_ms: number | null;
  bound_components: string[];
}

export interface ComponentRunSummaryItem {
  component_id: string;
  component_uid: string | null;
  name: string;
  data_presence: 'OBSERVED' | 'NOT_APPLICABLE';
  total_requests: number;
  total_errors: number;
  peak_rps: number | null;
  avg_latency_ms: number | null;
  error_rate_pct: number | null;
}

export interface BehavioralExecuteResponse {
  execution_id: string;
  mode: 'behavioral_actor';
  model_digest: string;
  manifest_digest: string;
  result_digest: string;
  duration_sec: number;
  dt_sec: number;
  seed: number;
  wall_time_ms: number;
  request_conservation_ok: boolean;
  base_snapshot_immutable: boolean;
  manifest: Record<string, unknown>;
  summary: Record<string, unknown>;
  actor_summaries: ActorRunSummaryItem[];
  business_process_summaries: BusinessProcessSummaryItem[];
  component_summaries: ComponentRunSummaryItem[];
  mas_summary?: Record<string, unknown> | null;
  pheromone_overlay?: Record<string, number>;
  a2a_emitters?: Record<string, unknown>[];
  frames: {
    tick: number;
    time_sec: number;
    total_emitted: number;
    total_succeeded: number;
    total_failed: number;
    total_circuit_blocked: number;
    total_abandoned: number;
    actor_states: Record<string, Record<string, unknown>>;
    component_metrics?: Record<
      string,
      {
        rps: number;
        latency_ms: number;
        error_rate_pct: number;
        requests?: number;
        errors?: number;
      }
    >;
    pheromone_intensities?: Record<string, number>;
    a2a_emitters?: Record<string, unknown>[];
  }[];
}

export interface ExperimentCAiSwarmComparison {
  call_amplification_c1: number;
  call_amplification_c2: number;
  llm_429_rate_pct_c1: number;
  llm_429_rate_pct_c2: number;
  polling_overhead_rps_c1: number;
  polling_overhead_rps_c2: number;
  lock_contention_pct_c1: number;
  lock_contention_pct_c2: number;
  tool_b_share_during_fault_pct_c1: number;
  tool_b_share_during_fault_pct_c2: number;
  final_poisoned_ratio_c1: number;
  final_poisoned_ratio_c2: number;
  post_incident_success_pct_c1: number;
  post_incident_success_pct_c2: number;
  wall_time_total_ms: number;
  all_invariants_ok: boolean;
}

export interface ExperimentCAiSwarmResponse {
  experiment: 'experiment_c_ai_swarm_cascade';
  seed: number;
  duration_sec: number;
  model: InfraModel;
  c1_naive: BehavioralExecuteResponse;
  c2_guarded: BehavioralExecuteResponse;
  comparison: ExperimentCAiSwarmComparison;
}

// ADR-016 Phase 4: Bridges to Failure Sim, Attack Sim & 2D/3D Inspector
export interface FailureBehavioralSignalOverlay {
  signal_id: string;
  signal_key: string;
  signal_name: string;
  signal_name_pl: string;
  kind: SignalKind;
  unit: string;
  scope: BehavioralLibraryScope;
  seed: number;
  steps: number;
  stats: {
    min: number;
    max: number;
    mean: number;
    std: number;
    p10: number;
    p90: number;
  };
  disturbance_severity: number;
  effective_impact_boost_pct: number;
  base_degraded_impact_pct: number;
  effective_degraded_impact_pct: number;
  advisory_note: string;
}

export interface AttackBehavioralActorContext {
  actor_id: string;
  actor_key: string;
  name: string;
  name_pl: string;
  archetype: ActorArchetype;
  role_tag: string;
  scope: BehavioralLibraryScope;
  default_instance_count: number;
  persistence_factor: number;
  capabilities_respected: boolean;
  behavior_note: string;
}

export interface AttackMemoryPoisoningImpact {
  enabled: boolean;
  vector: 'memory_poisoning';
  selection_mode: string;
  poisoned_ratio: number;
  targeted_component_ids: string[];
  targeted_component_names: string[];
  total_evaluated_reads: number;
  poisoned_reads: number;
  estimated_bad_decision_rate_pct: number;
  estimated_replan_amplification: number;
  severity: SeverityLevel;
  mitigation_recommendations: string[];
}

export interface ComponentBehavioralMasRole {
  role: 'blackboard' | 'shared_memory' | 'a2a_broker' | 'llm_gateway' | 'tool_endpoint' | string;
  source_kind: 'actor' | 'scenario';
  source_id: string;
  source_name: string;
}

export interface ComponentBehavioralBoundActor {
  id: string;
  key: string;
  name: string;
  name_pl: string;
  archetype: ActorArchetype;
  role_tag: string;
  scope: BehavioralLibraryScope;
  binding_kind: string;
  scenario_name?: string | null;
}

export interface ComponentBehavioralBoundFlow {
  id: string;
  key: string;
  name: string;
  name_pl: string;
  flow_kind: BehaviorFlowKind;
  scope: BehavioralLibraryScope;
  sla_target_ms?: number | null;
  block_ids: string[];
  block_labels: string[];
}

export interface ComponentBehavioralBoundScenario {
  id: string;
  key: string;
  name: string;
  scope: BehavioralPersistedScope;
}

export interface ComponentBehavioralBindingsResponse {
  project_id: string;
  component_ref: string;
  component_uid?: string | null;
  read_only: boolean;
  mas_roles: ComponentBehavioralMasRole[];
  bound_actors: ComponentBehavioralBoundActor[];
  bound_flows: ComponentBehavioralBoundFlow[];
  bound_scenarios: ComponentBehavioralBoundScenario[];
  total_bindings: number;
}

// Modular Simulation Events / Disruptions Library (6 domains, YAML builtins + DB CRUD + event_flow + SignalRef)
export type SimulationEventDomain =
  | 'physical'
  | 'os_process'
  | 'network'
  | 'data_storage'
  | 'application'
  | 'operational';

export type SimulationEventKind =
  | 'disruption'
  | 'degradation'
  | 'environmental'
  | 'maintenance'
  | 'operational_change'
  | 'recovery';

export type SimulationEventSeverity = 'low' | 'medium' | 'high' | 'critical';

export type SimulationEventTargetScope =
  | 'component'
  | 'failure_domain'
  | 'location'
  | 'relationship'
  | 'architecture';

export type SimulationEventSupportStatus =
  | 'SIMULATION_SUPPORTED'
  | 'PARTIALLY_SUPPORTED'
  | 'DETECTION_ONLY'
  | 'NOT_SUPPORTED';

export interface SimulationEventSecondaryTemplate {
  event_type: string;
  trigger: 'on_start' | 'on_revert' | 'delayed';
  delay_min: number;
  description: string;
}

export interface SimulationEventSpec {
  failure_mode: FailureMode;
  default_duration_min: number;
  reversible: boolean;
  replace_mult: number;
  data_loss_risk: boolean;
  degrade_only: boolean;
  force_failover_works?: boolean | null;
  force_ha_works?: boolean | null;
  grace_period_property?: string | null;
  applicable_domain_kinds?: string[];
  applicable_component_types?: string[];
  required_properties?: string[];
  duration_signal_key?: string | null;
  mitigation_failure_signal_key?: string | null;
  intensity_signal_key?: string | null;
  occurrence_signal_key?: string | null;
  event_flow_key?: string | null;
  direct_effects?: Record<string, string>;
  secondary_events?: SimulationEventSecondaryTemplate[];
  mitigating_controls?: string[];
  reference_case_studies?: string[];
  limitations?: string[];
}

export interface SimulationEventItem {
  id: string;
  project_id: string | null;
  key: string;
  name: string;
  name_pl: string;
  description: string;
  domain: SimulationEventDomain;
  event_kind: SimulationEventKind;
  severity: SimulationEventSeverity;
  target_scope: SimulationEventTargetScope;
  simulation_support: SimulationEventSupportStatus;
  scope: BehavioralLibraryScope;
  owner_user_id: string;
  spec: SimulationEventSpec;
  compiled_digest: string;
  validation_status: BehavioralValidationStatus;
  version: number;
  is_builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface SimulationEventCreatePayload {
  key: string;
  name: string;
  name_pl?: string;
  description?: string;
  domain?: SimulationEventDomain;
  event_kind?: SimulationEventKind;
  severity?: SimulationEventSeverity;
  target_scope?: SimulationEventTargetScope;
  simulation_support?: SimulationEventSupportStatus;
  scope?: BehavioralPersistedScope;
  spec?: Partial<SimulationEventSpec>;
  validation_status?: BehavioralValidationStatus;
}

export interface SimulationEventEvaluatePayload {
  twin_id?: string | null;
  model?: InfraModel | null;
  target_component_ids?: string[];
  target_domain_ids?: string[];
  duration_minutes?: number | null;
  seed?: number;
  monte_carlo_runs?: number;
  use_stochastic_duration?: boolean;
}

export interface SimulationEventStochasticSummary {
  runs: number;
  seed_start: number;
  seed_end: number;
  outage_triggered_count: number;
  absorbed_count: number;
  outage_probability_pct: number;
  duration_p50_min: number;
  duration_p95_min: number;
  duration_max_min: number;
  grace_delay_p50_min: number;
}

export interface SimulationEventEvaluationResponse {
  event_id: string;
  event_key: string;
  event_name: string;
  event_name_pl: string;
  domain: SimulationEventDomain;
  event_kind: SimulationEventKind;
  severity: SimulationEventSeverity;
  target_scope: SimulationEventTargetScope;
  simulation_support: SimulationEventSupportStatus;
  event_flow_key?: string | null;
  resolved_target_component_ids: string[];
  resolved_target_domain_ids: string[];
  observed_target_properties: Record<string, unknown>;
  limitations: string[];
  mitigating_controls: string[];
  reference_case_studies: string[];
  seed: number;
  duration_minutes: number;
  duration_hours: number;
  duration_source: string;
  grace_delay_minutes: number;
  effective_outage_minutes?: number;
  event_absorbed: boolean;
  absorbed_reason?: string | null;
  effective_failure_mode: FailureMode;
  reversible: boolean;
  replace_mult: number;
  data_loss_risk: boolean;
  degrade_only: boolean;
  force_failover_works?: boolean | null;
  force_ha_works?: boolean | null;
  sampled_signals: Record<string, number>;
  emitted_effects: Record<string, unknown>[];
  secondary_events: {
    event_type: string;
    delay_min: number;
    trigger?: string;
    description?: string;
  }[];
  indeterminate_inputs: string[];
  flow_trace?: Record<string, unknown> | null;
  simulation_events?: Record<string, unknown>[];
  stochastic_summary?: SimulationEventStochasticSummary | null;
}

export interface SimulationEventCatalogMetaResponse {
  catalog_version: string;
  catalog_digest: string;
  builtin_count: number;
  total_visible: number;
  domains: SimulationEventDomain[];
  event_kinds: SimulationEventKind[];
  severities: SimulationEventSeverity[];
  target_scopes: SimulationEventTargetScope[];
  simulation_support_statuses: SimulationEventSupportStatus[];
  counts_by_domain: Partial<Record<SimulationEventDomain, number>>;
  counts_by_support: Partial<Record<SimulationEventSupportStatus, number>>;
}
