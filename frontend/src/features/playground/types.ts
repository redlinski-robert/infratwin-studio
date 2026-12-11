/**
 * InfraTwin Studio – Experimental Simulation Playground (DO NOT MERGE)
 * Frontend TypeScript domain & visualization contracts aligned with backend /api/v1/playground/*.
 */
import type { InfraModel } from '../../types/infratwin';

export type DataPresenceState =
  | 'value'
  | 'zero'
  | 'null'
  | 'unknown'
  | 'not_applicable'
  | 'not_calculated'
  | 'disabled'
  | 'incomplete'
  | 'limit_reached';

export type NoiseKind =
  | 'white'
  | 'gaussian'
  | 'pink'
  | 'brownian'
  | 'perlin'
  | 'simplex'
  | 'random_walk'
  | 'burst'
  | 'impulse'
  | 'periodic_disturbance';

export type NoiseMode = 'temporal' | 'spatial' | 'correlated' | 'independent' | 'visual';

export interface NoiseGeneratorSpec {
  kind: NoiseKind;
  mode: NoiseMode;
  amplitude: number;
  frequency: number;
  seed: number;
  bias: number;
  scale: number;
  persistence: number;
  correlation: number;
  minimum?: number | null;
  maximum?: number | null;
  octaves?: number;
  stream_key?: string;
}

export type PortType = 'number' | 'boolean' | 'signal' | 'state';

export type OperatorCategory =
  | 'arithmetic'
  | 'mathematical'
  | 'logical'
  | 'temporal'
  | 'statistical'
  | 'domain'
  | 'noise';

export interface OperatorPortSpec {
  name: string;
  port_type: PortType;
  required: boolean;
  default?: number | boolean | string | null;
  unit?: string | null;
}

export interface OperatorDefinition {
  op_type: string;
  category: OperatorCategory;
  label: string;
  label_pl: string;
  implemented: boolean;
  inputs: OperatorPortSpec[];
  outputs: OperatorPortSpec[];
  default_params: Record<string, unknown>;
  rule_ir_compatible: boolean;
  description: string;
}

export interface OperatorNode {
  id: string;
  op_type: string;
  label: string;
  params: Record<string, unknown>;
  unit?: string | null;
  x: number;
  y: number;
}

export interface OperatorEdge {
  id: string;
  source_node: string;
  source_port: string;
  target_node: string;
  target_port: string;
}

export interface OperatorGraph {
  id: string;
  name: string;
  nodes: OperatorNode[];
  edges: OperatorEdge[];
  output_node_id?: string | null;
  output_port: string;
}

export interface OperatorValidationIssue {
  severity: 'error' | 'warning';
  code: string;
  message: string;
  node_id?: string | null;
  edge_id?: string | null;
}

export interface OperatorValidationResult {
  valid: boolean;
  topological_order: string[];
  cycle_nodes: string[];
  issues: OperatorValidationIssue[];
  rule_ir_compatible: boolean;
}

export type ActorRoleKind =
  | 'end_user'
  | 'power_user'
  | 'administrator'
  | 'api_client'
  | 'automated_process'
  | 'monitoring_agent'
  | 'bot'
  | 'attacker'
  | 'custom_actor';

export type SimulationGranularity = 'aggregate' | 'cohort' | 'agent_based';

export type InteractionMechanism = 'http_retry' | 'manual_refresh' | 'polling' | 'icmp_monitoring';

export type RetryStrategyKind = 'none' | 'fixed_interval' | 'exponential_backoff' | 'linear_backoff';

export interface RetryPolicySpec {
  strategy: RetryStrategyKind;
  base_delay_sec: number;
  max_delay_sec: number;
  jitter_ratio: number;
  max_retries: number;
  retry_multiplier: number;
  timeout_sec: number;
}

export interface ActorProfile {
  id: string;
  name: string;
  role: ActorRoleKind;
  granularity: SimulationGranularity;
  population_size: number;
  base_request_rate_rps: number;
  activity_distribution: 'constant' | 'poisson' | 'diurnal_curve' | 'operator_graph';
  allowed_actions: string[];
  target_component_ids: string[];
  constraints: Record<string, unknown>;
  patience_sec: number;
  retry_probability: number;
  wait_probability: number;
  abandon_probability: number;
  interaction_mechanism: InteractionMechanism;
  retry_policy: RetryPolicySpec;
  error_reaction: 'retry_policy' | 'manual_reload_burst' | 'backoff_on_high_error' | 'constant_probe';
  noise?: NoiseGeneratorSpec | null;
  operator_graph?: OperatorGraph | null;
  time_curve_points?: [number, number][];
  enabled: boolean;
}

export type SculptToolKind =
  | 'cut'
  | 'failure_brush'
  | 'degrade'
  | 'noise'
  | 'mask'
  | 'heal'
  | 'inflate'
  | 'deflate'
  | 'smooth'
  | 'collapse'
  | 'fracture'
  | 'clone'
  | 'extrude'
  | 'subdivide';

export type SculptSelectionMode =
  | 'spatial_distance'
  | 'graph_distance'
  | 'component_hierarchy'
  | 'failure_domain'
  | 'group_or_layer'
  | 'explicit_selection';

export type BrushFalloffKind = 'constant' | 'linear' | 'smooth' | 'gaussian';

export interface SculptBrushParams {
  radius: number;
  strength: number;
  falloff: BrushFalloffKind;
  probability: number;
  seed: number;
  start_sec: number;
  duration_sec?: number | null;
  target_component_types: string[];
  target_layers: string[];
  target_state_dimensions: string[];
  selection_mode: SculptSelectionMode;
  max_hops: number;
}

export interface SculptOperationRequest {
  tool: SculptToolKind;
  anchor_component_id?: string | null;
  anchor_position?: [number, number] | null;
  explicit_component_ids: string[];
  explicit_relationship_ids: string[];
  brush: SculptBrushParams;
  existing_masked_ids: string[];
  noise_spec?: NoiseGeneratorSpec | null;
}

export interface SculptTargetPreview {
  component_id: string;
  name: string;
  distance: number;
  weight: number;
  effective_strength: number;
}

export interface SculptPreviewResult {
  tool: SculptToolKind;
  implemented: boolean;
  selection_mode: SculptSelectionMode;
  affected_components: SculptTargetPreview[];
  affected_relationship_ids: string[];
  excluded_masked_ids: string[];
  modifier_preview: ModifierStackItem | null;
  warnings: string[];
}

export type ModifierType =
  | 'base_snapshot'
  | 'actor_population'
  | 'traffic_generator'
  | 'noise_injection'
  | 'component_failure'
  | 'retry_policy'
  | 'network_degradation'
  | 'recovery_event'
  | 'sculpt_operation'
  | 'operator_binding';

export interface TimeWindowSpec {
  start_sec: number;
  end_sec?: number | null;
}

export interface ModifierScope {
  component_ids: string[];
  relationship_ids: string[];
  layers: string[];
  component_types: string[];
  selection_mode: SculptSelectionMode;
}

export interface ModifierStackItem {
  id: string;
  order: number;
  enabled: boolean;
  name: string;
  modifier_type: ModifierType;
  params: Record<string, unknown>;
  scope: ModifierScope;
  time_window?: TimeWindowSpec | null;
  priority: number;
  conflict_policy: 'priority_wins' | 'most_severe_wins' | 'error_on_conflict' | 'mark_indeterminate';
}

export type HeatmapMetricKey =
  | 'cpu_utilization'
  | 'memory_utilization'
  | 'network_utilization'
  | 'request_density'
  | 'latency_ms'
  | 'error_rate'
  | 'failure_propagation'
  | 'blast_radius'
  | 'spof'
  | 'attack_exposure'
  | 'risk'
  | 'recovery_status';

export interface HeatmapMetricValue {
  presence: DataPresenceState;
  value: number | null;
  unit: string;
}

export interface HeatmapConfig {
  enabled: boolean;
  metric: HeatmapMetricKey;
  normalization: 'fixed' | 'dynamic';
  minOverride: number;
  maxOverride: number;
  warnThreshold: number;
  critThreshold: number;
  opacity: number;
  showNodes: boolean;
  showEdges: boolean;
  showSpatialGradient: boolean;
  layerFilter: string | null;
}

export interface ComponentTickSnapshot {
  component_id: string;
  availability: 'operational' | 'degraded' | 'unavailable' | 'recovering';
  capacity_rps: number;
  incoming_rps: number;
  completed_rps: number;
  failed_rps: number;
  queue_length: number;
  latency_ms: number;
  p95_latency_ms: number;
  error_rate_pct: number;
  cpu_utilization_pct: number;
  memory_utilization_pct: number;
  network_utilization_pct: number;
  metrics: Record<string, HeatmapMetricValue>;
}

export type EdgeFlowKind =
  | 'http_request'
  | 'service_comm'
  | 'network_traffic'
  | 'queue_message'
  | 'retry'
  | 'error'
  | 'timeout'
  | 'security_event'
  | 'recovery'
  | 'abandoned';

export interface EdgeFlowDescriptor {
  relationship_id: string;
  source_id: string;
  target_id: string;
  flow_kind: EdgeFlowKind;
  rate_rps: number;
  latency_ms: number;
  active: boolean;
}

export interface SimulationTickFrame {
  tick: number;
  time_sec: number;
  original_requests: number;
  retry_requests: number;
  completed_requests: number;
  failed_requests: number;
  abandoned_requests: number;
  pending_requests: number;
  queue_length: number;
  throughput_rps: number;
  latency_ms: number;
  p95_latency_ms: number;
  error_rate_pct: number;
  resource_utilization_pct: number;
  affected_actors: number;
  active_events: string[];
  components: Record<string, ComponentTickSnapshot>;
  edge_flows: EdgeFlowDescriptor[];
}

export interface SimulationSummaryMetrics {
  total_original_requests: number;
  total_retry_requests: number;
  total_attempts: number;
  total_completed_requests: number;
  total_failed_attempts: number;
  total_abandoned_requests: number;
  final_pending_requests: number;
  final_queue_length: number;
  peak_queue_length: number;
  peak_retry_rps: number;
  peak_error_rate_pct: number;
  avg_throughput_rps: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  peak_utilization_pct: number;
  recovery_time_sec: number | null;
  peak_affected_actors: number;
  request_conservation_ok: boolean;
  attempt_conservation_ok: boolean;
  execution_wall_ms: number;
  events_processed: number;
}

export interface ScenarioGraphDelta {
  base_domain_signature: string;
  deactivated_relationship_ids: string[];
  masked_component_ids: string[];
  initial_failed_component_ids: string[];
  stack_execution_order: string[];
  chronological_event_order: string[];
  conflicts: Array<{
    target_key: string;
    winning_modifier_id: string;
    competing_modifier_ids: string[];
    policy: string;
    reason: string;
  }>;
}

export interface PlaygroundSimulationRequest {
  scenario_id: string;
  scenario_name: string;
  model: InfraModel;
  duration_sec: number;
  dt_sec: number;
  seed: number;
  actors: ActorProfile[];
  modifiers: ModifierStackItem[];
  operators?: OperatorGraph[];
}

export interface PlaygroundSimulationResult {
  scenario_id: string;
  scenario_name: string;
  status: 'COMPLETED' | 'CANCELLED' | 'PARTIAL_LIMIT_EXCEEDED';
  limit_reason?: string | null;
  seed: number;
  duration_sec: number;
  dt_sec: number;
  base_domain_signature: string;
  delta: ScenarioGraphDelta;
  frames: SimulationTickFrame[];
  summary: SimulationSummaryMetrics;
}

export interface RetryStormParams {
  population_size: number;
  duration_sec: number;
  base_rps: number;
  app_capacity_rps: number;
  db_capacity_rps: number;
  queue_limit: number;
  timeout_sec: number;
  retry_probability: number;
  wait_probability: number;
  abandon_probability: number;
  disturbance_start_sec: number;
  disturbance_amplitude_rps: number;
  failure_start_sec: number;
  recovery_sec: number;
  fixed_retry_delay_sec: number;
  fixed_max_retries: number;
  backoff_base_delay_sec: number;
  backoff_max_delay_sec: number;
  backoff_jitter_ratio: number;
  backoff_max_retries: number;
  seed: number;
  granularity: SimulationGranularity;
}

export interface RetryStormComparisonResult {
  params: RetryStormParams;
  base_model: InfraModel;
  scenario_a_normal: PlaygroundSimulationResult;
  scenario_b_fixed_retry: PlaygroundSimulationResult;
  scenario_c_exp_backoff_jitter: PlaygroundSimulationResult;
}

export interface ParticleVisualConfig {
  enabled: boolean;
  aggregationFactor: number; // requests represented per rendered particle
  maxParticles: number; // strict GPU instance cap (never affects simulation results)
  speed: number;
  size: number;
  density: number;
  trail: number; // 0..3 trail segments per particle
  opacity: number;
}
