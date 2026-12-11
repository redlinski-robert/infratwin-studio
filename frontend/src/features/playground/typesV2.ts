/**
 * InfraTwin Studio – Simulation Playground V2: Procedural Behavior & Interactive Simulation
 * Frontend TypeScript domain & UI contracts matching `/api/v1/playground/v2/*`.
 */
import type { InfraModel } from '../../types/infratwin';
import type {
  ActorRoleKind,
  BrushFalloffKind,
  DataPresenceState,
  InteractionMechanism,
  NoiseGeneratorSpec,
  RetryPolicySpec,
  SculptSelectionMode,
  SimulationGranularity,
} from './types';

// ---------------------------------------------------------------------------
// 1. Workspace Navigation & Dock Preferences (Section 3)
// ---------------------------------------------------------------------------

export type PlaygroundV2EditorTab =
  | 'simulation'
  | 'actors'
  | 'blueprint'
  | 'functions'
  | 'curves'
  | 'noise'
  | 'timeline'
  | 'history'
  | 'results';

export interface PlaygroundV2LayoutPrefs {
  leftWidth: number;
  rightWidth: number;
  bottomHeight: number;
  leftCollapsed: boolean;
  rightCollapsed: boolean;
  bottomCollapsed: boolean;
  maximizedEditor: boolean;
}

// ---------------------------------------------------------------------------
// 2. Shared Noise Signal Library (Section 13)
// ---------------------------------------------------------------------------

export type NoiseSharingMode = 'shared_signal' | 'independent_stream';

export interface NamedNoiseSource {
  id: string;
  name: string;
  description: string;
  spec: NoiseGeneratorSpec;
  duration_sec: number;
  temporal_resolution_sec: number;
  sharing_mode: NoiseSharingMode;
  render_only: boolean;
}

export interface NoiseStatsSummary {
  min: number;
  max: number;
  mean: number;
  std: number;
  p10: number;
  p90: number;
}

// ---------------------------------------------------------------------------
// 3. Curve Editor & Custom Function Editor (Sections 10, 11, 12)
// ---------------------------------------------------------------------------

export type CurveInterpolation = 'step' | 'linear' | 'smooth' | 'bezier';
export type CurveRepeatMode = 'none' | 'loop' | 'pingpong';

export interface CurveKeyframe {
  t: number;
  value: number;
  interpolation: CurveInterpolation;
  handle_in_dt?: number;
  handle_in_dv?: number;
  handle_out_dt?: number;
  handle_out_dv?: number;
}

export interface CurveSpec {
  id: string;
  name: string;
  description: string;
  input_unit: string;
  output_unit: string;
  points: CurveKeyframe[];
  min_value?: number | null;
  max_value?: number | null;
  repeat_mode: CurveRepeatMode;
  reverse: boolean;
  time_scale: number;
  value_scale: number;
  value_offset: number;
}

export type BlueprintPortType =
  | 'boolean'
  | 'integer'
  | 'float'
  | 'probability'
  | 'percentage'
  | 'duration'
  | 'rate'
  | 'time'
  | 'vector'
  | 'distribution'
  | 'time_series'
  | 'component_ref'
  | 'actor_ref'
  | 'state_ref'
  | 'event'
  | 'action';

export interface FunctionArgumentSpec {
  name: string;
  port_type: BlueprintPortType;
  unit?: string | null;
  default: number;
  min_value?: number | null;
  max_value?: number | null;
}

export interface FunctionTestCase {
  name: string;
  inputs: Record<string, number>;
  expected?: number | null;
  tolerance?: number;
}

export interface CustomExpressionSpec {
  id: string;
  name: string;
  description: string;
  version: number;
  expression: string;
  arguments: FunctionArgumentSpec[];
  return_type: BlueprintPortType;
  return_unit?: string | null;
  min_output?: number | null;
  max_output?: number | null;
  test_cases: FunctionTestCase[];
}

// ---------------------------------------------------------------------------
// 4. Visual Blueprint Editor V2 (Section 9)
// ---------------------------------------------------------------------------

export type OperatorPurity = 'pure' | 'stateful' | 'event_emitter';

export interface BlueprintPortSpec {
  name: string;
  port_type: BlueprintPortType;
  unit?: string | null;
  required: boolean;
  default?: unknown;
}

export interface BlueprintOperatorDef {
  op_type: string;
  category:
    | 'arithmetic'
    | 'mathematical'
    | 'logical'
    | 'temporal'
    | 'statistical'
    | 'domain'
    | 'signal'
    | 'custom';
  label: string;
  label_pl: string;
  purity: OperatorPurity;
  breaks_cycle: boolean;
  implemented: boolean;
  inputs: BlueprintPortSpec[];
  outputs: BlueprintPortSpec[];
  default_params: Record<string, unknown>;
  description: string;
}

export interface BlueprintNodeSpec {
  id: string;
  op_type: string;
  label: string;
  params: Record<string, unknown>;
  x: number;
  y: number;
  group_id?: string | null;
  comment?: string | null;
  output_unit_override?: string | null;
}

export interface BlueprintEdgeSpec {
  id: string;
  source_node: string;
  source_port: string;
  target_node: string;
  target_port: string;
}

export interface BlueprintCommentBox {
  id: string;
  title: string;
  text: string;
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface BlueprintGraphSpec {
  id: string;
  name: string;
  description: string;
  version: number;
  kind: 'pure_function' | 'actor_behavior' | 'signal_graph' | 'subgraph_tile';
  nodes: BlueprintNodeSpec[];
  edges: BlueprintEdgeSpec[];
  comments: BlueprintCommentBox[];
  output_node_id?: string | null;
  output_port_name?: string | null;
  exposed_inputs: FunctionArgumentSpec[];
}

export interface BlueprintValidationIssue {
  severity: 'error' | 'warning';
  code: string;
  message: string;
  node_id?: string | null;
  edge_id?: string | null;
}

export interface BlueprintValidationResult {
  valid: boolean;
  topo_order: string[];
  max_depth: number;
  purity: OperatorPurity;
  feedback_edges: string[];
  issues: BlueprintValidationIssue[];
}

// ---------------------------------------------------------------------------
// 5. Multi-Dimensional Actor Behavior Model & Radar Chart (Sections 4-8)
// ---------------------------------------------------------------------------

export type ParameterSourceKind =
  | 'constant'
  | 'time_function'
  | 'custom_expression'
  | 'curve'
  | 'probability_distribution'
  | 'noise_source'
  | 'blueprint_output'
  | 'timeline_signal'
  | 'environment_state'
  | 'actor_state'
  | 'external_metric';

export type SamplingCadence =
  | 'init_actor'
  | 'cohort_distribution'
  | 'time_varying'
  | 'on_event'
  | 'env_reactive';

export type BehaviorGroup =
  | 'activity'
  | 'predictability'
  | 'problem_reaction'
  | 'competence'
  | 'preferences'
  | 'custom';

export interface ParameterValueSource {
  source_kind: ParameterSourceKind;
  cadence: SamplingCadence;
  constant_value: number;
  expression?: string | null;
  function_id?: string | null;
  curve_id?: string | null;
  noise_id?: string | null;
  blueprint_id?: string | null;
  timeline_signal_key?: string | null;
  metric_component_id?: string | null;
  metric_key?: string | null;
  actor_state_field?: string | null;
  dist_kind: 'normal' | 'uniform' | 'lognormal' | 'bernoulli' | 'poisson';
  dist_param_a: number;
  dist_param_b: number;
  scale: number;
  offset: number;
  seed_offset: number;
}

export interface BehaviorDimensionSpec {
  id: string;
  name: string;
  name_pl: string;
  description: string;
  group: BehaviorGroup;
  value_type: 'float' | 'probability' | 'rate' | 'duration' | 'integer' | 'ratio';
  unit: string;
  min_value: number;
  max_value: number;
  default_value: number;
  radar_invert: boolean;
  radar_label?: string | null;
  value_source: ParameterValueSource;
  runtime_usage: string;
  implemented: boolean;
  active_on_radar: boolean;
}

export interface ActorCapabilities {
  allowed_actions: string[];
  allowed_protocols: string[];
  can_switch_target: boolean;
  can_use_backoff: boolean;
  max_requests_per_sec_cap: number;
}

export interface ActorPolicy {
  interaction_mechanism: InteractionMechanism;
  retry_policy: RetryPolicySpec;
  respect_circuit_breaker: boolean;
  allow_fallback_targets: boolean;
}

export interface ActorPreferences {
  target_weights: Record<string, number>;
  action_weights: Record<string, number>;
  protocol_weights: Record<string, number>;
  resource_weights: Record<string, number>;
  time_preference_curve_id?: string | null;
}

export interface StateTransitionRule {
  id: string;
  from_state: string;
  to_state: string;
  trigger: string;
  condition_expression?: string | null;
  blueprint_id?: string | null;
  base_weight: number;
  priority: number;
  enabled: boolean;
}

export interface ActorStateMachineSpec {
  initial_state: string;
  states: string[];
  transitions: StateTransitionRule[];
  behavior_blueprint_id?: string | null;
}

export interface DimensionHeterogeneity {
  dimension_id: string;
  dist_kind: 'none' | 'normal' | 'uniform' | 'lognormal';
  spread: number;
}

export interface FeatureCorrelationSpec {
  dim_a: string;
  dim_b: string;
  coefficient: number;
}

export interface ActorPopulationV2 {
  id: string;
  name: string;
  role: ActorRoleKind;
  color: string;
  enabled: boolean;
  granularity: SimulationGranularity;
  population_size: number;
  base_request_rate_rps: number;
  dimensions: BehaviorDimensionSpec[];
  capabilities: ActorCapabilities;
  policy: ActorPolicy;
  preferences: ActorPreferences;
  state_machine: ActorStateMachineSpec;
  heterogeneity: DimensionHeterogeneity[];
  correlations: FeatureCorrelationSpec[];
  retry_delay_function_id?: string | null;
  fallback_target_ids: string[];
}

export interface RadarAxisPoint {
  id: string;
  name: string;
  name_pl: string;
  radar_label: string;
  group: BehaviorGroup;
  unit: string;
  min_value: number;
  max_value: number;
  radar_invert: boolean;
  active_on_radar: boolean;
  implemented: boolean;
  source_kind: ParameterSourceKind;
  base_physical: number;
  current_physical: number;
  base_norm: number;
  current_norm: number;
  expected_norm: number;
  p10_norm: number;
  p90_norm: number;
  p10_physical: number;
  p90_physical: number;
  runtime_usage: string;
}

export interface RadarSpectrum {
  population_id: string;
  population_name: string;
  role: string;
  population_size: number;
  granularity: string;
  axes: RadarAxisPoint[];
}

// ---------------------------------------------------------------------------
// 6. Multi-Track Timeline, Sculpt V2 & History Separation (Sections 14-17)
// ---------------------------------------------------------------------------

export type ConflictCompositionOp = 'add' | 'multiply' | 'override' | 'min' | 'max' | 'blend' | 'priority';
export type SculptOperationMode = 'set' | 'add' | 'subtract' | 'multiply' | 'divide' | 'randomize' | 'clamp' | 'restore';
export type SculptCategory = 'topology' | 'state' | 'resource' | 'signal' | 'selection';

export type TimelineTrackKind =
  | 'actor_populations'
  | 'actor_behavior'
  | 'traffic'
  | 'noise'
  | 'resource_changes'
  | 'topology_changes'
  | 'failures'
  | 'network_events'
  | 'threat_events'
  | 'recovery'
  | 'custom_signals';

export interface TimelineTrack {
  id: string;
  name: string;
  kind: TimelineTrackKind;
  group: string;
  color: string;
  muted: boolean;
  solo: boolean;
  collapsed: boolean;
  order: number;
}

export interface TimelineClip {
  id: string;
  track_id: string;
  name: string;
  clip_type:
    | 'traffic_modifier'
    | 'noise_injection'
    | 'resource_change'
    | 'network_degradation'
    | 'component_failure'
    | 'topology_cut'
    | 'actor_behavior_override'
    | 'recovery_ramp'
    | 'threat_event'
    | 'custom_signal';
  start_sec: number;
  duration_sec: number;
  target_ids: string[];
  target_relationship_ids: string[];
  target_property: string;
  target_unit: string;
  composition_op: ConflictCompositionOp;
  magnitude: number;
  blend_alpha: number;
  priority: number;
  enabled: boolean;
  muted: boolean;
  solo: boolean;
  keyframes: CurveKeyframe[];
  noise_id?: string | null;
  blueprint_id?: string | null;
  function_id?: string | null;
  curve_id?: string | null;
  params: Record<string, unknown>;
}

export interface TimelineMarker {
  id: string;
  track_id: string;
  time_sec: number;
  name: string;
  marker_type:
    | 'component_failure'
    | 'topology_change'
    | 'relation_disconnect'
    | 'component_recovery'
    | 'actor_profile_change'
    | 'custom_event';
  target_ids: string[];
  target_relationship_ids: string[];
  params: Record<string, unknown>;
  enabled: boolean;
  priority: number;
}

export interface LocalPropertyModifier {
  id: string;
  name: string;
  target_id: string;
  target_property: string;
  operation: 'add' | 'subtract' | 'multiply' | 'divide' | 'clamp' | 'override' | 'min' | 'max';
  value: number;
  clamp_min?: number | null;
  clamp_max?: number | null;
  order: number;
  enabled: boolean;
  start_sec?: number | null;
  end_sec?: number | null;
}

export interface TimelineSpec {
  duration_sec: number;
  snap_sec: number;
  loop_enabled: boolean;
  loop_start_sec: number;
  loop_end_sec: number;
  tracks: TimelineTrack[];
  clips: TimelineClip[];
  markers: TimelineMarker[];
  local_modifiers: LocalPropertyModifier[];
}

export interface SculptV2ToolMeta {
  tool: string;
  category: SculptCategory;
  label: string;
  label_pl: string;
  default_property: string;
  default_op: SculptOperationMode;
  default_magnitude: number;
  implemented: boolean;
}

export interface SculptV2BrushConfig {
  tool: string;
  radius: number;
  strength: number;
  falloff: BrushFalloffKind;
  target_property: string;
  target_unit: string;
  operation_mode: SculptOperationMode;
  magnitude: number;
  min_value?: number | null;
  max_value?: number | null;
  probability: number;
  start_sec: number;
  duration_sec?: number | null;
  temporal_accumulation: boolean;
  seed: number;
  selection_mode: SculptSelectionMode;
  max_hops: number;
  target_component_types: string[];
  target_relation_types: string[];
  target_layers: string[];
  noise_id?: string | null;
  function_id?: string | null;
  save_as: 'scenario_change' | 'point_event' | 'timeline_clip' | 'procedural_modifier';
}

export interface SculptComponentDeltaPreview {
  component_id: string;
  component_name: string;
  distance: number;
  weight: number;
  property_name: string;
  unit: string;
  current_value: number;
  predicted_value: number;
  delta: number;
  change_classification: 'direct_parameter' | 'topology_change' | 'selection_only';
  constraint_notes: string[];
}

export interface SculptV2PreviewResult {
  tool: string;
  category: SculptCategory;
  implemented: boolean;
  selection_mode: SculptSelectionMode;
  affected_count: number;
  affected_components: SculptComponentDeltaPreview[];
  affected_relationship_ids: string[];
  excluded_masked_ids: string[];
  topology_impact: string;
  analytical_estimate_note: string;
  requires_simulation_recompute: boolean;
  generated_clip?: TimelineClip | null;
  generated_marker?: TimelineMarker | null;
  generated_local_modifier?: LocalPropertyModifier | null;
  warnings: string[];
}

// ---------------------------------------------------------------------------
// 7. Scenario V2, Results, Heatmap V2 & Particle V2 (Sections 18-22)
// ---------------------------------------------------------------------------

export interface PlaygroundScenarioV2 {
  id: string;
  name: string;
  model: InfraModel;
  duration_sec: number;
  dt_sec: number;
  seed: number;
  checkpoint_interval_sec: number;
  max_wall_time_ms: number;
  populations: ActorPopulationV2[];
  noise_library: NamedNoiseSource[];
  custom_functions: CustomExpressionSpec[];
  curves: CurveSpec[];
  blueprints: BlueprintGraphSpec[];
  timeline: TimelineSpec;
  queue_limit: number;
}

export interface HeatmapMetricValueV2 {
  presence: DataPresenceState;
  value: number | null;
  unit: string;
}

export type HeatmapV2MetricKey =
  | 'cpu_utilization'
  | 'memory_utilization'
  | 'network_utilization'
  | 'request_density'
  | 'latency_ms'
  | 'error_rate'
  | 'queue_saturation'
  | 'availability'
  | 'failure_impact'
  | 'blast_radius'
  | 'spof'
  | 'risk'
  | 'recovery_status';

export type HeatmapPaletteId = 'thermal' | 'viridis' | 'okabe_ito' | 'critical';

export interface HeatmapV2Config {
  enabled: boolean;
  metric: HeatmapV2MetricKey;
  // Independent combinable modes (Section 18!)
  componentHighlight: boolean;
  edgeHighlight: boolean;
  outlineMode: boolean;
  glowMode: boolean;
  criticalIsolation: boolean;
  spatialHeatmap: boolean; // Optional overlay (default OFF for crisp legibility!)
  // Scale & legibility
  palette: HeatmapPaletteId;
  reversedScale: boolean;
  normalization: 'fixed' | 'dynamic';
  minOverride: number;
  maxOverride: number;
  warnThreshold: number;
  critThreshold: number;
  isolationThreshold: number;
  opacity: number;
  outlineWidth: number;
  glowIntensity: number;
  layerFilter: string | null;
}

export interface ParticleV2Config {
  enabled: boolean;
  aggregationFactor: number;
  maxGpuParticles: number;
  speedScale: number;
  sizeScale: number;
  opacity: number;
  trailLength: number;
  // 4 independent emitter classes (Section 19!)
  emitActorPopulation: boolean;
  emitComponent: boolean;
  emitRelation: boolean;
  emitEvent: boolean;
}

export interface ParticleEmitterDescriptorV2 {
  emitter_kind: 'actor_population' | 'component' | 'relation' | 'event';
  source_id: string;
  target_id: string;
  relationship_id?: string | null;
  population_id?: string | null;
  flow_kind:
    | 'actor_activity'
    | 'http_request'
    | 'service_comm'
    | 'retry'
    | 'timeout'
    | 'target_switch'
    | 'abandoned'
    | 'failure'
    | 'recovery';
  rate_rps: number;
  latency_ms: number;
  active: boolean;
}

export interface PopulationTickSnapshotV2 {
  population_id: string;
  name: string;
  role: string;
  original_requests: number;
  retry_requests: number;
  completed_requests: number;
  failed_attempts: number;
  abandoned_requests: number;
  target_switches: number;
  pending_requests: number;
  frustration: number;
  effective_dimensions: Record<string, number>;
  state_counts: Record<string, number>;
}

export interface ComponentTickSnapshotV2 {
  component_id: string;
  availability: 'operational' | 'degraded' | 'unavailable' | 'recovering';
  capacity_rps: number;
  incoming_rps: number;
  completed_rps: number;
  failed_rps: number;
  queue_length: number;
  queue_saturation_pct: number;
  latency_ms: number;
  p95_latency_ms: number;
  error_rate_pct: number;
  cpu_utilization_pct: number;
  memory_utilization_pct: number;
  network_utilization_pct: number;
  active_modifier_ids: string[];
  metrics: Record<string, HeatmapMetricValueV2>;
}

export interface SimulationTickFrameV2 {
  tick: number;
  time_sec: number;
  original_requests: number;
  retry_requests: number;
  completed_requests: number;
  failed_attempts: number;
  abandoned_requests: number;
  target_switches: number;
  pending_requests: number;
  queue_length: number;
  throughput_rps: number;
  latency_ms: number;
  p95_latency_ms: number;
  error_rate_pct: number;
  active_clip_ids: string[];
  triggered_marker_ids: string[];
  populations: Record<string, PopulationTickSnapshotV2>;
  components: Record<string, ComponentTickSnapshotV2>;
  emitters: ParticleEmitterDescriptorV2[];
}

export interface SimulationCheckpointV2 {
  tick: number;
  time_sec: number;
  cum_original: number;
  cum_retry: number;
  cum_completed: number;
  cum_failed: number;
  cum_abandoned: number;
  pop_frustration: Record<string, number>;
  pop_retry_queues: Record<string, [number, number, number][]>;
  comp_queues: Record<string, number>;
}

export interface SimulationPerformanceBreakdownV2 {
  compile_ms: number;
  blueprint_eval_ms: number;
  actor_model_ms: number;
  topology_queue_ms: number;
  heatmap_metrics_ms: number;
  total_wall_ms: number;
  events_processed: number;
  checkpoints_captured: number;
}

export interface PlaygroundV2Summary {
  total_original_requests: number;
  total_retry_requests: number;
  total_attempts: number;
  total_completed_requests: number;
  total_failed_attempts: number;
  total_abandoned_requests: number;
  total_target_switches: number;
  final_pending_requests: number;
  final_queue_length: number;
  peak_queue_length: number;
  peak_retry_rps: number;
  peak_error_rate_pct: number;
  avg_throughput_rps: number;
  avg_latency_ms: number;
  p95_latency_ms: number;
  peak_utilization_pct: number;
  recovery_time_sec: number;
  request_conservation_ok: boolean;
  attempt_conservation_ok: boolean;
  base_domain_signature: string;
  post_domain_signature: string;
  base_snapshot_immutable: boolean;
  population_totals: Record<string, Record<string, number>>;
}

export interface PlaygroundV2Result {
  scenario_id: string;
  scenario_name: string;
  seed: number;
  duration_sec: number;
  summary: PlaygroundV2Summary;
  performance: SimulationPerformanceBreakdownV2;
  radar_spectra: Record<string, RadarSpectrum>;
  frames: SimulationTickFrameV2[];
  checkpoints: SimulationCheckpointV2[];
}

// ---------------------------------------------------------------------------
// 8. Dedicated Chronological User Edit History (Section 16)
// ---------------------------------------------------------------------------

export interface ScenarioHistoryEntry {
  id: string;
  timestamp: string;
  category: 'actor' | 'blueprint' | 'function' | 'curve' | 'noise' | 'timeline' | 'sculpt' | 'scenario';
  label: string;
  detail: string;
  snapshot: PlaygroundScenarioV2;
}

export interface ScenarioHistoryStack {
  entries: ScenarioHistoryEntry[];
  cursor: number;
}
