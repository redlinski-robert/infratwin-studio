import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AttackSimulatorTab } from '../../src/components/AttackSimulatorTab';
import type {
  AttackPathAnalysisResult,
  AttackPathItem,
  AttackSimulationResult,
  ComponentTypeDef,
  InfraModel,
  SinglePathEvaluationResult,
} from '../../src/types/infratwin';
import {
  buildIndividualScenarioGraphOverlay,
  buildHeatmapPresentation,
  buildScenarioComparisonMatrix,
  extractPathNodeClassification,
} from '../../src/utils/attackResultScope';
import { workspaceStore } from '../../src/state/workspaceStore';

// Mock SimulationGraphPreview so ReactFlow does not require ResizeObserver / canvas layout in jsdom
vi.mock('../../src/components/SimulationGraphPreview', () => ({
  ATTACKER_NODE_ID: '__attacker_origin__',
  SimulationGraphPreview: ({
    overlays,
    legend,
    toolbarSlot,
  }: {
    overlays: Record<string, { tone: string; badge?: string; subtitle?: string }>;
    legend: { tone: string; label: string }[];
    toolbarSlot?: React.ReactNode;
  }) => (
    <div data-testid="mock-sim-graph">
      {toolbarSlot}
      <div data-testid="mock-graph-overlays">
        {Object.entries(overlays).map(([id, ov]) => (
          <div key={id} data-testid={`graph-node-${id}`} data-tone={ov.tone} data-badge={ov.badge ?? ''}>
            {id}:{ov.tone}:{ov.badge ?? ''}
          </div>
        ))}
      </div>
      <div data-testid="mock-graph-legend">
        {legend.map((l) => (
          <span key={l.label} data-tone={l.tone}>
            {l.label}
          </span>
        ))}
      </div>
    </div>
  ),
}));

const mockRunAttackSimulation = vi.fn();
const mockRunAttackPathAnalysis = vi.fn();
const mockEvaluateSingleAttackPath = vi.fn();

vi.mock('../../src/api/client', () => ({
  api: {
    runAttackSimulation: (...args: unknown[]) => mockRunAttackSimulation(...args),
    runAttackPathAnalysis: (...args: unknown[]) => mockRunAttackPathAnalysis(...args),
    evaluateSingleAttackPath: (...args: unknown[]) => mockEvaluateSingleAttackPath(...args),
  },
}));

const SAMPLE_TYPES: ComponentTypeDef[] = [
  {
    key: 'nginx',
    version: 1,
    label: 'NGINX',
    category: 'Network',
    resource_role: 'consumer',
    schema: { properties: {} },
  },
  {
    key: 'fastapi',
    version: 1,
    label: 'FastAPI',
    category: 'Application',
    resource_role: 'consumer',
    schema: { properties: {} },
  },
  {
    key: 'postgresql',
    version: 1,
    label: 'PostgreSQL',
    category: 'Database',
    resource_role: 'consumer',
    schema: { properties: {} },
  },
];

const SAMPLE_MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    { id: 'gw', name: 'Public-GW', type_key: 'nginx', type_version: 1, properties: { exposed_public: true }, layout: { x: 0, y: 0 } },
    { id: 'api', name: 'Orders-API', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 200, y: 0 } },
    { id: 'db', name: 'Catalog-DB', type_key: 'postgresql', type_version: 1, properties: {}, layout: { x: 400, y: 0 } },
    { id: 'pii', name: 'Customers-PII', type_key: 'postgresql', type_version: 1, properties: {}, layout: { x: 400, y: 200 } },
    { id: 'billing', name: 'Billing-Worker', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 600, y: 0 } },
    { id: 'ha-replica', name: 'HA-Replica', type_key: 'postgresql', type_version: 1, properties: {}, layout: { x: 600, y: 200 } },
  ],
  relationships: [
    { id: 'e1', source: 'gw', target: 'api', type_key: 'CALLS_API', properties: {} },
    { id: 'e2', source: 'api', target: 'db', type_key: 'READS_WRITES', properties: {} },
    { id: 'e3', source: 'api', target: 'pii', type_key: 'READS_WRITES', properties: {} },
    { id: 'e4', source: 'billing', target: 'api', type_key: 'REQUIRES', properties: {} },
  ],
};

/**
 * Deliberately distinct fixture values between Global Attack Propagation and Individual Attack Scenarios
 * so ANY accidental cross-scope data leakage is immediately caught by assertions!
 * - Global: 5 compromised, 999 123 PLN loss, 123 456 records, ATK-001 ledger, NIS2+RODO 444 000 PLN.
 * - Path A (evaluated): 2 compromised of 2, 17 500 PLN estimated / 29 000 PLN worst-case, 350 records, 0 legal regimes.
 * - Path B (unevaluated lazy path): consequences=null, no financial metrics yet -> must show Not evaluated, NEVER 0 or 999 123!
 * - Path C (blocked at step 1): 3 nodes on path, ONLY 1 compromised (gw), step 1 blocked (api), step 2 downstream (pii) unreached!
 */
function makePathA(): AttackPathItem {
  return {
    id: 'ap_eval_path_a',
    entry_component_id: 'gw',
    target_component_id: 'db',
    node_ids: ['gw', 'db'],
    node_names: ['Public-GW', 'Catalog-DB'],
    node_codes: ['C01', 'C03'],
    edge_ids: ['e2'],
    edge_types: ['READS_WRITES'],
    hop_count: 1,
    scenario_context: {
      attack_profile: 'apt_data_exfiltration',
      attacker_skill: 'high',
      simulation_mode: 'deterministic',
      cost_model: 'ponemon_ibm',
    },
    validation_status: 'model_allowed',
    finding_references: ['F-PATH-A-01'],
    control_references: ['CTRL-TLS-A'],
    metrics: {
      shortest_path: {
        criterion_id: 'shortest_path',
        value: 1,
        presence: 'available',
        unit: 'hops',
        evaluation_method: 'exact',
        provider_module: 'topology',
        provenance: ['edge_count=1'],
        assumptions: [],
        warnings: [],
      },
      modelled_success_score: {
        criterion_id: 'modelled_success_score',
        value: 0.642,
        presence: 'available',
        unit: 'score_0_1',
        evaluation_method: 'modelled_score',
        provider_module: 'attack_module',
        provenance: ['simulation_mode=deterministic'],
        assumptions: [],
        warnings: [],
      },
      blast_radius: {
        criterion_id: 'blast_radius',
        value: 3,
        presence: 'available',
        unit: 'components',
        evaluation_method: 'deterministic_contract',
        provider_module: 'failure_module',
        provenance: ['path_nodes=2', 'downstream=1'],
        assumptions: [],
        warnings: [],
      },
      data_exposure: {
        criterion_id: 'data_exposure',
        value: 350,
        presence: 'available',
        unit: 'records',
        evaluation_method: 'conditional_scenario_estimate',
        provider_module: 'risk_module',
        provenance: ['breached=db'],
        assumptions: [],
        warnings: [],
      },
      recovery_time: {
        criterion_id: 'recovery_time',
        value: 3.5,
        presence: 'available',
        unit: 'hours',
        evaluation_method: 'conditional_scenario_estimate',
        provider_module: 'recovery_module',
        provenance: ['mttr=3.5h'],
        assumptions: [],
        warnings: [],
      },
      worst_case_financial_loss: {
        criterion_id: 'worst_case_financial_loss',
        value: 29000,
        presence: 'available',
        unit: 'PLN',
        evaluation_method: 'conditional_scenario_estimate',
        provider_module: 'cost_module',
        provenance: ['cost_model=worst_case_stress'],
        assumptions: [],
        warnings: [],
      },
      downtime_cost: {
        criterion_id: 'downtime_cost',
        value: 11000,
        presence: 'available',
        unit: 'PLN',
        evaluation_method: 'conditional_scenario_estimate',
        provider_module: 'cost_module',
        provenance: ['outage_hours=3.5'],
        assumptions: [],
        warnings: [],
      },
      recovery_cost: {
        criterion_id: 'recovery_cost',
        value: 6500,
        presence: 'available',
        unit: 'PLN',
        evaluation_method: 'conditional_scenario_estimate',
        provider_module: 'recovery_module',
        provenance: ['declared_rebuild'],
        assumptions: [],
        warnings: [],
      },
      expected_financial_loss: {
        criterion_id: 'expected_financial_loss',
        value: null,
        presence: 'unavailable',
        unit: 'PLN',
        evaluation_method: 'unavailable',
        provider_module: 'cost_module',
        provenance: [],
        assumptions: [],
        warnings: [],
        unavailable_reason: 'Brak skalibrowanego probabilistycznego modelu.',
      },
    },
    evaluation_status: 'complete',
    evaluation_method: 'deterministic_contract',
    evaluation_version: '2.0.0',
    evaluation_digest: 'dig-a',
    evidence_references: [],
    assumptions: ['Izolowana ocena ścieżki A'],
    warnings: [],
    steps: [
      {
        step_index: 0,
        source_id: null,
        target_id: 'gw',
        edge_id: null,
        edge_type: 'INTERNET_ENTRY',
        stage: 'Initial Access',
        step_status: 'allowed',
        step_score: 0.81,
        via_cves: ['CVE-2024-1111'],
        via_misconfigs: [],
        applied_controls: [],
        blocking_reasons: [],
        missing_inputs: [],
        crosses_boundary: false,
        rationale: 'Wejście na Public-GW',
      },
      {
        step_index: 1,
        source_id: 'gw',
        target_id: 'db',
        edge_id: 'e2',
        edge_type: 'READS_WRITES',
        stage: 'Lateral Movement',
        step_status: 'allowed',
        step_score: 0.642,
        via_cves: [],
        via_misconfigs: ['NO_AUTH'],
        applied_controls: ['TLS'],
        blocking_reasons: [],
        missing_inputs: [],
        crosses_boundary: true,
        rationale: 'Przejście z Public-GW do Catalog-DB',
      },
    ],
    consequences: {
      path_node_ids: ['gw', 'db'],
      compromised_node_ids: ['gw', 'db'],
      conditional_node_ids: [],
      blocked_node_ids: [],
      consequence_node_ids: ['billing'],
      disrupted_business_ids: [],
      data_breach_node_ids: ['db'],
      dos_only_node_ids: [],
      protected_by_resilience_ids: ['ha-replica'],
      exposed_records: 350,
      estimated_recovery_hours: 3.5,
      scenario_loss_pln: 29000,
      estimated_scenario_loss_pln: 17500,
      downtime_cost_pln: 11000,
      recovery_cost_pln: 6500,
      data_breach_cost_pln: null,
      reputational_loss_pln: null,
      potential_regulatory_penalty_pln: null,
      potential_regulatory_penalty_max_pln: null,
      cost_model_key: 'ponemon_ibm',
      affected_regimes: [],
      regulatory_regimes_detail: [],
      data_breaches_detail: [],
    },
  };
}

function makePathBLazy(): AttackPathItem {
  return {
    id: 'ap_lazy_path_b',
    entry_component_id: 'gw',
    target_component_id: 'pii',
    node_ids: ['gw', 'api', 'pii'],
    node_names: ['Public-GW', 'Orders-API', 'Customers-PII'],
    node_codes: ['C01', 'C02', 'C04'],
    edge_ids: ['e1', 'e3'],
    edge_types: ['CALLS_API', 'READS_WRITES'],
    hop_count: 2,
    scenario_context: {
      attack_profile: 'apt_data_exfiltration',
      attacker_skill: 'high',
      simulation_mode: 'deterministic',
    },
    validation_status: 'conditional',
    finding_references: [],
    control_references: [],
    metrics: {
      shortest_path: {
        criterion_id: 'shortest_path',
        value: 2,
        presence: 'available',
        unit: 'hops',
        evaluation_method: 'exact',
        provider_module: 'topology',
        provenance: ['edge_count=2'],
        assumptions: [],
        warnings: [],
      },
    },
    evaluation_status: 'complete',
    evaluation_method: 'deterministic_contract',
    evaluation_version: '2.0.0',
    evaluation_digest: 'dig-b',
    evidence_references: [],
    assumptions: ['Warunkowy krok api -> pii'],
    warnings: [],
    steps: [
      {
        step_index: 0,
        source_id: null,
        target_id: 'gw',
        edge_id: null,
        edge_type: 'INTERNET_ENTRY',
        stage: 'Initial Access',
        step_status: 'allowed',
        step_score: 0.78,
        via_cves: [],
        via_misconfigs: [],
        applied_controls: [],
        blocking_reasons: [],
        missing_inputs: [],
        crosses_boundary: false,
        rationale: 'Entry gw',
      },
      {
        step_index: 1,
        source_id: 'gw',
        target_id: 'api',
        edge_id: 'e1',
        edge_type: 'CALLS_API',
        stage: 'Lateral Movement',
        step_status: 'conditional',
        step_score: 0.55,
        via_cves: [],
        via_misconfigs: [],
        applied_controls: [],
        blocking_reasons: [],
        missing_inputs: ['relationship.e1.auth_mechanism'],
        crosses_boundary: true,
        rationale: 'Conditional hop gw -> api',
      },
      {
        step_index: 2,
        source_id: 'api',
        target_id: 'pii',
        edge_id: 'e3',
        edge_type: 'READS_WRITES',
        stage: 'Lateral Movement',
        step_status: 'allowed',
        step_score: 0.49,
        via_cves: [],
        via_misconfigs: [],
        applied_controls: [],
        blocking_reasons: [],
        missing_inputs: [],
        crosses_boundary: true,
        rationale: 'Hop api -> pii',
      },
    ],
    consequences: null,
  };
}

function makePathCBlocked(): AttackPathItem {
  return {
    id: 'ap_blocked_path_c',
    entry_component_id: 'gw',
    target_component_id: 'pii',
    node_ids: ['gw', 'api', 'pii'],
    node_names: ['Public-GW', 'Orders-API', 'Customers-PII'],
    node_codes: ['C01', 'C02', 'C04'],
    edge_ids: ['e1', 'e3'],
    edge_types: ['CALLS_API', 'READS_WRITES'],
    hop_count: 2,
    scenario_context: {
      attack_profile: 'apt_data_exfiltration',
      attacker_skill: 'high',
      simulation_mode: 'deterministic',
    },
    validation_status: 'blocked',
    finding_references: [],
    control_references: [],
    metrics: {
      shortest_path: {
        criterion_id: 'shortest_path',
        value: 2,
        presence: 'available',
        unit: 'hops',
        evaluation_method: 'exact',
        provider_module: 'topology',
        provenance: [],
        assumptions: [],
        warnings: [],
      },
    },
    evaluation_status: 'blocked',
    evaluation_method: 'deterministic_contract',
    evaluation_version: '2.0.0',
    evaluation_digest: 'dig-c',
    evidence_references: [],
    assumptions: [],
    warnings: [],
    steps: [
      {
        step_index: 0,
        source_id: null,
        target_id: 'gw',
        edge_id: null,
        edge_type: 'INTERNET_ENTRY',
        stage: 'Initial Access',
        step_status: 'allowed',
        step_score: 0.8,
        via_cves: [],
        via_misconfigs: [],
        applied_controls: [],
        blocking_reasons: [],
        missing_inputs: [],
        crosses_boundary: false,
        rationale: 'Entry breached',
      },
      {
        step_index: 1,
        source_id: 'gw',
        target_id: 'api',
        edge_id: 'e1',
        edge_type: 'CALLS_API',
        stage: 'Lateral Movement (Blocked)',
        step_status: 'blocked',
        step_score: 0.0,
        via_cves: [],
        via_misconfigs: [],
        applied_controls: ['WAF block_prevention'],
        blocking_reasons: ['WAF block_prevention'],
        missing_inputs: [],
        crosses_boundary: true,
        rationale: 'Blocked by WAF',
      },
      {
        step_index: 2,
        source_id: 'api',
        target_id: 'pii',
        edge_id: 'e3',
        edge_type: 'READS_WRITES',
        stage: 'Lateral Movement',
        step_status: 'blocked',
        step_score: 0.0,
        via_cves: [],
        via_misconfigs: [],
        applied_controls: [],
        blocking_reasons: [],
        missing_inputs: [],
        crosses_boundary: true,
        rationale: 'Downstream after block',
      },
    ],
    consequences: {
      path_node_ids: ['gw', 'api', 'pii'],
      compromised_node_ids: ['gw'],
      conditional_node_ids: [],
      blocked_node_ids: ['api', 'pii'],
      consequence_node_ids: [],
      disrupted_business_ids: [],
      data_breach_node_ids: [],
      dos_only_node_ids: ['billing'],
      protected_by_resilience_ids: ['ha-replica'],
      exposed_records: 0,
      estimated_recovery_hours: null,
      scenario_loss_pln: null,
      estimated_scenario_loss_pln: null,
      downtime_cost_pln: null,
      recovery_cost_pln: null,
      affected_regimes: [],
    },
  };
}

function makeDistinctGlobalResult(): AttackSimulationResult {
  const pathA = makePathA();
  const pathB = makePathBLazy();
  const pathC = makePathCBlocked();

  const analysis: AttackPathAnalysisResult = {
    paths: {
      [pathA.id]: pathA,
      [pathB.id]: pathB,
      [pathC.id]: pathC,
    },
    rankings: {
      shortest_path: {
        criterion_id: 'shortest_path',
        criterion_name: 'Najmniejsza liczba przejść',
        criterion_name_en: 'Shortest Path',
        category: 'topological',
        direction: 'minimize',
        unit: 'hops',
        availability: 'available',
        ranking_mode: 'strict',
        top_k_requested: 5,
        total_eligible: 3,
        excluded_missing_count: 0,
        filtered_by_diversity_count: 0,
        items: [
          {
            path_id: pathA.id,
            rank: 1,
            criterion_id: 'shortest_path',
            value: 1,
            unit: 'hops',
            direction: 'minimize',
            evaluation_status: 'complete',
            evaluation_method: 'exact',
            ranking_mode: 'strict',
            rationale: 'Rank #1 shortest',
            contributions: [],
          },
          {
            path_id: pathB.id,
            rank: 2,
            criterion_id: 'shortest_path',
            value: 2,
            unit: 'hops',
            direction: 'minimize',
            evaluation_status: 'complete',
            evaluation_method: 'exact',
            ranking_mode: 'strict',
            rationale: 'Rank #2 shortest',
            contributions: [],
          },
          {
            path_id: pathC.id,
            rank: 3,
            criterion_id: 'shortest_path',
            value: 2,
            unit: 'hops',
            direction: 'minimize',
            evaluation_status: 'blocked',
            evaluation_method: 'exact',
            ranking_mode: 'strict',
            rationale: 'Rank #3 blocked',
            contributions: [],
          },
        ],
        normalization_notes: [],
        warnings: [],
        methodology: 'Exact hop count',
        limitations: [],
      },
    },
    criteria_catalog: [
      {
        criterion_id: 'shortest_path',
        name: 'Najmniejsza liczba przejść',
        name_en: 'Shortest Path',
        description: 'Min hops',
        description_en: 'Min hops',
        category: 'topological',
        unit: 'hops',
        direction: 'minimize',
        status: 'available',
        available_count: 3,
        total_candidates: 3,
        required_inputs: [],
        provider_module: 'topology',
        evaluation_method: 'exact',
        methodology: 'Exact hops',
        limitations: [],
        is_composite: false,
      },
    ],
    metadata: {
      candidate_count: 14,
      evaluated_count: 14,
      allowed_count: 6,
      conditional_count: 5,
      blocked_count: 3,
      expansions: 412,
      search_complete: false,
      ranking_scope: 'evaluated_candidates',
      termination_reason: 'expansion_budget_exhausted',
      depth_pruned: true,
      slack_pruned: false,
      visit_cap_pruned: false,
      entry_count: 2,
      target_count: 3,
      entry_coverage: { gw: { expansions: 412, candidates: 14 } },
      wall_time_ms: 19.7,
      candidate_generation_ms: 8.1,
      evaluation_ms: 9.2,
      ranking_ms: 2.4,
      model_version: '0.1',
      methodology_version: '2.0.0',
      engine_version: '0.3.0-rc.1',
      simulation_mode: 'deterministic',
      evaluated_stages: ['topology', 'attack_step'],
      search_options: {
        max_depth: 9,
        max_expansions: 3333,
        max_candidates: 177,
        max_slack_hops: 3,
        max_visits_per_node: 12,
        max_wall_time_ms: 4200,
        max_memory_mb: 192,
        include_blocked: true,
        include_conditional: true,
        diversity_enabled: false,
        diversity_max_similarity: 0.7,
      },
      assumptions: ['entry_selection_mode=auto_exposed'],
      warnings: ['Osiągnięto budżet rozwinięć'],
    },
  };

  return {
    outcome: 'compromised',
    outcome_label: 'Atak udany - przełamanie zabezpieczeń i propagacja w infrastrukturze',
    attack_profile: 'apt_data_exfiltration',
    attack_profile_label: 'APT / Celowana eksfiltracja danych',
    attacker_skill: 'high',
    simulation_semantics: {
      mode: 'deterministic',
      classification: 'DETERMINISTIC_FORMAL',
      cvss_used_as_probability: false,
      compromise_floor_eliminated: true,
      dos_separated_from_compromise: true,
      heuristic_warning: null,
    },
    methodology: {
      scope: 'global_propagation',
      algorithm_name: 'Multi-Source Priority-Queue Propagation (Dijkstra-style)',
      simulation_mode: 'deterministic',
      classification: 'DETERMINISTIC_FORMAL',
      methodology_version: '2.0.0',
      max_hops: 6,
      entry_selection_mode: 'auto_exposed',
      entry_threshold: 0.28,
      lateral_threshold: 0.22,
      cost_model_key: 'ponemon_ibm',
      score_semantics: 'modelled_score',
      is_calibrated_probability: false,
      kill_chain_order_note: 'Reconstructed order',
    },
    cost_model: {
      key: 'ponemon_ibm',
      name: 'Ponemon / IBM',
      short_name: 'Ponemon',
      description: 'Default cost model',
      formula_summary: 'Base multipliers',
    },
    summary: {
      entry_count: 1,
      breached_entry_count: 1,
      blocked_entry_count: 0,
      blocked_attempts_count: 0,
      compromised_count: 5,
      disrupted_business_count: 2,
      total_exposed_records: 123456,
      overall_success_probability: 0.85,
      effective_detection_hours: 48,
      effective_outage_hours: 24,
    },
    entry_points: [
      {
        component_id: 'gw',
        component_name: 'Public-GW',
        type_key: 'nginx',
        selection_mode: 'auto_exposed',
        status: 'breached',
        probability: 0.85,
        threshold: 0.28,
        via_cves: ['CVE-2024-9999'],
        via_misconfigs: [],
        blocked_by: [],
        explanation: 'Global entry breached',
      },
    ],
    blocked_attempts: [],
    financial_impact: {
      downtime_loss_pln: 250000,
      sla_penalty_pln: 50000,
      data_breach_cost_pln: 255123,
      legal_penalty_expected_pln: 444000,
      legal_penalty_max_pln: 1800000,
      incident_response_cost_pln: 0,
      replacement_cost_pln: 0,
      reputational_loss_pln: 0,
      ransom_risk_pln: 0,
      total_expected_loss_pln: 999123,
      total_min_loss_pln: 450000,
      total_worst_case_loss_pln: 2355123,
    },
    kill_chain: [
      {
        step: 1,
        outcome: 'breached',
        stage: 'Initial Access',
        source_id: null,
        source_name: 'Internet / Atakujący',
        target_id: 'gw',
        target_name: 'Public-GW',
        edge_id: null,
        edge_type: 'INTERNET_ENTRY',
        technique: 'CVE Exploit',
        via_cves: ['CVE-2024-9999'],
        via_misconfigs: [],
        blocked_by: [],
        success_probability: 0.85,
        explanation: 'Global step 1',
      },
      {
        step: 2,
        outcome: 'breached',
        stage: 'Lateral Movement',
        source_id: 'gw',
        source_name: 'Public-GW',
        target_id: 'pii',
        target_name: 'Customers-PII',
        edge_id: 'e3',
        edge_type: 'READS_WRITES',
        technique: 'Lateral',
        via_cves: [],
        via_misconfigs: [],
        blocked_by: [],
        success_probability: 0.72,
        explanation: 'Global step 2',
      },
    ],
    compromised_components: [
      {
        component_id: 'gw',
        component_name: 'Public-GW',
        type_key: 'nginx',
        category: 'Network',
        is_entry: true,
        hop: 0,
        compromise_probability: 0.85,
        matched_cves: ['CVE-2024-9999'],
        misconfigurations: [],
        exposed_records: 0,
        data_classification: 'internal',
        direct_loss_pln: 100000,
      },
      {
        component_id: 'pii',
        component_name: 'Customers-PII',
        type_key: 'postgresql',
        category: 'Database',
        is_entry: false,
        hop: 1,
        compromise_probability: 0.72,
        matched_cves: [],
        misconfigurations: [],
        exposed_records: 123456,
        data_classification: 'pii_rodo',
        direct_loss_pln: 899123,
      },
    ],
    data_breaches: [
      {
        component_id: 'pii',
        component_name: 'Customers-PII',
        data_classification: 'pii_rodo',
        data_classification_label: 'PII / RODO',
        sensitivity: 0.9,
        total_records: 150000,
        exposed_records: 123456,
        records_source: 'declared',
        cost_per_record_pln: 2.0,
        cost_source: 'declared',
        encryption_at_rest: false,
        breach_cost_pln: 255123,
      },
    ],
    legal_penalties: {
      total_expected_pln: 444000,
      total_max_pln: 1800000,
      regimes: [
        {
          regime: 'rodo_gdpr',
          name: 'RODO / GDPR',
          affected_components: ['Customers-PII'],
          expected_penalty_pln: 444000,
          max_penalty_pln: 1800000,
          basis: 'Art. 83 RODO',
          rationale: 'Global PII exposure',
        },
      ],
      obligations: ['Zgłoszenie UODO w 72h'],
    },
    cost_ledger: [
      {
        id: 'ATK-001',
        order: 1,
        category: 'data_breach',
        category_label: 'Wyciek danych',
        component_id: 'pii',
        component_name: 'Customers-PII',
        title: 'GLOBAL-ONLY-LEDGER-ROW',
        formula: '123456 * 2 PLN',
        source: 'declared',
        amount_pln: 255123,
        max_amount_pln: null,
        running_total_pln: 255123,
      },
      {
        id: 'ATK-002',
        order: 2,
        category: 'legal',
        category_label: 'Kara prawna',
        component_id: null,
        component_name: 'Customers-PII',
        title: 'GLOBAL-RODO-PENALTY',
        formula: 'Art. 83',
        source: 'calculated',
        amount_pln: 444000,
        max_amount_pln: 1800000,
        running_total_pln: 699123,
      },
    ],
    recommendations: [
      {
        priority: 'CRITICAL',
        component_id: 'gw',
        component_name: 'Public-GW',
        title: 'GLOBAL-ONLY-RECOMMENDATION',
        detail: 'Patch gateway',
        estimated_risk_reduction_pln: 300000,
      },
    ],
    attack_path_analysis: analysis,
    graph_overlay: {
      entry_ids: ['gw'],
      breached_entry_ids: ['gw'],
      blocked_entry_ids: [],
      compromised_ids: ['gw', 'pii'],
      defended_ids: [],
      data_breach_ids: ['pii'],
      disrupted_ids: ['billing'],
      attack_edge_ids: ['e3'],
      blocked_edge_ids: [],
    },
  };
}

describe('Attack Simulation Methodology & Unified Result Scope Refactoring', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    workspaceStore.setLocale('pl');
  });

  it('switches Result Scope without re-running API, eliminates global/individual leakage, isolates CostLedgerModal, and hides technical ID from mode button', async () => {
    const globalResult = makeDistinctGlobalResult();
    mockRunAttackSimulation.mockResolvedValue(globalResult);

    render(
      <AttackSimulatorTab
        hasTwin={true}
        twinId="twin-1"
        revision={1}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        modelMatch={null}
        onFocusComponent={vi.fn()}
      />
    );

    // Launch simulation once
    fireEvent.click(screen.getByText(/Uruchom domyślną symulację/i));
    await waitFor(() => expect(screen.getByTestId('attack-result-scope-bar')).toBeTruthy());
    expect(mockRunAttackSimulation).toHaveBeenCalledTimes(1);

    // 1. Default scope is Global Attack Propagation with Global values and NO "Prawdopodobieństwo:" label
    expect(screen.getByTestId('attack-result-scope-bar').getAttribute('data-active-scope')).toBe('global_propagation');
    expect(screen.getByTestId('global-kpi-grid').textContent).toContain('999');
    expect(screen.getByTestId('global-kpi-grid').textContent).toContain('123');
    expect(screen.getByTestId('global-kpi-grid').textContent).toContain('Modelowa ocena skuteczności');
    expect(screen.getByTestId('global-kpi-grid').textContent).not.toContain('Prawdopodobieństwo:');
    expect(screen.getByTestId('global-propagation-trace')).toBeTruthy();

    // Global CostLedgerModal shows ATK-001
    fireEvent.click(screen.getByTestId('kpi-total-loss'));
    expect(screen.getByTestId('cost-ledger-modal').getAttribute('data-scope-kind')).toBe('global_propagation');
    expect(screen.getByTestId('cost-ledger-modal').textContent).toContain('GLOBAL-ONLY-LEDGER-ROW');
    fireEvent.click(screen.getByText('Zamknij wyciąg'));

    // 2. Select Path A in AttackPathExplorer -> switches ENTIRE view to Individual Attack Scenario with ZERO API calls
    const pathACard = screen.getAllByText('ap_eval_path_a')[0];
    fireEvent.click(pathACard);

    expect(mockRunAttackSimulation).toHaveBeenCalledTimes(1);
    expect(mockRunAttackPathAnalysis).toHaveBeenCalledTimes(0);
    expect(screen.getByTestId('attack-result-scope-bar').getAttribute('data-active-scope')).toBe('individual_scenario');

    // Mode toggle button MUST NOT include technical ID ap_eval_path_a; ID lives in banner/details with Copy button
    const indModeBtn = screen.getByTestId('scope-btn-individual');
    expect(indModeBtn.textContent).toBe('Indywidualny scenariusz ataku');
    expect(indModeBtn.textContent).not.toContain('ap_eval_path_a');
    expect(screen.getByTestId('banner-path-id').textContent).toBe('ap_eval_path_a');
    expect(screen.getByTestId('banner-copy-path-id-btn')).toBeTruthy();

    // Strictly scoped KPIs: Path A has 17 500 PLN / 350 records / 2 compromised; ZERO Global 999 123 / 123 456 / GLOBAL-ONLY!
    const indKpiText = screen.getByTestId('individual-kpi-grid').textContent ?? '';
    expect(indKpiText).toContain('17');
    expect(indKpiText).toContain('350');
    expect(indKpiText).toContain('2 skompr. / 2 na ścieżce');
    expect(indKpiText).not.toContain('999');
    expect(indKpiText).not.toContain('123 456');
    expect(screen.queryByTestId('global-verdict-banner')).toBeNull();
    expect(screen.queryByTestId('global-recommendations-card')).toBeNull();
    expect(screen.getByTestId('individual-scenario-trace')).toBeTruthy();

    // 3. CostLedgerModal in Individual scope MUST NOT leak Global ATK-001 or 999 123 PLN, and keeps E[L] Unavailable!
    fireEvent.click(screen.getByTestId('ind-kpi-cost'));
    const modal = screen.getByTestId('cost-ledger-modal');
    expect(modal.getAttribute('data-scope-kind')).toBe('individual_scenario');
    expect(modal.textContent).not.toContain('GLOBAL-ONLY-LEDGER-ROW');
    expect(modal.textContent).not.toContain('999');
    expect(modal.textContent).toContain('17');
    expect(modal.textContent).toContain('29');
    expect(screen.getByTestId('individual-cost-line-expected_financial_loss').textContent).toContain('Niedostępna');
    fireEvent.click(screen.getByText('Zamknij wyciąg'));

    // 4. Collapsible Analysis Methodology panel starts collapsed, expands with REAL search_options (not hardcoded defaults!)
    expect(screen.queryByTestId('analysis-methodology-body')).toBeNull();
    fireEvent.click(within(screen.getByTestId('analysis-methodology-panel')).getByRole('button'));
    const methBody = screen.getByTestId('analysis-methodology-body');
    expect(methBody.textContent).toContain('3333');
    expect(methBody.textContent).toContain('177');
    expect(methBody.textContent).toContain('4200 ms');
    expect(methBody.textContent).toContain('192 MB');
    expect(methBody.textContent).toContain('NIE gwarantuje znalezienia globalnego optimum');

    // Switch back to Global Propagation -> Methodology updates to Global and still ZERO extra API calls
    fireEvent.click(screen.getByTestId('scope-btn-global'));
    expect(mockRunAttackSimulation).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('analysis-methodology-body').textContent).toContain('NIE jest symulacją Monte Carlo');
  });

  it('handles unevaluated metrics honestly without zero-filling and runs isolated single-path Evaluate Additional Consequences', async () => {
    const globalResult = makeDistinctGlobalResult();
    mockRunAttackSimulation.mockResolvedValue(globalResult);

    const enrichedPathB: AttackPathItem = {
      ...makePathBLazy(),
      metrics: {
        ...makePathBLazy().metrics,
        blast_radius: {
          criterion_id: 'blast_radius',
          value: 4,
          presence: 'available',
          unit: 'components',
          evaluation_method: 'deterministic_contract',
          provider_module: 'failure_module',
          provenance: ['path=3', 'downstream=1'],
          assumptions: [],
          warnings: [],
        },
        worst_case_financial_loss: {
          criterion_id: 'worst_case_financial_loss',
          value: 88000,
          presence: 'available',
          unit: 'PLN',
          evaluation_method: 'conditional_scenario_estimate',
          provider_module: 'cost_module',
          provenance: [],
          assumptions: [],
          warnings: [],
        },
      },
      consequences: {
        path_node_ids: ['gw', 'api', 'pii'],
        compromised_node_ids: ['gw', 'pii'],
        conditional_node_ids: ['api'],
        blocked_node_ids: [],
        consequence_node_ids: ['billing'],
        disrupted_business_ids: [],
        data_breach_node_ids: ['pii'],
        dos_only_node_ids: [],
        protected_by_resilience_ids: [],
        exposed_records: 5000,
        estimated_recovery_hours: 6.0,
        scenario_loss_pln: 88000,
        estimated_scenario_loss_pln: 42000,
        downtime_cost_pln: 22000,
        recovery_cost_pln: 20000,
        cost_model_key: 'ponemon_ibm',
        affected_regimes: ['rodo_gdpr'],
        regulatory_regimes_detail: [],
        data_breaches_detail: [],
      },
    };
    const evalResp: SinglePathEvaluationResult = {
      path: enrichedPathB,
      evaluated_stages: ['blast_radius', 'economic'],
      evaluation_ms: 4.2,
      methodology_version: '2.0.0',
      warnings: [],
    };
    mockEvaluateSingleAttackPath.mockResolvedValue(evalResp);

    render(
      <AttackSimulatorTab
        hasTwin={true}
        twinId="twin-1"
        revision={1}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        modelMatch={null}
        onFocusComponent={vi.fn()}
      />
    );

    fireEvent.click(screen.getByText(/Uruchom domyślną symulację/i));
    await waitFor(() => expect(screen.getByTestId('attack-result-scope-bar')).toBeTruthy());

    // Select lazy Path B (consequences: null)
    fireEvent.click(screen.getAllByText('ap_lazy_path_b')[0]);
    expect(screen.getByTestId('ind-kpi-blast').textContent).toContain('Nieobliczona');
    expect(screen.getByTestId('ind-kpi-cost').textContent).toContain('Nieobliczona');
    expect(screen.getByTestId('ind-kpi-cost').textContent).not.toContain('999');

    // Click Evaluate Additional Consequences -> calls ONLY evaluateSingleAttackPath (NOT full search!)
    fireEvent.click(screen.getByTestId('banner-evaluate-additional-btn'));
    await waitFor(() => expect(mockEvaluateSingleAttackPath).toHaveBeenCalledTimes(1));
    expect(mockRunAttackPathAnalysis).toHaveBeenCalledTimes(0);

    await waitFor(() => expect(screen.getByTestId('ind-kpi-cost').textContent).toContain('42'));
    expect(screen.getByTestId('ind-kpi-blast').textContent).toContain('4 komp.');
  });

  it('supports individual scenario playback, stops playback on scope switch, handles blocked steps, and separates 3 heatmap modes', async () => {
    const globalResult = makeDistinctGlobalResult();
    mockRunAttackSimulation.mockResolvedValue(globalResult);

    render(
      <AttackSimulatorTab
        hasTwin={true}
        twinId="twin-1"
        revision={1}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        modelMatch={null}
        onFocusComponent={vi.fn()}
      />
    );

    fireEvent.click(screen.getByText(/Uruchom domyślną symulację/i));
    await waitFor(() => expect(screen.getByTestId('attack-result-scope-bar')).toBeTruthy());

    // Select blocked Path C (gw allowed, api blocked, pii downstream unreached)
    fireEvent.click(screen.getAllByText('ap_blocked_path_c')[0]);

    // Path nodes (3) != Compromised nodes (1)
    expect(screen.getByTestId('ind-kpi-compromised').textContent).toContain('1 skompr. / 3 na ścieżce');
    // Post-block downstream step 2 marked unreached_after_block (never compromised!)
    expect(screen.getByTestId('ind-trace-step-2').getAttribute('data-effective-status')).toBe('unreached_after_block');
    expect(screen.getByTestId('graph-node-api').getAttribute('data-tone')).toBe('ok');
    expect(screen.getByTestId('graph-node-pii').getAttribute('data-tone')).toBe('dim');
    expect(screen.getByTestId('graph-node-billing').getAttribute('data-tone')).toBe('dos');
    expect(screen.getByTestId('graph-node-ha-replica').getAttribute('data-tone')).toBe('resilience');

    // Individual Playback controls work (Next -> step 1 -> Next -> step 2 -> Play -> Switch scope stops playback!)
    fireEvent.click(screen.getByTestId('playback-next'));
    expect(screen.getByTestId('playback-counter').textContent).toContain('Krok 1 / 3');
    fireEvent.click(screen.getByTestId('playback-next'));
    expect(screen.getByTestId('playback-counter').textContent).toContain('Krok 2 / 3');
    fireEvent.click(screen.getByTestId('playback-play-pause'));
    expect(screen.getByTestId('playback-play-pause').textContent).toContain('Pauza');

    // Switching scope to Global stops playback and clears active step!
    fireEvent.click(screen.getByTestId('scope-btn-global'));
    expect(screen.getByTestId('playback-play-pause').textContent).not.toContain('Pauza');
    expect(screen.getByTestId('playback-counter').textContent).toContain('Widok końcowy');

    // Heatmaps: Ranked Scenarios Coverage works in Individual mode WITHOUT silently flipping scope to Global!
    fireEvent.click(screen.getByTestId('scope-btn-individual'));
    expect(screen.getByTestId('heatmap-btn-global')).toHaveProperty('disabled', true);
    fireEvent.click(screen.getByTestId('heatmap-btn-coverage'));
    expect(screen.getByTestId('attack-result-scope-bar').getAttribute('data-active-scope')).toBe('individual_scenario');
    expect(screen.getByTestId('heatmap-info-banner').textContent).toContain('NIE jest statystycznym prawdopodobieństwem');

    // Cross-scope Scenario Comparison (Individual vs Global) displays compatible metrics & non-comparable disclosure
    fireEvent.click(screen.getByTestId('compare-with-global-btn'));
    const cmpPanel = screen.getByTestId('ap-compare-panel');
    expect(cmpPanel.textContent).toContain('Globalna propagacja ataku');
    expect(cmpPanel.textContent).toContain('NIE należy zakładać, że wynik Globalnej propagacji musi być zawsze większy');
    expect(screen.getByTestId('ap-noncomparable-metrics').textContent).toMatch(/oczekiwan[aą] strat[aę] finansow[aą]/i);
  });

  it('clears stale selected path and falls back to Global Propagation when re-analysis removes old path ID', async () => {
    const globalResult = makeDistinctGlobalResult();
    mockRunAttackSimulation.mockResolvedValue(globalResult);

    const newOnlyPath = makePathA();
    const updatedAnalysis: AttackPathAnalysisResult = {
      ...globalResult.attack_path_analysis!,
      paths: { [newOnlyPath.id]: newOnlyPath },
      rankings: {
        shortest_path: {
          ...globalResult.attack_path_analysis!.rankings.shortest_path,
          items: [globalResult.attack_path_analysis!.rankings.shortest_path.items[0]],
        },
      },
    };
    mockRunAttackPathAnalysis.mockResolvedValue(updatedAnalysis);

    render(
      <AttackSimulatorTab
        hasTwin={true}
        twinId="twin-1"
        revision={1}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        modelMatch={null}
        onFocusComponent={vi.fn()}
      />
    );

    fireEvent.click(screen.getByText(/Uruchom domyślną symulację/i));
    await waitFor(() => expect(screen.getByTestId('attack-result-scope-bar')).toBeTruthy());

    // Select Path B, then trigger path re-analysis whose response no longer contains Path B
    fireEvent.click(screen.getAllByText('ap_lazy_path_b')[0]);
    expect(screen.getByTestId('attack-result-scope-bar').getAttribute('data-active-scope')).toBe('individual_scenario');

    fireEvent.click(screen.getByText('Przelicz ścieżki'));
    await waitFor(() => expect(mockRunAttackPathAnalysis).toHaveBeenCalledTimes(1));
    await waitFor(() =>
      expect(screen.getByTestId('attack-result-scope-bar').getAttribute('data-active-scope')).toBe('global_propagation')
    );
  });

  it('adapter unit invariants: blocked node isolation, heatmap compatibility, and comparison matrix', () => {
    const pathC = makePathCBlocked();
    const cls = extractPathNodeClassification(pathC);
    expect(cls.pathNodeIds).toEqual(['gw', 'api', 'pii']);
    expect(cls.compromisedNodeIds).toEqual(['gw']);
    expect(cls.blockedNodeIds).toEqual(['api', 'pii']);
    expect(cls.unreachedAfterBlockNodeIds).toEqual(['pii']);

    const heatmapInd = buildHeatmapPresentation(
      'individual_scenario_impact',
      'global_propagation',
      makeDistinctGlobalResult(),
      pathC,
      makeDistinctGlobalResult().attack_path_analysis!,
      'en'
    );
    expect(heatmapInd.compatibleWithCurrentScope).toBe(false);
    expect(heatmapInd.requiredScope).toBe('individual_scenario');

    const proj = buildIndividualScenarioGraphOverlay(pathC, null, SAMPLE_MODEL, { ...heatmapInd, mode: 'off', weights: new Map(), compatibleWithCurrentScope: true }, 'en');
    expect(proj.overlays['pii'].tone).toBe('dim');
    expect(proj.overlays['api'].tone).toBe('ok');
    expect(proj.overlays['billing'].tone).toBe('dos');
    expect(proj.overlays['ha-replica'].tone).toBe('resilience');

    const cmp = buildScenarioComparisonMatrix([makePathA(), makePathBLazy()], makeDistinctGlobalResult(), true, 'en');
    expect(cmp.columns).toHaveLength(3);
    expect(cmp.nonComparableMetrics.length).toBeGreaterThanOrEqual(2);
    expect(cmp.comparableRows.find((r) => r.metricId === 'blast_radius')?.cells['ap_lazy_path_b'].state).toBe('not_evaluated');
  });

  it('H1 & H4: pins Evaluate Additional Consequences to path.scenario_context despite sidebar drift and keeps search metadata.evaluated_stages unpolluted', async () => {
    const globalResult = makeDistinctGlobalResult();
    mockRunAttackSimulation.mockResolvedValue(globalResult);

    const enrichedPathB: AttackPathItem = {
      ...makePathBLazy(),
      consequences: {
        path_node_ids: ['gw', 'api', 'pii'],
        compromised_node_ids: ['gw', 'pii'],
        conditional_node_ids: ['api'],
        blocked_node_ids: [],
        consequence_node_ids: ['billing'],
        disrupted_business_ids: [],
        data_breach_node_ids: ['pii'],
        dos_only_node_ids: [],
        protected_by_resilience_ids: [],
        exposed_records: 5000,
        estimated_recovery_hours: 6.0,
        scenario_loss_pln: 88000,
        estimated_scenario_loss_pln: 42000,
        downtime_cost_pln: 22000,
        recovery_cost_pln: 20000,
        cost_model_key: 'ponemon_ibm',
        affected_regimes: [],
        regulatory_regimes_detail: [],
        data_breaches_detail: [],
      },
    };
    mockEvaluateSingleAttackPath.mockResolvedValue({
      path: enrichedPathB,
      evaluated_stages: ['blast_radius', 'economic'],
      evaluation_ms: 3.1,
      methodology_version: '2.0.0',
      warnings: [],
    } satisfies SinglePathEvaluationResult);

    render(
      <AttackSimulatorTab
        hasTwin={true}
        twinId="twin-1"
        revision={1}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        modelMatch={null}
        onFocusComponent={vi.fn()}
      />
    );

    fireEvent.click(screen.getByText(/Uruchom domyślną symulację/i));
    await waitFor(() => expect(screen.getByTestId('attack-result-scope-bar')).toBeTruthy());

    // Select lazy Path B (recorded scenario_context: apt_data_exfiltration / high)
    fireEvent.click(screen.getAllByText('ap_lazy_path_b')[0]);

    // Mutate sidebar controls AFTER simulation run (profile -> ransomware, skill -> low)
    const selects = screen.getAllByRole('combobox');
    fireEvent.change(selects[0], { target: { value: 'ransomware' } });
    fireEvent.change(selects[1], { target: { value: 'low' } });

    // Trigger single-path evaluation: MUST send pinned path.scenario_context, NOT drifted sidebar values!
    fireEvent.click(screen.getByTestId('banner-evaluate-additional-btn'));
    await waitFor(() => expect(mockEvaluateSingleAttackPath).toHaveBeenCalledTimes(1));
    const callArg = mockEvaluateSingleAttackPath.mock.calls[0][0];
    expect(callArg.attack_profile).toBe('apt_data_exfiltration');
    expect(callArg.attacker_skill).toBe('high');
    expect(callArg.expected_path_id).toBe('ap_lazy_path_b');

    // H4: Verify shared search metadata.evaluated_stages was NOT polluted with 'economic' on another path!
    fireEvent.click(screen.getAllByText('ap_blocked_path_c')[0]);
    fireEvent.click(within(screen.getByTestId('analysis-methodology-panel')).getByRole('button'));
    const methText = screen.getByTestId('analysis-methodology-body').textContent ?? '';
    expect(methText).toContain('topology, attack_step');
    expect(methText).not.toContain('blast_radius, economic');
  });

  it('H2: never classifies topological_only paths as compromised in KPIs, trace, graph overlay, or comparison matrix', () => {
    const topoPath: AttackPathItem = {
      ...makePathBLazy(),
      id: 'ap_topo_only',
      validation_status: 'topological_only',
      steps: [
        {
          step_index: 0,
          source_id: null,
          target_id: 'gw',
          edge_id: null,
          edge_type: 'INTERNET_ENTRY',
          stage: 'Entry Component (Topological)',
          step_status: 'allowed',
          via_cves: [],
          via_misconfigs: [],
          applied_controls: [],
          blocking_reasons: [],
          missing_inputs: [],
          crosses_boundary: false,
          rationale: 'Topological entry',
        },
        {
          step_index: 1,
          source_id: 'gw',
          target_id: 'db',
          edge_id: 'e2',
          edge_type: 'READS_WRITES',
          stage: 'Contract Traversal',
          step_status: 'allowed',
          via_cves: [],
          via_misconfigs: [],
          applied_controls: [],
          blocking_reasons: [],
          missing_inputs: [],
          crosses_boundary: false,
          rationale: 'Topological hop',
        },
      ],
      node_ids: ['gw', 'db'],
      node_names: ['Public-GW', 'Catalog-DB'],
      edge_ids: ['e2'],
      edge_types: ['READS_WRITES'],
      hop_count: 1,
    };

    const cls = extractPathNodeClassification(topoPath);
    expect(cls.isTopologicalOnly).toBe(true);
    expect(cls.compromisedNodeIds).toEqual([]);
    expect(cls.topologicalReachableNodeIds).toEqual(['gw', 'db']);
    expect(cls.annotatedSteps.every((s) => s.effectiveStatus === 'topological')).toBe(true);

    const proj = buildIndividualScenarioGraphOverlay(
      topoPath,
      null,
      SAMPLE_MODEL,
      {
        mode: 'off',
        title: '',
        description: '',
        disclaimer: '',
        compatibleWithCurrentScope: true,
        requiredScope: null,
        weights: new Map(),
        badgePrefix: '',
      },
      'en'
    );
    expect(proj.overlays['gw'].tone).toBe('info');
    expect(proj.overlays['db'].tone).toBe('info');
    expect(proj.overlays['db'].badge).toBe('REACHABLE');

    const cmp = buildScenarioComparisonMatrix([topoPath, makePathA()], null, false, 'en');
    const compRow = cmp.comparableRows.find((r) => r.metricId === 'compromised_components');
    expect(compRow?.cells['ap_topo_only'].state).toBe('not_evaluated');
    expect(compRow?.cells['ap_topo_only'].formattedValue).toBe('Not evaluated');
  });

  it('M4 & L4: renders English locale cleanly, marks legacy_heuristic explicitly, and resets scope on re-run', async () => {
    workspaceStore.setLocale('en');
    const base = makeDistinctGlobalResult();
    const heuristicGlobal: AttackSimulationResult = {
      ...base,
      simulation_semantics: {
        ...base.simulation_semantics!,
        mode: 'legacy_heuristic',
        classification: 'HEURISTIC_UNVALIDATED',
        heuristic_warning: 'Legacy heuristic mode enabled.',
      },
      methodology: {
        ...base.methodology!,
        simulation_mode: 'legacy_heuristic',
        classification: 'HEURISTIC_UNVALIDATED',
        score_semantics: 'heuristic_score',
      },
      attack_path_analysis: {
        ...base.attack_path_analysis!,
        paths: {
          ...base.attack_path_analysis!.paths,
          ap_eval_path_a: {
            ...makePathA(),
            consequences: {
              ...makePathA().consequences!,
              data_breaches_detail: [
                {
                  component_id: 'db',
                  component_name: 'Catalog-DB',
                  data_classification: 'pii_rodo',
                  data_classification_label: 'PII / RODO',
                  total_records: 500,
                  exposed_records: 350,
                  records_source: 'declared',
                  cost_per_record_pln: 10,
                  cost_source: 'declared',
                  encryption_at_rest: false,
                  breach_cost_pln: 3500,
                },
              ],
            },
          },
        },
      },
    };
    mockRunAttackSimulation.mockResolvedValue(heuristicGlobal);

    render(
      <AttackSimulatorTab
        hasTwin={true}
        twinId="twin-1"
        revision={1}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        modelMatch={null}
        onFocusComponent={vi.fn()}
      />
    );

    fireEvent.click(screen.getByText(/Uruchom domyślną symulację/i));
    await waitFor(() => expect(screen.getByTestId('attack-result-scope-bar')).toBeTruthy());

    // Heuristic disclosure & English KPI labels
    expect(screen.getByTestId('analysis-methodology-panel').textContent).toContain('HEURISTIC / UNVALIDATED');
    expect(screen.getByTestId('global-kpi-grid').textContent).toContain('Heuristic Score (Legacy)');
    expect(screen.getByTestId('global-kpi-grid').textContent).toContain('nodes');
    expect(screen.getByTestId('global-kpi-grid').textContent).not.toContain('węzłów');

    // Global CostLedgerModal renders English filter & headers
    fireEvent.click(screen.getByTestId('kpi-total-loss'));
    const gModal = screen.getByTestId('cost-ledger-modal');
    expect(gModal.textContent).toContain('All entries');
    expect(gModal.textContent).toContain('Running Total');
    expect(gModal.textContent).not.toContain('Wszystkie pozycje');
    fireEvent.click(screen.getByText('Close'));

    // Switch to Individual Scenario -> English data breaches table headers and STEP playback badge
    fireEvent.click(screen.getAllByText('ap_eval_path_a')[0]);
    expect(screen.getByTestId('attack-result-scope-bar').getAttribute('data-active-scope')).toBe('individual_scenario');
    const breachesCard = screen.getByTestId('individual-data-breaches-card');
    expect(breachesCard.textContent).toContain('Encryption at Rest');
    expect(breachesCard.textContent).toContain('No (risk!)');
    expect(breachesCard.textContent).not.toContain('Szyfrowanie at-rest');

    fireEvent.click(screen.getByTestId('playback-next'));
    expect(screen.getByTestId('individual-playback-live-banner').textContent).toContain('STEP 1/2');

    // Re-running simulation cleanly resets scope to global_propagation and clears playback
    fireEvent.click(screen.getByText(/Uruchom symulację ataku/i));
    await waitFor(() => expect(mockRunAttackSimulation).toHaveBeenCalledTimes(2));
    expect(screen.getByTestId('attack-result-scope-bar').getAttribute('data-active-scope')).toBe('global_propagation');
    expect(screen.getByTestId('playback-counter').textContent).toContain('Final view');
  });

  it('UX clarity: explains all 7 metric statuses via inline guide + hover tooltips and renders human-readable metric names and methods', async () => {
    const globalResult = makeDistinctGlobalResult();
    mockRunAttackSimulation.mockResolvedValue(globalResult);

    render(
      <AttackSimulatorTab
        hasTwin={true}
        twinId="twin-1"
        revision={1}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        modelMatch={null}
        onFocusComponent={vi.fn()}
      />
    );

    fireEvent.click(screen.getByText(/Uruchom domyślną symulację/i));
    await waitFor(() => expect(screen.getByTestId('attack-result-scope-bar')).toBeTruthy());

    fireEvent.click(screen.getAllByText('ap_eval_path_a')[0]);
    const detailPane = screen.getByTestId('ap-detail-pane');

    // Human-readable criterion name & evaluation method (not raw snake_case conditional_scenario_estimate!)
    expect(detailPane.textContent).toContain('Najmniejsza liczba przejść');
    expect(detailPane.textContent).toContain('Szacunek warunkowy scenariusza');
    expect(detailPane.textContent).not.toContain('conditional_scenario_estimate');

    // Every metric-state-badge has a descriptive title tooltip
    const badges = detailPane.querySelectorAll('.metric-state-badge');
    expect(badges.length).toBeGreaterThan(0);
    for (const b of Array.from(badges)) {
      expect((b.getAttribute('title') ?? '').length).toBeGreaterThan(20);
    }

    // Collapsible inline metric status guide opens and explains all 7 states
    expect(screen.queryByTestId('metric-status-legend')).toBeNull();
    fireEvent.click(screen.getByTestId('metric-status-guide-toggle'));
    const legend = screen.getByTestId('metric-status-legend');
    expect(legend.textContent).toContain('Dostępna');
    expect(legend.textContent).toContain('Oszacowana');
    expect(legend.textContent).toContain('Warunkowa');
    expect(legend.textContent).toContain('Nieobliczona');
    expect(legend.textContent).toContain('Niedostępna');
    expect(legend.textContent).toContain('Nie dotyczy');
    expect(legend.textContent).toContain('Błąd');
  });
});
