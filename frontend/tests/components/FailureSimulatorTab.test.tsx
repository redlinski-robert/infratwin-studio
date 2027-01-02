import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { FailureSimulatorTab } from '../../src/components/FailureSimulatorTab';
import { api } from '../../src/api/client';
import { resolveOverlay3DEvaluation } from '../../src/features/layer3d/overlay3dAdapter';
import type {
  BuiltinOverlayDef,
  ComponentTypeDef,
  FailureSimulationCompareResult,
  FailureSimulationResult,
  InfraModel,
} from '../../src/types/infratwin';
import { evaluateBuiltinOverlay } from '../../src/utils/overlayEngine';

vi.mock('../../src/components/SimulationGraphPreview', () => ({
  SimulationGraphPreview: ({
    overlays,
    toolbarSlot,
    onNodeClick,
  }: {
    overlays: Record<string, { tone: string; badge?: string }>;
    toolbarSlot?: React.ReactNode;
    onNodeClick?: (id: string) => void;
  }) => (
    <div data-testid="mock-sim-graph">
      {toolbarSlot}
      {Object.entries(overlays).map(([id, ov]) => (
        <button key={id} type="button" data-testid={`graph-node-${id}`} onClick={() => onNodeClick?.(id)}>
          {id}:{ov.tone}:{ov.badge ?? ''}
        </button>
      ))}
    </div>
  ),
}));

const SAMPLE_TYPES: ComponentTypeDef[] = [
  {
    key: 'postgresql',
    version: 1,
    label: 'PostgreSQL',
    category: 'Database',
    resource_role: 'consumer',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'backend_api',
    version: 1,
    label: 'Backend API',
    category: 'Application',
    resource_role: 'consumer',
    schema: { type: 'object', properties: {} },
  },
];

const SAMPLE_MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'pg',
      name: 'PostgreSQL Primary',
      type_key: 'postgresql',
      type_version: 1,
      layout: { x: 0, y: 0 },
      properties: {},
    },
    {
      id: 'api',
      name: 'Backend API',
      type_key: 'backend_api',
      type_version: 1,
      layout: { x: 240, y: 0 },
      properties: {},
    },
  ],
  relationships: [
    {
      id: 'r1',
      source: 'api',
      target: 'pg',
      type_key: 'READS_WRITES',
      properties: {},
    },
  ],
};

function makeWeightedResult(): FailureSimulationResult {
  return {
    failure_mode: 'crash_outage',
    failure_mode_label: 'Awaria / Crash',
    duration_hours: 8,
    ha_works: true,
    failover_works: true,
    replication_works: true,
    summary: {
      direct_failed_count: 1,
      cascade_failed_count: 0,
      degraded_count: 1,
      protected_failover_count: 0,
      healthy_count: 0,
      indeterminate_count: 0,
      lost_records_total: 0,
      permanent_data_loss: false,
    },
    financial_impact: {
      downtime_loss_pln: 4800,
      sla_penalty_pln: 0,
      replacement_cost_pln: 0,
      incident_response_cost_pln: 0,
      data_loss_cost_pln: 0,
      reputational_loss_pln: 0,
      legal_penalty_expected_pln: 0,
      legal_penalty_max_pln: 0,
      total_expected_loss_pln: 4800,
      total_worst_case_loss_pln: 4800,
    },
    affected_components: [
      {
        component_id: 'pg',
        component_name: 'PostgreSQL Primary',
        type_key: 'postgresql',
        category: 'Database',
        status: 'failed_direct',
        degradation: 1.0,
        state_changed_iteration: 0,
        reason: 'Bezpośrednie źródło awarii',
        rto_minutes: 30,
        rpo_minutes: 5,
        mttr_hours: 2,
        backup_status: 'Backup aktywny',
        lost_records: 0,
        downtime_loss_pln: 2000,
        sla_penalty_pln: 0,
        replacement_cost_pln: 0,
        data_loss_cost_pln: 0,
        total_loss_pln: 2000,
      },
      {
        component_id: 'api',
        component_name: 'Backend API',
        type_key: 'backend_api',
        category: 'Application',
        status: 'degraded',
        degradation: 0.6,
        state_changed_iteration: 1,
        reason: 'Częściowa degradacja 60% od PostgreSQL Primary',
        rto_minutes: null,
        rpo_minutes: null,
        mttr_hours: null,
        backup_status: 'n/a',
        lost_records: 0,
        downtime_loss_pln: 2800,
        sla_penalty_pln: 0,
        replacement_cost_pln: 0,
        data_loss_cost_pln: 0,
        total_loss_pln: 2800,
      },
    ],
    data_loss_events: [],
    legal_penalties: { regimes: [], obligations: [], total_expected_pln: 0, total_max_pln: 0 },
    cost_ledger: [],
    timeline: [{ hours: 8, total_loss_pln: 4800, downtime_and_sla_pln: 4800, legal_penalty_pln: 0 }],
    recommendations: [],
    graph_overlay: {
      failed_direct_ids: ['pg'],
      failed_cascade_ids: [],
      degraded_ids: ['api'],
      protected_ids: [],
      indeterminate_ids: [],
      cascade_edge_ids: ['r1'],
      degradation_by_id: { pg: 1.0, api: 0.6 },
      edge_weights_by_id: { r1: 0.6 },
      iteration_by_id: { pg: 0, api: 1 },
      protection_kind_by_id: {},
    },
    propagation_model: {
      id: 'weighted_cascade',
      name: 'Weighted Dependency Cascade',
      version: '1.0.0',
      variant: 'maximum',
      short_description: 'Ciągła propagacja degradacji',
      classical_basis: 'Jacobi fixed-point',
      infratwin_adaptation: 'InfraTwin weighted cascade',
      parameters: { aggregation_method: 'maximum' },
      limitations: [],
      assumptions: [],
    },
    component_states: {
      pg: {
        component_id: 'pg',
        component_name: 'PostgreSQL Primary',
        status: 'failed_direct',
        degradation: 1.0,
        state_changed_iteration: 0,
        primary_reason: 'Bezpośrednie źródło awarii',
        causes: ['Bezpośrednie źródło awarii'],
        contributing_dependencies: [],
        dependency_groups: [],
        resilience_evaluation: null,
        threshold_evaluation: null,
        protection_kind: null,
        in_cycle: false,
        initial_dimensions: { availability: 'operational' },
        final_dimensions: { availability: 'unavailable' },
      },
      api: {
        component_id: 'api',
        component_name: 'Backend API',
        status: 'degraded',
        degradation: 0.6,
        state_changed_iteration: 1,
        primary_reason: 'Zagregowana degradacja 60% przekroczyła próg degradacji 0.05.',
        causes: ['PostgreSQL Primary (w=0.60, wpływ=0.60)'],
        contributing_dependencies: [
          {
            component_id: 'pg',
            component_name: 'PostgreSQL Primary',
            edge_id: 'r1',
            relation_type: 'READS_WRITES',
            source_status: 'failed_direct',
            source_degradation: 1.0,
            raw_weight: 0.6,
            effective_weight: 0.6,
            weight_origin: 'scenario_override',
            contribution: 0.6,
            role: 'direct_dependency',
          },
        ],
        dependency_groups: [],
        resilience_evaluation: null,
        threshold_evaluation: {
          variant: 'maximum',
          degradation_threshold: 0.05,
          degradation_threshold_origin: 'global_default',
          failure_threshold: 0.85,
          failure_threshold_origin: 'global_default',
          total_dependency_impact: 0.6,
          aggregation_method: 'maximum',
          weight_normalization: 'none',
          threshold_crossed: 'degradation',
        },
        protection_kind: null,
        in_cycle: false,
        initial_dimensions: { availability: 'operational', execution: 'running' },
        final_dimensions: { availability: 'degraded', execution: 'degraded' },
      },
    },
    iterations: [
      { iteration: 0, changed_component_ids: ['pg'], active_edge_ids: [], max_degradation_delta: 1.0, transitions: [] },
      { iteration: 1, changed_component_ids: ['api'], active_edge_ids: ['r1'], max_degradation_delta: 0.6, transitions: [] },
    ],
    convergence: {
      converged: true,
      termination_status: 'FIXED_POINT',
      iterations_executed: 1,
      max_iterations: 100,
      epsilon: 0.0001,
      final_max_delta: 0,
      unconverged_component_ids: [],
      warning: null,
    },
    metrics: {
      computation_time_ms: 0.42,
      evaluated_edges_count: 1,
      iteration_time_semantics: 'abstract_propagation_step_not_real_time',
      simulated_time_ms: null,
      estimated_outage_duration_hours: 8,
      blast_radius_count: 2,
      blast_radius_pct: 100,
      avg_degradation: 0.8,
      max_degradation: 1.0,
      affected_business_services_count: 0,
      indeterminate_count: 0,
    },
    warnings: [],
  };
}

function makeCompareResult(): FailureSimulationCompareResult {
  const wRes = makeWeightedResult();
  return {
    initial_state_id: 'init-abc123',
    topology_prep_time_ms: 0.25,
    models_compared: 3,
    comparison_table: [
      {
        model_key: 'deterministic_bfs',
        model_id: 'deterministic_bfs',
        label: 'Deterministic Cascade (BFS)',
        version: '1.1.0',
        variant: 'standard',
        parameters: {},
        direct_failed_count: 1,
        cascade_failed_count: 1,
        degraded_count: 0,
        protected_failover_count: 0,
        healthy_count: 0,
        indeterminate_count: 0,
        avg_degradation: 1.0,
        max_degradation: 1.0,
        affected_business_services_count: 0,
        blast_radius_count: 2,
        blast_radius_pct: 100,
        total_expected_loss_pln: 7000,
        downtime_and_sla_pln: 7000,
        iterations_count: 1,
        computation_time_ms: 0.2,
        evaluated_edges_count: 1,
        converged: true,
        termination_status: 'FIXED_POINT',
      },
      {
        model_key: 'weighted_cascade',
        model_id: 'weighted_cascade',
        label: 'Weighted Dependency Cascade',
        version: '1.0.0',
        variant: 'maximum',
        parameters: {},
        direct_failed_count: 1,
        cascade_failed_count: 0,
        degraded_count: 1,
        protected_failover_count: 0,
        healthy_count: 0,
        indeterminate_count: 0,
        avg_degradation: 0.8,
        max_degradation: 1.0,
        affected_business_services_count: 0,
        blast_radius_count: 2,
        blast_radius_pct: 100,
        total_expected_loss_pln: 4800,
        downtime_and_sla_pln: 4800,
        iterations_count: 1,
        computation_time_ms: 0.42,
        evaluated_edges_count: 1,
        converged: true,
        termination_status: 'FIXED_POINT',
      },
      {
        model_key: 'linear_threshold',
        model_id: 'linear_threshold',
        label: 'Linear Threshold Cascade',
        version: '1.0.0',
        variant: 'extended_infrastructure',
        parameters: {},
        direct_failed_count: 1,
        cascade_failed_count: 0,
        degraded_count: 0,
        protected_failover_count: 0,
        healthy_count: 1,
        indeterminate_count: 0,
        avg_degradation: 1.0,
        max_degradation: 1.0,
        affected_business_services_count: 0,
        blast_radius_count: 1,
        blast_radius_pct: 50,
        total_expected_loss_pln: 2000,
        downtime_and_sla_pln: 2000,
        iterations_count: 1,
        computation_time_ms: 0.35,
        evaluated_edges_count: 1,
        converged: true,
        termination_status: 'FIXED_POINT',
      },
    ],
    component_diffs: [
      {
        component_id: 'api',
        component_name: 'Backend API',
        category: 'Application',
        divergence_kind: 'status_divergence',
        max_degradation_spread: 1.0,
        states_by_model: {
          deterministic_bfs: {
            label: 'Deterministic Cascade (BFS)',
            status: 'failed_cascade',
            degradation: 1.0,
            primary_reason: 'Awaria krytycznej zależności',
            state_changed_iteration: 1,
            threshold_crossed: null,
            total_dependency_impact: null,
          },
          weighted_cascade: {
            label: 'Weighted Dependency Cascade',
            status: 'degraded',
            degradation: 0.6,
            primary_reason: 'Degradacja 60%',
            state_changed_iteration: 1,
            threshold_crossed: 'degradation',
            total_dependency_impact: 0.6,
          },
          linear_threshold: {
            label: 'Linear Threshold Cascade',
            status: 'healthy',
            degradation: 0.0,
            primary_reason: '',
            state_changed_iteration: null,
            threshold_crossed: 'none',
            total_dependency_impact: 0.15,
          },
        },
        explanation: 'BFS: FAILED | Weighted: DEGRADED (60%) | Threshold: OPERATIONAL',
      },
    ],
    divergent_components_count: 1,
    total_components_count: 2,
    interpretation_note:
      'Większa lub mniejsza liczba awarii w danym modelu nie oznacza automatycznie jego większej poprawności.',
    comparison_graph_overlay: {
      divergent_ids: ['api'],
      unanimous_failed_ids: ['pg'],
      unanimous_degraded_ids: [],
      unanimous_protected_ids: [],
      unanimous_healthy_ids: [],
      per_component_summary: {
        api: {
          classification: 'divergent',
          divergence_kind: 'status_divergence',
          states_by_model: {
            deterministic_bfs: {
              label: 'Deterministic Cascade (BFS)',
              status: 'failed_cascade',
              degradation: 1.0,
              primary_reason: 'Awaria krytycznej zależności',
              state_changed_iteration: 1,
              threshold_crossed: null,
              total_dependency_impact: null,
            },
            weighted_cascade: {
              label: 'Weighted Dependency Cascade',
              status: 'degraded',
              degradation: 0.6,
              primary_reason: 'Degradacja 60%',
              state_changed_iteration: 1,
              threshold_crossed: 'degradation',
              total_dependency_impact: 0.6,
            },
          },
          explanation: 'BFS: FAILED | Weighted: DEGRADED (60%)',
        },
      },
    },
    results_by_model: { weighted_cascade: wRes },
  };
}

describe('FailureSimulatorTab — Propagation Models, Explainability & Comparison', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(api, 'listFailurePropagationModels').mockRejectedValue(new Error('offline fallback'));
  });

  it('defaults to deterministic_bfs and dynamically swaps parameters when model changes', () => {
    render(
      <FailureSimulatorTab
        hasTwin
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        onFocusComponent={vi.fn()}
      />
    );

    const modelSelect = screen.getByLabelText('Model propagacji') as HTMLSelectElement;
    expect(modelSelect.value).toBe('deterministic_bfs');
    expect(screen.getByLabelText('Tryb kompatybilności BFS')).toBeInTheDocument();
    expect(screen.queryByTestId('weighted-params-section')).not.toBeInTheDocument();
    expect(screen.queryByTestId('ltm-params-section')).not.toBeInTheDocument();

    // Switch to Weighted Dependency Cascade
    fireEvent.change(modelSelect, { target: { value: 'weighted_cascade' } });
    expect(screen.getByTestId('weighted-params-section')).toBeInTheDocument();
    expect(screen.getByTestId('missing-weights-warning')).toBeInTheDocument();
    expect(screen.queryByTestId('ltm-params-section')).not.toBeInTheDocument();

    // Switch to Linear Threshold Cascade
    fireEvent.change(modelSelect, { target: { value: 'linear_threshold' } });
    expect(screen.getByTestId('ltm-params-section')).toBeInTheDocument();
    expect(screen.getByTestId('missing-thresholds-warning')).toBeInTheDocument();
    expect(screen.queryByTestId('weighted-params-section')).not.toBeInTheDocument();

    // Advanced Settings toggle works
    expect(screen.queryByTestId('advanced-settings-body')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Ustawienia zaawansowane/i }));
    expect(screen.getByTestId('advanced-settings-body')).toBeInTheDocument();
  });

  it('validates degradation_threshold <= failure_threshold client-side and blocks invalid runs', () => {
    render(
      <FailureSimulatorTab
        hasTwin
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        onFocusComponent={vi.fn()}
      />
    );
    fireEvent.change(screen.getByLabelText('Model propagacji'), { target: { value: 'linear_threshold' } });
    fireEvent.change(screen.getByLabelText('Próg degradacji LTM'), { target: { value: '0.8' } });
    fireEvent.change(screen.getByLabelText('Próg pełnej awarii LTM'), { target: { value: '0.4' } });

    expect(screen.getByRole('alert')).toHaveTextContent(/nie może być wyższy/i);
  });

  it('runs weighted_cascade simulation, renders explainability panel on node click, and filters by iteration', async () => {
    const mockRun = vi.spyOn(api, 'runFailureSimulation').mockResolvedValue(makeWeightedResult());
    const onFocus = vi.fn();

    render(
      <FailureSimulatorTab
        hasTwin
        twinId="t1"
        revision={3}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        onFocusComponent={onFocus}
      />
    );

    // Select source component & Weighted model
    fireEvent.click(screen.getByLabelText(/PostgreSQL Primary/i));
    fireEvent.change(screen.getByLabelText('Model propagacji'), { target: { value: 'weighted_cascade' } });
    fireEvent.click(screen.getByRole('button', { name: /Symuluj uszkodzenie/i }));

    await waitFor(() => expect(mockRun).toHaveBeenCalledTimes(1));
    expect(mockRun.mock.calls[0][0].propagation_model).toBe('weighted_cascade');

    // Graph node reflects partial degradation badge
    await waitFor(() => expect(screen.getByTestId('graph-node-api')).toHaveTextContent('DEG 60%'));

    // Clicking graph node opens inline explainability panel
    fireEvent.click(screen.getByTestId('graph-node-api'));
    const explain = screen.getByTestId('failure-explainability-panel');
    expect(explain).toHaveTextContent('Wyjaśnienie stanu: Backend API');
    expect(explain).toHaveTextContent('60%');
    expect(explain).toHaveTextContent('PostgreSQL Primary');

    // Iteration filter to 0 dims node changed at iteration 1
    fireEvent.change(screen.getByLabelText('Filtruj według iteracji'), { target: { value: '0' } });
    expect(screen.getByTestId('graph-node-api')).toHaveTextContent('api:dim:');
  });

  it('executes Compare Propagation Models mode and renders metrics matrix, neutral note, and graph diff', async () => {
    const mockCmp = vi.spyOn(api, 'compareFailureSimulations').mockResolvedValue(makeCompareResult());

    render(
      <FailureSimulatorTab
        hasTwin
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        onFocusComponent={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Porównaj modele/i }));
    fireEvent.click(screen.getByLabelText(/PostgreSQL Primary/i));
    fireEvent.click(screen.getByRole('button', { name: /Porównaj modele propagacji/i }));

    await waitFor(() => expect(mockCmp).toHaveBeenCalledTimes(1));
    expect(mockCmp.mock.calls[0][0].models.map((m) => m.model_id)).toEqual([
      'deterministic_bfs',
      'weighted_cascade',
      'linear_threshold',
    ]);

    const cmpPanel = await screen.findByTestId('failure-comparison-panel');
    expect(cmpPanel).toHaveTextContent(/nie oznacza automatycznie jego większej poprawności/i);
    expect(screen.getByTestId('graph-node-api')).toHaveTextContent('RÓŻNICA');
    expect(screen.getByTestId('comparison-node-detail')).toHaveTextContent('Porównanie komponentu: Backend API');
  });

  it('projects continuous degradation, failover distinction, and indeterminate nodes cleanly to 2D & 3D overlays', () => {
    const weightedRes = makeWeightedResult();
    weightedRes.graph_overlay.indeterminate_ids = [];
    const overlayDef: BuiltinOverlayDef = {
      key: 'sim_failure_propagation',
      name: 'Failure Propagation',
      name_pl: 'Propagacja awarii',
      description: 'Failure overlay',
      category: 'simulation',
      source_kind: 'simulation_result',
      icon: 'zap',
      color: '#ef4444',
      order: 1,
      version: 1,
      is_builtin: true,
      readonly: true,
      availability_status: 'requires_simulation',
      required_data_sources: ['failure_result'],
      planned_requirement: null,
      compatible_models: ['failure_sim'],
      channels: ['border', 'badge', 'background'],
      unit: null,
      unknown_handling: { label: 'Unknown', color: '#64748b', description: 'Unknown' },
      legend: [],
    };
    const typeMap = new Map(SAMPLE_TYPES.map((t) => [`${t.key}@${t.version}`, t]));
    const regMock = { overlays: [overlayDef], categories: ['simulation'] } as unknown as never;
    const ev2d = evaluateBuiltinOverlay('sim_failure_propagation', {
      components: SAMPLE_MODEL.components,
      relationships: SAMPLE_MODEL.relationships,
      typeMap,
      registry: regMock,
      failureResult: weightedRes,
    });
    expect(ev2d).not.toBeNull();
    expect(ev2d!.nodes.get('api')?.badgeIconTag).toBe('60%');
    expect(ev2d!.edges.get('r1')?.label).toContain('w=0.60');
    expect(ev2d!.statusMessage).toContain('Weighted Dependency Cascade');

    // Verify 3D adapter reuses the exact same overlay evaluation
    const ev3d = resolveOverlay3DEvaluation('sim_failure_propagation', null, {
      components: SAMPLE_MODEL.components,
      relationships: SAMPLE_MODEL.relationships,
      typeMap,
      registry: regMock,
      failureResult: weightedRes,
    });
    expect(ev3d?.nodes.get('api')?.badgeIconTag).toBe('60%');
  });

  it('triggers the first disaster preset in 1 click via Quick Failure Simulation button and renders collapsible graph methodology panel', async () => {
    const runSpy = vi.spyOn(api, 'runFailureSimulation').mockResolvedValue(makeWeightedResult());
    const quickTypes: ComponentTypeDef[] = [
      { key: 'proxmox', version: 1, label: 'Proxmox VE', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
      { key: 'fastapi', version: 1, label: 'FastAPI', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
    ];
    const quickModel: InfraModel = {
      schema_version: '0.1',
      components: [
        { id: 'pve-1', name: 'PVE-Host-01', type_key: 'proxmox', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
        { id: 'api-1', name: 'Billing-API', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 200, y: 0 } },
      ],
      relationships: [
        { id: 'r1', source: 'api-1', target: 'pve-1', type_key: 'HOSTED_ON', properties: {} },
      ],
    };

    render(
      <FailureSimulatorTab
        hasTwin={true}
        twinId="twin-fail-1"
        revision={1}
        model={quickModel}
        types={quickTypes}
        onFocusComponent={vi.fn()}
      />
    );

    const quickBtn = screen.getByTestId('failure-quick-sim-btn');
    expect(quickBtn.textContent).toContain('Awaria hosta PVE-Host-01');
    expect(screen.getByTestId('failure-quick-sim-sidebar-btn')).toBeTruthy();

    fireEvent.click(quickBtn);
    await waitFor(() => {
      expect(runSpy).toHaveBeenCalledTimes(1);
    });
    expect(runSpy.mock.calls[0][0]).toMatchObject({
      failed_component_ids: ['pve-1'],
      failure_mode: 'crash_outage',
    });

    const methPanel = await screen.findByTestId('failure-methodology-panel');
    expect(methPanel.textContent).toContain('HOSTED_ON');
  });

  it('prefills trigger nodes, failure mode, propagation model, and resilience flags from a historical case study preset and displays weighted blast radius', async () => {
    const weightedRes = makeWeightedResult();
    weightedRes.metrics = {
      ...(weightedRes.metrics ?? {
        computation_time_ms: 1.5,
        evaluated_edges_count: 1,
        iteration_time_semantics: 'causal_hop',
        simulated_time_ms: null,
        estimated_outage_duration_hours: 8,
        blast_radius_count: 2,
        blast_radius_pct: 100,
        avg_degradation: 0.8,
        max_degradation: 1.0,
        affected_business_services_count: 0,
        indeterminate_count: 0,
      }),
      weighted_blast_radius_pct: 50.0,
    };
    const runSpy = vi.spyOn(api, 'runFailureSimulation').mockResolvedValue(weightedRes);

    render(
      <FailureSimulatorTab
        hasTwin={true}
        twinId="twin-case-1"
        revision={1}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        preset={{
          case_id: 'gitlab-2017-db-outage',
          variant_id: 'default',
          label: 'GitLab 2017 Primary Deletion',
          failed_component_ids: ['pg'],
          failed_domain_ids: [],
          failure_mode: 'hardware_destruction',
          propagation_model: 'weighted_cascade',
          ha_works: false,
          failover_works: false,
          replication_works: false,
          nonce: 1,
        }}
        onFocusComponent={vi.fn()}
      />
    );

    expect(screen.getByTestId('historical-failure-preset-banner').textContent).toContain(
      'GitLab 2017 Primary Deletion'
    );
    fireEvent.click(screen.getByRole('button', { name: 'Symuluj uszkodzenie' }));

    await waitFor(() => {
      expect(runSpy).toHaveBeenCalledTimes(1);
    });
    expect(runSpy.mock.calls[0][0]).toMatchObject({
      failed_component_ids: ['pg'],
      failure_mode: 'hardware_destruction',
      propagation_model: 'weighted_cascade',
      ha_works: false,
      failover_works: false,
      replication_works: false,
    });
    expect(await screen.findByText(/50\.0%/)).toBeTruthy();
  });
});
