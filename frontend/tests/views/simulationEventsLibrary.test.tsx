import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { BehavioralLibraryDock } from '../../src/components/BehavioralLibraryDock';
import { FailureSimulatorTab } from '../../src/components/FailureSimulatorTab';
import { UnrealFlowGraphEditor } from '../../src/components/UnrealFlowGraphEditor';
import { EN_MESSAGES, PL_MESSAGES, type I18nKey } from '../../src/i18n';
import { workspaceStore } from '../../src/state/workspaceStore';
import type {
  BehaviorFlowItem,
  ComponentTypeDef,
  FailureSimulationCompareResult,
  FailureSimulationResult,
  InfraModel,
  SignalDefinitionItem,
  SimulationEventEvaluationResponse,
  SimulationEventItem,
} from '../../src/types/infratwin';

const mockListSimulationEvents = vi.fn();
const mockCreateSimulationEvent = vi.fn();
const mockCloneSimulationEvent = vi.fn();
const mockEvaluateSimulationEvent = vi.fn();
const mockListSignals = vi.fn();
const mockListBehaviorFlows = vi.fn();
const mockGetBehavioralCatalog = vi.fn();
const mockPreviewBehaviorFlow = vi.fn();
const mockListFailurePropagationModels = vi.fn();
const mockRunFailureSimulation = vi.fn();
const mockCompareFailureSimulations = vi.fn();

vi.mock('../../src/api/client', () => ({
  api: {
    listSimulationEvents: (...args: unknown[]) => mockListSimulationEvents(...args),
    createSimulationEvent: (...args: unknown[]) => mockCreateSimulationEvent(...args),
    cloneSimulationEvent: (...args: unknown[]) => mockCloneSimulationEvent(...args),
    evaluateSimulationEvent: (...args: unknown[]) => mockEvaluateSimulationEvent(...args),
    listSignals: (...args: unknown[]) => mockListSignals(...args),
    listBehaviorFlows: (...args: unknown[]) => mockListBehaviorFlows(...args),
    getBehavioralCatalog: (...args: unknown[]) => mockGetBehavioralCatalog(...args),
    previewBehaviorFlow: (...args: unknown[]) => mockPreviewBehaviorFlow(...args),
    listFailurePropagationModels: (...args: unknown[]) => mockListFailurePropagationModels(...args),
    runFailureSimulation: (...args: unknown[]) => mockRunFailureSimulation(...args),
    compareFailureSimulations: (...args: unknown[]) => mockCompareFailureSimulations(...args),
  },
}));

vi.mock('../../src/components/SimulationGraphPreview', () => ({
  SimulationGraphPreview: () => <div data-testid="mock-sim-graph" />,
}));

const SAMPLE_TYPES: ComponentTypeDef[] = [
  {
    key: 'power_feed',
    version: 1,
    label: 'Power Feed',
    category: 'Infrastructure',
    resource_role: 'provider',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'ups_pdu',
    version: 1,
    label: 'UPS / PDU',
    category: 'Infrastructure',
    resource_role: 'provider',
    schema: { type: 'object', properties: {} },
  },
];

const SAMPLE_MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'pf-1',
      component_uid: 'uid-pf-1',
      name: 'Utility Power Feed A',
      type_key: 'power_feed',
      type_version: 1,
      properties: { failure_domain: 'dc-a', auto_transfer_switch: false },
      layout: { x: 40, y: 60 },
    },
    {
      id: 'ups-1',
      component_uid: 'uid-ups-1',
      name: 'UPS Rack A',
      type_key: 'ups_pdu',
      type_version: 1,
      properties: { failure_domain: 'dc-a', battery_runtime_minutes: 30 },
      layout: { x: 240, y: 60 },
    },
  ],
  relationships: [
    {
      id: 'rel-pwr-1',
      source: 'ups-1',
      target: 'pf-1',
      type_key: 'POWERED_BY',
      properties: {},
    },
  ],
};

const SAMPLE_SIGNALS: SignalDefinitionItem[] = [
  {
    id: 'builtin_power_outage_duration_lognormal',
    project_id: null,
    key: 'builtin_power_outage_duration_lognormal',
    name: 'Utility Power Outage Duration (LogNormal, min)',
    name_pl: 'Czas trwania zaniku prądu (LogNormal, min)',
    description: 'Stochastic outage duration',
    kind: 'distribution',
    sharing_mode: 'independent_stream',
    unit: 'min',
    scope: 'builtin',
    owner_user_id: 'system',
    spec: { dist_kind: 'lognormal', param_a: 3.4, param_b: 0.75 },
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-02T00:00:00Z',
    updated_at: '2027-01-02T00:00:00Z',
  },
];

const SAMPLE_FLOWS: BehaviorFlowItem[] = [
  {
    id: 'builtin_power_outage_ups_ats_flow',
    project_id: null,
    key: 'builtin_power_outage_ups_ats_flow',
    name: 'Power Outage: ATS + UPS Battery Buffer',
    name_pl: 'Zanik prądu: ATS + Bufor baterii UPS',
    description: 'Checks ATS and UPS battery runtime',
    flow_kind: 'event_flow',
    scope: 'builtin',
    owner_user_id: 'system',
    graph: {
      schema_version: 'block_flow_v1',
      entry_node_id: 'evt_in',
      nodes: [
        { id: 'evt_in', block_type: 'event_trigger', label: 'Power Outage Trigger', label_pl: 'Wyzwalacz braku prądu', x: 0, y: 0 },
        { id: 'chk_ats', block_type: 'check_control', label: 'Check ATS', label_pl: 'Sprawdź ATS', params: { control_key: 'auto_transfer_switch' }, x: 240, y: 0 },
      ],
      edges: [{ id: 'e1', source: 'evt_in', target: 'chk_ats', source_port: 'exec_out', target_port: 'exec_in', edge_kind: 'exec' }],
    },
    compiled_digest: 'a'.repeat(64),
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-02T00:00:00Z',
    updated_at: '2027-01-02T00:00:00Z',
  },
];

const SAMPLE_EVENTS: SimulationEventItem[] = [
  {
    id: 'builtin_power_outage_temporary',
    project_id: null,
    key: 'builtin_power_outage_temporary',
    name: 'Temporary Utility Power Outage',
    name_pl: 'Tymczasowy brak prądu (zanik zasilania sieciowego)',
    description: 'Reversible power loss governed by ATS and UPS runtime.',
    domain: 'physical',
    event_kind: 'disruption',
    severity: 'critical',
    target_scope: 'failure_domain',
    simulation_support: 'SIMULATION_SUPPORTED',
    scope: 'builtin',
    owner_user_id: 'system',
    spec: {
      failure_mode: 'power_outage',
      default_duration_min: 45,
      reversible: true,
      replace_mult: 0.0,
      data_loss_risk: false,
      degrade_only: false,
      grace_period_property: 'battery_runtime_minutes',
      duration_signal_key: 'builtin_power_outage_duration_lognormal',
      event_flow_key: 'builtin_power_outage_ups_ats_flow',
      reference_case_studies: ['cloudflare-2023-2024-dc-power'],
      limitations: ['Does not model electrical harmonic transients.'],
    },
    compiled_digest: 'b'.repeat(64),
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-02T00:00:00Z',
    updated_at: '2027-01-02T00:00:00Z',
  },
  {
    id: 'builtin_dns_outage',
    project_id: null,
    key: 'builtin_dns_outage',
    name: 'Authoritative DNS Resolution Outage',
    name_pl: 'Awaria DNS (utrata rozwiązywania nazw)',
    description: 'DNS failure buffered by TTL cache.',
    domain: 'network',
    event_kind: 'disruption',
    severity: 'high',
    target_scope: 'component',
    simulation_support: 'SIMULATION_SUPPORTED',
    scope: 'builtin',
    owner_user_id: 'system',
    spec: {
      failure_mode: 'dns_failure',
      default_duration_min: 30,
      reversible: true,
      replace_mult: 0.0,
      data_loss_risk: false,
      degrade_only: false,
      grace_period_property: 'dns_ttl_seconds',
      event_flow_key: 'builtin_dns_ttl_grace_flow',
    },
    compiled_digest: 'c'.repeat(64),
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-02T00:00:00Z',
    updated_at: '2027-01-02T00:00:00Z',
  },
];

const SAMPLE_EVAL: SimulationEventEvaluationResponse = {
  event_id: 'builtin_power_outage_temporary',
  event_key: 'builtin_power_outage_temporary',
  event_name: 'Temporary Utility Power Outage',
  event_name_pl: 'Tymczasowy brak prądu (zanik zasilania sieciowego)',
  domain: 'physical',
  event_kind: 'disruption',
  severity: 'critical',
  target_scope: 'failure_domain',
  simulation_support: 'SIMULATION_SUPPORTED',
  event_flow_key: 'builtin_power_outage_ups_ats_flow',
  resolved_target_component_ids: ['pf-1', 'ups-1'],
  resolved_target_domain_ids: ['dc-a'],
  observed_target_properties: { battery_runtime_minutes: 30 },
  limitations: ['Does not model electrical harmonic transients.'],
  mitigating_controls: ['auto_transfer_switch', 'ups_battery'],
  reference_case_studies: ['cloudflare-2023-2024-dc-power'],
  seed: 42,
  duration_minutes: 120,
  duration_hours: 2,
  duration_source: 'override',
  grace_delay_minutes: 30,
  effective_outage_minutes: 90,
  event_absorbed: false,
  absorbed_reason: null,
  effective_failure_mode: 'power_outage',
  reversible: true,
  replace_mult: 0.0,
  data_loss_risk: false,
  degrade_only: false,
  sampled_signals: { builtin_power_outage_duration_lognormal: 48.2 },
  emitted_effects: [{ failure_mode: 'power_outage', reversible: true, replace_mult: 0.0 }],
  secondary_events: [{ event_type: 'evt.power_restored', delay_min: 120 }],
  indeterminate_inputs: ['generator_fuel_hours'],
  stochastic_summary: {
    runs: 25,
    seed_start: 42,
    seed_end: 66,
    outage_triggered_count: 16,
    absorbed_count: 9,
    outage_probability_pct: 64.0,
    duration_p50_min: 31.4,
    duration_p95_min: 94.8,
    duration_max_min: 125.0,
    grace_delay_p50_min: 30.0,
  },
};

describe('Modular Simulation Events Library UI (Left-Rail Dock, Event Editor, Event Flow Blocks, Failure Simulator Bridge)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    workspaceStore.setLocale('pl');
    mockListSimulationEvents.mockResolvedValue(SAMPLE_EVENTS);
    mockListSignals.mockResolvedValue(SAMPLE_SIGNALS);
    mockListBehaviorFlows.mockResolvedValue(SAMPLE_FLOWS);
    mockGetBehavioralCatalog.mockResolvedValue({ module: 'behavioral_actor', archetypes: [], flow_blocks: [] });
    mockListFailurePropagationModels.mockResolvedValue({ models: [] });
    mockEvaluateSimulationEvent.mockResolvedValue(SAMPLE_EVAL);
    mockCloneSimulationEvent.mockResolvedValue({
      ...SAMPLE_EVENTS[0],
      id: 'cloned-1',
      key: 'builtin_power_outage_temporary_copy',
      scope: 'project',
      is_builtin: false,
    });
    mockCreateSimulationEvent.mockResolvedValue({
      ...SAMPLE_EVENTS[0],
      id: 'custom-1',
      key: 'custom_blackout',
      name: 'Custom Blackout',
      name_pl: 'Custom Blackout',
      scope: 'project',
      is_builtin: false,
    });
  });

  afterEach(() => {
    cleanup();
  });

  it('maintains 100% PL/EN i18n parity for all Simulation Events keys', () => {
    const plKeys = Object.keys(PL_MESSAGES) as I18nKey[];
    const enKeys = Object.keys(EN_MESSAGES) as I18nKey[];
    expect(new Set(enKeys)).toEqual(new Set(plKeys));
    expect(PL_MESSAGES['docks.simEvents']).toBeTruthy();
    expect(EN_MESSAGES['docks.simEvents']).toBeTruthy();
  });

  it('renders left-rail sim_events dock, filters by domain, opens Event Editor modal, runs Monte Carlo dry-run, and opens Failure Simulator from footer CTA', async () => {
    const onSimulateEvent = vi.fn();
    const onOpenFailureSim = vi.fn();
    render(
      <BehavioralLibraryDock
        mode="sim_events"
        projectId="proj-1"
        components={SAMPLE_MODEL.components}
        model={SAMPLE_MODEL}
        experimentalSimEnabled={false}
        onOpenSimulation={vi.fn()}
        onOpenFailureSim={onOpenFailureSim}
        onSimulateEvent={onSimulateEvent}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('behavioral-item-builtin_power_outage_temporary')).toBeTruthy();
      expect(screen.getByTestId('behavioral-item-builtin_dns_outage')).toBeTruthy();
    });

    // Footer CTA opens Failure Simulator (P3.2) even when experimentalSimEnabled is false
    fireEvent.click(screen.getByTestId('behavioral-dock-open-failure-sim'));
    expect(onOpenFailureSim).toHaveBeenCalledTimes(1);

    // Domain filter chip isolates physical events
    fireEvent.click(screen.getByTestId('behavioral-subtype-filter-physical'));
    expect(screen.getByTestId('behavioral-item-builtin_power_outage_temporary')).toBeTruthy();
    expect(screen.queryByTestId('behavioral-item-builtin_dns_outage')).toBeNull();

    // Inspect opens SimulationEventEditorModal with read-only built-in banner & Monte Carlo preview
    fireEvent.click(screen.getByTestId('behavioral-edit-builtin_power_outage_temporary'));
    expect(screen.getByTestId('simulation-event-editor-builtin_power_outage_temporary')).toBeTruthy();
    expect(screen.getByTestId('event-editor-readonly')).toBeTruthy();

    fireEvent.click(screen.getByTestId('event-editor-dry-run-btn'));
    await waitFor(() => {
      expect(mockEvaluateSimulationEvent).toHaveBeenCalledWith(
        'proj-1',
        'builtin_power_outage_temporary',
        expect.objectContaining({ seed: 42, monte_carlo_runs: 25 })
      );
    });
    expect(screen.getByTestId('event-editor-preview-result').textContent).toContain('64%');
    expect(screen.getByTestId('event-editor-3vl-warn').textContent).toContain('generator_fuel_hours');

    // Simulate button delegates to Failure Simulator callback
    fireEvent.click(screen.getByTestId('event-editor-simulate-btn'));
    expect(onSimulateEvent).toHaveBeenCalledWith(SAMPLE_EVENTS[0]);
  });

  it('exposes all 6 event_flow blocks in UnrealFlowGraphEditor and renders event preview outputs', async () => {
    mockPreviewBehaviorFlow.mockResolvedValue({
      steps_executed: 4,
      total_latency_ms: 0,
      called_components: {},
      variables: {},
      node_outputs: {},
      visited_node_ids: ['evt_in'],
      sla_breached: false,
      compensated: false,
      terminated_by_step_cap: false,
      event_absorbed: true,
      grace_delay_min: 30,
      indeterminate_inputs: ['auto_transfer_switch'],
    });

    const onChangeNodes = vi.fn();
    const onChangeEdges = vi.fn();

    render(
      <UnrealFlowGraphEditor
        projectId="proj-1"
        flowKind="event_flow"
        nodes={[
          { id: 'evt_in', block_type: 'event_trigger', label: 'Power Trigger', x: 0, y: 0 },
          {
            id: 'prop_ups',
            block_type: 'read_component_prop',
            label: 'UPS Runtime',
            params: { property_key: 'battery_runtime_minutes', fallback_value: 0 },
            x: 200,
            y: 0,
          },
        ]}
        edges={[]}
        blockCatalog={[]}
        components={SAMPLE_MODEL.components}
        signals={SAMPLE_SIGNALS}
        onChangeNodes={onChangeNodes}
        onChangeEdges={onChangeEdges}
      />
    );

    expect(screen.getByTestId('flow-palette-event_trigger')).toBeTruthy();
    expect(screen.getByTestId('flow-palette-read_component_prop')).toBeTruthy();
    expect(screen.getByTestId('flow-palette-check_control')).toBeTruthy();
    expect(screen.getByTestId('flow-palette-emit_state_effect')).toBeTruthy();
    expect(screen.getByTestId('flow-palette-emit_secondary_event')).toBeTruthy();
    expect(screen.getByTestId('flow-palette-absorb_event')).toBeTruthy();

    // P3.1: Interactive event_context inputs for event_flow preview
    expect(screen.getByTestId('uflow-event-test-context')).toBeTruthy();
    fireEvent.change(screen.getByTestId('uflow-test-duration'), { target: { value: '120' } });
    fireEvent.change(screen.getByTestId('uflow-test-ats'), { target: { value: 'false' } });
    fireEvent.change(screen.getByTestId('uflow-test-battery'), { target: { value: '15' } });

    fireEvent.click(screen.getByTestId('uflow-preview-btn'));
    await waitFor(() => {
      expect(mockPreviewBehaviorFlow).toHaveBeenCalledWith(
        'proj-1',
        expect.objectContaining({
          flow_kind: 'event_flow',
          event_context: {
            duration_min: 120,
            target_properties: { auto_transfer_switch: false, battery_runtime_minutes: 15 },
            target_controls: { auto_transfer_switch: false },
          },
        })
      );
    });
    const summary = screen.getByTestId('uflow-preview-summary');
    expect(summary.textContent).toContain('30 min');
    expect(summary.textContent).toContain('auto_transfer_switch');

    // P1.1: Adding check_control uses backend-aligned params & pins (active/inactive/unknown/is_active)
    fireEvent.click(screen.getByTestId('flow-palette-check_control'));
    expect(onChangeNodes).toHaveBeenCalled();
    const updater = onChangeNodes.mock.calls[0][0] as (prev: unknown[]) => Array<{ block_type: string; params?: Record<string, unknown> }>;
    const updatedNodes = updater([]);
    expect(updatedNodes[0].block_type).toBe('check_control');
    expect(updatedNodes[0].params).toEqual({ control_key: 'auto_transfer_switch' });
  });

  it('wires Simulation Event selector in FailureSimulatorTab and displays evaluation card (0 PLN CAPEX + MC)', async () => {
    const failureResult: FailureSimulationResult = {
      failure_mode: 'power_outage',
      failure_mode_label: 'Tymczasowy brak prądu',
      duration_hours: 2,
      failover_works: true,
      summary: {
        direct_failed_count: 1,
        cascade_failed_count: 1,
        degraded_count: 0,
        protected_failover_count: 0,
        healthy_count: 0,
        lost_records_total: 0,
        permanent_data_loss: false,
      },
      financial_impact: {
        downtime_loss_pln: 12000,
        sla_penalty_pln: 0,
        replacement_cost_pln: 0,
        incident_response_cost_pln: 1000,
        data_loss_cost_pln: 0,
        reputational_loss_pln: 0,
        legal_penalty_expected_pln: 0,
        legal_penalty_max_pln: 0,
        total_expected_loss_pln: 13000,
        total_worst_case_loss_pln: 15000,
      },
      affected_components: [],
      data_loss_events: [],
      legal_penalties: { total_expected_pln: 0, total_max_pln: 0, regimes: [], obligations: [] },
      cost_ledger: [],
      timeline: [],
      recommendations: [],
      graph_overlay: {
        failed_direct_ids: ['pf-1'],
        failed_cascade_ids: ['ups-1'],
        degraded_ids: [],
        protected_ids: [],
        cascade_edge_ids: ['rel-pwr-1'],
      },
      simulation_event_evaluation: SAMPLE_EVAL,
    };
    mockRunFailureSimulation.mockResolvedValue(failureResult);

    render(
      <FailureSimulatorTab
        hasTwin
        projectId="proj-1"
        twinId="twin-1"
        revision={1}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        onFocusComponent={vi.fn()}
      />
    );

    const eventSelect = await screen.findByTestId('failure-simulation-event-select');
    fireEvent.change(eventSelect, { target: { value: 'builtin_power_outage_temporary' } });

    const mcSelect = screen.getByTestId('failure-event-mc-select');
    fireEvent.change(mcSelect, { target: { value: '25' } });

    // Select a target component and run simulation
    fireEvent.click(screen.getByLabelText(/Utility Power Feed A/));
    fireEvent.click(screen.getByRole('button', { name: /Symuluj uszkodzenie/i }));

    await waitFor(() => {
      expect(mockRunFailureSimulation).toHaveBeenCalledWith(
        expect.objectContaining({
          project_id: 'proj-1',
          failure_mode: 'power_outage',
          duration_hours: null,
          event_definition_id: 'builtin_power_outage_temporary',
          event_monte_carlo_runs: 25,
          event_use_stochastic_duration: true,
        })
      );
    });

    const evalCard = await screen.findByTestId('failure-event-evaluation-card');
    expect(evalCard.textContent).toContain('Tymczasowy brak prądu');
    expect(evalCard.textContent).toContain('0 PLN CAPEX');
    expect(evalCard.textContent).toContain('64%');
    expect(screen.getByTestId('failure-event-effective-outage').textContent).toContain('90 min');
    expect(screen.getByTestId('failure-event-3vl-warn').textContent).toContain('generator_fuel_hours');
  });

  it('supports Failure Domain targeting without component checkboxes, refreshes on library bumps, and renders evaluation card in Compare mode', async () => {
    const baseSingleResult: FailureSimulationResult = {
      failure_mode: 'power_outage',
      failure_mode_label: 'Tymczasowy brak prądu',
      duration_hours: 1.5,
      failover_works: true,
      summary: {
        direct_failed_count: 2,
        cascade_failed_count: 0,
        degraded_count: 0,
        protected_failover_count: 0,
        healthy_count: 0,
        lost_records_total: 0,
        permanent_data_loss: false,
      },
      financial_impact: {
        downtime_loss_pln: 9000,
        sla_penalty_pln: 0,
        replacement_cost_pln: 0,
        incident_response_cost_pln: 0,
        data_loss_cost_pln: 0,
        reputational_loss_pln: 0,
        legal_penalty_expected_pln: 0,
        legal_penalty_max_pln: 0,
        total_expected_loss_pln: 9000,
        total_worst_case_loss_pln: 9000,
      },
      affected_components: [],
      data_loss_events: [],
      legal_penalties: { total_expected_pln: 0, total_max_pln: 0, regimes: [], obligations: [] },
      cost_ledger: [],
      timeline: [],
      recommendations: [],
      graph_overlay: {
        failed_direct_ids: ['pf-1', 'ups-1'],
        failed_cascade_ids: [],
        degraded_ids: [],
        protected_ids: [],
        cascade_edge_ids: [],
      },
      simulation_event_evaluation: SAMPLE_EVAL,
    };

    const compareResult: FailureSimulationCompareResult = {
      initial_state_id: 'init-1',
      topology_prep_time_ms: 1.2,
      models_compared: 2,
      comparison_table: [],
      component_diffs: [],
      divergent_components_count: 0,
      total_components_count: 2,
      interpretation_note: 'Identical',
      comparison_graph_overlay: {
        divergent_ids: [],
        unanimous_failed_ids: ['pf-1', 'ups-1'],
        unanimous_degraded_ids: [],
        unanimous_protected_ids: [],
        unanimous_healthy_ids: [],
        per_component_summary: {},
      },
      results_by_model: {
        deterministic_bfs: baseSingleResult,
        weighted_cascade: baseSingleResult,
      },
    };
    mockCompareFailureSimulations.mockResolvedValue(compareResult);

    render(
      <FailureSimulatorTab
        hasTwin
        projectId="proj-1"
        twinId="twin-1"
        revision={1}
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        onFocusComponent={vi.fn()}
      />
    );

    const eventSelect = await screen.findByTestId('failure-simulation-event-select');
    const callsBeforeBump = mockListSimulationEvents.mock.calls.length;
    workspaceStore.bumpBehavioralLibrariesVersion();
    await waitFor(() => {
      expect(mockListSimulationEvents.mock.calls.length).toBeGreaterThan(callsBeforeBump);
    });

    // Select Failure Domain chip 'dc-a' WITHOUT checking any individual component checkboxes!
    fireEvent.click(screen.getByTestId('failure-domain-chip-dc-a'));
    fireEvent.change(eventSelect, { target: { value: 'builtin_power_outage_temporary' } });

    // Switch to Compare mode and run
    fireEvent.click(screen.getByRole('button', { name: /Porównaj modele/i }));
    fireEvent.click(screen.getByRole('button', { name: /Porównaj modele propagacji/i }));

    await waitFor(() => {
      expect(mockCompareFailureSimulations).toHaveBeenCalledWith(
        expect.objectContaining({
          failed_component_ids: [],
          failed_domain_ids: ['dc-a'],
          duration_hours: null,
          event_definition_id: 'builtin_power_outage_temporary',
          event_use_stochastic_duration: true,
        })
      );
    });

    // P2.5: Simulation Event Evaluation Card renders in Compare mode too!
    const evalCard = await screen.findByTestId('failure-event-evaluation-card');
    expect(evalCard.textContent).toContain('Tymczasowy brak prądu');
    expect(evalCard.textContent).toContain('90 min');
  });
});
