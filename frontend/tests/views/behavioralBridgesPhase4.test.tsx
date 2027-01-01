import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AttackSimulatorTab } from '../../src/components/AttackSimulatorTab';
import { ComponentBehavioralBindingsPanel } from '../../src/components/ComponentBehavioralBindingsPanel';
import { FailureSimulatorTab } from '../../src/components/FailureSimulatorTab';
import { workspaceStore } from '../../src/state/workspaceStore';
import type {
  ActorDefinitionItem,
  AttackSimulationResult,
  ComponentBehavioralBindingsResponse,
  ComponentTypeDef,
  FailureSimulationResult,
  InfraModel,
  SignalDefinitionItem,
} from '../../src/types/infratwin';

const mockGetComponentBehavioralBindings = vi.fn();
const mockListSignals = vi.fn();
const mockListActors = vi.fn();
const mockListFailurePropagationModels = vi.fn();
const mockRunFailureSimulation = vi.fn();
const mockRunAttackSimulation = vi.fn();

vi.mock('../../src/api/client', () => ({
  api: {
    getComponentBehavioralBindings: (...args: unknown[]) =>
      mockGetComponentBehavioralBindings(...args),
    listSignals: (...args: unknown[]) => mockListSignals(...args),
    listActors: (...args: unknown[]) => mockListActors(...args),
    listFailurePropagationModels: (...args: unknown[]) =>
      mockListFailurePropagationModels(...args),
    runFailureSimulation: (...args: unknown[]) => mockRunFailureSimulation(...args),
    runAttackSimulation: (...args: unknown[]) => mockRunAttackSimulation(...args),
  },
}));

vi.mock('../../src/components/SimulationGraphPreview', () => ({
  SimulationGraphPreview: () => <div data-testid="mock-sim-graph" />,
}));

const TEST_TYPES: ComponentTypeDef[] = [
  {
    key: 'nginx',
    version: 1,
    label: 'NGINX',
    category: 'Network',
    resource_role: 'consumer',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'postgresql',
    version: 1,
    label: 'PostgreSQL',
    category: 'Database',
    resource_role: 'provider',
    schema: { type: 'object', properties: {} },
  },
];

const TEST_MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'gw_1',
      component_uid: 'uid-gw-1',
      name: 'API Gateway',
      type_key: 'nginx',
      type_version: 1,
      properties: { exposed_public: true },
      layout: { x: 40, y: 60 },
    },
    {
      id: 'vec_db',
      component_uid: 'uid-vec-db',
      name: 'Shared Vector Memory',
      type_key: 'postgresql',
      type_version: 1,
      properties: { exposed_public: false },
      layout: { x: 260, y: 60 },
    },
  ],
  relationships: [
    {
      id: 'rel-1',
      source: 'gw_1',
      target: 'vec_db',
      type_key: 'OPTIONAL',
      properties: {},
    },
  ],
};

const SAMPLE_SIGNALS: SignalDefinitionItem[] = [
  {
    id: 'builtin_periodic_cron_spike',
    project_id: null,
    key: 'builtin_periodic_cron_spike',
    name: 'Periodic Cron Spike Expression',
    name_pl: 'Okresowy impuls Cron (AST)',
    description: 'Periodic load pulse',
    kind: 'expression',
    sharing_mode: 'shared_signal',
    unit: 'ratio',
    scope: 'builtin',
    owner_user_id: 'system',
    spec: { expression: '1.0 + 0.8 * step(0.85, sin(t * 0.2))' },
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
];

const SAMPLE_ACTORS: ActorDefinitionItem[] = [
  {
    id: 'builtin_ai_coordinator',
    project_id: null,
    key: 'builtin_ai_coordinator',
    name: 'AI Swarm Coordinator',
    name_pl: 'Agent AI: Koordynator Roju',
    description: 'Coordinator agent',
    archetype: 'ai_agent',
    role_tag: 'coordinator',
    scope: 'builtin',
    owner_user_id: 'system',
    default_instance_count: 3,
    capabilities: {},
    archetype_spec: { max_turns_per_task: 8, max_total_tokens_per_task: 32000 },
    preferences: {},
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
];

describe('ADR-016 Phase 4 Bridges (Inspector Bindings, Failure Signal Overlay, Attack Actor + Memory Poisoning)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    workspaceStore.setLocale('pl');
    mockListFailurePropagationModels.mockResolvedValue({ models: [] });
    mockListSignals.mockResolvedValue(SAMPLE_SIGNALS);
    mockListActors.mockResolvedValue(SAMPLE_ACTORS);
  });

  afterEach(() => {
    cleanup();
  });

  it('renders read-only Behavioral / MAS bindings in Inspector without mutating model', async () => {
    const bindingsResp: ComponentBehavioralBindingsResponse = {
      project_id: 'proj-1',
      component_ref: 'vec_db',
      component_uid: 'uid-vec-db',
      read_only: true,
      mas_roles: [
        { role: 'shared_memory', source_kind: 'actor', source_id: 'a1', source_name: 'Swarm Coordinator' },
        { role: 'blackboard', source_kind: 'scenario', source_id: 's1', source_name: 'Swarm Load' },
      ],
      bound_actors: [
        {
          id: 'a1',
          key: 'swarm_coord',
          name: 'Swarm Coordinator',
          name_pl: 'Koordynator Roju',
          archetype: 'ai_agent',
          role_tag: 'coordinator',
          scope: 'project',
          binding_kind: 'shared_memory',
        },
      ],
      bound_flows: [
        {
          id: 'f1',
          key: 'checkout_process',
          name: 'Checkout Process',
          name_pl: 'Proces biznesowy: Checkout',
          flow_kind: 'business_process',
          scope: 'project',
          sla_target_ms: 2500,
          block_ids: ['call_db'],
          block_labels: ['Zapis zamówienia'],
        },
      ],
      bound_scenarios: [
        {
          id: 's1',
          key: 'swarm_load',
          name: 'Swarm Load',
          scope: 'project',
        },
      ],
      total_bindings: 5,
    };
    mockGetComponentBehavioralBindings.mockResolvedValue(bindingsResp);

    render(
      <ComponentBehavioralBindingsPanel
        projectId="proj-1"
        componentId="vec_db"
        componentUid="uid-vec-db"
      />
    );

    await waitFor(() => {
      expect(mockGetComponentBehavioralBindings).toHaveBeenCalledWith('proj-1', 'vec_db', 'uid-vec-db');
    });

    expect(screen.getByTestId('inspector-behavioral-bindings')).toBeTruthy();
    const roleChips = await screen.findAllByTestId('inspector-mas-role-chip');
    expect(roleChips).toHaveLength(2);
    expect(screen.getByTestId('inspector-bound-actor-row').textContent).toContain('Koordynator Roju');
    expect(screen.getByTestId('inspector-bound-flow-row').textContent).toContain('Proces biznesowy: Checkout');
    expect(screen.getByTestId('inspector-bound-flow-row').textContent).toContain('SLA 2500 ms');
    expect(screen.getByTestId('inspector-bound-scenario-row').textContent).toContain('Swarm Load');
  });

  it('passes selected global BAS Signal into FailureSimulatorTab and displays overlay card', async () => {
    const failureRes: FailureSimulationResult = {
      failure_mode: 'crash_outage',
      failure_mode_label: 'Awaria / Crash',
      duration_hours: 4,
      failover_works: true,
      summary: {
        direct_failed_count: 1,
        cascade_failed_count: 0,
        degraded_count: 1,
        protected_failover_count: 0,
        healthy_count: 0,
        lost_records_total: 0,
        permanent_data_loss: false,
      },
      financial_impact: {
        downtime_loss_pln: 52000,
        sla_penalty_pln: 0,
        replacement_cost_pln: 0,
        incident_response_cost_pln: 5000,
        data_loss_cost_pln: 0,
        reputational_loss_pln: 0,
        legal_penalty_expected_pln: 0,
        legal_penalty_max_pln: 0,
        total_expected_loss_pln: 57000,
        total_worst_case_loss_pln: 65000,
      },
      affected_components: [],
      data_loss_events: [],
      legal_penalties: { total_expected_pln: 0, total_max_pln: 0, regimes: [], obligations: [] },
      cost_ledger: [],
      timeline: [{ hours: 4, total_loss_pln: 57000, downtime_and_sla_pln: 52000, legal_penalty_pln: 0 }],
      recommendations: [],
      graph_overlay: {
        failed_direct_ids: ['vec_db'],
        failed_cascade_ids: [],
        degraded_ids: ['gw_1'],
        protected_ids: [],
        cascade_edge_ids: ['rel-1'],
      },
      behavioral_signal_overlay: {
        signal_id: 'builtin_periodic_cron_spike',
        signal_key: 'builtin_periodic_cron_spike',
        signal_name: 'Periodic Cron Spike Expression',
        signal_name_pl: 'Okresowy impuls Cron (AST)',
        kind: 'expression',
        unit: 'ratio',
        scope: 'builtin',
        seed: 42,
        steps: 60,
        stats: { min: 1, max: 1.8, mean: 1.2, std: 0.3, p10: 1, p90: 1.8 },
        disturbance_severity: 0.49,
        effective_impact_boost_pct: 17,
        base_degraded_impact_pct: 35,
        effective_degraded_impact_pct: 52,
        advisory_note: 'Sygnał zakłóceń zwiększa wpływ kosztowy degradacji bez mutacji modelu.',
      },
    };
    mockRunFailureSimulation.mockResolvedValue(failureRes);

    render(
      <FailureSimulatorTab
        hasTwin
        projectId="proj-1"
        twinId="twin-1"
        revision={1}
        model={TEST_MODEL}
        types={TEST_TYPES}
        onFocusComponent={vi.fn()}
      />
    );

    const signalSelect = await screen.findByTestId('failure-disturbance-signal-select');
    fireEvent.change(signalSelect, { target: { value: 'builtin_periodic_cron_spike' } });

    const quickBtn = screen.getByTestId('failure-quick-sim-sidebar-btn');
    fireEvent.click(quickBtn);

    await waitFor(() => {
      expect(mockRunFailureSimulation).toHaveBeenCalledTimes(1);
    });
    const sentPayload = mockRunFailureSimulation.mock.calls[0][0];
    expect(sentPayload.project_id).toBe('proj-1');
    expect(sentPayload.disturbance_signal_id).toBe('builtin_periodic_cron_spike');

    const overlayCard = await screen.findByTestId('failure-signal-overlay-card');
    expect(overlayCard.textContent).toContain('Okresowy impuls Cron (AST)');
    expect(overlayCard.textContent).toContain('+17 pp');
  });

  it('passes selected BAS Actor & Memory Poisoning toggle into AttackSimulatorTab and renders bridge card', async () => {
    const attackRes: AttackSimulationResult = {
      outcome: 'compromised',
      outcome_label: 'Atak udany',
      attack_profile: 'apt_data_exfiltration',
      attack_profile_label: 'APT',
      attacker_skill: 'high',
      summary: {
        entry_count: 1,
        breached_entry_count: 1,
        blocked_entry_count: 0,
        blocked_attempts_count: 0,
        compromised_count: 1,
        disrupted_business_count: 0,
        total_exposed_records: 0,
        overall_success_probability: 0.72,
        effective_detection_hours: 24,
        effective_outage_hours: 8,
      },
      entry_points: [],
      blocked_attempts: [],
      financial_impact: {
        downtime_loss_pln: 10000,
        sla_penalty_pln: 0,
        data_breach_cost_pln: 0,
        legal_penalty_expected_pln: 0,
        legal_penalty_max_pln: 0,
        incident_response_cost_pln: 5000,
        replacement_cost_pln: 0,
        reputational_loss_pln: 0,
        ransom_risk_pln: 0,
        total_expected_loss_pln: 15000,
        total_min_loss_pln: 12000,
        total_worst_case_loss_pln: 22000,
      },
      kill_chain: [],
      compromised_components: [],
      data_breaches: [],
      legal_penalties: { total_expected_pln: 0, total_max_pln: 0, regimes: [], obligations: [] },
      cost_ledger: [],
      recommendations: [],
      graph_overlay: {
        entry_ids: ['gw_1'],
        breached_entry_ids: ['gw_1'],
        blocked_entry_ids: [],
        compromised_ids: ['gw_1'],
        defended_ids: [],
        data_breach_ids: [],
        disrupted_ids: [],
        attack_edge_ids: [],
        blocked_edge_ids: [],
      },
      behavioral_actor_context: {
        actor_id: 'builtin_ai_coordinator',
        actor_key: 'builtin_ai_coordinator',
        name: 'AI Swarm Coordinator',
        name_pl: 'Agent AI: Koordynator Roju',
        archetype: 'ai_agent',
        role_tag: 'coordinator',
        scope: 'builtin',
        default_instance_count: 3,
        persistence_factor: 1.3,
        capabilities_respected: true,
        behavior_note: 'Autonomiczny agent AI',
      },
      memory_poisoning_impact: {
        enabled: true,
        vector: 'memory_poisoning',
        selection_mode: 'auto_memory_and_storage',
        poisoned_ratio: 0.25,
        targeted_component_ids: ['vec_db'],
        targeted_component_names: ['Shared Vector Memory'],
        total_evaluated_reads: 360,
        poisoned_reads: 92,
        estimated_bad_decision_rate_pct: 25.56,
        estimated_replan_amplification: 1.64,
        severity: 'HIGH',
        mitigation_recommendations: ['Ogranicz TTL wspólnej pamięci AI.'],
      },
    };
    mockRunAttackSimulation.mockResolvedValue(attackRes);

    render(
      <AttackSimulatorTab
        hasTwin
        projectId="proj-1"
        twinId="twin-1"
        revision={1}
        model={TEST_MODEL}
        types={TEST_TYPES}
        modelMatch={null}
        onFocusComponent={vi.fn()}
      />
    );

    const actorSelect = await screen.findByTestId('attack-behavioral-actor-select');
    fireEvent.change(actorSelect, { target: { value: 'builtin_ai_coordinator' } });

    const mpToggle = screen.getByTestId('attack-memory-poisoning-toggle');
    fireEvent.click(mpToggle);

    const runBtn = screen.getByRole('button', { name: /Uruchom symulację ataku/i });
    fireEvent.click(runBtn);

    await waitFor(() => {
      expect(mockRunAttackSimulation).toHaveBeenCalledTimes(1);
    });
    const sentPayload = mockRunAttackSimulation.mock.calls[0][0];
    expect(sentPayload.project_id).toBe('proj-1');
    expect(sentPayload.adversarial_actor_id).toBe('builtin_ai_coordinator');
    expect(sentPayload.include_memory_poisoning).toBe(true);
    expect(sentPayload.memory_poisoning_ratio).toBe(0.25);

    const bridgeCard = await screen.findByTestId('attack-behavioral-bridge-card');
    expect(bridgeCard.textContent).toContain('Agent AI: Koordynator Roju');
    expect(bridgeCard.textContent).toContain('Memory Poisoning · HIGH');
    expect(bridgeCard.textContent).toContain('25.56%');
    expect(bridgeCard.textContent).toContain('Shared Vector Memory');
  });
});
