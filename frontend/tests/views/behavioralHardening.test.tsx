import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ActorArchetypeEditorModal } from '../../src/components/ActorArchetypeEditorModal';
import { AttackSimulatorTab } from '../../src/components/AttackSimulatorTab';
import { BehavioralLibraryDock } from '../../src/components/BehavioralLibraryDock';
import { BehavioralSimulationRunnerBar } from '../../src/components/BehavioralSimulationRunnerBar';
import { BehaviorFlowEditorModal } from '../../src/components/BehaviorFlowEditorModal';
import { ComponentBehavioralBindingsPanel } from '../../src/components/ComponentBehavioralBindingsPanel';
import { ComponentBlueprintModal } from '../../src/components/ComponentBlueprintModal';
import { SignalEditorModal } from '../../src/components/SignalEditorModal';
import { adaptBasResultToV2Result } from '../../src/features/playground/basToV2Adapter';
import { workspaceStore } from '../../src/state/workspaceStore';
import type {
  ActorDefinitionItem,
  BehavioralExecuteResponse,
  ComponentNode,
  ComponentTypeDef,
  ExperimentCAiSwarmResponse,
  InfraModel,
  SignalDefinitionItem,
} from '../../src/types/infratwin';

const mockUpdateActor = vi.fn();
const mockUpdateSignal = vi.fn();
const mockPreviewSignal = vi.fn();
const mockListSignals = vi.fn();
const mockListActors = vi.fn();
const mockListBehaviorFlows = vi.fn();
const mockGetComponentBehavioralBindings = vi.fn();
const mockRunExperimentC = vi.fn();
const mockRunAttackSimulation = vi.fn();
const mockCloneSignal = vi.fn();
const mockPreviewBehaviorFlow = vi.fn();
const mockCreateBehaviorFlow = vi.fn();
const mockUpdateBehaviorFlow = vi.fn();
const mockGetBehavioralCatalog = vi.fn();
const mockListTypeMisconfigs = vi.fn();
const mockGetTechnologyCatalog = vi.fn();

vi.mock('../../src/api/client', () => ({
  api: {
    updateActor: (...args: unknown[]) => mockUpdateActor(...args),
    updateSignal: (...args: unknown[]) => mockUpdateSignal(...args),
    previewSignal: (...args: unknown[]) => mockPreviewSignal(...args),
    cloneSignal: (...args: unknown[]) => mockCloneSignal(...args),
    listSignals: (...args: unknown[]) => mockListSignals(...args),
    listActors: (...args: unknown[]) => mockListActors(...args),
    listBehaviorFlows: (...args: unknown[]) => mockListBehaviorFlows(...args),
    createBehaviorFlow: (...args: unknown[]) => mockCreateBehaviorFlow(...args),
    updateBehaviorFlow: (...args: unknown[]) => mockUpdateBehaviorFlow(...args),
    previewBehaviorFlow: (...args: unknown[]) => mockPreviewBehaviorFlow(...args),
    getBehavioralCatalog: (...args: unknown[]) => mockGetBehavioralCatalog(...args),
    listTypeMisconfigs: (...args: unknown[]) => mockListTypeMisconfigs(...args),
    getTechnologyCatalog: (...args: unknown[]) => mockGetTechnologyCatalog(...args),
    getComponentBehavioralBindings: (...args: unknown[]) => mockGetComponentBehavioralBindings(...args),
    runExperimentCAiSwarm: (...args: unknown[]) => mockRunExperimentC(...args),
    runAttackSimulation: (...args: unknown[]) => mockRunAttackSimulation(...args),
  },
}));

vi.mock('../../src/components/SimulationGraphPreview', () => ({
  SimulationGraphPreview: () => <div data-testid="mock-sim-graph" />,
}));

const COMPONENTS: ComponentNode[] = [
  {
    id: 'llm_gw',
    component_uid: 'uid-llm-gw',
    name: 'LLM Gateway',
    type_key: 'nginx',
    type_version: 1,
    properties: { exposed_public: true },
    layout: { x: 40, y: 60 },
  },
  {
    id: 'vec_db',
    component_uid: 'uid-vec-db',
    name: 'Vector Memory DB',
    type_key: 'postgresql',
    type_version: 1,
    properties: { exposed_public: false },
    layout: { x: 260, y: 60 },
  },
];

const TYPES: ComponentTypeDef[] = [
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

const MODEL: InfraModel = {
  schema_version: '0.1',
  components: COMPONENTS,
  relationships: [
    { id: 'rel-1', source: 'llm_gw', target: 'vec_db', type_key: 'READS_WRITES', properties: {} },
  ],
};

const CUSTOM_SIGNAL: SignalDefinitionItem = {
  id: 'sig-custom-1',
  project_id: 'proj-1',
  key: 'custom_spike_expr',
  name: 'Custom Spike EN',
  name_pl: 'Własny Impuls PL',
  description: 'Custom expression signal',
  kind: 'expression',
  sharing_mode: 'shared_signal',
  unit: 'ratio',
  scope: 'project',
  owner_user_id: 'u1',
  spec: { expression: '1.0 + 0.5 * sin(t * 0.2)' },
  validation_status: 'valid',
  version: 1,
  is_builtin: false,
  created_at: '2027-01-01T00:00:00Z',
  updated_at: '2027-01-01T00:00:00Z',
};

const BUILTIN_SIGNAL: SignalDefinitionItem = {
  ...CUSTOM_SIGNAL,
  id: 'builtin_gaussian_jitter',
  project_id: null,
  key: 'builtin_gaussian_jitter',
  name: 'Gaussian Jitter',
  name_pl: 'Szum Gaussa',
  kind: 'noise',
  scope: 'builtin',
  is_builtin: true,
  spec: { kind: 'gaussian', amplitude: 0.25, frequency: 0.2, minimum: -0.5, maximum: 0.5, seed: 42 },
};

describe('ADR-016 Technical Review #1 Hardening Suite', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    workspaceStore.setLocale('pl');
    mockListSignals.mockResolvedValue([BUILTIN_SIGNAL, CUSTOM_SIGNAL]);
    mockListActors.mockResolvedValue([]);
    mockListBehaviorFlows.mockResolvedValue([]);
    mockPreviewSignal.mockResolvedValue({
      signal_id: 'sig-custom-1',
      key: 'custom_spike_expr',
      name: 'Custom Spike EN',
      kind: 'expression',
      unit: 'ratio',
      sharing_mode: 'shared_signal',
      times: [0, 1, 2],
      values: [1.0, 1.2, 1.4],
      stats: { min: 1.0, max: 1.4, mean: 1.2, std: 0.16, p10: 1.0, p90: 1.4 },
    });
  });

  afterEach(() => {
    cleanup();
  });

  it('ActorArchetypeEditorModal preserves hidden/extended spec fields and does not overwrite EN name in PL locale', async () => {
    const aiActor: ActorDefinitionItem = {
      id: 'actor-ai-1',
      project_id: 'proj-1',
      key: 'swarm_worker',
      name: 'English Worker Name',
      name_pl: 'Polska Nazwa Workera',
      description: 'Worker',
      archetype: 'ai_agent',
      role_tag: 'worker',
      default_instance_count: 4,
      scope: 'project',
      owner_user_id: 'u1',
      capabilities: {},
      archetype_spec: {
        agent_role: 'worker',
        tool_target_uids: ['uid-llm-gw'],
        custom_extension_flag: 'keep_me',
      },
      preferences: {},
      validation_status: 'valid',
      version: 1,
      is_builtin: false,
      created_at: '2027-01-01T00:00:00Z',
      updated_at: '2027-01-01T00:00:00Z',
    };
    mockUpdateActor.mockResolvedValue({ ...aiActor, version: 2 });

    render(
      <ActorArchetypeEditorModal
        projectId="proj-1"
        actor={aiActor}
        signals={[CUSTOM_SIGNAL]}
        flows={[]}
        components={COMPONENTS}
        onClose={vi.fn()}
        onSaved={vi.fn()}
        onCloneAndEdit={vi.fn()}
      />
    );

    // Toggle Vector Memory DB into tool_target_uids and edit PL name
    fireEvent.click(screen.getByTestId('actor-editor-tool-target-vec_db'));
    fireEvent.change(screen.getByTestId('actor-editor-name'), { target: { value: 'Nowa Nazwa PL' } });
    fireEvent.click(screen.getByTestId('actor-editor-save-btn'));

    await waitFor(() => expect(mockUpdateActor).toHaveBeenCalledTimes(1));
    const [, , payload] = mockUpdateActor.mock.calls[0] as [
      string,
      string,
      { name?: string; name_pl?: string; archetype_spec: Record<string, unknown> },
    ];
    expect(payload.name_pl).toBe('Nowa Nazwa PL');
    expect(payload.name).toBeUndefined(); // Must NOT overwrite EN name while editing in PL!
    expect(payload.archetype_spec.tool_target_uids).toEqual(['uid-llm-gw', 'uid-vec-db']);
    expect(payload.archetype_spec.custom_extension_flag).toBe('keep_me');
  });

  it('ActorArchetypeEditorModal preserves Bot extra fallback_target_uids and toggles respect_retry_after', async () => {
    const botActor: ActorDefinitionItem = {
      id: 'actor-bot-1',
      project_id: 'proj-1',
      key: 'resilient_bot',
      name: 'Resilient Bot',
      name_pl: 'Bot Odporny',
      description: 'Bot',
      archetype: 'bot',
      role_tag: 'api_client',
      default_instance_count: 10,
      scope: 'project',
      owner_user_id: 'u1',
      capabilities: {},
      archetype_spec: {
        trigger_kind: 'continuous_rate',
        rate_rps: 20,
        fallback_target_uids: ['uid-llm-gw', 'uid-vec-db'],
        respect_retry_after: true,
      },
      preferences: {},
      validation_status: 'valid',
      version: 1,
      is_builtin: false,
      created_at: '2027-01-01T00:00:00Z',
      updated_at: '2027-01-01T00:00:00Z',
    };
    mockUpdateActor.mockResolvedValue({ ...botActor, version: 2 });

    render(
      <ActorArchetypeEditorModal
        projectId="proj-1"
        actor={botActor}
        signals={[]}
        flows={[]}
        components={COMPONENTS}
        onClose={vi.fn()}
        onSaved={vi.fn()}
        onCloneAndEdit={vi.fn()}
      />
    );

    const cb = screen.getByTestId('actor-editor-respect-retry-after') as HTMLInputElement;
    expect(cb.checked).toBe(true);
    fireEvent.click(cb);
    fireEvent.click(screen.getByTestId('actor-editor-save-btn'));

    await waitFor(() => expect(mockUpdateActor).toHaveBeenCalledTimes(1));
    const [, , payload] = mockUpdateActor.mock.calls[0] as [string, string, { archetype_spec: Record<string, unknown> }];
    expect(payload.archetype_spec.respect_retry_after).toBe(false);
    expect(payload.archetype_spec.fallback_target_uids).toEqual(['uid-llm-gw', 'uid-vec-db']);
  });

  it('SignalEditorModal opens in read-only mode for builtin, edits custom signals, and bumps workspaceStore version to refresh Inspector', async () => {
    const onSaved = vi.fn();
    mockUpdateSignal.mockResolvedValue({ ...CUSTOM_SIGNAL, version: 2 });
    mockGetComponentBehavioralBindings.mockResolvedValue({
      project_id: 'proj-1',
      component_ref: 'vec_db',
      component_uid: 'uid-vec-db',
      read_only: true,
      mas_roles: [],
      bound_actors: [],
      bound_flows: [],
      bound_scenarios: [],
      total_bindings: 0,
    });

    // 1. Built-in signal shows read-only banner + Clone & Edit button
    const { unmount } = render(
      <SignalEditorModal
        projectId="proj-1"
        signal={BUILTIN_SIGNAL}
        onClose={vi.fn()}
        onSaved={onSaved}
        onCloneAndEdit={vi.fn()}
      />
    );
    expect(screen.getByTestId('signal-editor-readonly')).toBeTruthy();
    expect(screen.queryByTestId('signal-editor-save-btn')).toBeNull();
    unmount();

    // 2. Mount BehavioralLibraryDock + ComponentBehavioralBindingsPanel side-by-side
    render(
      <div>
        <BehavioralLibraryDock
          mode="signals"
          projectId="proj-1"
          components={COMPONENTS}
          experimentalSimEnabled={true}
          onOpenSimulation={vi.fn()}
        />
        <ComponentBehavioralBindingsPanel
          projectId="proj-1"
          componentId="vec_db"
          componentUid="uid-vec-db"
        />
      </div>
    );

    await waitFor(() => expect(mockGetComponentBehavioralBindings).toHaveBeenCalledTimes(1));

    // Open SignalEditorModal from dock edit button, edit expression, preview, and save
    const editBtn = await screen.findByTestId('behavioral-edit-custom_spike_expr');
    fireEvent.click(editBtn);

    const exprInput = await screen.findByTestId('signal-editor-expression');
    fireEvent.change(exprInput, { target: { value: '1.2 + 0.3 * sin(t)' } });
    fireEvent.click(screen.getByTestId('signal-editor-preview-btn'));
    expect(await screen.findByTestId('signal-editor-sparkline')).toBeTruthy();
    // Verify Test Preview sends live unsaved draft spec_override BEFORE clicking Save
    expect(mockPreviewSignal).toHaveBeenCalledWith(
      'proj-1',
      'sig-custom-1',
      expect.objectContaining({
        sharing_mode_override: 'shared_signal',
        spec_override: expect.objectContaining({ expression: '1.2 + 0.3 * sin(t)' }),
      })
    );

    fireEvent.click(screen.getByTestId('signal-editor-save-btn'));
    await waitFor(() => expect(mockUpdateSignal).toHaveBeenCalledTimes(1));
    // Saving bumped behavioralLibrariesVersion -> Inspector automatically re-fetched bindings!
    await waitFor(() => expect(mockGetComponentBehavioralBindings).toHaveBeenCalledTimes(2));
  });

  it('adaptBasResultToV2Result maps BAS pheromones + A2A emitters into PlaygroundV2Result and RunnerBar projects C1/C2 to 3D', async () => {
    const basRun: BehavioralExecuteResponse = {
      execution_id: 'exec-c2',
      mode: 'behavioral_actor',
      seed: 42,
      duration_sec: 10,
      dt_sec: 1,
      wall_time_ms: 14,
      model_digest: 'digest-1',
      manifest_digest: 'manifest-1',
      result_digest: 'res-1',
      base_snapshot_immutable: true,
      request_conservation_ok: true,
      summary: { total_emitted: 20, total_succeeded: 18, total_failed: 2, total_abandoned: 0 },
      actor_summaries: [],
      business_process_summaries: [],
      component_summaries: [
        {
          component_id: 'vec_db',
          component_uid: 'uid-vec-db',
          name: 'Vector Memory DB',
          data_presence: 'OBSERVED',
          total_requests: 20,
          total_errors: 2,
          error_rate_pct: 10,
          avg_latency_ms: 45,
          peak_rps: 5,
        },
      ],
      frames: [
        {
          tick: 0,
          time_sec: 0,
          total_emitted: 10,
          total_succeeded: 10,
          total_failed: 0,
          total_circuit_blocked: 0,
          total_abandoned: 0,
          actor_states: {},
          component_metrics: {
            vec_db: { rps: 10, latency_ms: 25, error_rate_pct: 0, requests: 10, errors: 0 },
          },
          pheromone_intensities: { vec_db: 0.1 },
          a2a_emitters: [{ source_id: 'llm_gw', target_id: 'vec_db', rate_rps: 6, latency_ms: 30, active: true }],
        },
        {
          tick: 1,
          time_sec: 1,
          total_emitted: 10,
          total_succeeded: 2,
          total_failed: 8,
          total_circuit_blocked: 0,
          total_abandoned: 0,
          actor_states: {},
          component_metrics: {
            vec_db: { rps: 10, latency_ms: 620, error_rate_pct: 80, requests: 10, errors: 8 },
          },
          pheromone_intensities: { vec_db: 0.72 },
          a2a_emitters: [{ source_id: 'llm_gw', target_id: 'vec_db', rate_rps: 6, latency_ms: 30, active: true }],
        },
      ],
      pheromone_overlay: { vec_db: 0.72 },
      manifest: {},
    };

    const adapted = adaptBasResultToV2Result(basRun, MODEL, 'Experiment C2');
    expect(adapted.frames).toHaveLength(2);
    // Per-tick component telemetry animates dynamically from healthy (tick 0) to unavailable spike (tick 1)!
    expect(adapted.frames[0].components.vec_db.metrics.latency_ms.value).toBe(25);
    expect(adapted.frames[0].components.vec_db.availability).toBe('operational');
    expect(adapted.frames[1].components.vec_db.metrics.latency_ms.value).toBe(620);
    expect(adapted.frames[1].components.vec_db.metrics.error_rate.value).toBe(80);
    expect(adapted.frames[1].components.vec_db.availability).toBe('unavailable');
    expect(adapted.frames[1].components.vec_db.metrics.pheromone_intensity.value).toBe(0.72);
    // Untouched llm_gw remains honest NOT_APPLICABLE (null)
    expect(adapted.frames[1].components.llm_gw.metrics.latency_ms.presence).toBe('not_applicable');
    expect(adapted.frames[1].components.llm_gw.metrics.latency_ms.value).toBeNull();
    expect(adapted.frames[1].emitters.some((e) => e.emitter_kind === 'a2a_message' && e.target_id === 'vec_db')).toBe(
      true
    );

    const expCResp: ExperimentCAiSwarmResponse = {
      experiment: 'experiment_c_ai_swarm_cascade',
      seed: 42,
      duration_sec: 10,
      model: MODEL,
      c1_naive: { ...basRun, execution_id: 'exec-c1' },
      c2_guarded: basRun,
      comparison: {
        call_amplification_c1: 4.5,
        call_amplification_c2: 1.8,
        llm_429_rate_pct_c1: 35,
        llm_429_rate_pct_c2: 5,
        polling_overhead_rps_c1: 12,
        polling_overhead_rps_c2: 0,
        lock_contention_pct_c1: 28,
        lock_contention_pct_c2: 2,
        tool_b_share_during_fault_pct_c1: 45,
        tool_b_share_during_fault_pct_c2: 88,
        final_poisoned_ratio_c1: 0.35,
        final_poisoned_ratio_c2: 0.0,
        post_incident_success_pct_c1: 40,
        post_incident_success_pct_c2: 92,
        all_invariants_ok: true,
        wall_time_total_ms: 32,
      },
    };
    mockRunExperimentC.mockResolvedValue(expCResp);
    const onProjectTo3d = vi.fn();

    render(
      <BehavioralSimulationRunnerBar
        projectId="proj-1"
        twinId="twin-1"
        model={MODEL}
        onProjectTo3d={onProjectTo3d}
      />
    );

    fireEvent.click(screen.getByTestId('bas-runner-toggle'));
    fireEvent.click(await screen.findByTestId('bas-runner-expc-btn'));
    await waitFor(() =>
      expect(onProjectTo3d).toHaveBeenCalledWith(expCResp.c2_guarded, 'Experiment C2: Stigmergic Guardrails', MODEL)
    );

    fireEvent.click(screen.getByTestId('bas-expc-view-c1-3d'));
    expect(onProjectTo3d).toHaveBeenCalledWith(expCResp.c1_naive, 'Experiment C1: Naive AI Swarm', MODEL);
  });

  it('AttackSimulatorTab lets users pick explicit memory_target_component_ids when memory poisoning is enabled', async () => {
    mockRunAttackSimulation.mockResolvedValue({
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
        entry_ids: ['llm_gw'],
        breached_entry_ids: ['llm_gw'],
        blocked_entry_ids: [],
        compromised_ids: ['llm_gw'],
        defended_ids: [],
        data_breach_ids: [],
        disrupted_ids: [],
        attack_edge_ids: [],
        blocked_edge_ids: [],
      },
    });

    render(
      <AttackSimulatorTab
        model={MODEL}
        types={TYPES}
        hasTwin={true}
        modelMatch={null}
        onFocusComponent={vi.fn()}
        projectId="proj-1"
      />
    );

    const mpCheckbox = screen.getByTestId('attack-memory-poisoning-toggle');
    fireEvent.click(mpCheckbox);

    const targetChip = await screen.findByTestId('attack-memory-target-vec_db');
    fireEvent.click(targetChip);

    const runBtn = screen.getByRole('button', { name: /Uruchom symulację ataku|Run Attack Simulation/i });
    fireEvent.click(runBtn);

    await waitFor(() => expect(mockRunAttackSimulation).toHaveBeenCalledTimes(1));
    const reqArg = mockRunAttackSimulation.mock.calls[0][0] as {
      include_memory_poisoning?: boolean;
      memory_target_component_ids?: string[];
    };
    expect(reqArg.include_memory_poisoning).toBe(true);
    expect(reqArg.memory_target_component_ids).toEqual(['vec_db']);
  });

  it('UnrealFlowGraphEditor in BehaviorFlowEditorModal adds loop & math blocks and evaluates live preview', async () => {
    mockPreviewBehaviorFlow.mockResolvedValue({
      steps_executed: 7,
      total_latency_ms: 360,
      called_components: { 'uid-llm-gw': 3 },
      variables: { counter: 3 },
      node_outputs: { math_op_2: { result: 3 } },
      visited_node_ids: ['start_1'],
      sla_breached: false,
      compensated: false,
      terminated_by_step_cap: false,
    });

    const flow = {
      id: 'flow-unreal-1',
      project_id: 'proj-1',
      key: 'bot_loop_test',
      name: 'Bot Loop Test',
      name_pl: 'Test pętli bota',
      description: 'Test',
      flow_kind: 'bot_workflow' as const,
      scope: 'project' as const,
      owner_user_id: 'u1',
      graph: {
        schema_version: 'block_flow_v1',
        nodes: [{ id: 'start_1', block_type: 'trigger', label: 'Trigger', x: 40, y: 60 }],
        edges: [],
      },
      validation_status: 'valid' as const,
      compiled_digest: 'digest-1',
      version: 1,
      is_builtin: false,
      created_at: '2027-01-01T00:00:00Z',
      updated_at: '2027-01-01T00:00:00Z',
    };

    render(
      <BehaviorFlowEditorModal
        projectId="proj-1"
        flow={flow}
        blockCatalog={[]}
        components={COMPONENTS}
        signals={[CUSTOM_SIGNAL]}
        onClose={vi.fn()}
        onSaved={vi.fn()}
        onCloneAndEdit={vi.fn()}
      />
    );

    expect(screen.getByTestId('unreal-flow-graph-editor')).toBeVisible();
    fireEvent.click(screen.getByTestId('flow-palette-for_loop'));
    fireEvent.click(screen.getByTestId('flow-palette-math_op'));
    fireEvent.click(screen.getByTestId('uflow-preview-btn'));

    await waitFor(() => expect(mockPreviewBehaviorFlow).toHaveBeenCalledTimes(1));
    const summary = await screen.findByTestId('uflow-preview-summary');
    expect(summary.textContent).toContain('360 ms');
    expect(summary.textContent).toContain('uid-llm-gw ×3');
  });

  it('ComponentBlueprintModal opens Business Process Unreal Flow tab for Business components and persists to Behavior Flows without mutating Twin', async () => {
    mockListTypeMisconfigs.mockResolvedValue([]);
    mockGetTechnologyCatalog.mockResolvedValue({ families: [], items: [] });
    mockListBehaviorFlows.mockResolvedValue([
      {
        id: 'builtin_bp_checkout',
        project_id: null,
        key: 'builtin_bp_checkout',
        name: 'Checkout Saga Template',
        name_pl: 'Szablon Checkout Saga',
        description: 'Built-in template',
        flow_kind: 'business_process',
        scope: 'builtin',
        owner_user_id: null,
        graph: {
          schema_version: 'block_flow_v1',
          sla_target_ms: 1900,
          nodes: [
            { id: 't_start', block_type: 'business_trigger', label: 'Start', x: 40, y: 80 },
            { id: 't_call', block_type: 'component_call', label: 'Call Pay', component_uid: 'uid-vec-db', x: 300, y: 80 },
          ],
          edges: [{ id: 'te1', source: 't_start', target: 't_call', source_port: 'exec_out', target_port: 'exec_in', edge_kind: 'exec' }],
        },
        validation_status: 'valid',
        compiled_digest: 'd-tpl',
        version: 1,
        is_builtin: true,
        created_at: '2027-01-01T00:00:00Z',
        updated_at: '2027-01-01T00:00:00Z',
      },
    ]);
    mockListSignals.mockResolvedValue([CUSTOM_SIGNAL]);
    mockGetBehavioralCatalog.mockResolvedValue({ module: 'behavioral_actor', archetypes: [], flow_blocks: [] });
    mockCreateBehaviorFlow.mockResolvedValue({
      id: 'flow-bp-ecom',
      project_id: 'proj-1',
      key: 'bp_comp_bp_ecom',
      name: 'E-Commerce Sales',
      name_pl: 'E-Commerce Sales',
      description: 'Business Process flow',
      flow_kind: 'business_process',
      scope: 'project',
      owner_user_id: 'u1',
      graph: { schema_version: 'block_flow_v1', owner_component_uid: 'uid-bp-ecom', nodes: [], edges: [] },
      validation_status: 'valid',
      compiled_digest: 'd-saved',
      version: 1,
      is_builtin: false,
      created_at: '2027-01-01T00:00:00Z',
      updated_at: '2027-01-01T00:00:00Z',
    });

    const bizNode: ComponentNode = {
      id: 'bp_ecom',
      component_uid: 'uid-bp-ecom',
      name: 'E-Commerce Sales',
      type_key: 'bp_ecommerce_sales',
      type_version: 1,
      properties: {},
      layout: { x: 40, y: 200 },
    };
    const bizType: ComponentTypeDef = {
      key: 'bp_ecommerce_sales',
      version: 1,
      label: 'E-Commerce Sales',
      category: 'Business',
      resource_role: 'logical',
      schema: { type: 'object', properties: {} },
    };
    const bizModel: InfraModel = {
      schema_version: '0.1',
      components: [bizNode, ...COMPONENTS],
      relationships: [
        { id: 'rel-1', source: 'bp_ecom', target: 'llm_gw', type_key: 'depends_on', properties: {} },
      ],
    };

    const onSaveTwin = vi.fn();
    const versionBefore = workspaceStore.getState().view.behavioralLibrariesVersion;

    // Even if initialTab="stack" is passed, Business component opens strictly in clean Business Process Flow mode (Variant A)
    render(
      <ComponentBlueprintModal
        open={true}
        projectId="proj-1"
        initialTab="stack"
        node={bizNode}
        nodeType={bizType}
        allTypes={[bizType, ...TYPES]}
        model={bizModel}
        vulnMatch={null}
        onClose={vi.fn()}
        onApplyInventory={vi.fn()}
        onSave={onSaveTwin}
      />
    );

    expect(screen.getByTestId('bp-tab-business-flow')).toBeVisible();
    // Technical IT tabs & stack compiler button MUST NOT appear for Business components
    expect(screen.queryByText(/Stos technologiczny/i)).toBeNull();
    expect(screen.queryByText(/Obiekty logiczne/i)).toBeNull();
    expect(screen.queryByText(/Błędy konfig\./i)).toBeNull();
    expect(screen.queryByText(/Synchronizacja/i)).toBeNull();
    expect(screen.queryByText(/Sprawdź:/i)).toBeNull();

    expect(await screen.findByTestId('bp-business-flow-new-banner')).toBeVisible();
    // Template selector allows loading a built-in template from Behavior Flows
    const tplSelect = await screen.findByTestId('bp-business-flow-template-select');
    fireEvent.change(tplSelect, { target: { value: 'builtin_bp_checkout' } });
    // Template calls uid-vec-db which is not linked on diagram -> subtle consistency hint shown
    expect(await screen.findByTestId('bp-business-flow-unlinked-hint')).toBeVisible();

    // Rebuild from diagram links -> restores connected LLM Gateway call
    fireEvent.click(screen.getByTestId('bp-business-flow-scaffold-btn'));
    fireEvent.click(screen.getByTestId('flow-palette-for_loop'));
    fireEvent.click(screen.getByTestId('bp-save-business-flow-btn'));

    await waitFor(() => expect(mockCreateBehaviorFlow).toHaveBeenCalledTimes(1));
    const [, payload] = mockCreateBehaviorFlow.mock.calls[0] as [
      string,
      { flow_kind: string; graph: { owner_component_uid: string; target_component_uids: string[] } },
    ];
    expect(payload.flow_kind).toBe('business_process');
    expect(payload.graph.owner_component_uid).toBe('uid-bp-ecom');
    expect(payload.graph.target_component_uids).toContain('uid-llm-gw');
    expect(onSaveTwin).not.toHaveBeenCalled();
    expect(workspaceStore.getState().view.behavioralLibrariesVersion).toBeGreaterThan(versionBefore);
    // Variant A hygiene: opening a Business component must NOT fire IT tech-catalog or misconfig API calls
    expect(mockListTypeMisconfigs).not.toHaveBeenCalled();
    expect(mockGetTechnologyCatalog).not.toHaveBeenCalled();
  });

  it('UnrealFlowGraphEditor mounts real ReactFlow when ResizeObserver exists and keeps nodes visible across edits', async () => {
    const origRO = globalThis.ResizeObserver;
    class StubResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
    (globalThis as unknown as { ResizeObserver: typeof StubResizeObserver }).ResizeObserver = StubResizeObserver;
    try {
      const flow = {
        id: 'flow-rf-1',
        project_id: 'proj-1',
        key: 'cloned_bot_flow',
        name: 'Cloned Bot Flow',
        name_pl: 'Sklonowany przepływ bota',
        description: 'Cloned',
        flow_kind: 'bot_workflow' as const,
        scope: 'project' as const,
        owner_user_id: 'u1',
        graph: {
          schema_version: 'block_flow_v1',
          nodes: [
            { id: 'trigger', block_type: 'trigger', label: 'Trigger', x: 0, y: 80 },
            { id: 'http_call', block_type: 'http_call', label: 'HTTP Call', x: 240, y: 80 },
          ],
          edges: [{ id: 'e1', source: 'trigger', target: 'http_call', condition: 'always' }],
        },
        validation_status: 'valid' as const,
        compiled_digest: 'd-rf',
        version: 1,
        is_builtin: false,
        created_at: '2027-01-02T00:00:00Z',
        updated_at: '2027-01-02T00:00:00Z',
      };

      render(
        <BehaviorFlowEditorModal
          projectId="proj-1"
          flow={flow}
          blockCatalog={[]}
          components={COMPONENTS}
          signals={[CUSTOM_SIGNAL]}
          onClose={vi.fn()}
          onSaved={vi.fn()}
          onCloneAndEdit={vi.fn()}
        />
      );

      expect(screen.getByTestId('flow-block-trigger')).toBeInTheDocument();
      expect(screen.getByTestId('flow-block-http_call')).toBeInTheDocument();
      // Adding a new block and running Auto-Layout keeps existing nodes mounted cleanly
      fireEvent.click(screen.getByTestId('flow-palette-for_loop'));
      fireEvent.click(screen.getByTestId('uflow-auto-layout-btn'));
      expect(screen.getByTestId('flow-block-trigger')).toBeInTheDocument();
      expect(screen.getByTestId('flow-block-http_call')).toBeInTheDocument();
      expect(screen.getByTestId('flow-block-for_loop_3')).toBeInTheDocument();
    } finally {
      (globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver = origRO;
    }
  });

  it('BehavioralLibraryDock in flows mode eagerly loads global signals so signal_sample dropdown is populated immediately', async () => {
    const customFlow = {
      id: 'flow-sig-1',
      project_id: 'proj-1',
      key: 'biz_with_signal',
      name: 'Flow With Signal',
      name_pl: 'Przepływ z sygnałem',
      description: 'Test',
      flow_kind: 'business_process' as const,
      scope: 'project' as const,
      owner_user_id: 'u1',
      graph: {
        schema_version: 'block_flow_v1',
        nodes: [{ id: 's1', block_type: 'business_trigger', label: 'Start', x: 40, y: 60 }],
        edges: [],
      },
      validation_status: 'valid' as const,
      compiled_digest: 'd-sig',
      version: 1,
      is_builtin: false,
      created_at: '2027-01-02T00:00:00Z',
      updated_at: '2027-01-02T00:00:00Z',
    };
    mockListBehaviorFlows.mockResolvedValue([customFlow]);
    mockListSignals.mockResolvedValue([CUSTOM_SIGNAL]);
    mockGetBehavioralCatalog.mockResolvedValue({ module: 'behavioral_actor', archetypes: [], flow_blocks: [] });

    render(
      <BehavioralLibraryDock
        mode="flows"
        projectId="proj-1"
        components={COMPONENTS}
        experimentalSimEnabled={true}
        onOpenSimulation={vi.fn()}
      />
    );

    const editBtn = await screen.findByTestId('behavioral-edit-biz_with_signal');
    expect(mockListSignals).toHaveBeenCalledWith('proj-1');
    fireEvent.click(editBtn);

    fireEvent.click(screen.getByTestId('flow-palette-signal_sample'));
    expect(screen.getByText(/Własny Impuls PL|Custom Spike EN/i)).toBeTruthy();
  });

  it('BehavioralLibraryDock clears stale signals from previous project when switching projectId', async () => {
    const flowProj1 = {
      id: 'flow-p1',
      project_id: 'proj-1',
      key: 'biz_p1',
      name: 'Flow P1',
      name_pl: 'Przepływ P1',
      description: 'Test',
      flow_kind: 'business_process' as const,
      scope: 'project' as const,
      owner_user_id: 'u1',
      graph: {
        schema_version: 'block_flow_v1',
        nodes: [{ id: 's1', block_type: 'business_trigger', label: 'Start', x: 40, y: 60 }],
        edges: [],
      },
      validation_status: 'valid' as const,
      compiled_digest: 'd-p1',
      version: 1,
      is_builtin: false,
      created_at: '2027-01-02T00:00:00Z',
      updated_at: '2027-01-02T00:00:00Z',
    };
    const flowProj2 = { ...flowProj1, id: 'flow-p2', project_id: 'proj-2', key: 'biz_p2', name: 'Flow P2', name_pl: 'Przepływ P2' };
    mockListBehaviorFlows.mockImplementation((pid: string) =>
      Promise.resolve(pid === 'proj-1' ? [flowProj1] : [flowProj2])
    );
    mockListSignals.mockImplementation((pid: string) =>
      pid === 'proj-1' ? Promise.resolve([CUSTOM_SIGNAL]) : Promise.resolve([])
    );
    mockGetBehavioralCatalog.mockResolvedValue({ module: 'behavioral_actor', archetypes: [], flow_blocks: [] });

    const { rerender } = render(
      <BehavioralLibraryDock
        mode="flows"
        projectId="proj-1"
        components={COMPONENTS}
        experimentalSimEnabled={true}
        onOpenSimulation={vi.fn()}
      />
    );
    await screen.findByTestId('behavioral-edit-biz_p1');

    rerender(
      <BehavioralLibraryDock
        mode="flows"
        projectId="proj-2"
        components={COMPONENTS}
        experimentalSimEnabled={true}
        onOpenSimulation={vi.fn()}
      />
    );
    const editP2 = await screen.findByTestId('behavioral-edit-biz_p2');
    fireEvent.click(editP2);
    fireEvent.click(screen.getByTestId('flow-palette-signal_sample'));
    expect(screen.queryByText(/Własny Impuls PL|Custom Spike EN/i)).toBeNull();
  });

  it('UnrealFlowGraphEditor in PL locale lets user clear block label completely without snapping back to EN label', () => {
    workspaceStore.setLocale('pl');
    const flow = {
      id: 'flow-pl-clear',
      project_id: 'proj-1',
      key: 'biz_pl_clear',
      name: 'PL Label Test',
      name_pl: 'Test etykiety PL',
      description: 'Test',
      flow_kind: 'business_process' as const,
      scope: 'project' as const,
      owner_user_id: 'u1',
      graph: {
        schema_version: 'block_flow_v1',
        nodes: [
          {
            id: 'step_1',
            block_type: 'business_step',
            label: 'Authorize Payment',
            label_pl: 'Autoryzacja płatności',
            x: 40,
            y: 60,
          },
        ],
        edges: [],
      },
      validation_status: 'valid' as const,
      compiled_digest: 'd-pl',
      version: 1,
      is_builtin: false,
      created_at: '2027-01-02T00:00:00Z',
      updated_at: '2027-01-02T00:00:00Z',
    };

    render(
      <BehaviorFlowEditorModal
        projectId="proj-1"
        flow={flow}
        blockCatalog={[]}
        components={COMPONENTS}
        signals={[]}
        onClose={vi.fn()}
        onSaved={vi.fn()}
        onCloneAndEdit={vi.fn()}
      />
    );

    const labelInput = screen.getByTestId('flow-inspector-label') as HTMLInputElement;
    expect(labelInput.value).toBe('Autoryzacja płatności');

    fireEvent.change(labelInput, { target: { value: '' } });
    expect(labelInput.value).toBe('');

    fireEvent.change(labelInput, { target: { value: 'Weryfikacja płatności' } });
    expect(labelInput.value).toBe('Weryfikacja płatności');
  });
});
