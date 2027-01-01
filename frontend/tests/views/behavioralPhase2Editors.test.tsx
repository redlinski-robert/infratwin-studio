import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ActorArchetypeEditorModal } from '../../src/components/ActorArchetypeEditorModal';
import { BehaviorFlowEditorModal } from '../../src/components/BehaviorFlowEditorModal';
import { BehavioralLibraryDock } from '../../src/components/BehavioralLibraryDock';
import { BehavioralSimulationRunnerBar } from '../../src/components/BehavioralSimulationRunnerBar';
import { workspaceStore } from '../../src/state/workspaceStore';
import type {
  ActorDefinitionItem,
  BehaviorFlowItem,
  ComponentNode,
  InfraModel,
  SignalDefinitionItem,
} from '../../src/types/infratwin';

const mockUpdateActor = vi.fn();
const mockUpdateBehaviorFlow = vi.fn();
const mockListSignals = vi.fn();
const mockListActors = vi.fn();
const mockListBehaviorFlows = vi.fn();
const mockGetBehavioralCatalog = vi.fn();
const mockPreviewSignal = vi.fn();
const mockExecuteBehavioralSimulation = vi.fn();

vi.mock('../../src/api/client', () => ({
  api: {
    updateActor: (...args: unknown[]) => mockUpdateActor(...args),
    updateBehaviorFlow: (...args: unknown[]) => mockUpdateBehaviorFlow(...args),
    listSignals: (...args: unknown[]) => mockListSignals(...args),
    listActors: (...args: unknown[]) => mockListActors(...args),
    listBehaviorFlows: (...args: unknown[]) => mockListBehaviorFlows(...args),
    getBehavioralCatalog: (...args: unknown[]) => mockGetBehavioralCatalog(...args),
    previewSignal: (...args: unknown[]) => mockPreviewSignal(...args),
    executeBehavioralSimulation: (...args: unknown[]) => mockExecuteBehavioralSimulation(...args),
  },
}));

const COMPONENTS: ComponentNode[] = [
  {
    id: 'comp-api',
    component_uid: 'uid-api',
    name: 'Checkout API',
    type_key: 'nginx',
    type_version: 1,
    properties: {},
    layout: { x: 0, y: 0 },
  },
  {
    id: 'comp-db',
    component_uid: 'uid-db',
    name: 'Orders DB',
    type_key: 'postgresql',
    type_version: 1,
    properties: {},
    layout: { x: 200, y: 0 },
  },
];

const MODEL: InfraModel = {
  schema_version: '0.1',
  components: COMPONENTS,
  relationships: [],
};

const SIGNALS: SignalDefinitionItem[] = [
  {
    id: 'builtin_diurnal_web_curve',
    project_id: null,
    key: 'builtin_diurnal_web_curve',
    name: 'Diurnal Web Curve',
    name_pl: 'Krzywa dobowa',
    description: 'Diurnal traffic',
    kind: 'curve',
    sharing_mode: 'shared_signal',
    unit: 'ratio',
    scope: 'builtin',
    owner_user_id: 'system',
    spec: {},
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
  {
    id: 'builtin_gaussian_jitter',
    project_id: null,
    key: 'builtin_gaussian_jitter',
    name: 'Gaussian Jitter',
    name_pl: 'Szum Gaussa',
    description: 'Latency jitter',
    kind: 'noise',
    sharing_mode: 'independent_stream',
    unit: 'ms',
    scope: 'builtin',
    owner_user_id: 'system',
    spec: {},
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
];

const FLOWS: BehaviorFlowItem[] = [
  {
    id: 'flow-bot-1',
    project_id: 'proj-1',
    key: 'bot_backoff_cb',
    name: 'Bot Backoff + CB',
    name_pl: 'Bot Backoff + CB',
    description: 'Bot flow',
    flow_kind: 'bot_workflow',
    scope: 'project',
    owner_user_id: 'u1',
    graph: {
      schema_version: 'block_flow_v1',
      nodes: [
        { id: 'trigger', block_type: 'trigger', label: 'Trigger' },
        { id: 'cb', block_type: 'circuit_breaker_gate', label: 'Circuit Breaker' },
      ],
      edges: [{ id: 'e1', source: 'trigger', target: 'cb', condition: 'always' }],
    },
    compiled_digest: 'a'.repeat(64),
    validation_status: 'valid',
    version: 1,
    is_builtin: false,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
  {
    id: 'flow-biz-1',
    project_id: 'proj-1',
    key: 'checkout_proc',
    name: 'Checkout Process',
    name_pl: 'Proces Checkout',
    description: 'Business process',
    flow_kind: 'business_process',
    scope: 'project',
    owner_user_id: 'u1',
    graph: {
      schema_version: 'block_flow_v1',
      sla_target_ms: 2500,
      nodes: [
        { id: 'start', block_type: 'business_trigger', label: 'Start Cart' },
        { id: 'pay', block_type: 'component_call', label: 'Authorize Payment', component_uid: 'uid-api' },
      ],
      edges: [{ id: 'e1', source: 'start', target: 'pay', condition: 'always' }],
    },
    compiled_digest: 'b'.repeat(64),
    validation_status: 'valid',
    version: 1,
    is_builtin: false,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
];

function makeActor(archetype: 'human' | 'bot' | 'ai_agent', isBuiltin = false): ActorDefinitionItem {
  return {
    id: `actor-${archetype}`,
    project_id: isBuiltin ? null : 'proj-1',
    key: `test_${archetype}`,
    name: `Test ${archetype}`,
    name_pl: `Test ${archetype}`,
    description: `Actor of type ${archetype}`,
    archetype,
    role_tag: archetype === 'bot' ? 'api_client' : archetype === 'ai_agent' ? 'coordinator' : 'end_user',
    default_instance_count: 25,
    scope: isBuiltin ? 'builtin' : 'project',
    owner_user_id: isBuiltin ? 'system' : 'u1',
    capabilities: { max_requests_per_sec_cap: 1000, can_switch_target: true, can_use_backoff: true },
    archetype_spec:
      archetype === 'bot'
        ? {
            trigger_kind: 'continuous_rate',
            rate_rps: 30,
            workflow_flow_key: 'bot_backoff_cb',
            circuit_breaker_enabled: true,
            circuit_breaker_failure_threshold_pct: 45,
          }
        : archetype === 'ai_agent'
          ? { agent_role: 'coordinator', blackboard_id: 'bb-1', shared_memory_id: 'mem-1' }
          : { base_request_rate_rps: 50, demand_signal_key: 'builtin_diurnal_web_curve' },
    preferences: {},
    validation_status: 'valid',
    version: 1,
    is_builtin: isBuiltin,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  };
}

describe('ADR-016 Phase 2: 3-Archetype Editors, Behavior Flow Block Editor & BAS Runner', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    workspaceStore.setLocale('en');
    mockListSignals.mockResolvedValue(SIGNALS);
    mockListActors.mockResolvedValue([makeActor('human'), makeActor('bot'), makeActor('ai_agent')]);
    mockListBehaviorFlows.mockResolvedValue(FLOWS);
    mockGetBehavioralCatalog.mockResolvedValue({ module: 'behavioral_actor', archetypes: [], flow_blocks: [] });
    mockPreviewSignal.mockResolvedValue({
      signal_id: 'builtin_diurnal_web_curve',
      key: 'builtin_diurnal_web_curve',
      name: 'Diurnal Web Curve',
      kind: 'curve',
      unit: 'ratio',
      sharing_mode: 'shared_signal',
      times: [0, 1, 2],
      values: [0.4, 1.2, 0.8],
      stats: { min: 0.4, max: 1.2, mean: 0.8, std: 0.3, p10: 0.4, p90: 1.2 },
    });
  });

  afterEach(() => {
    cleanup();
  });

  it('Human editor renders SVG Radar + global SignalRef picker and saves updated dimensions', async () => {
    const actor = makeActor('human');
    mockUpdateActor.mockResolvedValue({ ...actor, version: 2 });
    const onSaved = vi.fn();

    render(
      <ActorArchetypeEditorModal
        projectId="proj-1"
        actor={actor}
        signals={SIGNALS}
        flows={FLOWS}
        components={COMPONENTS}
        onClose={vi.fn()}
        onSaved={onSaved}
        onCloneAndEdit={vi.fn()}
      />
    );

    expect(screen.getByTestId('actor-editor-human-radar')).toBeVisible();
    expect(screen.getByTestId('actor-editor-demand-signal')).toHaveValue('builtin_diurnal_web_curve');
    expect(screen.queryByTestId('actor-editor-bot-section')).not.toBeInTheDocument();

    fireEvent.change(screen.getByTestId('actor-dim-patience'), { target: { value: '0.85' } });
    fireEvent.click(screen.getByTestId('actor-editor-save-btn'));

    await waitFor(() => expect(mockUpdateActor).toHaveBeenCalledTimes(1));
    const [, , payload] = mockUpdateActor.mock.calls[0] as [string, string, { archetype_spec: { dimensions: Record<string, number> } }];
    expect(payload.archetype_spec.dimensions.patience).toBe(0.85);
    expect(onSaved).toHaveBeenCalledTimes(1);
  });

  it('Bot editor renders Block Flow + Circuit Breaker with ZERO Radar, ZERO frustration, and ZERO cohorts', async () => {
    const bot = makeActor('bot');
    mockUpdateActor.mockResolvedValue({ ...bot, version: 2 });
    const onOpenFlow = vi.fn();

    render(
      <ActorArchetypeEditorModal
        projectId="proj-1"
        actor={bot}
        signals={SIGNALS}
        flows={FLOWS}
        components={COMPONENTS}
        onClose={vi.fn()}
        onSaved={vi.fn()}
        onCloneAndEdit={vi.fn()}
        onOpenFlowEditor={onOpenFlow}
      />
    );

    expect(screen.getByTestId('actor-editor-bot-section')).toBeVisible();
    expect(screen.getByTestId('actor-editor-cb-panel')).toBeVisible();
    expect(screen.getByTestId('actor-editor-cb-enabled')).toBeChecked();
    expect(screen.queryByTestId('actor-editor-human-radar')).not.toBeInTheDocument();
    expect(screen.queryByTestId('actor-dim-patience')).not.toBeInTheDocument();
    expect(screen.queryByText(/cohort|granularity/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId('actor-editor-open-bot-flow'));
    expect(onOpenFlow).toHaveBeenCalledWith('bot_backoff_cb');

    fireEvent.change(screen.getByTestId('actor-editor-cb-threshold'), { target: { value: '35' } });
    fireEvent.click(screen.getByTestId('actor-editor-save-btn'));

    await waitFor(() => expect(mockUpdateActor).toHaveBeenCalledTimes(1));
    const [, , payload] = mockUpdateActor.mock.calls[0] as [string, string, { archetype_spec: Record<string, unknown> }];
    expect(payload.archetype_spec.circuit_breaker_failure_threshold_pct).toBe(35);
    expect(payload.archetype_spec.patience).toBeUndefined();
    expect(payload.archetype_spec.frustration_accumulation).toBeUndefined();
  });

  it('AI Agent editor renders cognitive budgets and all 5 MAS hook fields', () => {
    const ai = makeActor('ai_agent');
    render(
      <ActorArchetypeEditorModal
        projectId="proj-1"
        actor={ai}
        signals={SIGNALS}
        flows={FLOWS}
        components={COMPONENTS}
        onClose={vi.fn()}
        onSaved={vi.fn()}
        onCloneAndEdit={vi.fn()}
      />
    );

    expect(screen.getByTestId('actor-editor-ai-section')).toBeVisible();
    expect(screen.getByTestId('actor-editor-ai-role')).toHaveValue('coordinator');
    expect(screen.getByDisplayValue('bb-1')).toBeVisible();
    expect(screen.getByDisplayValue('mem-1')).toBeVisible();
    expect(screen.queryByTestId('actor-editor-human-radar')).not.toBeInTheDocument();
  });

  it('BehaviorFlowEditorModal edits a business_process flow, adds a component_call block, binds InfraModel component, and saves', async () => {
    const bizFlow = FLOWS[1];
    mockUpdateBehaviorFlow.mockResolvedValue({ ...bizFlow, version: 2 });
    const onSaved = vi.fn();

    render(
      <BehaviorFlowEditorModal
        projectId="proj-1"
        flow={bizFlow}
        blockCatalog={[]}
        components={COMPONENTS}
        onClose={vi.fn()}
        onSaved={onSaved}
        onCloneAndEdit={vi.fn()}
      />
    );

    expect(screen.getByTestId('behavior-flow-editor-business_process')).toBeVisible();
    fireEvent.click(screen.getByTestId('flow-palette-component_call'));
    fireEvent.change(screen.getByTestId('flow-inspector-component'), { target: { value: 'uid-db' } });
    fireEvent.change(screen.getByTestId('flow-editor-sla'), { target: { value: '1800' } });
    fireEvent.click(screen.getByTestId('flow-editor-save-btn'));

    await waitFor(() => expect(mockUpdateBehaviorFlow).toHaveBeenCalledTimes(1));
    const [, , payload] = mockUpdateBehaviorFlow.mock.calls[0] as [
      string,
      string,
      { graph: { nodes: unknown[]; sla_target_ms: number; target_component_uids: string[] } },
    ];
    expect(payload.graph.nodes.length).toBe(3);
    expect(payload.graph.sla_target_ms).toBe(1800);
    expect(payload.graph.target_component_uids).toContain('uid-db');
    expect(onSaved).toHaveBeenCalledTimes(1);
  });

  it('Signals dock renders inline SVG sparkline preview and BAS runner bar executes and displays CB + SLA results', async () => {
    mockExecuteBehavioralSimulation.mockResolvedValue({
      execution_id: 'exec-1',
      mode: 'behavioral_actor',
      model_digest: 'm',
      manifest_digest: 'mf',
      result_digest: 'rd',
      duration_sec: 60,
      dt_sec: 1,
      seed: 42,
      wall_time_ms: 14.5,
      request_conservation_ok: true,
      base_snapshot_immutable: true,
      manifest: {},
      summary: {},
      actor_summaries: [
        {
          actor_id: 'actor-bot',
          actor_key: 'test_bot',
          name: 'Test bot',
          archetype: 'bot',
          instance_count: 25,
          internal_execution_strategy: 'discrete_instances',
          total_emitted: 600,
          total_succeeded: 420,
          total_failed: 40,
          total_retried: 20,
          total_circuit_blocked: 140,
          total_fallback_routed: 0,
          total_dead_letter: 10,
          total_abandoned: 0,
          has_frustration: false,
          avg_frustration: null,
          max_frustration: null,
          circuit_breaker_enabled: true,
          circuit_breaker_trips: 2,
          circuit_breaker_recoveries: 1,
          final_circuit_state: 'closed',
          llm_calls: 0,
          tool_calls: 0,
          tokens_consumed: 0,
          budget_exhausted_tasks: 0,
          final_state_distribution: { completed: 420 },
        },
      ],
      business_process_summaries: [
        {
          flow_id: 'flow-biz-1',
          flow_key: 'checkout_proc',
          name: 'Checkout Process',
          sla_target_ms: 2500,
          executions: 600,
          completed: 580,
          compensated: 20,
          sla_met_count: 570,
          sla_met_pct: 95.0,
          avg_duration_ms: 410.0,
          bound_components: ['comp-api'],
        },
      ],
      component_summaries: [],
      frames: [],
    });

    render(
      <>
        <BehavioralLibraryDock
          mode="signals"
          projectId="proj-1"
          components={COMPONENTS}
          experimentalSimEnabled
          onOpenSimulation={vi.fn()}
        />
        <BehavioralSimulationRunnerBar projectId="proj-1" model={MODEL} />
      </>
    );

    await waitFor(() => {
      expect(screen.getByTestId('behavioral-preview-builtin_diurnal_web_curve')).toBeVisible();
    });
    fireEvent.click(screen.getByTestId('behavioral-preview-builtin_diurnal_web_curve'));
    await waitFor(() => {
      expect(screen.getByTestId('behavioral-signal-sparkline-builtin_diurnal_web_curve')).toBeVisible();
    });

    fireEvent.click(screen.getByTestId('bas-runner-toggle'));
    await waitFor(() => expect(screen.getByTestId('bas-runner-execute-btn')).toBeVisible());
    fireEvent.click(screen.getByTestId('bas-runner-execute-btn'));

    await waitFor(() => expect(screen.getByTestId('bas-runner-results')).toBeVisible());
    expect(screen.getByTestId('bas-runner-conservation')).toHaveTextContent('Request Conservation: OK');
    expect(screen.getByTestId('bas-result-actor-test_bot')).toHaveTextContent('Zero Frustration (Bot FSM)');
    expect(screen.getByTestId('bas-result-flow-checkout_proc')).toHaveTextContent('95%');
  });

  it('CSS tokenization guardrail: Phase 2 editor & runner TSX files contain zero hardcoded color literals', async () => {
    const fsModuleName = 'node:' + 'fs';
    const pathModuleName = 'node:' + 'path';
    const nodeFs = (await import(/* @vite-ignore */ fsModuleName)) as {
      readFileSync: (filePath: string, encoding: string) => string;
    };
    const nodePath = (await import(/* @vite-ignore */ pathModuleName)) as {
      resolve: (...segments: string[]) => string;
    };
    for (const rel of [
      'src/components/ActorArchetypeEditorModal.tsx',
      'src/components/BehaviorFlowEditorModal.tsx',
      'src/components/BehavioralSimulationRunnerBar.tsx',
    ]) {
      const code = nodeFs.readFileSync(nodePath.resolve(rel), 'utf8');
      expect(code.match(/#[0-9a-fA-F]{3,8}\b/g) ?? [], rel).toEqual([]);
      expect(code.match(/rgba?\([^)]+\)/g) ?? [], rel).toEqual([]);
      expect(code.match(/hsla?\([^)]+\)/g) ?? [], rel).toEqual([]);
    }
  });
});
