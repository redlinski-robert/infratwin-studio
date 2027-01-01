import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { BehavioralLibraryDock } from '../../src/components/BehavioralLibraryDock';
import { workspaceStore } from '../../src/state/workspaceStore';
import type {
  ActorDefinitionItem,
  BehaviorFlowItem,
  SignalDefinitionItem,
} from '../../src/types/infratwin';

const mockListSignals = vi.fn();
const mockCreateSignal = vi.fn();
const mockCloneSignal = vi.fn();
const mockDeleteSignal = vi.fn();

const mockListActors = vi.fn();
const mockCreateActor = vi.fn();
const mockCloneActor = vi.fn();
const mockDeleteActor = vi.fn();

const mockListFlows = vi.fn();
const mockCreateFlow = vi.fn();
const mockCloneFlow = vi.fn();
const mockDeleteFlow = vi.fn();

vi.mock('../../src/api/client', () => ({
  api: {
    listSignals: (...args: unknown[]) => mockListSignals(...args),
    createSignal: (...args: unknown[]) => mockCreateSignal(...args),
    cloneSignal: (...args: unknown[]) => mockCloneSignal(...args),
    deleteSignal: (...args: unknown[]) => mockDeleteSignal(...args),
    listActors: (...args: unknown[]) => mockListActors(...args),
    createActor: (...args: unknown[]) => mockCreateActor(...args),
    cloneActor: (...args: unknown[]) => mockCloneActor(...args),
    deleteActor: (...args: unknown[]) => mockDeleteActor(...args),
    listBehaviorFlows: (...args: unknown[]) => mockListFlows(...args),
    createBehaviorFlow: (...args: unknown[]) => mockCreateFlow(...args),
    cloneBehaviorFlow: (...args: unknown[]) => mockCloneFlow(...args),
    deleteBehaviorFlow: (...args: unknown[]) => mockDeleteFlow(...args),
    getBehavioralCatalog: () => Promise.resolve({ module: 'behavioral_actor', archetypes: [], flow_blocks: [] }),
    previewSignal: () => Promise.resolve({ signal_id: 's', key: 's', name: 's', kind: 'noise', unit: 'ms', sharing_mode: 'shared_signal', times: [0, 1], values: [0, 1], stats: { min: 0, max: 1, mean: 0.5, std: 0.5, p10: 0, p90: 1 } }),
  },
}));

const SAMPLE_SIGNALS: SignalDefinitionItem[] = [
  {
    id: 'builtin_gaussian_jitter',
    project_id: null,
    key: 'builtin_gaussian_jitter',
    name: 'Gaussian Latency Jitter',
    name_pl: 'Szum Gaussa (jitter opóźnień)',
    description: 'Zero-mean latency jitter.',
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
  {
    id: 'sig-custom-1',
    project_id: 'proj-1',
    key: 'custom_burst',
    name: 'Custom Burst',
    name_pl: 'Własny skok ruchu',
    description: 'Custom project expression.',
    kind: 'expression',
    sharing_mode: 'shared_signal',
    unit: 'ratio',
    scope: 'project',
    owner_user_id: 'u1',
    spec: {},
    validation_status: 'valid',
    version: 1,
    is_builtin: false,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
];

const SAMPLE_ACTORS: ActorDefinitionItem[] = [
  {
    id: 'builtin_standard_web_user',
    project_id: null,
    key: 'builtin_standard_web_user',
    name: 'Standard Web User',
    name_pl: 'Standardowy użytkownik WWW',
    description: 'Human web visitor.',
    archetype: 'human',
    role_tag: 'end_user',
    default_instance_count: 200,
    scope: 'builtin',
    owner_user_id: 'system',
    capabilities: {},
    archetype_spec: {},
    preferences: {},
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
  {
    id: 'builtin_retry_api_bot',
    project_id: null,
    key: 'builtin_retry_api_bot',
    name: 'API Integration Bot',
    name_pl: 'Bot API (Backoff + CB)',
    description: 'Deterministic block-flow bot.',
    archetype: 'bot',
    role_tag: 'api_client',
    default_instance_count: 25,
    scope: 'builtin',
    owner_user_id: 'system',
    capabilities: {},
    archetype_spec: {},
    preferences: {},
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
  {
    id: 'builtin_ai_coordinator',
    project_id: null,
    key: 'builtin_ai_coordinator',
    name: 'AI Coordinator Agent',
    name_pl: 'Agent AI: Koordynator',
    description: 'MAS orchestrator agent.',
    archetype: 'ai_agent',
    role_tag: 'coordinator',
    default_instance_count: 1,
    scope: 'builtin',
    owner_user_id: 'system',
    capabilities: {},
    archetype_spec: {},
    preferences: {},
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
];

const SAMPLE_FLOWS: BehaviorFlowItem[] = [
  {
    id: 'builtin_checkout_order_process',
    project_id: null,
    key: 'builtin_checkout_order_process',
    name: 'E-Commerce Checkout Business Process',
    name_pl: 'Proces biznesowy: Realizacja zamówienia (Checkout)',
    description: 'Checkout block flow.',
    flow_kind: 'business_process',
    scope: 'builtin',
    owner_user_id: 'system',
    graph: { nodes: [{ id: 'n1' }, { id: 'n2' }, { id: 'n3' }], edges: [] },
    compiled_digest: 'a'.repeat(64),
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
  {
    id: 'builtin_exp_backoff_cb_bot',
    project_id: null,
    key: 'builtin_exp_backoff_cb_bot',
    name: 'Exponential Backoff + Circuit Breaker',
    name_pl: 'Bot: Exponential Backoff + Circuit Breaker',
    description: 'Bot retry workflow.',
    flow_kind: 'bot_workflow',
    scope: 'builtin',
    owner_user_id: 'system',
    graph: { nodes: [{ id: 'n1' }, { id: 'n2' }], edges: [] },
    compiled_digest: 'b'.repeat(64),
    validation_status: 'valid',
    version: 1,
    is_builtin: true,
    created_at: '2027-01-01T00:00:00Z',
    updated_at: '2027-01-01T00:00:00Z',
  },
];

describe('ADR-016 BehavioralLibraryDock (Signals, Actors, Behavior Flows)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    workspaceStore.setLocale('pl');
    mockListSignals.mockResolvedValue(SAMPLE_SIGNALS);
    mockCreateSignal.mockResolvedValue(SAMPLE_SIGNALS[1]);
    mockCloneSignal.mockResolvedValue(SAMPLE_SIGNALS[1]);
    mockDeleteSignal.mockResolvedValue(undefined);
    mockListActors.mockResolvedValue(SAMPLE_ACTORS);
    mockCreateActor.mockResolvedValue(SAMPLE_ACTORS[1]);
    mockCloneActor.mockResolvedValue(SAMPLE_ACTORS[1]);
    mockDeleteActor.mockResolvedValue(undefined);
    mockListFlows.mockResolvedValue(SAMPLE_FLOWS);
    mockCreateFlow.mockResolvedValue(SAMPLE_FLOWS[0]);
    mockCloneFlow.mockResolvedValue(SAMPLE_FLOWS[0]);
    mockDeleteFlow.mockResolvedValue(undefined);
  });

  afterEach(() => {
    cleanup();
  });

  it('renders Signals library with clone on builtin, delete only on custom items, and open simulation CTA', async () => {
    const onOpenSim = vi.fn();
    render(
      <BehavioralLibraryDock
        mode="signals"
        projectId="proj-1"
        experimentalSimEnabled
        onOpenSimulation={onOpenSim}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('behavioral-item-builtin_gaussian_jitter')).toBeVisible();
    });
    expect(screen.getByTestId('behavioral-item-custom_burst')).toBeVisible();
    expect(screen.queryByTestId('behavioral-delete-builtin_gaussian_jitter')).not.toBeInTheDocument();
    expect(screen.getByTestId('behavioral-delete-custom_burst')).toBeVisible();

    fireEvent.click(screen.getByTestId('behavioral-clone-builtin_gaussian_jitter'));
    await waitFor(() => {
      expect(mockCloneSignal).toHaveBeenCalledWith('proj-1', 'builtin_gaussian_jitter', { scope: 'project' });
    });

    fireEvent.click(screen.getByTestId('behavioral-delete-custom_burst'));
    await waitFor(() => {
      expect(mockDeleteSignal).toHaveBeenCalledWith('proj-1', 'sig-custom-1');
    });

    fireEvent.click(screen.getByTestId('behavioral-dock-open-sim'));
    expect(onOpenSim).toHaveBeenCalledTimes(1);
  });

  it('renders Actors library across all 3 archetypes (human, bot, ai_agent) with zero cohort controls', async () => {
    render(
      <BehavioralLibraryDock
        mode="actors"
        projectId="proj-1"
        experimentalSimEnabled
        onOpenSimulation={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('behavioral-item-builtin_standard_web_user')).toBeVisible();
    });
    expect(screen.getByTestId('behavioral-item-builtin_retry_api_bot')).toBeVisible();
    expect(screen.getByTestId('behavioral-item-builtin_ai_coordinator')).toBeVisible();

    // Filter to AI Agents only
    fireEvent.click(screen.getByTestId('behavioral-subtype-filter-ai_agent'));
    expect(screen.queryByTestId('behavioral-item-builtin_standard_web_user')).not.toBeInTheDocument();
    expect(screen.getByTestId('behavioral-item-builtin_ai_coordinator')).toBeVisible();

    // Open create form and verify zero cohort/granularity controls exist
    fireEvent.click(screen.getByTestId('behavioral-dock-add-btn'));
    expect(screen.getByTestId('behavioral-form-archetype')).toBeVisible();
    expect(screen.getByTestId('behavioral-form-instances')).toBeVisible();
    expect(screen.queryByText(/kohort|cohort|granularity/i)).not.toBeInTheDocument();
  });

  it('renders Behavior Flows with business_process support and creates a starter 3-block business process', async () => {
    workspaceStore.setLocale('en');
    render(
      <BehavioralLibraryDock
        mode="flows"
        projectId="proj-1"
        experimentalSimEnabled
        onOpenSimulation={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(screen.getByTestId('behavioral-item-builtin_checkout_order_process')).toBeVisible();
    });
    expect(screen.getByTestId('behavioral-subtype-filter-business_process')).toHaveTextContent('Business Process');

    fireEvent.click(screen.getByTestId('behavioral-dock-add-btn'));
    fireEvent.change(screen.getByTestId('behavioral-form-name'), {
      target: { value: 'Refund Approval Flow' },
    });
    fireEvent.change(screen.getByTestId('behavioral-form-flow-kind'), {
      target: { value: 'business_process' },
    });
    fireEvent.click(screen.getByTestId('behavioral-form-submit'));

    await waitFor(() => {
      expect(mockCreateFlow).toHaveBeenCalledTimes(1);
    });
    const [, payload] = mockCreateFlow.mock.calls[0] as [string, { flow_kind: string; graph: { nodes: unknown[] } }];
    expect(payload.flow_kind).toBe('business_process');
    expect(payload.graph.nodes.length).toBe(3);
  });

  it('CSS tokenization guardrail: BehavioralLibraryDock.tsx contains zero hardcoded color literals', async () => {
    const fsModuleName = 'node:' + 'fs';
    const pathModuleName = 'node:' + 'path';
    const nodeFs = (await import(/* @vite-ignore */ fsModuleName)) as {
      readFileSync: (filePath: string, encoding: string) => string;
    };
    const nodePath = (await import(/* @vite-ignore */ pathModuleName)) as {
      resolve: (...segments: string[]) => string;
    };
    const tsx = nodeFs.readFileSync(nodePath.resolve('src/components/BehavioralLibraryDock.tsx'), 'utf8');
    expect(tsx.match(/#[0-9a-fA-F]{3,8}\b/g) ?? []).toEqual([]);
    expect(tsx.match(/rgba?\([^)]+\)/g) ?? []).toEqual([]);
    expect(tsx.match(/hsla?\([^)]+\)/g) ?? []).toEqual([]);
  });
});
