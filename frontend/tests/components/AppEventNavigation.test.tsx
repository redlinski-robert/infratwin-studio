import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../../src/App';
import type { EventExplorerItem, InfraModel, Selection } from '../../src/types/infratwin';

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (err: unknown) => void;
}

function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const mockApi = {
  listProjects: vi.fn(),
  listComponentTypes: vi.fn(),
  listRelationshipTypes: vi.fn(),
  listTemplates: vi.fn(),
  listProjectTwins: vi.fn(),
  getModel: vi.fn(),
  listSnapshots: vi.fn(),
  getSnapshot: vi.fn(),
  matchModelVulnerabilities: vi.fn(),
  getEventExplorerMeta: vi.fn(),
  listEvents: vi.fn(),
  getEventDetail: vi.fn(),
  getCorrelatedEvents: vi.fn(),
  exportEvents: vi.fn(),
  verifyAuditChain: vi.fn(),
  getBuiltinLayers: vi.fn(),
  getBuiltinOverlays: vi.fn(),
  getBuiltinPresets: vi.fn(),
  getAccessStatus: vi.fn(),
  listViews: vi.fn(),
  listLayers: vi.fn(),
  getViewPreferences: vi.fn(),
};

vi.mock('../../src/api/client', () => ({
  api: new Proxy(
    {},
    {
      get: (_target, prop: string) => {
        if (prop in mockApi) {
          return (...args: unknown[]) => (mockApi as Record<string, (...a: unknown[]) => unknown>)[prop](...args);
        }
        return vi.fn().mockResolvedValue({});
      },
    }
  ),
}));

vi.mock('@xyflow/react', () => ({
  useReactFlow: () => ({
    fitView: vi.fn(),
    getNodes: () => [],
    getEdges: () => [],
  }),
}));

vi.mock('../../src/components/GraphCanvas', () => ({
  GraphCanvas: ({ model, selection }: { model: InfraModel; selection: Selection }) => {
    const selectedNode =
      selection?.kind === 'node'
        ? model.components.find((c) => c.id === selection.id)
        : null;
    return (
      <div data-testid="canvas-probe">
        <span data-testid="canvas-components">{model.components.map((c) => c.name).join(',')}</span>
        <span data-testid="canvas-selected">
          {selectedNode ? `${selectedNode.id}:${selectedNode.name}` : 'none'}
        </span>
      </div>
    );
  },
}));

vi.mock('../../src/components/PropertiesPanel', () => ({ PropertiesPanel: () => <div /> }));
vi.mock('../../src/components/ComponentCatalog', () => ({ ComponentCatalog: () => <div /> }));
vi.mock('../../src/components/HeaderBar', () => ({
  HeaderBar: ({ projectNavigation }: { projectNavigation?: React.ReactNode }) => <>{projectNavigation}</>,
}));
vi.mock('../../src/components/HierarchyBar', () => ({
  HierarchyBar: ({
    projects,
    onSelectProject,
  }: {
    projects: Array<{ id: string; name: string }>;
    onSelectProject: (id: string) => void;
  }) => (
    <div>
      {projects.map((p) => (
        <button key={p.id} type="button" onClick={() => onSelectProject(p.id)}>
          Switch:{p.id}
        </button>
      ))}
    </div>
  ),
}));
vi.mock('../../src/components/AiAssistantPanel', () => ({ AiAssistantPanel: () => null }));
vi.mock('../../src/components/AnalysisModal', () => ({ AnalysisModal: () => null }));
vi.mock('../../src/components/DiffModal', () => ({ DiffModal: () => null }));
vi.mock('../../src/components/TemplatesModal', () => ({ TemplatesModal: () => null }));
vi.mock('../../src/components/GraphExplorerModal', () => ({ GraphExplorerModal: () => null }));
vi.mock('../../src/components/ComponentBlueprintModal', () => ({ ComponentBlueprintModal: () => null }));
vi.mock('../../src/components/IacModal', () => ({ IacModal: () => null }));
vi.mock('../../src/components/PlatformSecurityModal', () => ({ PlatformSecurityModal: () => null }));
vi.mock('../../src/components/InventoryTab', () => ({ InventoryTab: () => null }));
vi.mock('../../src/components/SecurityCenterTab', () => ({ SecurityCenterTab: () => null }));
vi.mock('../../src/components/VulnerabilitiesTab', () => ({ VulnerabilitiesTab: () => null }));
vi.mock('../../src/components/MisconfigurationsTab', () => ({ MisconfigurationsTab: () => null }));
vi.mock('../../src/components/AttackSimulatorTab', () => ({ AttackSimulatorTab: () => null }));
vi.mock('../../src/components/FailureSimulatorTab', () => ({ FailureSimulatorTab: () => null }));
vi.mock('../../src/components/ManualsTab', () => ({ ManualsTab: () => null }));

const MODEL_ALPHA: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'shared-db',
      name: 'Alpha Orders DB',
      type_key: 'postgresql',
      type_version: 1,
      properties: {},
      layout: { x: 0, y: 0 },
    },
  ],
  relationships: [],
};

const MODEL_BETA: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'shared-db',
      name: 'Beta Payments DB',
      type_key: 'postgresql',
      type_version: 1,
      properties: {},
      layout: { x: 0, y: 0 },
    },
  ],
  relationships: [],
};

const MODEL_BETA_SNAP: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'restored-node',
      name: 'Beta Restored Snapshot Node',
      type_key: 'postgresql',
      type_version: 1,
      properties: {},
      layout: { x: 0, y: 0 },
    },
  ],
  relationships: [],
};

const CROSS_PROJECT_EVENT: EventExplorerItem = {
  id: 501,
  event_id: '55555555-6666-4777-8888-999999999999',
  schema_version: '1.0',
  timestamp: '2026-12-01T12:00:00.000000Z',
  tab: 'technical',
  source_store: 'structured_event',
  category: 'COMPONENT',
  level: 'INFO',
  module: 'infratwin.models',
  source: 'api',
  action: 'beta.component.saved',
  outcome: 'success',
  duration_ms: 8.5,
  correlation_id: 'corr-beta-1',
  parent_event_id: null,
  trace_id: null,
  span_id: null,
  request_id: null,
  session_id: null,
  operation_id: null,
  actor_id: 'alice',
  actor_name: 'alice',
  actor_role: null,
  actor_type: 'user',
  project_id: 'proj-b',
  component_id: 'shared-db',
  change_id: null,
  snapshot_id: 'snap-beta-001',
  repository_id: null,
  job_id: null,
  resource_type: 'component',
  resource_id: 'shared-db',
  revision: 2,
  chain_seq: null,
  event_hash: null,
  previous_event_hash: null,
  before_ref: null,
  after_ref: null,
  error: null,
  details: {},
};

const EMPTY_PROJECT_EVENT: EventExplorerItem = {
  ...CROSS_PROJECT_EVENT,
  id: 502,
  event_id: '66666666-7777-4888-8999-aaaaaaaaaaaa',
  action: 'empty.project.event',
  project_id: 'proj-empty',
  component_id: 'ghost-comp',
  snapshot_id: null,
};

describe('App cross-project Event Explorer navigation (INFRA-29 / INFRA-31)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockApi.listProjects.mockResolvedValue([
      { id: 'proj-a', name: 'Project Alpha' },
      { id: 'proj-b', name: 'Project Beta' },
      { id: 'proj-empty', name: 'Project Empty' },
    ]);
    mockApi.listComponentTypes.mockResolvedValue([]);
    mockApi.listRelationshipTypes.mockResolvedValue([]);
    mockApi.listTemplates.mockResolvedValue([]);
    mockApi.matchModelVulnerabilities.mockResolvedValue({
      summary: {
        total_matched_cves: 0,
        critical_cves: 0,
        high_cves: 0,
        cisa_kev_cves: 0,
        misconfiguration_count: 0,
        vulnerable_components: 0,
        security_posture_score: 100,
      },
      components: [],
      misconfigurations: [],
    });
    mockApi.getEventExplorerMeta.mockResolvedValue({
      is_admin: true,
      tabs: { technical: true, security: true, audit: true },
      levels: ['INFO', 'WARNING', 'ERROR'],
      categories: { technical: ['COMPONENT'], security: ['SECURITY'], audit: ['AUDIT'] },
      outcomes: { technical: ['success'], security: ['denied'], audit: ['allowed'] },
    });
    mockApi.listEvents.mockResolvedValue({
      tab: 'technical',
      order: 'desc',
      limit: 50,
      total_count: 2,
      has_more: false,
      next_cursor: null,
      scope_project_ids: null,
      items: [CROSS_PROJECT_EVENT, EMPTY_PROJECT_EVENT],
    });
    mockApi.getEventDetail.mockImplementation(async (eventId: string) =>
      eventId === EMPTY_PROJECT_EVENT.event_id ? EMPTY_PROJECT_EVENT : CROSS_PROJECT_EVENT
    );
    mockApi.getSnapshot.mockResolvedValue(MODEL_BETA_SNAP);
    mockApi.getBuiltinLayers.mockResolvedValue(null);
    mockApi.getBuiltinOverlays.mockResolvedValue(null);
    mockApi.getBuiltinPresets.mockResolvedValue(null);
    mockApi.getAccessStatus.mockResolvedValue({ auth_mode: 'single_user', actor: { id: 'local-admin' } });
    mockApi.listViews.mockResolvedValue([]);
    mockApi.listLayers.mockResolvedValue([]);
    mockApi.getViewPreferences.mockResolvedValue({ default_view_id: null });
  });

  it('defers onFocusComponent until target project model loads so shared component IDs never select old project node', async () => {
    const betaModelDeferred = createDeferred<{
      id: string;
      name: string;
      revision: number;
      graph_revision: number;
      model: InfraModel;
    }>();

    mockApi.listProjectTwins.mockImplementation(async (pid: string) => {
      if (pid === 'proj-a') return [{ id: 'twin-a', name: 'Alpha Main', revision: 1, graph_revision: 1 }];
      if (pid === 'proj-b') return [{ id: 'twin-b', name: 'Beta Main', revision: 2, graph_revision: 2 }];
      return [];
    });
    mockApi.getModel.mockImplementation((tid: string) => {
      if (tid === 'twin-a') {
        return Promise.resolve({ id: 'twin-a', name: 'Alpha Main', revision: 1, graph_revision: 1, model: MODEL_ALPHA });
      }
      return betaModelDeferred.promise;
    });
    mockApi.listSnapshots.mockImplementation(async (tid: string) =>
      tid === 'twin-b'
        ? [{ id: 'snap-beta-001', name: 'Beta Snap 1', revision: 2, created_at: '2026-12-01T12:00:00Z' }]
        : []
    );

    render(<App />);

    // Load Project Alpha first (contains component 'shared-db' named 'Alpha Orders DB')
    const switchAlpha = await screen.findByRole('button', { name: 'Switch:proj-a' });
    fireEvent.click(switchAlpha);
    await waitFor(() =>
      expect(screen.getByTestId('canvas-components')).toHaveTextContent('Alpha Orders DB')
    );

    // Open Event Explorer tab and inspect cross-project event for proj-b / shared-db
    fireEvent.click(screen.getByRole('button', { name: /Zdarzenia i logi/i }));
    fireEvent.click(await screen.findByText('beta.component.saved'));
    const focusBtn = await screen.findByRole('button', { name: /Komponent: shared-db/i });
    fireEvent.click(focusBtn);

    // While Project Beta model is still loading, Project Alpha's 'Alpha Orders DB' MUST NOT be selected
    await waitFor(() => expect(screen.getByTestId('canvas-selected')).toHaveTextContent('none'));

    // Now finish loading Project Beta model -> App focuses Beta's 'shared-db' ('Beta Payments DB')
    await act(async () => {
      betaModelDeferred.resolve({
        id: 'twin-b',
        name: 'Beta Main',
        revision: 2,
        graph_revision: 2,
        model: MODEL_BETA,
      });
      await Promise.resolve();
    });

    await waitFor(() =>
      expect(screen.getByTestId('canvas-selected')).toHaveTextContent('shared-db:Beta Payments DB')
    );
  });

  it('loads target project snapshot via pending target in onLoadSnapshot', async () => {
    mockApi.listProjectTwins.mockImplementation(async (pid: string) => {
      if (pid === 'proj-a') return [{ id: 'twin-a', name: 'Alpha Main', revision: 1, graph_revision: 1 }];
      if (pid === 'proj-b') return [{ id: 'twin-b', name: 'Beta Main', revision: 2, graph_revision: 2 }];
      return [];
    });
    mockApi.getModel.mockImplementation(async (tid: string) =>
      tid === 'twin-a'
        ? { id: 'twin-a', name: 'Alpha Main', revision: 1, graph_revision: 1, model: MODEL_ALPHA }
        : { id: 'twin-b', name: 'Beta Main', revision: 2, graph_revision: 2, model: MODEL_BETA }
    );
    mockApi.listSnapshots.mockImplementation(async (tid: string) =>
      tid === 'twin-b'
        ? [{ id: 'snap-beta-001', name: 'Beta Snap 1', revision: 2, created_at: '2026-12-01T12:00:00Z' }]
        : []
    );

    render(<App />);

    // Load Project Alpha first
    fireEvent.click(await screen.findByRole('button', { name: 'Switch:proj-a' }));
    await waitFor(() =>
      expect(screen.getByTestId('canvas-components')).toHaveTextContent('Alpha Orders DB')
    );

    // Cross-project snapshot load -> switches to proj-b, waits for twin-b & snapshots, then loads snap-beta-001
    fireEvent.click(screen.getByRole('button', { name: /Zdarzenia i logi/i }));
    fireEvent.click(await screen.findByText('beta.component.saved'));
    fireEvent.click(await screen.findByRole('button', { name: /Snapshot:/i }));

    await waitFor(() =>
      expect(mockApi.getSnapshot).toHaveBeenCalledWith('twin-b', 'snap-beta-001')
    );
    await waitFor(() =>
      expect(screen.getByTestId('canvas-components')).toHaveTextContent('Beta Restored Snapshot Node')
    );
  });

  it('shows notice instead of focusing stale model when target project has no loaded model', async () => {
    mockApi.listProjectTwins.mockImplementation(async (pid: string) => {
      if (pid === 'proj-a') return [{ id: 'twin-a', name: 'Alpha Main', revision: 1, graph_revision: 1 }];
      return [];
    });
    mockApi.getModel.mockResolvedValue({
      id: 'twin-a',
      name: 'Alpha Main',
      revision: 1,
      graph_revision: 1,
      model: MODEL_ALPHA,
    });
    mockApi.listSnapshots.mockResolvedValue([]);

    render(<App />);

    fireEvent.click(await screen.findByRole('button', { name: 'Switch:proj-a' }));
    await waitFor(() =>
      expect(screen.getByTestId('canvas-components')).toHaveTextContent('Alpha Orders DB')
    );

    // Navigating to component in a project with NO twins shows notice instead of focusing stale model
    fireEvent.click(screen.getByRole('button', { name: /Zdarzenia i logi/i }));
    fireEvent.click(await screen.findByText('empty.project.event'));
    fireEvent.click(await screen.findByRole('button', { name: /Komponent: ghost-comp/i }));

    await waitFor(() =>
      expect(screen.getByText(/nie posiada on zaladowanego modelu dla komponentu ghost-comp/i)).toBeInTheDocument()
    );
    expect(screen.getByTestId('canvas-selected')).toHaveTextContent('none');
  });

  it('keeps user on Event Explorer tab when canceling guardUnsaved during cross-project navigation', async () => {
    mockApi.listProjectTwins.mockImplementation(async (pid: string) => {
      if (pid === 'proj-a') return [{ id: 'twin-a', name: 'Alpha Main', revision: 1, graph_revision: 1 }];
      if (pid === 'proj-b') return [{ id: 'twin-b', name: 'Beta Main', revision: 2, graph_revision: 2 }];
      return [];
    });
    mockApi.getModel.mockImplementation(async (tid: string) =>
      tid === 'twin-a'
        ? { id: 'twin-a', name: 'Alpha Main', revision: 1, graph_revision: 1, model: MODEL_ALPHA }
        : { id: 'twin-b', name: 'Beta Main', revision: 2, graph_revision: 2, model: MODEL_BETA }
    );
    mockApi.listSnapshots.mockImplementation(async (tid: string) =>
      tid === 'twin-b'
        ? [{ id: 'snap-beta-001', name: 'Beta Snap 1', revision: 2, created_at: '2026-12-01T12:00:00Z' }]
        : []
    );

    render(<App />);

    // Load proj-a, then load proj-b snapshot so model becomes dirty=true
    fireEvent.click(await screen.findByRole('button', { name: 'Switch:proj-a' }));
    await waitFor(() =>
      expect(screen.getByTestId('canvas-components')).toHaveTextContent('Alpha Orders DB')
    );
    fireEvent.click(screen.getByRole('button', { name: /Zdarzenia i logi/i }));
    fireEvent.click(await screen.findByText('beta.component.saved'));
    fireEvent.click(await screen.findByRole('button', { name: /Snapshot:/i }));
    await waitFor(() =>
      expect(screen.getByTestId('canvas-components')).toHaveTextContent('Beta Restored Snapshot Node')
    );

    // Go back to Event Explorer and trigger cross-project focus while dirty=true
    fireEvent.click(screen.getByRole('button', { name: /Zdarzenia i logi/i }));
    fireEvent.click(await screen.findByText('empty.project.event'));
    fireEvent.click(await screen.findByRole('button', { name: /Komponent: ghost-comp/i }));

    // Confirm dialog appears while Event Explorer remains open; clicking Anuluj keeps Event Explorer active
    expect(await screen.findByRole('dialog', { name: /Niezapisane zmiany/i })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Event Explorer' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Anuluj' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Event Explorer' })).toBeInTheDocument();
  });
});
