import type { ReactNode } from 'react';
import { ReactFlowProvider } from '@xyflow/react';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { GraphCanvas } from '../../src/components/GraphCanvas';
import { LayerPanel } from '../../src/components/LayerPanel';
import { ProjectExplorer } from '../../src/components/ProjectExplorer';
import { workspaceStore } from '../../src/state/workspaceStore';
import type {
  ComponentTypeDef,
  InfraModel,
  RelationshipTypeDef,
  ResolvedComponentVisibility,
} from '../../src/types/infratwin';
import { computeBuiltinLayerCounts } from '../../src/utils/builtinLayers';

interface CapturedFlowState {
  nodes: Array<{ id: string; draggable?: boolean }>;
  nodesDraggable?: boolean;
  nodesConnectable?: boolean;
  elementsSelectable?: boolean;
  onNodesChange?: (changes: unknown[]) => void;
  onConnect?: (conn: { source: string; target: string }) => void;
}

const capturedFlow: CapturedFlowState = { nodes: [] };
let mockInteractive = true;

vi.mock('@xyflow/react', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@xyflow/react')>();
  return {
    ...actual,
    Background: () => <div data-testid="rf-bg" />,
    MiniMap: () => <div data-testid="rf-minimap" />,
    useReactFlow: () => ({
      fitView: vi.fn(),
      getNodes: () => capturedFlow.nodes,
      getEdges: () => [],
      screenToFlowPosition: ({ x, y }: { x: number; y: number }) => ({ x, y }),
    }),
    ReactFlow: ({
      nodes,
      nodesDraggable,
      nodesConnectable,
      elementsSelectable,
      onNodesChange,
      onConnect,
      children,
    }: {
      nodes: Array<{ id: string; draggable?: boolean }>;
      nodesDraggable?: boolean;
      nodesConnectable?: boolean;
      elementsSelectable?: boolean;
      onNodesChange?: (changes: unknown[]) => void;
      onConnect?: (conn: { source: string; target: string }) => void;
      children?: ReactNode;
    }) => {
      capturedFlow.nodes = nodes;
      capturedFlow.nodesDraggable = nodesDraggable;
      capturedFlow.nodesConnectable = nodesConnectable;
      capturedFlow.elementsSelectable = elementsSelectable;
      capturedFlow.onNodesChange = onNodesChange;
      capturedFlow.onConnect = onConnect;
      mockInteractive = Boolean(nodesDraggable);
      return <div data-testid="rf-canvas">{children}</div>;
    },
    Controls: ({
      onInteractiveChange,
    }: {
      onInteractiveChange?: (interactive: boolean) => void;
    }) => (
      <button
        type="button"
        data-testid="rf-controls-interactive-btn"
        onClick={() => onInteractiveChange?.(!mockInteractive)}
      >
        toggle-lock
      </button>
    ),
  };
});

const TYPES: ComponentTypeDef[] = [
  {
    key: 'physical_server',
    version: 1,
    label: 'Physical Server',
    category: 'Compute',
    resource_role: 'provider',
    schema: { properties: {} },
  },
  {
    key: 'nginx',
    version: 1,
    label: 'Nginx',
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

const TYPE_MAP = new Map(TYPES.map((t) => [`${t.key}@${t.version}`, t]));

const RTYPES: RelationshipTypeDef[] = [
  { key: 'DEPENDS_ON', label: 'Depends on', schema: { properties: {} } },
  { key: 'HOSTED_ON', label: 'Hosted on', schema: { properties: {} } },
];

function makeModel(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      {
        id: 'srv-1',
        component_uid: 'uid-srv-1',
        type_key: 'physical_server',
        type_version: 1,
        name: 'Bare Metal 01',
        properties: {},
        layout: { x: 40, y: 40 },
      },
      {
        id: 'gw-1',
        component_uid: 'uid-gw-1',
        type_key: 'nginx',
        type_version: 1,
        name: 'Edge Proxy',
        properties: {},
        layout: { x: 240, y: 40 },
      },
      {
        id: 'api-1',
        component_uid: 'uid-api-1',
        type_key: 'fastapi',
        type_version: 1,
        name: 'Core API',
        properties: {},
        layout: { x: 420, y: 40 },
      },
      {
        id: 'db-1',
        component_uid: 'uid-db-1',
        type_key: 'postgresql',
        type_version: 1,
        name: 'Main DB',
        properties: {},
        layout: { x: 600, y: 40 },
      },
    ],
    relationships: [],
  };
}

describe('Locking & Infrastructure Layer Icons regressions', () => {
  beforeEach(() => {
    localStorage.clear();
    workspaceStore.reset();
    workspaceStore.setLocale('pl');
    capturedFlow.nodes = [];
    mockInteractive = true;
  });

  it('syncs Controls interactive padlock with per-node draggable, connect blocking, and toolbar lock toggle', () => {
    const model = makeModel();
    const onNodesPositionChange = vi.fn();
    const onConnectEdge = vi.fn();

    render(
      <GraphCanvas
        tid="twin-1"
        projectId="proj-1"
        model={model}
        types={TYPES}
        rtypes={RTYPES}
        selection={null}
        relKind="DEPENDS_ON"
        groupByHost={false}
        hideHostEdges={false}
        revision={1}
        dirty={false}
        busy={false}
        graphState="clean"
        liveAnalysis={null}
        activeImpact={null}
        templates={[]}
        onRelKindChange={vi.fn()}
        autoLayoutActive={false}
        onToggleAutoLayout={vi.fn()}
        onToggleGroupByHost={vi.fn()}
        onToggleHideHostEdges={vi.fn()}
        onSelect={vi.fn()}
        onNodesPositionChange={onNodesPositionChange}
        onConnectEdge={onConnectEdge}
        onQuickAddPort={vi.fn()}
        onDropComponent={vi.fn()}
        onCheckGraph={vi.fn()}
        onClearImpact={vi.fn()}
        onQuickStartTemplate={vi.fn()}
        onQuickStartEmptyVariant={vi.fn()}
        onOpenBlueprint={vi.fn()}
      />,
      { wrapper: ReactFlowProvider }
    );

    // Initially unlocked: nodesDraggable=true and all nodes draggable=true
    expect(capturedFlow.nodesDraggable).toBe(true);
    expect(capturedFlow.nodesConnectable).toBe(true);
    expect(capturedFlow.elementsSelectable).toBe(true);
    expect(capturedFlow.nodes.every((n) => n.draggable === true)).toBe(true);

    // Clicking ReactFlow Controls padlock locks BOTH canvas props and per-node draggable
    fireEvent.click(screen.getByTestId('rf-controls-interactive-btn'));
    expect(capturedFlow.nodesDraggable).toBe(false);
    expect(capturedFlow.nodesConnectable).toBe(false);
    expect(capturedFlow.elementsSelectable).toBe(false);
    expect(capturedFlow.nodes.every((n) => n.draggable === false)).toBe(true);
    expect(screen.getByTestId('canvas-lock-btn').getAttribute('aria-pressed')).toBe('true');

    // Drag/connect handlers ignore changes while locked
    act(() => {
      capturedFlow.onNodesChange?.([{ id: 'api-1', type: 'position', position: { x: 500, y: 120 } }]);
      capturedFlow.onConnect?.({ source: 'gw-1', target: 'api-1' });
    });
    expect(onNodesPositionChange).not.toHaveBeenCalled();
    expect(onConnectEdge).not.toHaveBeenCalled();

    // Clicking toolbar lock button unlocks again
    fireEvent.click(screen.getByTestId('canvas-lock-btn'));
    expect(capturedFlow.nodesDraggable).toBe(true);
    expect(capturedFlow.nodesConnectable).toBe(true);
    expect(capturedFlow.nodes.every((n) => n.draggable === true)).toBe(true);

    act(() => {
      capturedFlow.onNodesChange?.([{ id: 'api-1', type: 'position', position: { x: 500, y: 120 } }]);
    });
    expect(onNodesPositionChange).toHaveBeenCalledTimes(1);
  });

  it('unlocks all layer lock flags cleanly when clicking LayerPanel quick-lock button and renders legend + layer icons', () => {
    const model = makeModel();
    const counts = computeBuiltinLayerCounts(model.components, TYPE_MAP);
    workspaceStore.setUiMode('advanced');

    // Pre-lock only edit+config (not layout) to verify quick-lock button unlocks instead of half-locking
    workspaceStore.setLayerLock('network', { layout: false, config: true, edit: true });

    render(<LayerPanel projectId="proj-1" layerCounts={counts} rtypes={RTYPES} onClose={vi.fn()} />);

    expect(screen.getByTestId('layer-icon-network').getAttribute('data-layer-icon')).toBe('network');
    expect(screen.getByTestId('layer-icon-data_storage').getAttribute('data-layer-icon')).toBe('database');

    fireEvent.click(screen.getByRole('button', { name: 'Opcje warstwy Sieć i ruch' }));
    expect(screen.getByTestId('layer-actions-legend')).toBeTruthy();

    const netLockBtn = screen.getByLabelText('Blokada network');
    fireEvent.click(netLockBtn);
    expect(workspaceStore.getState().view.layerLocks.network).toEqual({
      layout: false,
      config: false,
      edit: false,
    });

    // Clicking again locks both layout and edit
    fireEvent.click(netLockBtn);
    expect(workspaceStore.getState().view.layerLocks.network).toEqual({
      layout: true,
      config: false,
      edit: true,
    });
  });

  it('renders distinct layer icon badges in ProjectExplorer layers perspective in architectural stack order with Polish diacritics', () => {
    const model = makeModel();
    workspaceStore.setExplorerPerspective('layers');

    render(
      <ProjectExplorer
        model={model}
        types={TYPES}
        selection={null}
        onSelectNode={vi.fn()}
        onFocusNode={vi.fn()}
        onIsolateNode={vi.fn()}
        onShowDependencies={vi.fn()}
        onShowDependents={vi.fn()}
      />
    );

    const physBadge = screen.getByTestId('explorer-layer-icon-physical_infrastructure');
    const netBadge = screen.getByTestId('explorer-layer-icon-network');
    const appBadge = screen.getByTestId('explorer-layer-icon-applications_services');
    const dataBadge = screen.getByTestId('explorer-layer-icon-data_storage');

    expect(physBadge.getAttribute('data-layer-icon')).toBe('server');
    expect(netBadge.getAttribute('data-layer-icon')).toBe('network');
    expect(appBadge.getAttribute('data-layer-icon')).toBe('app-window');
    expect(dataBadge.getAttribute('data-layer-icon')).toBe('database');

    const groupLabels = Array.from(document.querySelectorAll('.explorer-group-label')).map(
      (el) => el.textContent
    );
    expect(groupLabels).toEqual([
      'Infrastruktura fizyczna',
      'Sieć i ruch',
      'Aplikacje i usługi',
      'Dane i storage',
    ]);
  });

  it('localizes LayerPanel visibility, lock controls, tooltips and explain-visibility member layer names in EN locale', () => {
    const model = makeModel();
    const counts = computeBuiltinLayerCounts(model.components, TYPE_MAP);
    const selectedNode = model.components[1];
    const selectedNodeVisibility: ResolvedComponentVisibility = {
      component_id: selectedNode.id,
      component_uid: selectedNode.component_uid,
      effective_visibility: 'visible',
      node_opacity: 1,
      label_opacity: 1,
      temp_revealed: false,
      solo_readonly: false,
      winning_rule: 'default_visible',
      reason_code: 'default_visible',
      reason_text: 'Visible by default',
      member_layers: [
        {
          layer_key: 'network',
          layer_name: 'Network',
          layer_name_pl: 'Sieć i ruch',
          role: 'primary',
          match_source: 'category',
          configured_mode: 'visible',
          strict_exclude: false,
          lock_layout: false,
          lock_config: true,
          lock_edit: true,
        },
      ],
      locks: {
        layout_locked: false,
        edit_locked: true,
        locked_layout_by_layers: [],
        locked_edit_by_layers: ['network'],
        lock_note: 'Locked in view',
      },
    };

    workspaceStore.setLocale('en');
    workspaceStore.setUiMode('advanced');
    workspaceStore.setLayerLock('network', { layout: false, config: true, edit: true });

    render(
      <LayerPanel
        projectId="proj-1"
        layerCounts={counts}
        rtypes={RTYPES}
        selectedNode={selectedNode}
        selectedNodeVisibility={selectedNodeVisibility}
        onCloneBuiltinLayer={vi.fn()}
        onClose={vi.fn()}
      />
    );

    const visBtn = screen.getByLabelText('Visibility network');
    expect(visBtn.getAttribute('title')).toBe('Layer configuration is locked');
    expect(screen.getByTitle('Layer locked')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Layer options Network' }));

    expect(screen.getByLabelText('Ghost network').getAttribute('title')).toBe(
      'Ghost mode (dims layer while preserving context)'
    );
    expect(screen.getByLabelText('Solo network').getAttribute('title')).toBe(
      'Solo mode (focus on this layer)'
    );

    const lockBtn = screen.getByLabelText('Lock network');
    expect(lockBtn.getAttribute('title')).toBe('Unlock layer (layout, config, and edit)');
    expect(screen.getByText('Lock Layout (positions in view)')).toBeTruthy();
    expect(screen.getByText('Lock Config (layer settings)')).toBeTruthy();
    expect(screen.getByText('Lock Edit (edit protection in view)')).toBeTruthy();
    expect(
      screen.getByTitle('Built-in layers are read-only - clone as a custom template')
    ).toBeTruthy();

    // Unlocking updates both lock button and visibility button tooltips in EN
    fireEvent.click(lockBtn);
    expect(lockBtn.getAttribute('title')).toBe('Lock layer (layout and edit in this view)');
    expect(visBtn.getAttribute('title')).toBe('Hide layer (Hidden)');

    // Explain visibility uses English member layer name
    fireEvent.click(screen.getByTestId('explain-visibility-toggle'));
    const explainBox = screen.getByTestId('explain-visibility-box');
    expect(explainBox.textContent).toContain('Network (primary:');
    expect(explainBox.textContent).not.toContain('Sieć i ruch');
  });
});
