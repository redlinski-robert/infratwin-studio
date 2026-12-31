import type { ReactNode } from 'react';
import { act, render, screen } from '@testing-library/react';
import { ReactFlowProvider, type Node as FlowNode, type NodeProps } from '@xyflow/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ComponentCatalog } from '../../src/components/ComponentCatalog';
import { GraphCanvas } from '../../src/components/GraphCanvas';
import { HostGroupNode } from '../../src/components/HostGroupNode';
import { InfraNode, type InfraNodeData } from '../../src/components/InfraNode';
import { ProjectExplorer } from '../../src/components/ProjectExplorer';
import { PropertiesPanel } from '../../src/components/PropertiesPanel';
import { SimulationGraphPreview } from '../../src/components/SimulationGraphPreview';
import { workspaceStore } from '../../src/state/workspaceStore';
import type {
  BuiltinLayersRegistryResponse,
  ComponentTypeDef,
  InfraModel,
} from '../../src/types/infratwin';
import {
  BUILTIN_LAYERS_FALLBACK,
  getCategoryLayerColor,
  getComponentLayerColor,
  resolveComponentBuiltinLayers,
  resolvePrimaryBuiltinLayer,
} from '../../src/utils/builtinLayers';
import { CATEGORY_COLORS } from '../../src/utils/format';

interface CapturedFlowProps {
  nodes: FlowNode[];
  miniMapNodeColor?: (node: FlowNode) => string;
}

const capturedFlow: CapturedFlowProps = { nodes: [] };

vi.mock('@xyflow/react', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@xyflow/react')>();
  return {
    ...actual,
    Background: () => <div data-testid="rf-bg" />,
    Controls: () => <div data-testid="rf-controls" />,
    MiniMap: ({ nodeColor }: { nodeColor?: (node: FlowNode) => string }) => {
      capturedFlow.miniMapNodeColor = nodeColor;
      return <div data-testid="rf-minimap" />;
    },
    useReactFlow: () => ({
      fitView: vi.fn(),
      getNodes: () => capturedFlow.nodes,
      getEdges: () => [],
      screenToFlowPosition: ({ x, y }: { x: number; y: number }) => ({ x, y }),
    }),
    ReactFlow: ({
      nodes,
      children,
    }: {
      nodes: FlowNode[];
      children?: ReactNode;
    }) => {
      capturedFlow.nodes = nodes;
      return <div data-testid="rf-canvas">{children}</div>;
    },
  };
});

function makeNodeProps(id: string, data: InfraNodeData): NodeProps {
  return {
    id,
    data,
    type: 'infra',
    selected: false,
    dragging: false,
    isConnectable: true,
    zIndex: 0,
    positionAbsoluteX: 0,
    positionAbsoluteY: 0,
    selectable: true,
    deletable: true,
    draggable: true,
  };
}

const SAMPLE_TYPES: ComponentTypeDef[] = [
  {
    key: 'subnet',
    version: 1,
    label: 'Podsieć',
    category: 'Network',
    resource_role: 'logical',
    presentation_scope: 'main_graph',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'nginx',
    version: 1,
    label: 'Nginx',
    category: 'Network',
    resource_role: 'consumer',
    presentation_scope: 'main_graph',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'postgresql',
    version: 1,
    label: 'PostgreSQL',
    category: 'Database',
    resource_role: 'consumer',
    presentation_scope: 'main_graph',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'physical_server',
    version: 1,
    label: 'Serwer fizyczny',
    category: 'Compute',
    resource_role: 'provider',
    presentation_scope: 'main_graph',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'server_basic',
    version: 1,
    label: 'Serwer (Basic)',
    category: 'Basic',
    resource_role: 'provider',
    presentation_scope: 'main_graph',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'switch_basic',
    version: 1,
    label: 'Switch (Basic)',
    category: 'Basic',
    resource_role: 'consumer',
    presentation_scope: 'main_graph',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'database_basic',
    version: 1,
    label: 'Baza (Basic)',
    category: 'Basic',
    resource_role: 'consumer',
    presentation_scope: 'main_graph',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'veeam_backup',
    version: 1,
    label: 'Veeam Backup',
    category: 'Storage',
    resource_role: 'provider',
    presentation_scope: 'main_graph',
    schema: { type: 'object', properties: {} },
  },
];

const SAMPLE_MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'net-1',
      name: 'net-dmz',
      type_key: 'subnet',
      type_version: 1,
      properties: {},
      layout: { x: 0, y: 0 },
    },
    {
      id: 'db-1',
      name: 'orders-db',
      type_key: 'postgresql',
      type_version: 1,
      properties: {},
      layout: { x: 240, y: 0 },
    },
    {
      id: 'srv-1',
      name: 'baremetal-01',
      type_key: 'physical_server',
      type_version: 1,
      properties: {},
      layout: { x: 480, y: 0 },
    },
  ],
  relationships: [],
};

const DEFAULT_LAYERS_REGISTRY: BuiltinLayersRegistryResponse = {
  version: 1,
  schema_version: '1.0',
  default_fallback_layer: 'applications_services',
  layers: BUILTIN_LAYERS_FALLBACK,
  primary_type_map: {},
  secondary_type_map: {},
  category_map: {},
};

function parseYamlLayerColors(yamlText: string): Array<{ key: string; color: string; order: number }> {
  const items: Array<{ key: string; color: string; order: number }> = [];
  let cur: { key?: string; color?: string; order?: number } | null = null;
  for (const rawLine of yamlText.split(/\r?\n/)) {
    const keyMatch = rawLine.match(/^\s*-\s+key:\s*([a-z0-9_]+)\s*$/);
    if (keyMatch) {
      if (cur?.key && cur.color && cur.order !== undefined) {
        items.push({ key: cur.key, color: cur.color, order: cur.order });
      }
      cur = { key: keyMatch[1] };
      continue;
    }
    if (!cur) continue;
    const colorMatch = rawLine.match(/^\s+color:\s*["']?(#[0-9a-fA-F]{6})["']?\s*$/);
    if (colorMatch) cur.color = colorMatch[1].toLowerCase();
    const orderMatch = rawLine.match(/^\s+order:\s*(\d+)\s*$/);
    if (orderMatch) cur.order = Number(orderMatch[1]);
  }
  if (cur?.key && cur.color && cur.order !== undefined) {
    items.push({ key: cur.key, color: cur.color, order: cur.order });
  }
  return items;
}

describe('Unified built-in layer colors (single source of truth)', () => {
  beforeEach(() => {
    capturedFlow.nodes = [];
    capturedFlow.miniMapNodeColor = undefined;
    workspaceStore.resetView();
    workspaceStore.setShowMiniMap(false);
    workspaceStore.setExplorerPerspective('infrastructure');
    workspaceStore.setBuiltinLayersRegistry(DEFAULT_LAYERS_REGISTRY);
    workspaceStore.setLocale('pl');
  });

  afterEach(() => {
    workspaceStore.setShowMiniMap(false);
    workspaceStore.setExplorerPerspective('infrastructure');
    workspaceStore.setBuiltinLayersRegistry(DEFAULT_LAYERS_REGISTRY);
  });

  it('resolves component and category colors deterministically from built-in layers', () => {
    // Previously swapped: Network was yellow (#fbbf24) and Database was blue (#38bdf8)
    expect(getComponentLayerColor('subnet', 'Network')).toBe('#0ea5e9');
    expect(getComponentLayerColor('nginx', 'Network')).toBe('#0ea5e9');
    expect(getComponentLayerColor('postgresql', 'Database')).toBe('#f59e0b');
    expect(getComponentLayerColor('redis', 'Cache')).toBe('#f59e0b');

    // Explicit primary_type_keys take precedence over category fallback
    expect(getComponentLayerColor('physical_server', 'Compute')).toBe('#64748b');
    expect(getComponentLayerColor('virtual_machine', 'Compute')).toBe('#6366f1');
    expect(getComponentLayerColor('veeam_backup', 'Storage')).toBe('#14b8a6');
    expect(getComponentLayerColor('minio', 'Storage')).toBe('#f59e0b');

    // Other previously diverging areas
    expect(getComponentLayerColor('docker', 'Platform')).toBe('#8b5cf6');
    expect(getComponentLayerColor('prometheus', 'Observability')).toBe('#06b6d4');
    expect(getComponentLayerColor('business_service', 'Business')).toBe('#a855f7');
    expect(getComponentLayerColor('custom_service', 'Custom')).toBe('#10b981');

    // Shared primary-layer resolution parity with resolveComponentBuiltinLayers
    for (const [tk, cat] of [
      ['subnet', 'Network'],
      ['physical_server', 'Compute'],
      ['veeam_backup', 'Storage'],
      ['custom_service', 'Custom'],
    ] as const) {
      const primary = resolvePrimaryBuiltinLayer(tk, cat);
      const assigned = resolveComponentBuiltinLayers(tk, cat);
      expect(assigned.find((a) => a.role === 'primary')?.layer_key).toBe(primary?.key);
    }

    // Starter Basic blocks each resolve to their real primary layer, while Basic header stays neutral
    expect(getCategoryLayerColor('Basic')).toBe('#64748b');
    expect(getComponentLayerColor('server_basic', 'Basic')).toBe('#64748b');
    expect(getComponentLayerColor('switch_basic', 'Basic')).toBe('#0ea5e9');
    expect(getComponentLayerColor('database_basic', 'Basic')).toBe('#f59e0b');
    expect(getComponentLayerColor('firewall_basic', 'Basic')).toBe('#ef4444');
    expect(getComponentLayerColor('app_basic', 'Basic')).toBe('#10b981');
    expect(getComponentLayerColor('siem_basic', 'Basic')).toBe('#06b6d4');

    // Deprecated CATEGORY_COLORS snapshot stays synchronized with layer colors
    expect(CATEGORY_COLORS.Network).toBe('#0ea5e9');
    expect(CATEGORY_COLORS.Database).toBe('#f59e0b');
    expect(CATEGORY_COLORS.Observability).toBe('#06b6d4');
    expect(CATEGORY_COLORS.Business).toBe('#a855f7');
    expect(CATEGORY_COLORS.Platform).toBe('#8b5cf6');
  });

  it('keeps BUILTIN_LAYERS_FALLBACK keys, colors, and order in parity with backend builtin_layers.yaml', async () => {
    const fsModuleName = 'node:' + 'fs';
    const pathModuleName = 'node:' + 'path';
    const urlModuleName = 'node:' + 'url';
    const nodeFs = (await import(/* @vite-ignore */ fsModuleName)) as {
      readFileSync: (filePath: string, encoding: string) => string;
    };
    const nodePath = (await import(/* @vite-ignore */ pathModuleName)) as {
      dirname: (p: string) => string;
      resolve: (...segments: string[]) => string;
    };
    const nodeUrl = (await import(/* @vite-ignore */ urlModuleName)) as {
      fileURLToPath: (url: string) => string;
    };
    const testDir = nodePath.dirname(nodeUrl.fileURLToPath(import.meta.url));
    const yamlPath = nodePath.resolve(testDir, '..', '..', '..', 'backend', 'registry', 'views', 'builtin_layers.yaml');
    const yamlLayers = parseYamlLayerColors(nodeFs.readFileSync(yamlPath, 'utf8'));
    const tsLayers = BUILTIN_LAYERS_FALLBACK.map((layer) => ({
      key: layer.key,
      color: layer.color.toLowerCase(),
      order: layer.order,
    }));
    expect(yamlLayers).toEqual(tsLayers);
  });

  it('keeps component and category fallback colors consistent on empty or malformed registries', () => {
    const emptyLayersRegistry: BuiltinLayersRegistryResponse = {
      version: 3,
      schema_version: '1.0',
      default_fallback_layer: 'nonexistent_layer',
      layers: [],
      primary_type_map: {},
      secondary_type_map: {},
      category_map: {},
    };
    expect(getComponentLayerColor('custom_service', 'Custom', emptyLayersRegistry)).toBe('#10b981');
    expect(getCategoryLayerColor('Custom', emptyLayersRegistry)).toBe('#10b981');
    expect(getCategoryLayerColor('Network', emptyLayersRegistry)).toBe('#0ea5e9');

    const missingFallbackRegistry: BuiltinLayersRegistryResponse = {
      ...DEFAULT_LAYERS_REGISTRY,
      version: 4,
      default_fallback_layer: 'nonexistent_layer',
    };
    expect(getComponentLayerColor('custom_service', 'Custom', missingFallbackRegistry)).toBe('#10b981');
    expect(getCategoryLayerColor('Custom', missingFallbackRegistry)).toBe('#10b981');

    const emptyColorRegistry: BuiltinLayersRegistryResponse = {
      ...DEFAULT_LAYERS_REGISTRY,
      version: 5,
      layers: BUILTIN_LAYERS_FALLBACK.map((layer) =>
        layer.key === 'network' ? { ...layer, color: '' } : layer
      ),
    };
    expect(getComponentLayerColor('subnet', 'Network', emptyColorRegistry)).toBe('#60a5fa');
    expect(getCategoryLayerColor('Network', emptyColorRegistry)).toBe('#60a5fa');
  });

  it('respects custom backend built-in layer registry colors', () => {
    const customRegistry: BuiltinLayersRegistryResponse = {
      version: 2,
      schema_version: '1.0',
      default_fallback_layer: 'applications_services',
      layers: BUILTIN_LAYERS_FALLBACK.map((layer) =>
        layer.key === 'network' ? { ...layer, color: '#0284c7' } : layer
      ),
      primary_type_map: {},
      secondary_type_map: {},
      category_map: {},
    };

    expect(resolvePrimaryBuiltinLayer('nginx', 'Network', customRegistry)?.color).toBe('#0284c7');
    expect(getComponentLayerColor('nginx', 'Network', customRegistry)).toBe('#0284c7');
    expect(getCategoryLayerColor('Network', customRegistry)).toBe('#0284c7');
  });

  it('renders InfraNode and HostGroupNode accents using primary layer color while keeping overlay overrides', () => {
    const { container, rerender } = render(
      <InfraNode
        {...makeNodeProps('net-1', {
          name: 'net-dmz',
          typeKey: 'subnet',
          typeLabel: 'Podsieć',
          category: 'Network',
          role: 'logical',
        })}
      />,
      { wrapper: ReactFlowProvider }
    );

    const nodeEl = container.querySelector('.studio-node') as HTMLElement;
    const iconEl = container.querySelector('.studio-node-icon') as HTMLElement;
    expect(nodeEl.style.getPropertyValue('--node-accent')).toBe('#0ea5e9');
    expect(iconEl.style.getPropertyValue('--layer-accent')).toBe('#0ea5e9');

    // Active analytical overlay still overrides --node-accent cleanly
    rerender(
      <InfraNode
        {...makeNodeProps('net-1', {
          name: 'net-dmz',
          typeKey: 'subnet',
          typeLabel: 'Podsieć',
          category: 'Network',
          role: 'logical',
          overlay: {
            severity: 'crit',
            borderColor: '#ef4444',
            bgTint: 'rgba(239, 68, 68, 0.16)',
            badgeIconTag: 'CRIT',
            badgeText: '3 CVE',
            dataOrigin: 'calculated',
            tooltip: 'Critical CVEs',
            isUnknown: false,
          },
        })}
      />
    );
    expect(nodeEl.style.getPropertyValue('--node-accent')).toBe('#ef4444');

    const { container: hostContainer } = render(
      <HostGroupNode
        {...makeNodeProps('srv-1', {
          name: 'baremetal-01',
          typeKey: 'physical_server',
          typeLabel: 'Serwer fizyczny',
          category: 'Compute',
          role: 'provider',
        })}
      />,
      { wrapper: ReactFlowProvider }
    );
    const hostEl = hostContainer.querySelector('.host-group-node') as HTMLElement;
    const hostIconEl = hostContainer.querySelector('.studio-node-icon') as HTMLElement;
    expect(hostEl.style.getPropertyValue('--node-accent')).toBe('#64748b');
    expect(hostIconEl.style.getPropertyValue('--layer-accent')).toBe('#64748b');
  });

  it('propagates live builtinLayersRegistry color updates through GraphCanvas nodes, MiniMap, and SimulationGraphPreview', () => {
    workspaceStore.setShowMiniMap(true);
    const { unmount } = render(
      <GraphCanvas
        tid="twin-1"
        projectId="proj-1"
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        rtypes={[]}
        selection={null}
        relKind="CONNECTS_TO"
        groupByHost={false}
        revision={1}
        dirty={false}
        busy={false}
        graphState="ready"
        liveAnalysis={null}
        activeImpact={null}
        templates={[]}
        onRelKindChange={vi.fn()}
        onToggleGroupByHost={vi.fn()}
        onSelect={vi.fn()}
        onNodesPositionChange={vi.fn()}
        onConnectEdge={vi.fn()}
        onQuickAddPort={vi.fn()}
        onDropComponent={vi.fn()}
        onClearImpact={vi.fn()}
        onQuickStartTemplate={vi.fn()}
        onQuickStartEmptyVariant={vi.fn()}
        onOpenBlueprint={vi.fn()}
      />,
      { wrapper: ReactFlowProvider }
    );

    const netNodeBefore = capturedFlow.nodes.find((n) => n.id === 'net-1')!;
    const dbNodeBefore = capturedFlow.nodes.find((n) => n.id === 'db-1')!;
    const srvNodeBefore = capturedFlow.nodes.find((n) => n.id === 'srv-1')!;
    expect((netNodeBefore.data as InfraNodeData).layerColor).toBe('#0ea5e9');
    expect((dbNodeBefore.data as InfraNodeData).layerColor).toBe('#f59e0b');
    expect((srvNodeBefore.data as InfraNodeData).layerColor).toBe('#64748b');
    expect(capturedFlow.miniMapNodeColor?.(netNodeBefore)).toBe('#0ea5e9');
    expect(capturedFlow.miniMapNodeColor?.(dbNodeBefore)).toBe('#f59e0b');
    expect(capturedFlow.miniMapNodeColor?.(srvNodeBefore)).toBe('#64748b');
    expect(capturedFlow.miniMapNodeColor?.({ ...netNodeBefore, selected: true })).toBe('var(--accent)');
    expect(capturedFlow.miniMapNodeColor?.({ ...srvNodeBefore, type: 'hostGroup' })).toBe('var(--purple-bg-soft)');
    expect(
      capturedFlow.miniMapNodeColor?.({
        ...netNodeBefore,
        data: { ...(netNodeBefore.data as InfraNodeData), layerColor: undefined },
      })
    ).toBe('#0ea5e9');

    // Updating the runtime layer registry propagates immediately to GraphCanvas nodes and MiniMap
    const updatedRegistry: BuiltinLayersRegistryResponse = {
      ...DEFAULT_LAYERS_REGISTRY,
      version: 2,
      layers: BUILTIN_LAYERS_FALLBACK.map((layer) =>
        layer.key === 'network' ? { ...layer, color: '#0284c7' } : layer
      ),
    };
    act(() => {
      workspaceStore.setBuiltinLayersRegistry(updatedRegistry);
    });

    const netNodeAfter = capturedFlow.nodes.find((n) => n.id === 'net-1')!;
    expect((netNodeAfter.data as InfraNodeData).layerColor).toBe('#0284c7');
    expect(capturedFlow.miniMapNodeColor?.(netNodeAfter)).toBe('#0284c7');
    unmount();

    // SimulationGraphPreview passes the exact same live primary layer colors to SimNode
    render(
      <SimulationGraphPreview
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        overlays={{}}
        highlightEdgeIds={new Set()}
        legend={[]}
      />
    );
    const simNetNode = capturedFlow.nodes.find((n) => n.id === 'net-1')!;
    const simDbNode = capturedFlow.nodes.find((n) => n.id === 'db-1')!;
    const simSrvNode = capturedFlow.nodes.find((n) => n.id === 'srv-1')!;
    expect((simNetNode.data as { layerColor?: string }).layerColor).toBe('#0284c7');
    expect((simDbNode.data as { layerColor?: string }).layerColor).toBe('#f59e0b');
    expect((simSrvNode.data as { layerColor?: string }).layerColor).toBe('#64748b');
  });

  it('colors ComponentCatalog items, ProjectExplorer icons, and PropertiesPanel banner by primary layer', () => {
    const { container: catalogContainer } = render(
      <ComponentCatalog
        types={SAMPLE_TYPES}
        modules={[]}
        hasTwin
        canSaveModule={false}
        busy={false}
        onAddComponent={vi.fn()}
        onAddModule={vi.fn()}
        onSaveCurrentAsModule={vi.fn()}
        onDeleteCustomModule={vi.fn()}
        onRegisterCustomType={vi.fn(async () => true)}
      />
    );

    const switchBtn = screen.getByText('Switch (Basic)').closest('button')!;
    const dbBasicBtn = screen.getByText('Baza (Basic)').closest('button')!;
    const veeamBtn = screen.getByText('Veeam Backup').closest('button')!;
    expect((switchBtn.firstElementChild as HTMLElement).style.getPropertyValue('--layer-accent')).toBe('#0ea5e9');
    expect((dbBasicBtn.firstElementChild as HTMLElement).style.getPropertyValue('--layer-accent')).toBe('#f59e0b');
    expect((veeamBtn.firstElementChild as HTMLElement).style.getPropertyValue('--layer-accent')).toBe('#14b8a6');
    const catDots = Array.from(catalogContainer.querySelectorAll('.cat-dot')) as HTMLElement[];
    expect(catDots.length).toBeGreaterThanOrEqual(3);
    const catDotColors = catDots.map((dot) => dot.style.getPropertyValue('--layer-accent'));
    expect(catDotColors).toContain('#64748b'); // Basic neutral slate
    expect(catDotColors).toContain('#0ea5e9'); // Network
    expect(catDotColors).toContain('#f59e0b'); // Storage / Database

    // ProjectExplorer 'layers' perspective preserves fallback layer headers even when registry.layers is empty
    workspaceStore.setBuiltinLayersRegistry({ ...DEFAULT_LAYERS_REGISTRY, layers: [] });
    workspaceStore.setExplorerPerspective('layers');
    const { container: explorerContainer, rerender: rerenderExplorer } = render(
      <ProjectExplorer
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        selection={null}
        onSelectNode={vi.fn()}
        onFocusNode={vi.fn()}
        onIsolateNode={vi.fn()}
        onShowDependencies={vi.fn()}
        onShowDependents={vi.fn()}
      />
    );

    const netExplorerIcon = explorerContainer.querySelector(
      '[data-testid="explorer-node-net-1"] .explorer-node-icon'
    ) as HTMLElement;
    const dbExplorerIcon = explorerContainer.querySelector(
      '[data-testid="explorer-node-db-1"] .explorer-node-icon'
    ) as HTMLElement;
    const srvExplorerIcon = explorerContainer.querySelector(
      '[data-testid="explorer-node-srv-1"] .explorer-node-icon'
    ) as HTMLElement;
    expect(netExplorerIcon.style.getPropertyValue('--layer-accent')).toBe('#0ea5e9');
    expect(dbExplorerIcon.style.getPropertyValue('--layer-accent')).toBe('#f59e0b');
    expect(srvExplorerIcon.style.getPropertyValue('--layer-accent')).toBe('#64748b');
    expect(explorerContainer.textContent).toContain('Sieć i ruch');
    expect(explorerContainer.textContent).toContain('Dane i storage');

    // Switch to 'types' perspective and verify category badge colors resolve from built-in layers
    act(() => {
      workspaceStore.setBuiltinLayersRegistry(DEFAULT_LAYERS_REGISTRY);
      workspaceStore.setExplorerPerspective('types');
    });
    rerenderExplorer(
      <ProjectExplorer
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        selection={null}
        onSelectNode={vi.fn()}
        onFocusNode={vi.fn()}
        onIsolateNode={vi.fn()}
        onShowDependencies={vi.fn()}
        onShowDependents={vi.fn()}
      />
    );
    expect(explorerContainer.textContent).toContain('Network');
    expect(explorerContainer.textContent).toContain('Database');

    const baseProps = {
      model: SAMPLE_MODEL,
      types: SAMPLE_TYPES,
      rtypes: [],
      snapshots: [],
      hasTwin: true,
      busy: false,
      dirty: false,
      activeImpact: null,
      onSelect: vi.fn(),
      onPatchNode: vi.fn(),
      onPatchEdge: vi.fn(),
      onDeleteSelected: vi.fn(),
      onHighlightImpact: vi.fn(),
      onClearImpact: vi.fn(),
      onCloneTwin: vi.fn(),
      onCreateSnapshot: vi.fn(),
      onLoadSnapshot: vi.fn(),
      onOpenBlueprint: vi.fn(),
    };

    const { container: propContainer, rerender: rerenderProps } = render(
      <PropertiesPanel {...baseProps} selection={{ kind: 'node', id: 'net-1' }} />
    );

    // Network category matches layer name ('Network'), so redundant category is omitted
    const netBanner = propContainer.querySelector('.selected-banner') as HTMLElement;
    expect(netBanner.style.getPropertyValue('--layer-accent')).toBe('#0ea5e9');
    expect(netBanner.textContent).toContain('Sieć i ruch');
    expect(netBanner.textContent).not.toContain('Network');

    // Database category adds detail inside 'Dane i storage', so both layer and category are displayed
    rerenderProps(<PropertiesPanel {...baseProps} selection={{ kind: 'node', id: 'db-1' }} />);
    const dbBanner = propContainer.querySelector('.selected-banner') as HTMLElement;
    expect(dbBanner.style.getPropertyValue('--layer-accent')).toBe('#f59e0b');
    expect(dbBanner.textContent).toContain('Dane i storage');
    expect(dbBanner.textContent).toContain('Database');
  });

  it('defines theme-adaptive layer accent CSS tokens for Dark, Light, and High-Contrast themes', async () => {
    const fsModuleName = 'node:' + 'fs';
    const pathModuleName = 'node:' + 'path';
    const urlModuleName = 'node:' + 'url';
    const nodeFs = (await import(/* @vite-ignore */ fsModuleName)) as {
      readFileSync: (filePath: string, encoding: string) => string;
    };
    const nodePath = (await import(/* @vite-ignore */ pathModuleName)) as {
      dirname: (p: string) => string;
      resolve: (...segments: string[]) => string;
    };
    const nodeUrl = (await import(/* @vite-ignore */ urlModuleName)) as {
      fileURLToPath: (url: string) => string;
    };
    const testDir = nodePath.dirname(nodeUrl.fileURLToPath(import.meta.url));
    const tokensCss = nodeFs.readFileSync(nodePath.resolve(testDir, '..', '..', 'src', 'styles', 'tokens.css'), 'utf8');
    const studioCss = nodeFs.readFileSync(nodePath.resolve(testDir, '..', '..', 'src', 'styles', 'studio.css'), 'utf8');

    expect(tokensCss).toContain('--layer-accent-mix: 100%;');
    expect(tokensCss).toContain('--layer-accent-mix: 72%;');
    expect(tokensCss).toContain('--layer-accent-mix: 86%;');
    expect(studioCss).toContain('color-mix(in srgb, var(--layer-accent, var(--accent)) var(--layer-accent-mix), var(--layer-accent-mix-base))');
  });

  it('renders clear domain-neutral simulation graph layout controls in PL and EN', () => {
    workspaceStore.setLocale('pl');
    const { container, rerender } = render(
      <SimulationGraphPreview
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        overlays={{}}
        highlightEdgeIds={new Set()}
        legend={[{ tone: 'crit', label: 'Dotknięty' }]}
      />
    );
    expect(container.textContent).toContain('Pozycje z Edytora');
    expect(container.textContent).toContain('Tylko aktywny przebieg');
    expect(container.textContent).not.toContain('Układ z architektury');

    workspaceStore.setLocale('en');
    rerender(
      <SimulationGraphPreview
        model={SAMPLE_MODEL}
        types={SAMPLE_TYPES}
        overlays={{}}
        highlightEdgeIds={new Set()}
        legend={[{ tone: 'crit', label: 'Impacted' }]}
      />
    );
    expect(container.textContent).toContain('Editor positions');
    expect(container.textContent).toContain('Active flow only');
    workspaceStore.setLocale('pl');
  });
});
