/**
 * Integration tests for Experimental 3D Exploded Layer View inside InfraTwin Studio:
 * - Default 2D startup & lazy 3D module boundary
 * - 2D <-> 3D switching, repeated switching, and feature-flag disablement
 * - LayerPanel 3D controls (visibility, opacity, reorder, spacing, grid/border, isolate)
 * - Layer3DControlPanel (View Mode, Explode Factor, Edge filters, Camera presets/projection, Overlays)
 * - Selection synchronization, Saved Views round-trip, Workspace tab/context camera bookmarking
 * - WebGL unavailable / initialization failure safe fallback to 2D
 * - Light & Dark theme synchronization and CSS zero-hardcoded-color guardrail
 */
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { ReactFlowProvider } from '@xyflow/react';
import { GraphCanvas } from '../../src/components/GraphCanvas';
import { HierarchicalBlueprintWorkspace } from '../../src/components/HierarchicalBlueprintWorkspace';
import { NodeLayerStrip } from '../../src/components/InfraNode';
import { LayerPanel } from '../../src/components/LayerPanel';
import { computeDomainSignature, workspaceStore } from '../../src/state/workspaceStore';
import { applySavedViewToWorkspace, captureWorkspaceViewConfig } from '../../src/utils/viewConfig';
import type { ViewDefinitionItem } from '../../src/types/infratwin';
import {
  createEnterpriseDemoModel3D,
  DEMO_COMPONENT_TYPES_3D,
  DEMO_CUSTOM_LAYERS_3D,
  DEMO_CUSTOM_MEMBERSHIPS_3D,
  DEMO_RELATIONSHIP_TYPES_3D,
} from '../../src/features/layer3d/demoModel';
import { Layer3DViewport } from '../../src/features/layer3d/Layer3DViewport';
import { resolveGraphVisibility } from '../../src/utils/visibilityEngine';
import { resolveCrossLayerEdges } from '../../src/utils/crossLayerEdges';

let lastCapturedRfNodes: Array<{ id: string; position: { x: number; y: number } }> = [];

vi.mock('@xyflow/react', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@xyflow/react')>();
  return {
    ...actual,
    Background: () => <div data-testid="rf-bg" />,
    Controls: () => <div data-testid="rf-controls" />,
    MiniMap: () => <div data-testid="rf-minimap" />,
    useReactFlow: () => ({
      fitView: vi.fn(),
      getNodes: () => [],
      getEdges: () => [],
      screenToFlowPosition: ({ x, y }: { x: number; y: number }) => ({ x, y }),
    }),
    ReactFlow: ({
      nodes,
      children,
    }: {
      nodes?: Array<{ id: string; position: { x: number; y: number } }>;
      children?: ReactNode;
    }) => {
      if (nodes) lastCapturedRfNodes = nodes;
      return <div data-testid="rf-canvas-2d">{children}</div>;
    },
  };
});

// Mock WebGL2 support & engine cleanly inside jsdom so integration tests exercise real React lifecycle
const mockEngineDispose = vi.fn();
const mockEngineUpdateExplode = vi.fn();
const mockEngineUpdateOpacity = vi.fn();
const mockEngineUpdateHighlight = vi.fn();
const mockEngineUpdateSelectedLayer = vi.fn();
const mockEngineUpdateOverlay = vi.fn();
const mockEngineUploadScene = vi.fn();
const mockEngineSetTheme = vi.fn();
const mockEngineSetCamera = vi.fn();
const mockEnginePick = vi.fn();
let simulateWebGLSupported = true;

vi.mock('../../src/features/layer3d/webglEngine3d', () => {
  return {
    isWebGL2Supported: () => simulateWebGLSupported,
    readThemePaletteFromDom: () => ({
      isLight: document.documentElement.getAttribute('data-theme') === 'light',
      isHighContrast: false,
      canvasBg: [0.05, 0.07, 0.1],
      planeBase: [0.075, 0.11, 0.165],
      nodeBody: [0.1, 0.14, 0.2],
      selectedGlow: [0.22, 0.74, 0.97],
      hudText: '#e2eaf4',
      hudTextStrong: '#f8fafc',
      hudMuted: '#8ea3bc',
      hudGlass: 'rgba(13,21,34,0.9)',
      hudBorder: '#394d66',
      accentCss: '#38bdf8',
    }),
    Layer3DWebGLEngine: class MockEngine {
      private elevations = new Float32Array(32);
      resize = vi.fn();
      setTheme = mockEngineSetTheme;
      setGraphDetail = vi.fn();
      setCamera = mockEngineSetCamera;
      uploadScene = mockEngineUploadScene;
      updateExplodeFactorFast = mockEngineUpdateExplode;
      updateLayerOpacitiesFast = mockEngineUpdateOpacity;
      updateInteractionHighlightFast = mockEngineUpdateHighlight;
      updateSelectedLayerFast = mockEngineUpdateSelectedLayer;
      updateOverlayVisualsFast = mockEngineUpdateOverlay;
      getElevations = () => this.elevations;
      pickAtClientOffset = mockEnginePick;
      renderFrameNow = () => ({
        drawCalls: 4,
        renderedInstances: 24,
        renderedEdges: 26,
        renderedPlanes: 10,
        renderedLabels: 18,
        lastFrameMs: 1.4,
        sceneInitMs: 2.1,
        gpuBuffersAllocated: 9,
        gpuProgramsAllocated: 4,
        gpuVaosAllocated: 4,
      });
      dispose = mockEngineDispose;
    },
  };
});

function renderGraphCanvas(opts?: {
  onSelect?: (sel: { kind: 'node' | 'edge'; id: string } | null) => void;
  selection?: { kind: 'node' | 'edge'; id: string } | null;
}) {
  const model = createEnterpriseDemoModel3D();
  workspaceStore.syncDomain('twin-3d-it', 2, model, false);
  workspaceStore.setCustomMembershipsByUid(DEMO_CUSTOM_MEMBERSHIPS_3D);

  return {
    model,
    ...render(
      <ReactFlowProvider>
        <GraphCanvas
          tid="twin-3d-it"
          projectId="proj-3d"
          model={model}
          types={DEMO_COMPONENT_TYPES_3D}
          rtypes={DEMO_RELATIONSHIP_TYPES_3D}
          selection={opts?.selection ?? null}
          relKind="REQUIRES"
          groupByHost={false}
          revision={2}
          dirty={false}
          busy={false}
          graphState="Zapisano"
          liveAnalysis={null}
          activeImpact={null}
          templates={[]}
          onRelKindChange={vi.fn()}
          onToggleGroupByHost={vi.fn()}
          onSelect={opts?.onSelect ?? vi.fn()}
          onNodesPositionChange={vi.fn()}
          onConnectEdge={vi.fn()}
          onQuickAddPort={vi.fn()}
          onDropComponent={vi.fn()}
          onClearImpact={vi.fn()}
          onQuickStartTemplate={vi.fn()}
          onQuickStartEmptyVariant={vi.fn()}
          onOpenBlueprint={vi.fn()}
        />
      </ReactFlowProvider>
    ),
  };
}

describe('Experimental 3D Exploded Layer View - Integration & Regression Suite', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    simulateWebGLSupported = true;
    document.documentElement.setAttribute('data-theme', 'dark');
    workspaceStore.reset();
    workspaceStore.setLocale('pl');
  });

  afterEach(() => {
    cleanup();
  });

  it('starts in 2D mode by default, switches 2D <-> 3D repeatedly, disposes GPU resources, and allows disabling experimental 3D', async () => {
    const { model } = renderGraphCanvas();
    const sigBefore = computeDomainSignature(model);

    // Default startup MUST be 2D (no 3D viewport mounted)
    expect(screen.getByTestId('rf-canvas-2d')).toBeTruthy();
    expect(screen.queryByTestId('layer3d-viewport')).toBeNull();
    expect(screen.getByTestId('renderer-mode-switch')).toBeTruthy();

    // Switch to 3D
    fireEvent.click(screen.getByTestId('renderer-mode-3d'));
    await waitFor(() => {
      expect(screen.getByTestId('layer3d-viewport')).toBeTruthy();
    });
    expect(screen.queryByTestId('rf-canvas-2d')).toBeNull();

    // Repeated 3D <-> 2D switching disposes WebGL engine every time without crashing
    for (let i = 0; i < 3; i += 1) {
      fireEvent.click(screen.getByTestId('renderer-mode-2d'));
      await waitFor(() => expect(screen.getByTestId('rf-canvas-2d')).toBeTruthy());
      fireEvent.click(screen.getByTestId('renderer-mode-3d'));
      await waitFor(() => expect(screen.getByTestId('layer3d-viewport')).toBeTruthy());
    }
    expect(mockEngineDispose).toHaveBeenCalledTimes(3);

    // Disabling experimental feature flag reverts immediately to 2D and hides switcher
    act(() => {
      workspaceStore.setLayer3DEnabled(false);
    });
    await waitFor(() => expect(screen.getByTestId('rf-canvas-2d')).toBeTruthy());
    expect(screen.queryByTestId('renderer-mode-switch')).toBeNull();
    expect(computeDomainSignature(model)).toBe(sigBefore);
    expect(workspaceStore.getState().domain.dirty).toBe(false);
  });

  it('interacts with View Modes, Explode Factor, Edge Visibility, Camera Presets/Projection, Overlays, and Theme without mutating domain', async () => {
    const onSelect = vi.fn();
    const { model } = renderGraphCanvas({ onSelect });
    const sigBefore = computeDomainSignature(model);

    fireEvent.click(screen.getByTestId('renderer-mode-3d'));
    const viewport = await waitFor(() => screen.getByTestId('layer3d-viewport'));
    expect(viewport.getAttribute('data-view-mode')).toBe('exploded');

    // Explode Factor slider updates store + fast GPU uniform path
    const slider = screen.getByTestId('layer3d-explode-slider') as HTMLInputElement;
    fireEvent.change(slider, { target: { value: '92' } });
    expect(workspaceStore.getState().view.layer3d.explodeFactor).toBe(92);
    expect(mockEngineUpdateExplode).toHaveBeenCalled();

    // Switch Stacked, Isolated, Flattened
    fireEvent.click(screen.getByTestId('layer3d-mode-stacked'));
    expect(viewport.getAttribute('data-view-mode')).toBe('stacked');
    fireEvent.click(screen.getByTestId('layer3d-mode-isolated'));
    expect(viewport.getAttribute('data-view-mode')).toBe('isolated');
    expect(screen.getByTestId('layer3d-isolated-select')).toBeTruthy();
    fireEvent.click(screen.getByTestId('layer3d-mode-flattened'));
    expect(viewport.getAttribute('data-view-mode')).toBe('flattened');
    expect((screen.getByTestId('layer3d-explode-slider') as HTMLInputElement).disabled).toBe(true);

    // Camera presets & Orthographic projection
    fireEvent.click(screen.getByTestId('layer3d-proj-orthographic'));
    expect(viewport.getAttribute('data-camera-projection')).toBe('orthographic');
    fireEvent.click(screen.getByTestId('layer3d-preset-top'));
    expect(viewport.getAttribute('data-camera-preset')).toBe('top');

    // Floating 3D panel stays focused on 3D View Mode + Camera (Layers, Relationships & Overlays live in left-rail docks)
    expect(screen.queryByTestId('layer3d-open-layers-btn')).toBeNull();
    expect(screen.queryByTestId('layer3d-edge-mode-select')).toBeNull();
    expect(screen.queryByTestId('layer3d-edge-type-HOSTED_ON')).toBeNull();
    expect(screen.queryByTestId('layer3d-overlay-select')).toBeNull();

    // Edge visibility mode & per-type hide live in the unified RelationshipsPanel dock
    fireEvent.click(screen.getByTestId('toggle-relationships-panel-btn'));
    expect(screen.getByTestId('relationships-panel')).toBeTruthy();
    fireEvent.change(screen.getByTestId('relationships-edge-mode-select'), { target: { value: 'cross_layer' } });
    expect(workspaceStore.getState().view.edgeVisibilityMode).toBe('cross_layer');
    fireEvent.click(screen.getByTestId('relationships-type-toggle-HOSTED_ON'));
    expect(workspaceStore.getState().view.layer3d.hiddenEdgeTypes).toContain('HOSTED_ON');

    // Overlay selection lives in the unified OverlayPanel dock
    fireEvent.click(screen.getByTestId('toggle-overlay-panel-btn'));
    expect(screen.getByTestId('overlay-panel')).toBeTruthy();
    expect(screen.queryByTestId('relationships-panel')).toBeNull();
    fireEvent.click(screen.getByTestId('overlay-item-sec_vulnerabilities'));
    expect(workspaceStore.getState().view.activeOverlayKey).toBe('sec_vulnerabilities');

    // Picking a component on WebGL canvas synchronizes selection to studio shell
    mockEnginePick.mockReturnValue({
      node: { componentId: 'db-core', layerKey: 'data_storage', name: 'PostgreSQL-Orders' },
      layerKey: 'data_storage',
    });
    const canvas = screen.getByTestId('layer3d-webgl-canvas');
    fireEvent.pointerDown(canvas, { button: 0, clientX: 200, clientY: 200, pointerId: 1 });
    fireEvent.pointerUp(canvas, { button: 0, clientX: 200, clientY: 200, pointerId: 1 });
    expect(onSelect).toHaveBeenCalledWith({ kind: 'node', id: 'db-core' });

    // Light/Dark theme switch propagates to 3D viewport & engine
    act(() => {
      document.documentElement.setAttribute('data-theme', 'light');
      workspaceStore.setTheme('light');
    });
    expect(viewport.getAttribute('data-theme')).toBe('light');
    expect(mockEngineSetTheme).toHaveBeenCalled();

    expect(computeDomainSignature(model)).toBe(sigBefore);
    expect(workspaceStore.getState().domain.dirty).toBe(false);
  });

  it('safely falls back to 2D with visible notice when WebGL2 is unavailable', async () => {
    simulateWebGLSupported = false;
    renderGraphCanvas();

    fireEvent.click(screen.getByTestId('renderer-mode-3d'));
    await waitFor(() => {
      expect(screen.getByTestId('rf-canvas-2d')).toBeTruthy();
      expect(screen.getByTestId('webgl-fallback-notice')).toBeTruthy();
    });
    expect(workspaceStore.getState().view.layer3d.renderMode).toBe('2d');
    expect(workspaceStore.getState().view.layer3d.webglFallbackReason).toBeTruthy();
  });

  it('exposes 3D layer reorder, opacity, spacing, grid, border, and isolate controls in LayerPanel ONLY in 3D mode', () => {
    const counts = new Map<string, number>([
      ['physical_infrastructure', 2],
      ['network', 4],
      ['applications_services', 3],
      ['custom-pci-zone', 3],
    ]);
    const onFitLayer = vi.fn();

    // In 2D mode: zero 3D controls rendered (regression guard)
    const { rerender } = render(
      <LayerPanel layerCounts={counts} rtypes={DEMO_RELATIONSHIP_TYPES_3D} onClose={vi.fn()} is3DMode={false} />
    );
    expect(screen.queryByTestId('layer3d-move-up-network')).toBeNull();
    expect(screen.queryByTestId('layer-row-custom-pci-zone')).toBeNull();

    // In 3D mode: custom layers + top-down stack order + visible-only reorder + 3D-scoped opacity
    rerender(
      <LayerPanel
        layerCounts={counts}
        rtypes={DEMO_RELATIONSHIP_TYPES_3D}
        onClose={vi.fn()}
        is3DMode={true}
        customLayers={DEMO_CUSTOM_LAYERS_3D}
        onFitLayer3D={onFitLayer}
      />
    );
    expect(screen.getByTestId('layer-row-custom-pci-zone')).toBeTruthy();
    // Topmost displayed layer disables Move Up; bottommost disables Move Down
    expect((screen.getByTestId('layer3d-move-up-custom-pci-zone') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('layer3d-move-down-physical_infrastructure') as HTMLButtonElement).disabled).toBe(true);

    // Moving 'network' UP immediately swaps past empty hidden layers to sit above 'applications_services'
    const getVisibleRowKeys = () =>
      Array.from(document.querySelectorAll('[data-testid^="layer-row-"]')).map((el) =>
        el.getAttribute('data-testid')?.replace('layer-row-', '')
      );
    const beforeRows = getVisibleRowKeys();
    fireEvent.click(screen.getByTestId('layer3d-move-up-network'));
    const afterRows = getVisibleRowKeys();
    expect(afterRows.indexOf('network')).toBeLessThan(beforeRows.indexOf('network'));

    fireEvent.click(screen.getByTestId('layer3d-opts-network'));
    expect(screen.getByTestId('layer3d-details-network')).toBeTruthy();
    fireEvent.change(screen.getByTestId('layer3d-opacity-network'), { target: { value: '55' } });
    // H1: Opacity stays 3D-scoped (never leaks into 2D view.layerOpacity!)
    expect(workspaceStore.getState().view.layer3d.layerOpacityOverrides.network).toBeCloseTo(0.55, 2);
    expect(workspaceStore.getState().view.layerOpacity.network).toBeUndefined();
    fireEvent.change(screen.getByTestId('layer3d-spacing-network'), { target: { value: '1.8' } });
    expect(workspaceStore.getState().view.layer3d.layerSpacingOverrides.network).toBeCloseTo(1.8, 2);
    fireEvent.click(screen.getByTestId('layer3d-grid-network'));
    expect(workspaceStore.getState().view.layer3d.layerShowGrid.network).toBe(false);
    fireEvent.click(screen.getByTestId('layer3d-border-network'));
    expect(workspaceStore.getState().view.layer3d.layerShowBorder.network).toBe(false);
    fireEvent.click(screen.getByTestId('layer3d-fit-btn-network'));
    expect(onFitLayer).toHaveBeenCalledWith('network');
    fireEvent.click(screen.getByTestId('layer3d-isolate-btn-network'));
    expect(workspaceStore.getState().view.layer3d.viewMode).toBe('isolated');
    expect(workspaceStore.getState().view.layer3d.isolatedLayerKey).toBe('network');
  });

  it('preserves 3D camera per workspace context across tab switches and round-trips Saved Views without domain mutation', () => {
    const model = createEnterpriseDemoModel3D();
    const typeMap = new Map(DEMO_COMPONENT_TYPES_3D.map((t) => [`${t.key}@${t.version}`, t]));
    const vis = resolveGraphVisibility(model.components, typeMap, {
      layerVisibility: {},
      layerOpacity: {},
      strictExcludeLayers: {},
      layerLocks: {},
      soloLayerKeys: [],
      soloOthersMode: 'ghost',
      multiLayerPolicy: 'union',
      multiLayerLockPolicy: 'any_locked',
      globalGhostOpacity: 0.28,
      elementOpacity: { components: 1, edges: 1, labels: 1 },
      dimUnselected: false,
      selectedComponentIds: new Set(),
      overrideHiddenComponentIds: new Set(),
      tempRevealedComponentIds: new Set(),
      tempRevealedLayerKeys: new Set(),
      masterFilter: { searchQuery: '', categories: [], onlyWarnings: false, onlyWithCves: false },
      warningNodeIds: new Set(),
      cveNodeIds: new Set(),
    });
    const edges = resolveCrossLayerEdges({
      relationships: model.relationships,
      componentsById: new Map(model.components.map((c) => [c.id, c])),
      visibilityByNode: vis,
      edgeMode: 'all',
      selectedEdgeTypes: new Set(),
      selectedComponentIds: new Set(),
      edgeOpacity: 1,
      labelOpacity: 1,
      ghostOpacity: 0.28,
    });
    const layoutMap = new Map(model.components.map((c) => [c.id, c.layout]));

    workspaceStore.syncDomain('twin-tab', 1, model, false);
    workspaceStore.setRenderMode('3d');
    workspaceStore.setExplodeFactor(82);
    workspaceStore.setCamera3DProjection('orthographic');
    workspaceStore.setCamera3DState(
      { yaw: 1.2, pitch: 0.7, distance: 40, target: [2, 4, -1], orthoZoom: 18 },
      'proj:twin-tab:architecture',
      'free'
    );

    const captured = captureWorkspaceViewConfig(workspaceStore.getState().view);
    expect(captured.layer3d?.render_mode).toBe('3d');
    expect(captured.layer3d?.explode_factor).toBe(82);

    // Switch context & reset, then restore Saved View
    workspaceStore.resetView();
    const saved: ViewDefinitionItem = {
      id: 'v-3d',
      project_id: 'proj',
      twin_id: 'twin-tab',
      key: 'exploded-arch',
      name: 'Exploded Architecture',
      view_mode: 'live',
      perspective: 'custom',
      scope: 'private',
      owner_user_id: 'u1',
      snapshot_id: null,
      simulation_run_id: null,
      description: '',
      config: captured as unknown as Record<string, unknown>,
      view_version: 1,
      is_default: false,
    };
    applySavedViewToWorkspace(saved);
    expect(workspaceStore.getState().view.layer3d.explodeFactor).toBe(82);
    expect(workspaceStore.getState().view.layer3d.cameraProjection).toBe('orthographic');
    expect(workspaceStore.getState().view.layer3d.cameraState.yaw).toBeCloseTo(1.2, 4);

    // Mount viewport for context A, then switch context B and back to A
    const { rerender } = render(
      <Layer3DViewport
        contextKey="proj:twin-tab:architecture"
        components={model.components}
        relationships={model.relationships}
        resolvedEdges={edges.edges}
        typeMap={typeMap}
        rtypes={DEMO_RELATIONSHIP_TYPES_3D}
        visibilityByNode={vis}
        liveLayoutById={layoutMap}
        selection={null}
        onSelect={vi.fn()}
        activeOverlayEval={null}
        graphDetail="standard"
      />
    );
    rerender(
      <Layer3DViewport
        contextKey="proj:twin-tab:security"
        components={model.components}
        relationships={model.relationships}
        resolvedEdges={edges.edges}
        typeMap={typeMap}
        rtypes={DEMO_RELATIONSHIP_TYPES_3D}
        visibilityByNode={vis}
        liveLayoutById={layoutMap}
        selection={null}
        onSelect={vi.fn()}
        activeOverlayEval={null}
        graphDetail="standard"
      />
    );
    rerender(
      <Layer3DViewport
        contextKey="proj:twin-tab:architecture"
        components={model.components}
        relationships={model.relationships}
        resolvedEdges={edges.edges}
        typeMap={typeMap}
        rtypes={DEMO_RELATIONSHIP_TYPES_3D}
        visibilityByNode={vis}
        liveLayoutById={layoutMap}
        selection={null}
        onSelect={vi.fn()}
        activeOverlayEval={null}
        graphDetail="standard"
      />
    );
    expect(workspaceStore.getState().view.layer3d.cameraState.yaw).toBeCloseTo(1.2, 4);
    expect(workspaceStore.getState().domain.dirty).toBe(false);
  });

  it('CSS tokenization guardrail: layer3d.css, workspaceDocks.css, semanticZoom.css, and workspace-chrome.css contain zero hardcoded color literals', async () => {
    const fsModuleName = 'node:' + 'fs';
    const pathModuleName = 'node:' + 'path';
    const nodeFs = (await import(/* @vite-ignore */ fsModuleName)) as {
      readFileSync: (filePath: string, encoding: string) => string;
    };
    const nodePath = (await import(/* @vite-ignore */ pathModuleName)) as {
      resolve: (...segments: string[]) => string;
    };
    for (const relPath of [
      'src/styles/layer3d.css',
      'src/styles/workspaceDocks.css',
      'src/styles/semanticZoom.css',
      'src/styles/workspace-chrome.css',
    ]) {
      const css = nodeFs.readFileSync(nodePath.resolve(relPath), 'utf8');
      expect(css.length).toBeGreaterThan(300);
      expect(css.match(/#[0-9a-fA-F]{3,8}\b/g) ?? []).toEqual([]);
      expect(css.match(/rgba?\([^)]+\)/g) ?? []).toEqual([]);
      expect(css.match(/hsla?\([^)]+\)/g) ?? []).toEqual([]);
    }
  });

  it('H2 regression: Explode, Opacity, Spacing, Selection, and node-only Overlays use GPU fast paths WITHOUT triggering uploadScene', async () => {
    renderGraphCanvas();
    fireEvent.click(screen.getByTestId('renderer-mode-3d'));
    await waitFor(() => screen.getByTestId('layer3d-viewport'));

    // Clear initial mount calls
    mockEngineUploadScene.mockClear();
    mockEngineUpdateExplode.mockClear();
    mockEngineUpdateOpacity.mockClear();
    mockEngineUpdateHighlight.mockClear();
    mockEngineUpdateOverlay.mockClear();

    // Drag Explode Factor
    fireEvent.change(screen.getByTestId('layer3d-explode-slider'), { target: { value: '88' } });
    // Adjust 3D Opacity & Spacing
    act(() => {
      workspaceStore.setLayer3DOpacity('network', 0.45);
      workspaceStore.setLayer3DSpacing('network', 1.75);
      workspaceStore.setSelectedLayer3DKey('network');
      workspaceStore.setActiveOverlayKey('finops_cost');
    });

    expect(mockEngineUploadScene).not.toHaveBeenCalled();
    expect(mockEngineUpdateExplode).toHaveBeenCalled();
    expect(mockEngineUpdateOpacity).toHaveBeenCalled();
    expect(mockEngineUpdateSelectedLayer).toHaveBeenCalledWith('network');
    expect(mockEngineUpdateOverlay).toHaveBeenCalled();
  });

  it('C5/H6/H10/H11/H12 regression: Saved Views 2D<->3D symmetry, Saved 3D camera protection, unmount/remount Ortho persistence, keyboard guard, and edge reset on 2D return', async () => {
    const { unmount } = renderGraphCanvas();
    fireEvent.click(screen.getByTestId('renderer-mode-3d'));
    const viewport = await waitFor(() => screen.getByTestId('layer3d-viewport'));

    // H6: Switch to Orthographic, unmount (simulating workspace tab switch), remount -> Orthographic survives!
    fireEvent.click(screen.getByTestId('layer3d-proj-orthographic'));
    expect(workspaceStore.getState().view.layer3d.cameraProjection).toBe('orthographic');
    unmount();
    renderGraphCanvas();
    const remountedViewport = await waitFor(() => screen.getByTestId('layer3d-viewport'));
    expect(remountedViewport.getAttribute('data-camera-projection')).toBe('orthographic');

    // H12: Ctrl+R and Ctrl+F MUST NOT hijack browser shortcuts
    const camBeforeCtrl = { ...workspaceStore.getState().view.layer3d.cameraState };
    const ctrlREvt = new KeyboardEvent('keydown', { key: 'r', ctrlKey: true, bubbles: true, cancelable: true });
    remountedViewport.dispatchEvent(ctrlREvt);
    expect(ctrlREvt.defaultPrevented).toBe(false);
    expect(workspaceStore.getState().view.layer3d.cameraState).toEqual(camBeforeCtrl);

    // M2: Wheel with deltaY === 0 does NOT zoom camera
    const canvas = screen.getByTestId('layer3d-webgl-canvas');
    const distBeforeWheel = workspaceStore.getState().view.layer3d.cameraState.distance;
    act(() => {
      canvas.dispatchEvent(new WheelEvent('wheel', { deltaY: 0, deltaX: 40, cancelable: true }));
    });
    expect(workspaceStore.getState().view.layer3d.cameraState.distance).toBe(distBeforeWheel);

    // M3: pointercancel clears dragging state cleanly
    fireEvent.pointerDown(canvas, { button: 0, clientX: 100, clientY: 100, pointerId: 7 });
    expect(canvas.className).toContain('is-dragging');
    fireEvent.pointerCancel(canvas, { pointerId: 7 });
    expect(canvas.className).not.toContain('is-dragging');

    // H11: Switching 3D -> 2D resets 3D-only edge mode ('cross_layer') to 'all'
    act(() => {
      workspaceStore.setEdgeVisibilityMode('cross_layer');
      workspaceStore.setRenderMode('2d');
    });
    expect(workspaceStore.getState().view.edgeVisibilityMode).toBe('all');

    // C5 & H12: Applying a Saved 3D View with Top+Ortho and extreme coordinates clamps safely & is NOT clobbered on mount
    const hostileSaved3D: ViewDefinitionItem = {
      id: 'v-hostile-3d',
      project_id: 'proj-3d',
      twin_id: 'twin-3d-it',
      key: 'top-ortho',
      name: 'Top Ortho',
      view_mode: 'live',
      perspective: 'custom',
      scope: 'private',
      owner_user_id: 'u1',
      snapshot_id: null,
      simulation_run_id: null,
      description: '',
      config: {
        schema_version: '1.0',
        active_preset_key: null,
        layer_visibility: {},
        solo_layer_keys: [],
        active_overlay_key: null,
        edge_visibility_mode: 'all',
        selected_edge_types: [],
        group_by_host: false,
        layer3d: {
          render_mode: '3d',
          view_mode: 'exploded',
          explode_factor: 75,
          isolated_layer_key: null,
          layer_order: ['network', 'network', 'data_storage'],
          camera_projection: 'orthographic',
          camera_preset: 'top',
          camera_state: {
            yaw: 0,
            pitch: 1.5,
            distance: -500, // hostile negative distance -> clamped to MIN_DISTANCE
            target: [1e40, 0, 0], // hostile target -> clamped to MAX_TARGET_ABS
            orthoZoom: 22,
          },
        },
      },
      view_version: 1,
      is_default: false,
    };
    act(() => {
      applySavedViewToWorkspace(hostileSaved3D);
    });
    await waitFor(() => screen.getByTestId('layer3d-viewport'));
    const l3AfterSaved = workspaceStore.getState().view.layer3d;
    expect(l3AfterSaved.cameraPreset).toBe('top');
    expect(l3AfterSaved.cameraProjection).toBe('orthographic');
    expect(l3AfterSaved.cameraState.distance).toBeGreaterThanOrEqual(3.5);
    expect(Math.abs(l3AfterSaved.cameraState.target[0])).toBeLessThanOrEqual(25_000);
    expect(l3AfterSaved.layerOrder).toEqual(['network', 'data_storage']);

    // C5: Applying a 2D Saved View (no layer3d) while in 3D returns cleanly to 2D
    const saved2D: ViewDefinitionItem = {
      ...hostileSaved3D,
      id: 'v-2d',
      key: 'standard-2d',
      name: 'Standard 2D',
      config: {
        schema_version: '1.0',
        active_preset_key: null,
        layer_visibility: {},
        solo_layer_keys: [],
        active_overlay_key: null,
        edge_visibility_mode: 'all',
        selected_edge_types: [],
        group_by_host: false,
      },
    };
    act(() => {
      applySavedViewToWorkspace(saved2D);
    });
    expect(workspaceStore.getState().view.layer3d.renderMode).toBe('2d');

    // H10: Project switch invalidates stale layer3d overrides, primary-only flag, edge filters & cameraByContext
    act(() => {
      workspaceStore.setIsolatedLayerKey('network');
      workspaceStore.setShowOnlyPrimaryLayer(true);
      workspaceStore.setEdgeVisibilityMode('cross_layer');
      workspaceStore.invalidateWorkspacePreferences();
    });
    expect(workspaceStore.getState().view.layer3d.isolatedLayerKey).toBeNull();
    expect(workspaceStore.getState().view.layer3d.cameraByContext).toEqual({});
    expect(workspaceStore.getState().view.showOnlyPrimaryLayer).toBe(false);
    expect(workspaceStore.getState().view.edgeVisibilityMode).toBe('all');
  });

  it('Live UX fixes: instant camera preset clear on drag, 3D joystick, no stuck-pressed layer, compact overlay legend, fixed-slot layer icons & Proxmox negative Y movement', async () => {
    renderGraphCanvas();
    fireEvent.click(screen.getByTestId('renderer-mode-3d'));
    await waitFor(() => screen.getByTestId('layer3d-viewport'));

    // 1. Camera preset highlight clears IMMEDIATELY on pointerMove (before pointerUp!)
    fireEvent.click(screen.getByTestId('layer3d-preset-top'));
    expect(screen.getByTestId('layer3d-preset-top')).toHaveAttribute('aria-pressed', 'true');
    const glCanvas = screen.getByTestId('layer3d-webgl-canvas');
    fireEvent(glCanvas, new MouseEvent('pointerdown', { bubbles: true, button: 0, clientX: 200, clientY: 200 }));
    fireEvent(glCanvas, new MouseEvent('pointermove', { bubbles: true, clientX: 230, clientY: 215 }));
    expect(workspaceStore.getState().view.layer3d.cameraPreset).toBe('free');
    expect(screen.getByTestId('layer3d-preset-top')).toHaveAttribute('aria-pressed', 'false');
    fireEvent(glCanvas, new MouseEvent('pointerup', { bubbles: true, clientX: 230, clientY: 215 }));

    // 2. 3D Camera Joystick orbits/pans, zooms, and clears preset immediately
    fireEvent.click(screen.getByTestId('layer3d-preset-front'));
    expect(screen.getByTestId('layer3d-preset-front')).toHaveAttribute('aria-pressed', 'true');
    const joystick = screen.getByTestId('layer3d-camera-joystick');
    vi.spyOn(joystick, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      width: 72,
      height: 72,
      right: 72,
      bottom: 72,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });
    mockEngineSetCamera.mockClear();
    fireEvent(joystick, new MouseEvent('pointerdown', { bubbles: true, button: 0, clientX: 60, clientY: 36 }));
    expect(workspaceStore.getState().view.layer3d.cameraPreset).toBe('free');
    expect(joystick.className).toContain('is-dragging');
    expect(mockEngineSetCamera).toHaveBeenCalled();
    // Window blur (e.g. Alt-Tab) must immediately stop active joystick drag loop without leaking
    act(() => {
      window.dispatchEvent(new Event('blur'));
    });
    expect(joystick.className).not.toContain('is-dragging');

    // Zoom buttons preserve active preset (consistent with mouse-wheel zoom)
    fireEvent.click(screen.getByTestId('layer3d-preset-top'));
    expect(workspaceStore.getState().view.layer3d.cameraPreset).toBe('top');
    const distBefore = workspaceStore.getState().view.layer3d.cameraState.distance;
    fireEvent.click(screen.getByTestId('layer3d-zoom-in-btn'));
    expect(workspaceStore.getState().view.layer3d.cameraState.distance).toBeLessThan(distBefore);
    expect(workspaceStore.getState().view.layer3d.cameraPreset).toBe('top');
    fireEvent.click(screen.getByTestId('layer3d-joystick-mode-pan'));
    expect(screen.getByTestId('layer3d-joystick-mode-pan')).toHaveAttribute('aria-pressed', 'true');

    // 3. Opening LayerPanel 3D options does NOT stick selectedLayerKey on applications_services
    act(() => {
      workspaceStore.setSelectedLayer3DKey(null);
      workspaceStore.setLayerPanelOpen(true);
    });
    const optsBtn = screen.getByTestId('layer3d-opts-applications_services');
    fireEvent.click(optsBtn);
    expect(workspaceStore.getState().view.layer3d.selectedLayerKey).toBeNull();
    expect(screen.getByTestId('layer-row-applications_services').className).not.toContain('is-selected');

    // Spacing reset button appears when spacing != 1.0 and resets cleanly
    fireEvent.change(screen.getByTestId('layer3d-spacing-applications_services'), { target: { value: '2.2' } });
    expect(workspaceStore.getState().view.layer3d.layerSpacingOverrides.applications_services).toBeCloseTo(2.2, 2);
    fireEvent.click(screen.getByTestId('layer3d-spacing-reset-applications_services'));
    expect(workspaceStore.getState().view.layer3d.layerSpacingOverrides.applications_services).toBeCloseTo(1.0, 2);

    // 4. Compact redesigned Overlay Legend starts collapsed in 3D and expands neatly into a structured list
    act(() => {
      workspaceStore.setActiveOverlayKey('finops_cost');
    });
    const legendBar = screen.getByTestId('canvas-overlay-legend-bar');
    expect(legendBar.className).toContain('is-3d');
    expect(legendBar.querySelector('.canvas-overlay-legend-list')).toBeNull();
    fireEvent.click(legendBar.querySelector('.canvas-overlay-legend-trigger')!);
    expect(legendBar.querySelector('.canvas-overlay-legend-list')).not.toBeNull();

    // 5. Returning to 2D clears any selected 3D layer
    act(() => {
      workspaceStore.setSelectedLayer3DKey('network');
      workspaceStore.setRenderMode('2d');
    });
    expect(workspaceStore.getState().view.layer3d.selectedLayerKey).toBeNull();

    // 6. Always-visible subtle fixed-slot layer icons preserve slot positions on hide/ghost/opacity
    cleanup();
    const { container: stripContainer } = render(
      <NodeLayerStrip
        nodeId="multi-1"
        indicators={[
          { key: 'builtin:network', layerKey: 'network', label: 'Sieć', icon: 'network', color: '#0ea5e9', mode: 'hidden', opacity: 1 },
          { key: 'builtin:applications_services', layerKey: 'applications_services', label: 'Aplikacje', icon: 'app-window', color: '#10b981', mode: 'ghost', opacity: 0.7 },
          { key: 'builtin:data_storage', layerKey: 'data_storage', label: 'Dane', icon: 'database', color: '#f59e0b', mode: 'visible', opacity: 0.5 },
        ]}
      />
    );
    const slots = stripContainer.querySelectorAll('.node-layer-slot');
    expect(slots).toHaveLength(3); // Fixed 3 slots — hidden slot stays in DOM to prevent layout shift!
    expect(screen.getByTestId('node-layer-slot-multi-1-network').className).toContain('is-hidden');
    expect(screen.getByTestId('node-layer-slot-multi-1-network')).toHaveAttribute('aria-hidden', 'true');
    expect(screen.getByTestId('node-layer-slot-multi-1-applications_services').className).toContain('is-ghost');
    expect(screen.getByTestId('node-layer-slot-multi-1-data_storage').className).toContain('is-visible');
    expect(Number(screen.getByTestId('node-layer-slot-multi-1-data_storage').style.opacity)).toBeLessThan(0.5);

    // 7. Proxmox internal resources allow moving inserted blocks upward into y <= 0 and x <= 0 with zero snap-back
    cleanup();
    lastCapturedRfNodes = [];
    const proxmoxModel = {
      schema_version: '0.1' as const,
      components: [
        {
          id: 'pve-1',
          name: 'Proxmox VE 01',
          type_key: 'proxmox',
          type_version: 1,
          properties: {},
          layout: { x: 100, y: 100 },
        },
        {
          id: 'vm-up',
          name: 'VM Moved Up',
          type_key: 'virtual_machine',
          type_version: 1,
          parent_id: 'pve-1',
          properties: {},
          layout: { x: 260, y: -140 },
        },
        {
          id: 'lxc-zero',
          name: 'LXC At Origin Left',
          type_key: 'proxmox_lxc',
          type_version: 1,
          parent_id: 'pve-1',
          properties: {},
          layout: { x: -80, y: 0 },
        },
      ],
      relationships: [],
    };
    const pveTypes = [
      { key: 'proxmox', version: 1, label: 'Proxmox VE', category: 'Compute', resource_role: 'provider' as const, blueprint_domain: 'proxmox', schema: { properties: {} } },
      { key: 'virtual_machine', version: 1, label: 'VM', category: 'Compute', resource_role: 'consumer' as const, hierarchy_rules: { allowed_parent_types: ['proxmox'] }, schema: { properties: {} } },
      { key: 'proxmox_lxc', version: 1, label: 'LXC', category: 'Platform', resource_role: 'consumer' as const, hierarchy_rules: { allowed_parent_types: ['proxmox'] }, schema: { properties: {} } },
    ];
    render(
      <HierarchicalBlueprintWorkspace
        parentNode={proxmoxModel.components[0]}
        parentType={pveTypes[0]}
        draftModel={proxmoxModel}
        allTypes={pveTypes}
        relationshipTypes={[]}
        vulnMatch={null}
        hasLegacyBlueprintToMigrate={false}
        onChangeDraftModel={vi.fn()}
      />
    );
    const vmNode = lastCapturedRfNodes.find((n) => n.id === 'vm-up');
    const lxcNode = lastCapturedRfNodes.find((n) => n.id === 'lxc-zero');
    expect(vmNode?.position).toEqual({ x: 260, y: -140 });
    expect(lxcNode?.position).toEqual({ x: -80, y: 0 });
  });

  it('syncs Isolated mode with the currently selected layer or selected component layer', async () => {
    renderGraphCanvas({ selection: { kind: 'node', id: 'db-core' } });
    fireEvent.click(screen.getByTestId('renderer-mode-3d'));
    await waitFor(() => screen.getByTestId('layer3d-viewport'));

    // 1. With component 'db-core' selected (primary layer: data_storage), clicking Isolated isolates data_storage
    fireEvent.click(screen.getByTestId('layer3d-mode-isolated'));
    expect(workspaceStore.getState().view.layer3d.isolatedLayerKey).toBe('data_storage');
    expect((screen.getByTestId('layer3d-isolated-select') as HTMLSelectElement).value).toBe('data_storage');

    // 2. Switching selected layer while already in Isolated mode immediately updates isolatedLayerKey
    act(() => {
      workspaceStore.setSelectedLayer3DKey('network');
    });
    expect(workspaceStore.getState().view.layer3d.isolatedLayerKey).toBe('network');
    expect((screen.getByTestId('layer3d-isolated-select') as HTMLSelectElement).value).toBe('network');

    // 3. Returning to Exploded, selecting a different layer, and clicking Isolated again uses the newly selected layer
    fireEvent.click(screen.getByTestId('layer3d-mode-exploded'));
    act(() => {
      workspaceStore.setSelectedLayer3DKey('applications_services');
    });
    fireEvent.click(screen.getByTestId('layer3d-mode-isolated'));
    expect(workspaceStore.getState().view.layer3d.isolatedLayerKey).toBe('applications_services');
    expect((screen.getByTestId('layer3d-isolated-select') as HTMLSelectElement).value).toBe('applications_services');
  });

  it('inverts 3D mouse Orbit/Pan buttons symmetrically when switching between Orbit and Pan modes', async () => {
    renderGraphCanvas();
    fireEvent.click(screen.getByTestId('renderer-mode-3d'));
    const viewport = await waitFor(() => screen.getByTestId('layer3d-viewport'));
    const glCanvas = screen.getByTestId('layer3d-webgl-canvas');

    vi.spyOn(glCanvas, 'getBoundingClientRect').mockReturnValue({
      left: 0,
      top: 0,
      width: 800,
      height: 520,
      right: 800,
      bottom: 520,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });

    const dragCanvas = (button: number, shiftKey = false) => {
      fireEvent(
        glCanvas,
        new MouseEvent('pointerdown', { bubbles: true, button, shiftKey, clientX: 200, clientY: 200 })
      );
      fireEvent(
        glCanvas,
        new MouseEvent('pointermove', { bubbles: true, button, shiftKey, clientX: 260, clientY: 230 })
      );
      fireEvent(
        glCanvas,
        new MouseEvent('pointerup', { bubbles: true, button, shiftKey, clientX: 260, clientY: 230 })
      );
    };

    // 1. Default Orbit mode: LMB orbits (yaw/pitch change, target unchanged), RMB pans (target changes, yaw/pitch unchanged)
    expect(viewport.getAttribute('data-camera-nav-mode')).toBe('orbit');
    expect(glCanvas.className).not.toContain('is-pan-mode');

    const cam0 = {
      ...workspaceStore.getState().view.layer3d.cameraState,
      target: [...workspaceStore.getState().view.layer3d.cameraState.target],
    };
    dragCanvas(0);
    const camAfterLmbOrbit = workspaceStore.getState().view.layer3d.cameraState;
    expect(camAfterLmbOrbit.yaw).not.toBeCloseTo(cam0.yaw, 3);
    expect(camAfterLmbOrbit.target).toEqual(cam0.target);

    const camBeforeRmbPan = {
      ...camAfterLmbOrbit,
      target: [...camAfterLmbOrbit.target],
    };
    dragCanvas(2);
    const camAfterRmbPan = workspaceStore.getState().view.layer3d.cameraState;
    expect(camAfterRmbPan.yaw).toBeCloseTo(camBeforeRmbPan.yaw, 5);
    expect(camAfterRmbPan.pitch).toBeCloseTo(camBeforeRmbPan.pitch, 5);
    expect(camAfterRmbPan.target).not.toEqual(camBeforeRmbPan.target);

    // 2. Switch to Pan mode: LMB pans, RMB & Shift+LMB orbit
    fireEvent.click(screen.getByTestId('layer3d-joystick-mode-pan'));
    expect(workspaceStore.getState().view.layer3d.cameraNavMode).toBe('pan');
    expect(viewport.getAttribute('data-camera-nav-mode')).toBe('pan');
    expect(glCanvas.className).toContain('is-pan-mode');

    const camBeforeLmbPan = {
      ...workspaceStore.getState().view.layer3d.cameraState,
      target: [...workspaceStore.getState().view.layer3d.cameraState.target],
    };
    dragCanvas(0);
    const camAfterLmbPan = workspaceStore.getState().view.layer3d.cameraState;
    expect(camAfterLmbPan.yaw).toBeCloseTo(camBeforeLmbPan.yaw, 5);
    expect(camAfterLmbPan.pitch).toBeCloseTo(camBeforeLmbPan.pitch, 5);
    expect(camAfterLmbPan.target).not.toEqual(camBeforeLmbPan.target);

    const camBeforeRmbOrbit = {
      ...camAfterLmbPan,
      target: [...camAfterLmbPan.target],
    };
    dragCanvas(2);
    const camAfterRmbOrbit = workspaceStore.getState().view.layer3d.cameraState;
    expect(camAfterRmbOrbit.yaw).not.toBeCloseTo(camBeforeRmbOrbit.yaw, 3);
    expect(camAfterRmbOrbit.target).toEqual(camBeforeRmbOrbit.target);

    const camBeforeShiftLmbOrbit = {
      ...camAfterRmbOrbit,
      target: [...camAfterRmbOrbit.target],
    };
    dragCanvas(0, true);
    const camAfterShiftLmbOrbit = workspaceStore.getState().view.layer3d.cameraState;
    expect(camAfterShiftLmbOrbit.yaw).not.toBeCloseTo(camBeforeShiftLmbOrbit.yaw, 3);
    expect(camAfterShiftLmbOrbit.target).toEqual(camBeforeShiftLmbOrbit.target);

    // 3. Clicking Orbit restores default LMB = Orbit, RMB = Pan
    fireEvent.click(screen.getByTestId('layer3d-joystick-mode-orbit'));
    expect(workspaceStore.getState().view.layer3d.cameraNavMode).toBe('orbit');
    expect(viewport.getAttribute('data-camera-nav-mode')).toBe('orbit');
    expect(glCanvas.className).not.toContain('is-pan-mode');

    const camBeforeRestoredOrbit = {
      ...workspaceStore.getState().view.layer3d.cameraState,
      target: [...workspaceStore.getState().view.layer3d.cameraState.target],
    };
    dragCanvas(0);
    const camAfterRestoredOrbit = workspaceStore.getState().view.layer3d.cameraState;
    expect(camAfterRestoredOrbit.yaw).not.toBeCloseTo(camBeforeRestoredOrbit.yaw, 3);
    expect(camAfterRestoredOrbit.target).toEqual(camBeforeRestoredOrbit.target);
  });
});
