import { act, fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { GraphContextMenu } from '../../src/components/GraphContextMenu';
import { LayerPanel } from '../../src/components/LayerPanel';
import { ProjectExplorer } from '../../src/components/ProjectExplorer';
import { SettingsModal } from '../../src/components/SettingsModal';
import { VirtualList } from '../../src/components/VirtualList';
import { WorkspaceContextBar } from '../../src/components/WorkspaceContextBar';
import { WorkspaceSwitcher } from '../../src/components/WorkspaceSwitcher';
import {
  EN_MESSAGES,
  PL_MESSAGES,
  formatCurrencyLocale,
  formatDateLocale,
  formatNumberLocale,
  formatUnitLocale,
  translate,
} from '../../src/i18n';
import {
  computeDomainSignature,
  computeVisualTopologySignature,
  workspaceStore,
} from '../../src/state/workspaceStore';
import type {
  AttackSimulationResult,
  ComponentNode,
  ComponentTypeDef,
  InfraModel,
  RelationshipTypeDef,
} from '../../src/types/infratwin';
import { computeBuiltinLayerCounts } from '../../src/utils/builtinLayers';
import {
  BUILTIN_WORKSPACES_FALLBACK,
  resolveDefaultWorkspaceClient,
} from '../../src/utils/builtinWorkspaces';
import { computeLocalParentRollups } from '../../src/utils/hierarchy';
import { adaptAttackResultToContract } from '../../src/utils/simulationContract';
import { buildSimulationTimelineIndex, getTimelineSnapshotAtStep } from '../../src/utils/simulationTimeline';
import {
  PALETTE_SEVERITY_TOKENS,
  applyThemeAttributesToDocument,
  mapColorForPalette,
  mapOverlayEvaluationForPalette,
} from '../../src/utils/themeTokens';
import { getDeleteSelectionLockError } from '../../src/hooks/useModelEditLock';
import { evaluateBuiltinOverlay } from '../../src/utils/overlayEngine';
import { resolveComponentVisibility } from '../../src/utils/visibilityEngine';

vi.mock('../../src/api/client', () => ({
  api: {
    getEffectiveSettings: vi.fn().mockRejectedValue(new Error('offline-fallback')),
    upsertSettingEntry: vi.fn().mockResolvedValue({}),
    deleteSettingEntry: vi.fn().mockResolvedValue(undefined),
  },
}));

const TYPES: ComponentTypeDef[] = [
  {
    key: 'linux_server',
    version: 1,
    label: 'Linux Server',
    category: 'Compute',
    resource_role: 'provider',
    schema: { properties: {} },
  },
  {
    key: 'nginx_proxy',
    version: 1,
    label: 'Nginx Proxy',
    category: 'Network',
    resource_role: 'consumer',
    schema: { properties: {} },
  },
  {
    key: 'postgresql_db',
    version: 1,
    label: 'PostgreSQL',
    category: 'Database',
    resource_role: 'consumer',
    schema: { properties: {} },
  },
];

const TYPE_MAP = new Map(TYPES.map((t) => [`${t.key}@${t.version}`, t]));

const RTYPES: RelationshipTypeDef[] = [
  { key: 'CONNECTS_TO', label: 'Connects To', schema: { properties: {} } },
  { key: 'HOSTED_ON', label: 'Hosted On', schema: { properties: {} } },
];

function makeSampleModel(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      {
        id: 'host-1',
        component_uid: 'uid-host-1',
        name: 'Prod Host 01',
        type_key: 'linux_server',
        type_version: 1,
        properties: { location: 'eu-central-1', system: 'Payments' },
        layout: { x: 0, y: 0 },
      },
      {
        id: 'web-1',
        component_uid: 'uid-web-1',
        name: 'API Gateway',
        type_key: 'nginx_proxy',
        type_version: 1,
        properties: { security_zone: 'DMZ', system: 'Payments', exposed_public: true },
        layout: { x: 240, y: 0 },
      },
      {
        id: 'db-1',
        component_uid: 'uid-db-1',
        name: 'Orders DB',
        type_key: 'postgresql_db',
        type_version: 1,
        properties: { security_zone: 'Restricted', system: 'Payments' },
        layout: { x: 480, y: 0 },
      },
    ],
    relationships: [
      { id: 'r1', source: 'web-1', target: 'db-1', type_key: 'CONNECTS_TO', properties: {} },
      { id: 'r2', source: 'web-1', target: 'host-1', type_key: 'HOSTED_ON', properties: {} },
    ],
  };
}

describe('UI Modernization Tracks 1-3 (INFRA-7, 17, 73, 181, 182, 183, 239, 329, 369, 390, 391)', () => {
  beforeEach(() => {
    workspaceStore.resetLayerView();
    workspaceStore.setUiMode('basic');
    workspaceStore.setLocale('pl');
    workspaceStore.setTheme('dark');
    workspaceStore.setColorblindPalette('default');
    workspaceStore.setOverlayReducedMotion(false);
    workspaceStore.setActiveWorkspaceKey('general');
    workspaceStore.clearFocusScope();
  });

  it('INFRA-239 & INFRA-183: memoizes computeVisualTopologySignature with zero JSON.stringify on 5k drag ticks', () => {
    const sharedPorts = [{ id: 'p1', label: 'HTTPS', type: 'target' as const, position: 'left' as const }];
    const components: ComponentNode[] = Array.from({ length: 5000 }, (_, i) => ({
      id: `n-${i}`,
      name: `Node ${i}`,
      type_key: 'nginx_proxy',
      type_version: 1,
      properties: { custom_ports: sharedPorts },
      layout: { x: i * 10, y: 0 },
    }));
    const model: InfraModel = { schema_version: '0.1', components, relationships: [] };
    const domSig = 'sig-5k';

    const sig1 = computeVisualTopologySignature('twin-5k', domSig, model);
    const spy = vi.spyOn(JSON, 'stringify');
    try {
      // Identical model reference (pure workspaceStore.view.layoutPositions drag tick)
      const sig2 = computeVisualTopologySignature('twin-5k', domSig, model);
      expect(sig2).toBe(sig1);

      // Shallow-cloned model with updated layout.x/y and unchanged custom_ports references
      const draggedModel: InfraModel = {
        ...model,
        components: model.components.map((c, idx) =>
          idx === 0 ? { ...c, layout: { x: 999, y: 555 } } : c
        ),
      };
      const sig3 = computeVisualTopologySignature('twin-5k', domSig, draggedModel);
      expect(sig3).toBe(sig1);
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });

  it('INFRA-183: computes parent rollups in O(N) for 2000 nested components well under 150ms', () => {
    const components: ComponentNode[] = [];
    for (let r = 0; r < 100; r += 1) {
      components.push({
        id: `root-${r}`,
        name: `Host ${r}`,
        type_key: 'linux_server',
        type_version: 1,
        properties: {},
        layout: { x: 0, y: 0 },
      });
      for (let k = 0; k < 19; k += 1) {
        components.push({
          id: `child-${r}-${k}`,
          parent_id: `root-${r}`,
          name: `Child ${r}-${k}`,
          type_key: 'nginx_proxy',
          type_version: 1,
          properties: {},
          layout: { x: 0, y: 0 },
        });
      }
    }
    const model: InfraModel = { schema_version: '0.1', components, relationships: [] };
    const t0 = performance.now();
    const rollups = computeLocalParentRollups(model, TYPE_MAP, null, null);
    const elapsed = performance.now() - t0;

    expect(rollups.size).toBe(100);
    expect(rollups.get('root-0')?.childCount).toBe(19);
    expect(elapsed).toBeLessThan(150);

    // Visibility resolution also caches built-in assignments across repeated evaluations
    const vis = resolveComponentVisibility(components[0], TYPES[0], {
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
    expect(vis.effective_visibility).toBe('visible');
  });

  it('INFRA-369: preserves blocked/mitigated security marker on timeline for victims of strictly blocked edges', () => {
    const model = makeSampleModel();
    const attackRes: AttackSimulationResult = {
      attack_profile: 'opportunistic',
      attacker_skill: 'medium',
      summary: {
        breached_entry_count: 1,
        compromised_count: 1,
        data_breach_count: 0,
        defended_count: 0,
        risk_score: 40,
      },
      graph_overlay: {
        breached_entry_ids: ['web-1'],
        blocked_entry_ids: [],
        compromised_ids: ['web-1'],
        defended_ids: [],
        data_breach_ids: [],
        disrupted_ids: [],
        attack_edge_ids: [],
        blocked_edge_ids: ['r1'], // web-1 -> db-1 strictly blocked, db-1 NOT in defended_ids!
      },
      entry_results: [],
      compromised_nodes: [],
      recommendations: [],
    } as unknown as AttackSimulationResult;

    const contract = adaptAttackResultToContract(model, 'twin-1', 1, 'sig', attackRes);
    expect(contract.components['db-1'].effect_kind).toBe('mitigated');
    expect(contract.components['db-1'].dimensions.security).toBe('blocked');

    const index = buildSimulationTimelineIndex(contract);
    const finalSnap = getTimelineSnapshotAtStep(index, index.maxStep);
    expect(finalSnap.statesByComponentId['db-1'].dimensions.security).toBe('blocked');
  });

  it('INFRA-7: VirtualList renders only visible window of 5000 rows', () => {
    const items = Array.from({ length: 5000 }, (_, i) => ({ id: `row-${i}`, label: `Item ${i}` }));
    const { container } = render(
      <VirtualList
        items={items}
        rowHeight={40}
        maxHeight={200}
        overscan={2}
        getKey={(it) => it.id}
        renderRow={(it) => <div>{it.label}</div>}
      />
    );
    const renderedRows = container.querySelectorAll('.virtual-list-row');
    expect(renderedRows.length).toBeGreaterThan(0);
    expect(renderedRows.length).toBeLessThan(25);
  });

  it('INFRA-329: resolves all 6 deterministic Role-Based Workspace precedence steps and switches without mutating domain', () => {
    expect(BUILTIN_WORKSPACES_FALLBACK).toHaveLength(10);

    // Step 1: Project explicit wins over everything
    expect(
      resolveDefaultWorkspaceClient({
        projectId: 'p1',
        projectOverrides: { p1: 'security' },
        restoreLastWorkspace: true,
        lastUsedWorkspaceKey: 'economics',
        globalWorkspaceKey: 'architecture',
        preferredProfessionalRole: 'devops_engineer',
        orgDefaultWorkspaceKey: 'overview',
      })
    ).toMatchObject({ workspace_key: 'security', resolved_by_step: 1, resolved_by_reason: 'project_explicit' });

    // Step 2: Last used wins when restoreLastWorkspace=true
    expect(
      resolveDefaultWorkspaceClient({
        projectId: 'p2',
        projectOverrides: { p1: 'security' },
        restoreLastWorkspace: true,
        lastUsedWorkspaceKey: 'economics',
        globalWorkspaceKey: 'architecture',
        preferredProfessionalRole: 'devops_engineer',
        orgDefaultWorkspaceKey: 'overview',
      })
    ).toMatchObject({ workspace_key: 'economics', resolved_by_step: 2, resolved_by_reason: 'last_used' });

    // Step 3: Global user preference wins over professional role
    expect(
      resolveDefaultWorkspaceClient({
        restoreLastWorkspace: false,
        lastUsedWorkspaceKey: 'economics',
        globalWorkspaceKey: 'architecture',
        preferredProfessionalRole: 'devops_engineer',
        orgDefaultWorkspaceKey: 'overview',
      })
    ).toMatchObject({ workspace_key: 'architecture', resolved_by_step: 3, resolved_by_reason: 'user_global' });

    // Step 4: Preferred professional role
    expect(
      resolveDefaultWorkspaceClient({
        restoreLastWorkspace: false,
        preferredProfessionalRole: 'devops_engineer',
        orgDefaultWorkspaceKey: 'overview',
      })
    ).toMatchObject({ workspace_key: 'engineering', resolved_by_step: 4, resolved_by_reason: 'professional_role' });

    // Step 5: Org default
    expect(
      resolveDefaultWorkspaceClient({
        restoreLastWorkspace: false,
        orgDefaultWorkspaceKey: 'overview',
      })
    ).toMatchObject({ workspace_key: 'overview', resolved_by_step: 5, resolved_by_reason: 'org_default' });

    // Step 6: General fallback
    expect(resolveDefaultWorkspaceClient({ restoreLastWorkspace: false })).toMatchObject({
      workspace_key: 'general',
      resolved_by_step: 6,
      resolved_by_reason: 'general_fallback',
    });

    const model = makeSampleModel();
    const sigBefore = computeDomainSignature(model);
    workspaceStore.syncDomain('twin-ws', 2, model, false);
    const onSelect = vi.fn();
    render(<WorkspaceSwitcher onSelectWorkspace={onSelect} />);
    fireEvent.click(screen.getByTestId('workspace-switcher-trigger'));
    expect(screen.getByTestId('workspace-switcher-menu')).toBeTruthy();
    fireEvent.click(screen.getByTestId('workspace-option-security'));
    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(onSelect.mock.calls[0][0].key).toBe('security');
    expect(workspaceStore.getState().domain.dirty).toBe(false);
    expect(computeDomainSignature(model)).toBe(sigBefore);
  });

  it('INFRA-181: enforces Basic Mode progressive disclosure in LayerPanel and executes non-mutating GraphContextMenu actions', () => {
    const model = makeSampleModel();
    const counts = computeBuiltinLayerCounts(model.components, TYPE_MAP);
    workspaceStore.syncDomain('twin-ux', 1, model, false);
    workspaceStore.setUiMode('basic');

    const { unmount } = render(
      <LayerPanel projectId="p1" layerCounts={counts} rtypes={RTYPES} onClose={vi.fn()} />
    );
    // In Basic Mode, advanced section and lock icon button are hidden
    expect(screen.queryByTestId('layer-advanced-section')).toBeNull();
    expect(screen.queryByLabelText('Blokada network')).toBeNull();

    // Expand row in Basic Mode -> shows disclosure hint instead of opacity slider
    const netRow = screen.getByTestId('layer-row-network');
    fireEvent.click(netRow.querySelector('.layer-expand-btn')!);
    expect(screen.getByTestId('layer-basic-disclosure-hint')).toBeTruthy();

    // Switch to Advanced Mode -> advanced controls appear
    act(() => {
      workspaceStore.setUiMode('advanced');
    });
    expect(screen.getByTestId('layer-advanced-section')).toBeTruthy();
    expect(screen.getByLabelText('Blokada network')).toBeTruthy();
    unmount();

    // GraphContextMenu node actions + Escape close
    const onFocus = vi.fn();
    const onIsolate = vi.fn();
    const onHide = vi.fn();
    const onClose = vi.fn();
    render(
      <GraphContextMenu
        menu={{
          x: 100,
          y: 120,
          target: {
            kind: 'node',
            nodeId: 'web-1',
            nodeName: 'API Gateway',
            primaryLayerKey: 'network',
            pinned: false,
            canBlueprint: true,
          },
        }}
        canUndoView={true}
        onClose={onClose}
        onFocusNode={onFocus}
        onIsolateNode={onIsolate}
        onShowDependencies={vi.fn()}
        onShowDependents={vi.fn()}
        onOpenBlueprint={vi.fn()}
        onRevealInExplorer={vi.fn()}
        onHideNodesTemporarily={onHide}
        onTogglePinNode={vi.fn()}
        onExplainVisibility={vi.fn()}
        onSoloLayer={vi.fn()}
        onResetView={vi.fn()}
        onUndoView={vi.fn()}
        onFitView={vi.fn()}
        onOpenSavedViews={vi.fn()}
      />
    );
    fireEvent.click(screen.getByTestId('gcm-focus'));
    expect(onFocus).toHaveBeenCalledWith('web-1');
    expect(onClose).toHaveBeenCalled();
    expect(workspaceStore.getState().domain.dirty).toBe(false);
  });

  it('INFRA-17: ProjectExplorer projects identical component IDs across all 5 perspectives & WorkspaceContextBar handles breadcrumbs', () => {
    const model = makeSampleModel();
    const onSelect = vi.fn();
    const onFocus = vi.fn();

    render(
      <>
        <WorkspaceContextBar
          model={model}
          onSelectSearchResult={onFocus}
          onFitView={vi.fn()}
          onNavigateBack={vi.fn()}
          onResetScope={vi.fn()}
        />
        <ProjectExplorer
          model={model}
          types={TYPES}
          selection={null}
          onSelectNode={onSelect}
          onFocusNode={onFocus}
          onIsolateNode={vi.fn()}
          onShowDependencies={vi.fn()}
          onShowDependents={vi.fn()}
        />
      </>
    );

    expect(screen.getByTestId('explorer-node-web-1')).toBeTruthy();
    const sel = screen.getByTestId('explorer-perspective-select');
    for (const p of ['types', 'layers', 'locations_zones', 'systems_apps', 'infrastructure']) {
      fireEvent.change(sel, { target: { value: p } });
      expect(screen.getByTestId('explorer-node-web-1')).toBeTruthy();
      expect(screen.getByTestId('explorer-node-db-1')).toBeTruthy();
    }

    // Focus scope breadcrumb & contextual count
    act(() => {
      workspaceStore.pushFocusScope({
        kind: 'component',
        componentId: 'web-1',
        label: 'Focus: API Gateway',
        includedIds: ['web-1'],
        contextualIds: ['db-1', 'host-1'],
      });
    });
    expect(screen.getByTestId('wcb-active-scope').textContent).toContain('API Gateway');
    expect(screen.getByTestId('wcb-contextual-count').textContent).toContain('2');
  });

  it('INFRA-182, INFRA-73 & INFRA-391: applies WCAG themes/Okabe-Ito palettes, opens Central Settings & verifies 100% EN/PL i18n parity', async () => {
    // 100% key parity check between PL and EN
    const plKeys = Object.keys(PL_MESSAGES).sort();
    const enKeys = Object.keys(EN_MESSAGES).sort();
    expect(enKeys).toEqual(plKeys);
    for (const k of plKeys as (keyof typeof PL_MESSAGES)[]) {
      expect(PL_MESSAGES[k].trim().length).toBeGreaterThan(0);
      expect(EN_MESSAGES[k].trim().length).toBeGreaterThan(0);
    }

    // Offline locale formatters & domain signature invariance
    expect(translate('en', 'header.settings')).toBe('Settings');
    expect(translate('pl', 'header.settings')).toBe('Ustawienia');
    expect(formatNumberLocale(1234.5, 'en')).toContain('1,234');
    expect(formatDateLocale('2026-12-03T12:00:00Z', 'en')).toContain('2026');
    expect(formatCurrencyLocale(500, 'EUR', 'en')).toContain('500');
    expect(formatUnitLocale(16, 'GB', 'pl')).toContain('16');

    const model = makeSampleModel();
    workspaceStore.setLocale('pl');
    const sigPl = computeDomainSignature(model);
    workspaceStore.setLocale('en');
    const sigEn = computeDomainSignature(model);
    expect(sigEn).toBe(sigPl);

    // Theme & Okabe-Ito colorblind-safe tokens + non-color tags
    applyThemeAttributesToDocument({
      theme: 'light',
      palette: 'okabe_ito',
      reducedMotion: true,
      density: 'compact',
      locale: 'en',
    });
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(document.documentElement.getAttribute('data-palette')).toBe('okabe_ito');
    expect(document.documentElement.getAttribute('data-reduced-motion')).toBe('true');
    expect(document.documentElement.getAttribute('lang')).toBe('en');
    expect(mapColorForPalette('#ef4444', 'okabe_ito')).toBe('#D55E00');
    expect(mapColorForPalette('#22c55e', 'okabe_ito')).toBe('#009E73');
    for (const palette of ['default', 'okabe_ito', 'high_contrast'] as const) {
      for (const sev of ['critical', 'high', 'medium', 'low', 'ok', 'unknown', 'blocked'] as const) {
        expect(PALETTE_SEVERITY_TOKENS[palette][sev].iconTag.length).toBeGreaterThan(0);
      }
    }

    // SettingsModal: renders, switches to Notice tab, switches theme, closes on Escape
    const onClose = vi.fn();
    render(<SettingsModal open={true} projectId="p1" isAdmin={true} onClose={onClose} />);
    expect(await screen.findByTestId('settings-modal')).toBeTruthy();

    fireEvent.click(screen.getByTestId('settings-sec-appearance'));
    const themeSelect = await screen.findByTestId('setting-input-appearance.theme');
    fireEvent.change(themeSelect, { target: { value: 'light' } });
    expect(workspaceStore.getState().view.theme).toBe('light');

    fireEvent.click(screen.getByTestId('settings-sec-notice'));
    expect(screen.getByTestId('settings-notice-panel')).toBeTruthy();

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('INFRA-239 & INFRA-182 (review fixes): blocks deleting unlocked node linked to locked neighbor & remaps live overlays to Okabe-Ito', () => {
    const model = makeSampleModel();
    // Lock only db-1 (data_storage), leaving web-1 (network) unlocked
    const err = getDeleteSelectionLockError({ kind: 'node', id: 'web-1' }, model, (cid) =>
      cid === 'db-1'
        ? { locked: true, layers: ['data_storage'], reason: 'Lock Edit: data_storage' }
        : { locked: false, layers: [], reason: '' }
    );
    expect(err).toContain('Lock Edit: data_storage');

    // Deleting an unlocked node with NO locked neighbors succeeds (returns null)
    const okErr = getDeleteSelectionLockError({ kind: 'node', id: 'host-1' }, model, (cid) =>
      cid === 'db-1'
        ? { locked: true, layers: ['data_storage'], reason: 'Lock Edit: data_storage' }
        : { locked: false, layers: [], reason: '' }
    );
    expect(okErr).toBeNull();

    // Live overlay remapping to Okabe-Ito colorblind-safe palette without mutating original eval
    const baseEval = evaluateBuiltinOverlay('sec_vulnerabilities', {
      components: model.components,
      relationships: model.relationships,
      typeMap: TYPE_MAP,
    });
    expect(baseEval).not.toBeNull();
    const okabeEval = mapOverlayEvaluationForPalette(baseEval!, 'okabe_ito');
    const webBase = baseEval!.nodes.get('web-1');
    const webOkabe = okabeEval.nodes.get('web-1');
    expect(webBase).toBeTruthy();
    expect(webOkabe).toBeTruthy();
    expect(webOkabe!.borderColor).not.toBe(webBase!.borderColor);
    expect(['#D55E00', '#E69F00', '#F0E442', '#56B4E9', '#009E73', '#CC79A7', '#0072B2']).toContain(
      webOkabe!.borderColor
    );
    expect(okabeEval.overlay.legend.find((l) => l.key === 'crit')?.color).toBe('#D55E00');
    expect(okabeEval.overlay.legend.find((l) => l.key === 'ok')?.color).toBe('#009E73');
  });
});
