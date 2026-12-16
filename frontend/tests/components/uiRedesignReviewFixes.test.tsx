import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AnalysisDrawer } from '../../src/components/AnalysisDrawer';
import { GraphContextMenu } from '../../src/components/GraphContextMenu';
import { LayerPanel } from '../../src/components/LayerPanel';
import { LazyErrorBoundary } from '../../src/components/LazyErrorBoundary';
import { OverlayPanel } from '../../src/components/OverlayPanel';
import { ProjectExplorer } from '../../src/components/ProjectExplorer';
import { RelationshipsPanel } from '../../src/components/RelationshipsPanel';
import { SettingsModal } from '../../src/components/SettingsModal';
import { VirtualList } from '../../src/components/VirtualList';
import { WorkspaceContextBar } from '../../src/components/WorkspaceContextBar';
import { useKeyboardShortcuts } from '../../src/hooks/useKeyboardShortcuts';
import { useWorkspaceNavigation } from '../../src/hooks/useWorkspaceNavigation';
import { workspaceStore } from '../../src/state/workspaceStore';
import type {
  AnalysisReport,
  ComponentTypeDef,
  EffectiveSettingItem,
  InfraModel,
  ModelVulnerabilityMatchResponse,
} from '../../src/types/infratwin';

const mockGetEffectiveSettings = vi.fn();
const mockUpsertSettingEntry = vi.fn();
const mockDeleteSettingEntry = vi.fn();
const mockGetWorkspacePreferences = vi.fn();
const mockUpdateWorkspacePreferences = vi.fn();

vi.mock('@xyflow/react', () => ({
  useReactFlow: () => ({ fitView: vi.fn() }),
}));

vi.mock('../../src/api/client', () => ({
  api: {
    getEffectiveSettings: (...args: unknown[]) => mockGetEffectiveSettings(...args),
    upsertSettingEntry: (...args: unknown[]) => mockUpsertSettingEntry(...args),
    deleteSettingEntry: (...args: unknown[]) => mockDeleteSettingEntry(...args),
    getWorkspacePreferences: (...args: unknown[]) => mockGetWorkspacePreferences(...args),
    updateWorkspacePreferences: (...args: unknown[]) => mockUpdateWorkspacePreferences(...args),
  },
}));

const SAMPLE_TYPES: ComponentTypeDef[] = [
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

function makeModel(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      {
        id: 'host-1',
        name: 'App Host 01',
        type_key: 'linux_server',
        type_version: 1,
        properties: { cpu_cores: 8, memory_gb: 32 },
        layout: { x: 0, y: 0 },
      },
      {
        id: 'web-1',
        name: 'API Gateway',
        type_key: 'nginx_proxy',
        type_version: 1,
        parent_id: 'host-1',
        properties: { cpu_cores: 2 },
        layout: { x: 100, y: 100 },
      },
      {
        id: 'db-1',
        name: 'Orders DB',
        type_key: 'postgresql_db',
        type_version: 1,
        parent_id: 'host-1',
        properties: { cpu_cores: 4 },
        layout: { x: 200, y: 200 },
      },
    ],
    relationships: [
      { id: 'rel-1', source: 'web-1', target: 'db-1', type_key: 'READS_WRITES', properties: {} },
    ],
  };
}

describe('UI Redesign Technical Review #2 - CSS Tokenization & UX Regression Suite', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    workspaceStore.setLocale('pl');
    workspaceStore.setTheme('dark');
    workspaceStore.setUiMode('basic');
    workspaceStore.setDisplayCurrency('PLN');
    workspaceStore.setActiveOverlayKey(null);
    workspaceStore.setAnalysisDrawerOpen(true);
    workspaceStore.clearFocusScope();
    workspaceStore.setExplorerPerspective('infrastructure');
  });

  afterEach(() => {
    cleanup();
  });

  it('CSS & TSX Guardrail: all non-token stylesheets and src/components/*.tsx contain zero hardcoded color literals and tokens.css defines all theme palettes', async () => {
    const fsModuleName = 'node:' + 'fs';
    const pathModuleName = 'node:' + 'path';
    const nodeFs = (await import(/* @vite-ignore */ fsModuleName)) as {
      readFileSync: (filePath: string, encoding: string) => string;
      readdirSync: (dirPath: string) => string[];
    };
    const nodePath = (await import(/* @vite-ignore */ pathModuleName)) as {
      resolve: (...segments: string[]) => string;
    };
    const studioCss = nodeFs.readFileSync(nodePath.resolve('src/styles/studio.css'), 'utf8');
    const tokensCss = nodeFs.readFileSync(nodePath.resolve('src/styles/tokens.css'), 'utf8');
    expect(studioCss.length).toBeGreaterThan(10000);
    expect(tokensCss.length).toBeGreaterThan(2000);

    const colorLiteralRe = /#[0-9a-fA-F]{3,8}\b|rgba?\([^)]+\)|hsla?\([^)]+\)/g;
    const styleFiles = nodeFs
      .readdirSync(nodePath.resolve('src/styles'))
      .filter((f) => f.endsWith('.css') && f !== 'tokens.css');
    expect(styleFiles.length).toBeGreaterThanOrEqual(4);
    for (const file of styleFiles) {
      const cssText = nodeFs.readFileSync(nodePath.resolve('src/styles', file), 'utf8');
      expect(cssText.match(colorLiteralRe) ?? [], `Hardcoded color in src/styles/${file}`).toEqual([]);
    }

    // All React components under src/components/*.tsx must rely on CSS tokens instead of hardcoded hex/rgb/hsl colors
    const componentFiles = nodeFs
      .readdirSync(nodePath.resolve('src/components'))
      .filter((f) => f.endsWith('.tsx'));
    expect(componentFiles.length).toBeGreaterThan(10);
    for (const file of componentFiles) {
      const tsxText = nodeFs.readFileSync(nodePath.resolve('src/components', file), 'utf8');
      expect(tsxText.match(colorLiteralRe) ?? [], `Hardcoded color in src/components/${file}`).toEqual([]);
    }

    // ThreatDiagramCanvas must read live computed CSS tokens for SVG export rather than duplicating theme tables
    const threatDiagramSrc = nodeFs.readFileSync(nodePath.resolve('src/components/ThreatDiagramCanvas.tsx'), 'utf8');
    expect(threatDiagramSrc).toContain('getComputedStyle(document.documentElement)');

    // Guard against undefined CSS custom properties referenced via var(--*)
    const definedTokens = new Set<string>(['--bp-accent', '--node-accent', '--layer-accent']);
    for (const m of tokensCss.matchAll(/(--[a-z0-9-]+)\s*:/g)) definedTokens.add(m[1]);
    for (const m of studioCss.matchAll(/(--[a-z0-9-]+)\s*:/g)) definedTokens.add(m[1]);
    const undefinedVars = new Set<string>();
    for (const m of studioCss.matchAll(/var\(\s*(--[a-z0-9-]+)/g)) {
      if (!definedTokens.has(m[1])) undefinedVars.add(m[1]);
    }
    expect([...undefinedVars]).toEqual([]);

    // Left sidebar must fit CSS Grid track cleanly and reset .dock-left border/flex
    expect(studioCss).toMatch(/\.left-sidebar-shell\s*\{[^}]*width:\s*100%/);
    expect(studioCss).toContain('.left-sidebar-shell > .dock-left');
    // Hierarchical blueprint ReactFlow canvas wrapper must define flex/height so nodes never collapse to 0px
    expect(studioCss).toContain('.bp-flow-center');
    expect(studioCss).toContain('.bp-flow-canvas');
    // Compact mode must be token-driven, never overriding all button/input paddings globally
    expect(studioCss).not.toContain(":root[data-density='compact'] button");
    // Light-mode safety: blueprint ReactFlow edge labels and Security HTML preview must never use dark text tokens as fills/backgrounds
    expect(studioCss).not.toMatch(/\.react-flow__edge-textbg\s*\{[^}]*var\(--text-on-warn\)/);
    expect(studioCss).toMatch(/\.react-flow__edge-textbg\s*\{[^}]*fill:\s*var\(--bg-panel\)/);
    expect(studioCss).not.toMatch(/\.sec-html-preview\s*\{[^}]*background:\s*var\(--text-strong\)/);
    expect(studioCss).toMatch(/\.sec-html-preview\s*\{[^}]*background:\s*var\(--bg-panel\)/);

    // tokens.css must define dark, light, high-contrast, okabe_ito, and compact blocks
    for (const requiredBlock of [
      ':root {',
      ":root[data-theme='light']",
      ":root[data-theme='high_contrast']",
      ":root[data-palette='okabe_ito']",
      ":root[data-density='compact']",
      '--bg-chrome:',
      '--bg-node:',
      '--bg-glass:',
      '--text-on-accent:',
      '--ok-bg:',
      '--warn-bg:',
      '--crit-bg:',
      '--control-py:',
    ]) {
      expect(tokensCss).toContain(requiredBlock);
    }
  });

  it('AnalysisDrawer: preserves PLN currency integrity (no fake USD/EUR symbol) and renders misconfigurations when issues/SPOFs are empty', () => {
    workspaceStore.setDisplayCurrency('USD');
    workspaceStore.setLocale('en');
    const onFocus = vi.fn();

    const report: AnalysisReport = {
      component_count: 3,
      relationship_count: 1,
      monthly_cost_pln: { known_sum: 12500, known_count: 3, missing_count: 0 },
      annual_tco_pln: 150000,
      spof_candidates: [],
      compatibility_issues: [],
      capacity_rollups: [],
      host_allocations: [],
      risk_summary: { high_risk_count: 0, medium_risk_count: 0, low_risk_count: 0 },
    } as unknown as AnalysisReport;

    const vulnMatch: ModelVulnerabilityMatchResponse = {
      summary: {
        total_matched_cves: 2,
        critical_cves: 1,
        high_cves: 1,
        cisa_kev_cves: 0,
        misconfiguration_count: 1,
        vulnerable_components: 1,
        security_posture_score: 62,
      },
      components: [],
      misconfigurations: [
        {
          id: 'mc-1',
          component_id: 'db-1',
          component_name: 'Orders DB',
          parent_id: 'host-1',
          code: 'PG_NO_TLS',
          severity: 'HIGH',
          title: 'TLS disabled on PostgreSQL',
          detail: 'Enable ssl=on',
          exploit_bonus: 0.2,
          impact_types: ['confidentiality'],
        },
      ],
    };

    render(
      <AnalysisDrawer
        analysisReport={report}
        vulnMatch={vulnMatch}
        twinId="t1"
        onFocusComponent={onFocus}
        onRunAnalysis={vi.fn()}
        onOpenEvents={vi.fn()}
      />
    );

    // Problems tab MUST render misconfiguration instead of blank void
    expect(screen.getByTestId('drawer-misconfig-mc-1')).toBeTruthy();
    expect(screen.getByText(/PG_NO_TLS/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'host-1' }));
    expect(onFocus).toHaveBeenCalledWith('host-1');

    // Switch to Analysis tab -> currency MUST remain PLN (never "$12,500")
    fireEvent.click(screen.getByRole('tab', { name: /Analysis/i }));
    const opexText = screen.getByTestId('drawer-kpi-opex').textContent ?? '';
    expect(opexText).toContain('PLN');
    expect(opexText).not.toContain('$');
  });

  it('SettingsModal: prevents silent installation fallback, rolls back on API error, resets active effective_scope, and buffers int/string inputs', async () => {
    const serverItems: EffectiveSettingItem[] = [
      {
        key: 'appearance.theme',
        section: 'appearance',
        label: 'Color Theme',
        label_pl: 'Motyw kolorystyczny',
        description: 'Theme',
        description_pl: 'Motyw',
        value_type: 'enum',
        allowed_values: ['dark', 'light', 'high_contrast'],
        min_value: null,
        max_value: null,
        default_value: 'dark',
        effective_value: 'dark',
        effective_scope: 'project',
        effective_scope_id: 'p1',
        editable_scopes: ['user', 'workspace'],
        locked_system: false,
        requires_restart: false,
        requires_internet: false,
        advanced_only: false,
        overrides: { project: 'dark' },
      },
      {
        key: 'economics.base_currency',
        section: 'economics_currency',
        label: 'Base Currency',
        label_pl: 'Waluta bazowa',
        description: 'Base currency',
        description_pl: 'Waluta bazowa',
        value_type: 'enum',
        allowed_values: ['PLN', 'EUR', 'USD', 'GBP'],
        min_value: null,
        max_value: null,
        default_value: 'PLN',
        effective_value: 'PLN',
        effective_scope: 'default',
        effective_scope_id: 'default',
        editable_scopes: ['installation', 'project'],
        locked_system: false,
        requires_restart: false,
        requires_internet: false,
        advanced_only: false,
        overrides: {},
      },
      {
        key: 'compute.max_concurrent_jobs',
        section: 'compute_performance',
        label: 'Max Jobs',
        label_pl: 'Maks. zadań',
        description: 'Jobs',
        description_pl: 'Zadania',
        value_type: 'int',
        allowed_values: [],
        min_value: 1,
        max_value: 8,
        default_value: 2,
        effective_value: 2,
        effective_scope: 'default',
        effective_scope_id: 'default',
        editable_scopes: ['user', 'project'],
        locked_system: false,
        requires_restart: false,
        requires_internet: false,
        advanced_only: false,
        overrides: {},
      },
    ];

    mockGetEffectiveSettings.mockResolvedValue({ items: serverItems });
    mockUpsertSettingEntry.mockRejectedValueOnce(new Error('HTTP 403 Forbidden'));
    mockDeleteSettingEntry.mockResolvedValueOnce(undefined);

    render(<SettingsModal open={true} projectId="p1" isAdmin={false} onClose={vi.fn()} />);
    await screen.findByTestId('settings-modal');

    // 1. economics.base_currency is NOT editable in 'user' scope -> must be disabled with scope hint
    fireEvent.click(screen.getByTestId('settings-sec-economics_currency'));
    const baseCurrInput = await screen.findByTestId('setting-input-economics.base_currency');
    expect((baseCurrInput as HTMLSelectElement).disabled).toBe(true);
    expect(screen.getByTestId('setting-scope-hint-economics.base_currency')).toBeTruthy();

    // 2. Optimistic rollback when upsertSettingEntry rejects
    fireEvent.click(screen.getByTestId('settings-sec-appearance'));
    const themeSelect = await screen.findByTestId('setting-input-appearance.theme');
    fireEvent.change(themeSelect, { target: { value: 'light' } });
    await waitFor(() => {
      expect(workspaceStore.getState().view.theme).toBe('dark');
      expect(screen.getByText(/HTTP 403 Forbidden/)).toBeTruthy();
    });

    // 3. Reset button deletes item.effective_scope ('project'), NOT targetScope ('user')
    fireEvent.click(screen.getByTestId('setting-reset-appearance.theme'));
    await waitFor(() => {
      expect(mockDeleteSettingEntry).toHaveBeenCalledWith({
        scope: 'project',
        scope_id: 'p1',
        key: 'appearance.theme',
      });
    });

    // 4. Buffered int input does NOT call upsertSettingEntry per keystroke, only on blur/Enter
    mockUpsertSettingEntry.mockResolvedValueOnce({});
    fireEvent.click(screen.getByTestId('settings-sec-compute_performance'));
    const intInput = await screen.findByTestId('setting-input-compute.max_concurrent_jobs');
    const callsBefore = mockUpsertSettingEntry.mock.calls.length;
    fireEvent.change(intInput, { target: { value: '' } });
    fireEvent.change(intInput, { target: { value: '5' } });
    expect(mockUpsertSettingEntry.mock.calls.length).toBe(callsBefore);
    fireEvent.keyDown(intInput, { key: 'Enter' });
    await waitFor(() => {
      expect(mockUpsertSettingEntry).toHaveBeenCalledWith({
        scope: 'user',
        scope_id: 'global',
        key: 'compute.max_concurrent_jobs',
        value: 5,
      });
    });
  });

  it('WorkspaceContextBar, ProjectExplorer & GraphContextMenu: localized labels, keyboard listbox nav, and nested parent->child tree', () => {
    const model = makeModel();
    const onSelectResult = vi.fn();
    act(() => {
      workspaceStore.setLocale('en');
      workspaceStore.setActiveOverlayKey('sec_vulnerabilities');
    });

    render(
      <>
        <WorkspaceContextBar
          model={model}
          onSelectSearchResult={onSelectResult}
          onFitView={vi.fn()}
          onNavigateBack={vi.fn()}
          onResetScope={vi.fn()}
        />
        <ProjectExplorer
          model={model}
          types={SAMPLE_TYPES}
          selection={null}
          onSelectNode={vi.fn()}
          onFocusNode={vi.fn()}
          onIsolateNode={vi.fn()}
          onShowDependencies={vi.fn()}
          onShowDependents={vi.fn()}
        />
        <GraphContextMenu
          menu={{ x: 100, y: 100, target: { kind: 'selection', nodeIds: ['web-1', 'db-1'] } }}
          onClose={vi.fn()}
          onFocusNode={vi.fn()}
          onIsolateNode={vi.fn()}
          onShowDependencies={vi.fn()}
          onShowDependents={vi.fn()}
          onRevealInExplorer={vi.fn()}
          onSoloLayer={vi.fn()}
          onResetView={vi.fn()}
          onFitView={vi.fn()}
        />
      </>
    );

    // Localized overlay chip (NOT raw key 'sec_vulnerabilities')
    const overlayChip = screen.getByTestId('wcb-active-overlay');
    expect(overlayChip.textContent).not.toContain('sec_vulnerabilities');

    // Keyboard ArrowDown -> Enter selects 2nd match in search listbox
    const searchInput = screen.getByTestId('wcb-search-input');
    fireEvent.focus(searchInput);
    fireEvent.change(searchInput, { target: { value: '1' } }); // matches host-1, web-1, db-1
    fireEvent.keyDown(searchInput, { key: 'ArrowDown' });
    fireEvent.keyDown(searchInput, { key: 'Enter' });
    expect(onSelectResult).toHaveBeenCalledWith('web-1');

    // ProjectExplorer nests children inside .explorer-node-children beneath parent host-1
    const explorer = screen.getByTestId('project-explorer');
    const nestedContainer = explorer.querySelector('.explorer-node-children');
    expect(nestedContainer).toBeTruthy();
    expect(nestedContainer?.querySelector('[data-testid="explorer-node-web-1"]')).toBeTruthy();
    expect(nestedContainer?.querySelector('[data-testid="explorer-node-db-1"]')).toBeTruthy();

    // Switch to 'layers' perspective -> displays human-readable layer names, not raw keys
    fireEvent.change(screen.getByTestId('explorer-perspective-select'), { target: { value: 'layers' } });
    expect(explorer.textContent).not.toContain('applications_services');
    expect(explorer.textContent).not.toContain('data_storage');

    // GraphContextMenu selection header uses English 'selected', never Polish 'zaznaczonych'
    const menuEl = screen.getByTestId('graph-context-menu');
    expect(menuEl.textContent).toContain('2 selected');
    expect(menuEl.textContent).not.toContain('zaznaczonych');
  });

  it('useWorkspaceNavigation: hydrates dock preferences under general workspace before settings and resets project overrides back to default', async () => {
    workspaceStore.setActiveWorkspaceKey('general');
    workspaceStore.setTheme('dark');
    workspaceStore.setDensity('comfortable');

    mockGetWorkspacePreferences.mockImplementation(async () => ({
      user_id: 'user-1',
      resolved: { workspace_key: 'general' },
    }));
    mockGetEffectiveSettings.mockImplementation(
      async (params: { project_id?: string; workspace_key?: string }) => {
        if (params.project_id === 'proj-A' && params.workspace_key === 'general') {
          return {
            items: [
              { key: 'appearance.theme', effective_value: 'light', effective_scope: 'project' },
              { key: 'appearance.density', effective_value: 'compact', effective_scope: 'project' },
            ],
          };
        }
        return {
          items: [
            { key: 'appearance.theme', effective_value: 'dark', effective_scope: 'default' },
            { key: 'appearance.density', effective_value: 'comfortable', effective_scope: 'default' },
          ],
        };
      }
    );

    const model = makeModel();
    function NavHarness({ pid }: { pid: string }) {
      useWorkspaceNavigation({
        pid,
        model,
        setSelection: vi.fn(),
        setActiveTab: vi.fn(),
        setExplorerHighlightedNodeId: vi.fn(),
      });
      return null;
    }

    const { rerender } = render(<NavHarness pid="proj-A" />);
    await waitFor(() => {
      expect(workspaceStore.getState().view.activeWorkspaceKey).toBe('general');
      expect(workspaceStore.getState().view.theme).toBe('light');
      expect(workspaceStore.getState().view.density).toBe('compact');
    });

    // Switch to proj-B (default dark/comfortable) -> proj-A overrides must NOT leak into proj-B
    rerender(<NavHarness pid="proj-B" />);
    await waitFor(() => {
      expect(workspaceStore.getState().view.theme).toBe('dark');
      expect(workspaceStore.getState().view.density).toBe('comfortable');
    });
  });

  it('A11y & i18n completeness: TreeView keyboard navigation, LayerPanel/OverlayPanel EN translation, and zero light-mode unsafe inline hex in TSX', async () => {
    const fsModuleName = 'node:' + 'fs';
    const pathModuleName = 'node:' + 'path';
    const nodeFs = (await import(/* @vite-ignore */ fsModuleName)) as {
      readFileSync: (filePath: string, encoding: string) => string;
    };
    const nodePath = (await import(/* @vite-ignore */ pathModuleName)) as {
      resolve: (...segments: string[]) => string;
    };

    // Guard against light-mode-invisible pastel/dark inline hexes in key components
    const catalogSrc = nodeFs.readFileSync(nodePath.resolve('src/components/ComponentCatalog.tsx'), 'utf8');
    const bpSrc = nodeFs.readFileSync(
      nodePath.resolve('src/components/HierarchicalBlueprintWorkspace.tsx'),
      'utf8'
    );
    const modalSrc = nodeFs.readFileSync(
      nodePath.resolve('src/components/ComponentBlueprintModal.tsx'),
      'utf8'
    );
    const canvasSrc = nodeFs.readFileSync(
      nodePath.resolve('src/components/GraphCanvas.tsx'),
      'utf8'
    );
    const threatSrc = nodeFs.readFileSync(
      nodePath.resolve('src/components/ThreatDiagramCanvas.tsx'),
      'utf8'
    );
    const simPreviewSrc = nodeFs.readFileSync(
      nodePath.resolve('src/components/SimulationGraphPreview.tsx'),
      'utf8'
    );
    expect(catalogSrc).not.toContain('#bae6fd');
    expect(bpSrc).not.toContain('#93c5fd');
    expect(bpSrc).not.toContain('#fbbf24');
    expect(bpSrc).not.toContain('#fde047');
    expect(modalSrc).not.toContain('#1b2638');
    expect(modalSrc).not.toContain("'#ffffff'");
    expect(canvasSrc).not.toContain('#fde047');
    expect(threatSrc).not.toContain('bgColor="#0d1522"');
    expect(simPreviewSrc).not.toContain('#fde047');
    expect(simPreviewSrc).not.toContain('#243144');
    expect(simPreviewSrc).not.toContain('fill="#ffffff"');
    expect(simPreviewSrc).not.toContain('#ff2d55');
    expect(threatSrc).not.toContain('rgba(17, 25, 38');
    expect(threatSrc).not.toContain('rgba(30, 27, 56');
    expect(threatSrc).not.toContain('color="#1e293b"');
    expect(threatSrc).not.toContain("color: '#09111b'");
    expect(threatSrc).not.toContain("text: '#bbf7d0'");
    expect(threatSrc).not.toContain("text: '#fecaca'");
    expect(simPreviewSrc).not.toContain('color="#243144"');

    // Render LayerPanel, OverlayPanel & ProjectExplorer in English locale
    act(() => {
      workspaceStore.setLocale('en');
      workspaceStore.setUiMode('advanced');
    });
    const model = makeModel();
    render(
      <>
        <ProjectExplorer
          model={model}
          types={SAMPLE_TYPES}
          selection={null}
          onSelectNode={vi.fn()}
          onFocusNode={vi.fn()}
          onIsolateNode={vi.fn()}
          onShowDependencies={vi.fn()}
          onShowDependents={vi.fn()}
        />
        <LayerPanel
          layerCounts={new Map([['compute_virtualization', 1]])}
          rtypes={[]}
          onClose={vi.fn()}
        />
        <RelationshipsPanel
          rtypes={[]}
          edgeCountsByType={new Map()}
          visibleEdgeCount={0}
          totalEdgeCount={0}
          onClose={vi.fn()}
        />
        <OverlayPanel
          activeOverlayEval={null}
          onClose={vi.fn()}
        />
      </>
    );

    // LayerPanel, RelationshipsPanel & OverlayPanel render clean English titles
    const layerPanelEl = screen.getByTestId('layer-panel');
    const relationshipsPanelEl = screen.getByTestId('relationships-panel');
    const overlayPanelEl = screen.getByTestId('overlay-panel');
    expect(layerPanelEl.textContent).toContain('Infrastructure Layers');
    expect(layerPanelEl.textContent).not.toContain('Connections & dependencies');
    expect(relationshipsPanelEl.textContent).toContain('Relationships & Dependencies');
    expect(relationshipsPanelEl.textContent).toContain('Visibility mode');
    expect(overlayPanelEl.textContent).toContain('Analytical Overlays');
    expect(overlayPanelEl.textContent).toContain('Availability & Resilience');

    // ProjectExplorer TreeView ArrowDown/ArrowLeft/ArrowRight keyboard interaction
    const groupBtn = screen.getByRole('button', { name: /Hosts & Resource Providers/i });
    groupBtn.focus();
    fireEvent.keyDown(groupBtn, { key: 'ArrowLeft' });
    expect(screen.queryByTestId('explorer-node-host-1')).toBeNull();
    fireEvent.keyDown(groupBtn, { key: 'ArrowRight' });
    expect(screen.getByTestId('explorer-node-host-1')).toBeTruthy();
    fireEvent.keyDown(groupBtn, { key: 'ArrowDown' });
    expect(document.activeElement?.textContent).toContain('App Host 01');
  });

  it('Review #3 MEDIUM fixes: VirtualList clamps scrollTop on filter shrink, LazyErrorBoundary recovers, and Escape respects defaultPrevented', () => {
    // 1. VirtualList scroll clamping when items shrink after scrolling down
    const bigItems = Array.from({ length: 200 }, (_, i) => ({ id: `row-${i}`, label: `Item ${i}` }));
    const { rerender } = render(
      <VirtualList
        items={bigItems}
        rowHeight={40}
        maxHeight={200}
        ariaLabel="Test list"
        getKey={(it) => it.id}
        renderRow={(it) => <div data-testid={it.id}>{it.label}</div>}
      />
    );
    const scrollBox = screen.getByRole('region', { name: 'Test list' });
    Object.defineProperty(scrollBox, 'scrollTop', { value: 4000, writable: true, configurable: true });
    fireEvent.scroll(scrollBox);
    // Shrink to 3 items - rows 0..2 MUST remain visible instead of blank window
    rerender(
      <VirtualList
        items={bigItems.slice(0, 3)}
        rowHeight={40}
        maxHeight={200}
        ariaLabel="Test list"
        getKey={(it) => it.id}
        renderRow={(it) => <div data-testid={it.id}>{it.label}</div>}
      />
    );
    expect(screen.getByTestId('row-0')).toBeTruthy();
    expect(screen.getByTestId('row-2')).toBeTruthy();

    // 2. LazyErrorBoundary catches chunk/render failure and recovers on Retry
    let shouldThrow = true;
    function FlakyModule() {
      if (shouldThrow) throw new Error('ChunkLoadError: failed chunk');
      return <div data-testid="recovered-module">Loaded OK</div>;
    }
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      render(
        <LazyErrorBoundary>
          <FlakyModule />
        </LazyErrorBoundary>
      );
      expect(screen.getByTestId('lazy-error-fallback')).toBeTruthy();
      shouldThrow = false;
      fireEvent.click(screen.getByRole('button', { name: /Spróbuj ponownie|Retry/i }));
      expect(screen.getByTestId('recovered-module')).toBeTruthy();
    } finally {
      errSpy.mockRestore();
    }

    // 3. useKeyboardShortcuts ignores Escape when e.defaultPrevented is true
    const onEscape = vi.fn();
    function ShortcutHarness() {
      useKeyboardShortcuts({
        canSave: false,
        canDelete: false,
        onSave: vi.fn(),
        onDelete: vi.fn(),
        onEscape,
      });
      return null;
    }
    render(<ShortcutHarness />);
    const preventedEvt = new KeyboardEvent('keydown', { key: 'Escape', cancelable: true });
    preventedEvt.preventDefault();
    window.dispatchEvent(preventedEvt);
    expect(onEscape).not.toHaveBeenCalled();

    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', cancelable: true }));
    expect(onEscape).toHaveBeenCalledTimes(1);
  });
});
