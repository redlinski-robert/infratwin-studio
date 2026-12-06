/**
 * VIEW-MS-D1 (INFRA-171, INFRA-176): Frontend unit & interaction tests for:
 * - Checkpointed discrete Simulation Timeline engine (>1,000 events, O(K) scrub, t1 vs t2 diff, reduced motion, zero mutation)
 * - SimulationTimelineBar UI controls (start/prev/play/next/end, scrubber, speed, pin/clear compare)
 * - Saved Views config serialization & restoration (100% round-trip without domain mutation)
 * - SavedViewsMenu UI controls (save, share, duplicate, set default, export, import, delete)
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SavedViewsMenu } from '../../src/components/SavedViewsMenu';
import { SimulationTimelineBar } from '../../src/components/SimulationTimelineBar';
import { workspaceStore } from '../../src/state/workspaceStore';
import type {
  InfraModel,
  SimulationComponentState,
  SimulationDimensions,
  SimulationTraceStep,
  SimulationVisualizationOutput,
  ViewDefinitionItem,
} from '../../src/types/infratwin';
import { BUILTIN_OVERLAYS_FALLBACK } from '../../src/utils/builtinOverlays';
import {
  buildSimulationTimelineIndex,
  compareTimelineMoments,
  getTimelineSnapshotAtStep,
  projectTimelineToOverlay,
} from '../../src/utils/simulationTimeline';
import {
  applySavedViewToWorkspace,
  captureWorkspaceViewConfig,
  parseImportedViewBundle,
  slugifyViewKey,
} from '../../src/utils/viewConfig';

function baseDims(): SimulationDimensions {
  return {
    availability: 'operational',
    confidentiality: 'intact',
    integrity: 'intact',
    performance: 'normal',
    reachability: 'reachable',
    security: 'secure',
    recoverability: 'recoverable',
  };
}

function makeSimOutput(stepCount = 3): SimulationVisualizationOutput {
  const components: Record<string, SimulationComponentState> = {
    edge_fw: {
      component_id: 'edge_fw',
      component_uid: 'uid-fw',
      name: 'Edge Firewall',
      effect_kind: 'root_cause',
      dimensions: { ...baseDims(), security: 'compromised' },
      blocking_conditions: [],
      controls_applied: [],
      recovery_actions: [],
      unknown_data: [],
      assumptions: [],
    },
    api_srv: {
      component_id: 'api_srv',
      component_uid: 'uid-api',
      name: 'API Server',
      effect_kind: 'direct',
      dimensions: { ...baseDims(), security: 'compromised', availability: 'degraded' },
      blocking_conditions: [],
      controls_applied: [],
      recovery_actions: [],
      unknown_data: [],
      assumptions: [],
    },
    core_db: {
      component_id: 'core_db',
      component_uid: 'uid-db',
      name: 'Core Database',
      effect_kind: 'secondary',
      dimensions: { ...baseDims(), confidentiality: 'breached', security: 'compromised' },
      blocking_conditions: [],
      controls_applied: [],
      recovery_actions: [],
      unknown_data: [],
      assumptions: [],
    },
  };

  const trace: SimulationTraceStep[] = [];
  if (stepCount === 3) {
    trace.push(
      {
        step_index: 1,
        source_id: null,
        target_id: 'edge_fw',
        relationship_id: null,
        relationship_uid: null,
        transition_rule: 'initial_access',
        outcome: 'breached',
        effect_kind: 'root_cause',
        dimension_changes: { security: 'compromised', reachability: 'exposed' },
      },
      {
        step_index: 2,
        source_id: 'edge_fw',
        target_id: 'api_srv',
        relationship_id: 'rel-1',
        relationship_uid: 'uid-rel-1',
        transition_rule: 'lateral_movement',
        outcome: 'propagated',
        effect_kind: 'direct',
        dimension_changes: { security: 'compromised', availability: 'degraded' },
      },
      {
        step_index: 3,
        source_id: 'api_srv',
        target_id: 'core_db',
        relationship_id: 'rel-2',
        relationship_uid: 'uid-rel-2',
        transition_rule: 'data_exfiltration',
        outcome: 'breached',
        effect_kind: 'secondary',
        dimension_changes: { security: 'compromised', confidentiality: 'breached' },
      }
    );
  } else {
    for (let i = 1; i <= stepCount; i += 1) {
      const targetId = i % 3 === 1 ? 'edge_fw' : i % 3 === 2 ? 'api_srv' : 'core_db';
      trace.push({
        step_index: i,
        source_id: i === 1 ? null : 'edge_fw',
        target_id: targetId,
        relationship_id: i === 1 ? null : 'rel-1',
        relationship_uid: null,
        transition_rule: `step_rule_${i}`,
        outcome: i % 5 === 0 ? 'blocked' : 'propagated',
        effect_kind: i === 1 ? 'root_cause' : i % 5 === 0 ? 'mitigated' : 'direct',
        dimension_changes:
          i % 5 === 0
            ? { security: 'blocked' }
            : { security: 'compromised', availability: i % 2 === 0 ? 'degraded' : 'failed' },
      });
    }
  }

  return {
    schema_version: '1.0',
    simulation_kind: 'attack',
    twin_id: 'twin-d1',
    model_revision: 4,
    snapshot_id: null,
    domain_signature: 'sig-d1',
    scope_mode: 'full_model',
    boundary_policy: 'include_external_dependencies',
    scope_warnings: [],
    root_cause_ids: ['edge_fw'],
    affected_ids: ['edge_fw', 'api_srv', 'core_db'],
    components,
    relationships: [
      {
        relationship_id: 'rel-1',
        relationship_uid: 'uid-rel-1',
        source_id: 'edge_fw',
        target_id: 'api_srv',
        type_key: 'CONNECTS_TO',
        role: 'attack_step',
        step_index: 2,
        rule_label: 'lateral_movement',
      },
      {
        relationship_id: 'rel-2',
        relationship_uid: 'uid-rel-2',
        source_id: 'api_srv',
        target_id: 'core_db',
        type_key: 'CONNECTS_TO',
        role: 'attack_step',
        step_index: 3,
        rule_label: 'data_exfiltration',
      },
    ],
    trace,
    assumptions: [],
    raw_summary: {},
  };
}

const sampleModel: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'edge_fw',
      name: 'Edge Firewall',
      type_key: 'firewall',
      type_version: 1,
      properties: {},
      layout: { x: 10, y: 10 },
    },
  ],
  relationships: [],
};

describe('VIEW-MS-D1: Simulation Timeline Engine & Player (INFRA-171)', () => {
  beforeEach(() => {
    workspaceStore.reset();
    workspaceStore.syncDomain('twin-d1', 4, sampleModel, false);
  });

  afterEach(() => {
    cleanup();
  });

  it('evaluates exact discrete states at t=0..N, highlights deltas, compares t1 vs t2, and never mutates simOutput or domain', () => {
    const simOutput = makeSimOutput(3);
    const frozenBefore = JSON.stringify(simOutput);
    const domainBefore = { ...workspaceStore.getState().domain };

    const index = buildSimulationTimelineIndex(simOutput, 2);
    expect(index.maxStep).toBe(3);

    // t=0: initial state before propagation
    const s0 = getTimelineSnapshotAtStep(index, 0);
    expect(s0.step).toBe(0);
    expect(s0.statesByComponentId.edge_fw.effect_kind).toBe('unaffected');
    expect(s0.statesByComponentId.edge_fw.dimensions.security).toBe('secure');
    expect(s0.changedComponentIds).toHaveLength(0);

    // t=1: edge_fw breached, others unaffected
    const s1 = getTimelineSnapshotAtStep(index, 1);
    expect(s1.statesByComponentId.edge_fw.effect_kind).toBe('root_cause');
    expect(s1.statesByComponentId.edge_fw.dimensions.security).toBe('compromised');
    expect(s1.statesByComponentId.api_srv.effect_kind).toBe('unaffected');
    expect(s1.changedComponentIds).toContain('edge_fw');
    expect(s1.changedComponentIds).not.toContain('api_srv');

    // t=3: core_db confidentiality breached
    const s3 = getTimelineSnapshotAtStep(index, 3);
    expect(s3.statesByComponentId.core_db.dimensions.confidentiality).toBe('breached');
    expect(s3.changedComponentIds).toContain('core_db');
    expect(s3.activeEdgeId).toBe('rel-2');
    expect(s3.traversedEdgeIds.has('rel-2')).toBe(true);

    // Two-moment comparison t=1 vs t=3
    const diff = compareTimelineMoments(index, 1, 3, 'security');
    expect(diff.regressedCount).toBe(2); // api_srv + core_db regressed from secure -> compromised
    expect(diff.entries.api_srv.deltaKind).toBe('regressed');
    expect(diff.entries.core_db.deltaKind).toBe('regressed');
    expect(diff.entries.edge_fw.deltaKind).toBe('unchanged');

    // Reduced motion disables SVG edge animation while preserving discrete step readability
    const attackOverlay = BUILTIN_OVERLAYS_FALLBACK.find((o) => o.key === 'sim_attack_paths')!;
    const projectedReduced = projectTimelineToOverlay(index, 2, attackOverlay, 'security', true, null);
    expect(projectedReduced.edges.get('rel-1')?.animated).toBe(false);
    expect(projectedReduced.nodes.get('api_srv')?.badgeText).toContain('krok 2');

    const projectedAnimated = projectTimelineToOverlay(index, 2, attackOverlay, 'security', false, null);
    expect(projectedAnimated.edges.get('rel-1')?.animated).toBe(true);

    // Compare mode projection marks regressed nodes
    const projectedCompare = projectTimelineToOverlay(index, 3, attackOverlay, 'security', true, 1);
    expect(projectedCompare.nodes.get('core_db')?.severity).toBe('regressed');
    expect(projectedCompare.nodes.get('core_db')?.secondaryLabel).toBe('t1 vs t3');

    // Strict immutability guarantee
    expect(JSON.stringify(simOutput)).toBe(frozenBefore);
    expect(workspaceStore.getState().domain).toEqual(domainBefore);
  });

  it('handles >1,000 trace events smoothly via chunked checkpoints (K=25)', () => {
    const bigSim = makeSimOutput(1250);
    const index = buildSimulationTimelineIndex(bigSim, 25);
    expect(index.maxStep).toBe(1250);
    expect(index.checkpoints.size).toBeGreaterThan(45);

    const t0 = performance.now();
    const snapMid = getTimelineSnapshotAtStep(index, 742);
    const snapEnd = getTimelineSnapshotAtStep(index, 1250);
    const snapBack = getTimelineSnapshotAtStep(index, 13);
    const elapsedMs = performance.now() - t0;

    expect(snapMid.step).toBe(742);
    expect(snapEnd.step).toBe(1250);
    expect(snapBack.step).toBe(13);
    expect(elapsedMs).toBeLessThan(200);
  });

  it('guarantees snapshot(maxStep).dimensions === simOutput.components[*].dimensions including edge-less mitigated, disrupted, breached, and exposed public nodes', () => {
    const partialTraceSim: SimulationVisualizationOutput = {
      ...makeSimOutput(3),
      components: {
        ...makeSimOutput(3).components,
        // Public unaffected node must retain static exposed reachability/security at t=0 and t=maxStep
        pub_cdn: {
          component_id: 'pub_cdn',
          component_uid: 'uid-cdn',
          name: 'Public CDN',
          effect_kind: 'unaffected',
          dimensions: { ...baseDims(), reachability: 'exposed', security: 'exposed' },
          blocking_conditions: [],
          controls_applied: [],
          recovery_actions: [],
          unknown_data: [],
          assumptions: [],
        },
        // Edge-less mitigated component with no trace step in raw payload
        waf_shield: {
          component_id: 'waf_shield',
          component_uid: 'uid-waf',
          name: 'WAF Shield',
          effect_kind: 'mitigated',
          dimensions: { ...baseDims(), security: 'blocked', reachability: 'exposed' },
          blocking_conditions: ['blocked'],
          controls_applied: ['waf'],
          recovery_actions: [],
          unknown_data: [],
          assumptions: [],
        },
        // Disrupted component without explicit edge in raw trace
        worker_q: {
          component_id: 'worker_q',
          component_uid: 'uid-q',
          name: 'Worker Queue',
          effect_kind: 'secondary',
          dimensions: { ...baseDims(), availability: 'degraded', performance: 'degraded' },
          blocking_conditions: [],
          controls_applied: [],
          recovery_actions: [],
          unknown_data: [],
          assumptions: [],
        },
      },
      // Intentionally sparse trace with non-contiguous step_index values
      trace: [
        {
          step_index: 10,
          source_id: null,
          target_id: 'edge_fw',
          relationship_id: null,
          relationship_uid: null,
          transition_rule: 'initial_access',
          outcome: 'breached',
          effect_kind: 'root_cause',
          dimension_changes: { security: 'compromised' },
        },
        {
          step_index: 25,
          source_id: 'edge_fw',
          target_id: 'api_srv',
          relationship_id: 'rel-1',
          relationship_uid: 'uid-rel-1',
          transition_rule: 'lateral_movement',
          outcome: 'propagated',
          effect_kind: 'direct',
          dimension_changes: { security: 'compromised' },
        },
        {
          step_index: 40,
          source_id: 'api_srv',
          target_id: 'core_db',
          relationship_id: 'rel-2',
          relationship_uid: 'uid-rel-2',
          transition_rule: 'data_exfiltration',
          outcome: 'breached',
          effect_kind: 'secondary',
          dimension_changes: { security: 'compromised' },
        },
      ],
    };

    const index = buildSimulationTimelineIndex(partialTraceSim, 25);
    const snap0 = getTimelineSnapshotAtStep(index, 0);
    expect(snap0.statesByComponentId.pub_cdn.dimensions.reachability).toBe('exposed');
    expect(snap0.statesByComponentId.pub_cdn.dimensions.security).toBe('exposed');

    const snapFinal = getTimelineSnapshotAtStep(index, index.maxStep);
    for (const [cid, expectedState] of Object.entries(partialTraceSim.components)) {
      expect(snapFinal.statesByComponentId[cid].dimensions).toEqual(expectedState.dimensions);
      expect(snapFinal.statesByComponentId[cid].effect_kind).toBe(expectedState.effect_kind);
    }

    // Non-contiguous step_index (10, 25, 40) uses ordered position (#2, #3) for edge labels
    const attackOverlay = BUILTIN_OVERLAYS_FALLBACK.find((o) => o.key === 'sim_attack_paths')!;
    const projected = projectTimelineToOverlay(index, 3, attackOverlay, 'security', true, null);
    expect(projected.edges.get('rel-1')?.label).toBe('#2');
    expect(projected.edges.get('rel-2')?.label).toBe('#3');
  });

  it('stops playback on unmount, disables autoplay under reducedMotion, and isolates timeline reset across simulation kinds', () => {
    const index = buildSimulationTimelineIndex(makeSimOutput(3), 25);
    workspaceStore.setActiveOverlayKey('sim_attack_paths');
    workspaceStore.setSimTimelineStep(2);
    workspaceStore.setSimTimelinePlaying(true);

    // Recording a failure simulation while viewing attack overlay must NOT wipe attack timeline step
    workspaceStore.recordSimulationVisualization('twin-d1', {
      ...makeSimOutput(3),
      simulation_kind: 'failure',
    });
    expect(workspaceStore.getState().view.simTimeline.currentStep).toBe(2);

    // Unmounting SimulationTimelineBar while playing resets playing=false
    const { unmount } = render(<SimulationTimelineBar timelineIndex={index} />);
    expect(workspaceStore.getState().view.simTimeline.playing).toBe(true);
    unmount();
    expect(workspaceStore.getState().view.simTimeline.playing).toBe(false);

    // Under prefers-reduced-motion, Play button is disabled while discrete stepping still works
    workspaceStore.setOverlayReducedMotion(true);
    render(<SimulationTimelineBar timelineIndex={index} />);
    const playBtn = screen.getByTestId('timeline-play-btn') as HTMLButtonElement;
    expect(playBtn.disabled).toBe(true);
    fireEvent.click(screen.getByTestId('timeline-prev-btn'));
    expect(workspaceStore.getState().view.simTimeline.currentStep).toBe(1);
  });

  it('renders SimulationTimelineBar and drives step, speed, and t1 vs t2 comparison in workspaceStore', () => {
    const index = buildSimulationTimelineIndex(makeSimOutput(3), 25);
    render(<SimulationTimelineBar timelineIndex={index} />);

    expect(screen.getByTestId('sim-timeline-bar')).toBeTruthy();
    expect(screen.getByTestId('timeline-step-caption').textContent).toContain('Krok 3/3');

    fireEvent.click(screen.getByTestId('timeline-start-btn'));
    expect(workspaceStore.getState().view.simTimeline.currentStep).toBe(0);

    fireEvent.click(screen.getByTestId('timeline-next-btn'));
    expect(workspaceStore.getState().view.simTimeline.currentStep).toBe(1);

    fireEvent.click(screen.getByTestId('timeline-pin-compare-btn'));
    expect(workspaceStore.getState().view.simTimeline.compareStep).toBe(1);

    fireEvent.change(screen.getByTestId('timeline-speed-select'), { target: { value: '4' } });
    expect(workspaceStore.getState().view.simTimeline.speed).toBe(4);

    fireEvent.change(screen.getByTestId('timeline-scrubber'), { target: { value: '3' } });
    expect(workspaceStore.getState().view.simTimeline.currentStep).toBe(3);

    fireEvent.click(screen.getByTestId('timeline-clear-compare-btn'));
    expect(workspaceStore.getState().view.simTimeline.compareStep).toBeNull();
  });
});

describe('VIEW-MS-D1: Saved Views Config & Manager UI (INFRA-176)', () => {
  beforeEach(() => {
    workspaceStore.reset();
    workspaceStore.syncDomain('twin-d1', 4, sampleModel, false);
  });

  afterEach(() => {
    cleanup();
  });

  it('round-trips 100% of presentation config without touching domain signature or revision', () => {
    workspaceStore.setLayerVisibility('network', 'ghost');
    workspaceStore.setLayerVisibility('business_services', 'hidden');
    workspaceStore.setLayerOpacity('network', 0.65);
    workspaceStore.setLayerLock('security', { layout: true, edit: true });
    workspaceStore.setActiveOverlayKey('sec_cves_severity');
    workspaceStore.setActiveSimDimension('confidentiality');
    workspaceStore.setEdgeVisibilityMode('cross_layer');
    workspaceStore.setSelectedEdgeTypes(['CONNECTS_TO']);
    workspaceStore.setMasterFilter({ searchQuery: 'edge', onlyWarnings: true });
    workspaceStore.setDimUnselected(true);
    workspaceStore.toggleOverrideHideComponent('edge_fw');
    workspaceStore.setCamera({ x: 145, y: -60, zoom: 1.35 });

    const domainBefore = { ...workspaceStore.getState().domain };
    const captured = captureWorkspaceViewConfig(workspaceStore.getState().view, {
      groupByHost: true,
      hideHostEdges: false,
    });

    // Reset view state completely, open LayerPanel, and Lock Config on 'network' to verify Lock Config + panel preservation
    workspaceStore.resetLayerView();
    workspaceStore.setActiveOverlayKey(null);
    workspaceStore.setLayerPanelOpen(true);
    workspaceStore.setLayerVisibility('network', 'hidden');
    workspaceStore.setLayerLock('network', { config: true });

    const onGroupByHost = vi.fn();
    const onHideHostEdges = vi.fn();
    const onSetCamera = vi.fn();
    const savedItem: ViewDefinitionItem = {
      id: 'view-1',
      project_id: 'proj-1',
      twin_id: 'twin-d1',
      key: slugifyViewKey('Audyt DMZ Q4'),
      name: 'Audyt DMZ Q4',
      view_mode: 'live',
      perspective: 'security',
      scope: 'private',
      owner_user_id: 'user-1',
      snapshot_id: null,
      simulation_run_id: null,
      description: 'Test view',
      config: captured as unknown as Record<string, unknown>,
      view_version: 1,
      is_default: false,
    };

    applySavedViewToWorkspace(savedItem, { onGroupByHost, onHideHostEdges, onSetCamera });

    const viewAfter = workspaceStore.getState().view;
    expect(viewAfter.activeViewId).toBe('view-1');
    // 'network' had Lock Config enabled -> MUST stay 'hidden' and remain config-locked!
    expect(viewAfter.layerVisibility.network).toBe('hidden');
    expect(viewAfter.layerLocks.network?.config).toBe(true);
    // Open LayerPanel MUST NOT be closed by loading a saved view
    expect(viewAfter.layerPanelOpen).toBe(true);
    expect(viewAfter.layerVisibility.business_services).toBe('hidden');
    expect(viewAfter.layerLocks.security?.edit).toBe(true);
    expect(viewAfter.dimUnselected).toBe(true);
    expect(viewAfter.overrideHiddenComponentIds).toEqual(['edge_fw']);
    expect(viewAfter.activeOverlayKey).toBe('sec_cves_severity');
    expect(viewAfter.activeSimDimension).toBe('confidentiality');
    expect(viewAfter.edgeVisibilityMode).toBe('cross_layer');
    expect(viewAfter.selectedEdgeTypes).toEqual(['CONNECTS_TO']);
    expect(viewAfter.masterFilter.searchQuery).toBe('edge');
    expect(viewAfter.masterFilter.onlyWarnings).toBe(true);
    expect(onSetCamera).toHaveBeenCalledWith({ x: 145, y: -60, zoom: 1.35 });
    expect(onGroupByHost).toHaveBeenCalledWith(true);
    expect(onHideHostEdges).toHaveBeenCalledWith(false);
    expect(workspaceStore.getState().domain).toEqual(domainBefore);
  });

  it('slugifies view keys safely avoiding reserved preset keys and parses JSON bundles', () => {
    expect(slugifyViewKey('finops')).toBe('finops-custom');
    expect(slugifyViewKey('Audyt Sieciowy 2026!')).toBe('audyt-sieciowy-2026');

    const bundle = parseImportedViewBundle(
      JSON.stringify({
        schema_version: '1.0',
        view: {
          key: 'imported-dmz',
          name: 'Imported DMZ',
          perspective: 'security',
          config: { edge_visibility_mode: 'cross_layer' },
        },
      })
    );
    expect(bundle.views).toHaveLength(1);
    expect(bundle.views[0].key).toBe('imported-dmz');
    expect(() => parseImportedViewBundle('{bad json')).toThrow();
  });

  it('renders SavedViewsMenu and triggers create, share, set-default, export, and non-destructive delete', () => {
    const viewItem: ViewDefinitionItem = {
      id: 'v-priv',
      project_id: 'proj-1',
      twin_id: 'twin-d1',
      key: 'moj-widok',
      name: 'Moj Widok',
      view_mode: 'live',
      perspective: 'architecture',
      scope: 'private',
      owner_user_id: 'u-1',
      snapshot_id: null,
      simulation_run_id: null,
      description: 'Opis',
      config: {},
      view_version: 2,
      is_default: false,
    };

    const onSelectView = vi.fn();
    const onCreateView = vi.fn();
    const onUpdateActiveView = vi.fn();
    const onRenameView = vi.fn();
    const onDuplicateView = vi.fn();
    const onShareView = vi.fn();
    const onSetDefaultView = vi.fn();
    const onExportView = vi.fn();
    const onImportViewJson = vi.fn();
    const onDeleteView = vi.fn();

    render(
      <SavedViewsMenu
        views={[viewItem]}
        activeViewId="v-priv"
        defaultViewId={null}
        currentUserId="u-1"
        canWriteShared
        onSelectView={onSelectView}
        onCreateView={onCreateView}
        onUpdateActiveView={onUpdateActiveView}
        onRenameView={onRenameView}
        onDuplicateView={onDuplicateView}
        onShareView={onShareView}
        onSetDefaultView={onSetDefaultView}
        onExportView={onExportView}
        onImportViewJson={onImportViewJson}
        onDeleteView={onDeleteView}
      />
    );

    fireEvent.click(screen.getByTestId('saved-views-btn'));
    expect(screen.getByTestId('saved-views-menu')).toBeTruthy();

    fireEvent.click(screen.getByTestId('saved-view-share-moj-widok'));
    expect(onShareView).toHaveBeenCalledWith(viewItem, 'project');

    fireEvent.click(screen.getByTestId('saved-view-default-moj-widok'));
    expect(onSetDefaultView).toHaveBeenCalledWith(viewItem);

    fireEvent.click(screen.getByTestId('saved-view-export-moj-widok'));
    expect(onExportView).toHaveBeenCalledWith(viewItem);

    // Delete requires confirmation explicitly reminding infrastructure is untouched
    fireEvent.click(screen.getByTestId('saved-view-delete-moj-widok'));
    expect(screen.getByText(/Infrastruktura nie zostanie usunieta/i)).toBeTruthy();
    fireEvent.click(screen.getByTestId('saved-view-confirm-delete-moj-widok'));
    expect(onDeleteView).toHaveBeenCalledWith(viewItem);

    // Create new view form
    fireEvent.click(screen.getByTestId('saved-views-new-btn'));
    fireEvent.change(screen.getByTestId('saved-view-name-input'), { target: { value: 'Widok DR' } });
    fireEvent.submit(screen.getByTestId('saved-views-create-form'));
    expect(onCreateView).toHaveBeenCalledWith(
      expect.objectContaining({ name: 'Widok DR', scope: 'private' })
    );
  });

  it('retains create form input and shows inline error if onCreateView rejects', async () => {
    const failingCreate = vi.fn().mockRejectedValue(new Error('HTTP 409: Duplicate view key'));
    render(
      <SavedViewsMenu
        views={[]}
        activeViewId={null}
        defaultViewId={null}
        currentUserId="u-1"
        canWriteShared={false}
        onSelectView={vi.fn()}
        onCreateView={failingCreate}
        onUpdateActiveView={vi.fn()}
        onRenameView={vi.fn()}
        onDuplicateView={vi.fn()}
        onShareView={vi.fn()}
        onSetDefaultView={vi.fn()}
        onExportView={vi.fn()}
        onImportViewJson={vi.fn()}
        onDeleteView={vi.fn()}
      />
    );

    fireEvent.click(screen.getByTestId('saved-views-btn'));
    fireEvent.click(screen.getByTestId('saved-views-new-btn'));
    const nameInput = screen.getByTestId('saved-view-name-input') as HTMLInputElement;
    fireEvent.change(nameInput, { target: { value: 'Moj Konfliktowy Widok' } });
    fireEvent.submit(screen.getByTestId('saved-views-create-form'));

    const errBanner = await screen.findByTestId('saved-view-create-error');
    expect(errBanner.textContent).toContain('HTTP 409');
    expect((screen.getByTestId('saved-view-name-input') as HTMLInputElement).value).toBe(
      'Moj Konfliktowy Widok'
    );
  });
});
