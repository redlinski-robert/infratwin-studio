/**
 * VIEW-MS-D1 (INFRA-171, INFRA-176): Frontend unit & interaction tests for:
 * - Checkpointed discrete Simulation Timeline engine (>1,000 events, O(K) scrub, t1 vs t2 diff, reduced motion, zero mutation)
 * - SimulationTimelineBar UI controls (start/prev/play/next/end, scrubber, speed, pin/clear compare)
 * - Saved Views config serialization & restoration (100% round-trip without domain mutation)
 * - SavedViewsMenu UI controls (save, share, duplicate, set default, export, import, delete)
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ViewSwitcher } from '../../src/components/ViewSwitcher';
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
  normalizeSimpleEdgeMode,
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

  it('renders SimulationTimelineBar and drives step, speed, and scrubber in workspaceStore', () => {
    const index = buildSimulationTimelineIndex(makeSimOutput(3), 25);
    render(<SimulationTimelineBar timelineIndex={index} />);

    expect(screen.getByTestId('sim-timeline-bar')).toBeTruthy();
    expect(screen.getByTestId('timeline-step-caption').textContent).toContain('Krok 3/3');
    expect(screen.queryByTestId('timeline-pin-compare-btn')).toBeNull();

    fireEvent.click(screen.getByTestId('timeline-start-btn'));
    expect(workspaceStore.getState().view.simTimeline.currentStep).toBe(0);

    fireEvent.click(screen.getByTestId('timeline-next-btn'));
    expect(workspaceStore.getState().view.simTimeline.currentStep).toBe(1);

    fireEvent.change(screen.getByTestId('timeline-speed-select'), { target: { value: '4' } });
    expect(workspaceStore.getState().view.simTimeline.speed).toBe(4);

    fireEvent.change(screen.getByTestId('timeline-scrubber'), { target: { value: '3' } });
    expect(workspaceStore.getState().view.simTimeline.currentStep).toBe(3);
  });
});

describe('VIEW-MS-D1: Saved Views Lite Config & ViewSwitcher UI (INFRA-176)', () => {
  beforeEach(() => {
    workspaceStore.reset();
    workspaceStore.syncDomain('twin-d1', 4, sampleModel, false);
  });

  afterEach(() => {
    cleanup();
  });

  it('round-trips Saved Views Lite config without touching domain or manual layout positions', () => {
    workspaceStore.updatePresentationLayout({ edge_fw: { x: 240, y: 180 } });
    workspaceStore.setLayerVisibility('network', 'ghost');
    workspaceStore.setLayerVisibility('business_services', 'hidden');
    workspaceStore.toggleSoloLayer('security');
    workspaceStore.setActiveOverlayKey('sec_vulnerabilities');
    workspaceStore.setEdgeVisibilityMode('selected_types');
    workspaceStore.setSelectedEdgeTypes(['CONNECTS_TO']);

    const domainBefore = { ...workspaceStore.getState().domain };
    const captured = captureWorkspaceViewConfig(workspaceStore.getState().view, {
      groupByHost: true,
    });

    // Reset view state completely and open LayerPanel to verify panel + layoutPositions preservation
    workspaceStore.resetView();
    workspaceStore.setLayerPanelOpen(true);

    const onGroupByHost = vi.fn();
    const savedItem: ViewDefinitionItem = {
      id: 'view-1',
      project_id: 'proj-1',
      twin_id: 'twin-d1',
      key: slugifyViewKey('Audyt DMZ Q4'),
      name: 'Audyt DMZ Q4',
      view_mode: 'live',
      perspective: 'custom',
      scope: 'private',
      owner_user_id: 'user-1',
      snapshot_id: null,
      simulation_run_id: null,
      description: 'Test view',
      config: captured as unknown as Record<string, unknown>,
      view_version: 1,
      is_default: false,
    };

    applySavedViewToWorkspace(savedItem, { onGroupByHost });

    const viewAfter = workspaceStore.getState().view;
    expect(viewAfter.activeViewId).toBe('view-1');
    expect(viewAfter.layerPanelOpen).toBe(true);
    expect(viewAfter.layerVisibility.network).toBe('ghost');
    expect(viewAfter.layerVisibility.business_services).toBe('hidden');
    expect(viewAfter.soloLayerKeys).toEqual(['security']);
    expect(viewAfter.activeOverlayKey).toBe('sec_vulnerabilities');
    expect(viewAfter.edgeVisibilityMode).toBe('selected_types');
    expect(viewAfter.selectedEdgeTypes).toEqual(['CONNECTS_TO']);
    expect(viewAfter.layoutPositions.edge_fw).toEqual({ x: 240, y: 180 });
    expect(onGroupByHost).toHaveBeenCalledWith(true);
    expect(workspaceStore.getState().domain).toEqual(domainBefore);
  });

  it('slugifies view keys safely avoiding reserved preset keys and normalizes legacy edge modes', () => {
    expect(slugifyViewKey('finops')).toBe('finops-custom');
    expect(slugifyViewKey('Audyt Sieciowy 2026!')).toBe('audyt-sieciowy-2026');

    expect(normalizeSimpleEdgeMode('all')).toBe('all');
    expect(normalizeSimpleEdgeMode('selected_types')).toBe('selected_types');
    expect(normalizeSimpleEdgeMode('none')).toBe('none');
    expect(normalizeSimpleEdgeMode('cross_layer')).toBe('all');
    expect(normalizeSimpleEdgeMode('internal')).toBe('all');
    expect(normalizeSimpleEdgeMode('selected_components')).toBe('all');
  });

  it('renders ViewSwitcher Saved Views Lite and triggers select, update, create, and non-destructive delete', () => {
    const viewItem: ViewDefinitionItem = {
      id: 'v-priv',
      project_id: 'proj-1',
      twin_id: 'twin-d1',
      key: 'moj-widok',
      name: 'Moj Widok',
      view_mode: 'live',
      perspective: 'custom',
      scope: 'private',
      owner_user_id: 'u-1',
      snapshot_id: null,
      simulation_run_id: null,
      description: '',
      config: {},
      view_version: 2,
      is_default: false,
    };

    workspaceStore.setActiveViewId('v-priv');
    const onSelectSavedView = vi.fn();
    const onCreateSavedView = vi.fn();
    const onUpdateActiveSavedView = vi.fn();
    const onDeleteSavedView = vi.fn();

    render(
      <ViewSwitcher
        projectId="proj-1"
        savedViews={[viewItem]}
        currentUserId="u-1"
        canWritePersonal
        canWriteShared
        onSelectSavedView={onSelectSavedView}
        onCreateSavedView={onCreateSavedView}
        onUpdateActiveSavedView={onUpdateActiveSavedView}
        onDeleteSavedView={onDeleteSavedView}
      />
    );

    fireEvent.click(screen.getByTestId('view-switcher-btn'));
    expect(screen.getByTestId('view-switcher-menu')).toBeTruthy();

    fireEvent.click(screen.getByTestId('saved-views-update-active-btn'));
    expect(onUpdateActiveSavedView).toHaveBeenCalledWith(viewItem);

    // Delete requires inline confirmation reminding infrastructure is untouched
    fireEvent.click(screen.getByTestId('saved-view-delete-moj-widok'));
    expect(screen.getByText(/Model infrastruktury pozostanie bez zmian/i)).toBeTruthy();
    fireEvent.click(screen.getByTestId('saved-view-confirm-delete-moj-widok'));
    expect(onDeleteSavedView).toHaveBeenCalledWith(viewItem);

    // Create new view form (single name field)
    fireEvent.click(screen.getByTestId('saved-views-new-btn'));
    fireEvent.change(screen.getByTestId('saved-view-name-input'), { target: { value: 'Widok DR' } });
    fireEvent.submit(screen.getByTestId('saved-views-create-form'));
    expect(onCreateSavedView).toHaveBeenCalledWith('Widok DR');
  });

  it('retains create form input and shows inline error if onCreateSavedView rejects', async () => {
    const failingCreate = vi.fn().mockRejectedValue(new Error('HTTP 409: Duplicate view key'));
    render(
      <ViewSwitcher
        projectId="proj-1"
        savedViews={[]}
        currentUserId="u-1"
        canWritePersonal
        canWriteShared={false}
        onSelectSavedView={vi.fn()}
        onCreateSavedView={failingCreate}
        onUpdateActiveSavedView={vi.fn()}
        onDeleteSavedView={vi.fn()}
      />
    );

    fireEvent.click(screen.getByTestId('view-switcher-btn'));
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
