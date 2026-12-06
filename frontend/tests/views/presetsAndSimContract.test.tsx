/**
 * VIEW-MS-C2 (INFRA-175, INFRA-169, INFRA-170): Frontend tests for:
 * - 11 Built-in View Presets Registry, 1-click PresetSwitcher & cloning without domain mutation
 * - Multidimensional Simulation Contract (0-recompute dimension switching, compromised != down)
 * - Stale Result Banner (stale_result on revision N+1) & Explicit View Scope Opt-In (VIEW-SIM-20)
 * - Off-View Impact Banner ("+3 dotkniete komponenty poza aktualnym widokiem") & Temporary Causal Reveal / 1-click Restore
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import type {
  AttackSimulationResult,
  FailureSimulationResult,
  InfraModel,
} from '../../src/types/infratwin';
import { computeDomainSignature, workspaceStore } from '../../src/state/workspaceStore';
import { BUILTIN_PRESETS_FALLBACK, getBuiltinPresetByKey } from '../../src/utils/builtinPresets';
import { getBuiltinOverlayDef } from '../../src/utils/builtinOverlays';
import { evaluateBuiltinOverlay } from '../../src/utils/overlayEngine';
import { resolveGraphVisibility } from '../../src/utils/visibilityEngine';
import {
  adaptAttackResultToContract,
  adaptFailureResultToContract,
  checkSimulationFreshness,
  computeOffViewImpactClient,
  projectSimulationDimensionToOverlay,
} from '../../src/utils/simulationContract';
import { PresetSwitcher } from '../../src/components/PresetSwitcher';
import { SimulationContextBar } from '../../src/components/SimulationContextBar';

function makeModel(): InfraModel {
  return {
    schema_version: '0.1',
    components: [
      {
        id: 'phys-1',
        component_uid: 'uid-phys-1',
        name: 'Baremetal Host 01',
        type_key: 'physical_server',
        type_version: 1,
        properties: { cpu_cores: 16, memory_gb: 64 },
        layout: { x: 0, y: 0 },
      },
      {
        id: 'vm-1',
        component_uid: 'uid-vm-1',
        name: 'App VM 01',
        type_key: 'virtual_machine',
        type_version: 1,
        properties: { cpu_cores: 4, memory_gb: 16 },
        layout: { x: 200, y: 0 },
      },
      {
        id: 'vm-2',
        component_uid: 'uid-vm-2',
        name: 'Worker VM 02',
        type_key: 'virtual_machine',
        type_version: 1,
        properties: { cpu_cores: 4, memory_gb: 16 },
        layout: { x: 200, y: 120 },
      },
      {
        id: 'app-1',
        component_uid: 'uid-app-1',
        name: 'Checkout API',
        type_key: 'fastapi',
        type_version: 1,
        properties: { exposed_public: true, backup_enabled: true, rto_target_minutes: 30 },
        layout: { x: 400, y: 0 },
      },
      {
        id: 'db-1',
        component_uid: 'uid-db-1',
        name: 'Payments DB',
        type_key: 'postgresql',
        type_version: 1,
        properties: { backup_enabled: true, rto_target_minutes: 60 },
        layout: { x: 600, y: 0 },
      },
    ],
    relationships: [
      { id: 'r1', relationship_uid: 'ruid-1', source: 'vm-1', target: 'phys-1', type_key: 'HOSTED_ON', properties: {} },
      { id: 'r2', relationship_uid: 'ruid-2', source: 'vm-2', target: 'phys-1', type_key: 'HOSTED_ON', properties: {} },
      { id: 'r3', relationship_uid: 'ruid-3', source: 'app-1', target: 'vm-1', type_key: 'HOSTED_ON', properties: {} },
      { id: 'r4', relationship_uid: 'ruid-4', source: 'app-1', target: 'db-1', type_key: 'READS_WRITES', properties: {} },
    ],
  };
}

describe('VIEW-MS-C2: 11 Built-in Presets, Simulation Contract, Stale Banner & Off-View Causal Reveal', () => {
  beforeEach(() => {
    workspaceStore.reset();
  });

  it('INFRA-175: registers 11 built-in presets, applies them in 1 click without mutating domain, and supports cloning', () => {
    const model = makeModel();
    const sigBefore = computeDomainSignature(model);
    workspaceStore.syncDomain('twin-1', 3, model, false);

    expect(BUILTIN_PRESETS_FALLBACK).toHaveLength(11);
    const onClone = vi.fn();

    render(<PresetSwitcher projectId="proj-1" onCloneBuiltinPreset={onClone} />);

    fireEvent.click(screen.getByTestId('preset-switcher-btn'));
    expect(screen.getByTestId('preset-switcher-menu')).toBeInTheDocument();

    // Clone FinOps preset without altering built-in original
    fireEvent.click(screen.getByTestId('preset-clone-finops'));
    expect(onClone).toHaveBeenCalledTimes(1);
    expect(onClone.mock.calls[0][0].key).toBe('finops');

    // Apply Security Engineering preset in 1 click
    fireEvent.click(screen.getByTestId('preset-item-security_engineering'));
    const st = workspaceStore.getState();
    expect(st.view.activePresetKey).toBe('security_engineering');
    expect(st.view.activeOverlayKey).toBe('sec_vulnerabilities');
    expect(st.view.layerVisibility.physical_infrastructure).toBe('hidden');
    expect(st.view.layerVisibility.security).toBe('visible');

    // Domain model & revision remain 100% untouched
    expect(st.domain.revision).toBe(3);
    expect(st.domain.dirty).toBe(false);
    expect(st.domain.domainSignature).toBe(sigBefore);
    expect(getBuiltinPresetByKey('security_engineering')?.readonly).toBe(true);
  });

  it('INFRA-169: projects independent simulation dimensions without recomputing, flags stale_result on rev N+1, and enforces VIEW-SIM-20 confirmation', async () => {
    const model = makeModel();
    const sigRev1 = computeDomainSignature(model);
    const atkRes: AttackSimulationResult = {
      outcome: 'compromised',
      outcome_label: 'Kompromitacja',
      attack_profile: 'apt_data_exfiltration',
      attack_profile_label: 'APT',
      attacker_skill: 'nation_state',
      summary: {
        entry_count: 1,
        breached_entry_count: 1,
        blocked_entry_count: 0,
        blocked_attempts_count: 0,
        compromised_count: 2,
        disrupted_business_count: 0,
        total_exposed_records: 1000,
        overall_success_probability: 0.9,
        effective_detection_hours: 12,
        effective_outage_hours: 0,
      },
      entry_points: [],
      blocked_attempts: [],
      financial_impact: {
        downtime_loss_pln: 0,
        sla_penalty_pln: 0,
        data_breach_cost_pln: 50000,
        legal_penalty_expected_pln: 0,
        legal_penalty_max_pln: 0,
        incident_response_cost_pln: 10000,
        replacement_cost_pln: 0,
        reputational_loss_pln: 0,
        ransom_risk_pln: 0,
        total_expected_loss_pln: 60000,
        total_min_loss_pln: 40000,
        total_worst_case_loss_pln: 120000,
      },
      kill_chain: [],
      compromised_components: [],
      data_breaches: [],
      legal_penalties: { total_expected_pln: 0, total_max_pln: 0, regimes: [], obligations: [] },
      cost_ledger: [],
      recommendations: [],
      graph_overlay: {
        entry_ids: ['app-1'],
        breached_entry_ids: ['app-1'],
        blocked_entry_ids: [],
        compromised_ids: ['app-1', 'db-1'],
        defended_ids: [],
        data_breach_ids: ['db-1'],
        disrupted_ids: [],
        attack_edge_ids: ['r4'],
        blocked_edge_ids: [],
      },
    };

    const simOutput = adaptAttackResultToContract(model, 'twin-1', 1, sigRev1, atkRes);
    // Compromised component remains operational in availability while compromised in security & breached in confidentiality
    expect(simOutput.components['db-1'].dimensions.security).toBe('compromised');
    expect(simOutput.components['db-1'].dimensions.confidentiality).toBe('breached');
    expect(simOutput.components['db-1'].dimensions.availability).toBe('operational');

    const baseOv = getBuiltinOverlayDef('sim_attack_paths')!;
    const secProj = projectSimulationDimensionToOverlay(simOutput, 'security', baseOv);
    const availProj = projectSimulationDimensionToOverlay(simOutput, 'availability', baseOv);
    expect(secProj.nodes.get('db-1')?.badgeIconTag).toBe('COMP');
    expect(availProj.nodes.get('db-1')?.badgeIconTag).toBe('OP');

    // Stale detection when model moves from revision 1 to revision 2
    const freshRev1 = checkSimulationFreshness(simOutput, 1, sigRev1);
    const staleRev2 = checkSimulationFreshness(simOutput, 2, sigRev1);
    expect(freshRev1?.stale_result).toBe(false);
    expect(staleRev2?.stale_result).toBe(true);

    const onRunScoped = vi.fn();
    render(
      <SimulationContextBar
        simOutput={simOutput}
        freshness={staleRev2}
        offViewImpact={null}
        visibleComponentIds={['app-1', 'db-1']}
        allComponents={model.components}
        hiddenCauseLayerKeys={[]}
        onRunScopedSimulation={onRunScoped}
      />
    );

    expect(screen.getByTestId('sim-stale-banner')).toBeInTheDocument();

    // Switch dimension to availability -> updates store purely in memory
    fireEvent.click(screen.getByTestId('sim-dim-availability'));
    expect(workspaceStore.getState().view.activeSimDimension).toBe('availability');

    // VIEW-SIM-20: Open View Scope Opt-In modal; run button stays disabled until explicitly confirmed
    fireEvent.click(screen.getByTestId('open-view-scope-sim-btn'));
    expect(screen.getByTestId('sim-view-scope-modal')).toBeInTheDocument();
    const runBtn = screen.getByTestId('view-scope-run-btn');
    expect(runBtn).toBeDisabled();

    fireEvent.click(screen.getByTestId('view-scope-confirm-checkbox'));
    expect(runBtn).not.toBeDisabled();
    fireEvent.click(runBtn);
    expect(onRunScoped).toHaveBeenCalledWith(
      expect.objectContaining({
        simulationKind: 'attack',
        boundaryPolicy: 'include_external_dependencies',
      })
    );
  });

  it('INFRA-170: displays +3 off-view affected banner, temporarily reveals causal path without changing layers, and restores view in 1 click', () => {
    const model = makeModel();
    const sig = computeDomainSignature(model);
    workspaceStore.setLayerVisibility('physical_infrastructure', 'hidden');
    workspaceStore.setLayerVisibility('virtualization', 'hidden');

    const failRes: FailureSimulationResult = {
      failure_mode: 'crash_outage',
      failure_mode_label: 'Awaria',
      duration_hours: 4,
      ha_works: false,
      failover_works: false,
      replication_works: false,
      summary: {
        direct_failed_count: 1,
        cascade_failed_count: 4,
        degraded_count: 0,
        protected_failover_count: 0,
        healthy_count: 0,
        lost_records_total: 0,
        permanent_data_loss: false,
      },
      financial_impact: {
        downtime_loss_pln: 10000,
        sla_penalty_pln: 0,
        data_loss_cost_pln: 0,
        legal_penalty_expected_pln: 0,
        legal_penalty_max_pln: 0,
        incident_response_cost_pln: 2000,
        replacement_cost_pln: 0,
        reputational_loss_pln: 0,
        total_expected_loss_pln: 12000,
        total_worst_case_loss_pln: 15000,
      },
      affected_components: [],
      data_loss_events: [],
      legal_penalties: { total_expected_pln: 0, total_max_pln: 0, regimes: [], obligations: [] },
      cost_ledger: [],
      timeline: [],
      recommendations: [],
      graph_overlay: {
        failed_direct_ids: ['phys-1'],
        failed_cascade_ids: ['vm-1', 'vm-2', 'app-1', 'db-1'],
        degraded_ids: [],
        protected_ids: [],
        cascade_edge_ids: ['r1', 'r2', 'r3', 'r4'],
      },
    };

    const simOutput = adaptFailureResultToContract(model, 'twin-1', 1, sig, failRes);
    // 3 of 5 affected components (phys-1, vm-1, vm-2) are in hidden layers
    const offView = computeOffViewImpactClient(simOutput, {
      'phys-1': 'hidden',
      'vm-1': 'hidden',
      'vm-2': 'hidden',
      'app-1': 'visible',
      'db-1': 'visible',
    });

    expect(offView.off_view_affected_count).toBe(3);
    expect(offView.off_view_root_cause_count).toBe(1);
    expect(offView.banner_message).toContain('+3 dotkniete komponenty poza aktualnym widokiem');
    expect(offView.causal_paths_by_component_id['app-1']?.root_cause_id).toBe('phys-1');

    render(
      <SimulationContextBar
        simOutput={simOutput}
        freshness={{ is_stale: false, stale_result: false, reason: null, sim_revision: 1, current_revision: 1 }}
        offViewImpact={offView}
        visibleComponentIds={['app-1', 'db-1']}
        allComponents={model.components}
        hiddenCauseLayerKeys={['physical_infrastructure']}
      />
    );

    expect(screen.getByTestId('off-view-impact-banner')).toHaveTextContent(
      '+3 dotkniete komponenty poza aktualnym widokiem'
    );

    // Click "Ujawnij sciezke przyczynowa" -> temporarily reveals hidden nodes WITHOUT changing layerVisibility!
    fireEvent.click(screen.getByTestId('reveal-causal-path-btn'));
    const afterReveal = workspaceStore.getState().view;
    expect(afterReveal.causalReveal?.active).toBe(true);
    expect(afterReveal.tempRevealedComponentIds).toContain('phys-1');
    expect(afterReveal.tempRevealedComponentIds).toContain('vm-1');
    expect(afterReveal.layerVisibility.physical_infrastructure).toBe('hidden');
    expect(afterReveal.layerVisibility.virtualization).toBe('hidden');

    // Click "Wroc do widoku" -> restores exact state prior to reveal
    fireEvent.click(screen.getByTestId('restore-view-btn'));
    const afterRestore = workspaceStore.getState().view;
    expect(afterRestore.causalReveal).toBeNull();
    expect(afterRestore.tempRevealedComponentIds).toEqual([]);
    expect(afterRestore.dimUnselected).toBe(false);
    expect(afterRestore.layerVisibility.physical_infrastructure).toBe('hidden');
  });

  it('VIEW-MS-C Review Fixes: snapshot freshness, dirty scope guard, Lock Config preset/cause-layer, lossless causal reveal & FinOps full-model parity', () => {
    const model = makeModel();
    const sig = computeDomainSignature(model);

    // 1. HIGH-1: Live simulation (snapshot_id=null) viewed on snapshot 'snap-1' -> stale_result=true
    const liveSim = adaptAttackResultToContract(model, 'twin-1', 1, sig, {
      outcome: 'compromised',
      outcome_label: 'Kompromitacja',
      attack_profile: 'apt_data_exfiltration',
      attack_profile_label: 'APT',
      attacker_skill: 'high',
      summary: {
        entry_count: 1,
        breached_entry_count: 1,
        blocked_entry_count: 0,
        blocked_attempts_count: 0,
        compromised_count: 1,
        disrupted_business_count: 0,
        total_exposed_records: 0,
        overall_success_probability: 0.8,
        effective_detection_hours: 4,
        effective_outage_hours: 0,
      },
      entry_points: [],
      blocked_attempts: [],
      financial_impact: {
        downtime_loss_pln: 0,
        sla_penalty_pln: 0,
        data_breach_cost_pln: 0,
        legal_penalty_expected_pln: 0,
        legal_penalty_max_pln: 0,
        incident_response_cost_pln: 0,
        replacement_cost_pln: 0,
        reputational_loss_pln: 0,
        ransom_risk_pln: 0,
        total_expected_loss_pln: 0,
        total_min_loss_pln: 0,
        total_worst_case_loss_pln: 0,
      },
      kill_chain: [],
      compromised_components: [],
      data_breaches: [],
      legal_penalties: { total_expected_pln: 0, total_max_pln: 0, regimes: [], obligations: [] },
      cost_ledger: [],
      recommendations: [],
      graph_overlay: {
        entry_ids: ['app-1'],
        breached_entry_ids: ['app-1'],
        blocked_entry_ids: [],
        compromised_ids: ['app-1'],
        defended_ids: [],
        data_breach_ids: ['db-1'],
        disrupted_ids: [],
        attack_edge_ids: ['r4'],
        blocked_edge_ids: [],
      },
    });
    expect(liveSim.components['db-1'].dimensions.confidentiality).toBe('breached');
    expect(checkSimulationFreshness(liveSim, 1, sig, 'snap-1')?.stale_result).toBe(true);

    // 2. HIGH-3 & LOW-4: dirty=true blocks scoped simulation run + Lock Config shows notice on switch cause layer
    workspaceStore.setLayerLock('physical_infrastructure', { config: true });
    workspaceStore.setLayerVisibility('physical_infrastructure', 'hidden');
    const onRunScoped = vi.fn();
    render(
      <SimulationContextBar
        simOutput={liveSim}
        freshness={{ is_stale: false, stale_result: false, reason: null, sim_revision: 1, current_revision: 1 }}
        offViewImpact={{
          total_affected_count: 2,
          visible_affected_count: 1,
          ghost_affected_count: 0,
          off_view_affected_count: 1,
          off_view_root_cause_count: 1,
          hidden_affected_ids: ['phys-1'],
          ghost_affected_ids: [],
          hidden_root_cause_ids: ['phys-1'],
          ghost_root_cause_ids: [],
          banner_message: '+1 dotkniety komponent poza aktualnym widokiem',
          causal_paths_by_component_id: {},
        }}
        visibleComponentIds={['app-1', 'db-1']}
        allComponents={model.components}
        hiddenCauseLayerKeys={['physical_infrastructure']}
        dirty={true}
        onRunScopedSimulation={onRunScoped}
      />
    );
    fireEvent.click(screen.getByTestId('switch-cause-layer-btn'));
    expect(screen.getByTestId('cause-layer-lock-notice')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('open-view-scope-sim-btn'));
    expect(screen.getByTestId('view-scope-dirty-warning')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('view-scope-confirm-checkbox'));
    expect(screen.getByTestId('view-scope-run-btn')).toBeDisabled();

    // 3. MEDIUM-1 & MEDIUM-2: Dedicated causal dimming (zero selection) + lossless manual reveal preservation
    workspaceStore.revealComponentTemporarily('manual-pin');
    workspaceStore.revealCausalPath(['phys-1', 'vm-1'], ['r1'], 'First reveal', true);
    workspaceStore.revealComponentTemporarily('manual-during');
    workspaceStore.revealCausalPath(['vm-2'], ['r2'], 'Second reveal', true);
    expect(workspaceStore.getState().view.tempRevealedComponentIds).toEqual(
      expect.arrayContaining(['manual-pin', 'phys-1', 'vm-1', 'manual-during', 'vm-2'])
    );

    const visRes = resolveGraphVisibility(model.components, new Map(), {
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
      causalHighlightIds: new Set(['phys-1', 'vm-1']),
      causalDimUnrelated: true,
      overrideHiddenComponentIds: new Set(),
      tempRevealedComponentIds: new Set(['phys-1', 'vm-1']),
      tempRevealedLayerKeys: new Set(),
      masterFilter: { searchQuery: '', categories: [], onlyWarnings: false, onlyWithCves: false },
      warningNodeIds: new Set(),
      cveNodeIds: new Set(),
    });
    expect(visRes.get('phys-1')?.node_opacity).toBe(1);
    expect(visRes.get('db-1')?.node_opacity).toBeLessThan(0.5);

    workspaceStore.restoreViewFromCausalReveal();
    const afterRestore = workspaceStore.getState().view;
    expect(afterRestore.tempRevealedComponentIds).toEqual(['manual-pin', 'manual-during']);

    // 4. MEDIUM-3: applyBuiltinPreset respects Lock Config, resets dimUnselected/neighborhood, preserves searchQuery
    workspaceStore.reset();
    workspaceStore.setLayerVisibility('physical_infrastructure', 'visible');
    workspaceStore.setLayerLock('physical_infrastructure', { config: true });
    workspaceStore.setDimUnselected(true);
    workspaceStore.setNeighborhoodHighlight('app-1', 2);
    workspaceStore.setMasterFilter({ searchQuery: 'payments' });

    const secPreset = getBuiltinPresetByKey('security_engineering')!;
    workspaceStore.applyBuiltinPreset(secPreset);
    const afterPreset = workspaceStore.getState().view;
    expect(afterPreset.layerVisibility.physical_infrastructure).toBe('visible'); // Lock Config preserved!
    expect(afterPreset.dimUnselected).toBe(false);
    expect(afterPreset.neighborhoodHighlight).toBeNull();
    expect(afterPreset.masterFilter.searchQuery).toBe('payments');

    // 5. MEDIUM-7: FinOps full-model parity with internal child resources
    const internalChild = {
      id: 'internal-vol-1',
      component_uid: 'uid-int-1',
      name: 'Internal SSD',
      type_key: 'storage',
      type_version: 1,
      parent_id: 'phys-1',
      properties: { monthly_cost_pln: 450 },
      layout: { x: 0, y: 0 },
    };
    const mainWithCost = model.components.map((c) =>
      c.id === 'phys-1' ? { ...c, properties: { ...c.properties, monthly_cost_pln: 1000 } } : c
    );
    const finEval = evaluateBuiltinOverlay('finops_cost', {
      components: mainWithCost,
      allComponents: [...mainWithCost, internalChild],
      relationships: model.relationships,
      typeMap: new Map(),
    })!;
    expect(finEval.summaryMetrics.find((m) => m.label === 'Suma/mies.')?.value).toMatch(/1[\s\u00a0]?450/);
    expect(finEval.summaryMetrics.find((m) => m.label === 'Zasoby wewn.')?.value).toMatch(/450/);
  });
});
