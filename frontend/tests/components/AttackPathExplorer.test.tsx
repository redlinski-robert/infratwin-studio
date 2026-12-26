import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { AttackPathExplorer, computePathHeatmapWeights } from '../../src/components/AttackPathExplorer';
import { buildOverlay3DCatalog, resolveOverlay3DEvaluation } from '../../src/features/layer3d/overlay3dAdapter';
import type {
  AttackPathAnalysisResult,
  AttackSimulationResult,
  ComponentNode,
  ComponentTypeDef,
  RelationshipEdge,
} from '../../src/types/infratwin';
import { evaluateBuiltinOverlay } from '../../src/utils/overlayEngine';

function makeSampleAnalysis(): AttackPathAnalysisResult {
  return {
    paths: {
      ap_fast0001: {
        id: 'ap_fast0001',
        entry_component_id: 'gw',
        target_component_id: 'db-small',
        node_ids: ['gw', 'db-small'],
        node_names: ['Public-GW', 'Catalog-DB'],
        node_codes: ['C001', 'C003'],
        edge_ids: ['e1'],
        edge_types: ['READS_WRITES'],
        hop_count: 1,
        scenario_context: { attack_profile: 'apt_data_exfiltration', attacker_skill: 'high', simulation_mode: 'deterministic' },
        validation_status: 'model_allowed',
        finding_references: ['T001'],
        control_references: [],
        metrics: {
          shortest_path: {
            criterion_id: 'shortest_path',
            value: 1,
            presence: 'available',
            unit: 'hops',
            evaluation_method: 'exact',
            provider_module: 'topology',
            provenance: ['edge_count=1'],
            assumptions: [],
            warnings: [],
          },
          residual_risk: {
            criterion_id: 'residual_risk',
            value: 12.0,
            presence: 'available',
            unit: 'score_0_25',
            evaluation_method: 'modelled_score',
            provider_module: 'threat_modeling',
            provenance: ['findings=T001'],
            assumptions: [],
            warnings: [],
          },
          blast_radius: {
            criterion_id: 'blast_radius',
            value: 2,
            presence: 'available',
            unit: 'components',
            evaluation_method: 'deterministic_contract',
            provider_module: 'failure_module',
            provenance: ['path_nodes=2', 'downstream_consequences=0'],
            assumptions: [],
            warnings: [],
          },
        },
        evaluation_status: 'complete',
        evaluation_method: 'deterministic_contract',
        evaluation_version: '2.0.0',
        evaluation_digest: 'abc123',
        evidence_references: [],
        assumptions: [],
        warnings: [],
        steps: [
          {
            step_index: 0,
            source_id: null,
            target_id: 'gw',
            edge_id: null,
            edge_type: 'INTERNET_ENTRY',
            stage: 'Initial Access',
            step_status: 'allowed',
            step_score: 0.78,
            via_cves: [],
            via_misconfigs: ['NO_TLS'],
            applied_controls: [],
            blocking_reasons: [],
            missing_inputs: [],
            crosses_boundary: false,
            rationale: 'Entry breached',
          },
          {
            step_index: 1,
            source_id: 'gw',
            target_id: 'db-small',
            edge_id: 'e1',
            edge_type: 'READS_WRITES',
            stage: 'Lateral Movement',
            step_status: 'allowed',
            step_score: 0.65,
            via_cves: [],
            via_misconfigs: [],
            applied_controls: [],
            blocking_reasons: [],
            missing_inputs: [],
            crosses_boundary: true,
            rationale: 'Lateral hop',
          },
        ],
        consequences: {
          path_node_ids: ['gw', 'db-small'],
          consequence_node_ids: [],
          disrupted_business_ids: [],
          data_breach_node_ids: ['db-small'],
          dos_only_node_ids: [],
          protected_by_resilience_ids: [],
          affected_regimes: [],
        },
      },
      ap_risk0002: {
        id: 'ap_risk0002',
        entry_component_id: 'gw',
        target_component_id: 'db-pii',
        node_ids: ['gw', 'hub', 'db-pii'],
        node_names: ['Public-GW', 'Core-Hub', 'Customers-PII'],
        node_codes: ['C001', 'C002', 'C004'],
        edge_ids: ['e2', 'e3'],
        edge_types: ['CALLS_API', 'READS_WRITES'],
        hop_count: 2,
        scenario_context: { attack_profile: 'apt_data_exfiltration', attacker_skill: 'high', simulation_mode: 'deterministic' },
        validation_status: 'conditional',
        finding_references: ['T001', 'T004', 'T006'],
        control_references: [],
        metrics: {
          shortest_path: {
            criterion_id: 'shortest_path',
            value: 2,
            presence: 'available',
            unit: 'hops',
            evaluation_method: 'exact',
            provider_module: 'topology',
            provenance: ['edge_count=2'],
            assumptions: [],
            warnings: [],
          },
          residual_risk: {
            criterion_id: 'residual_risk',
            value: 22.4,
            presence: 'available',
            unit: 'score_0_25',
            evaluation_method: 'modelled_score',
            provider_module: 'threat_modeling',
            provenance: ['findings=T001,T004,T006'],
            assumptions: [],
            warnings: [],
          },
          blast_radius: {
            criterion_id: 'blast_radius',
            value: 5,
            presence: 'available',
            unit: 'components',
            evaluation_method: 'deterministic_contract',
            provider_module: 'failure_module',
            provenance: ['path_nodes=3', 'downstream_consequences=2'],
            assumptions: [],
            warnings: [],
          },
        },
        evaluation_status: 'complete',
        evaluation_method: 'deterministic_contract',
        evaluation_version: '2.0.0',
        evaluation_digest: 'def456',
        evidence_references: [],
        assumptions: [],
        warnings: [],
        steps: [
          {
            step_index: 0,
            source_id: null,
            target_id: 'gw',
            edge_id: null,
            edge_type: 'INTERNET_ENTRY',
            stage: 'Initial Access',
            step_status: 'allowed',
            step_score: 0.78,
            via_cves: [],
            via_misconfigs: ['NO_TLS'],
            applied_controls: [],
            blocking_reasons: [],
            missing_inputs: [],
            crosses_boundary: false,
            rationale: 'Entry breached',
          },
          {
            step_index: 1,
            source_id: 'gw',
            target_id: 'hub',
            edge_id: 'e2',
            edge_type: 'CALLS_API',
            stage: 'Lateral Movement',
            step_status: 'conditional',
            step_score: 0.62,
            via_cves: [],
            via_misconfigs: [],
            applied_controls: [],
            blocking_reasons: [],
            missing_inputs: ['relationship.e2.auth_mechanism'],
            crosses_boundary: true,
            rationale: 'Conditional hop',
          },
        ],
        consequences: {
          path_node_ids: ['gw', 'hub', 'db-pii'],
          consequence_node_ids: ['billing', 'checkout'],
          disrupted_business_ids: ['checkout'],
          data_breach_node_ids: ['db-pii'],
          dos_only_node_ids: [],
          protected_by_resilience_ids: ['ha-replica'],
          affected_regimes: ['rodo_gdpr'],
        },
      },
    },
    rankings: {
      residual_risk: {
        criterion_id: 'residual_risk',
        criterion_name: 'Ryzyko rezydualne',
        criterion_name_en: 'Residual Risk',
        category: 'security',
        direction: 'maximize',
        unit: 'score_0_25',
        availability: 'available',
        ranking_mode: 'strict',
        top_k_requested: 5,
        total_eligible: 2,
        excluded_missing_count: 0,
        filtered_by_diversity_count: 0,
        items: [
          {
            path_id: 'ap_risk0002',
            rank: 1,
            criterion_id: 'residual_risk',
            value: 22.4,
            unit: 'score_0_25',
            direction: 'maximize',
            evaluation_status: 'complete',
            evaluation_method: 'modelled_score',
            ranking_mode: 'strict',
            rationale: 'Pozycja #1 wg Ryzyko rezydualne',
            contributions: [],
          },
          {
            path_id: 'ap_fast0001',
            rank: 2,
            criterion_id: 'residual_risk',
            value: 12.0,
            unit: 'score_0_25',
            direction: 'maximize',
            evaluation_status: 'complete',
            evaluation_method: 'modelled_score',
            ranking_mode: 'strict',
            rationale: 'Pozycja #2 wg Ryzyko rezydualne',
            contributions: [],
          },
        ],
        normalization_notes: [],
        warnings: [],
        methodology: 'Length-calibrated residual risk',
        limitations: [],
      },
      shortest_path: {
        criterion_id: 'shortest_path',
        criterion_name: 'Najmniejsza liczba przejść',
        criterion_name_en: 'Shortest Path',
        category: 'topological',
        direction: 'minimize',
        unit: 'hops',
        availability: 'available',
        ranking_mode: 'strict',
        top_k_requested: 5,
        total_eligible: 2,
        excluded_missing_count: 0,
        filtered_by_diversity_count: 0,
        items: [
          {
            path_id: 'ap_fast0001',
            rank: 1,
            criterion_id: 'shortest_path',
            value: 1,
            unit: 'hops',
            direction: 'minimize',
            evaluation_status: 'complete',
            evaluation_method: 'exact',
            ranking_mode: 'strict',
            rationale: 'Pozycja #1 wg Najmniejsza liczba przejść',
            contributions: [],
          },
          {
            path_id: 'ap_risk0002',
            rank: 2,
            criterion_id: 'shortest_path',
            value: 2,
            unit: 'hops',
            direction: 'minimize',
            evaluation_status: 'complete',
            evaluation_method: 'exact',
            ranking_mode: 'strict',
            rationale: 'Pozycja #2 wg Najmniejsza liczba przejść',
            contributions: [],
          },
        ],
        normalization_notes: [],
        warnings: [],
        methodology: 'Exact hop count',
        limitations: [],
      },
      expected_financial_loss: {
        criterion_id: 'expected_financial_loss',
        criterion_name: 'Oczekiwana strata finansowa',
        criterion_name_en: 'Expected Financial Loss',
        category: 'economic',
        direction: 'maximize',
        unit: 'PLN',
        availability: 'unavailable',
        unavailable_reason: 'Brak skalibrowanego probabilistycznego modelu.',
        ranking_mode: 'strict',
        top_k_requested: 5,
        total_eligible: 0,
        excluded_missing_count: 2,
        filtered_by_diversity_count: 0,
        items: [],
        normalization_notes: [],
        warnings: [],
        methodology: 'Requires calibrated probability model',
        limitations: [],
      },
    },
    criteria_catalog: [
      {
        criterion_id: 'residual_risk',
        name: 'Ryzyko rezydualne',
        name_en: 'Residual Risk',
        description: 'Residual path risk',
        description_en: 'Residual path risk',
        category: 'security',
        unit: 'score_0_25',
        direction: 'maximize',
        status: 'available',
        available_count: 2,
        total_candidates: 2,
        required_inputs: [],
        provider_module: 'threat_modeling',
        evaluation_method: 'modelled_score',
        methodology: '0.6*max + 0.4*mean',
        limitations: [],
        is_composite: false,
      },
      {
        criterion_id: 'shortest_path',
        name: 'Najmniejsza liczba przejść',
        name_en: 'Shortest Path',
        description: 'Min hops',
        description_en: 'Min hops',
        category: 'topological',
        unit: 'hops',
        direction: 'minimize',
        status: 'available',
        available_count: 2,
        total_candidates: 2,
        required_inputs: [],
        provider_module: 'topology',
        evaluation_method: 'exact',
        methodology: 'Exact hops',
        limitations: [],
        is_composite: false,
      },
      {
        criterion_id: 'control_coverage_gap',
        name: 'Luki w pokryciu zabezpieczeniami',
        name_en: 'Control Coverage Gap',
        description: 'Control gap',
        description_en: 'Control gap',
        category: 'security',
        unit: 'percent',
        direction: 'maximize',
        status: 'not_evaluated',
        available_count: 0,
        total_candidates: 2,
        reason: 'Kryterium nie zostało jeszcze wybrane (leniwa ewaluacja).',
        required_inputs: ['controls'],
        provider_module: 'threat_modeling',
        evaluation_method: 'deterministic_contract',
        methodology: 'Control gap pct',
        limitations: [],
        is_composite: false,
      },
      {
        criterion_id: 'expected_financial_loss',
        name: 'Oczekiwana strata finansowa',
        name_en: 'Expected Financial Loss',
        description: 'Probabilistic E[L]',
        description_en: 'Probabilistic E[L]',
        category: 'economic',
        unit: 'PLN',
        direction: 'maximize',
        status: 'unavailable',
        available_count: 0,
        total_candidates: 2,
        reason: 'Brak skalibrowanego probabilistycznego modelu.',
        required_inputs: ['calibrated_probability_model'],
        provider_module: 'cost_module',
        evaluation_method: 'unavailable',
        methodology: 'Requires calibrated probability model',
        limitations: [],
        is_composite: false,
      },
    ],
    metadata: {
      candidate_count: 2,
      evaluated_count: 2,
      allowed_count: 1,
      conditional_count: 1,
      blocked_count: 0,
      expansions: 5,
      search_complete: true,
      ranking_scope: 'complete_bounded_search',
      termination_reason: 'exhausted',
      depth_pruned: false,
      slack_pruned: false,
      visit_cap_pruned: false,
      entry_count: 1,
      target_count: 2,
      entry_coverage: { gw: { expansions: 5, candidates: 2 } },
      wall_time_ms: 1.4,
      candidate_generation_ms: 0.4,
      evaluation_ms: 0.8,
      ranking_ms: 0.2,
      model_version: '0.1',
      methodology_version: '2.0.0',
      engine_version: '0.3.0-rc.1',
      simulation_mode: 'deterministic',
      evaluated_stages: ['topology', 'threat_findings', 'blast_radius'],
      assumptions: [],
      warnings: [],
    },
  };
}

describe('AttackPathExplorer & 2D/3D Overlay Integration', () => {
  it('switches independent criterion tabs, selects paths, compares scenarios, and shows unavailable reasons', () => {
    const analysis = makeSampleAnalysis();
    const onSelectPath = vi.fn();
    const onRunQuery = vi.fn();

    render(
      <AttackPathExplorer
        analysis={analysis}
        selectedPathId="ap_risk0002"
        onSelectPath={onSelectPath}
        onRunQuery={onRunQuery}
      />
    );

    // Detail pane separates path nodes from downstream consequence nodes
    const detailPane = screen.getByTestId('ap-detail-pane');
    expect(detailPane).toHaveTextContent('ap_risk0002');
    expect(detailPane).toHaveTextContent('billing');
    expect(detailPane).toHaveTextContent('checkout');
    expect(detailPane).toHaveTextContent('ha-replica');

    // Switch to Shortest Path tab (independent ranking puts ap_fast0001 at #1)
    const shortestTab = screen.getByRole('tab', { name: /Najmniejsza liczba przejść/i });
    fireEvent.click(shortestTab);
    expect(shortestTab).toHaveAttribute('aria-selected', 'true');

    // Switch to Unavailable criterion tab -> shows explicit reason
    const unavailTab = screen.getByRole('tab', { name: /Oczekiwana strata finansowa/i });
    fireEvent.click(unavailTab);
    expect(screen.getByText(/Brak skalibrowanego probabilistycznego modelu/i)).toBeInTheDocument();

    // Switch back to Residual Risk and select both paths for comparison
    fireEvent.click(screen.getByRole('tab', { name: /Ryzyko rezydualne/i }));
    const cmpBtns = screen.getAllByTitle(/Porównaj|Compare/i);
    fireEvent.click(cmpBtns[0]);
    fireEvent.click(cmpBtns[1]);
    expect(screen.getByTestId('ap-compare-panel')).toBeInTheDocument();

    // Open Custom Weights configurator and verify not_evaluated criterion is enabled while unavailable is disabled (C1)
    fireEvent.click(screen.getByRole('button', { name: /Własne wagi|Custom Weights/i }));
    expect(screen.getByTestId('ap-custom-weights')).toBeInTheDocument();

    // Open Criteria Picker: control_coverage_gap (not_evaluated) MUST be selectable, expected_financial_loss disabled (C1)
    fireEvent.click(screen.getByRole('button', { name: /Wybierz kryteria|Select criteria/i }));
    const picker = screen.getByTestId('ap-criteria-picker');
    const lazyCheckbox = picker.querySelector('input[type="checkbox"]:not([disabled])');
    expect(lazyCheckbox).toBeTruthy();
    const controlCheckbox = screen.getByLabelText(/Luki w pokryciu zabezpieczeniami|Control Coverage Gap/i) as HTMLInputElement;
    expect(controlCheckbox.disabled).toBe(false);
    const eflCheckbox = screen.getByLabelText(/Oczekiwana strata finansowa|Expected Financial Loss/i) as HTMLInputElement;
    expect(eflCheckbox.disabled).toBe(true);

    // Selecting lazy criterion and clicking Recalculate sends it in onRunQuery
    fireEvent.click(controlCheckbox);
    fireEvent.click(screen.getAllByRole('button', { name: /Przelicz ścieżki|Recalculate Paths/i })[0]);
    expect(onRunQuery).toHaveBeenCalled();
    expect(onRunQuery.mock.calls[0][0].criteria).toContain('control_coverage_gap');

    // Path details badges show plain-language validation status and evaluation method (never raw deterministic_contract)
    const valBadge = screen.getByTestId('path-validation-status-badge');
    const methodBadge = screen.getByTestId('path-eval-method-badge');
    expect(valBadge.textContent).toMatch(/Zgodna z regułami modelu|Warunkowa \(wymaga założeń\)|Allowed by model rules|Conditional \(needs assumptions\)/i);
    expect(valBadge.getAttribute('title')).toBeTruthy();
    expect(methodBadge.textContent).not.toContain('deterministic_contract');
    expect(methodBadge.textContent).toMatch(/Reguły deterministyczne modelu|Deterministic model rules/i);
    expect(methodBadge.getAttribute('title')).toBeTruthy();

    // Options / Top-N drawer explains Top-N clearly
    fireEvent.click(screen.getByTestId('ap-options-toggle-btn'));
    const advDrawer = screen.getByTestId('ap-advanced-options');
    expect(advDrawer.textContent).toMatch(/Liczba najlepszych ścieżek na kryterium|Top paths per criterion/i);

    // Keyboard accessibility (L1) & userInitiated flag (M1) on path cards
    const pathCards = screen.getAllByRole('button').filter((el) => el.classList.contains('ap-path-card'));
    expect(pathCards.length).toBeGreaterThanOrEqual(2);
    fireEvent.keyDown(pathCards[1], { key: 'Enter' });
    expect(onSelectPath).toHaveBeenCalledWith('ap_fast0001', true);
  });

  it('computes normalized path heatmap weights without duplicating paths', () => {
    const analysis = makeSampleAnalysis();
    const weights = computePathHeatmapWeights(analysis);
    // gw appears in both unique paths (2/2 = 1.0); hub appears in 1/2 = 0.5
    expect(weights.get('gw')).toBe(1);
    expect(weights.get('hub')).toBe(0.5);
  });

  it('reuses selected AttackPath in both 2D overlayEngine and 3D Layer3D overlay adapter separating path vs consequences', () => {
    const analysis = makeSampleAnalysis();
    const components: ComponentNode[] = [
      { id: 'gw', name: 'Public-GW', type_key: 'nginx', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
      { id: 'hub', name: 'Core-Hub', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 200, y: 0 } },
      { id: 'db-pii', name: 'Customers-PII', type_key: 'postgresql', type_version: 1, properties: {}, layout: { x: 400, y: 0 } },
      { id: 'billing', name: 'Billing', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 400, y: 200 } },
      { id: 'ha-replica', name: 'HA-Replica', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 600, y: 200 } },
    ];
    const relationships: RelationshipEdge[] = [
      { id: 'e2', source: 'gw', target: 'hub', type_key: 'CALLS_API', properties: {} },
      { id: 'e3', source: 'hub', target: 'db-pii', type_key: 'READS_WRITES', properties: {} },
    ];
    const typeMap = new Map<string, ComponentTypeDef>([
      ['nginx@1', { key: 'nginx', version: 1, label: 'NGINX', category: 'Network', resource_role: 'consumer', schema: { properties: {} } }],
      ['fastapi@1', { key: 'fastapi', version: 1, label: 'FastAPI', category: 'Application', resource_role: 'consumer', schema: { properties: {} } }],
      ['postgresql@1', { key: 'postgresql', version: 1, label: 'PostgreSQL', category: 'Database', resource_role: 'consumer', schema: { properties: {} } }],
    ]);
    const attackResult = {
      outcome: 'compromised',
      outcome_label: 'Compromised',
      attack_profile: 'apt_data_exfiltration',
      attack_profile_label: 'APT',
      attacker_skill: 'high',
      summary: {
        entry_count: 1,
        breached_entry_count: 1,
        blocked_entry_count: 0,
        blocked_attempts_count: 0,
        compromised_count: 3,
        disrupted_business_count: 1,
        total_exposed_records: 10000,
        overall_success_probability: 0.78,
        effective_detection_hours: 18,
        effective_outage_hours: 6,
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
      attack_path_analysis: analysis,
      graph_overlay: {
        entry_ids: ['gw'],
        breached_entry_ids: ['gw'],
        blocked_entry_ids: [],
        compromised_ids: ['gw', 'hub', 'db-pii'],
        defended_ids: [],
        data_breach_ids: ['db-pii'],
        disrupted_ids: ['billing'],
        attack_edge_ids: ['e2', 'e3'],
        blocked_edge_ids: [],
      },
    } as AttackSimulationResult;

    const eval2d = evaluateBuiltinOverlay('sim_attack_paths', {
      components,
      relationships,
      typeMap,
      attackResult,
      selectedAttackPathId: 'ap_risk0002',
    });
    expect(eval2d?.status).toBe('active');
    expect(eval2d?.nodes.get('gw')?.badgeIconTag).toBe('ENTRY');
    expect(eval2d?.nodes.get('hub')?.badgeIconTag).toBe('PATH');
    expect(eval2d?.nodes.get('db-pii')?.badgeIconTag).toBe('BREACH');
    expect(eval2d?.nodes.get('billing')?.badgeIconTag).toBe('CONS');
    expect(eval2d?.nodes.get('ha-replica')?.badgeIconTag).toBe('HA-OK');
    expect(eval2d?.edges.has('e2')).toBe(true);
    expect(eval2d?.edges.has('e3')).toBe(true);

    // 3D adapter exposes sim_attack_paths and produces identical node semantics without recomputation
    const catalog3d = buildOverlay3DCatalog({ components, relationships, typeMap, attackResult, selectedAttackPathId: 'ap_risk0002' });
    expect(catalog3d.some((item) => item.key === 'sim_attack_paths' && item.available)).toBe(true);
    const eval3d = resolveOverlay3DEvaluation('sim_attack_paths', null, {
      components,
      relationships,
      typeMap,
      attackResult,
      selectedAttackPathId: 'ap_risk0002',
    });
    expect(eval3d?.nodes.get('billing')?.badgeIconTag).toBe('CONS');
    expect(eval3d?.nodes.get('hub')?.badgeIconTag).toBe('PATH');
  });
});
