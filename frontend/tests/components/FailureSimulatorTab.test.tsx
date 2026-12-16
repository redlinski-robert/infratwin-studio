import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { FailureSimulatorTab } from '../../src/components/FailureSimulatorTab';
import type {
  ComponentTypeDef,
  FailureSimulationResult,
  InfraModel,
} from '../../src/types/infratwin';

const mockRunFailureSimulation = vi.fn();

vi.mock('../../src/api/client', () => ({
  api: {
    runFailureSimulation: (...args: unknown[]) => mockRunFailureSimulation(...args),
  },
}));

vi.mock('../../src/components/SimulationGraphPreview', () => ({
  SimulationGraphPreview: () => <div data-testid="mock-sim-graph" />,
}));

const TYPES: ComponentTypeDef[] = [
  { key: 'proxmox', version: 1, label: 'Proxmox VE', category: 'Compute', resource_role: 'provider', schema: { properties: {} } },
  { key: 'fastapi', version: 1, label: 'FastAPI', category: 'Application', resource_role: 'consumer', schema: { properties: {} } },
];

const MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    { id: 'pve-1', name: 'PVE-Host-01', type_key: 'proxmox', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
    { id: 'api-1', name: 'Billing-API', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 200, y: 0 } },
  ],
  relationships: [
    { id: 'r1', source: 'api-1', target: 'pve-1', type_key: 'HOSTED_ON', properties: {} },
  ],
};

function sampleFailureResult(): FailureSimulationResult {
  return {
    failure_mode: 'crash_outage',
    failure_mode_label: 'Awaria / Crash',
    duration_hours: 8,
    failover_works: true,
    ha_works: true,
    replication_works: true,
    summary: {
      direct_failed_count: 1,
      cascade_failed_count: 1,
      degraded_count: 0,
      protected_failover_count: 0,
      healthy_count: 0,
      lost_records_total: 0,
      permanent_data_loss: false,
    },
    financial_impact: {
      downtime_loss_pln: 25000,
      sla_penalty_pln: 5000,
      replacement_cost_pln: 0,
      incident_response_cost_pln: 0,
      data_loss_cost_pln: 0,
      reputational_loss_pln: 0,
      legal_penalty_expected_pln: 0,
      legal_penalty_max_pln: 0,
      total_expected_loss_pln: 30000,
      total_worst_case_loss_pln: 40000,
    },
    legal_penalties: {
      total_expected_pln: 0,
      total_max_pln: 0,
      regimes: [],
      obligations: [],
    },
    cost_ledger: [],
    data_loss_events: [],
    affected_components: [
      {
        component_id: 'pve-1',
        component_name: 'PVE-Host-01',
        type_key: 'proxmox',
        category: 'Compute',
        status: 'failed_direct',
        reason: 'Bezpośrednie uszkodzenie źródłowe',
        backup_status: 'N/D',
        rto_minutes: 60,
        rpo_minutes: 15,
        mttr_hours: 4,
        lost_records: 0,
        downtime_loss_pln: 15000,
        sla_penalty_pln: 2000,
        replacement_cost_pln: 0,
        data_loss_cost_pln: 0,
        total_loss_pln: 17000,
      },
    ],
    timeline: [
      { hours: 1, total_loss_pln: 3750, downtime_and_sla_pln: 3750, legal_penalty_pln: 0 },
      { hours: 8, total_loss_pln: 30000, downtime_and_sla_pln: 30000, legal_penalty_pln: 0 },
    ],
    recommendations: [],
    graph_overlay: {
      failed_direct_ids: ['pve-1'],
      failed_cascade_ids: ['api-1'],
      degraded_ids: [],
      protected_ids: [],
      cascade_edge_ids: ['r1'],
    },
  };
}

describe('FailureSimulatorTab Quick Simulation & Methodology Panel', () => {
  beforeEach(() => {
    mockRunFailureSimulation.mockReset();
    mockRunFailureSimulation.mockResolvedValue(sampleFailureResult());
  });

  it('triggers the first disaster preset in 1 click via Quick Failure Simulation button and renders collapsible graph methodology panel', async () => {
    render(
      <FailureSimulatorTab
        hasTwin={true}
        twinId="twin-fail-1"
        revision={1}
        model={MODEL}
        types={TYPES}
        onFocusComponent={vi.fn()}
      />
    );

    // Quick simulation buttons are present both in sidebar and empty placeholder referencing the first preset
    const quickBtn = screen.getByTestId('failure-quick-sim-btn');
    expect(quickBtn.textContent).toContain('Awaria hosta PVE-Host-01');
    expect(screen.getByTestId('failure-quick-sim-sidebar-btn')).toBeTruthy();

    // Clicking Quick Simulation runs the first preset immediately
    fireEvent.click(quickBtn);
    await waitFor(() => {
      expect(mockRunFailureSimulation).toHaveBeenCalledTimes(1);
    });
    expect(mockRunFailureSimulation.mock.calls[0][0]).toMatchObject({
      failed_component_ids: ['pve-1'],
      failure_mode: 'crash_outage',
    });

    // Collapsible Failure Graph Propagation Methodology panel renders in results
    const methPanel = await screen.findByTestId('failure-methodology-panel');
    expect(methPanel.textContent).toContain('HOSTED_ON');
    expect(methPanel.textContent).toContain('BFS');
  });
});
