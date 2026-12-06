import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DiffModal } from '../../src/components/DiffModal';
import type { DiffResult, InfraModel } from '../../src/types/infratwin';

const { getHierarchyTreeMock, getModelMock, diffModelsMock, diffEnvironmentsMock } = vi.hoisted(() => ({
  getHierarchyTreeMock: vi.fn(),
  getModelMock: vi.fn(),
  diffModelsMock: vi.fn(),
  diffEnvironmentsMock: vi.fn(),
}));

vi.mock('../../src/api/client', () => ({
  api: {
    getHierarchyTree: getHierarchyTreeMock,
    getModel: getModelMock,
    getSnapshot: vi.fn(),
    diffModels: diffModelsMock,
    diffEnvironments: diffEnvironmentsMock,
  },
}));

const CURRENT_MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    { id: 'c1', name: 'api-01', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
  ],
  relationships: [],
};

const SAMPLE_DIFF: DiffResult = {
  summary: {
    components_added: 1,
    components_removed: 0,
    components_modified: 1,
    relationships_added: 1,
    relationships_removed: 0,
    relationships_modified: 0,
  },
  deltas: {
    monthly_cost_pln: 250,
    setup_cost_pln: 0,
    cpu_cores: 2,
    memory_gb: 4,
    storage_gb: 50,
  },
  components: {
    added: [{ id: 'c2', name: 'redis-01', type_key: 'redis' }],
    removed: [],
    modified: [
      {
        id: 'c1',
        name: 'api-01',
        type_key: 'fastapi',
        changes: [{ field: 'cpu_cores', before: 2, after: 4 }],
      },
    ],
  },
  relationships: {
    added: [
      {
        id: 'r1',
        source: 'c1',
        target: 'c2',
        source_name: 'api-01',
        target_name: 'redis-01',
        type_key: 'OPTIONAL',
      },
    ],
    removed: [],
    modified: [],
  },
};

describe('DiffModal', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    getHierarchyTreeMock.mockResolvedValue([
      {
        id: 'p1',
        name: 'Core',
        environments: [
          {
            id: 'e1',
            name: 'DEV',
            twins: [
              { id: 't1', name: 'Baseline', revision: 1, graph_revision: 1 },
              { id: 't2', name: 'Candidate', revision: 2, graph_revision: 2 },
            ],
          },
          {
            id: 'e2',
            name: 'PROD',
            twins: [{ id: 't3', name: 'Live', revision: 3, graph_revision: 3 }],
          },
        ],
      },
    ]);
    getModelMock.mockResolvedValue({ model: CURRENT_MODEL, revision: 1 });
    diffModelsMock.mockResolvedValue(SAMPLE_DIFF);
  });

  it('loads hierarchy tree, compares two variants, and displays component and cost deltas', async () => {
    render(
      <DiffModal
        open
        currentProjectId="p1"
        currentEnvId="e1"
        currentTwinId="t1"
        currentModel={CURRENT_MODEL}
        twins={[{ id: 't1', environment_id: 'e1', name: 'Baseline', revision: 1, graph_revision: 1 }]}
        snapshots={[]}
        onClose={vi.fn()}
      />
    );

    await waitFor(() => expect(getHierarchyTreeMock).toHaveBeenCalledTimes(1));

    const selects = screen.getAllByRole('combobox');
    fireEvent.change(selects[0], { target: { value: 'twin:t1' } });
    fireEvent.change(selects[1], { target: { value: 'current:' } });

    fireEvent.click(screen.getByRole('button', { name: 'Porównaj' }));

    await waitFor(() => expect(diffModelsMock).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/Dodane komponenty \(1\)/)).toBeInTheDocument();
    expect(screen.getAllByText(/redis-01/).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Zmodyfikowane komponenty \(1\)/)).toBeInTheDocument();
    expect(screen.getByText(/\+2 vCPU/)).toBeInTheDocument();
  });

  it('returns null when closed', () => {
    const { container } = render(
      <DiffModal
        open={false}
        currentProjectId="p1"
        currentEnvId="e1"
        currentTwinId="t1"
        currentModel={CURRENT_MODEL}
        twins={[]}
        snapshots={[]}
        onClose={vi.fn()}
      />
    );
    expect(container).toBeEmptyDOMElement();
  });
});
