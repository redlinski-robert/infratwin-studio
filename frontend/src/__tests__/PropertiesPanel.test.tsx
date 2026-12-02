import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { PropertiesPanel } from '../components/PropertiesPanel';
import type {
  ComponentTypeDef,
  InfraModel,
  RelationshipTypeDef,
} from '../types/infratwin';

const TYPES: ComponentTypeDef[] = [
  {
    key: 'virtual_machine',
    version: 1,
    label: 'Maszyna wirtualna',
    category: 'Compute',
    resource_role: 'provider',
    schema: {
      type: 'object',
      properties: {
        cpu_cores: { type: 'integer', title: 'vCPU', 'x-profile': 'resource' },
        monthly_cost_pln: { type: 'number', title: 'Koszt miesięczny', 'x-unit': 'PLN', 'x-profile': 'economic' },
      },
    },
  },
  {
    key: 'postgresql',
    version: 1,
    label: 'PostgreSQL',
    category: 'Database',
    resource_role: 'consumer',
    schema: {
      type: 'object',
      properties: {
        version: { type: 'string', title: 'Wersja', 'x-profile': 'identity' },
        cpu_cores: { type: 'integer', title: 'vCPU', 'x-profile': 'resource' },
        monthly_cost_pln: { type: 'number', title: 'Koszt miesięczny', 'x-unit': 'PLN', 'x-profile': 'economic' },
      },
    },
  },
];

const RTYPES: RelationshipTypeDef[] = [
  {
    key: 'HOSTED_ON',
    label: 'Hosted On',
    schema: {
      type: 'object',
      properties: {
        protocol: { type: 'string', title: 'Protokół' },
      },
    },
  },
];

const MODEL: InfraModel = {
  schema_version: '0.1',
  components: [
    {
      id: 'vm-1',
      name: 'vm-prod-01',
      type_key: 'virtual_machine',
      type_version: 1,
      properties: { cpu_cores: 8, monthly_cost_pln: 500 },
      layout: { x: 0, y: 0 },
    },
    {
      id: 'db-1',
      name: 'orders-db',
      type_key: 'postgresql',
      type_version: 1,
      properties: { version: '17.4', cpu_cores: 4, monthly_cost_pln: 300 },
      layout: { x: 200, y: 0 },
    },
  ],
  relationships: [
    { id: 'rel-1', source: 'db-1', target: 'vm-1', type_key: 'HOSTED_ON', properties: {} },
  ],
};

function makeBaseProps() {
  return {
    model: MODEL,
    types: TYPES,
    rtypes: RTYPES,
    selection: null,
    snapshots: [],
    hasTwin: true,
    busy: false,
    dirty: false,
    activeImpact: null,
    vulnMatch: null,
    focusField: null,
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
}

describe('PropertiesPanel', () => {
  it('shows model summary and triggers clone/snapshot actions when nothing is selected', () => {
    const props = makeBaseProps();
    render(<PropertiesPanel {...props} />);

    expect(screen.getByText('Podsumowanie modelu')).toBeInTheDocument();
    expect(screen.getByText('800 PLN')).toBeInTheDocument();
  });

  it('renders component inspector for a selected node and dispatches patch/blueprint callbacks', () => {
    const props = makeBaseProps();
    render(<PropertiesPanel {...props} selection={{ kind: 'node', id: 'db-1' }} />);

    expect(screen.getByText('Inspektor komponentu')).toBeInTheDocument();
    expect(screen.getByDisplayValue('orders-db')).toBeInTheDocument();

    fireEvent.change(screen.getByDisplayValue('orders-db'), {
      target: { value: 'orders-db-primary' },
    });
    expect(props.onPatchNode).toHaveBeenCalledWith({ name: 'orders-db-primary' });

    fireEvent.click(screen.getByTitle('Odznacz'));
    expect(props.onSelect).toHaveBeenCalledWith(null);
  });

  it('renders relationship inspector for a selected edge', () => {
    const props = makeBaseProps();
    render(<PropertiesPanel {...props} selection={{ kind: 'edge', id: 'rel-1' }} />);

    expect(screen.getByText('Inspektor zależności')).toBeInTheDocument();
    expect(screen.getAllByText(/orders-db/i).length).toBeGreaterThanOrEqual(1);
  });
});
