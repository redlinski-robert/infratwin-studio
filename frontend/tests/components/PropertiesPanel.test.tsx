import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { PropertiesPanel } from '../../src/components/PropertiesPanel';
import type {
  ComponentTypeDef,
  InfraModel,
  RelationshipTypeDef,
} from '../../src/types/infratwin';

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
  it('shows the requested overview and exposes variant actions on demand', async () => {
    const props = makeBaseProps();
    render(<PropertiesPanel {...props} />);

    expect(screen.getByText('Podsumowanie modelu')).toBeInTheDocument();
    expect(screen.getByText('800 PLN')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Klonuj' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByText('Warianty i snapshoty'));
    fireEvent.click(await screen.findByRole('button', { name: 'Klonuj' }));
    fireEvent.click(screen.getByRole('button', { name: 'Snapshot' }));
    expect(props.onCloneTwin).toHaveBeenCalledOnce();
    expect(props.onCreateSnapshot).toHaveBeenCalledOnce();
  });

  it('reveals component property profiles and advanced actions on demand', async () => {
    const props = makeBaseProps();
    render(<PropertiesPanel {...props} selection={{ kind: 'node', id: 'db-1' }} />);

    expect(screen.getByText('Inspektor komponentu')).toBeInTheDocument();
    expect(screen.getByDisplayValue('orders-db')).toBeInTheDocument();

    fireEvent.change(screen.getByDisplayValue('orders-db'), {
      target: { value: 'orders-db-primary' },
    });
    expect(props.onPatchNode).toHaveBeenCalledWith({ name: 'orders-db-primary' });

    expect(screen.queryByRole('spinbutton')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Zasoby' }));
    fireEvent.change(screen.getByRole('spinbutton', { name: 'vCPU' }), { target: { value: '6' } });
    expect(props.onPatchNode).toHaveBeenCalledWith({
      properties: { version: '17.4', cpu_cores: 6, monthly_cost_pln: 300 },
    });

    fireEvent.click(screen.getByText('Konfiguracja zaawansowana'));
    fireEvent.click(await screen.findByRole('button', { name: /Obiekty logiczne/ }));
    expect(props.onOpenBlueprint).toHaveBeenCalledWith('db-1', 'logical');

    fireEvent.click(screen.getByTitle('Odznacz'));
    expect(props.onSelect).toHaveBeenCalledWith(null);
  });

  it('renders relationship inspector for a selected edge', () => {
    const props = makeBaseProps();
    render(<PropertiesPanel {...props} selection={{ kind: 'edge', id: 'rel-1' }} />);

    expect(screen.getByText('Inspektor zależności')).toBeInTheDocument();
    expect(screen.getAllByText(/orders-db/i).length).toBeGreaterThanOrEqual(1);
    fireEvent.click(screen.getByRole('button', { name: 'Pozostałe właściwości' }));
    fireEvent.change(screen.getByRole('textbox', { name: 'Protokół' }), { target: { value: 'TLS' } });
    expect(props.onPatchEdge).toHaveBeenCalledWith({ properties: { protocol: 'TLS' } });
  });

  it('opens the diagnostic field profile for the selected component', async () => {
    render(
      <PropertiesPanel
        {...makeBaseProps()}
        selection={{ kind: 'node', id: 'db-1' }}
        focusField={{ componentId: 'db-1', fieldKey: 'cpu_cores', nonce: 1 }}
      />,
    );

    const field = screen.getByRole('spinbutton', { name: 'vCPU' });
    expect(field).toHaveValue(4);
    await vi.waitFor(() => expect(field).toHaveFocus());
  });

  it('shows a host group with selectable members and preserves host editing', async () => {
    const props = makeBaseProps();
    render(<PropertiesPanel {...props} groupByHost selection={{ kind: 'node', id: 'vm-1' }} />);

    expect(screen.getByText('Inspektor grupy')).toBeInTheDocument();
    expect(screen.getByDisplayValue('vm-prod-01')).toBeInTheDocument();
    fireEvent.click(screen.getByText('Komponenty w grupie'));
    fireEvent.click(await screen.findByRole('button', { name: 'orders-db' }));
    expect(props.onSelect).toHaveBeenCalledWith({ kind: 'node', id: 'db-1' });
  });

  it('uses the supplied view context and keeps the model summary on demand', () => {
    const props = makeBaseProps();
    const onTogglePinned = vi.fn();
    const onClose = vi.fn();
    const { rerender } = render(
      <PropertiesPanel
        {...props}
        pinned
        onTogglePinned={onTogglePinned}
        onClose={onClose}
        showOverview={false}
        context={{ title: 'Warstwa', content: <button type="button">Krycie</button> }}
      />,
    );

    expect(screen.getByRole('complementary', { name: 'Warstwa' })).toBeVisible();
    expect(screen.getByRole('button', { name: 'Krycie' })).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Przypnij inspektor' }));
    fireEvent.click(screen.getByTitle('Zamknij inspektor'));
    expect(onTogglePinned).toHaveBeenCalledOnce();
    expect(onClose).toHaveBeenCalledOnce();

    rerender(<PropertiesPanel {...props} pinned showOverview={false} />);
    expect(screen.getByText('Zaznacz komponent lub relację na grafie.')).toBeVisible();
    expect(screen.queryByText('800 PLN')).not.toBeInTheDocument();
  });
});
