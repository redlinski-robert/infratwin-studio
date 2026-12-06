import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ComponentCatalog } from '../../src/components/ComponentCatalog';
import type { ComponentTypeDef } from '../../src/types/infratwin';
import type { InfraModuleDef } from '../../src/utils/modules';

const TYPES: ComponentTypeDef[] = [
  {
    key: 'virtual_machine',
    version: 1,
    label: 'Maszyna wirtualna',
    category: 'Compute',
    resource_role: 'provider',
    presentation_scope: 'main_graph',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'postgresql',
    version: 1,
    label: 'PostgreSQL',
    category: 'Database',
    resource_role: 'consumer',
    presentation_scope: 'both',
    schema: { type: 'object', properties: {} },
  },
  {
    key: 'pg_table',
    version: 1,
    label: 'PG Table Internal',
    category: 'Database',
    resource_role: 'logical',
    presentation_scope: 'blueprint_only',
    schema: { type: 'object', properties: {} },
  },
];

const MODULES: InfraModuleDef[] = [
  {
    id: 'mod-custom',
    name: 'Custom Web Trio',
    description: 'Nginx + API + DB',
    badge: '3 elem.',
    custom: true,
    components: [],
    relationships: [],
  },
];

describe('ComponentCatalog', () => {
  it('hides blueprint_only types, filters by search and role, and dispatches callbacks', () => {
    const onAddComponent = vi.fn();
    const onAddModule = vi.fn();
    const onDeleteCustomModule = vi.fn();

    render(
      <ComponentCatalog
        types={TYPES}
        modules={MODULES}
        hasTwin
        canSaveModule
        busy={false}
        onAddComponent={onAddComponent}
        onAddModule={onAddModule}
        onSaveCurrentAsModule={vi.fn()}
        onDeleteCustomModule={onDeleteCustomModule}
        onRegisterCustomType={vi.fn(async () => true)}
      />
    );

    // blueprint_only item is excluded from main graph catalog
    expect(screen.queryByText('PG Table Internal')).not.toBeInTheDocument();
    expect(screen.getByText('Maszyna wirtualna')).toBeInTheDocument();
    expect(screen.getByText('PostgreSQL')).toBeInTheDocument();

    // Role filter narrows to providers only
    fireEvent.click(screen.getByRole('button', { name: 'Hosty' }));
    expect(screen.getByText('Maszyna wirtualna')).toBeInTheDocument();
    expect(screen.queryByText('PostgreSQL')).not.toBeInTheDocument();

    // Search filters back on All role
    fireEvent.click(screen.getByRole('button', { name: 'Wszystkie' }));
    fireEvent.change(screen.getByPlaceholderText('Szukaj technologii...'), {
      target: { value: 'postgresql' },
    });
    expect(screen.getByText('PostgreSQL')).toBeInTheDocument();
    expect(screen.queryByText('Maszyna wirtualna')).not.toBeInTheDocument();

    fireEvent.click(screen.getByText('PostgreSQL'));
    expect(onAddComponent).toHaveBeenCalledWith(TYPES[1]);

    // Clear search, confirm modules stay collapsed by default, then expand and click/delete custom module
    fireEvent.change(screen.getByPlaceholderText('Szukaj technologii...'), {
      target: { value: '' },
    });
    expect(screen.queryByText('Custom Web Trio')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Gotowe moduły/i }));
    fireEvent.click(screen.getByText('Custom Web Trio'));
    expect(onAddModule).toHaveBeenCalledWith(MODULES[0]);

    fireEvent.click(screen.getByTitle('Usuń własny moduł'));
    expect(onDeleteCustomModule).toHaveBeenCalledWith('mod-custom');
  });

  it('opens custom JSON type registration modal and closes on successful register', async () => {
    const onRegisterCustomType = vi.fn(async () => true);
    render(
      <ComponentCatalog
        types={TYPES}
        modules={[]}
        hasTwin
        canSaveModule={false}
        busy={false}
        onAddComponent={vi.fn()}
        onAddModule={vi.fn()}
        onSaveCurrentAsModule={vi.fn()}
        onDeleteCustomModule={vi.fn()}
        onRegisterCustomType={onRegisterCustomType}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Własny typ komponentu/i }));
    expect(screen.getByText(/Rejestracja własnego typu komponentu/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Zarejestruj typ' }));
    await waitFor(() => expect(onRegisterCustomType).toHaveBeenCalledTimes(1));
    await waitFor(() =>
      expect(screen.queryByText(/Rejestracja własnego typu komponentu/i)).not.toBeInTheDocument()
    );
  });
});
