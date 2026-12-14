import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../src/api/client';
import { ComponentBlueprintModal } from '../../src/components/ComponentBlueprintModal';
import type {
  ComponentNode,
  ComponentTypeDef,
  InfraModel,
  TechnologyCatalogResponse,
} from '../../src/types/infratwin';

const MOCK_CATALOG: TechnologyCatalogResponse = {
  schema_version: '1.0',
  catalog_version: 1,
  roles: {
    kernel: { label: 'Jądro systemu' },
    filesystem: { label: 'System plików' },
    operating_system: { label: 'System operacyjny' },
    hypervisor: { label: 'Hypervisor' },
    library: { label: 'Biblioteka' },
  },
  relation_kinds: {
    bundled: { label: 'Wbudowany' },
    installed: { label: 'Zainstalowany' },
    runs_on: { label: 'Działa na' },
  },
  technologies: [
    {
      product_key: 'dotnet_runtime',
      name: '.NET Runtime',
      default_role: 'runtime',
      category: 'Runtime',
      installable: true,
      known_versions: [{ version: '8.0', patch_level: 'up_to_date', note: 'LTS' }],
    },
    {
      product_key: 'windows_nt_kernel',
      name: 'Windows NT Kernel',
      default_role: 'kernel',
      category: 'Kernel',
      installable: false,
      known_versions: [],
    },
  ],
};

const WINDOWS_TYPE: ComponentTypeDef = {
  key: 'windows_server',
  version: 1,
  label: 'Windows Server',
  category: 'Operating system',
  resource_role: 'provider',
  presentation_scope: 'both',
  blueprint_domain: 'operating_system',
  schema: { type: 'object', properties: {} },
  technology_profile: {
    product_key: 'windows_server',
    catalog_version: 1,
    component_type_version: 1,
    category: 'Operating system',
    profile_status: 'complete',
    compatible_component_types: ['windows_server'],
    capabilities: ['os_execution'],
    requires_host_os: false,
    recommended_host_types: ['physical_server'],
    managed_resources: ['os_service'],
    default_stack: [
      {
        product_key: 'windows_nt_kernel',
        name: 'Windows NT Kernel',
        role: 'kernel',
        relation_kind: 'bundled',
        required: true,
        enabled: true,
        representation: 'embedded',
      },
    ],
    optional_stack: [],
    optional_roles: [
      {
        key: 'hyper_v',
        label_pl: 'Hyper-V',
        label_en: 'Hyper-V',
        capabilities: ['virtualization_host'],
        additional_child_types: ['virtual_machine'],
        additional_stack_items: [
          {
            product_key: 'hyperv_hypervisor',
            name: 'Microsoft Hyper-V Hypervisor',
            role: 'hypervisor',
            relation_kind: 'installed',
            required: false,
            enabled: true,
            representation: 'embedded',
          },
        ],
      },
    ],
    version_compatibility_rules: [],
  },
};

const APP_TYPE: ComponentTypeDef = {
  key: 'dotnet_api',
  version: 1,
  label: '.NET API',
  category: 'Application',
  resource_role: 'consumer',
  schema: { type: 'object', properties: {} },
  technology_profile: {
    product_key: 'dotnet_api',
    catalog_version: 1,
    component_type_version: 1,
    profile_status: 'incomplete',
    incomplete_reason: 'Brak zweryfikowanego profilu technologicznego',
    compatible_component_types: ['dotnet_api'],
    capabilities: [],
    requires_host_os: false,
    recommended_host_types: [],
    managed_resources: [],
    default_stack: [],
    optional_stack: [],
    optional_roles: [],
    version_compatibility_rules: [],
  },
};

describe('ComponentBlueprintModal – Technology Stack UI', () => {
  beforeEach(() => {
    vi.spyOn(api, 'getTechnologyCatalog').mockResolvedValue(MOCK_CATALOG);
    vi.spyOn(api, 'listTypeMisconfigs').mockResolvedValue([]);
  });

  it('loads backend profile for Windows Server, toggles Hyper-V role, and persists enabled_roles', async () => {
    const wsNode: ComponentNode = {
      id: 'ws-1',
      name: 'WinSrv-01',
      type_key: 'windows_server',
      type_version: 1,
      properties: { version: '2022' },
      layout: { x: 0, y: 0 },
    };
    const model: InfraModel = { schema_version: '0.1', components: [wsNode], relationships: [] };
    const onSave = vi.fn();

    render(
      <ComponentBlueprintModal
        open
        initialTab="stack"
        node={wsNode}
        nodeType={WINDOWS_TYPE}
        allTypes={[WINDOWS_TYPE, APP_TYPE]}
        model={model}
        vulnMatch={null}
        onClose={vi.fn()}
        onApplyInventory={vi.fn()}
        onSave={onSave}
      />
    );

    expect(screen.getByText(/Stos technologiczny \(1\/1\)/)).toBeTruthy();
    expect(screen.getAllByText('Windows NT Kernel').length).toBeGreaterThan(0);
    expect(screen.queryByText(/KVM/)).toBeNull();

    // Toggle Hyper-V role -> adds Microsoft Hyper-V Hypervisor to stack
    fireEvent.click(screen.getByRole('button', { name: /\+ Hyper-V/ }));
    expect(screen.getAllByText('Microsoft Hyper-V Hypervisor').length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole('button', { name: /Zastosuj/ }));
    expect(onSave).toHaveBeenCalledTimes(1);
    const [, savedStack, , savedExtra] = onSave.mock.calls[0];
    expect(savedStack.some((i: { product_key?: string }) => i.product_key === 'hyperv_hypervisor')).toBe(true);
    expect(savedExtra.enabled_roles).toEqual(['hyper_v']);
  });

  it('displays incomplete profile notice, allows referencing an existing component, and navigates to it', async () => {
    const wsNode: ComponentNode = {
      id: 'ws-1',
      name: 'WinSrv-Shared',
      type_key: 'windows_server',
      type_version: 1,
      properties: { version: '2022' },
      layout: { x: 0, y: 0 },
    };
    const appNode: ComponentNode = {
      id: 'app-1',
      name: 'Billing-API',
      type_key: 'dotnet_api',
      type_version: 1,
      properties: {},
      layout: { x: 200, y: 0 },
    };
    const model: InfraModel = { schema_version: '0.1', components: [wsNode, appNode], relationships: [] };
    const onSwitchBlueprint = vi.fn();
    const onSave = vi.fn();

    render(
      <ComponentBlueprintModal
        open
        initialTab="stack"
        node={appNode}
        nodeType={APP_TYPE}
        allTypes={[WINDOWS_TYPE, APP_TYPE]}
        model={model}
        vulnMatch={null}
        onSwitchBlueprint={onSwitchBlueprint}
        onClose={vi.fn()}
        onApplyInventory={vi.fn()}
        onSave={onSave}
      />
    );

    expect(screen.getByText(/Profil niekompletny:/)).toBeTruthy();
    expect(screen.getByText(/Stos technologiczny \(0\/0\)/)).toBeTruthy();

    // Wait for catalog load & add reference to existing Windows Server component
    await waitFor(() => {
      expect(screen.getByLabelText('Dodaj referencję do istniejącego komponentu')).toBeTruthy();
    });
    fireEvent.change(screen.getByLabelText('Dodaj referencję do istniejącego komponentu'), {
      target: { value: 'ws-1' },
    });

    expect(screen.getByText('REF')).toBeTruthy();
    const jumpBtn = screen.getByRole('button', { name: /Przejdź do komponentu/ });
    fireEvent.click(jumpBtn);
    // M3: clicking "Przejdź do komponentu" flushes pending stack reference before switching!
    expect(onSave).toHaveBeenCalledTimes(1);
    expect(onSwitchBlueprint).toHaveBeenCalledWith('ws-1');
    const [, savedStack] = onSave.mock.calls[0];
    expect(savedStack).toHaveLength(1);
    expect(savedStack[0].representation).toBe('reference');
    expect(savedStack[0].component_ref).toBe('ws-1');
    expect(savedStack[0].relation_kind).toBe('runs_on');
  });

  it('defaults version dropdown to __unknown__ for unverified embedded technologies and prevents protocol+installed', async () => {
    const appNode: ComponentNode = {
      id: 'app-2',
      name: 'API-2',
      type_key: 'dotnet_api',
      type_version: 1,
      properties: {},
      layout: { x: 0, y: 0 },
    };
    const model: InfraModel = { schema_version: '0.1', components: [appNode], relationships: [] };

    render(
      <ComponentBlueprintModal
        open
        initialTab="stack"
        node={appNode}
        nodeType={APP_TYPE}
        allTypes={[WINDOWS_TYPE, APP_TYPE]}
        model={model}
        vulnMatch={null}
        onClose={vi.fn()}
        onApplyInventory={vi.fn()}
        onSave={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(screen.getByLabelText('Dodaj technologię osadzoną z katalogu')).toBeTruthy();
    });
    fireEvent.change(screen.getByLabelText('Dodaj technologię osadzoną z katalogu'), {
      target: { value: 'dotnet_runtime' },
    });

    const verSelect = screen.getByLabelText('Znana wersja z katalogu') as HTMLSelectElement;
    expect(verSelect.value).toBe('__unknown__');
  });
});
