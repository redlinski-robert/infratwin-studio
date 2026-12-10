import { describe, expect, it } from 'vitest';
import type { ComponentNode, ComponentTypeDef, InfraModel } from '../../src/types/infratwin';
import {
  buildDefaultRuntimeStackFromProfile,
  compileComponentBlueprint,
  readLogicalBlueprint,
  readRuntimeStack,
} from '../../src/utils/blueprints';
import { getAllowedChildTypes } from '../../src/utils/hierarchy';

const WINDOWS_TYPE: ComponentTypeDef = {
  key: 'windows_server',
  version: 1,
  label: 'Windows Server',
  category: 'Operating system',
  resource_role: 'provider',
  presentation_scope: 'both',
  blueprint_domain: 'operating_system',
  hierarchy_rules: {
    allowed_child_types: ['os_service', 'os_user_group', 'windows_server_role'],
    role_extensions: {
      hyper_v: {
        allowed_child_types: ['virtual_machine', 'hyperv_vswitch', 'hyperv_vhd'],
        capabilities: ['virtualization_host'],
      },
      ad_ds: {
        allowed_child_types: ['active_directory', 'ad_domain'],
        capabilities: ['directory_service'],
      },
    },
  },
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
    recommended_host_types: ['physical_server', 'virtual_machine'],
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
      {
        product_key: 'ntfs',
        name: 'NTFS',
        role: 'filesystem',
        relation_kind: 'bundled',
        required: true,
        enabled: true,
        representation: 'embedded',
      },
      {
        product_key: 'powershell',
        name: 'PowerShell',
        role: 'shell',
        relation_kind: 'bundled',
        required: false,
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
        additional_child_types: ['virtual_machine', 'hyperv_vswitch'],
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

const UNKNOWN_TYPE: ComponentTypeDef = {
  key: 'custom_unknown_device',
  version: 1,
  label: 'Custom Unknown Device',
  category: 'Operating system',
  resource_role: 'provider',
  schema: { type: 'object', properties: {} },
  technology_profile: {
    product_key: 'custom_unknown_device',
    catalog_version: 1,
    component_type_version: 1,
    profile_status: 'incomplete',
    incomplete_reason: 'Brak zadeklarowanego profilu',
    compatible_component_types: ['custom_unknown_device'],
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

describe('Unified Product & Technology Stack utilities (blueprints.ts + hierarchy.ts)', () => {
  it('never assigns KVM/QEMU or fabricated up_to_date versions to Windows Server or unknown products', () => {
    const wsStack = buildDefaultRuntimeStackFromProfile(WINDOWS_TYPE);
    expect(wsStack.map((i) => i.product_key)).toEqual(['windows_nt_kernel', 'ntfs', 'powershell']);
    expect(wsStack.some((i) => i.key.includes('kvm') || i.key.includes('qemu'))).toBe(false);
    for (const item of wsStack) {
      expect(item.version).toBeNull();
      expect(item.patch_level).toBe('unknown');
      expect(item.representation).toBe('embedded');
    }

    expect(buildDefaultRuntimeStackFromProfile(UNKNOWN_TYPE)).toEqual([]);
    expect(buildDefaultRuntimeStackFromProfile(undefined)).toEqual([]);
  });

  it('expands Windows Server stack and allowed blueprint children dynamically when Hyper-V role is enabled', () => {
    const allTypes: ComponentTypeDef[] = [
      WINDOWS_TYPE,
      { key: 'os_service', version: 1, label: 'OS Service', category: 'Blueprint Resource', resource_role: 'logical', presentation_scope: 'blueprint_only', schema: { type: 'object', properties: {} } },
      { key: 'hyperv_vswitch', version: 1, label: 'Hyper-V vSwitch', category: 'Blueprint Resource', resource_role: 'logical', presentation_scope: 'blueprint_only', schema: { type: 'object', properties: {} } },
      { key: 'virtual_machine', version: 1, label: 'VM', category: 'Compute', resource_role: 'provider', schema: { type: 'object', properties: {} } },
    ];

    const baseChildren = getAllowedChildTypes(WINDOWS_TYPE, allTypes, []).map((t) => t.key);
    expect(baseChildren).toContain('os_service');
    expect(baseChildren).not.toContain('hyperv_vswitch');

    const hvChildren = getAllowedChildTypes(WINDOWS_TYPE, allTypes, ['hyper_v']).map((t) => t.key);
    expect(hvChildren).toContain('hyperv_vswitch');
    expect(hvChildren).toContain('virtual_machine');

    const hvStack = buildDefaultRuntimeStackFromProfile(WINDOWS_TYPE, '2022', ['hyper_v']);
    expect(hvStack.some((i) => i.product_key === 'hyperv_hypervisor')).toBe(true);
  });

  it('preserves legacy persisted runtime_stack and validates broken references without duplicating target alerts', () => {
    const legacyNode: ComponentNode = {
      id: 'app-1',
      name: 'App 1',
      type_key: 'dotnet_api',
      type_version: 1,
      properties: {
        runtime_stack: [
          {
            id: 'legacy-1',
            key: 'openssl',
            name: 'OpenSSL',
            role: 'crypto',
            version: '3.0.15',
            enabled: true,
            patch_level: 'up_to_date',
          },
          {
            id: 'ref-missing',
            key: 'windows_server',
            product_key: 'windows_server',
            name: 'Deleted WinSrv',
            role: 'operating_system',
            representation: 'reference',
            component_ref: 'deleted-ws-id',
            relation_kind: 'runs_on',
            version: '2016',
            enabled: true,
            patch_level: 'eol',
          },
        ],
      },
      layout: { x: 0, y: 0 },
    };

    const read = readRuntimeStack(legacyNode, undefined);
    expect(read).toHaveLength(2);
    expect(read[0].version).toBe('3.0.15');
    expect(read[0].representation).toBe('embedded');

    const model: InfraModel = { schema_version: '0.1', components: [legacyNode], relationships: [] };
    const bp = readLogicalBlueprint(legacyNode, 'Application', [], []);
    const compiled = compileComponentBlueprint(legacyNode, read, bp, model);
    expect(compiled.diagnostics.some((d) => d.code === 'STACK_REF_BROKEN')).toBe(true);
    // Reference item must NOT emit duplicated STACK_EOL alert
    expect(compiled.diagnostics.some((d) => d.code === 'STACK_EOL')).toBe(false);
  });
});
