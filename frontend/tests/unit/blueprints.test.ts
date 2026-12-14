import { describe, expect, it } from 'vitest';
import { getDeleteSelectionLockError } from '../../src/hooks/useModelEditLock';
import type { ComponentNode, ComponentTypeDef, InfraModel } from '../../src/types/infratwin';
import {
  buildDefaultRuntimeStackFromProfile,
  compileComponentBlueprint,
  findStackRefTarget,
  getConditionalStackNotes,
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
      {
        key: 'hyperv_vswitch',
        version: 1,
        label: 'Hyper-V vSwitch',
        category: 'Blueprint Resource',
        resource_role: 'logical',
        presentation_scope: 'blueprint_only',
        hierarchy_rules: {
          allowed_parent_types: ['hyperv', 'windows_server'],
          required_parent_roles: { windows_server: 'hyper_v' },
        },
        schema: { type: 'object', properties: {} },
      },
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

  it('resolves component_uid references, flags protocol+installed, surfaces conditional notes, and enforces edit locks on stack refs', () => {
    const wsNode: ComponentNode = {
      id: 'ws-1',
      component_uid: 'uid-ws-1',
      name: 'WinSrv-01',
      type_key: 'windows_server',
      type_version: 1,
      properties: {},
      layout: { x: 0, y: 0 },
    };
    const appNode: ComponentNode = {
      id: 'app-1',
      name: 'Locked-App',
      type_key: 'dotnet_api',
      type_version: 1,
      properties: {
        runtime_stack: [
          {
            id: 'ref-uid',
            key: 'windows_server',
            product_key: 'windows_server',
            name: 'WinSrv-01',
            role: 'operating_system',
            representation: 'reference',
            component_ref: 'uid-ws-1',
            relation_kind: 'runs_on',
            version: null,
            enabled: true,
            patch_level: 'unknown',
          },
          {
            id: 'proto-bad',
            key: 'amqp_protocol',
            product_key: 'amqp_protocol',
            name: 'AMQP',
            role: 'protocol',
            representation: 'embedded',
            relation_kind: 'installed',
            version: null,
            enabled: true,
            patch_level: 'unknown',
          },
        ],
      },
      layout: { x: 200, y: 0 },
    };
    const model: InfraModel = { schema_version: '0.1', components: [wsNode, appNode], relationships: [] };

    // H3: resolve by component_uid
    expect(findStackRefTarget('uid-ws-1', model.components)?.id).toBe('ws-1');
    const bp = readLogicalBlueprint(appNode, 'Application', [], []);
    const compiled = compileComponentBlueprint(
      appNode,
      appNode.properties.runtime_stack as import('../../src/types/infratwin').RuntimeStackItem[],
      bp,
      model
    );
    expect(compiled.diagnostics.some((d) => d.code === 'STACK_REF_BROKEN')).toBe(false);
    // M6: protocol + installed flagged in frontend compile
    expect(compiled.diagnostics.some((d) => d.code === 'STACK_PROTOCOL_INSTALLED')).toBe(true);

    // M2: delete lock guard blocks deleting ws-1 when app-1 is edit-locked and references ws-1 via runtime_stack
    const lockErr = getDeleteSelectionLockError(
      { kind: 'node', id: 'ws-1' },
      model,
      (cid) =>
        cid === 'app-1'
          ? { locked: true, layers: ['applications_services'], reason: 'Aplikacja zablokowana' }
          : { locked: false, layers: [], reason: '' }
    );
    expect(lockErr).toBe('Aplikacja zablokowana');

    // L2: conditional notes shown when product version is omitted
    const rmqType: ComponentTypeDef = {
      key: 'rabbitmq',
      version: 1,
      label: 'RabbitMQ',
      category: 'Messaging',
      resource_role: 'consumer',
      schema: { type: 'object', properties: {} },
      technology_profile: {
        product_key: 'rabbitmq',
        catalog_version: 1,
        component_type_version: 1,
        profile_status: 'complete',
        compatible_component_types: ['rabbitmq'],
        capabilities: [],
        requires_host_os: false,
        recommended_host_types: [],
        managed_resources: [],
        default_stack: [
          {
            product_key: 'khepri',
            name: 'Khepri',
            role: 'metadata_db',
            relation_kind: 'bundled',
            required: true,
            enabled: true,
            representation: 'embedded',
            when_product_version: '>=4.0',
          },
        ],
        optional_stack: [],
        optional_roles: [],
        version_compatibility_rules: [],
      },
    };
    expect(getConditionalStackNotes(rmqType, undefined)).toHaveLength(1);
    expect(getConditionalStackNotes(rmqType, '4.0.4')).toHaveLength(0);
  });
});
