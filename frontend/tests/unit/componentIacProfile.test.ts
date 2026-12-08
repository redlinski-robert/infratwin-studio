import { describe, expect, it } from 'vitest';
import {
  getComponentIacProfile,
  isIacImportFormatAllowed,
} from '../../src/utils/componentIacProfile';

describe('componentIacProfile', () => {
  it('excludes RabbitMQ definitions.json from non-RabbitMQ services like nginx and postgresql', () => {
    const nginx = getComponentIacProfile('nginx', 'Network');
    expect(nginx.tabVisible).toBe(true);
    expect(nginx.allowAutoDetect).toBe(true);
    expect(nginx.importFormats.map((f) => f.value)).toEqual([
      'docker_compose',
      'kubernetes',
      'terraform',
    ]);
    expect(isIacImportFormatAllowed(nginx, 'rabbitmq_definitions')).toBe(false);
    expect(isIacImportFormatAllowed(nginx, 'docker_compose')).toBe(true);
    expect(nginx.importHint.toLowerCase()).not.toContain('rabbitmq');
    expect(nginx.importPlaceholder.toLowerCase()).not.toContain('rabbitmq');

    const pg = getComponentIacProfile('postgresql', 'Database');
    expect(pg.tabVisible).toBe(true);
    expect(isIacImportFormatAllowed(pg, 'rabbitmq_definitions')).toBe(false);
    expect(pg.exportFormats.find((f) => f.value === 'component_config')?.label).toContain('init.sql');
  });

  it('exposes RabbitMQ definitions.json only for rabbitmq and queue_basic components', () => {
    for (const key of ['rabbitmq', 'queue_basic']) {
      const profile = getComponentIacProfile(key, 'Messaging');
      expect(profile.tabVisible).toBe(true);
      expect(profile.importFormats.map((f) => f.value)).toContain('rabbitmq_definitions');
      expect(isIacImportFormatAllowed(profile, 'rabbitmq_definitions')).toBe(true);
      expect(profile.defaultExportFormat).toBe('component_config');
    }
  });

  it('restricts cloud/VM/network infrastructure components to Terraform HCL without auto-detect clutter', () => {
    for (const [key, category] of [
      ['virtual_machine', 'Compute'],
      ['cloud_instance', 'Compute'],
      ['proxmox', 'Compute'],
      ['fortigate', 'Security'],
      ['subnet', 'Network'],
    ] as const) {
      const profile = getComponentIacProfile(key, category);
      expect(profile.tabVisible).toBe(true);
      expect(profile.allowAutoDetect).toBe(false);
      expect(profile.defaultImportFormat).toBe('terraform');
      expect(profile.importFormats.map((f) => f.value)).toEqual(['terraform']);
      expect(isIacImportFormatAllowed(profile, 'docker_compose')).toBe(false);
      expect(isIacImportFormatAllowed(profile, 'rabbitmq_definitions')).toBe(false);
    }
  });

  it('hides IaC tab completely for business processes, bare-metal/L2 hardware, OT endpoints, and blueprint child resources', () => {
    const unsupported: Array<[string, string]> = [
      ['bp_ecommerce_sales', 'Business'],
      ['physical_server', 'Compute'],
      ['core_switch', 'Network'],
      ['switch_basic', 'Basic'],
      ['mikrotik_routeros', 'Network'],
      ['plc_controller', 'Endpoints & OT'],
      ['rabbitmq_queue', 'Blueprint Resource'],
    ];
    for (const [key, category] of unsupported) {
      const profile = getComponentIacProfile(key, category);
      expect(profile.tabVisible).toBe(false);
      expect(profile.importFormats).toEqual([]);
      expect(profile.exportFormats).toEqual([]);
    }
  });
});
