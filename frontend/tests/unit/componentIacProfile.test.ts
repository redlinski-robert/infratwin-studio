import { describe, expect, it } from 'vitest';
import type { ComponentTypeIacProfile } from '../../src/types/infratwin';
import {
  getComponentIacProfile,
  isIacImportFormatAllowed,
} from '../../src/utils/componentIacProfile';

const BACKEND_PROFILES: Record<string, ComponentTypeIacProfile> = {
  nginx: {
    tab_visible: true,
    container_capable: true,
    import_formats: ['docker_compose', 'kubernetes', 'terraform'],
    allow_auto_detect: true,
    default_import_format: 'auto',
    export_formats: ['docker_compose', 'kubernetes', 'terraform', 'component_config'],
    default_export_format: 'docker_compose',
    native_config_supported: true,
    native_config_label: 'Reverse Proxy (.conf)',
    default_image_repository: 'nginx',
    image_source_trust: 'official',
  },
  postgresql: {
    tab_visible: true,
    container_capable: true,
    import_formats: ['docker_compose', 'kubernetes', 'terraform'],
    allow_auto_detect: true,
    default_import_format: 'auto',
    export_formats: ['docker_compose', 'kubernetes', 'terraform', 'component_config'],
    default_export_format: 'docker_compose',
    native_config_supported: true,
    native_config_label: 'SQL bootstrap (init.sql)',
    default_image_repository: 'postgres',
    image_source_trust: 'official',
  },
  rabbitmq: {
    tab_visible: true,
    container_capable: true,
    import_formats: ['rabbitmq_definitions', 'docker_compose', 'kubernetes', 'terraform'],
    allow_auto_detect: true,
    default_import_format: 'auto',
    export_formats: ['component_config', 'docker_compose', 'kubernetes', 'terraform'],
    default_export_format: 'component_config',
    native_config_supported: true,
    native_config_label: 'RabbitMQ definitions.json',
    default_image_repository: 'rabbitmq',
    image_source_trust: 'official',
  },
  proxmox: {
    tab_visible: true,
    container_capable: false,
    import_formats: ['terraform'],
    allow_auto_detect: false,
    default_import_format: 'terraform',
    export_formats: ['terraform'],
    default_export_format: 'terraform',
    native_config_supported: false,
    native_config_label: null,
    default_image_repository: null,
    image_source_trust: null,
  },
  active_directory: {
    tab_visible: true,
    container_capable: false,
    import_formats: [],
    allow_auto_detect: false,
    default_import_format: 'terraform',
    export_formats: ['terraform'],
    default_export_format: 'terraform',
    native_config_supported: false,
    native_config_label: null,
    default_image_repository: null,
    image_source_trust: null,
  },
  physical_server: {
    tab_visible: false,
    container_capable: false,
    import_formats: [],
    allow_auto_detect: false,
    default_import_format: 'auto',
    export_formats: [],
    default_export_format: 'terraform',
    native_config_supported: false,
    native_config_label: null,
    default_image_repository: null,
    image_source_trust: null,
  },
};

describe('componentIacProfile (backend-authoritative)', () => {
  it('derives Nginx and PostgreSQL formats strictly from backend iac_profile without RabbitMQ definitions', () => {
    const nginx = getComponentIacProfile('nginx', 'Network', BACKEND_PROFILES.nginx);
    expect(nginx.tabVisible).toBe(true);
    expect(nginx.containerCapable).toBe(true);
    expect(nginx.allowAutoDetect).toBe(true);
    expect(nginx.importFormats.map((f) => f.value)).toEqual([
      'docker_compose',
      'kubernetes',
      'terraform',
    ]);
    expect(isIacImportFormatAllowed(nginx, 'rabbitmq_definitions')).toBe(false);
    expect(isIacImportFormatAllowed(nginx, 'docker_compose')).toBe(true);
    expect(nginx.importHint.toLowerCase()).not.toContain('rabbitmq');

    const pg = getComponentIacProfile('postgresql', 'Database', BACKEND_PROFILES.postgresql);
    expect(pg.tabVisible).toBe(true);
    expect(pg.exportFormats.find((f) => f.value === 'component_config')?.label).toContain('init.sql');
  });

  it('exposes RabbitMQ definitions.json only when backend iac_profile declares it', () => {
    const profile = getComponentIacProfile('rabbitmq', 'Messaging', BACKEND_PROFILES.rabbitmq);
    expect(profile.tabVisible).toBe(true);
    expect(profile.importFormats.map((f) => f.value)).toContain('rabbitmq_definitions');
    expect(isIacImportFormatAllowed(profile, 'rabbitmq_definitions')).toBe(true);
    expect(profile.defaultExportFormat).toBe('component_config');
  });

  it('keeps non-containerizable infrastructure (Proxmox, Active Directory) off Docker Compose/K8s', () => {
    const pve = getComponentIacProfile('proxmox', 'Compute', BACKEND_PROFILES.proxmox);
    expect(pve.tabVisible).toBe(true);
    expect(pve.containerCapable).toBe(false);
    expect(pve.allowAutoDetect).toBe(false);
    expect(pve.exportFormats.map((f) => f.value)).toEqual(['terraform']);
    expect(isIacImportFormatAllowed(pve, 'docker_compose')).toBe(false);

    const ad = getComponentIacProfile('active_directory', 'Identity & IAM', BACKEND_PROFILES.active_directory);
    expect(ad.containerCapable).toBe(false);
    expect(ad.exportFormats.map((f) => f.value)).toEqual(['terraform']);
    expect(isIacImportFormatAllowed(ad, 'docker_compose')).toBe(false);
  });

  it('hides IaC tab for non-technical categories and backend-hidden hardware types', () => {
    const phys = getComponentIacProfile('physical_server', 'Compute', BACKEND_PROFILES.physical_server);
    expect(phys.tabVisible).toBe(false);
    expect(phys.exportFormats).toEqual([]);

    for (const [key, category] of [
      ['bp_ecommerce_sales', 'Business'],
      ['plc_controller', 'Endpoints & OT'],
      ['rabbitmq_queue', 'Blueprint Resource'],
    ] as const) {
      const profile = getComponentIacProfile(key, category);
      expect(profile.tabVisible).toBe(false);
      expect(profile.importFormats).toEqual([]);
      expect(profile.exportFormats).toEqual([]);
    }
  });
});
