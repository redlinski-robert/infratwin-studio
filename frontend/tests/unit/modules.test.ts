import { beforeEach, describe, expect, it } from 'vitest';
import type { ComponentTypeDef, InfraModel } from '../../src/types/infratwin';
import {
  BUILTIN_MODULES,
  loadCustomModules,
  modelToCustomModule,
  saveCustomModules,
  stampModuleIntoModel,
} from '../../src/utils/modules';

const TEST_TYPES: ComponentTypeDef[] = [
  {
    key: 'firewall_basic',
    version: 1,
    label: 'Firewall Basic',
    category: 'Basic',
    resource_role: 'consumer',
    schema: {
      type: 'object',
      properties: {
        version: { type: 'string', default: 'Basic-Clean' },
        exposed_public: { type: 'boolean', default: false },
        inherit_category_cves: { type: 'boolean', default: false },
      },
    },
  },
  {
    key: 'app_basic',
    version: 1,
    label: 'App Basic',
    category: 'Basic',
    resource_role: 'consumer',
    schema: {
      type: 'object',
      properties: {
        version: { type: 'string', default: 'Basic-Clean' },
        inherit_category_cves: { type: 'boolean', default: false },
        cpu_cores: { type: 'integer', default: 2 },
      },
    },
  },
  {
    key: 'database_basic',
    version: 1,
    label: 'Database Basic',
    category: 'Basic',
    resource_role: 'consumer',
    schema: {
      type: 'object',
      properties: {
        version: { type: 'string', default: 'Basic-Clean' },
        inherit_category_cves: { type: 'boolean', default: false },
        patch_level: { type: 'string', default: 'up_to_date' },
      },
    },
    versions: [
      {
        version: 'Basic-Clean',
        label: 'Basic Clean',
        lifecycle: 'latest',
        eol_date: null,
        release_year: 2026,
        patch_level: 'up_to_date',
        requirements: { inherit_category_cves: false },
        min_requirements: {},
        notes: 'Baseline synthetic version',
      },
    ],
  },
];

describe('utils/modules', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('stamps a built-in module with unique names, edges, and non-overlapping layout', () => {
    const emptyModel: InfraModel = { schema_version: '0.1', components: [], relationships: [] };
    const basicMod = BUILTIN_MODULES.find((m) => m.id === 'mod-basic-stack')!;

    const first = stampModuleIntoModel(emptyModel, basicMod, TEST_TYPES);
    expect(first.addedNodes).toBe(3);
    expect(first.addedEdges).toBe(3);
    expect(first.nextModel.components.map((c) => c.name)).toEqual([
      'firewall-basic-1',
      'app-basic-1',
      'db-basic-1',
    ]);

    // Stamping again deduplicates component names and shifts X coordinates to the right
    const second = stampModuleIntoModel(first.nextModel, basicMod, TEST_TYPES);
    expect(second.addedNodes).toBe(3);
    expect(second.nextModel.components).toHaveLength(6);
    const secondNames = second.nextModel.components.slice(3).map((c) => c.name);
    expect(secondNames).toEqual(['firewall-basic-2', 'app-basic-2', 'db-basic-2']);
    expect(second.nextModel.components[3].layout.x).toBeGreaterThan(
      first.nextModel.components[0].layout.x
    );
  });

  it('converts a model into a normalized custom module and persists to localStorage', () => {
    const model: InfraModel = {
      schema_version: '0.1',
      components: [
        {
          id: 'c1',
          name: 'app-basic-1',
          type_key: 'app_basic',
          type_version: 1,
          properties: { cpu_cores: 4 },
          layout: { x: 200, y: 120 },
        },
        {
          id: 'c2',
          name: 'db-basic-1',
          type_key: 'database_basic',
          type_version: 1,
          properties: {},
          layout: { x: 350, y: 270 },
        },
      ],
      relationships: [
        { id: 'r1', source: 'c1', target: 'c2', type_key: 'REQUIRES', properties: {} },
      ],
    };

    const custom = modelToCustomModule('  My Stack  ', model);
    expect(custom.name).toBe('My Stack');
    expect(custom.custom).toBe(true);
    expect(custom.components[0]).toMatchObject({ namePrefix: 'app-basic', dx: 0, dy: 0 });
    expect(custom.components[1]).toMatchObject({ namePrefix: 'db-basic', dx: 150, dy: 150 });
    expect(custom.relationships).toHaveLength(1);

    saveCustomModules([custom]);
    expect(loadCustomModules()).toHaveLength(1);
    expect(loadCustomModules()[0].name).toBe('My Stack');

    localStorage.setItem('infratwin_custom_modules_v1', '{broken-json');
    expect(loadCustomModules()).toEqual([]);
  });
});
