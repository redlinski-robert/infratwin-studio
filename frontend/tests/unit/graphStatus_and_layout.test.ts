import { describe, expect, it } from 'vitest';
import { describeGraphStatus } from '../../src/utils/graphStatus';
import { computeHostGroupLayout } from '../../src/utils/layout';
import type { InfraModel } from '../../src/types/infratwin';

describe('describeGraphStatus', () => {
  it('describes synced, pending, and lagging revisions', () => {
    expect(describeGraphStatus(3, 3)).toContain('aktualny');
    expect(describeGraphStatus(-1, 2)).toContain('oczekuje');
    expect(describeGraphStatus(1, 4)).toContain('1 z 4');
    expect(describeGraphStatus(5, 3)).toContain('nowszej');
  });
});

describe('computeHostGroupLayout', () => {
  it('nests hosted services inside provider containers', () => {
    const model: InfraModel = {
      schema_version: '0.1',
      components: [
        { id: 'vm-1', name: 'vm-1', type_key: 'virtual_machine', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
        { id: 'api-1', name: 'api-1', type_key: 'fastapi', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
        { id: 'db-1', name: 'db-1', type_key: 'postgresql', type_version: 1, properties: {}, layout: { x: 0, y: 0 } },
      ],
      relationships: [
        { id: 'r1', source: 'api-1', target: 'vm-1', type_key: 'HOSTED_ON', properties: {} },
        { id: 'r2', source: 'db-1', target: 'vm-1', type_key: 'HOSTED_ON', properties: {} },
      ],
    };

    const grouped = computeHostGroupLayout(model);
    expect(grouped.hostIds.has('vm-1')).toBe(true);
    expect(grouped.parentByNode.get('api-1')).toBe('vm-1');
    expect(grouped.parentByNode.get('db-1')).toBe('vm-1');

    const size = grouped.groupSizes.get('vm-1');
    expect(size).toBeDefined();
    expect(size!.width).toBeGreaterThanOrEqual(300);
    expect(size!.height).toBeGreaterThanOrEqual(180);
  });
});
