import { Position } from '@xyflow/react';
import { describe, expect, it } from 'vitest';
import { layoutThreatRoutes, threatEdgeRoute, threatPortAnchor } from '../../src/utils/threatRoutes';

const connections = (count: number) => Array.from({ length: count }, (_, index) => ({
  id: `link-${index}`, source: 'first', target: 'second',
}));

describe('threat diagram edge routing', () => {
  it('spaces adjacent-column ports and tracks symmetrically across a crowded pair', () => {
    const first = { x: 0, y: 20, width: 274, height: 120 };
    const second = { ...first, x: 560 };
    const edges = connections(6);
    const grid = new Map([['first', { col: 0, row: 0 }], ['second', { col: 1, row: 0 }]]);
    const plan = layoutThreatRoutes(edges, grid);
    const fractions = plan.portsByNode.get('first')!.map((port) => port.fraction);
    expect(fractions).toEqual([1, 2, 3, 4, 5, 6].map((index) => index / 7));
    expect(plan.routes.map(({ geometry }) => geometry.lane)).toEqual([-45, -27, -9, 9, 27, 45]);
    expect(layoutThreatRoutes([...edges].reverse(), grid)).toEqual(plan);

    const paths = plan.routes.map(({ geometry }) => {
      const source = threatPortAnchor(first, geometry.sourcePort);
      const target = threatPortAnchor(second, geometry.targetPort);
      const route = threatEdgeRoute(source, target, geometry);
      expect(route.points[0]).toEqual(source);
      expect(route.points.at(-1)).toEqual(target);
      expect(route.waypoints).toEqual([
        { x: source.x + 16, y: source.y, end: 'source' },
        { x: target.x - 16, y: target.y, end: 'target' },
      ]);
      return route.path;
    });
    expect(new Set(paths).size).toBe(edges.length);
  });

  it('uses the left and right of a single column equally with separate tracks', () => {
    const plan = layoutThreatRoutes(connections(6), new Map([
      ['first', { col: 0, row: 0 }], ['second', { col: 0, row: 1 }],
    ]));
    for (const side of [Position.Left, Position.Right]) {
      const plans = plan.routes.filter(({ geometry }) => geometry.sourcePort.side === side);
      expect(plans.map(({ geometry }) => geometry.sourceOffset)).toEqual([34, 52, 70]);
      expect(plans.map(({ geometry }) => geometry.sourcePort.fraction)).toEqual([0.75, 0.5, 0.25]);
      expect(plans.map(({ geometry }) => geometry.targetPort.fraction)).toEqual([0.25, 0.5, 0.75]);
    }
  });

  it('routes nonadjacent columns around the intervening cards and skips waypoints for sparse links', () => {
    const grid = new Map([['first', { col: 0, row: 0 }], ['second', { col: 2, row: 1 }]]);
    const plan = layoutThreatRoutes(connections(4), grid);
    expect(plan.routes.map(({ bypass }) => bypass?.side)).toEqual(['top', 'top', 'bottom', 'bottom']);
    const [{ geometry }] = plan.routes;
    const route = threatEdgeRoute({ x: 274, y: 90 }, { x: 960, y: 230 }, { ...geometry, bypassY: -40 });
    expect(route.points).toContainEqual({ x: 308, y: -40 });
    expect(route.points).toContainEqual({ x: 926, y: -40 });
    expect(route.labelY).toBe(-40);

    const [sparse] = layoutThreatRoutes(connections(1), grid).routes;
    expect(sparse.geometry.sourcePort.fraction).toBe(0.5);
    expect(sparse.geometry.sourcePort.waypoint).toBe(false);
  });
});
