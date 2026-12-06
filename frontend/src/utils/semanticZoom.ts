export const GRAPH_DETAIL_MODES = ['auto', 'overview', 'standard', 'detailed'] as const;
export type GraphDetailMode = typeof GRAPH_DETAIL_MODES[number];
export type GraphDetail = Exclude<GraphDetailMode, 'auto'>;

export const GRAPH_FIT_MAX_ZOOM = 1;

export function resolveGraphDetail(zoom: number, previous?: GraphDetail): GraphDetail {
  // Separate entry and exit thresholds keep wheel and trackpad gestures stable near a boundary.
  const overviewThreshold = previous === 'overview' ? 0.66 : previous ? 0.54 : 0.6;
  const detailedThreshold = previous === 'detailed' ? 1.14 : previous ? 1.26 : 1.2;

  if (zoom < overviewThreshold) return 'overview';
  if (zoom >= detailedThreshold) return 'detailed';
  return 'standard';
}
