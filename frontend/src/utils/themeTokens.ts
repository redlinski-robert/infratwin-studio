/**
 * INFRA-182 (VIEW-UX-05..09): Theme tokens, WCAG AA/AAA & Okabe-Ito Colorblind-Safe Palettes,
 * live overlay evaluation palette remapping, and document attribute synchronization.
 */
import type {
  AppLocale,
  ColorblindPalette,
  EdgeOverlayEvaluation,
  NodeOverlayEvaluation,
  OverlayEvaluationResult,
  OverlaySeverity,
  ThemeMode,
  UiDensity,
} from '../types/infratwin';

export interface SeverityVisualToken {
  color: string;
  bg: string;
  iconTag: string;
  pattern: 'solid' | 'dashed' | 'dotted' | 'double';
}

export const PALETTE_SEVERITY_TOKENS: Record<
  ColorblindPalette,
  Record<'critical' | 'high' | 'medium' | 'low' | 'ok' | 'unknown' | 'blocked', SeverityVisualToken>
> = {
  default: {
    critical: { color: '#ef4444', bg: 'rgba(239, 68, 68, 0.16)', iconTag: 'CRIT', pattern: 'double' },
    high: { color: '#f97316', bg: 'rgba(249, 115, 22, 0.16)', iconTag: 'HIGH', pattern: 'dashed' },
    medium: { color: '#f59e0b', bg: 'rgba(245, 158, 11, 0.16)', iconTag: 'MED', pattern: 'dashed' },
    low: { color: '#38bdf8', bg: 'rgba(56, 189, 248, 0.16)', iconTag: 'LOW', pattern: 'solid' },
    ok: { color: '#22c55e', bg: 'rgba(34, 197, 94, 0.16)', iconTag: 'OK', pattern: 'solid' },
    unknown: { color: '#94a3b8', bg: 'rgba(148, 163, 184, 0.16)', iconTag: 'UNK', pattern: 'dotted' },
    blocked: { color: '#38bdf8', bg: 'rgba(56, 189, 248, 0.18)', iconTag: 'BLK', pattern: 'double' },
  },
  // Okabe-Ito universally colorblind-safe categorical palette
  okabe_ito: {
    critical: { color: '#D55E00', bg: 'rgba(213, 94, 0, 0.20)', iconTag: 'CRIT', pattern: 'double' },
    high: { color: '#E69F00', bg: 'rgba(230, 159, 0, 0.20)', iconTag: 'HIGH', pattern: 'dashed' },
    medium: { color: '#F0E442', bg: 'rgba(240, 228, 66, 0.20)', iconTag: 'MED', pattern: 'dashed' },
    low: { color: '#56B4E9', bg: 'rgba(86, 180, 233, 0.20)', iconTag: 'LOW', pattern: 'solid' },
    ok: { color: '#009E73', bg: 'rgba(0, 158, 115, 0.20)', iconTag: 'OK', pattern: 'solid' },
    unknown: { color: '#CC79A7', bg: 'rgba(204, 121, 167, 0.20)', iconTag: 'UNK', pattern: 'dotted' },
    blocked: { color: '#0072B2', bg: 'rgba(0, 114, 178, 0.22)', iconTag: 'BLK', pattern: 'double' },
  },
  high_contrast: {
    critical: { color: '#ff3b30', bg: 'rgba(255, 59, 48, 0.24)', iconTag: 'CRIT', pattern: 'double' },
    high: { color: '#ff9500', bg: 'rgba(255, 149, 0, 0.24)', iconTag: 'HIGH', pattern: 'dashed' },
    medium: { color: '#ffd60a', bg: 'rgba(255, 214, 10, 0.24)', iconTag: 'MED', pattern: 'dashed' },
    low: { color: '#40c8ff', bg: 'rgba(64, 200, 255, 0.24)', iconTag: 'LOW', pattern: 'solid' },
    ok: { color: '#30d158', bg: 'rgba(48, 209, 88, 0.24)', iconTag: 'OK', pattern: 'solid' },
    unknown: { color: '#e5e7eb', bg: 'rgba(229, 231, 235, 0.20)', iconTag: 'UNK', pattern: 'dotted' },
    blocked: { color: '#64d2ff', bg: 'rgba(100, 210, 255, 0.26)', iconTag: 'BLK', pattern: 'double' },
  },
};

const HEX_TO_OKABE_ITO: Record<string, string> = {
  '#ef4444': '#D55E00',
  '#f87171': '#D55E00',
  '#dc2626': '#D55E00',
  '#f97316': '#E69F00',
  '#f59e0b': '#E69F00',
  '#fbbf24': '#F0E442',
  '#22c55e': '#009E73',
  '#34d399': '#009E73',
  '#10b981': '#009E73',
  '#38bdf8': '#56B4E9',
  '#0ea5e9': '#0072B2',
  '#a855f7': '#CC79A7',
  '#8b5cf6': '#CC79A7',
  '#64748b': '#CC79A7',
};

const HEX_TO_HIGH_CONTRAST: Record<string, string> = {
  '#ef4444': '#ff3b30',
  '#f87171': '#ff3b30',
  '#dc2626': '#ff3b30',
  '#f97316': '#ff9500',
  '#f59e0b': '#ffd60a',
  '#fbbf24': '#ffd60a',
  '#22c55e': '#30d158',
  '#34d399': '#30d158',
  '#10b981': '#30d158',
  '#38bdf8': '#40c8ff',
  '#0ea5e9': '#64d2ff',
  '#64748b': '#e5e7eb',
};

function mapOverlaySeverityToTokenKey(
  sev: OverlaySeverity
): 'critical' | 'high' | 'medium' | 'low' | 'ok' | 'unknown' | 'blocked' {
  switch (sev) {
    case 'crit':
    case 'regressed':
      return 'critical';
    case 'high':
      return 'high';
    case 'warn':
      return 'medium';
    case 'info':
      return 'low';
    case 'ok':
    case 'improved':
      return 'ok';
    default:
      return 'unknown';
  }
}

export function mapColorForPalette(hexColor: string, palette: ColorblindPalette): string {
  if (palette === 'default') return hexColor;
  const lower = hexColor.trim().toLowerCase();
  if (palette === 'okabe_ito') {
    return HEX_TO_OKABE_ITO[lower] ?? hexColor;
  }
  if (palette === 'high_contrast') {
    return HEX_TO_HIGH_CONTRAST[lower] ?? hexColor;
  }
  return hexColor;
}

/**
 * Pure presentation remapper: adapts active overlay node borders/tints, edge strokes,
 * and legend items to the selected WCAG/colorblind-safe palette without mutating evaluation data.
 */
export function mapOverlayEvaluationForPalette(
  evalResult: OverlayEvaluationResult,
  palette: ColorblindPalette
): OverlayEvaluationResult {
  if (palette === 'default') return evalResult;
  const tokens = PALETTE_SEVERITY_TOKENS[palette];

  const mappedNodes = new Map<string, NodeOverlayEvaluation>();
  for (const [id, ev] of evalResult.nodes.entries()) {
    const tok = tokens[mapOverlaySeverityToTokenKey(ev.severity)];
    mappedNodes.set(id, {
      ...ev,
      borderColor: tok.color,
      bgTint: tok.bg,
    });
  }

  const mappedEdges = new Map<string, EdgeOverlayEvaluation>();
  for (const [id, ev] of evalResult.edges.entries()) {
    mappedEdges.set(id, {
      ...ev,
      stroke: mapColorForPalette(ev.stroke, palette),
    });
  }

  return {
    ...evalResult,
    overlay: {
      ...evalResult.overlay,
      color: mapColorForPalette(evalResult.overlay.color, palette),
      legend: evalResult.overlay.legend.map((item) => ({
        ...item,
        color: mapColorForPalette(item.color, palette),
      })),
    },
    nodes: mappedNodes,
    edges: mappedEdges,
  };
}

export function applyThemeAttributesToDocument(opts: {
  theme: ThemeMode;
  palette: ColorblindPalette;
  reducedMotion: boolean;
  density: UiDensity;
  locale: AppLocale;
}): void {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.setAttribute('data-theme', opts.theme);
  root.setAttribute('data-palette', opts.palette);
  root.setAttribute('data-reduced-motion', opts.reducedMotion ? 'true' : 'false');
  root.setAttribute('data-density', opts.density);
  root.setAttribute('lang', opts.locale);
}
