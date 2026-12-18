/**
 * VIEW-REL-01..09 (INFRA-157): Memoized custom React Flow edge component supporting
 * cross-layer cues, Ghost Mode attenuation, independent edge/label opacity, and neighborhood highlighting.
 */
import { memo } from 'react';
import { BaseEdge, EdgeLabelRenderer, getBezierPath, type EdgeProps } from '@xyflow/react';

export interface StudioEdgeData {
  [key: string]: unknown;
  label?: string;
  propagationBadges?: string[];
  isCrossLayer?: boolean;
  isGhost?: boolean;
  edgeOpacity?: number;
  labelOpacity?: number;
  highlighted?: boolean;
  dimmed?: boolean;
  strokeColor?: string;
  strokeWidth?: number;
  strokeDasharray?: string;
}

export const StudioEdge = memo(function StudioEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  markerEnd,
  style,
  data,
  selected,
}: EdgeProps) {
  const d = (data ?? {}) as StudioEdgeData;
  const [edgePath, labelX, labelY] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
  });

  const baseOpacity = d.edgeOpacity ?? 1;
  const effectiveEdgeOpacity = d.dimmed ? Math.min(baseOpacity, 0.16) : d.highlighted ? 1 : baseOpacity;
  const effectiveLabelOpacity = d.dimmed
    ? Math.min(d.labelOpacity ?? baseOpacity, 0.2)
    : d.highlighted
    ? 1
    : d.labelOpacity ?? baseOpacity;

  const stroke = d.highlighted
    ? 'var(--accent)'
    : selected
    ? 'var(--accent-strong)'
    : d.strokeColor ?? (typeof style?.stroke === 'string' ? style.stroke : 'var(--accent)');
  const strokeWidth = d.highlighted
    ? 2.8
    : selected
    ? 2.6
    : d.strokeWidth ?? (typeof style?.strokeWidth === 'number' ? style.strokeWidth : 1.7);

  const dashArray =
    d.strokeDasharray ??
    (typeof style?.strokeDasharray === 'string'
      ? style.strokeDasharray
      : d.isCrossLayer
      ? '7 4'
      : undefined);

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          ...style,
          stroke,
          strokeWidth,
          strokeDasharray: dashArray,
          opacity: effectiveEdgeOpacity,
        }}
      />
      {d.label && effectiveLabelOpacity > 0.02 && (
        <EdgeLabelRenderer>
          <div
            className={`studio-edge-label${d.isCrossLayer ? ' is-cross-layer' : ''}${
              d.isGhost ? ' is-ghost' : ''
            }${d.highlighted ? ' is-highlighted' : ''}${selected ? ' is-selected' : ''}`}
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              opacity: effectiveLabelOpacity,
            }}
          >
            {d.isCrossLayer && (
              <span className="edge-cross-pill" title="Polaczenie miedzy roznymi warstwami">
                X-Layer
              </span>
            )}
            <span>{d.label}</span>
            {d.propagationBadges &&
              d.propagationBadges.map((badge, idx) => (
                <span key={`${badge}-${idx}`} className="edge-prop-badge-pill">
                  {badge}
                </span>
              ))}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
});
