import { useRef, type KeyboardEvent, type PointerEvent } from 'react';
import { clampDockSize, dockLimits, type DockBounds, type WorkspaceDock } from '../utils/workspaceDocks';

interface Props {
  dock: WorkspaceDock;
  label: string;
  controls: string;
  size: number;
  bounds?: DockBounds;
  onResize: (size: number, save: boolean) => void;
}

export function WorkspaceResizeHandle({ dock, label, controls, size, bounds = dockLimits(dock), onResize }: Props) {
  const origin = useRef<{ position: number; size: number; changed: boolean; pointerId: number } | null>(null);
  const [min, max] = bounds;
  const currentSize = clampDockSize(dock, size, bounds);
  const horizontal = dock === 'bottom';
  const direction = dock === 'left' ? 1 : -1;
  const position = (event: PointerEvent) => horizontal ? event.clientY : event.clientX;

  const resize = (event: PointerEvent<HTMLDivElement>, save: boolean) => {
    const drag = origin.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const delta = (position(event) - drag.position) * direction;
    const nextSize = clampDockSize(dock, drag.size + delta, bounds);
    const changed = nextSize !== drag.size;
    drag.changed ||= changed;
    // Reset the drag anchor at a bound so reversing direction responds immediately.
    drag.size = nextSize;
    drag.position = position(event);
    if (changed || (save && drag.changed)) onResize(nextSize, save);
    if (save) origin.current = null;
  };

  const handleKey = (event: KeyboardEvent<HTMLDivElement>) => {
    const decrement = horizontal ? 'ArrowUp' : 'ArrowLeft';
    const increment = horizontal ? 'ArrowDown' : 'ArrowRight';
    let next: number;
    switch (event.key) {
      case 'Home': next = min; break;
      case 'End': next = max; break;
      case decrement: next = currentSize - 16 * direction; break;
      case increment: next = currentSize + 16 * direction; break;
      default: return;
    }
    event.preventDefault();
    onResize(clampDockSize(dock, next, bounds), true);
  };

  return (
    <div
      className={`workspace-resize-handle resize-${dock}`}
      role="separator"
      tabIndex={0}
      aria-label={label}
      aria-controls={controls}
      aria-orientation={horizontal ? 'horizontal' : 'vertical'}
      aria-valuemin={min}
      aria-valuemax={max}
      aria-valuenow={currentSize}
      title={label}
      data-testid={`workspace-resize-${dock}`}
      onPointerDown={(event) => {
        if (event.button !== 0 || origin.current) return;
        origin.current = { position: position(event), size: currentSize, changed: false, pointerId: event.pointerId };
        event.currentTarget.focus();
        event.currentTarget.setPointerCapture(event.pointerId);
      }}
      onPointerMove={(event) => resize(event, false)}
      onPointerUp={(event) => resize(event, true)}
      onLostPointerCapture={(event) => {
        const drag = origin.current;
        if (!drag || drag.pointerId !== event.pointerId) return;
        origin.current = null;
        if (drag.changed) onResize(drag.size, true);
      }}
      onKeyDown={handleKey}
    />
  );
}
