export type WorkspaceDock = 'left' | 'right' | 'bottom';
export type DockBounds = readonly [min: number, max: number];
export type WorkspaceViewport = { width: number; height: number };

export const DEFAULT_DOCK_SIZES: Record<WorkspaceDock, number> = { left: 290, right: 350, bottom: 230 };

const limits: Record<WorkspaceDock, DockBounds> = {
  left: [210, 460],
  right: [270, 560],
  bottom: [120, 420],
};

export function dockLimits(dock: WorkspaceDock, viewport?: WorkspaceViewport): DockBounds {
  if (!viewport) return limits[dock];
  const [min, max] = limits[dock];
  const viewportMax = dock === 'bottom' ? viewport.height * 0.45 : viewport.width * (dock === 'left' ? 0.30 : 0.36);
  const effectiveMax = Math.min(max, Math.floor(viewportMax));
  return [Math.min(min, effectiveMax), effectiveMax];
}

export function clampDockSize(dock: WorkspaceDock, size: number, bounds = limits[dock]): number {
  const [min, max] = bounds;
  return Math.min(max, Math.max(min, Number.isFinite(size) ? Math.round(size) : DEFAULT_DOCK_SIZES[dock]));
}
