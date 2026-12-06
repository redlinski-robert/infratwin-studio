import { act, fireEvent, render, screen } from '@testing-library/react';
import { ReactFlowProvider, useStoreApi } from '@xyflow/react';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { GraphDetailSelect, useGraphDetail } from '../../src/components/GraphDetailSelect';
import { NodeSecurityBadge } from '../../src/components/InfraNode';
import { WorkspaceResizeHandle } from '../../src/components/WorkspaceResizeHandle';
import { workspaceStore } from '../../src/state/workspaceStore';
import { resolveGraphDetail, type GraphDetailMode } from '../../src/utils/semanticZoom';

describe('Semantic Zoom', () => {
  it('uses hysteresis on both boundaries and permits large zoom jumps', () => {
    expect(resolveGraphDetail(0.59)).toBe('overview');
    expect(resolveGraphDetail(0.60)).toBe('standard');
    expect(resolveGraphDetail(1.20)).toBe('detailed');
    expect(resolveGraphDetail(0.55, 'standard')).toBe('standard');
    expect(resolveGraphDetail(0.53, 'standard')).toBe('overview');
    expect(resolveGraphDetail(0.65, 'overview')).toBe('overview');
    expect(resolveGraphDetail(0.67, 'overview')).toBe('standard');
    expect(resolveGraphDetail(1.24, 'standard')).toBe('standard');
    expect(resolveGraphDetail(1.27, 'standard')).toBe('detailed');
    expect(resolveGraphDetail(1.15, 'detailed')).toBe('detailed');
    expect(resolveGraphDetail(1.13, 'detailed')).toBe('standard');
    expect(resolveGraphDetail(0.25, 'detailed')).toBe('overview');
    expect(resolveGraphDetail(1.9, 'overview')).toBe('detailed');
  });

  it('uses the live viewport in auto mode and leaves it unchanged on manual override', () => {
    workspaceStore.setLocale('pl');
    function Canvas() {
      const [mode, setMode] = useState<GraphDetailMode>('auto');
      const flow = useStoreApi();
      const detail = useGraphDetail(mode, true);
      return (
        <div data-testid="detail" data-graph-detail={detail}>
          <button onClick={() => flow.setState({ transform: [30, 40, 0.4] })}>Set viewport</button>
          <GraphDetailSelect mode={mode} onChange={setMode} />
          <NodeSecurityBadge count={3} critical />
        </div>
      );
    }

    render(<Canvas />, { wrapper: ReactFlowProvider });
    const canvas = screen.getByTestId('detail');
    const select = screen.getByRole('combobox', { name: 'Szczegóły grafu' });
    expect(canvas).toHaveAttribute('data-graph-detail', 'standard');

    fireEvent.click(screen.getByRole('button', { name: 'Set viewport' }));
    expect(canvas).toHaveAttribute('data-graph-detail', 'overview');
    expect(screen.getByRole('img', { name: 'Wykryto krytyczne problemy z bezpieczeństwem (3)' })).toBeVisible();

    fireEvent.change(select, { target: { value: 'detailed' } });
    expect(canvas).toHaveAttribute('data-graph-detail', 'detailed');

    fireEvent.change(select, { target: { value: 'auto' } });
    expect(canvas).toHaveAttribute('data-graph-detail', 'overview');

    // Verify centralized live EN i18n labels in GraphDetailSelect
    act(() => workspaceStore.setLocale('en'));
    expect(screen.getByRole('combobox', { name: 'Graph detail' })).toBeInTheDocument();
  });

  it('clamps WorkspaceResizeHandle aria bounds to live viewport limits and handles synthetic pointer capture safely', () => {
    const origWidth = window.innerWidth;
    const origHeight = window.innerHeight;
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 1000 });
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 600 });
    try {
      const updates: Array<[number, boolean]> = [];
      render(
        <WorkspaceResizeHandle
          dock="right"
          label="Resize inspector"
          controls="workspace-right-dock"
          size={500}
          onResize={(size, save) => updates.push([size, save])}
        />
      );
      const handle = screen.getByTestId('workspace-resize-right');
      // 36% of 1000px = 360px max (capped below static 560px)
      expect(handle).toHaveAttribute('aria-valuemax', '360');
      expect(handle).toHaveAttribute('aria-valuenow', '360');

      fireEvent.keyDown(handle, { key: 'ArrowRight' });
      expect(updates[0]).toEqual([344, true]);

      // Synthetic pointerDown must not throw when setPointerCapture is unavailable
      expect(() => fireEvent.pointerDown(handle, { button: 0, pointerId: 1, clientX: 640 })).not.toThrow();
    } finally {
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: origWidth });
      Object.defineProperty(window, 'innerHeight', { configurable: true, value: origHeight });
    }
  });
});
