import { fireEvent, render, screen } from '@testing-library/react';
import { ReactFlowProvider, useStoreApi } from '@xyflow/react';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { GraphDetailSelect, useGraphDetail } from '../components/GraphDetailSelect';
import { NodeSecurityBadge } from '../components/InfraNode';
import { workspaceStore } from '../state/workspaceStore';
import { resolveGraphDetail, type GraphDetailMode } from '../utils/semanticZoom';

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
  });
});
