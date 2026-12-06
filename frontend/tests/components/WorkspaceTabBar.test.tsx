import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { WorkspaceTabBar, type WorkspaceTabBarProps } from '../../src/components/WorkspaceTabBar';
import { BUILTIN_WORKSPACES_FALLBACK } from '../../src/utils/builtinWorkspaces';

function makeProps(overrides: Partial<WorkspaceTabBarProps> = {}): WorkspaceTabBarProps {
  return {
    activeTab: 'editor',
    activeWorkspaceDef: BUILTIN_WORKSPACES_FALLBACK[0],
    workspaceTabsOnly: false,
    hasTwin: true,
    busy: false,
    modelVulnMatch: null,
    onSelectTab: vi.fn(),
    onToggleWorkspaceTabsOnly: vi.fn(),
    onRunAnalysis: vi.fn(),
    onOpenGraphExplorer: vi.fn(),
    ...overrides,
  };
}

describe('WorkspaceTabBar', () => {
  it('opens separate simulation, analysis and knowledge actions', () => {
    const props = makeProps();
    render(<WorkspaceTabBar {...props} />);

    expect(screen.getByRole('button', { name: 'Architektura' })).toHaveAttribute('aria-current', 'page');
    expect(screen.getByRole('button', { name: 'Zdarzenia i logi' })).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Symulacja uszkodzeń' })).not.toBeInTheDocument();

    const simulations = screen.getByRole('button', { name: 'Symulacje' });
    fireEvent.click(simulations);
    fireEvent.click(screen.getByRole('button', { name: 'Symulacja uszkodzeń' }));
    expect(props.onSelectTab).toHaveBeenCalledWith('failure');
    expect(simulations).toHaveFocus();
    fireEvent.click(simulations);
    fireEvent.click(screen.getByRole('button', { name: 'Symulacja ataków' }));
    expect(props.onSelectTab).toHaveBeenCalledWith('attack');

    fireEvent.click(screen.getByRole('button', { name: 'Analizy' }));
    fireEvent.click(screen.getByRole('button', { name: 'Zależności modelu' }));
    expect(props.onOpenGraphExplorer).toHaveBeenCalledOnce();

    const knowledge = screen.getByRole('button', { name: 'Bazy wiedzy' });
    fireEvent.click(knowledge);
    const group = screen.getByRole('group', { name: 'Bazy wiedzy' });
    within(group).getByRole('button', { name: 'Baza manuali' }).focus();
    fireEvent.keyDown(group, { key: 'Escape' });
    expect(knowledge).toHaveFocus();
    expect(knowledge).toHaveAttribute('aria-expanded', 'false');
  });

  it('filters a profile while keeping the active tab reachable', () => {
    render(<WorkspaceTabBar {...makeProps({ activeTab: 'failure', workspaceTabsOnly: true })} />);

    expect(screen.queryByRole('button', { name: 'Bazy wiedzy' })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Symulacje' }));
    expect(screen.getByRole('button', { name: 'Symulacja uszkodzeń' })).toHaveAttribute('aria-current', 'page');
    expect(screen.queryByRole('button', { name: 'Symulacja ataków' })).not.toBeInTheDocument();
  });
});
