import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { HierarchyBar } from '../../src/components/HierarchyBar';

describe('HierarchyBar', () => {
  const baseProps = {
    projects: [{ id: 'p1', name: 'Payments' }],
    twins: [{ id: 't1', project_id: 'p1', environment_id: null, name: 'Baseline', revision: 2, graph_revision: 2 }],
    pid: '',
    tid: '',
    busy: false,
    onSelectProject: vi.fn(),
    onSelectTwin: vi.fn(),
    onCreate: vi.fn(),
    onRename: vi.fn(),
    onDelete: vi.fn(),
  };

  it('shows only Project and Variant selectors (no legacy Environment selector) and disables Variant until Project is chosen', () => {
    render(<HierarchyBar {...baseProps} />);
    expect(screen.getByLabelText('Projekt')).toBeEnabled();
    expect(screen.getByLabelText('Wariant')).toBeDisabled();
    expect(screen.queryByLabelText('Środowisko')).not.toBeInTheDocument();
  });

  it('invokes selection, create, rename, and delete callbacks with exact targets', () => {
    const onSelectProject = vi.fn();
    const onCreate = vi.fn();
    const onRename = vi.fn();
    const onDelete = vi.fn();

    render(
      <HierarchyBar
        {...baseProps}
        pid="p1"
        tid="t1"
        onSelectProject={onSelectProject}
        onCreate={onCreate}
        onRename={onRename}
        onDelete={onDelete}
      />
    );

    fireEvent.change(screen.getByLabelText('Projekt'), { target: { value: 'p1' } });
    expect(onSelectProject).toHaveBeenCalledWith('p1');

    fireEvent.click(screen.getByTitle('Dodaj: Wariant'));
    expect(onCreate).toHaveBeenCalledWith('twin');

    fireEvent.click(screen.getByTitle('Zmień nazwę: Wariant'));
    expect(onRename).toHaveBeenCalledWith('twins', 't1');

    fireEvent.click(screen.getByTitle('Usuń: Projekt'));
    expect(onDelete).toHaveBeenCalledWith('projects', 'p1');
  });

  it('disambiguates duplicate legacy variant names using legacy_environment_name metadata', () => {
    render(
      <HierarchyBar
        {...baseProps}
        pid="p1"
        tid="t1"
        twins={[
          { id: 't1', project_id: 'p1', environment_id: 'e1', legacy_environment_name: 'DEV', name: 'Baseline', revision: 1, graph_revision: 1 },
          { id: 't2', project_id: 'p1', environment_id: 'e2', legacy_environment_name: 'PROD', name: 'Baseline', revision: 3, graph_revision: 3 },
        ]}
      />
    );
    expect(screen.getByRole('option', { name: 'Baseline [DEV]' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Baseline [PROD]' })).toBeInTheDocument();
  });

  it('locks all controls when busy is true', () => {
    render(<HierarchyBar {...baseProps} pid="p1" tid="t1" busy />);
    expect(screen.getByLabelText('Projekt')).toBeDisabled();
    expect(screen.getByTitle('Dodaj: Projekt')).toBeDisabled();
    expect(screen.getByTitle('Usuń: Wariant')).toBeDisabled();
  });

  it('keeps selection available and groups project management actions in the header', () => {
    const onRename = vi.fn();
    render(<HierarchyBar {...baseProps} compact pid="p1" tid="t1" onRename={onRename} />);

    expect(screen.getByRole('combobox', { name: 'Projekt' })).toBeVisible();
    expect(screen.getByRole('combobox', { name: 'Wariant' })).toBeVisible();
    expect(screen.queryByTitle('Zmień nazwę: Wariant')).not.toBeInTheDocument();

    const trigger = screen.getByRole('button', { name: 'Zarządzaj projektem i wariantem' });
    fireEvent.click(trigger);
    fireEvent.click(screen.getByRole('button', { name: 'Zmień nazwę: Wariant' }));
    expect(onRename).toHaveBeenCalledWith('twins', 't1');
    expect(trigger).toHaveFocus();
    expect(trigger).toHaveAttribute('aria-expanded', 'false');
  });
});
