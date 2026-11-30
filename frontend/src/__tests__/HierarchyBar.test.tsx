import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { HierarchyBar } from '../components/HierarchyBar';

describe('HierarchyBar', () => {
  const baseProps = {
    projects: [{ id: 'p1', name: 'Payments' }],
    envs: [{ id: 'e1', name: 'PROD' }],
    twins: [{ id: 't1', environment_id: 'e1', name: 'Baseline', revision: 2, graph_revision: 2 }],
    pid: '',
    eid: '',
    tid: '',
    busy: false,
    onSelectProject: vi.fn(),
    onSelectEnv: vi.fn(),
    onSelectTwin: vi.fn(),
    onCreate: vi.fn(),
    onRename: vi.fn(),
    onDelete: vi.fn(),
  };

  it('disables Environment and Model selects until parent context is chosen', () => {
    render(<HierarchyBar {...baseProps} />);
    expect(screen.getByLabelText('Projekt')).toBeEnabled();
    expect(screen.getByLabelText('Środowisko')).toBeDisabled();
    expect(screen.getByLabelText('Model')).toBeDisabled();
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
        eid="e1"
        tid="t1"
        onSelectProject={onSelectProject}
        onCreate={onCreate}
        onRename={onRename}
        onDelete={onDelete}
      />
    );

    fireEvent.change(screen.getByLabelText('Projekt'), { target: { value: 'p1' } });
    expect(onSelectProject).toHaveBeenCalledWith('p1');

    fireEvent.click(screen.getByTitle('Dodaj: Środowisko'));
    expect(onCreate).toHaveBeenCalledWith('env');

    fireEvent.click(screen.getByTitle('Zmień nazwę: Model'));
    expect(onRename).toHaveBeenCalledWith('twins', 't1');

    fireEvent.click(screen.getByTitle('Usuń: Projekt'));
    expect(onDelete).toHaveBeenCalledWith('projects', 'p1');
  });

  it('locks all controls when busy is true', () => {
    render(<HierarchyBar {...baseProps} pid="p1" eid="e1" tid="t1" busy />);
    expect(screen.getByLabelText('Projekt')).toBeDisabled();
    expect(screen.getByTitle('Dodaj: Projekt')).toBeDisabled();
    expect(screen.getByTitle('Usuń: Model')).toBeDisabled();
  });
});
