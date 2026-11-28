import { Pencil, Plus, Trash2 } from 'lucide-react';
import type { NamedEntity, TwinEntity } from '../types/infratwin';

interface HierarchyBarProps {
  projects: NamedEntity[];
  envs: NamedEntity[];
  twins: TwinEntity[];
  pid: string;
  eid: string;
  tid: string;
  busy: boolean;
  onSelectProject: (id: string) => void;
  onSelectEnv: (id: string) => void;
  onSelectTwin: (id: string) => void;
  onCreate: (kind: 'project' | 'env' | 'twin') => void;
  onRename: (kind: 'projects' | 'environments' | 'twins', id: string) => void;
  onDelete: (kind: 'projects' | 'environments' | 'twins', id: string) => void;
}

export function HierarchyBar({
  projects,
  envs,
  twins,
  pid,
  eid,
  tid,
  busy,
  onSelectProject,
  onSelectEnv,
  onSelectTwin,
  onCreate,
  onRename,
  onDelete,
}: HierarchyBarProps) {
  const groups = [
    {
      kind: 'project' as const,
      plural: 'projects' as const,
      label: 'Projekt',
      items: projects,
      value: pid,
      onChange: onSelectProject,
      disabled: false,
    },
    {
      kind: 'env' as const,
      plural: 'environments' as const,
      label: 'Środowisko',
      items: envs,
      value: eid,
      onChange: onSelectEnv,
      disabled: !pid,
    },
    {
      kind: 'twin' as const,
      plural: 'twins' as const,
      label: 'Model',
      items: twins,
      value: tid,
      onChange: onSelectTwin,
      disabled: !eid,
    },
  ];

  return (
    <nav className="hierarchy-bar hierarchy-bar-compact" aria-label="Kontekst modelu">
      {groups.map((g, idx) => (
        <div className="nav-group nav-group-inline" key={g.kind}>
          {idx > 0 && <span className="hierarchy-sep">/</span>}
          <span className="nav-inline-label">{g.label}</span>
          <select
            aria-label={g.label}
            title={g.items.find((i) => i.id === g.value)?.name || g.label}
            disabled={g.disabled || busy}
            value={g.value}
            onChange={(e) => g.onChange(e.target.value)}
          >
            <option value="">Wybierz...</option>
            {g.items.map((item) => (
              <option key={item.id} value={item.id}>
                {item.name}
              </option>
            ))}
          </select>
          <div className="nav-crud-btns">
            <button
              className="icon-btn icon-btn-sm"
              title={`Dodaj: ${g.label}`}
              disabled={g.disabled || busy}
              onClick={() => onCreate(g.kind)}
            >
              <Plus size={12} />
            </button>
            <button
              className="icon-btn icon-btn-sm"
              title={`Zmień nazwę: ${g.label}`}
              disabled={!g.value || busy}
              onClick={() => onRename(g.plural, g.value)}
            >
              <Pencil size={11} />
            </button>
            <button
              className="icon-btn icon-btn-sm icon-btn-danger"
              title={`Usuń: ${g.label}`}
              disabled={!g.value || busy}
              onClick={() => onDelete(g.plural, g.value)}
            >
              <Trash2 size={11} />
            </button>
          </div>
        </div>
      ))}
    </nav>
  );
}
