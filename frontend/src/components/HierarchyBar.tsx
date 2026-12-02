import { Pencil, Plus, Trash2 } from 'lucide-react';
import type { NamedEntity, TwinEntity } from '../types/infratwin';

interface HierarchyBarProps {
  projects: NamedEntity[];
  twins: TwinEntity[];
  pid: string;
  tid: string;
  busy: boolean;
  onSelectProject: (id: string) => void;
  onSelectTwin: (id: string) => void;
  onCreate: (kind: 'project' | 'twin') => void;
  onRename: (kind: 'projects' | 'twins', id: string) => void;
  onDelete: (kind: 'projects' | 'twins', id: string) => void;
}

function formatTwinOptionLabel(twin: TwinEntity, allTwins: TwinEntity[]): string {
  const hasDuplicateName = allTwins.filter((t) => t.name === twin.name).length > 1;
  if (hasDuplicateName && twin.legacy_environment_name) {
    return `${twin.name} [${twin.legacy_environment_name}]`;
  }
  return twin.name;
}

export function HierarchyBar({
  projects,
  twins,
  pid,
  tid,
  busy,
  onSelectProject,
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
      items: projects.map((p) => ({ id: p.id, label: p.name })),
      value: pid,
      onChange: onSelectProject,
      disabled: false,
    },
    {
      kind: 'twin' as const,
      plural: 'twins' as const,
      label: 'Wariant',
      items: twins.map((t) => ({ id: t.id, label: formatTwinOptionLabel(t, twins) })),
      value: tid,
      onChange: onSelectTwin,
      disabled: !pid,
    },
  ];

  return (
    <nav className="hierarchy-bar hierarchy-bar-compact" aria-label="Kontekst projektu i wariantu">
      {groups.map((g, idx) => (
        <div className="nav-group nav-group-inline" key={g.kind}>
          {idx > 0 && <span className="hierarchy-sep">/</span>}
          <span className="nav-inline-label">{g.label}</span>
          <select
            aria-label={g.label}
            title={g.items.find((i) => i.id === g.value)?.label || g.label}
            disabled={g.disabled || busy}
            value={g.value}
            onChange={(e) => g.onChange(e.target.value)}
          >
            <option value="">Wybierz...</option>
            {g.items.map((item) => (
              <option key={item.id} value={item.id}>
                {item.label}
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
