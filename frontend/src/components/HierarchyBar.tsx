import { useId, useRef, useState } from 'react';
import { Ellipsis, Pencil, Plus, Trash2 } from 'lucide-react';
import { useI18n } from '../i18n';
import type { NamedEntity, TwinEntity } from '../types/infratwin';

interface HierarchyBarProps {
  projects: NamedEntity[];
  twins: TwinEntity[];
  pid: string;
  tid: string;
  busy: boolean;
  compact?: boolean;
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
  compact = false,
  onSelectProject,
  onSelectTwin,
  onCreate,
  onRename,
  onDelete,
}: HierarchyBarProps) {
  const { t } = useI18n();
  const actionsId = useId();
  const [actionsOpen, setActionsOpen] = useState(false);
  const actionsButtonRef = useRef<HTMLButtonElement>(null);
  const groups = [
    {
      kind: 'project' as const,
      plural: 'projects' as const,
      label: t('hierarchy.project'),
      items: projects.map((p) => ({ id: p.id, label: p.name })),
      value: pid,
      onChange: onSelectProject,
      disabled: false,
    },
    {
      kind: 'twin' as const,
      plural: 'twins' as const,
      label: t('hierarchy.variant'),
      items: twins.map((t) => ({ id: t.id, label: formatTwinOptionLabel(t, twins) })),
      value: tid,
      onChange: onSelectTwin,
      disabled: !pid,
    },
  ];

  const runAction = (action: () => void) => {
    if (compact) {
      setActionsOpen(false);
      actionsButtonRef.current?.focus();
    }
    action();
  };

  const renderActions = (group: (typeof groups)[number]) => {
    const actions = [
      {
        label: t('hierarchy.add'),
        Icon: Plus,
        disabled: group.disabled || busy,
        run: () => onCreate(group.kind),
      },
      {
        label: t('hierarchy.rename'),
        Icon: Pencil,
        disabled: !group.value || busy,
        run: () => onRename(group.plural, group.value),
      },
      {
        label: t('hierarchy.delete'),
        Icon: Trash2,
        disabled: !group.value || busy,
        run: () => onDelete(group.plural, group.value),
      },
    ];
    return actions.map(({ label, Icon, disabled, run }) => (
      <button
        key={label}
        type="button"
        className={compact ? undefined : `icon-btn icon-btn-sm${Icon === Trash2 ? ' icon-btn-danger' : ''}`}
        title={`${label}: ${group.label}`}
        disabled={disabled}
        onClick={() => runAction(run)}
      >
        <Icon size={12} aria-hidden="true" />
        {compact && `${label}: ${group.label}`}
      </button>
    ));
  };

  return (
    <nav className="hierarchy-bar hierarchy-bar-compact" aria-label={t('hierarchy.context')}>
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
            <option value="">{t('hierarchy.choose')}</option>
            {g.items.map((item) => (
              <option key={item.id} value={item.id}>
                {item.label}
              </option>
            ))}
          </select>
          {!compact && <div className="nav-crud-btns">{renderActions(g)}</div>}
        </div>
      ))}
      {compact && (
        <div
          className="header-dropdown hierarchy-actions"
          onBlur={(event) => {
            if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setActionsOpen(false);
          }}
          onKeyDown={(event) => {
            if (event.key !== 'Escape' || !actionsOpen) return;
            event.preventDefault();
            event.stopPropagation();
            setActionsOpen(false);
            actionsButtonRef.current?.focus();
          }}
        >
          <button
            ref={actionsButtonRef}
            type="button"
            className="icon-btn icon-btn-sm"
            aria-label={t('hierarchy.actions')}
            aria-expanded={actionsOpen}
            aria-controls={actionsId}
            title={t('hierarchy.actions')}
            onClick={() => setActionsOpen((open) => !open)}
          >
            <Ellipsis size={15} aria-hidden="true" />
          </button>
          <div className="header-dropdown-menu hierarchy-actions-menu" id={actionsId} hidden={!actionsOpen}>
            {actionsOpen && groups.map((group) => (
              <div key={group.kind} role="group" aria-label={group.label}>
                {renderActions(group)}
              </div>
            ))}
          </div>
        </div>
      )}
    </nav>
  );
}
