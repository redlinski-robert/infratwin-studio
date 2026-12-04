import { useState } from 'react';
import { ChevronDown, ChevronRight, PackagePlus, Plus, Search, Trash2, X } from 'lucide-react';
import type { ComponentTypeDef } from '../types/infratwin';
import { CATEGORY_COLORS } from '../utils/format';
import type { InfraModuleDef } from '../utils/modules';
import { CategoryIcon } from './CategoryIcon';
import { useI18n } from '../i18n';

const DEFAULT_CUSTOM_TYPE = `{
  "key": "custom_service",
  "version": 1,
  "label": "Custom Service",
  "category": "Custom",
  "resource_role": "consumer",
  "schema": {
    "type": "object",
    "additionalProperties": false,
    "properties": {
      "version": { "type": "string", "title": "Wersja", "x-profile": "identity" },
      "cpu_cores": { "type": "integer", "title": "vCPU", "minimum": 0, "x-profile": "resource" },
      "memory_gb": { "type": "number", "title": "RAM", "minimum": 0, "x-unit": "GB", "x-profile": "resource" },
      "monthly_cost_pln": { "type": "number", "title": "Koszt miesięczny", "minimum": 0, "x-unit": "PLN", "x-profile": "economic" }
    }
  }
}`;

interface ComponentCatalogProps {
  types: ComponentTypeDef[];
  modules: InfraModuleDef[];
  hasTwin: boolean;
  canSaveModule: boolean;
  busy: boolean;
  onAddComponent: (t: ComponentTypeDef) => void;
  onAddModule: (mod: InfraModuleDef) => void;
  onSaveCurrentAsModule: () => void;
  onDeleteCustomModule: (moduleId: string) => void;
  onRegisterCustomType: (rawJson: string) => Promise<boolean>;
}

export function ComponentCatalog({
  types,
  modules,
  hasTwin,
  canSaveModule,
  busy,
  onAddComponent,
  onAddModule,
  onSaveCurrentAsModule,
  onDeleteCustomModule,
  onRegisterCustomType,
}: ComponentCatalogProps) {
  const { t } = useI18n();
  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState<'all' | 'provider' | 'consumer' | 'logical'>('all');
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [modulesOpen, setModulesOpen] = useState(true);
  const [customModalOpen, setCustomModalOpen] = useState(false);
  const [customJson, setCustomJson] = useState(DEFAULT_CUSTOM_TYPE);

  // Main graph catalog shows only standalone infrastructure components (not blueprint-only internal resources)
  const mainGraphTypes = types.filter((t) => t.presentation_scope !== 'blueprint_only');

  // Put Basic blocks at the very top of component categories
  const rawCats = [...new Set(mainGraphTypes.map((t) => t.category))];
  const categories = rawCats.sort((a, b) => {
    if (a === 'Basic') return -1;
    if (b === 'Basic') return 1;
    return a.localeCompare(b);
  });
  const q = search.trim().toLowerCase();

  const filteredModules = modules.filter(
    (m) => !q || `${m.name} ${m.description}`.toLowerCase().includes(q)
  );

  const toggleCat = (cat: string) =>
    setCollapsed((prev) => ({ ...prev, [cat]: !prev[cat] }));

  return (
    <aside className="dock-left">
      <div className="dock-title-row">
        <h2>{t('catalog.title')}</h2>
        <span className="count-pill">{mainGraphTypes.length}</span>
      </div>

      <div className="search-box">
        <Search size={13} />
        <input
          placeholder={t('catalog.searchPlaceholder')}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        {search && (
          <button className="clear-search" onClick={() => setSearch('')}>
            <X size={12} />
          </button>
        )}
      </div>

      <div className="role-filter">
        {(
          [
            ['all', t('catalog.all')],
            ['provider', t('catalog.hosts')],
            ['consumer', t('catalog.services')],
            ['logical', t('catalog.logical')],
          ] as const
        ).map(([val, label]) => (
          <button
            key={val}
            className={roleFilter === val ? 'active' : ''}
            onClick={() => setRoleFilter(val)}
          >
            {label}
          </button>
        ))}
      </div>

      <button
        className="btn-outline-full"
        onClick={() => setCustomModalOpen(true)}
      >
        <Plus size={13} /> Własny typ komponentu (JSON)
      </button>

      <div className="catalog-list">
        {/* Reusable Building-Block Modules Section */}
        {filteredModules.length > 0 && roleFilter === 'all' && (
          <section className="catalog-group modules-group">
            <button
              className="catalog-group-head"
              onClick={() => setModulesOpen((v) => !v)}
            >
              {modulesOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              <PackagePlus size={13} style={{ color: '#38bdf8' }} />
              <span style={{ color: '#bae6fd' }}>Gotowe moduły (zestawy)</span>
              <small>{filteredModules.length}</small>
            </button>
            {modulesOpen && (
              <div className="catalog-items">
                {filteredModules.map((mod) => (
                  <div key={mod.id} className="module-item-row">
                    <button
                      className="catalog-item module-item-btn"
                      disabled={!hasTwin || busy}
                      onClick={() => onAddModule(mod)}
                      title={`Kliknij, aby dodać zestaw „${mod.name}” do bieżącego modelu (${mod.description})`}
                    >
                      <div className="module-item-text">
                        <span className="catalog-item-label">{mod.name}</span>
                        <small>{mod.description}</small>
                      </div>
                      <span className="role-tag role-module">+{mod.badge}</span>
                    </button>
                    {mod.custom && (
                      <button
                        className="icon-btn icon-btn-danger"
                        onClick={() => onDeleteCustomModule(mod.id)}
                        title="Usuń własny moduł"
                      >
                        <Trash2 size={12} />
                      </button>
                    )}
                  </div>
                ))}
                <button
                  className="btn-xs"
                  style={{ width: '100%', marginTop: 2 }}
                  disabled={!canSaveModule || busy}
                  onClick={onSaveCurrentAsModule}
                  title="Zapisz bieżący graf jako nowy wielokrotnego użytku moduł w tej sekcji"
                >
                  <Plus size={12} /> Zapisz model jako własny moduł
                </button>
              </div>
            )}
          </section>
        )}

        {categories.map((cat) => {
          const items = mainGraphTypes.filter((t) => {
            if (t.category !== cat) return false;
            if (roleFilter !== 'all' && t.resource_role !== roleFilter) return false;
            if (q && !`${t.label} ${t.key} ${t.category}`.toLowerCase().includes(q)) return false;
            return true;
          });
          if (items.length === 0) return null;
          const isCollapsed = collapsed[cat] && !q;
          const color = CATEGORY_COLORS[cat] ?? '#60a5fa';

          return (
            <section className="catalog-group" key={cat}>
              <button className="catalog-group-head" onClick={() => toggleCat(cat)}>
                {isCollapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
                <span className="cat-dot" style={{ background: color }} />
                <span>{cat}</span>
                <small>{items.length}</small>
              </button>
              {!isCollapsed && (
                <div className="catalog-items">
                  {items.map((t) => (
                    <button
                      key={`${t.key}@${t.version}`}
                      className="catalog-item"
                      disabled={!hasTwin || busy}
                      draggable={hasTwin && !busy}
                      onDragStart={(e) => {
                        e.dataTransfer.setData(
                          'application/infratwin',
                          JSON.stringify([t.key, t.version])
                        );
                        e.dataTransfer.effectAllowed = 'copy';
                      }}
                      onClick={() => onAddComponent(t)}
                      title={`Przeciągnij na graf lub kliknij, aby dodać ${t.label}`}
                    >
                      <span style={{ color }}>
                        <CategoryIcon category={t.category} size={13} />
                      </span>
                      <span className="catalog-item-label">{t.label}</span>
                      <span className={`role-tag role-${t.resource_role}`}>
                        {t.resource_role === 'provider'
                          ? 'HOST'
                          : t.resource_role === 'logical'
                          ? 'LOG'
                          : `v${t.version}`}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </section>
          );
        })}
      </div>

      {customModalOpen && (
        <div className="modal-backdrop" onClick={() => setCustomModalOpen(false)}>
          <div className="modal-card modal-md" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Rejestracja własnego typu komponentu (JSON Schema)</h3>
              <button className="icon-btn" onClick={() => setCustomModalOpen(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="modal-body">
              <p className="muted-text">
                Zdefiniuj płaski schemat JSON Schema (<code>additionalProperties: false</code>).
                Możesz używać <code>x-unit</code> oraz <code>x-profile</code> do grupowania pól w panelu właściwości.
              </p>
              <textarea
                className="code-editor"
                rows={16}
                value={customJson}
                onChange={(e) => setCustomJson(e.target.value)}
              />
            </div>
            <div className="modal-footer">
              <button onClick={() => setCustomModalOpen(false)}>Anuluj</button>
              <button
                className="btn-primary"
                disabled={busy}
                onClick={async () => {
                  const ok = await onRegisterCustomType(customJson);
                  if (ok) setCustomModalOpen(false);
                }}
              >
                Zarejestruj typ
              </button>
            </div>
          </div>
        </div>
      )}
    </aside>
  );
}
