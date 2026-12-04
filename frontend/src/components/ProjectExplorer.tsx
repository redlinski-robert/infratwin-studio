/**
 * INFRA-17 (UI-01): Multi-Perspective Project Explorer.
 * Projects the single authoritative InfraModel (same component IDs, zero duplication)
 * across 5 perspectives: Infrastructure hierarchy, Component Types, Built-in Layers,
 * Locations / Security Zones, and Systems / Applications.
 */
import { type ReactNode, useMemo, useState } from 'react';
import {
  ArrowDownLeft,
  ArrowUpRight,
  Boxes,
  Briefcase,
  ChevronDown,
  ChevronRight,
  Crosshair,
  Filter,
  FolderTree,
  MapPin,
  Search,
  Server,
} from 'lucide-react';
import type {
  ComponentNode,
  ComponentTypeDef,
  ExplorerPerspective,
  InfraModel,
  Selection,
} from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { BUILTIN_LAYERS_FALLBACK, resolveComponentBuiltinLayers } from '../utils/builtinLayers';
import { CATEGORY_COLORS } from '../utils/format';
import { useI18n } from '../i18n';
import { CategoryIcon } from './CategoryIcon';
import { LayerIcon } from './LayerIcon';

export interface ProjectExplorerProps {
  model: InfraModel;
  types: ComponentTypeDef[];
  selection: Selection;
  highlightedNodeId?: string | null;
  onSelectNode: (nodeId: string) => void;
  onFocusNode: (nodeId: string) => void;
  onIsolateNode: (nodeId: string) => void;
  onShowDependencies: (nodeId: string) => void;
  onShowDependents: (nodeId: string) => void;
  onOpenBlueprint?: (nodeId: string) => void;
}

interface ExplorerGroup {
  key: string;
  label: string;
  items: ComponentNode[];
  description?: string;
  color?: string;
  icon?: string;
  category?: string;
  order?: number;
}

const PERSPECTIVES: ExplorerPerspective[] = [
  'infrastructure',
  'types',
  'layers',
  'locations_zones',
  'systems_apps',
];

function extractStringProp(node: ComponentNode, keys: string[]): string | null {
  for (const k of keys) {
    const v = node.properties?.[k];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return null;
}

export function ProjectExplorer({
  model,
  types,
  selection,
  highlightedNodeId,
  onSelectNode,
  onFocusNode,
  onIsolateNode,
  onShowDependencies,
  onShowDependents,
  onOpenBlueprint,
}: ProjectExplorerProps) {
  const { locale, t } = useI18n();
  const perspective = useWorkspaceStore((s) => s.view.explorerPerspective);
  const layersRegistry = useWorkspaceStore((s) => s.view.builtinLayersRegistry);
  const [search, setSearch] = useState('');
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});

  const typeMap = useMemo(
    () => new Map(types.map((tp) => [`${tp.key}@${tp.version}`, tp])),
    [types]
  );
  const nodesById = useMemo(
    () => new Map(model.components.map((c) => [c.id, c])),
    [model.components]
  );

  const filteredComponents = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? model.components.filter((c) => {
          const tp = typeMap.get(`${c.type_key}@${c.type_version}`);
          return (
            c.name.toLowerCase().includes(q) ||
            c.id.toLowerCase().includes(q) ||
            c.type_key.toLowerCase().includes(q) ||
            (tp?.label ?? '').toLowerCase().includes(q)
          );
        })
      : model.components;
    return [...list].sort((a, b) => a.name.localeCompare(b.name));
  }, [model.components, search, typeMap]);

  const layerDefsByKey = useMemo(() => {
    const list = layersRegistry?.layers ?? BUILTIN_LAYERS_FALLBACK;
    return new Map(list.map((l) => [l.key, l]));
  }, [layersRegistry]);

  // Nested children map for true parent -> children hierarchy in 'infrastructure' perspective
  const childrenByParentId = useMemo(() => {
    const map = new Map<string, ComponentNode[]>();
    if (perspective !== 'infrastructure') return map;
    const filteredIds = new Set(filteredComponents.map((c) => c.id));
    for (const c of filteredComponents) {
      if (c.parent_id && filteredIds.has(c.parent_id)) {
        const list = map.get(c.parent_id);
        if (list) list.push(c);
        else map.set(c.parent_id, [c]);
      }
    }
    return map;
  }, [filteredComponents, perspective]);

  const groups: ExplorerGroup[] = useMemo(() => {
    const bucket = new Map<
      string,
      {
        label: string;
        items: ComponentNode[];
        description?: string;
        color?: string;
        icon?: string;
        category?: string;
        order?: number;
      }
    >();
    const filteredIds = new Set(filteredComponents.map((c) => c.id));
    const pushTo = (
      key: string,
      label: string,
      node: ComponentNode,
      meta?: Omit<ExplorerGroup, 'key' | 'label' | 'items'>
    ) => {
      const existing = bucket.get(key);
      if (existing) existing.items.push(node);
      else bucket.set(key, { label, items: [node], ...meta });
    };

    for (const c of filteredComponents) {
      const tp = typeMap.get(`${c.type_key}@${c.type_version}`);
      if (perspective === 'infrastructure') {
        const parent = c.parent_id ? nodesById.get(c.parent_id) : null;
        // Skip direct children whose parent is also visible in filteredComponents - they render nested under parent
        if (parent && filteredIds.has(parent.id)) continue;
        if (parent) {
          pushTo(`parent:${parent.id}`, `${parent.name} (${parent.type_key})`, c, {
            icon: 'server',
          });
        } else {
          const role = tp?.resource_role === 'provider' ? 'providers' : 'workloads';
          pushTo(
            role,
            role === 'providers'
              ? locale === 'pl'
                ? 'Hosty i dostawcy zasobów'
                : 'Hosts & Resource Providers'
              : locale === 'pl'
                ? 'Usługi i komponenty główne'
                : 'Root Services & Workloads',
            c,
            { icon: role === 'providers' ? 'server' : 'boxes' }
          );
        }
      } else if (perspective === 'types') {
        const cat = tp?.category || 'Custom';
        pushTo(`cat:${cat}`, cat, c, {
          category: cat,
          color: CATEGORY_COLORS[cat],
        });
      } else if (perspective === 'layers') {
        const assigned = resolveComponentBuiltinLayers(c.type_key, tp?.category, c.properties, layersRegistry);
        const primary =
          assigned.find((a) => a.role === 'primary')?.layer_key ??
          assigned[0]?.layer_key ??
          'applications_services';
        const layerDef = layerDefsByKey.get(primary);
        const layerLabel = layerDef ? (locale === 'pl' ? layerDef.name_pl : layerDef.name) : primary;
        pushTo(`layer:${primary}`, layerLabel, c, {
          icon: layerDef?.icon ?? 'layers',
          color: layerDef?.color,
          description: layerDef?.description,
          order: layerDef?.order ?? 999,
        });
      } else if (perspective === 'locations_zones') {
        const zone =
          extractStringProp(c, ['security_zone', 'network_zone', 'location', 'region', 'datacenter', 'zone']) ||
          (locale === 'pl' ? 'Bez przypisanej strefy' : 'Unassigned Zone');
        pushTo(`zone:${zone}`, zone, c, { icon: 'map-pin' });
      } else {
        const sys =
          extractStringProp(c, ['system', 'application', 'resource_group', 'deployment', 'environment', 'owner_team']) ||
          (locale === 'pl' ? 'Wspólna infrastruktura' : 'Shared Infrastructure');
        pushTo(`sys:${sys}`, sys, c, { icon: 'briefcase' });
      }
    }

    return [...bucket.entries()]
      .map(([key, v]) => ({ key, ...v }))
      .sort((a, b) => {
        if (perspective === 'layers') {
          return (a.order ?? 999) - (b.order ?? 999) || a.label.localeCompare(b.label);
        }
        return a.label.localeCompare(b.label);
      });
  }, [filteredComponents, perspective, typeMap, nodesById, layersRegistry, layerDefsByKey, locale]);

  const countGroupNodes = (items: ComponentNode[]): number => {
    if (perspective !== 'infrastructure') return items.length;
    const visit = (list: ComponentNode[], seen: Set<string>): number => {
      let total = 0;
      for (const n of list) {
        if (seen.has(n.id)) continue;
        seen.add(n.id);
        total += 1;
        const kids = childrenByParentId.get(n.id);
        if (kids && kids.length > 0) total += visit(kids, seen);
      }
      return total;
    };
    return visit(items, new Set<string>());
  };

  const renderNodeBranch = (node: ComponentNode, depth = 0, visited = new Set<string>()): ReactNode => {
    if (visited.has(node.id)) return null;
    visited.add(node.id);
    const isSel = selection?.kind === 'node' && selection.id === node.id;
    const isHi = highlightedNodeId === node.id;
    const tp = typeMap.get(`${node.type_key}@${node.type_version}`);
    const children = perspective === 'infrastructure' ? childrenByParentId.get(node.id) ?? [] : [];

    return (
      <div key={node.id} role="treeitem" aria-selected={isSel}>
        <div
          className={`explorer-node-row${isSel ? ' is-selected' : ''}${isHi ? ' is-highlighted' : ''}`}
          data-testid={`explorer-node-${node.id}`}
        >
          <button
            type="button"
            className="explorer-node-main"
            onClick={() => onSelectNode(node.id)}
            onDoubleClick={() => {
              if (onOpenBlueprint && tp?.blueprint_domain) onOpenBlueprint(node.id);
              else onFocusNode(node.id);
            }}
            title={`${node.name} (${node.type_key}) · ID: ${node.id}`}
          >
            <span
              className="explorer-node-icon"
              style={tp?.category && CATEGORY_COLORS[tp.category] ? { color: CATEGORY_COLORS[tp.category] } : undefined}
              aria-hidden="true"
            >
              <CategoryIcon category={tp?.category ?? 'Custom'} size={12} />
            </span>
            <span className="explorer-node-text">
              <span className="explorer-node-name">{node.name}</span>
              <small className="explorer-node-type">{tp?.label ?? node.type_key}</small>
            </span>
          </button>
          <div className="explorer-node-actions">
            <button
              type="button"
              title={t('explorer.focus')}
              aria-label={`${t('explorer.focus')}: ${node.name}`}
              onClick={() => onFocusNode(node.id)}
            >
              <Crosshair size={11} />
            </button>
            <button
              type="button"
              title={t('explorer.isolate')}
              aria-label={`${t('explorer.isolate')}: ${node.name}`}
              onClick={() => onIsolateNode(node.id)}
            >
              <Filter size={11} />
            </button>
            <button
              type="button"
              title={t('explorer.dependencies')}
              aria-label={`${t('explorer.dependencies')}: ${node.name}`}
              onClick={() => onShowDependencies(node.id)}
            >
              <ArrowUpRight size={11} />
            </button>
            <button
              type="button"
              title={t('explorer.dependents')}
              aria-label={`${t('explorer.dependents')}: ${node.name}`}
              onClick={() => onShowDependents(node.id)}
            >
              <ArrowDownLeft size={11} />
            </button>
          </div>
        </div>
        {children.length > 0 && depth < 6 && (
          <div className="explorer-node-children" role="group">
            {children.map((child) => renderNodeBranch(child, depth + 1, visited))}
          </div>
        )}
      </div>
    );
  };

  const toggleGroup = (key: string) => {
    setCollapsed((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <aside className="project-explorer" aria-label={t('explorer.title')} data-testid="project-explorer">
      <div className="explorer-head">
        <div className="explorer-title-row">
          <FolderTree size={14} aria-hidden="true" />
          <strong>{t('explorer.title')}</strong>
          <span className="explorer-count">{model.components.length}</span>
        </div>

        <label className="explorer-perspective-row">
          <span className="sr-only">{t('explorer.perspective')}</span>
          <select
            aria-label={t('explorer.perspective')}
            value={perspective}
            data-testid="explorer-perspective-select"
            onChange={(e) => workspaceStore.setExplorerPerspective(e.target.value as ExplorerPerspective)}
          >
            {PERSPECTIVES.map((p) => (
              <option key={p} value={p}>
                {t(`explorer.perspective.${p}`)}
              </option>
            ))}
          </select>
        </label>

        <div className="explorer-search">
          <Search size={13} aria-hidden="true" />
          <input
            type="search"
            value={search}
            aria-label={t('explorer.searchPlaceholder')}
            placeholder={t('explorer.searchPlaceholder')}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      <div
        className="explorer-tree"
        role="tree"
        aria-label={t('explorer.title')}
        onKeyDown={(e) => {
          if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) return;
          const items = Array.from(
            e.currentTarget.querySelectorAll<HTMLButtonElement>('.explorer-group-btn, .explorer-node-main')
          );
          if (items.length === 0) return;
          const idx = items.indexOf(document.activeElement as HTMLButtonElement);
          if (idx === -1) return;
          e.preventDefault();
          if (e.key === 'Home') items[0]?.focus();
          else if (e.key === 'End') items[items.length - 1]?.focus();
          else if (e.key === 'ArrowDown') items[(idx + 1) % items.length]?.focus();
          else if (e.key === 'ArrowUp') items[(idx - 1 + items.length) % items.length]?.focus();
        }}
      >
        {groups.length === 0 ? (
          <div className="explorer-empty">{t('explorer.empty')}</div>
        ) : (
          groups.map((grp) => {
            const isCollapsed = Boolean(collapsed[grp.key]);
            return (
              <div key={grp.key} className="explorer-group" role="treeitem" aria-expanded={!isCollapsed}>
                <button
                  type="button"
                  className="explorer-group-btn"
                  title={grp.description ? `${grp.label} - ${grp.description}` : grp.label}
                  onClick={() => toggleGroup(grp.key)}
                  onKeyDown={(e) => {
                    if (e.key === 'ArrowRight' && isCollapsed) {
                      e.preventDefault();
                      toggleGroup(grp.key);
                    } else if (e.key === 'ArrowLeft' && !isCollapsed) {
                      e.preventDefault();
                      toggleGroup(grp.key);
                    }
                  }}
                >
                  {isCollapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
                  {perspective === 'layers' ? (
                    <span
                      className="explorer-layer-badge"
                      style={grp.color ? { color: grp.color } : undefined}
                      data-testid={`explorer-layer-icon-${grp.key.replace('layer:', '')}`}
                      data-layer-icon={grp.icon ?? 'layers'}
                    >
                      <LayerIcon name={grp.icon ?? 'layers'} size={13} />
                    </span>
                  ) : perspective === 'types' ? (
                    <span
                      className="explorer-layer-badge"
                      style={grp.color ? { color: grp.color } : undefined}
                      aria-hidden="true"
                    >
                      <CategoryIcon category={grp.category ?? 'Custom'} size={13} />
                    </span>
                  ) : perspective === 'infrastructure' ? (
                    <span className="explorer-layer-badge" aria-hidden="true">
                      {grp.icon === 'server' ? <Server size={13} /> : <Boxes size={13} />}
                    </span>
                  ) : perspective === 'locations_zones' ? (
                    <span className="explorer-layer-badge" aria-hidden="true">
                      <MapPin size={13} />
                    </span>
                  ) : (
                    <span className="explorer-layer-badge" aria-hidden="true">
                      <Briefcase size={13} />
                    </span>
                  )}
                  <span className="explorer-group-label">{grp.label}</span>
                  <span className="explorer-group-count">{countGroupNodes(grp.items)}</span>
                </button>
                {!isCollapsed && (
                  <div className="explorer-group-items" role="group">
                    {grp.items.map((node) => renderNodeBranch(node))}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </aside>
  );
}
