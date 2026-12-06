/**
 * VIEW-LAYER-01..16 & VIEW-REL-01..09 (INFRA-154..157):
 * Built-in Infrastructure Layer Panel (strictly separated from Overlays), Visibility Controls
 * (Visible / Ghost / Hidden / Solo with lossless restore), Opacity Sliders, Lock Layer,
 * ExplainVisibility inspector, and 6 Cross-Layer Connection Modes.
 */
import { useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Copy,
  Eye,
  EyeOff,
  Focus,
  Ghost,
  HelpCircle,
  Layers,
  Link2,
  Lock,
  MoreHorizontal,
  Plus,
  RotateCcw,
  SlidersHorizontal,
  Unlock,
  X,
} from 'lucide-react';
import type {
  BuiltinLayerDef,
  ComponentNode,
  EdgeVisibilityMode,
  LayerDefinitionItem,
  LayerVisMode,
  RelationshipTypeDef,
  ResolvedComponentVisibility,
  SoloOthersMode,
} from '../types/infratwin';
import { getWorkspaceLayerSetting, useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { BUILTIN_LAYERS_FALLBACK } from '../utils/builtinLayers';
import { type I18nKey, useI18n } from '../i18n';
import { LayerIcon } from './LayerIcon';
import { matchesLayerSet } from '../utils/visibilityEngine';

export interface LayerPanelProps {
  projectId?: string;
  layerCounts: Map<string, number>;
  rtypes: RelationshipTypeDef[];
  selectedNode?: ComponentNode | null;
  selectedNodeVisibility?: ResolvedComponentVisibility | null;
  onCloneBuiltinLayer?: (layer: BuiltinLayerDef) => Promise<void> | void;
  customLayers?: LayerDefinitionItem[];
  canCreateCustomLayer?: boolean;
  canEditCustomLayer?: (layer: LayerDefinitionItem) => boolean;
  onSaveCustomLayer?: (input: CustomLayerFields, layer?: LayerDefinitionItem) => Promise<boolean>;
  onSetCustomLayerMembership?: (layer: LayerDefinitionItem, uid: string, mode: 'include' | 'exclude' | null) => Promise<boolean>;
  onInspectLayer?: (key: string) => void;
  customLayerRefreshError?: string | null;
  reloadCustomLayers?: () => void;
  onClose: () => void;
}

interface CustomLayerFields {
  name: string;
  description: string;
  kind?: 'static' | 'group';
  parentGroupId?: string | null;
}

interface LayerRow {
  key: string;
  name: string;
  description: string;
  color: string;
  icon: string;
  count: number;
  builtin?: BuiltinLayerDef;
  custom?: LayerDefinitionItem;
  children?: LayerRow[];
}

const EDGE_MODE_LABELS: { value: EdgeVisibilityMode; labelKey: I18nKey }[] = [
  { value: 'all', labelKey: 'layers.edgeAll' },
  { value: 'internal', labelKey: 'layers.edgeInternal' },
  { value: 'cross_layer', labelKey: 'layers.edgeCross' },
  { value: 'selected_types', labelKey: 'layers.edgeSelectedTypes' },
  { value: 'selected_components', labelKey: 'layers.edgeSelectedComponents' },
  { value: 'none', labelKey: 'layers.edgeNone' },
];

export function LayerPanel({
  projectId,
  layerCounts,
  rtypes,
  selectedNode,
  selectedNodeVisibility,
  onCloneBuiltinLayer,
  customLayers = [],
  canCreateCustomLayer = false,
  canEditCustomLayer,
  onSaveCustomLayer,
  onSetCustomLayerMembership,
  onInspectLayer,
  customLayerRefreshError,
  reloadCustomLayers,
  onClose,
}: LayerPanelProps) {
  const { locale, t } = useI18n();
  const view = useWorkspaceStore((s) => s.view);
  const [activeLayerKey, setActiveLayerKey] = useState<string | null>(null);
  const [expandedLayerKey, setExpandedLayerKey] = useState<string | null>(null);
  const [showExplain, setShowExplain] = useState(false);
  const [cloningKey, setCloningKey] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [byName, setByName] = useState(false);
  const [editor, setEditor] = useState<{ layer?: LayerDefinitionItem; fields: CustomLayerFields } | null>(null);
  const [formBusy, setFormBusy] = useState(false);
  const [formError, setFormError] = useState('');
  const builtins = view.builtinLayersRegistry?.layers ?? BUILTIN_LAYERS_FALLBACK;
  const layers: LayerRow[] = builtins.map((layer) => ({
    ...layer,
    name: locale === 'pl' ? layer.name_pl : layer.name,
    count: layerCounts.get(layer.key) ?? 0,
    builtin: layer,
  }));
  const customRows = new Map(customLayers.map((layer): [string, LayerRow] => [layer.id, {
    key: layer.id, name: layer.name, description: layer.description, icon: 'layers',
    color: 'var(--accent-text)', count: layerCounts.get(layer.id) ?? 0, custom: layer,
  }]));
  for (const layer of customLayers) {
    const row = customRows.get(layer.id)!;
    const parent = layer.parent_group_id ? customRows.get(layer.parent_group_id) : undefined;
    if (parent && parent !== row) (parent.children ??= []).push(row);
    else layers.push(row);
  }
  const filter = query.trim().toLocaleLowerCase(locale);
  const display = (rows: LayerRow[], depth = 0): { layer: LayerRow; depth: number }[] => {
    const ordered = byName ? [...rows].sort((a, b) => a.name.localeCompare(b.name, locale)) : rows;
    return ordered.flatMap((layer) => {
      const children = layer.children ? display(layer.children, depth + 1) : [];
      const hasData = view.showEmptyLayers || layer.count > 0 || layer.custom || children.length > 0;
      if (!children.length && (!hasData || !layer.name.toLocaleLowerCase(locale).includes(filter))) return [];
      return [{ layer, depth }, ...children];
    });
  };
  const displayedLayers = display(layers);
  const activeLayer =
    displayedLayers.find(({ layer }) => layer.key === activeLayerKey)?.layer ??
    displayedLayers.find(({ layer }) => layer.custom?.layer_kind !== 'group')?.layer;
  const effectiveActiveKey = activeLayer?.key ?? null;
  const activeTarget = activeLayer && (activeLayer.custom ?? activeLayer.key);
  const activeOpacity = activeTarget && (getWorkspaceLayerSetting(view.layerOpacity, activeTarget, undefined) ??
    (getWorkspaceLayerSetting<LayerVisMode>(view.layerVisibility, activeTarget, 'visible') === 'ghost' ? view.globalGhostOpacity : 1));
  const startLayerEditor = (layer?: LayerDefinitionItem) => {
    setFormError('');
    setEditor({ layer, fields: {
      name: layer?.name ?? '', description: layer?.description ?? '',
      ...(layer ? {} : { kind: 'static' }), parentGroupId: layer?.parent_group_id ?? null,
    } });
  };

  const updateLayerEditor = (patch: Partial<CustomLayerFields>) => {
    setEditor((current) => current && { ...current, fields: { ...current.fields, ...patch } });
  };

  const hasSolo = view.soloLayerKeys.length > 0;
  const soloKeys = new Set(view.soloLayerKeys);
  const hasTempReveals =
    view.tempRevealedComponentIds.length > 0 || view.tempRevealedLayerKeys.length > 0;

  const handleClone = async (layer: BuiltinLayerDef) => {
    if (!onCloneBuiltinLayer || !projectId) return;
    setCloningKey(layer.key);
    try {
      await onCloneBuiltinLayer(layer);
    } finally {
      setCloningKey(null);
    }
  };

  return (
    <aside
      className="layer-panel compact-layer-panel"
      aria-label={t('layers.title')}
      data-testid="layer-panel"
    >
      <div className="layer-panel-header">
        <div className="layer-panel-title">
          <Layers size={14} />
          <strong>{t('layers.title')}</strong>
        </div>
        <div className="layer-panel-header-actions">
          <button
            type="button"
            className={`btn-xs${view.uiMode === 'advanced' ? ' btn-active' : ''}`}
            onClick={() =>
              workspaceStore.setUiMode(view.uiMode === 'advanced' ? 'basic' : 'advanced')
            }
            title={t('layers.modeToggleTooltip')}
          >
            <SlidersHorizontal size={11} /> {view.uiMode === 'advanced' ? t('layers.modeAdvancedShort') : t('layers.modeBasicShort')}
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={() => workspaceStore.showAllLayers()}
            title={t('docks.showAllLayers')}
            aria-label={t('docks.showAllLayers')}
          >
            <RotateCcw size={12} />
          </button>
          <button type="button" className="icon-btn" onClick={onClose} title={t('layers.closeTooltip')}>
            <X size={13} />
          </button>
        </div>
      </div>

      <div className="compact-layer-search">
        <input type="search" value={query} onChange={(event) => setQuery(event.target.value)} aria-label={t('docks.layerSearch')} placeholder={t('docks.layerSearch')} />
        <label className="layer-checkbox-inline">
          <input type="checkbox" checked={view.showEmptyLayers} onChange={(event) => workspaceStore.setShowEmptyLayers(event.target.checked)} />
          <span>{t('layers.showEmpty')}</span>
        </label>
      </div>

      {customLayerRefreshError && (
        <div className="compact-layer-refresh-error" role="status">
          <strong>{t('docks.layerRefreshError')}</strong>
          <small>{customLayerRefreshError}</small>
          {reloadCustomLayers && <button type="button" className="btn-xs" onClick={reloadCustomLayers}>{t('docks.retry')}</button>}
        </div>
      )}

      {hasSolo && (
        <div className="layer-banner layer-banner-solo" data-testid="solo-mode-banner" role="status" aria-live="polite">
          <div className="layer-banner-row">
            <span>
              <Focus size={12} /> <strong>{t('layers.soloMode')}</strong> ({view.soloLayerKeys.length})
            </span>
            <button
              type="button"
              className="btn-xs btn-primary"
              onClick={() => workspaceStore.clearSolo()}
            >
              {t('layers.exitSolo')}
            </button>
          </div>
          <label className="layer-inline-select">
            <span>{t('layers.otherLayers')}</span>
            <select
              value={view.soloOthersMode}
              onChange={(e) => workspaceStore.setSoloOthersMode(e.target.value as SoloOthersMode)}
            >
              <option value="ghost">{t('layers.ghost')}</option>
              <option value="hidden">{t('layers.hidden')}</option>
              <option value="ghost_readonly">{t('layers.ghostReadonly')}</option>
            </select>
          </label>
        </div>
      )}

      {hasTempReveals && (
        <div className="layer-banner layer-banner-reveal" data-testid="temp-reveal-banner">
          <span>
            {t('layers.tempRevealed')}{' '}
            <strong>
              {view.tempRevealedComponentIds.length} / {view.tempRevealedLayerKeys.length}
            </strong>
          </span>
          <button
            type="button"
            className="btn-xs"
            onClick={() => workspaceStore.clearTemporaryReveals()}
          >
            {t('layers.returnToView')}
          </button>
        </div>
      )}

      <div className="layer-panel-scroll">
        {/* Built-in Layers List */}
        <div className="layer-section">
          {displayedLayers.length === 0 ? (
            <div className="layer-empty-hint">
              {t('layers.emptyHint')}
            </div>
          ) : (
            <>
              <ul className="layer-list">
                {displayedLayers.map(({ layer, depth }) => {
                  const count = layer.count;
                  const target = layer.custom ?? layer.key;
                  const mode = getWorkspaceLayerSetting<LayerVisMode>(view.layerVisibility, target, 'visible');
                  const isSolo = matchesLayerSet(soloKeys, layer.custom?.id, layer.custom?.key ?? layer.key);
                  const lock = getWorkspaceLayerSetting(view.layerLocks, target, {
                    layout: false,
                    config: false,
                    edit: false,
                  });
                  const anyLock = lock.layout || lock.config || lock.edit;
                  const isExpanded = expandedLayerKey === layer.key;
                  const isStrict = getWorkspaceLayerSetting(view.strictExcludeLayers, target, false);
                  const displayName = layer.name;
                  const custom = layer.custom;
                  const isGroup = custom?.layer_kind === 'group';
                  const canEdit = Boolean(custom && canEditCustomLayer?.(custom));
                  const selectedUid = selectedNode?.component_uid;

                  return (
                    <li
                      key={layer.key}
                      className={`layer-row mode-${mode}${isSolo ? ' is-solo' : ''}${
                        count === 0 ? ' is-empty' : ''
                      }${effectiveActiveKey === layer.key ? ' is-selected' : ''}`}
                      data-testid={`layer-row-${layer.key}`}
                    >
                      <div className="layer-row-main" style={{ paddingInlineStart: 5 + Math.min(depth, 4) * 12 }}>
                          {!isGroup && <button
                            type="button"
                            className={`layer-act-btn${mode === 'visible' ? ' is-on' : ''}${
                              mode === 'ghost' ? ' is-ghost' : ''
                            }${
                              mode === 'hidden' ? ' is-hidden' : ''
                            }`}
                            disabled={lock.config}
                            onClick={() =>
                              workspaceStore.setLayerVisibility(
                                target,
                                mode === 'hidden' ? 'visible' : 'hidden'
                              )
                            }
                            title={
                              lock.config
                                ? 'Konfiguracja warstwy zablokowana'
                                : mode === 'hidden'
                                ? 'Pokaż warstwę (Visible)'
                                : mode === 'ghost'
                                ? 'Warstwa w trybie Ghost (kliknij, aby ukryć)'
                                : 'Ukryj warstwę (Hidden)'
                            }
                            aria-label={`Widoczność ${layer.key}`}
                            aria-pressed={mode !== 'hidden'}
                          >
                            {mode === 'hidden' ? <EyeOff size={12} /> : mode === 'ghost' ? <Ghost size={12} /> : <Eye size={12} />}
                          </button>}
                          <span className="compact-layer-color" style={{ backgroundColor: layer.color }} aria-hidden="true" />
                          <span className="layer-dot" style={{ color: layer.color }} data-testid={`layer-icon-${layer.key}`} data-layer-icon={layer.icon}>
                            <LayerIcon name={layer.icon} size={14} />
                          </span>
                          <button type="button" className="compact-layer-select" aria-pressed={effectiveActiveKey === layer.key} title={displayName} onClick={() => {
                            setActiveLayerKey(layer.key);
                            if (expandedLayerKey !== layer.key) setExpandedLayerKey(null);
                          }}>{displayName}</button>
                          {isSolo && (
                            <span className="compact-layer-state-icon is-solo" title="Solo" aria-hidden="true">
                              <Focus size={11} />
                            </span>
                          )}
                          {anyLock && (
                            <span className="compact-layer-state-icon is-locked" title="Warstwa zablokowana" aria-hidden="true">
                              <Lock size={11} />
                            </span>
                          )}
                          <button
                            type="button"
                            className="layer-expand-btn"
                            aria-expanded={isExpanded}
                            aria-label={`${t('docks.layerOptions')} ${displayName}`}
                            title={t('docks.layerOptions')}
                            onClick={() => {
                              setActiveLayerKey(layer.key);
                              setExpandedLayerKey(isExpanded ? null : layer.key);
                            }}
                          ><MoreHorizontal size={15} /></button>
                      </div>

                      {isExpanded && (
                        <div className="layer-row-details">
                          {layer.description && <p className="layer-desc">{layer.description}</p>}
                          {onInspectLayer && <button type="button" className="btn-xs" onClick={() => onInspectLayer(layer.key)}>{t('docks.inspector')}</button>}
                          {canEdit && custom && <button type="button" className="btn-xs" onClick={() => startLayerEditor(custom)}>{t('docks.editLayer')}</button>}
                          {!isGroup && <div className="layer-actions" data-testid="layer-actions-legend">
                          <button
                            type="button"
                            className={`layer-act-btn${mode === 'ghost' ? ' is-ghost' : ''}`}
                            disabled={lock.config}
                            onClick={() =>
                              workspaceStore.setLayerVisibility(
                                target,
                                mode === 'ghost' ? 'visible' : 'ghost'
                              )
                            }
                            title="Tryb Ghost (przygasi warstwę z zachowaniem kontekstu)"
                            aria-label={`Ghost ${layer.key}`}
                          >
                            <Ghost size={12} />
                          </button>

                          <button
                            type="button"
                            className={`layer-act-btn${isSolo ? ' is-solo' : ''}`}
                            onClick={() => workspaceStore.toggleSoloLayer(target)}
                            title="Tryb Solo (skup się na tej warstwie)"
                            aria-label={`Solo ${layer.key}`}
                          >
                            <Focus size={12} />
                          </button>

                          {view.uiMode === 'advanced' && (
                            <button
                              type="button"
                              className={`layer-act-btn${anyLock ? ' is-locked' : ''}`}
                              onClick={() =>
                                workspaceStore.setLayerLock(
                                  target,
                                  anyLock
                                    ? { layout: false, config: false, edit: false }
                                    : { layout: true, edit: true }
                                )
                              }
                              title={
                                anyLock
                                  ? 'Odblokuj warstwę (układ, konfigurację i edycję)'
                                  : 'Zablokuj warstwę (układ i edycję w tym widoku)'
                              }
                              aria-label={`Blokada ${layer.key}`}
                            >
                              {anyLock ? <Lock size={11} /> : <Unlock size={11} />}
                            </button>
                          )}
                          </div>}
                          {!isGroup && (view.uiMode === 'basic' ? (
                            <div className="layer-basic-disclosure-hint" data-testid="layer-basic-disclosure-hint">
                              <span>{t('layers.basicHint')}</span>
                              <button
                                type="button"
                                className="btn-xs"
                                onClick={() => workspaceStore.setUiMode('advanced')}
                              >
                                {t('layers.switchAdvanced')}
                              </button>
                            </div>
                          ) : (
                            <>
                              <label className="layer-checkbox-row">
                                <input
                                  type="checkbox"
                                  disabled={lock.config}
                                  checked={isStrict}
                                  onChange={(e) =>
                                    workspaceStore.setLayerStrictExclude(target, e.target.checked)
                                  }
                                />
                                <span>{t('layers.strictExclude')}</span>
                              </label>

                              <div className="layer-lock-grid">
                                <label className="layer-checkbox-row">
                                  <input
                                    type="checkbox"
                                    checked={lock.layout}
                                    onChange={(e) =>
                                      workspaceStore.setLayerLock(target, { layout: e.target.checked })
                                    }
                                  />
                                  <span>Lock Layout (pozycje w widoku)</span>
                                </label>
                                <label className="layer-checkbox-row">
                                  <input
                                    type="checkbox"
                                    checked={lock.config}
                                    onChange={(e) =>
                                      workspaceStore.setLayerLock(target, { config: e.target.checked })
                                    }
                                  />
                                  <span>Lock Config (ustawienia warstwy)</span>
                                </label>
                                <label className="layer-checkbox-row">
                                  <input
                                    type="checkbox"
                                    checked={lock.edit}
                                    onChange={(e) =>
                                      workspaceStore.setLayerLock(target, { edit: e.target.checked })
                                    }
                                  />
                                  <span>Lock Edit (ochrona przed edycją w widoku)</span>
                                </label>
                              </div>

                              {projectId && onCloneBuiltinLayer && layer.builtin && (
                                <button
                                  type="button"
                                  className="btn-xs"
                                  disabled={cloningKey === layer.key}
                                  onClick={() => handleClone(layer.builtin!)}
                                  title="Wbudowane warstwy są tylko do odczytu - skopiuj jako własny szablon"
                                >
                                  <Copy size={11} />{' '}
                                  {cloningKey === layer.key ? t('layers.cloning') : t('layers.cloneBtn')}
                                </button>
                              )}
                            </>
                          ))}
                          {canEdit && custom && !isGroup && selectedUid && onSetCustomLayerMembership && (
                            <label className="layer-field-label">
                              <span>{t('layers.memberLayers')}: {selectedNode.name}</span>
                              <select
                                disabled={formBusy}
                                value={view.customMembershipsByUid[selectedUid]?.find((membership) => membership.layer_id === custom.id)?.mode ?? ''}
                                onChange={async (event) => {
                                  const mode = event.currentTarget.value as 'include' | 'exclude' | '';
                                  setFormError('');
                                  setFormBusy(true);
                                  try { await onSetCustomLayerMembership(custom, selectedUid, mode || null); }
                                  catch (error) { setFormError(String(error)); }
                                  finally { setFormBusy(false); }
                                }}
                              >
                                <option value="">{t('docks.membershipDefault')}</option>
                                <option value="include">{t('docks.membershipInclude')}</option>
                                <option value="exclude">{t('docks.membershipExclude')}</option>
                              </select>
                            </label>
                          )}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </>
          )}
        </div>

        {/* Cross-Layer Edge Controls (VIEW-REL-01..09) */}
        <details className="layer-section compact-layer-settings">
          <summary className="layer-section-head">
            <span>
              <Link2 size={12} /> {t('layers.connectionsHeading')}
            </span>
          </summary>
          <select
            className="layer-select-full"
            aria-label={t('layers.edgeVisibilityAria')}
            value={view.edgeVisibilityMode}
            onChange={(e) =>
              workspaceStore.setEdgeVisibilityMode(e.target.value as EdgeVisibilityMode)
            }
          >
            {EDGE_MODE_LABELS.map((item) => (
              <option key={item.value} value={item.value}>
                {t(item.labelKey)}
              </option>
            ))}
          </select>

          {view.edgeVisibilityMode === 'selected_types' && (
            <div className="layer-edge-types">
              {rtypes.map((rt) => (
                <label key={rt.key} className="layer-type-chip">
                  <input
                    type="checkbox"
                    checked={view.selectedEdgeTypes.includes(rt.key)}
                    onChange={() => workspaceStore.toggleSelectedEdgeType(rt.key)}
                  />
                  <span>{rt.key}</span>
                </label>
              ))}
            </div>
          )}

          <label className="layer-checkbox-row" style={{ marginTop: 6 }}>
            <input
              type="checkbox"
              checked={view.showHiddenDepStubs}
              onChange={(e) => workspaceStore.setShowHiddenDepStubs(e.target.checked)}
            />
            <span>{t('layers.hiddenDepStubs')}</span>
          </label>

          {selectedNode && (
            <div className="layer-neighbor-bar">
              <span>{t('layers.neighborhood')} <strong>{selectedNode.name}</strong></span>
              <div className="layer-neighbor-btns">
                {([1, 2] as const).map((h) => {
                  const active =
                    view.neighborhoodHighlight?.rootId === selectedNode.id &&
                    view.neighborhoodHighlight?.hops === h;
                  return (
                    <button
                      key={h}
                      type="button"
                      className={`btn-xs${active ? ' btn-active' : ''}`}
                      onClick={() =>
                        active
                          ? workspaceStore.clearNeighborhoodHighlight()
                          : workspaceStore.setNeighborhoodHighlight(selectedNode.id, h)
                      }
                    >
                      {h}-hop
                    </button>
                  );
                })}
                {view.neighborhoodHighlight && (
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() => workspaceStore.clearNeighborhoodHighlight()}
                  >
                    {t('layers.clear')}
                  </button>
                )}
              </div>
            </div>
          )}
          <label className="layer-field-label">
            <span>{t('docks.layerOrder')}</span>
            <select value={byName ? 'name' : 'default'} onChange={(event) => setByName(event.target.value === 'name')}>
              <option value="default">{t('docks.sortDefault')}</option>
              <option value="name">{t('docks.sortName')}</option>
            </select>
          </label>
          <button type="button" className="btn-xs" onClick={() => workspaceStore.resetLayerView()}>{t('layers.resetTooltip')}</button>
        </details>

        {/* Advanced Mode Controls (Progressive Disclosure) */}
        {view.uiMode === 'advanced' && (
          <div className="layer-section" data-testid="layer-advanced-section">
            <div className="layer-section-head">
              <span>{t('layers.advancedSettings')}</span>
            </div>

            <label className="layer-field-label">
              <span>{t('layers.multiLayerPolicy')}</span>
              <select
                className="layer-select-full"
                value={view.multiLayerPolicy}
                onChange={(e) =>
                  workspaceStore.setMultiLayerPolicy(e.target.value as 'union' | 'intersection')
                }
              >
                <option value="union">{t('layers.policyUnion')}</option>
                <option value="intersection">{t('layers.policyIntersection')}</option>
              </select>
            </label>

            <div className="layer-detail-control">
              <span>{t('layers.ghostOpacity')} ({Math.round(view.globalGhostOpacity * 100)}%)</span>
              <input
                type="range"
                min={0.08}
                max={0.85}
                step={0.02}
                value={view.globalGhostOpacity}
                onChange={(e) => workspaceStore.setGlobalGhostOpacity(Number(e.target.value))}
              />
            </div>

            <div className="layer-detail-control">
              <span>{t('layers.componentsOpacity')} ({Math.round(view.elementOpacity.components * 100)}%)</span>
              <input
                type="range"
                min={0.2}
                max={1}
                step={0.05}
                value={view.elementOpacity.components}
                onChange={(e) =>
                  workspaceStore.setElementOpacity({ components: Number(e.target.value) })
                }
              />
            </div>

            <div className="layer-detail-control">
              <span>{t('layers.edgesOpacity')} ({Math.round(view.elementOpacity.edges * 100)}%)</span>
              <input
                type="range"
                min={0.1}
                max={1}
                step={0.05}
                value={view.elementOpacity.edges}
                onChange={(e) =>
                  workspaceStore.setElementOpacity({ edges: Number(e.target.value) })
                }
              />
            </div>

            <div className="layer-detail-control">
              <span>{t('layers.labelsOpacity')} ({Math.round(view.elementOpacity.labels * 100)}%)</span>
              <input
                type="range"
                min={0}
                max={1}
                step={0.05}
                value={view.elementOpacity.labels}
                onChange={(e) =>
                  workspaceStore.setElementOpacity({ labels: Number(e.target.value) })
                }
              />
            </div>

            <label className="layer-checkbox-row">
              <input
                type="checkbox"
                checked={view.dimUnselected}
                onChange={(e) => workspaceStore.setDimUnselected(e.target.checked)}
              />
              <span>{t('layers.dimUnselected')}</span>
            </label>

            <div className="layer-filter-block">
              <span className="layer-mini-title">{t('layers.masterFilters')}</span>
              <input
                type="text"
                className="layer-search-input"
                placeholder={t('layers.masterFilterPlaceholder')}
                value={view.masterFilter.searchQuery}
                onChange={(e) => workspaceStore.setMasterFilter({ searchQuery: e.target.value })}
              />
              <label className="layer-checkbox-row">
                <input
                  type="checkbox"
                  checked={view.masterFilter.onlyWarnings}
                  onChange={(e) =>
                    workspaceStore.setMasterFilter({ onlyWarnings: e.target.checked })
                  }
                />
                <span>{t('layers.onlyWarnings')}</span>
              </label>
              <label className="layer-checkbox-row">
                <input
                  type="checkbox"
                  checked={view.masterFilter.onlyWithCves}
                  onChange={(e) =>
                    workspaceStore.setMasterFilter({ onlyWithCves: e.target.checked })
                  }
                />
                <span>{t('layers.onlyCves')}</span>
              </label>
            </div>

            <div className="layer-lock-rbac-note">
              {t('layers.lockRbacNote')}
            </div>
          </div>
        )}

        {/* Explain Visibility Inspector (VIEW-LAYER-15) */}
        {selectedNode && selectedNodeVisibility && (
          <div className="layer-section">
            <button
              type="button"
              className="btn-xs"
              style={{ width: '100%', justifyContent: 'space-between' }}
              onClick={() => setShowExplain((v) => !v)}
              data-testid="explain-visibility-toggle"
            >
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                <HelpCircle size={12} /> {t('layers.explainVisibility')} {selectedNode.name}
              </span>
              {showExplain ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
            </button>
            {showExplain && (
              <div className="layer-explain-box" data-testid="explain-visibility-box">
                <div>
                  {t('layers.stateLabel')} <strong>{selectedNodeVisibility.effective_visibility.toUpperCase()}</strong>{' '}
                  (opacity {Math.round(selectedNodeVisibility.node_opacity * 100)}%)
                </div>
                <div className="layer-explain-reason">{selectedNodeVisibility.reason_text}</div>
                <div className="layer-explain-rule">
                  {t('layers.ruleLabel')} <code>{selectedNodeVisibility.winning_rule}</code>
                </div>
                <div className="layer-explain-members">
                  <strong>{t('layers.memberLayers')}</strong>
                  <ul>
                    {selectedNodeVisibility.member_layers.map((m) => (
                      <li key={m.layer_key}>
                        {m.layer_name_pl} ({m.role}: <code>{m.configured_mode}</code>
                        {m.strict_exclude ? ', strict' : ''}
                        {m.lock_layout ? ', lock-layout' : ''}
                        {m.lock_edit ? ', lock-edit' : ''})
                      </li>
                    ))}
                  </ul>
                </div>
                <button
                  type="button"
                  className="btn-xs"
                  onClick={() => workspaceStore.toggleOverrideHideComponent(selectedNode.id)}
                >
                  <EyeOff size={11} /> {t('layers.hideComponentManually')}
                </button>
              </div>
            )}
          </div>
        )}
        {editor && onSaveCustomLayer && (
          <form className="compact-layer-form" onSubmit={async (event) => {
            event.preventDefault();
            if (!editor.fields.name.trim() || formBusy) return;
            setFormBusy(true);
            setFormError('');
            try {
              if (await onSaveCustomLayer(editor.fields, editor.layer)) {
                setEditor(null);
              }
            } catch (error) {
              setFormError(error instanceof Error ? error.message : String(error));
            } finally {
              setFormBusy(false);
            }
          }}>
            <label className="layer-field-label">{t('docks.layerName')}
              <input autoFocus required maxLength={120} value={editor.fields.name} onChange={(event) => updateLayerEditor({ name: event.target.value })} />
            </label>
            <label className="layer-field-label">{t('docks.layerDescription')}
              <textarea rows={2} value={editor.fields.description} onChange={(event) => updateLayerEditor({ description: event.target.value })} />
            </label>
            {!editor.layer && (
              <label className="layer-checkbox-inline">
                <input type="checkbox" checked={editor.fields.kind === 'group'} onChange={(event) => updateLayerEditor({ kind: event.target.checked ? 'group' : 'static' })} />
                {t('docks.layerIsGroup')}
              </label>
            )}
            {customLayers.some((layer) => layer.layer_kind === 'group' && layer.id !== editor.layer?.id) && (
              <label className="layer-field-label">{t('docks.layerGroup')}
                <select value={editor.fields.parentGroupId ?? ''} onChange={(event) => updateLayerEditor({ parentGroupId: event.target.value || null })}>
                  <option value="">{t('docks.noLayerGroup')}</option>
                  {customLayers.filter((layer) => layer.layer_kind === 'group' && layer.id !== editor.layer?.id).map((layer) => <option key={layer.id} value={layer.id}>{layer.name}</option>)}
                </select>
              </label>
            )}
            <div className="layer-actions">
              <button type="submit" className="btn-xs btn-primary" disabled={formBusy || !editor.fields.name.trim()}>{t('header.save')}</button>
              <button type="button" className="btn-xs" disabled={formBusy} onClick={() => setEditor(null)}>{t('common.close')}</button>
            </div>
          </form>
        )}
        {formError && <p className="compact-layer-form-error text-crit" role="alert">{formError}</p>}
      </div>
      <div className="compact-layer-footer">
        {activeTarget && activeLayer?.custom?.layer_kind !== 'group' && typeof activeOpacity === 'number' && (
          <label className="layer-detail-control">
            <span>
              {t('layers.opacity')}: <strong>{activeLayer.name}</strong> ({Math.round(activeOpacity * 100)}%)
            </span>
            <input type="range" min={0.1} max={1} step={0.01} disabled={getWorkspaceLayerSetting(view.layerLocks, activeTarget, undefined)?.config} value={activeOpacity}
              onChange={(event) => workspaceStore.setLayerOpacity(activeTarget, Number(event.target.value))} />
          </label>
        )}
        {canCreateCustomLayer && onSaveCustomLayer && !editor && (
          <button type="button" className="btn-xs" onClick={() => startLayerEditor()}><Plus size={13} /> {t('docks.addLayer')}</button>
        )}
      </div>
    </aside>
  );
}
