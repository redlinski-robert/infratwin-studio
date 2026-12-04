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
  RotateCcw,
  SlidersHorizontal,
  Unlock,
  X,
} from 'lucide-react';
import type {
  BuiltinLayerDef,
  ComponentNode,
  EdgeVisibilityMode,
  RelationshipTypeDef,
  ResolvedComponentVisibility,
  SoloOthersMode,
} from '../types/infratwin';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { BUILTIN_LAYERS_FALLBACK } from '../utils/builtinLayers';
import { type I18nKey, useI18n } from '../i18n';
import { LayerIcon } from './LayerIcon';

export interface LayerPanelProps {
  projectId?: string;
  layerCounts: Map<string, number>;
  rtypes: RelationshipTypeDef[];
  selectedNode?: ComponentNode | null;
  selectedNodeVisibility?: ResolvedComponentVisibility | null;
  onCloneBuiltinLayer?: (layer: BuiltinLayerDef) => Promise<void> | void;
  onClose: () => void;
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
  onClose,
}: LayerPanelProps) {
  const { locale, t } = useI18n();
  const view = useWorkspaceStore((s) => s.view);
  const [expandedLayerKey, setExpandedLayerKey] = useState<string | null>(null);
  const [showExplain, setShowExplain] = useState(false);
  const [cloningKey, setCloningKey] = useState<string | null>(null);

  const layers = view.builtinLayersRegistry?.layers ?? BUILTIN_LAYERS_FALLBACK;
  const nonEmptyCount = layers.filter((l) => (layerCounts.get(l.key) ?? 0) > 0).length;
  const emptyCount = layers.length - nonEmptyCount;
  const displayedLayers = view.showEmptyLayers
    ? layers
    : layers.filter((l) => (layerCounts.get(l.key) ?? 0) > 0);

  const hasSolo = view.soloLayerKeys.length > 0;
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
      className="layer-panel"
      aria-label={t('layers.title')}
      data-testid="layer-panel"
    >
      <div className="layer-panel-header">
        <div className="layer-panel-title">
          <Layers size={14} />
          <strong>{t('layers.title')}</strong>
          <span className="layer-panel-badge">{layers.length} {t('layers.builtinCount')}</span>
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
            onClick={() => workspaceStore.resetLayerView()}
            title={t('layers.resetTooltip')}
          >
            <RotateCcw size={12} />
          </button>
          <button type="button" className="icon-btn" onClick={onClose} title={t('layers.closeTooltip')}>
            <X size={13} />
          </button>
        </div>
      </div>

      <div className="layer-panel-subnote">
        {t('layers.subnote')}
      </div>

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
          <div className="layer-section-head">
            <span>{t('layers.builtinHeading')} ({nonEmptyCount} {t('layers.activeSuffix')})</span>
            {emptyCount > 0 && (
              <label className="layer-checkbox-inline">
                <input
                  type="checkbox"
                  checked={view.showEmptyLayers}
                  onChange={(e) => workspaceStore.setShowEmptyLayers(e.target.checked)}
                />
                <span>{t('layers.showEmpty')} ({emptyCount})</span>
              </label>
            )}
          </div>

          {displayedLayers.length === 0 ? (
            <div className="layer-empty-hint">
              {t('layers.emptyHint')}
            </div>
          ) : (
            <>
              <div className="layer-legend-bar" data-testid="layer-actions-legend">
                <span className="layer-legend-item">
                  <Eye size={11} aria-hidden="true" /> {t('layers.legendVisible')}
                </span>
                <span className="layer-legend-item">
                  <Ghost size={11} aria-hidden="true" /> {t('layers.legendGhost')}
                </span>
                <span className="layer-legend-item">
                  <Focus size={11} aria-hidden="true" /> {t('layers.legendSolo')}
                </span>
                {view.uiMode === 'advanced' && (
                  <span className="layer-legend-item">
                    <Lock size={11} aria-hidden="true" /> {t('layers.legendLock')}
                  </span>
                )}
              </div>
              <ul className="layer-list">
                {displayedLayers.map((layer) => {
                  const count = layerCounts.get(layer.key) ?? 0;
                  const mode = view.layerVisibility[layer.key] ?? 'visible';
                  const isSolo = view.soloLayerKeys.includes(layer.key);
                  const lock = view.layerLocks[layer.key] ?? {
                    layout: false,
                    config: false,
                    edit: false,
                  };
                  const anyLock = lock.layout || lock.config || lock.edit;
                  const isExpanded = expandedLayerKey === layer.key;
                  const customOpacity = view.layerOpacity[layer.key];
                  const isStrict = Boolean(view.strictExcludeLayers[layer.key]);
                  const displayName = locale === 'pl' ? layer.name_pl : layer.name;

                  return (
                    <li
                      key={layer.key}
                      className={`layer-row mode-${mode}${isSolo ? ' is-solo' : ''}${
                        count === 0 ? ' is-empty' : ''
                      }`}
                      data-testid={`layer-row-${layer.key}`}
                    >
                      <div className="layer-row-main">
                        <button
                          type="button"
                          className="layer-expand-btn"
                          onClick={() => setExpandedLayerKey(isExpanded ? null : layer.key)}
                          aria-label={`Szczegóły warstwy ${layer.name_pl}`}
                          title="Rozwiń opcje warstwy"
                        >
                          {isExpanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                        </button>

                        <span
                          className="layer-dot"
                          style={{ color: layer.color }}
                          data-testid={`layer-icon-${layer.key}`}
                          data-layer-icon={layer.icon}
                        >
                          <LayerIcon name={layer.icon} size={14} />
                        </span>

                        <div className="layer-meta" title={`${displayName} - ${layer.description}`}>
                          <span className="layer-name">{displayName}</span>
                          <span className="layer-count">{count}</span>
                        </div>

                        <div className="layer-actions">
                          <button
                            type="button"
                            className={`layer-act-btn${mode === 'visible' ? ' is-on' : ''}${
                              mode === 'hidden' ? ' is-hidden' : ''
                            }`}
                            disabled={lock.config}
                            onClick={() =>
                              workspaceStore.setLayerVisibility(
                                layer.key,
                                mode === 'hidden' ? 'visible' : 'hidden'
                              )
                            }
                            title={
                              lock.config
                                ? 'Konfiguracja warstwy zablokowana'
                                : mode === 'hidden'
                                ? 'Pokaż warstwę (Visible)'
                                : 'Ukryj warstwę (Hidden)'
                            }
                            aria-label={`Widoczność ${layer.key}`}
                          >
                            {mode === 'hidden' ? <EyeOff size={12} /> : <Eye size={12} />}
                          </button>

                          <button
                            type="button"
                            className={`layer-act-btn${mode === 'ghost' ? ' is-ghost' : ''}`}
                            disabled={lock.config}
                            onClick={() =>
                              workspaceStore.setLayerVisibility(
                                layer.key,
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
                            onClick={() => workspaceStore.toggleSoloLayer(layer.key)}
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
                                  layer.key,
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
                        </div>
                      </div>

                      {isExpanded && (
                        <div className="layer-row-details">
                          <p className="layer-desc">{layer.description}</p>
                          {view.uiMode === 'basic' ? (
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
                              <div className="layer-detail-control">
                                <span>{t('layers.opacity')} ({Math.round((customOpacity ?? 1) * 100)}%)</span>
                                <input
                                  type="range"
                                  min={0.1}
                                  max={1}
                                  step={0.05}
                                  disabled={lock.config}
                                  value={customOpacity ?? (mode === 'ghost' ? view.globalGhostOpacity : 1)}
                                  onChange={(e) =>
                                    workspaceStore.setLayerOpacity(layer.key, Number(e.target.value))
                                  }
                                />
                              </div>

                              <label className="layer-checkbox-row">
                                <input
                                  type="checkbox"
                                  disabled={lock.config}
                                  checked={isStrict}
                                  onChange={(e) =>
                                    workspaceStore.setLayerStrictExclude(layer.key, e.target.checked)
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
                                      workspaceStore.setLayerLock(layer.key, { layout: e.target.checked })
                                    }
                                  />
                                  <span>Lock Layout (pozycje w widoku)</span>
                                </label>
                                <label className="layer-checkbox-row">
                                  <input
                                    type="checkbox"
                                    checked={lock.config}
                                    onChange={(e) =>
                                      workspaceStore.setLayerLock(layer.key, { config: e.target.checked })
                                    }
                                  />
                                  <span>Lock Config (ustawienia warstwy)</span>
                                </label>
                                <label className="layer-checkbox-row">
                                  <input
                                    type="checkbox"
                                    checked={lock.edit}
                                    onChange={(e) =>
                                      workspaceStore.setLayerLock(layer.key, { edit: e.target.checked })
                                    }
                                  />
                                  <span>Lock Edit (ochrona przed edycją w widoku)</span>
                                </label>
                              </div>

                              {projectId && onCloneBuiltinLayer && (
                                <button
                                  type="button"
                                  className="btn-xs"
                                  disabled={cloningKey === layer.key}
                                  onClick={() => handleClone(layer)}
                                  title="Wbudowane warstwy są tylko do odczytu - skopiuj jako własny szablon"
                                >
                                  <Copy size={11} />{' '}
                                  {cloningKey === layer.key ? t('layers.cloning') : t('layers.cloneBtn')}
                                </button>
                              )}
                            </>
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
        <div className="layer-section">
          <div className="layer-section-head">
            <span>
              <Link2 size={12} /> {t('layers.connectionsHeading')}
            </span>
          </div>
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
        </div>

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
      </div>
    </aside>
  );
}
