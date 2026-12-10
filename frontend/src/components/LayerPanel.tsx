/**
 * Simplified Infrastructure Layers Panel:
 * - 11 built-in layers with direct Visible / Ghost / Hidden / Solo toggles
 * - 3 connection visibility modes (All / Selected types / None)
 * - Strictly presentation-only: never modifies domain model or simulation results
 */
import { useMemo, useState, type CSSProperties } from 'react';
import {
  ArrowDown,
  ArrowUp,
  Compass,
  Eye,
  EyeOff,
  Focus,
  Ghost,
  Layers,
  Link2,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import type {
  EdgeVisibilityMode,
  LayerVisMode,
  RelationshipTypeDef,
} from '../types/infratwin';
import type { CustomLayerMeta3D } from '../features/layer3d/types3d';
import { getWorkspaceLayerSetting, useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { BUILTIN_LAYERS_FALLBACK, DEFAULT_LAYER_COLOR, NEUTRAL_CATEGORY_COLOR } from '../utils/builtinLayers';
import { type I18nKey, useI18n } from '../i18n';
import { LayerIcon } from './LayerIcon';
import { normalizeSimpleEdgeMode } from '../utils/viewConfig';

export interface LayerPanelProps {
  layerCounts: Map<string, number>;
  rtypes: RelationshipTypeDef[];
  onClose: () => void;
  is3DMode?: boolean;
  customLayers?: CustomLayerMeta3D[];
  onFitLayer3D?: (layerKey: string) => void;
}

const EDGE_MODE_LABELS: { value: 'all' | 'selected_types' | 'none'; labelKey: I18nKey }[] = [
  { value: 'all', labelKey: 'layers.edgeAll' },
  { value: 'selected_types', labelKey: 'layers.edgeSelectedTypes' },
  { value: 'none', labelKey: 'layers.edgeNone' },
];

function normalizeColorInputHex(color: string | null | undefined, fallback = NEUTRAL_CATEGORY_COLOR): string {
  if (!color || typeof color !== 'string') return fallback;
  const s = color.trim();
  if (/^#[0-9a-fA-F]{6}$/.test(s)) return s.toLowerCase();
  if (/^#[0-9a-fA-F]{3}$/.test(s)) {
    return `#${s[1]}${s[1]}${s[2]}${s[2]}${s[3]}${s[3]}`.toLowerCase();
  }
  const m = s.match(/^rgba?\(\s*([0-9.]+)\s*[,\s]\s*([0-9.]+)\s*[,\s]\s*([0-9.]+)/i);
  if (m) {
    const toByte = (n: number) =>
      Math.max(0, Math.min(255, Math.round(n))).toString(16).padStart(2, '0');
    const r = Number(m[1]);
    const g = Number(m[2]);
    const b = Number(m[3]);
    if (Number.isFinite(r) && Number.isFinite(g) && Number.isFinite(b)) {
      return `#${toByte(r)}${toByte(g)}${toByte(b)}`;
    }
  }
  return fallback;
}

export function LayerPanel({
  layerCounts,
  rtypes,
  onClose,
  is3DMode = false,
  customLayers = [],
  onFitLayer3D,
}: LayerPanelProps) {
  const { locale, t } = useI18n();
  const view = useWorkspaceStore((s) => s.view);
  const [query, setQuery] = useState('');
  const [expanded3DKey, setExpanded3DKey] = useState<string | null>(null);

  const builtins = view.builtinLayersRegistry?.layers ?? BUILTIN_LAYERS_FALLBACK;
  const filter = query.trim().toLocaleLowerCase(locale);

  const allCombinedLayers = useMemo(() => {
    const base = builtins.map((layer) => ({
      key: layer.key,
      displayName: locale === 'pl' ? layer.name_pl : layer.name,
      description: layer.description,
      icon: layer.icon,
      defaultColor: layer.color,
      color: is3DMode
        ? (view.layer3d.layerColorOverrides[layer.key] ?? layer.color)
        : layer.color,
      count: layerCounts.get(layer.key) ?? 0,
      order: layer.order,
      isCustom: false,
    }));

    if (is3DMode) {
      const seenCustom = new Set<string>();
      for (const cl of customLayers) {
        if (!cl.id || seenCustom.has(cl.id)) continue;
        seenCustom.add(cl.id);
        base.push({
          key: cl.id,
          displayName: cl.name || cl.key,
          description: cl.description ?? '',
          icon: 'layers',
          defaultColor: cl.color ?? DEFAULT_LAYER_COLOR,
          color: view.layer3d.layerColorOverrides[cl.id] ?? cl.color ?? DEFAULT_LAYER_COLOR,
          count: layerCounts.get(cl.id) ?? 0,
          order: cl.order ?? 210,
          isCustom: true,
        });
      }
      for (const memberships of Object.values(view.customMembershipsByUid)) {
        for (const m of memberships) {
          if (m.mode !== 'include') continue;
          const lid = m.layer_id || m.layer_key;
          if (!lid || seenCustom.has(lid)) continue;
          seenCustom.add(lid);
          base.push({
            key: lid,
            displayName: m.layer_name || m.layer_key,
            description: '',
            icon: 'layers',
            defaultColor: DEFAULT_LAYER_COLOR,
            color: view.layer3d.layerColorOverrides[lid] ?? DEFAULT_LAYER_COLOR,
            count: layerCounts.get(lid) ?? 0,
            order: 220,
            isCustom: true,
          });
        }
      }

      if (view.layer3d.layerOrder.length > 0) {
        const orderIndex = new Map<string, number>();
        view.layer3d.layerOrder.forEach((k, idx) => orderIndex.set(k, idx));
        base.sort((a, b) => {
          const ia = orderIndex.get(a.key);
          const ib = orderIndex.get(b.key);
          if (ia !== undefined && ib !== undefined) return ia - ib;
          if (ia !== undefined) return -1;
          if (ib !== undefined) return 1;
          return a.order - b.order;
        });
      }
    }

    return base;
  }, [
    builtins,
    locale,
    is3DMode,
    view.layer3d.layerColorOverrides,
    view.layer3d.layerOrder,
    view.customMembershipsByUid,
    customLayers,
    layerCounts,
  ]);

  const orderedKeysFor3D = useMemo(
    () => allCombinedLayers.map((l) => l.key),
    [allCombinedLayers]
  );

  const filteredLayers = allCombinedLayers.filter((layer) => {
    const hasData = view.showEmptyLayers || layer.count > 0;
    if (!hasData) return false;
    if (!filter) return true;
    return layer.displayName.toLocaleLowerCase(locale).includes(filter);
  });

  // In 3D mode, display layers top-of-stack first (index N-1 at top, index 0 at bottom)
  // so Up/Down buttons match BOTH visual list movement AND 3D vertical elevation!
  const displayedLayers = is3DMode ? [...filteredLayers].reverse() : filteredLayers;
  const visible3DKeysSet = useMemo(
    () => new Set(displayedLayers.map((l) => l.key)),
    [displayedLayers]
  );

  const hasSolo = view.soloLayerKeys.length > 0;
  const soloKeys = new Set(view.soloLayerKeys);
  const simpleEdgeMode = normalizeSimpleEdgeMode(view.edgeVisibilityMode);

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
            className="icon-btn"
            onClick={onClose}
            title={t('layers.closeTooltip')}
            aria-label={t('layers.closeTooltip')}
          >
            <X size={13} />
          </button>
        </div>
      </div>

      <div className="compact-layer-search">
        <input
          type="search"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          aria-label={t('docks.layerSearch')}
          placeholder={t('docks.layerSearch')}
        />
        <label className="layer-checkbox-inline">
          <input
            type="checkbox"
            checked={view.showEmptyLayers}
            onChange={(event) => workspaceStore.setShowEmptyLayers(event.target.checked)}
          />
          <span>{t('layers.showEmpty')}</span>
        </label>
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
        </div>
      )}

      <div className="layer-panel-scroll">
        <div className="layer-section">
          {displayedLayers.length === 0 ? (
            <div className="layer-empty-hint">
              {t('layers.emptyHint')}
            </div>
          ) : (
            <ul className="layer-list">
              {displayedLayers.map((layer, displayIdx) => {
                const mode = getWorkspaceLayerSetting<LayerVisMode>(view.layerVisibility, layer.key, 'visible');
                const isSolo = soloKeys.has(layer.key);
                const isSelected3D = is3DMode && view.layer3d.selectedLayerKey === layer.key;
                const isExpanded3D = is3DMode && expanded3DKey === layer.key;
                const isConfigLocked = Boolean(view.layerLocks[layer.key]?.config);
                const layerOpacityPct = Math.round(
                  (view.layer3d.layerOpacityOverrides[layer.key] ?? view.layerOpacity[layer.key] ?? 1) * 100
                );
                const spacingScale = view.layer3d.layerSpacingOverrides[layer.key] ?? 1;
                const showGrid = view.layer3d.layerShowGrid[layer.key] ?? true;
                const showBorder = view.layer3d.layerShowBorder[layer.key] ?? true;
                const isTopmost3D = displayIdx === 0;
                const isBottommost3D = displayIdx === displayedLayers.length - 1;
                const colorHex6 = normalizeColorInputHex(layer.color, DEFAULT_LAYER_COLOR);

                return (
                  <li
                    key={layer.key}
                    className={`layer-row mode-${mode}${isSolo ? ' is-solo' : ''}${
                      isSelected3D ? ' is-selected' : ''
                    }${layer.count === 0 ? ' is-empty' : ''}`}
                    data-testid={`layer-row-${layer.key}`}
                  >
                    <div className="layer-row-main">
                      <button
                        type="button"
                        className={`layer-act-btn${mode === 'visible' ? ' is-on' : ''}${
                          mode === 'ghost' ? ' is-ghost' : ''
                        }${mode === 'hidden' ? ' is-hidden' : ''}`}
                        onClick={() =>
                          workspaceStore.setLayerVisibility(
                            layer.key,
                            mode === 'hidden' ? 'visible' : 'hidden'
                          )
                        }
                        title={
                          mode === 'hidden'
                            ? t('layers.showLayerTooltip')
                            : mode === 'ghost'
                              ? t('layers.ghostHideTooltip')
                              : t('layers.hideLayerTooltip')
                        }
                        aria-label={`${t('layers.visibilityAriaPrefix')} ${layer.key}`}
                        aria-pressed={mode !== 'hidden'}
                      >
                        {mode === 'hidden' ? <EyeOff size={12} /> : mode === 'ghost' ? <Ghost size={12} /> : <Eye size={12} />}
                      </button>

                      <span
                        className="compact-layer-color"
                        style={{ '--layer-accent': layer.color } as CSSProperties}
                        aria-hidden="true"
                      />
                      <span
                        className="layer-dot has-layer-accent"
                        style={{ '--layer-accent': layer.color } as CSSProperties}
                        data-testid={`layer-icon-${layer.key}`}
                        data-layer-icon={layer.icon}
                      >
                        <LayerIcon name={layer.icon} size={14} />
                      </span>

                      {is3DMode ? (
                        <button
                          type="button"
                          className="compact-layer-name compact-layer-name-btn"
                          title={layer.description || layer.displayName}
                          aria-pressed={isSelected3D}
                          onClick={() =>
                            workspaceStore.setSelectedLayer3DKey(isSelected3D ? null : layer.key)
                          }
                        >
                          {layer.displayName}
                        </button>
                      ) : (
                        <span
                          className="compact-layer-name"
                          title={layer.description || layer.displayName}
                        >
                          {layer.displayName}
                        </span>
                      )}
                      <span className="layer-count-pill">{layer.count}</span>

                      {is3DMode && (
                        <button
                          type="button"
                          className={`layer-act-btn${isExpanded3D ? ' is-on' : ''}`}
                          data-testid={`layer3d-opts-${layer.key}`}
                          aria-label={`${t('docks.layerOptions')} ${layer.displayName}`}
                          aria-expanded={isExpanded3D}
                          title={t('docks.layerOptions')}
                          onClick={() => {
                            setExpanded3DKey(isExpanded3D ? null : layer.key);
                          }}
                        >
                          <SlidersHorizontal size={11} />
                        </button>
                      )}

                      <button
                        type="button"
                        className={`layer-act-btn${mode === 'ghost' ? ' is-ghost' : ''}`}
                        onClick={() =>
                          workspaceStore.setLayerVisibility(
                            layer.key,
                            mode === 'ghost' ? 'visible' : 'ghost'
                          )
                        }
                        title={t('layers.ghostTooltip')}
                        aria-label={`Ghost ${layer.key}`}
                        aria-pressed={mode === 'ghost'}
                      >
                        <Ghost size={12} />
                      </button>

                      <button
                        type="button"
                        className={`layer-act-btn${isSolo ? ' is-solo' : ''}`}
                        onClick={() => workspaceStore.toggleSoloLayer(layer.key)}
                        title={t('layers.soloTooltip')}
                        aria-label={`Solo ${layer.key}`}
                        aria-pressed={isSolo}
                      >
                        <Focus size={12} />
                      </button>
                    </div>

                    {is3DMode && (
                      <div className="layer-3d-subbar">
                        <div className="layer-3d-row-actions">
                          <button
                            type="button"
                            className="layer-act-btn"
                            data-testid={`layer3d-move-up-${layer.key}`}
                            aria-label={`${t('layer3d.moveUp')} ${layer.displayName}`}
                            title={t('layer3d.moveUp')}
                            disabled={isTopmost3D}
                            onClick={() =>
                              workspaceStore.moveLayer3DOrder(
                                layer.key,
                                'up',
                                orderedKeysFor3D,
                                visible3DKeysSet
                              )
                            }
                          >
                            <ArrowUp size={11} />
                          </button>
                          <button
                            type="button"
                            className="layer-act-btn"
                            data-testid={`layer3d-move-down-${layer.key}`}
                            aria-label={`${t('layer3d.moveDown')} ${layer.displayName}`}
                            title={t('layer3d.moveDown')}
                            disabled={isBottommost3D}
                            onClick={() =>
                              workspaceStore.moveLayer3DOrder(
                                layer.key,
                                'down',
                                orderedKeysFor3D,
                                visible3DKeysSet
                              )
                            }
                          >
                            <ArrowDown size={11} />
                          </button>
                        </div>
                        <span className="layer-3d-subbar-meta">
                          {layerOpacityPct}% · {spacingScale.toFixed(1)}×
                        </span>
                      </div>
                    )}

                    {isExpanded3D && (
                      <div className="layer-3d-details" data-testid={`layer3d-details-${layer.key}`}>
                        <div className="layer-3d-details-row">
                          <span>{t('layer3d.layerOpacity')}</span>
                          <strong>{layerOpacityPct}%</strong>
                        </div>
                        <input
                          type="range"
                          min={5}
                          max={100}
                          step={5}
                          disabled={isConfigLocked}
                          aria-label={`${t('layer3d.layerOpacity')} ${layer.displayName}`}
                          data-testid={`layer3d-opacity-${layer.key}`}
                          value={layerOpacityPct}
                          onChange={(e) =>
                            workspaceStore.setLayer3DOpacity(layer.key, Number(e.target.value) / 100)
                          }
                        />

                        <div className="layer-3d-details-row">
                          <span>{t('layer3d.layerSpacing')}</span>
                          <div className="layer-3d-inline-val">
                            <strong>{spacingScale.toFixed(2)}×</strong>
                            {Math.abs(spacingScale - 1) > 0.01 && (
                              <button
                                type="button"
                                className="btn-xs"
                                data-testid={`layer3d-spacing-reset-${layer.key}`}
                                onClick={() => workspaceStore.setLayer3DSpacing(layer.key, 1.0)}
                              >
                                {t('layer3d.spacingReset')}
                              </button>
                            )}
                          </div>
                        </div>
                        <input
                          type="range"
                          min={0.25}
                          max={3.0}
                          step={0.05}
                          disabled={view.layer3d.viewMode === 'flattened'}
                          title={
                            view.layer3d.viewMode === 'flattened'
                              ? t('layer3d.spacingFlattenedHint')
                              : t('layer3d.layerSpacing')
                          }
                          aria-label={`${t('layer3d.layerSpacing')} ${layer.displayName}`}
                          data-testid={`layer3d-spacing-${layer.key}`}
                          value={spacingScale}
                          onChange={(e) => workspaceStore.setLayer3DSpacing(layer.key, Number(e.target.value))}
                        />

                        <div className="layer-3d-details-row">
                          <span>{t('layer3d.layerColor')}</span>
                          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                            <input
                              type="color"
                              className="layer-3d-color-input"
                              aria-label={`${t('layer3d.layerColor')} ${layer.displayName}`}
                              data-testid={`layer3d-color-${layer.key}`}
                              value={colorHex6}
                              onChange={(e) => workspaceStore.setLayer3DColorOverride(layer.key, e.target.value)}
                            />
                            {view.layer3d.layerColorOverrides[layer.key] && (
                              <button
                                type="button"
                                className="btn-xs"
                                onClick={() => workspaceStore.setLayer3DColorOverride(layer.key, null)}
                              >
                                {t('layer3d.layerColorReset')}
                              </button>
                            )}
                          </div>
                        </div>

                        <div className="layer-3d-details-row">
                          <label className="layer-checkbox-inline">
                            <input
                              type="checkbox"
                              data-testid={`layer3d-grid-${layer.key}`}
                              checked={showGrid}
                              onChange={(e) => workspaceStore.setLayer3DShowGrid(layer.key, e.target.checked)}
                            />
                            <span>{t('layer3d.layerGrid')}</span>
                          </label>
                          <label className="layer-checkbox-inline">
                            <input
                              type="checkbox"
                              data-testid={`layer3d-border-${layer.key}`}
                              checked={showBorder}
                              onChange={(e) => workspaceStore.setLayer3DShowBorder(layer.key, e.target.checked)}
                            />
                            <span>{t('layer3d.layerBorder')}</span>
                          </label>
                        </div>

                        <div className="layer-3d-details-row">
                          <button
                            type="button"
                            className="btn-xs"
                            data-testid={`layer3d-isolate-btn-${layer.key}`}
                            onClick={() => {
                              if (mode === 'hidden') {
                                workspaceStore.setLayerVisibility(layer.key, 'visible');
                              }
                              workspaceStore.setIsolatedLayerKey(layer.key);
                              workspaceStore.setLayer3DViewMode('isolated');
                            }}
                          >
                            <Focus size={11} /> {t('layer3d.isolateLayer')}
                          </button>
                          {onFitLayer3D && (
                            <button
                              type="button"
                              className="btn-xs"
                              data-testid={`layer3d-fit-btn-${layer.key}`}
                              onClick={() => {
                                if (mode === 'hidden') {
                                  workspaceStore.setLayerVisibility(layer.key, 'visible');
                                }
                                onFitLayer3D(layer.key);
                              }}
                            >
                              <Compass size={11} /> {t('layer3d.fitLayer')}
                            </button>
                          )}
                        </div>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <details className="layer-section compact-layer-settings" open>
          <summary className="layer-section-head">
            <span>
              <Link2 size={12} /> {t('layers.connectionsHeading')}
            </span>
          </summary>
          <select
            className="layer-select-full"
            aria-label={t('layers.edgeVisibilityAria')}
            value={simpleEdgeMode}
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

          {simpleEdgeMode === 'selected_types' && (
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
        </details>
      </div>
    </aside>
  );
}
