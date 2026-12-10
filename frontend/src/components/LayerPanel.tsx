/**
 * Simplified Infrastructure Layers Panel:
 * - 11 built-in layers with direct Visible / Ghost / Hidden / Solo toggles
 * - 3 connection visibility modes (All / Selected types / None)
 * - Strictly presentation-only: never modifies domain model or simulation results
 */
import { useState, type CSSProperties } from 'react';
import {
  Eye,
  EyeOff,
  Focus,
  Ghost,
  Layers,
  Link2,
  X,
} from 'lucide-react';
import type {
  EdgeVisibilityMode,
  LayerVisMode,
  RelationshipTypeDef,
} from '../types/infratwin';
import { getWorkspaceLayerSetting, useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { BUILTIN_LAYERS_FALLBACK } from '../utils/builtinLayers';
import { type I18nKey, useI18n } from '../i18n';
import { LayerIcon } from './LayerIcon';
import { normalizeSimpleEdgeMode } from '../utils/viewConfig';

export interface LayerPanelProps {
  layerCounts: Map<string, number>;
  rtypes: RelationshipTypeDef[];
  onClose: () => void;
}

const EDGE_MODE_LABELS: { value: 'all' | 'selected_types' | 'none'; labelKey: I18nKey }[] = [
  { value: 'all', labelKey: 'layers.edgeAll' },
  { value: 'selected_types', labelKey: 'layers.edgeSelectedTypes' },
  { value: 'none', labelKey: 'layers.edgeNone' },
];

export function LayerPanel({
  layerCounts,
  rtypes,
  onClose,
}: LayerPanelProps) {
  const { locale, t } = useI18n();
  const view = useWorkspaceStore((s) => s.view);
  const [query, setQuery] = useState('');

  const builtins = view.builtinLayersRegistry?.layers ?? BUILTIN_LAYERS_FALLBACK;
  const filter = query.trim().toLocaleLowerCase(locale);
  const displayedLayers = builtins
    .map((layer) => ({
      ...layer,
      displayName: locale === 'pl' ? layer.name_pl : layer.name,
      count: layerCounts.get(layer.key) ?? 0,
    }))
    .filter((layer) => {
      const hasData = view.showEmptyLayers || layer.count > 0;
      if (!hasData) return false;
      if (!filter) return true;
      return layer.displayName.toLocaleLowerCase(locale).includes(filter);
    });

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
              {displayedLayers.map((layer) => {
                const mode = getWorkspaceLayerSetting<LayerVisMode>(view.layerVisibility, layer.key, 'visible');
                const isSolo = soloKeys.has(layer.key);

                return (
                  <li
                    key={layer.key}
                    className={`layer-row mode-${mode}${isSolo ? ' is-solo' : ''}${
                      layer.count === 0 ? ' is-empty' : ''
                    }`}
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

                      <span className="compact-layer-name" title={layer.description || layer.displayName}>
                        {layer.displayName}
                      </span>
                      <span className="layer-count-pill">{layer.count}</span>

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
