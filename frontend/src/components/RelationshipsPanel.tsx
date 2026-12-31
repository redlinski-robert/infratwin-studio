/**
 * Unified Relationships & Dependencies Panel (2D + 3D single source of truth).
 *
 * Exposes:
 * - All 6 EdgeVisibilityMode options (All / Inter-layer / Intra-layer / Selected component / Selected types / None)
 * - Per-type visibility toggles with actual relationship counts in the current model
 * - Search filter, Show unused toggle, Show all / Hide all / Reset quick actions
 * - 2D hidden dependency stubs toggle
 *
 * Strictly presentation-only: never modifies InfraModel, revision, or simulation cache.
 */
import { useMemo, useState, type CSSProperties } from 'react';
import { Eye, EyeOff, Link2, RotateCcw, X } from 'lucide-react';
import type { EdgeVisibilityMode, RelationshipTypeDef } from '../types/infratwin';
import { type I18nKey, useI18n } from '../i18n';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import { EDGE_STYLES } from '../utils/format';

export interface RelationshipsPanelProps {
  rtypes: RelationshipTypeDef[];
  edgeCountsByType: Map<string, number>;
  visibleEdgeCount: number;
  totalEdgeCount: number;
  hasSelectedComponent?: boolean;
  is3DMode?: boolean;
  onClose: () => void;
}

const EDGE_MODE_OPTIONS: { value: EdgeVisibilityMode; labelKey: I18nKey }[] = [
  { value: 'all', labelKey: 'relationships.modeAll' },
  { value: 'cross_layer', labelKey: 'relationships.modeCrossLayer' },
  { value: 'internal', labelKey: 'relationships.modeInternal' },
  { value: 'selected_components', labelKey: 'relationships.modeSelectedComponents' },
  { value: 'selected_types', labelKey: 'relationships.modeSelectedTypes' },
  { value: 'none', labelKey: 'relationships.modeNone' },
];

export function RelationshipsPanel({
  rtypes,
  edgeCountsByType,
  visibleEdgeCount,
  totalEdgeCount,
  hasSelectedComponent = false,
  is3DMode = false,
  onClose,
}: RelationshipsPanelProps) {
  const { locale, t } = useI18n();
  const view = useWorkspaceStore((s) => s.view);
  const [query, setQuery] = useState('');
  const [showUnused, setShowUnused] = useState(false);

  const edgeMode = view.edgeVisibilityMode;
  const isSelectedTypesMode = edgeMode === 'selected_types';
  const hiddenEdgeTypes = view.layer3d.hiddenEdgeTypes;
  const hiddenSet = useMemo(() => new Set(hiddenEdgeTypes), [hiddenEdgeTypes]);
  const selectedSet = useMemo(() => new Set(view.selectedEdgeTypes), [view.selectedEdgeTypes]);

  const allItems = useMemo(() => {
    const map = new Map<
      string,
      {
        key: string;
        label: string;
        count: number;
        color?: string;
        dashed: boolean;
      }
    >();

    for (const rt of rtypes) {
      const style = EDGE_STYLES[rt.key];
      map.set(rt.key, {
        key: rt.key,
        label: rt.label || rt.key,
        count: edgeCountsByType.get(rt.key) ?? 0,
        color: style?.color,
        dashed: Boolean(style?.dashed),
      });
    }

    for (const [key, count] of edgeCountsByType.entries()) {
      if (!map.has(key)) {
        const style = EDGE_STYLES[key];
        map.set(key, {
          key,
          label: key,
          count,
          color: style?.color,
          dashed: Boolean(style?.dashed),
        });
      }
    }

    return Array.from(map.values()).sort((a, b) => {
      const aPresent = a.count > 0 ? 1 : 0;
      const bPresent = b.count > 0 ? 1 : 0;
      if (aPresent !== bPresent) return bPresent - aPresent;
      if (a.count !== b.count) return b.count - a.count;
      return a.key.localeCompare(b.key);
    });
  }, [rtypes, edgeCountsByType]);

  const filter = query.trim().toLocaleLowerCase(locale);

  const displayedItems = useMemo(() => {
    return allItems.filter((item) => {
      if (!showUnused && item.count === 0) {
        const isReferencedInFilter = isSelectedTypesMode
          ? selectedSet.has(item.key)
          : hiddenSet.has(item.key);
        if (!isReferencedInFilter) return false;
      }
      if (!filter) return true;
      return (
        item.key.toLocaleLowerCase(locale).includes(filter) ||
        item.label.toLocaleLowerCase(locale).includes(filter)
      );
    });
  }, [allItems, showUnused, isSelectedTypesMode, selectedSet, hiddenSet, filter, locale]);

  const presentOrShownKeys = useMemo(
    () => displayedItems.map((item) => item.key),
    [displayedItems]
  );

  const hasActiveFilter =
    edgeMode !== 'all' ||
    view.selectedEdgeTypes.length > 0 ||
    hiddenEdgeTypes.length > 0 ||
    (!is3DMode && !view.showHiddenDepStubs);

  const allDisplayedHidden =
    !isSelectedTypesMode &&
    presentOrShownKeys.length > 0 &&
    presentOrShownKeys.every((k) => hiddenSet.has(k));

  return (
    <aside
      className="layer-panel compact-layer-panel relationships-panel"
      aria-label={t('relationships.title')}
      data-testid="relationships-panel"
    >
      <div className="layer-panel-header">
        <div className="layer-panel-title">
          <Link2 size={14} />
          <strong>{t('relationships.title')}</strong>
        </div>
        <div className="layer-panel-header-actions">
          <span
            className="rel-visible-pill"
            data-testid="relationships-visible-counter"
            title={`${visibleEdgeCount} / ${totalEdgeCount} ${t('relationships.visibleCounter')}`}
          >
            {visibleEdgeCount}/{totalEdgeCount}
          </span>
          {hasActiveFilter && (
            <button
              type="button"
              className="icon-btn"
              data-testid="relationships-reset-btn"
              onClick={() => workspaceStore.resetEdgeFilters()}
              title={t('relationships.resetTooltip')}
              aria-label={t('relationships.resetTooltip')}
            >
              <RotateCcw size={12} />
            </button>
          )}
          <button
            type="button"
            className="icon-btn"
            onClick={onClose}
            title={t('relationships.closeTooltip')}
            aria-label={t('relationships.closeTooltip')}
          >
            <X size={13} />
          </button>
        </div>
      </div>

      <div className="rel-panel-mode-box">
        <label className="rel-panel-label" htmlFor="relationships-edge-mode-select">
          {t('relationships.modeHeading')}
        </label>
        <select
          id="relationships-edge-mode-select"
          className="layer-select-full"
          data-testid="relationships-edge-mode-select"
          aria-label={t('relationships.modeAria')}
          value={edgeMode}
          onChange={(e) =>
            workspaceStore.setEdgeVisibilityMode(e.target.value as EdgeVisibilityMode)
          }
        >
          {EDGE_MODE_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {t(opt.labelKey)}
            </option>
          ))}
        </select>

        {edgeMode === 'selected_components' && !hasSelectedComponent && (
          <p className="rel-panel-hint" data-testid="relationships-selected-comp-hint">
            {t('relationships.selectedComponentHint')}
          </p>
        )}

        {edgeMode === 'none' && (
          <p className="rel-panel-hint" data-testid="relationships-none-hint">
            {t('relationships.noneModeHint')}
          </p>
        )}

        {isSelectedTypesMode && view.selectedEdgeTypes.length === 0 && (
          <p className="rel-panel-hint" data-testid="relationships-selected-types-hint">
            {t('relationships.selectedTypesEmptyHint')}
          </p>
        )}
      </div>

      {edgeMode !== 'none' && (
        <>
          <div className="compact-layer-search">
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              aria-label={t('relationships.searchPlaceholder')}
              placeholder={t('relationships.searchPlaceholder')}
              data-testid="relationships-search-input"
            />
            <div className="rel-search-meta">
              <label className="layer-checkbox-inline">
                <input
                  type="checkbox"
                  checked={showUnused}
                  onChange={(event) => setShowUnused(event.target.checked)}
                  data-testid="relationships-show-unused"
                />
                <span>{t('relationships.showUnused')}</span>
              </label>
              <div className="rel-quick-actions">
                {isSelectedTypesMode ? (
                  view.selectedEdgeTypes.length > 0 && (
                    <button
                      type="button"
                      className="btn-xs"
                      data-testid="relationships-clear-selection-btn"
                      onClick={() => workspaceStore.setSelectedEdgeTypes([])}
                    >
                      {t('relationships.clearSelection')}
                    </button>
                  )
                ) : (
                  <>
                    <button
                      type="button"
                      className="btn-xs"
                      data-testid="relationships-show-all-btn"
                      disabled={hiddenEdgeTypes.length === 0}
                      onClick={() => workspaceStore.setHiddenEdgeTypes3D([])}
                    >
                      {t('relationships.showAll')}
                    </button>
                    <button
                      type="button"
                      className="btn-xs"
                      data-testid="relationships-hide-all-btn"
                      disabled={presentOrShownKeys.length === 0 || allDisplayedHidden}
                      onClick={() =>
                        workspaceStore.setHiddenEdgeTypes3D([
                          ...hiddenEdgeTypes,
                          ...presentOrShownKeys,
                        ])
                      }
                    >
                      {t('relationships.hideAll')}
                    </button>
                  </>
                )}
              </div>
            </div>
          </div>

          <div className="layer-panel-scroll">
            <div className="layer-section">
              {displayedItems.length === 0 ? (
                <div className="layer-empty-hint" data-testid="relationships-empty-hint">
                  {filter ? t('relationships.noMatches') : t('relationships.emptyHint')}
                </div>
              ) : (
                <ul className="layer-list rel-type-list">
                  {displayedItems.map((item) => {
                    const isVisiblyActive = isSelectedTypesMode
                      ? selectedSet.size === 0 || selectedSet.has(item.key)
                      : !hiddenSet.has(item.key);
                    const isSelectedHighlight = isSelectedTypesMode && selectedSet.has(item.key);
                    const rowModeClass = isVisiblyActive ? 'mode-visible' : 'mode-hidden';
                    const tooltipText = item.label !== item.key ? `${item.key} — ${item.label}` : item.key;

                    return (
                      <li
                        key={item.key}
                        className={`layer-row ${rowModeClass}${isSelectedHighlight ? ' is-selected' : ''}${item.count === 0 ? ' is-empty' : ''}`}
                        data-testid={`relationships-type-row-${item.key}`}
                      >
                        <div className="layer-row-main">
                          <button
                            type="button"
                            className={`layer-act-btn${isVisiblyActive ? ' is-on' : ' is-hidden'}`}
                            data-testid={`relationships-type-toggle-${item.key}`}
                            aria-pressed={isVisiblyActive}
                            aria-label={`${isVisiblyActive ? t('relationships.hideTypeTooltip') : t('relationships.showTypeTooltip')} ${item.key}`}
                            title={
                              isVisiblyActive
                                ? t('relationships.hideTypeTooltip')
                                : t('relationships.showTypeTooltip')
                            }
                            onClick={() => {
                              if (isSelectedTypesMode) {
                                workspaceStore.toggleSelectedEdgeType(item.key);
                              } else {
                                workspaceStore.toggleHiddenEdgeType3D(item.key);
                              }
                            }}
                          >
                            {isVisiblyActive ? <Eye size={12} /> : <EyeOff size={12} />}
                          </button>

                          <span
                            className={`rel-type-swatch${item.dashed ? ' is-dashed' : ''}`}
                            style={
                              item.color
                                ? ({ '--rel-accent': item.color } as CSSProperties)
                                : undefined
                            }
                            aria-hidden="true"
                          />

                          <span
                            className="compact-layer-name rel-type-key"
                            title={tooltipText}
                          >
                            {item.key}
                          </span>

                          <span
                            className="layer-count-pill"
                            data-testid={`relationships-type-count-${item.key}`}
                          >
                            {item.count}
                          </span>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>
        </>
      )}

      {!is3DMode && (
        <div className="compact-layer-footer">
          <label className="layer-checkbox-inline">
            <input
              type="checkbox"
              data-testid="relationships-hidden-dep-stubs-toggle"
              checked={view.showHiddenDepStubs}
              onChange={(event) => workspaceStore.setShowHiddenDepStubs(event.target.checked)}
            />
            <span>{t('layers.hiddenDepStubs')}</span>
          </label>
        </div>
      )}
    </aside>
  );
}
