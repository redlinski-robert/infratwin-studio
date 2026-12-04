/**
 * VIEW-LAYER-01..16 & VIEW-REL-01..09 (INFRA-154..157):
 * Built-in Infrastructure Layer Panel (strictly separated from Overlays), Visibility Controls
 * (Visible / Ghost / Hidden / Solo with lossless restore), Opacity Sliders, Lock Layer,
 * ExplainVisibility inspector, and 6 Cross-Layer Connection Modes.
 */
import { useState } from 'react';
import {
  Activity,
  AppWindow,
  Boxes,
  Briefcase,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  Database,
  Eye,
  EyeOff,
  Focus,
  Ghost,
  Globe,
  HardDriveDownload,
  HelpCircle,
  Layers,
  Link2,
  Lock,
  Network,
  RotateCcw,
  Server,
  Shield,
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

function LayerIcon({ name, size = 13 }: { name: string; size?: number }) {
  switch (name) {
    case 'server':
      return <Server size={size} />;
    case 'network':
      return <Network size={size} />;
    case 'cpu':
      return <Cpu size={size} />;
    case 'boxes':
      return <Boxes size={size} />;
    case 'app-window':
      return <AppWindow size={size} />;
    case 'database':
      return <Database size={size} />;
    case 'shield':
      return <Shield size={size} />;
    case 'activity':
      return <Activity size={size} />;
    case 'hard-drive-download':
      return <HardDriveDownload size={size} />;
    case 'globe':
      return <Globe size={size} />;
    case 'briefcase':
      return <Briefcase size={size} />;
    default:
      return <Layers size={size} />;
  }
}

export interface LayerPanelProps {
  projectId?: string;
  layerCounts: Map<string, number>;
  rtypes: RelationshipTypeDef[];
  selectedNode?: ComponentNode | null;
  selectedNodeVisibility?: ResolvedComponentVisibility | null;
  onCloneBuiltinLayer?: (layer: BuiltinLayerDef) => Promise<void> | void;
  onClose: () => void;
}

const EDGE_MODE_LABELS: { value: EdgeVisibilityMode; label: string }[] = [
  { value: 'all', label: 'Wszystkie polaczenia' },
  { value: 'internal', label: 'Tylko wewnatrz warstw' },
  { value: 'cross_layer', label: 'Tylko miedzy warstwami' },
  { value: 'selected_types', label: 'Wybrane typy relacji' },
  { value: 'selected_components', label: 'Tylko zaznaczonego komponentu' },
  { value: 'none', label: 'Ukryj polaczenia' },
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
      aria-label="Panel warstw infrastruktury"
      data-testid="layer-panel"
    >
      <div className="layer-panel-header">
        <div className="layer-panel-title">
          <Layers size={14} />
          <strong>Warstwy infrastruktury</strong>
          <span className="layer-panel-badge">{layers.length} wbud.</span>
        </div>
        <div className="layer-panel-header-actions">
          <button
            type="button"
            className={`btn-xs${view.uiMode === 'advanced' ? ' btn-active' : ''}`}
            onClick={() =>
              workspaceStore.setUiMode(view.uiMode === 'advanced' ? 'basic' : 'advanced')
            }
            title="Przelacz tryb Podstawowy / Zaawansowany panelu warstw"
          >
            <SlidersHorizontal size={11} /> {view.uiMode === 'advanced' ? 'Zaaw.' : 'Podst.'}
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={() => workspaceStore.resetLayerView()}
            title="Resetuj widocznosc, filtry i przezroczystosc warstw"
          >
            <RotateCcw size={12} />
          </button>
          <button type="button" className="icon-btn" onClick={onClose} title="Zamknij panel warstw">
            <X size={13} />
          </button>
        </div>
      </div>

      <div className="layer-panel-subnote">
        Warstwy steruja wylacznie widokiem - nigdy nie modyfikuja modelu domeny ani wynikow symulacji.
      </div>

      {hasSolo && (
        <div className="layer-banner layer-banner-solo" data-testid="solo-mode-banner">
          <div className="layer-banner-row">
            <span>
              <Focus size={12} /> <strong>Tryb Solo</strong> ({view.soloLayerKeys.length})
            </span>
            <button
              type="button"
              className="btn-xs btn-primary"
              onClick={() => workspaceStore.clearSolo()}
            >
              Wyjdz i przywroc stan
            </button>
          </div>
          <label className="layer-inline-select">
            <span>Pozostale warstwy:</span>
            <select
              value={view.soloOthersMode}
              onChange={(e) => workspaceStore.setSoloOthersMode(e.target.value as SoloOthersMode)}
            >
              <option value="ghost">Przygaszone (Ghost)</option>
              <option value="hidden">Ukryte (Hidden)</option>
              <option value="ghost_readonly">Ghost (tylko do odczytu)</option>
            </select>
          </label>
        </div>
      )}

      {hasTempReveals && (
        <div className="layer-banner layer-banner-reveal" data-testid="temp-reveal-banner">
          <span>
            Tymczasowo ujawniono:{' '}
            <strong>
              {view.tempRevealedComponentIds.length} komp. / {view.tempRevealedLayerKeys.length} warstw
            </strong>
          </span>
          <button
            type="button"
            className="btn-xs"
            onClick={() => workspaceStore.clearTemporaryReveals()}
          >
            Wroc do widoku
          </button>
        </div>
      )}

      <div className="layer-panel-scroll">
        {/* Built-in Layers List */}
        <div className="layer-section">
          <div className="layer-section-head">
            <span>Wbudowane warstwy ({nonEmptyCount} aktywnych)</span>
            {emptyCount > 0 && (
              <label className="layer-checkbox-inline">
                <input
                  type="checkbox"
                  checked={view.showEmptyLayers}
                  onChange={(e) => workspaceStore.setShowEmptyLayers(e.target.checked)}
                />
                <span>Pokaz puste ({emptyCount})</span>
              </label>
            )}
          </div>

          {displayedLayers.length === 0 ? (
            <div className="layer-empty-hint">
              Brak komponentow na canvasie. Dodaj komponent lub zaznacz &quot;Pokaz puste&quot;.
            </div>
          ) : (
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
                        aria-label={`Szczegoly warstwy ${layer.name_pl}`}
                        title="Rozwin opcje warstwy"
                      >
                        {isExpanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                      </button>

                      <span className="layer-dot" style={{ color: layer.color }}>
                        <LayerIcon name={layer.icon} size={13} />
                      </span>

                      <div className="layer-meta" title={`${layer.name} - ${layer.description}`}>
                        <span className="layer-name">{layer.name_pl}</span>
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
                              ? 'Pokaz warstwe (Visible)'
                              : 'Ukryj warstwe (Hidden)'
                          }
                          aria-label={`Widocznosc ${layer.key}`}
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
                          title="Tryb Ghost (przygasi warstwe z zachowaniem kontekstu)"
                          aria-label={`Ghost ${layer.key}`}
                        >
                          <Ghost size={12} />
                        </button>

                        <button
                          type="button"
                          className={`layer-act-btn${isSolo ? ' is-solo' : ''}`}
                          onClick={() => workspaceStore.toggleSoloLayer(layer.key)}
                          title="Tryb Solo (skup sie na tej warstwie)"
                          aria-label={`Solo ${layer.key}`}
                        >
                          <Focus size={12} />
                        </button>

                        {view.uiMode === 'advanced' && (
                          <button
                            type="button"
                            className={`layer-act-btn${anyLock ? ' is-locked' : ''}`}
                            onClick={() =>
                              workspaceStore.setLayerLock(layer.key, { layout: !lock.layout })
                            }
                            title={
                              lock.layout
                                ? 'Odblokuj przesuwanie wezlow tej warstwy'
                                : 'Zablokuj uklad (Lock Layout) w tym widoku'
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
                            <span>Suwaki przezroczystosci, blokady i klonowanie sa dostepne w trybie Zaawansowanym.</span>
                            <button
                              type="button"
                              className="btn-xs"
                              onClick={() => workspaceStore.setUiMode('advanced')}
                            >
                              Przelacz na Zaawansowany
                            </button>
                          </div>
                        ) : (
                          <>
                            <div className="layer-detail-control">
                              <span>Przezroczystosc warstwy ({Math.round((customOpacity ?? 1) * 100)}%)</span>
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
                              <span>Scisle wykluczenie (Hidden wygrywa z innymi warstwami)</span>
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
                                <span>Lock Edit (ochrona przed edycja w widoku)</span>
                              </label>
                            </div>

                            {projectId && onCloneBuiltinLayer && (
                              <button
                                type="button"
                                className="btn-xs"
                                disabled={cloningKey === layer.key}
                                onClick={() => handleClone(layer)}
                                title="Wbudowane warstwy sa tylko do odczytu - skopiuj jako wlasny szablon"
                              >
                                <Copy size={11} />{' '}
                                {cloningKey === layer.key ? 'Kopiowanie...' : 'Kopiuj jako wlasny szablon'}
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
          )}
        </div>

        {/* Cross-Layer Edge Controls (VIEW-REL-01..09) */}
        <div className="layer-section">
          <div className="layer-section-head">
            <span>
              <Link2 size={12} /> Polaczenia i zaleznosci
            </span>
          </div>
          <select
            className="layer-select-full"
            aria-label="Tryb widocznosci polaczen"
            value={view.edgeVisibilityMode}
            onChange={(e) =>
              workspaceStore.setEdgeVisibilityMode(e.target.value as EdgeVisibilityMode)
            }
          >
            {EDGE_MODE_LABELS.map((item) => (
              <option key={item.value} value={item.value}>
                {item.label}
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
            <span>Pokazuj wskazniki ukrytych zaleznosci (stub)</span>
          </label>

          {selectedNode && (
            <div className="layer-neighbor-bar">
              <span>Sasiedztwo: <strong>{selectedNode.name}</strong></span>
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
                    Wyczysc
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
              <span>Ustawienia zaawansowane</span>
            </div>

            <label className="layer-field-label">
              <span>Polityka wielu warstw</span>
              <select
                className="layer-select-full"
                value={view.multiLayerPolicy}
                onChange={(e) =>
                  workspaceStore.setMultiLayerPolicy(e.target.value as 'union' | 'intersection')
                }
              >
                <option value="union">Suma (Visible &gt; Ghost &gt; Hidden)</option>
                <option value="intersection">Przeciecie (Hidden &gt; Ghost &gt; Visible)</option>
              </select>
            </label>

            <div className="layer-detail-control">
              <span>Przezroczystosc Ghost ({Math.round(view.globalGhostOpacity * 100)}%)</span>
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
              <span>Komponenty ({Math.round(view.elementOpacity.components * 100)}%)</span>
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
              <span>Relacje ({Math.round(view.elementOpacity.edges * 100)}%)</span>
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
              <span>Etykiety ({Math.round(view.elementOpacity.labels * 100)}%)</span>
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
              <span>Przygasi niezaznaczone komponenty</span>
            </label>

            <div className="layer-filter-block">
              <span className="layer-mini-title">Nadrzedne filtry widoku</span>
              <input
                type="text"
                className="layer-search-input"
                placeholder="Filtruj po nazwie, typie lub kategorii..."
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
                <span>Tylko komponenty z ostrzezeniami</span>
              </label>
              <label className="layer-checkbox-row">
                <input
                  type="checkbox"
                  checked={view.masterFilter.onlyWithCves}
                  onChange={(e) =>
                    workspaceStore.setMasterFilter({ onlyWithCves: e.target.checked })
                  }
                />
                <span>Tylko komponenty z podatnosciami CVE</span>
              </label>
            </div>

            <div className="layer-lock-rbac-note">
              Lock Layer chroni przed przypadkowa edycja w tym widoku; nie zastepuje uprawnien RBAC backendu.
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
                <HelpCircle size={12} /> Wyjasnij widocznosc: {selectedNode.name}
              </span>
              {showExplain ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
            </button>
            {showExplain && (
              <div className="layer-explain-box" data-testid="explain-visibility-box">
                <div>
                  Stan: <strong>{selectedNodeVisibility.effective_visibility.toUpperCase()}</strong>{' '}
                  (opacity {Math.round(selectedNodeVisibility.node_opacity * 100)}%)
                </div>
                <div className="layer-explain-reason">{selectedNodeVisibility.reason_text}</div>
                <div className="layer-explain-rule">
                  Regula: <code>{selectedNodeVisibility.winning_rule}</code>
                </div>
                <div className="layer-explain-members">
                  <strong>Warstwy czlonkowskie:</strong>
                  <ul>
                    {selectedNodeVisibility.member_layers.map((m) => (
                      <li key={m.layer_key}>
                        {m.layer_name_pl} ({m.role}, tryb: <code>{m.configured_mode}</code>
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
                  <EyeOff size={11} /> Ukryj recznie ten komponent w widoku
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
