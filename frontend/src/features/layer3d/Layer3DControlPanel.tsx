/**
 * Experimental 3D Exploded Layer View - Compact Floating Control Panel (Section 11).
 *
 * Exposes:
 * - View Mode (Stacked / Exploded / Isolated / Flattened)
 * - Explode Factor (0-100%)
 * - Layer Visibility integration (opens existing LayerPanel + selected layer quick controls)
 * - Edge Visibility (All / Inter-layer / Intra-layer / Selected component / Selected types / None + per-type hide)
 * - Camera (Isometric / Top / Front / Side / Free Orbit, Perspective / Orthographic, Fit Scene / Selected / Layer, Reset)
 * - Active Overlay (integrates existing analytical overlays, greying out unavailable analyses)
 */
import { useCallback, useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react';
import {
  Box,
  Camera,
  ChevronDown,
  ChevronUp,
  Compass,
  Eye,
  Focus,
  Layers,
  Link2,
  Maximize2,
  Minus,
  Move,
  Orbit,
  Plus,
  RotateCcw,
  Sparkles,
} from 'lucide-react';
import type {
  EdgeVisibilityMode,
  RelationshipTypeDef,
} from '../../types/infratwin';
import { useI18n } from '../../i18n';
import { useWorkspaceStore, workspaceStore } from '../../state/workspaceStore';
import type { Overlay3DCatalogItem } from './overlay3dAdapter';
import type {
  CameraPreset3D,
  CameraProjection3D,
  ProjectedLayer3D,
  ViewMode3D,
} from './types3d';

export interface Layer3DControlPanelProps {
  layers: ProjectedLayer3D[];
  rtypes: RelationshipTypeDef[];
  presentEdgeTypes: string[];
  overlayCatalog: Overlay3DCatalogItem[];
  activeOverlayLabel?: string | null;
  hasSelectedComponent: boolean;
  onChangeCameraProjection: (proj: CameraProjection3D) => void;
  onSelectCameraPreset: (preset: Exclude<CameraPreset3D, 'free'>) => void;
  onFitScene: () => void;
  onFitSelectedComponent: () => void;
  onFitSelectedLayer: () => void;
  onResetCamera: () => void;
  onJoystickStart?: () => void;
  onJoystickStep?: (nx: number, ny: number, mode: 'orbit' | 'pan', dtSec: number) => void;
  onJoystickEnd?: () => void;
  onJoystickZoom?: (direction: -1 | 1) => void;
  defaultCollapsed?: boolean;
}

const VIEW_MODES: { value: ViewMode3D; labelKey: 'layer3d.viewStacked' | 'layer3d.viewExploded' | 'layer3d.viewIsolated' | 'layer3d.viewFlattened' }[] = [
  { value: 'stacked', labelKey: 'layer3d.viewStacked' },
  { value: 'exploded', labelKey: 'layer3d.viewExploded' },
  { value: 'isolated', labelKey: 'layer3d.viewIsolated' },
  { value: 'flattened', labelKey: 'layer3d.viewFlattened' },
];

const CAMERA_PRESETS: { value: Exclude<CameraPreset3D, 'free'>; labelKey: 'layer3d.presetIsometric' | 'layer3d.presetTop' | 'layer3d.presetFront' | 'layer3d.presetSide' }[] = [
  { value: 'isometric', labelKey: 'layer3d.presetIsometric' },
  { value: 'top', labelKey: 'layer3d.presetTop' },
  { value: 'front', labelKey: 'layer3d.presetFront' },
  { value: 'side', labelKey: 'layer3d.presetSide' },
];

export function Layer3DControlPanel({
  layers,
  rtypes,
  presentEdgeTypes,
  overlayCatalog,
  activeOverlayLabel,
  hasSelectedComponent,
  onChangeCameraProjection,
  onSelectCameraPreset,
  onFitScene,
  onFitSelectedComponent,
  onFitSelectedLayer,
  onResetCamera,
  onJoystickStart,
  onJoystickStep,
  onJoystickEnd,
  onJoystickZoom,
  defaultCollapsed = false,
}: Layer3DControlPanelProps) {
  const { locale, t } = useI18n();
  const view = useWorkspaceStore((s) => s.view);
  const layer3d = view.layer3d;
  const [collapsed, setCollapsed] = useState(defaultCollapsed);
  const [joystickMode, setJoystickMode] = useState<'orbit' | 'pan'>('orbit');
  const [stickOffset, setStickOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [stickDragging, setStickDragging] = useState(false);

  const stickRef = useRef<{
    active: boolean;
    pointerId: number;
    nx: number;
    ny: number;
    shiftPan: boolean;
    rafId: number | null;
    lastTime: number;
  }>({
    active: false,
    pointerId: -1,
    nx: 0,
    ny: 0,
    shiftPan: false,
    rafId: null,
    lastTime: 0,
  });

  const joystickModeRef = useRef(joystickMode);
  joystickModeRef.current = joystickMode;
  const onJoystickStepRef = useRef(onJoystickStep);
  onJoystickStepRef.current = onJoystickStep;
  const onJoystickEndRef = useRef(onJoystickEnd);
  onJoystickEndRef.current = onJoystickEnd;

  const stopJoystick = useCallback((el?: HTMLElement | null, pointerId?: number) => {
    const st = stickRef.current;
    if (!st.active) return;
    if (pointerId !== undefined && st.pointerId !== pointerId) return;
    st.active = false;
    st.nx = 0;
    st.ny = 0;
    if (st.rafId !== null) {
      cancelAnimationFrame(st.rafId);
      st.rafId = null;
    }
    setStickDragging(false);
    setStickOffset({ x: 0, y: 0 });
    if (el && pointerId !== undefined) {
      try {
        el.releasePointerCapture?.(pointerId);
      } catch {
        // Ignore synthetic pointer events
      }
    }
    onJoystickEndRef.current?.();
  }, []);

  useEffect(() => {
    const onWindowBlur = () => {
      stopJoystick();
    };
    window.addEventListener('blur', onWindowBlur);
    return () => {
      window.removeEventListener('blur', onWindowBlur);
      if (stickRef.current.rafId !== null) {
        cancelAnimationFrame(stickRef.current.rafId);
        stickRef.current.rafId = null;
      }
      if (stickRef.current.active) {
        stickRef.current.active = false;
        onJoystickEndRef.current?.();
      }
    };
  }, [stopJoystick]);

  const updateStickFromPointer = useCallback((e: ReactPointerEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const cx = rect.left + rect.width * 0.5;
    const cy = rect.top + rect.height * 0.5;
    const maxRadius = Math.max(12, Math.min(rect.width, rect.height) * 0.36);
    const rawX = e.clientX - cx;
    const rawY = e.clientY - cy;
    const dist = Math.hypot(rawX, rawY);
    const clampedDist = Math.min(maxRadius, dist);
    const angle = dist > 0.0001 ? Math.atan2(rawY, rawX) : 0;
    const ox = Math.cos(angle) * clampedDist;
    const oy = Math.sin(angle) * clampedDist;
    setStickOffset({ x: ox, y: oy });

    const mag = clampedDist / maxRadius;
    if (mag <= 0.08) {
      stickRef.current.nx = 0;
      stickRef.current.ny = 0;
    } else {
      // Smooth non-linear curve: gentle fine control near center, responsive speed at rim
      const curved = ((mag - 0.08) / 0.92) ** 1.45;
      stickRef.current.nx = Math.cos(angle) * curved;
      stickRef.current.ny = Math.sin(angle) * curved;
    }
    stickRef.current.shiftPan = e.shiftKey;
  }, []);

  const handleStickPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.button !== undefined && e.button !== 0) return;
    e.preventDefault();
    const st = stickRef.current;
    st.active = true;
    st.pointerId = e.pointerId;
    st.lastTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
    setStickDragging(true);
    try {
      e.currentTarget.setPointerCapture?.(e.pointerId);
    } catch {
      // Ignore synthetic pointer events
    }
    onJoystickStart?.();
    updateStickFromPointer(e);
    // Apply an immediate tick for synthetic / single-frame drags
    if (st.nx !== 0 || st.ny !== 0) {
      onJoystickStepRef.current?.(
        st.nx,
        st.ny,
        st.shiftPan ? 'pan' : joystickModeRef.current,
        0.016
      );
    }

    const tick = (now: number) => {
      if (!stickRef.current.active) return;
      const dtSec = Math.max(0.008, (now - stickRef.current.lastTime) / 1000);
      stickRef.current.lastTime = now;
      if (stickRef.current.nx !== 0 || stickRef.current.ny !== 0) {
        onJoystickStepRef.current?.(
          stickRef.current.nx,
          stickRef.current.ny,
          stickRef.current.shiftPan ? 'pan' : joystickModeRef.current,
          dtSec
        );
      }
      stickRef.current.rafId = requestAnimationFrame(tick);
    };
    if (typeof requestAnimationFrame === 'function') {
      st.rafId = requestAnimationFrame(tick);
    }
  };

  const handleStickPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (!stickRef.current.active || e.pointerId !== stickRef.current.pointerId) return;
    updateStickFromPointer(e);
    if (typeof requestAnimationFrame !== 'function') {
      onJoystickStepRef.current?.(
        stickRef.current.nx,
        stickRef.current.ny,
        stickRef.current.shiftPan ? 'pan' : joystickModeRef.current,
        0.016
      );
    }
  };

  const resolvedIsolatedKey =
    (layer3d.isolatedLayerKey && layers.some((l) => l.key === layer3d.isolatedLayerKey)
      ? layer3d.isolatedLayerKey
      : null) ??
    layers.find((l) => l.isIsolated)?.key ??
    layers[0]?.key ??
    '';

  const selectedLayer =
    layers.find((l) => l.key === layer3d.selectedLayerKey) ??
    (layer3d.viewMode === 'isolated' ? layers.find((l) => l.isIsolated) ?? null : null);

  const edgeTypeChoices =
    presentEdgeTypes.length > 0
      ? presentEdgeTypes
      : rtypes.map((rt) => rt.key);

  const displayedExplode = layer3d.viewMode === 'flattened' ? 0 : layer3d.explodeFactor;
  const activeOverlayInCatalog = Boolean(
    view.activeOverlayKey && overlayCatalog.some((item) => item.key === view.activeOverlayKey)
  );

  return (
    <aside
      className={`layer3d-control-panel${collapsed ? ' is-collapsed' : ''}`}
      data-testid="layer3d-control-panel"
      aria-label={t('layer3d.panelTitle')}
    >
      <div className="layer3d-panel-head">
        <span className="layer3d-panel-title">
          <Box size={13} aria-hidden="true" />
          <span>{t('layer3d.panelTitle')}</span>
          <span className="layer3d-exp-pill">{t('layer3d.experimentalBadge')}</span>
        </span>
        <button
          type="button"
          className="icon-btn"
          data-testid="layer3d-collapse-btn"
          aria-expanded={!collapsed}
          aria-label={collapsed ? t('layer3d.expandPanel') : t('layer3d.collapsePanel')}
          title={collapsed ? t('layer3d.expandPanel') : t('layer3d.collapsePanel')}
          onClick={() => setCollapsed((v) => !v)}
        >
          {collapsed ? <ChevronDown size={13} /> : <ChevronUp size={13} />}
        </button>
      </div>

      {!collapsed && (
        <div className="layer3d-panel-body">
          {/* 1. View Mode & Explode Factor */}
          <div className="layer3d-section">
            <div className="layer3d-section-head">
              <span>{t('layer3d.viewModeHeading')}</span>
            </div>
            <div className="layer3d-segmented" role="group" aria-label={t('layer3d.viewModeHeading')}>
              {VIEW_MODES.map((m) => (
                <button
                  key={m.value}
                  type="button"
                  className={`layer3d-seg-btn${layer3d.viewMode === m.value ? ' is-active' : ''}`}
                  data-testid={`layer3d-mode-${m.value}`}
                  aria-pressed={layer3d.viewMode === m.value}
                  onClick={() => workspaceStore.setLayer3DViewMode(m.value)}
                >
                  {t(m.labelKey)}
                </button>
              ))}
            </div>

            <div className="layer3d-slider-row">
              <label className="layer3d-slider-label" htmlFor="layer3d-explode-slider">
                <span>{t('layer3d.explodeFactor')}</span>
                <strong data-testid="layer3d-explode-value">{displayedExplode}%</strong>
              </label>
              <input
                id="layer3d-explode-slider"
                data-testid="layer3d-explode-slider"
                type="range"
                min={0}
                max={100}
                step={1}
                disabled={layer3d.viewMode === 'flattened'}
                value={displayedExplode}
                onChange={(e) => workspaceStore.setExplodeFactor(Number(e.target.value))}
              />
            </div>

            {layer3d.viewMode === 'isolated' && layers.length > 0 && (
              <>
                <select
                  className="layer3d-select"
                  data-testid="layer3d-isolated-select"
                  aria-label={t('layer3d.isolatedLayerLabel')}
                  value={resolvedIsolatedKey}
                  onChange={(e) => workspaceStore.setIsolatedLayerKey(e.target.value)}
                >
                  {layers.map((l) => (
                    <option key={l.key} value={l.key}>
                      {l.name} ({l.componentCount})
                    </option>
                  ))}
                </select>
                <label className="layer3d-checkbox-row">
                  <input
                    type="checkbox"
                    data-testid="layer3d-external-deps-toggle"
                    checked={layer3d.showExternalDepsInIsolated}
                    onChange={(e) => workspaceStore.setShowExternalDepsInIsolated(e.target.checked)}
                  />
                  <span>{t('layer3d.showExternalDeps')}</span>
                </label>
              </>
            )}
          </div>

          {/* 2. Layer Visibility & Quick Selected Layer Action */}
          <div className="layer3d-section">
            <div className="layer3d-section-head">
              <span>
                <Layers size={11} aria-hidden="true" /> {t('layer3d.layersHeading')} ({layers.length})
              </span>
              <button
                type="button"
                className="btn-xs"
                data-testid="layer3d-open-layers-btn"
                onClick={() => workspaceStore.setLayerPanelOpen(true)}
              >
                <Eye size={11} /> {t('layer3d.manageLayersBtn')}
              </button>
            </div>
            {selectedLayer && (
              <div className="layer-3d-details" data-testid="layer3d-selected-layer-card">
                <div className="layer-3d-details-row">
                  <strong>{selectedLayer.name}</strong>
                  <span>{selectedLayer.componentCount}</span>
                </div>
                <div className="layer-3d-details-row">
                  <label className="layer3d-checkbox-row">
                    <input
                      type="checkbox"
                      checked={selectedLayer.showGrid}
                      onChange={(e) => workspaceStore.setLayer3DShowGrid(selectedLayer.key, e.target.checked)}
                    />
                    <span>{t('layer3d.layerGrid')}</span>
                  </label>
                  <label className="layer3d-checkbox-row">
                    <input
                      type="checkbox"
                      checked={selectedLayer.showBorder}
                      onChange={(e) => workspaceStore.setLayer3DShowBorder(selectedLayer.key, e.target.checked)}
                    />
                    <span>{t('layer3d.layerBorder')}</span>
                  </label>
                </div>
              </div>
            )}
          </div>

          {/* 3. Edge Visibility */}
          <div className="layer3d-section">
            <div className="layer3d-section-head">
              <span>
                <Link2 size={11} aria-hidden="true" /> {t('layer3d.edgesHeading')}
              </span>
            </div>
            <select
              className="layer3d-select"
              data-testid="layer3d-edge-mode-select"
              aria-label={t('layer3d.edgesHeading')}
              value={view.edgeVisibilityMode}
              onChange={(e) => workspaceStore.setEdgeVisibilityMode(e.target.value as EdgeVisibilityMode)}
            >
              <option value="all">{t('layer3d.edgeAll')}</option>
              <option value="cross_layer">{t('layer3d.edgeInterLayer')}</option>
              <option value="internal">{t('layer3d.edgeIntraLayer')}</option>
              <option value="selected_components">{t('layer3d.edgeSelectedComp')}</option>
              <option value="selected_types">{t('layer3d.edgeSelectedTypes')}</option>
              <option value="none">{t('layer3d.edgeNone')}</option>
            </select>

            {view.edgeVisibilityMode !== 'none' && edgeTypeChoices.length > 0 && (
              <div className="layer3d-edge-chips" aria-label={t('layer3d.hideEdgeTypesHint')}>
                {edgeTypeChoices.map((tk) => {
                  const isSelectedTypesMode = view.edgeVisibilityMode === 'selected_types';
                  const isActive = isSelectedTypesMode
                    ? view.selectedEdgeTypes.length === 0 || view.selectedEdgeTypes.includes(tk)
                    : !layer3d.hiddenEdgeTypes.includes(tk);
                  return (
                    <button
                      key={tk}
                      type="button"
                      className={`layer3d-edge-chip${!isActive ? ' is-hidden-type' : ''}`}
                      data-testid={`layer3d-edge-type-${tk}`}
                      aria-pressed={isActive}
                      onClick={() => {
                        if (isSelectedTypesMode) {
                          workspaceStore.toggleSelectedEdgeType(tk);
                        } else {
                          workspaceStore.toggleHiddenEdgeType3D(tk);
                        }
                      }}
                      title={t('layer3d.hideEdgeTypesHint')}
                    >
                      {tk}
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {/* 4. Camera Controls */}
          <div className="layer3d-section">
            <div className="layer3d-section-head">
              <span>
                <Camera size={11} aria-hidden="true" /> {t('layer3d.cameraHeading')}
              </span>
              <span>
                {layer3d.cameraPreset === 'free' ? t('layer3d.presetFree') : ''}
              </span>
            </div>

            <div className="layer3d-segmented" role="group" aria-label={t('layer3d.cameraProjectionGroup')}>
              {(['perspective', 'orthographic'] as CameraProjection3D[]).map((proj) => (
                <button
                  key={proj}
                  type="button"
                  className={`layer3d-seg-btn${layer3d.cameraProjection === proj ? ' is-active' : ''}`}
                  data-testid={`layer3d-proj-${proj}`}
                  aria-pressed={layer3d.cameraProjection === proj}
                  onClick={() => onChangeCameraProjection(proj)}
                >
                  {proj === 'perspective' ? t('layer3d.projPerspective') : t('layer3d.projOrtho')}
                </button>
              ))}
            </div>

            <div className="layer3d-segmented" role="group" aria-label={t('layer3d.cameraPresetsGroup')}>
              {CAMERA_PRESETS.map((p) => (
                <button
                  key={p.value}
                  type="button"
                  className={`layer3d-seg-btn${layer3d.cameraPreset === p.value ? ' is-active' : ''}`}
                  data-testid={`layer3d-preset-${p.value}`}
                  aria-pressed={layer3d.cameraPreset === p.value}
                  onClick={() => onSelectCameraPreset(p.value)}
                >
                  {t(p.labelKey)}
                </button>
              ))}
            </div>

            {onJoystickStep && (
              <div className="layer3d-joystick-row">
                <div
                  className={`layer3d-joystick-pad${stickDragging ? ' is-dragging' : ''}`}
                  data-testid="layer3d-camera-joystick"
                  role="application"
                  aria-label={t('layer3d.joystickAria')}
                  title={t('layer3d.joystickHint')}
                  onPointerDown={handleStickPointerDown}
                  onPointerMove={handleStickPointerMove}
                  onPointerUp={(e) => stopJoystick(e.currentTarget, e.pointerId)}
                  onPointerCancel={(e) => stopJoystick(e.currentTarget, e.pointerId)}
                  onDoubleClick={() => onResetCamera()}
                >
                  <span className="layer3d-joystick-ring" aria-hidden="true" />
                  <span className="layer3d-joystick-axis-h" aria-hidden="true" />
                  <span className="layer3d-joystick-axis-v" aria-hidden="true" />
                  <span
                    className="layer3d-joystick-thumb"
                    aria-hidden="true"
                    style={{ transform: `translate(${stickOffset.x}px, ${stickOffset.y}px)` }}
                  />
                </div>
                <div className="layer3d-joystick-side">
                  <div className="layer3d-joystick-modes" role="group" aria-label={t('layer3d.joystickAria')}>
                    <button
                      type="button"
                      className={`layer3d-seg-btn${joystickMode === 'orbit' ? ' is-active' : ''}`}
                      data-testid="layer3d-joystick-mode-orbit"
                      aria-pressed={joystickMode === 'orbit'}
                      onClick={() => setJoystickMode('orbit')}
                    >
                      <Orbit size={11} /> {t('layer3d.joystickOrbit')}
                    </button>
                    <button
                      type="button"
                      className={`layer3d-seg-btn${joystickMode === 'pan' ? ' is-active' : ''}`}
                      data-testid="layer3d-joystick-mode-pan"
                      aria-pressed={joystickMode === 'pan'}
                      onClick={() => setJoystickMode('pan')}
                    >
                      <Move size={11} /> {t('layer3d.joystickPan')}
                    </button>
                  </div>
                  {onJoystickZoom && (
                    <div className="layer3d-joystick-zooms">
                      <button
                        type="button"
                        className="layer3d-seg-btn"
                        data-testid="layer3d-zoom-in-btn"
                        aria-label={t('layer3d.zoomIn')}
                        title={t('layer3d.zoomIn')}
                        onClick={() => onJoystickZoom(-1)}
                      >
                        <Plus size={11} /> {t('layer3d.zoomIn')}
                      </button>
                      <button
                        type="button"
                        className="layer3d-seg-btn"
                        data-testid="layer3d-zoom-out-btn"
                        aria-label={t('layer3d.zoomOut')}
                        title={t('layer3d.zoomOut')}
                        onClick={() => onJoystickZoom(1)}
                      >
                        <Minus size={11} /> {t('layer3d.zoomOut')}
                      </button>
                    </div>
                  )}
                </div>
              </div>
            )}

            <div className="layer3d-camera-actions">
              <button
                type="button"
                className="layer3d-seg-btn"
                data-testid="layer3d-fit-scene-btn"
                onClick={onFitScene}
              >
                <Maximize2 size={11} /> {t('layer3d.fitScene')}
              </button>
              <button
                type="button"
                className="layer3d-seg-btn"
                data-testid="layer3d-fit-selected-btn"
                disabled={!hasSelectedComponent}
                onClick={onFitSelectedComponent}
              >
                <Focus size={11} /> {t('layer3d.fitSelected')}
              </button>
              <button
                type="button"
                className="layer3d-seg-btn"
                data-testid="layer3d-fit-layer-btn"
                disabled={!selectedLayer}
                onClick={onFitSelectedLayer}
              >
                <Compass size={11} /> {t('layer3d.fitSelectedLayer')}
              </button>
              <button
                type="button"
                className="layer3d-seg-btn"
                data-testid="layer3d-reset-camera-btn"
                onClick={onResetCamera}
              >
                <RotateCcw size={11} /> {t('layer3d.resetCamera')}
              </button>
            </div>
          </div>

          {/* 5. Active Analytical Overlay */}
          <div className="layer3d-section">
            <div className="layer3d-section-head">
              <span>
                <Sparkles size={11} aria-hidden="true" /> {t('layer3d.overlayHeading')}
              </span>
            </div>
            <select
              className="layer3d-select"
              data-testid="layer3d-overlay-select"
              aria-label={t('layer3d.overlayHeading')}
              value={view.activeOverlayKey ?? ''}
              onChange={(e) => {
                const next = e.target.value || null;
                workspaceStore.setActiveOverlayKey(next);
              }}
            >
              <option value="">{t('layer3d.overlayNone')}</option>
              {view.activeOverlayKey && !activeOverlayInCatalog && (
                <option value={view.activeOverlayKey}>
                  {activeOverlayLabel || view.activeOverlayKey}
                </option>
              )}
              {overlayCatalog.map((item) => {
                const label = locale === 'pl' ? item.labelPl : item.labelEn;
                const reason = locale === 'pl' ? item.unavailableReasonPl : item.unavailableReasonEn;
                return (
                  <option
                    key={item.key}
                    value={item.key}
                    disabled={!item.available}
                    title={item.available ? label : reason}
                  >
                    {item.available ? label : `${label} (${t('layer3d.overlayUnavailableTag')})`}
                  </option>
                );
              })}
            </select>
          </div>
        </div>
      )}
    </aside>
  );
}
