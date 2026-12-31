/**
 * Experimental 3D Exploded Layer View - Compact Floating Control Panel.
 *
 * Strictly 3D-native controls (Layers, Relationships, and Overlays live in their dedicated left-rail docks):
 * - View Mode (Stacked / Exploded / Isolated / Flattened) & Explode Factor (0-100%)
 * - Camera (Isometric / Top / Front / Side / Free Orbit, Perspective / Orthographic, Joystick, Fit, Reset)
 */
import { useCallback, useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react';
import {
  Box,
  Camera,
  ChevronDown,
  ChevronUp,
  Compass,
  Focus,
  Maximize2,
  Minus,
  Move,
  Orbit,
  Plus,
  RotateCcw,
} from 'lucide-react';
import { useI18n } from '../../i18n';
import { useWorkspaceStore, workspaceStore } from '../../state/workspaceStore';
import type {
  CameraNavMode3D,
  CameraPreset3D,
  CameraProjection3D,
  ProjectedLayer3D,
  ViewMode3D,
} from './types3d';

export interface Layer3DControlPanelProps {
  layers: ProjectedLayer3D[];
  hasSelectedComponent: boolean;
  selectedComponentLayerKey?: string | null;
  onChangeCameraProjection: (proj: CameraProjection3D) => void;
  onSelectCameraPreset: (preset: Exclude<CameraPreset3D, 'free'>) => void;
  onFitScene: () => void;
  onFitSelectedComponent: () => void;
  onFitSelectedLayer: () => void;
  onResetCamera: () => void;
  onJoystickStart?: () => void;
  onJoystickStep?: (nx: number, ny: number, mode: CameraNavMode3D, dtSec: number) => void;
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
  hasSelectedComponent,
  selectedComponentLayerKey = null,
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
  const { t } = useI18n();
  const layer3d = useWorkspaceStore((s) => s.view.layer3d);
  const [collapsed, setCollapsed] = useState(defaultCollapsed);
  const navMode = layer3d.cameraNavMode;
  const [stickOffset, setStickOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [stickDragging, setStickDragging] = useState(false);

  const stickRef = useRef<{
    active: boolean;
    pointerId: number;
    nx: number;
    ny: number;
    shiftInvert: boolean;
    rafId: number | null;
    lastTime: number;
  }>({
    active: false,
    pointerId: -1,
    nx: 0,
    ny: 0,
    shiftInvert: false,
    rafId: null,
    lastTime: 0,
  });

  const navModeRef = useRef(navMode);
  navModeRef.current = navMode;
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
    stickRef.current.shiftInvert = e.shiftKey;
  }, []);

  const resolveEffectiveNavMode = (shiftInvert: boolean): CameraNavMode3D => {
    const base = navModeRef.current;
    if (!shiftInvert) return base;
    return base === 'orbit' ? 'pan' : 'orbit';
  };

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
        resolveEffectiveNavMode(st.shiftInvert),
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
          resolveEffectiveNavMode(stickRef.current.shiftInvert),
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
        resolveEffectiveNavMode(stickRef.current.shiftInvert),
        0.016
      );
    }
  };

  const resolvedIsolatedKey =
    (layer3d.isolatedLayerKey && layers.some((l) => l.key === layer3d.isolatedLayerKey)
      ? layer3d.isolatedLayerKey
      : null) ??
    layers.find((l) => l.isIsolated)?.key ??
    (layer3d.selectedLayerKey && layers.some((l) => l.key === layer3d.selectedLayerKey)
      ? layer3d.selectedLayerKey
      : null) ??
    (selectedComponentLayerKey && layers.some((l) => l.key === selectedComponentLayerKey)
      ? selectedComponentLayerKey
      : null) ??
    layers[0]?.key ??
    '';

  const isolatedSelectLayers = [...layers].reverse();

  const selectedLayer =
    layers.find((l) => l.key === layer3d.selectedLayerKey) ??
    (layer3d.viewMode === 'isolated' ? layers.find((l) => l.isIsolated) ?? null : null);

  const displayedExplode = layer3d.viewMode === 'flattened' ? 0 : layer3d.explodeFactor;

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
                  onClick={() =>
                    workspaceStore.setLayer3DViewMode(
                      m.value,
                      m.value === 'isolated' ? selectedComponentLayerKey : undefined
                    )
                  }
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
                  onChange={(e) => {
                    workspaceStore.setIsolatedLayerKey(e.target.value);
                    workspaceStore.setSelectedLayer3DKey(e.target.value);
                  }}
                >
                  {isolatedSelectLayers.map((l) => (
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

          {/* 2. Camera Controls */}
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
                      className={`layer3d-seg-btn${navMode === 'orbit' ? ' is-active' : ''}`}
                      data-testid="layer3d-joystick-mode-orbit"
                      aria-pressed={navMode === 'orbit'}
                      title={t('layer3d.joystickOrbitHint')}
                      onClick={() => workspaceStore.setCamera3DNavMode('orbit')}
                    >
                      <Orbit size={11} /> {t('layer3d.joystickOrbit')}
                    </button>
                    <button
                      type="button"
                      className={`layer3d-seg-btn${navMode === 'pan' ? ' is-active' : ''}`}
                      data-testid="layer3d-joystick-mode-pan"
                      aria-pressed={navMode === 'pan'}
                      title={t('layer3d.joystickPanHint')}
                      onClick={() => workspaceStore.setCamera3DNavMode('pan')}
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
        </div>
      )}
    </aside>
  );
}
