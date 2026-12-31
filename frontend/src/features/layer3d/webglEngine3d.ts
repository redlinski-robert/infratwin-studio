/**
 * Experimental 3D Exploded Layer View - Native WebGL2 3D Engine & 2D HUD Label Compositor.
 *
 * Key properties:
 * - Zero external 3D library dependencies (standard WebGL2 + Canvas2D APIs).
 * - Instanced rendering (`drawElementsInstanced` / `drawArraysInstanced`) for planes,
 *   3D architectural component blocks (opaque + optional translucent pass), GPU-evaluated
 *   cubic Bezier relationships (`gl_VertexID` + `uEdgeSegments`), and vertical sync tethers.
 * - O(L) GPU uniform updates for Explode Factor (0-100%), Per-Layer Spacing, and Layer Opacity
 *   without rebuilding buffers or re-running layout.
 * - O(k) incremental visual buffer patching (`bufferSubData`) for selection, hover, and
 *   appearance-only overlay updates.
 * - Cached GLSL uniform locations (0 `getUniformLocation` lookups per frame).
 * - Full `webglcontextlost` / `webglcontextrestored` pipeline rebuild & deterministic GPU disposal.
 */
import type { OverlayEvaluationResult } from '../../types/infratwin';
import type { GraphDetail } from '../../utils/semanticZoom';
import {
  clamp,
  computeCameraMatrices,
  isSphereInFrustum,
  parseColorToRgb01,
  projectWorldToScreen,
  rayIntersectHorizontalPlane,
  sanitizeLabelText,
  unprojectScreenRay,
  type CameraMatrices3D,
  type Vec3,
} from './math3d';
import { computeLayerElevations, SpatialPickIndex3D } from './projection3d';
import {
  LAYER3D_LIMITS,
  type CameraProjection3D,
  type CameraState3D,
  type HeatmapPlaneSample3D,
  type ProjectedNodeInstance3D,
  type ProjectedScene3D,
  type Scene3DTelemetry,
  type ViewMode3D,
} from './types3d';

export interface ThemePalette3D {
  isLight: boolean;
  isHighContrast: boolean;
  canvasBg: Vec3;
  planeBase: Vec3;
  nodeBody: Vec3;
  selectedGlow: Vec3;
  hudText: string;
  hudTextStrong: string;
  hudMuted: string;
  hudGlass: string;
  hudBorder: string;
  hudOnLight: string;
  hudOnDark: string;
  accentCss: string;
}

export function readThemePaletteFromDom(
  el?: HTMLElement | null,
  explicitTheme?: 'dark' | 'light' | 'high_contrast'
): ThemePalette3D {
  const root = typeof document !== 'undefined' ? document.documentElement : null;
  const themeAttr = explicitTheme ?? root?.getAttribute('data-theme') ?? 'dark';
  const isLight = themeAttr === 'light';
  const isHighContrast = themeAttr === 'high_contrast';

  const fallbackPlaneBase: Vec3 = isHighContrast
    ? [0.02, 0.025, 0.035]
    : isLight
      ? [0.95, 0.97, 0.995]
      : [0.075, 0.11, 0.165];

  if (typeof window === 'undefined' || !root || typeof window.getComputedStyle !== 'function') {
    return {
      isLight,
      isHighContrast,
      canvasBg: isHighContrast
        ? [0, 0, 0]
        : isLight
          ? [0.957, 0.969, 0.984]
          : [0.043, 0.063, 0.09],
      planeBase: fallbackPlaneBase,
      nodeBody: isHighContrast
        ? [0.06, 0.06, 0.08]
        : isLight
          ? [0.98, 0.988, 0.996]
          : [0.095, 0.135, 0.195],
      selectedGlow: [0.22, 0.74, 0.97],
      hudText: isLight ? '#0f172a' : '#e2eaf4',
      hudTextStrong: isLight ? '#020617' : '#f8fafc',
      hudMuted: isLight ? '#475569' : '#8ea3bc',
      hudGlass: isHighContrast
        ? 'rgba(0,0,0,0.95)'
        : isLight
          ? 'rgba(255,255,255,0.92)'
          : 'rgba(13,21,34,0.88)',
      hudBorder: isHighContrast ? '#ffffff' : isLight ? '#94a3b8' : '#394d66',
      hudOnLight: '#0f172a',
      hudOnDark: '#ffffff',
      accentCss: isLight ? '#0284c7' : '#38bdf8',
    };
  }

  const cs = window.getComputedStyle(el ?? root);
  const get = (name: string, fb: string) => cs.getPropertyValue(name).trim() || fb;

  const canvasCss = get('--bg-canvas', isHighContrast ? '#000000' : isLight ? '#f4f7fb' : '#0b1017');
  const surfaceCss = get('--bg-panel', isHighContrast ? '#050608' : isLight ? '#f2f7fe' : '#131c2a');
  const nodeCss = get('--bg-node', isHighContrast ? '#0c0e14' : isLight ? '#ffffff' : '#151e2b');
  const accentCss = get('--accent', isLight ? '#0284c7' : '#38bdf8');

  return {
    isLight,
    isHighContrast,
    canvasBg: parseColorToRgb01(
      canvasCss,
      isHighContrast ? [0, 0, 0] : isLight ? [0.957, 0.969, 0.984] : [0.043, 0.063, 0.09]
    ),
    planeBase: parseColorToRgb01(surfaceCss, fallbackPlaneBase),
    nodeBody: parseColorToRgb01(
      nodeCss,
      isHighContrast ? [0.05, 0.06, 0.08] : isLight ? [1, 1, 1] : [0.082, 0.118, 0.169]
    ),
    selectedGlow: parseColorToRgb01(accentCss, [0.22, 0.74, 0.97]),
    hudText: get('--text', isLight ? '#0f172a' : '#e2eaf4'),
    hudTextStrong: get('--text-strong', isLight ? '#020617' : '#f8fafc'),
    hudMuted: get('--text-muted', isLight ? '#475569' : '#8ea3bc'),
    hudGlass: get('--bg-glass', isHighContrast ? 'rgba(0,0,0,0.95)' : isLight ? 'rgba(255,255,255,0.94)' : 'rgba(13,21,34,0.90)'),
    hudBorder: get('--border-strong', isHighContrast ? '#ffffff' : isLight ? '#94a3b8' : '#394d66'),
    hudOnLight: get('--text-on-warn', '#0f172a'),
    hudOnDark: get('--text-on-accent', '#ffffff'),
    accentCss,
  };
}

// ============================================================================
// GLSL ES 3.00 SHADERS (Zero external dependencies)
// ============================================================================

const PLANE_VERT_SRC = `#version 300 es
precision highp float;

layout(location = 0) in vec2 aQuadPos;
layout(location = 1) in float aLayerIdx;
layout(location = 2) in vec2 aCenterXZ;
layout(location = 3) in vec2 aHalfExtentXZ;
layout(location = 4) in vec3 aColor;
layout(location = 5) in vec4 aFlags; // x: showGrid, y: showBorder, z: selected/isolated, w: baseAlpha

uniform mat4 uViewProj;
uniform float uLayerY[32];
uniform float uLayerOpacity[32];

out vec2 vUv;
out vec2 vWorldXZ;
out vec2 vHalfExtent;
out vec3 vColor;
out vec4 vFlags;
out float vLayerOpacity;

void main() {
  int idx = clamp(int(aLayerIdx + 0.5), 0, 31);
  float y = uLayerY[idx];
  vLayerOpacity = uLayerOpacity[idx];
  vec2 worldXZ = aCenterXZ + aQuadPos * aHalfExtentXZ;
  vUv = aQuadPos;
  vWorldXZ = worldXZ;
  vHalfExtent = aHalfExtentXZ;
  vColor = aColor;
  vFlags = aFlags;
  gl_Position = uViewProj * vec4(worldXZ.x, y, worldXZ.y, 1.0);
}
`;

const PLANE_FRAG_SRC = `#version 300 es
precision highp float;

in vec2 vUv;
in vec2 vWorldXZ;
in vec2 vHalfExtent;
in vec3 vColor;
in vec4 vFlags;
in float vLayerOpacity;

uniform float uThemeLight;
uniform vec3 uPlaneBaseColor;

out vec4 outColor;

void main() {
  float opacity = vLayerOpacity * vFlags.w;
  if (opacity <= 0.01) discard;

  // Crisp procedural anti-aliased grid (2.0 unit cells)
  float gridFactor = 0.0;
  if (vFlags.x > 0.5) {
    vec2 gridCoord = vWorldXZ * 0.5;
    vec2 deriv = max(fwidth(gridCoord), vec2(0.0005));
    vec2 grid = abs(fract(gridCoord - 0.5) - 0.5) / deriv;
    float line = min(grid.x, grid.y);
    gridFactor = 1.0 - min(line, 1.0);
  }

  // Crisp perimeter border frame; subtle luminous inner rim glow ONLY on the selected/isolated layer
  float isHighlightedLayer = step(0.5, vFlags.z);
  float borderFactor = 0.0;
  float borderGlow = 0.0;
  if (vFlags.y > 0.5) {
    vec2 distFromEdge = (vec2(1.0) - abs(vUv)) * vHalfExtent;
    float minEdge = min(distFromEdge.x, distFromEdge.y);
    float borderThickness = isHighlightedLayer > 0.5 ? 0.18 : 0.11;
    borderFactor = 1.0 - smoothstep(borderThickness * 0.38, borderThickness, minEdge);
    if (isHighlightedLayer > 0.5) {
      borderGlow = pow(1.0 - smoothstep(0.0, 0.80, minEdge), 2.2);
    }
  }

  vec3 tintMix = mix(uPlaneBaseColor, vColor, isHighlightedLayer > 0.5 ? 0.19 : 0.12);
  vec3 gridColor = mix(vColor, vec3(1.0), 0.25);
  vec3 borderColor = isHighlightedLayer > 0.5
    ? mix(vColor, vec3(1.0), uThemeLight > 0.5 ? 0.06 : 0.20)
    : vColor;
  vec3 color = mix(tintMix, gridColor, gridFactor * (uThemeLight > 0.5 ? 0.22 : 0.26));
  color = mix(color, borderColor, borderGlow * 0.24);
  color = mix(color, borderColor, borderFactor * (isHighlightedLayer > 0.5 ? 0.94 : 0.92));

  float baseAlpha = (uThemeLight > 0.5 ? 0.20 : 0.22) + (isHighlightedLayer > 0.5 ? 0.06 : 0.0);
  float glowAlpha = borderGlow * (uThemeLight > 0.5 ? 0.11 : 0.16);
  float borderAlpha = borderFactor * (isHighlightedLayer > 0.5 ? 0.66 : 0.62);
  float alpha = clamp(baseAlpha + gridFactor * 0.12 + glowAlpha + borderAlpha, 0.0, 0.94) * opacity;
  outColor = vec4(color, alpha);
}
`;

const NODE_VERT_SRC = `#version 300 es
precision highp float;

layout(location = 0) in vec3 aPos;
layout(location = 1) in vec3 aNormal;
layout(location = 2) in vec2 aBaseXZ;
layout(location = 3) in vec3 aScale;
layout(location = 4) in float aLayerIdx;
layout(location = 5) in vec3 aAccent;
layout(location = 6) in vec4 aFlags; // x: non-layer opacity, y: selected, z: highlighted/hovered, w: ghost/multi

uniform mat4 uViewProj;
uniform float uLayerY[32];
uniform float uLayerOpacity[32];

out vec3 vNormal;
out vec3 vLocalPos;
out vec3 vAccent;
out vec4 vFlags;
out float vEffectiveAlpha;

void main() {
  int idx = clamp(int(aLayerIdx + 0.5), 0, 31);
  float baseY = uLayerY[idx];
  float layerAlpha = uLayerOpacity[idx];

  float selBoost = aFlags.y > 0.5 ? 1.08 : (aFlags.z > 0.5 ? 1.04 : 1.0);
  float liftY = aFlags.y > 0.5 ? 0.14 : (aFlags.z > 0.5 ? 0.06 : 0.02);

  vec3 scaled = vec3(
    aPos.x * aScale.x * selBoost,
    (aPos.y + 0.5) * aScale.y * (aFlags.y > 0.5 ? 1.18 : 1.0),
    aPos.z * aScale.z * selBoost
  );
  vec3 worldPos = vec3(aBaseXZ.x + scaled.x, baseY + liftY + scaled.y, aBaseXZ.y + scaled.z);

  vNormal = aNormal;
  vLocalPos = aPos;
  vAccent = aAccent;
  vFlags = aFlags;
  // Single layer-opacity multiplication (avoids opacity^3 compounding) and allows full discard at 0.0
  vEffectiveAlpha = clamp(aFlags.x * max(layerAlpha, aFlags.y > 0.5 ? 0.95 : 0.0), 0.0, 1.0);
  gl_Position = uViewProj * vec4(worldPos, 1.0);
}
`;

const NODE_FRAG_SRC = `#version 300 es
precision highp float;

in vec3 vNormal;
in vec3 vLocalPos;
in vec3 vAccent;
in vec4 vFlags;
in float vEffectiveAlpha;

uniform vec3 uNodeBodyColor;
uniform vec3 uSelectedGlowColor;
uniform float uThemeLight;
uniform float uAlphaPass; // 0.0 = opaque only (>=0.98), 1.0 = translucent only (<0.98)
uniform float uOverlayActive; // 1.0 when an analytical overlay is active

out vec4 outColor;

void main() {
  if (vEffectiveAlpha <= 0.02) discard;
  if (uAlphaPass < 0.5) {
    if (vEffectiveAlpha < 0.98) discard;
  } else {
    if (vEffectiveAlpha >= 0.98) discard;
  }

  vec3 n = normalize(vNormal);
  vec3 keyDir = normalize(vec3(0.45, 0.85, 0.55));
  vec3 rimDir = normalize(vec3(-0.6, 0.35, -0.55));

  float keyDiff = max(dot(n, keyDir), 0.0);
  float rimDiff = max(dot(n, rimDir), 0.0);
  float hemi = 0.5 + 0.5 * n.y;

  // Architectural shaded block: neutral body + vivid accent top border & leading strip
  vec2 edgeDist = abs(vLocalPos.xz);
  float maxEdge = max(edgeDist.x, edgeDist.y);
  float isTop = step(0.5, n.y);
  float topBorder = isTop * smoothstep(0.36, 0.44, maxEdge);
  float frontAccentStrip = isTop * step(vLocalPos.x, -0.34);
  float multiRing = (vFlags.w > 1.5 && isTop > 0.5)
    ? smoothstep(0.24, 0.28, maxEdge) * (1.0 - smoothstep(0.31, 0.35, maxEdge))
    : 0.0;
  float isSecondaryRep = step(2.5, vFlags.w);

  vec3 surface;
  if (uOverlayActive > 0.5) {
    if (vFlags.w < 0.0) {
      // Subdued unknown state in analytical overlay so real findings pop immediately
      vec3 mutedBase = mix(uNodeBodyColor, vAccent, uThemeLight > 0.5 ? 0.24 : 0.28);
      surface = mix(mutedBase, vAccent, topBorder * 0.55 + frontAccentStrip * 0.55);
    } else {
      // Vivid severity-coded fill so analytical overlays are unmistakable in both Light and Dark themes
      float fillMix = isTop > 0.5
        ? (uThemeLight > 0.5 ? 0.78 : 0.72)
        : (uThemeLight > 0.5 ? 0.52 : 0.46);
      vec3 ovBase = mix(uNodeBodyColor, vAccent, fillMix);
      surface = mix(ovBase, vAccent, clamp(topBorder * 0.92 + frontAccentStrip * 0.95 + multiRing * 0.85, 0.0, 1.0));
      if (isSecondaryRep > 0.5) {
        float luma = dot(surface, vec3(0.299, 0.587, 0.114));
        surface = mix(surface, mix(uNodeBodyColor, vec3(luma), 0.55), 0.42);
      }
    }
  } else if (isSecondaryRep > 0.5) {
    // Secondary-layer representation in normal view: translucent monochrome/desaturated echo with crisp neutral edges
    vec3 neutralBody = uThemeLight > 0.5
      ? mix(uNodeBodyColor, vec3(0.56, 0.62, 0.70), 0.30)
      : mix(uNodeBodyColor, vec3(0.42, 0.48, 0.56), 0.34);
    vec3 neutralTrim = uThemeLight > 0.5
      ? vec3(0.36, 0.42, 0.50)
      : vec3(0.68, 0.74, 0.82);
    surface = mix(neutralBody, neutralTrim, clamp(topBorder * 0.72 + frontAccentStrip * 0.42 + multiRing * 0.55, 0.0, 1.0));
  } else {
    vec3 bodyBase = mix(uNodeBodyColor, vAccent, uThemeLight > 0.5 ? 0.14 : 0.22);
    surface = mix(bodyBase, vAccent, clamp(topBorder * 0.85 + frontAccentStrip * 0.95 + multiRing * 0.9, 0.0, 1.0));
  }

  float rawLight = (uThemeLight > 0.5 ? 0.70 : 0.56) + keyDiff * 0.42 + rimDiff * 0.14 + hemi * 0.12;
  // Cap Light-mode diffuse brightness when an overlay is active so red/amber/green never clip to pale white
  float lightIntensity = (uOverlayActive > 0.5 && uThemeLight > 0.5) ? min(rawLight, 1.04) : rawLight;
  vec3 lit = surface * lightIntensity;

  // Subtle side edge crispness (neutral for secondary-layer representations in normal view)
  float sideBevel = (1.0 - isTop) * smoothstep(0.42, 0.495, max(abs(vLocalPos.x), max(abs(vLocalPos.y), abs(vLocalPos.z))));
  vec3 bevelColor = (uOverlayActive <= 0.5 && isSecondaryRep > 0.5)
    ? (uThemeLight > 0.5 ? vec3(0.40, 0.46, 0.54) : vec3(0.68, 0.74, 0.82))
    : vAccent;
  lit = mix(lit, bevelColor, sideBevel * (uOverlayActive > 0.5 ? 0.55 : isSecondaryRep > 0.5 ? 0.40 : 0.35));

  if (vFlags.y > 0.5) {
    // Selected highlight across all representations of the same component
    lit = mix(lit, uSelectedGlowColor, 0.32 + topBorder * 0.45);
  } else if (vFlags.z > 0.5) {
    // Hovered / neighborhood highlight
    lit = mix(lit, vAccent, 0.24);
  }

  outColor = vec4(clamp(lit, 0.0, 1.0), vEffectiveAlpha);
}
`;

const EDGE_VERT_SRC = `#version 300 es
precision highp float;

layout(location = 1) in vec2 aSrcXZ;
layout(location = 2) in vec2 aDstXZ;
layout(location = 3) in vec2 aLayerPair; // x: srcLayerIdx, y: dstLayerIdx
layout(location = 4) in vec3 aColor;
layout(location = 5) in vec4 aFlags; // x: opacity, y: dashed, z: highlighted, w: isInterLayer

uniform mat4 uViewProj;
uniform float uLayerY[32];
uniform float uLayerOpacity[32];
uniform float uEdgeSegments;

out vec3 vColor;
out float vAlpha;
out float vDashCoord;
out float vDashed;
out float vHighlighted;

void main() {
  int sIdx = clamp(int(aLayerPair.x + 0.5), 0, 31);
  int dIdx = clamp(int(aLayerPair.y + 0.5), 0, 31);

  float y0 = uLayerY[sIdx] + 0.28;
  float y1 = uLayerY[dIdx] + 0.28;
  // Compute exact Bezier parameter t in [0, 1] for any LOD segment count via gl_VertexID
  float segVertex = floor(float(gl_VertexID + 1) * 0.5);
  float t = clamp(segVertex / max(uEdgeSegments, 1.0), 0.0, 1.0);
  float omt = 1.0 - t;

  vec3 p0 = vec3(aSrcXZ.x, y0, aSrcXZ.y);
  vec3 p3 = vec3(aDstXZ.x, y1, aDstXZ.y);

  float dy = y1 - y0;
  float horizDist = length(aDstXZ - aSrcXZ);

  vec3 pos;
  if (abs(dy) > 0.05) {
    // Smooth 3D inter-layer cubic Bezier S-curve connecting planes vertically
    vec3 p1 = vec3(aSrcXZ.x, y0 + dy * 0.42, aSrcXZ.y);
    vec3 p2 = vec3(aDstXZ.x, y1 - dy * 0.42, aDstXZ.y);
    pos = (omt * omt * omt) * p0
        + (3.0 * omt * omt * t) * p1
        + (3.0 * omt * t * t) * p2
        + (t * t * t) * p3;
  } else {
    // Gentle intra-layer arc sitting cleanly above the layer plane
    float arcLift = min(1.4, 0.22 + horizDist * 0.055);
    vec3 mid = vec3((aSrcXZ.x + aDstXZ.x) * 0.5, y0 + arcLift, (aSrcXZ.y + aDstXZ.y) * 0.5);
    pos = (omt * omt) * p0 + (2.0 * omt * t) * mid + (t * t) * p3;
  }

  float layerVis = min(uLayerOpacity[sIdx], uLayerOpacity[dIdx]);
  float alpha = aFlags.x * max(layerVis, aFlags.z > 0.5 ? 0.85 : 0.0);

  vColor = aColor;
  vAlpha = clamp(alpha * (aFlags.z > 0.5 ? 1.0 : 0.72), 0.0, 1.0);
  vDashCoord = t * (max(horizDist, abs(dy)) + 1.0) * 1.4;
  vDashed = aFlags.y;
  vHighlighted = aFlags.z;
  gl_Position = uViewProj * vec4(pos, 1.0);
}
`;

const EDGE_FRAG_SRC = `#version 300 es
precision highp float;

in vec3 vColor;
in float vAlpha;
in float vDashCoord;
in float vDashed;
in float vHighlighted;

out vec4 outColor;

void main() {
  if (vAlpha <= 0.02) discard;
  if (vDashed > 0.5) {
    float pattern = fract(vDashCoord);
    if (pattern > 0.58) discard;
  }
  vec3 col = vHighlighted > 0.5 ? mix(vColor, vec3(1.0), 0.22) : vColor;
  outColor = vec4(col, vAlpha);
}
`;

const TETHER_VERT_SRC = `#version 300 es
precision highp float;

layout(location = 0) in float aEnd; // 0.0 or 1.0
layout(location = 1) in vec2 aXZ;
layout(location = 2) in vec2 aLayerPair;
layout(location = 3) in vec3 aColor;
layout(location = 4) in float aSelected;

uniform mat4 uViewProj;
uniform float uLayerY[32];
uniform float uLayerOpacity[32];

out vec3 vColor;
out float vT;
out float vSelected;
out float vLayerAlpha;

void main() {
  int fromIdx = clamp(int(aLayerPair.x + 0.5), 0, 31);
  int toIdx = clamp(int(aLayerPair.y + 0.5), 0, 31);
  float y = mix(uLayerY[fromIdx] + 0.25, uLayerY[toIdx] + 0.25, aEnd);
  vColor = aColor;
  vT = aEnd * max(1.0, abs(uLayerY[toIdx] - uLayerY[fromIdx])) * 2.2;
  vSelected = aSelected;
  vLayerAlpha = max(min(uLayerOpacity[fromIdx], uLayerOpacity[toIdx]), aSelected > 0.5 ? 0.9 : 0.0);
  gl_Position = uViewProj * vec4(aXZ.x, y, aXZ.y, 1.0);
}
`;

const TETHER_FRAG_SRC = `#version 300 es
precision highp float;

in vec3 vColor;
in float vT;
in float vSelected;
in float vLayerAlpha;

out vec4 outColor;

void main() {
  if (vLayerAlpha <= 0.02) discard;
  if (vSelected < 0.5 && fract(vT) > 0.45) discard;
  float alpha = (vSelected > 0.5 ? 0.92 : 0.42) * vLayerAlpha;
  vec3 col = vSelected > 0.5 ? mix(vColor, vec3(1.0), 0.3) : vColor;
  outColor = vec4(col, alpha);
}
`;

const PARTICLE_VERT_SRC = `#version 300 es
precision highp float;

layout(location = 0) in vec2 aCorner;
layout(location = 1) in vec3 aWorldPos;
layout(location = 2) in vec3 aColor;
layout(location = 3) in vec2 aSizeAlpha;

uniform mat4 uViewProj;
uniform vec3 uCamRight;
uniform vec3 uCamUp;

out vec2 vCorner;
out vec3 vColor;
out float vAlpha;

void main() {
  float sz = aSizeAlpha.x;
  vec3 worldPos = aWorldPos + (uCamRight * aCorner.x + uCamUp * aCorner.y) * sz;
  vCorner = aCorner;
  vColor = aColor;
  vAlpha = aSizeAlpha.y;
  gl_Position = uViewProj * vec4(worldPos, 1.0);
}
`;

const PARTICLE_FRAG_SRC = `#version 300 es
precision highp float;

in vec2 vCorner;
in vec3 vColor;
in float vAlpha;

out vec4 outColor;

void main() {
  float r = length(vCorner);
  if (r > 1.0 || vAlpha <= 0.01) discard;
  float core = 1.0 - smoothstep(0.0, 0.55, r);
  float halo = 1.0 - smoothstep(0.35, 1.0, r);
  vec3 col = mix(vColor, vec3(1.0), core * 0.45);
  float alpha = clamp((halo * 0.65 + core * 0.55) * vAlpha, 0.0, 1.0);
  outColor = vec4(col, alpha);
}
`;

// ============================================================================
// SHARED UNIT GEOMETRIES (strictly CCW outward normals for gl.CULL_FACE)
// ============================================================================

function createUnitBoxGeometry(): { vertices: Float32Array; indices: Uint16Array } {
  // 24 vertices (pos x,y,z + normal x,y,z), all 6 faces CCW outward
  const v: number[] = [
    // Top (+Y): (v1-v0)x(v2-v0) = (+1,0,0)x(+1,0,-1) = (0,+1,0)
    -0.5, 0.5,  0.5, 0, 1, 0,
     0.5, 0.5,  0.5, 0, 1, 0,
     0.5, 0.5, -0.5, 0, 1, 0,
    -0.5, 0.5, -0.5, 0, 1, 0,
    // Bottom (-Y): (v1-v0)x(v2-v0) = (+1,0,0)x(+1,0,+1) = (0,-1,0)
    -0.5, -0.5, -0.5, 0, -1, 0,
     0.5, -0.5, -0.5, 0, -1, 0,
     0.5, -0.5,  0.5, 0, -1, 0,
    -0.5, -0.5,  0.5, 0, -1, 0,
    // Front (+Z)
    -0.5, -0.5,  0.5, 0, 0, 1,
     0.5, -0.5,  0.5, 0, 0, 1,
     0.5,  0.5,  0.5, 0, 0, 1,
    -0.5,  0.5,  0.5, 0, 0, 1,
    // Back (-Z)
     0.5, -0.5, -0.5, 0, 0, -1,
    -0.5, -0.5, -0.5, 0, 0, -1,
    -0.5,  0.5, -0.5, 0, 0, -1,
     0.5,  0.5, -0.5, 0, 0, -1,
    // Right (+X)
     0.5, -0.5,  0.5, 1, 0, 0,
     0.5, -0.5, -0.5, 1, 0, 0,
     0.5,  0.5, -0.5, 1, 0, 0,
     0.5,  0.5,  0.5, 1, 0, 0,
    // Left (-X)
    -0.5, -0.5, -0.5, -1, 0, 0,
    -0.5, -0.5,  0.5, -1, 0, 0,
    -0.5,  0.5,  0.5, -1, 0, 0,
    -0.5,  0.5, -0.5, -1, 0, 0,
  ];
  const idx: number[] = [];
  for (let face = 0; face < 6; face += 1) {
    const o = face * 4;
    idx.push(o, o + 1, o + 2, o, o + 2, o + 3);
  }
  return { vertices: new Float32Array(v), indices: new Uint16Array(idx) };
}

export function isWebGL2Supported(): boolean {
  if (typeof document === 'undefined') return false;
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl2', { antialias: true, alpha: false });
    if (!gl) return false;
    const ext = gl.getExtension?.('WEBGL_lose_context');
    ext?.loseContext?.();
    return true;
  } catch {
    return false;
  }
}

export interface Engine3DCallbacks {
  onContextLost?: (reason: string) => void;
  onContextRestored?: () => void;
  preserveDrawingBuffer?: boolean;
}

interface PlaneUniforms {
  viewProj: WebGLUniformLocation | null;
  layerY: WebGLUniformLocation | null;
  layerOpacity: WebGLUniformLocation | null;
  themeLight: WebGLUniformLocation | null;
  planeBaseColor: WebGLUniformLocation | null;
}

interface NodeUniforms {
  viewProj: WebGLUniformLocation | null;
  layerY: WebGLUniformLocation | null;
  layerOpacity: WebGLUniformLocation | null;
  nodeBodyColor: WebGLUniformLocation | null;
  selectedGlowColor: WebGLUniformLocation | null;
  themeLight: WebGLUniformLocation | null;
  alphaPass: WebGLUniformLocation | null;
  overlayActive: WebGLUniformLocation | null;
}

interface EdgeUniforms {
  viewProj: WebGLUniformLocation | null;
  layerY: WebGLUniformLocation | null;
  layerOpacity: WebGLUniformLocation | null;
  edgeSegments: WebGLUniformLocation | null;
}

interface TetherUniforms {
  viewProj: WebGLUniformLocation | null;
  layerY: WebGLUniformLocation | null;
  layerOpacity: WebGLUniformLocation | null;
}

interface ParticleUniforms {
  viewProj: WebGLUniformLocation | null;
  camRight: WebGLUniformLocation | null;
  camUp: WebGLUniformLocation | null;
}

/**
 * Native WebGL2 3D Renderer + Synchronized 2D HUD Canvas for InfraTwin Studio.
 */
export class Layer3DWebGLEngine {
  private readonly glCanvas: HTMLCanvasElement;
  private readonly hudCanvas: HTMLCanvasElement | null;
  private readonly gl: WebGL2RenderingContext;
  private readonly hudCtx: CanvasRenderingContext2D | null;
  private readonly callbacks: Engine3DCallbacks;

  private disposed = false;
  private contextLost = false;
  private rafId: number | null = null;
  private dirty = true;

  private width = 1;
  private height = 1;
  private dpr = 1;

  // Tracked GPU resources for deterministic zero-leak disposal
  private readonly programs: WebGLProgram[] = [];
  private readonly buffers: WebGLBuffer[] = [];
  private readonly vaos: WebGLVertexArrayObject[] = [];

  private planeProgram!: WebGLProgram;
  private nodeProgram!: WebGLProgram;
  private edgeProgram!: WebGLProgram;
  private tetherProgram!: WebGLProgram;
  private particleProgram: WebGLProgram | null = null;

  private planeLocs!: PlaneUniforms;
  private nodeLocs!: NodeUniforms;
  private edgeLocs!: EdgeUniforms;
  private tetherLocs!: TetherUniforms;
  private particleLocs: ParticleUniforms | null = null;

  private planeVao!: WebGLVertexArrayObject;
  private nodeVao!: WebGLVertexArrayObject;
  private edgeVao!: WebGLVertexArrayObject;
  private tetherVao!: WebGLVertexArrayObject;
  private particleVao: WebGLVertexArrayObject | null = null;

  private planeInstBuf!: WebGLBuffer;
  private nodeStaticBuf!: WebGLBuffer;
  private nodeVisualBuf!: WebGLBuffer;
  private edgeInstBuf!: WebGLBuffer;
  private tetherInstBuf!: WebGLBuffer;
  private particleInstBuf: WebGLBuffer | null = null;
  private particleCount = 0;
  private particleBufCapacity = 0;
  private spatialHeatSamples: HeatmapPlaneSample3D[] = [];
  private noDataNodeIds: ReadonlySet<string> | null = null;

  private planeCount = 0;
  private planeDataAsc = new Float32Array(0);
  private planeDataDesc = new Float32Array(0);
  private planeOrderInverted = false;

  private nodeCount = 0;
  private hasTranslucentNodes = false;
  private edgeCount = 0;
  private tetherCount = 0;
  private edgeSegments = 14;
  private nodeVisualData = new Float32Array(0);
  private nodeRuntimeColors: string[] = [];
  private nodeRuntimeBadges: (string | undefined)[] = [];
  private nodeRuntimeHighlighted: boolean[] = [];
  private nodeRuntimeUnknown: boolean[] = [];
  private nodeRuntimeSeverity: (string | undefined)[] = [];
  private overlayActive = false;

  private layerElevations = new Float32Array(LAYER3D_LIMITS.MAX_LAYERS);
  private layerOpacities = new Float32Array(LAYER3D_LIMITS.MAX_LAYERS).fill(1);
  private layerSpacingByKey = new Map<string, number>();

  private scene: ProjectedScene3D | null = null;
  private pickIndex: SpatialPickIndex3D | null = null;
  private cameraState: CameraState3D = {
    yaw: Math.PI * 0.25,
    pitch: 0.56,
    distance: 32,
    target: [0, 3, 0],
    orthoZoom: 16,
  };
  private cameraProjection: CameraProjection3D = 'perspective';
  private lastMatrices: CameraMatrices3D | null = null;
  private hoveredComponentId: string | null = null;
  private selectedComponentId: string | null = null;
  private selectedLayerKey: string | null = null;
  private graphDetail: GraphDetail = 'standard';
  private theme: ThemePalette3D;

  private telemetry: Scene3DTelemetry = {
    drawCalls: 0,
    renderedInstances: 0,
    renderedEdges: 0,
    renderedPlanes: 0,
    renderedLabels: 0,
    lastFrameMs: 0,
    sceneInitMs: 0,
    gpuBuffersAllocated: 0,
    gpuProgramsAllocated: 0,
    gpuVaosAllocated: 0,
  };

  private readonly onWebGLContextLostBound: (ev: Event) => void;
  private readonly onWebGLContextRestoredBound: () => void;

  constructor(
    glCanvas: HTMLCanvasElement,
    hudCanvas: HTMLCanvasElement | null,
    callbacks: Engine3DCallbacks = {}
  ) {
    const tInit0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    this.glCanvas = glCanvas;
    this.hudCanvas = hudCanvas;
    this.callbacks = callbacks;
    this.theme = readThemePaletteFromDom();

    const gl = glCanvas.getContext('webgl2', {
      antialias: true,
      alpha: false,
      depth: true,
      powerPreference: 'high-performance',
      preserveDrawingBuffer: Boolean(callbacks.preserveDrawingBuffer ?? false),
    });
    if (!gl) {
      throw new Error('WEBGL2_UNSUPPORTED');
    }
    this.gl = gl;
    this.hudCtx = hudCanvas ? hudCanvas.getContext('2d') : null;

    this.onWebGLContextLostBound = (ev: Event) => {
      ev.preventDefault();
      this.contextLost = true;
      if (this.rafId !== null) {
        cancelAnimationFrame(this.rafId);
        this.rafId = null;
      }
      this.callbacks.onContextLost?.('WEBGL_CONTEXT_LOST');
    };
    this.onWebGLContextRestoredBound = () => {
      if (this.disposed) return;
      this.contextLost = false;
      this.vaos.length = 0;
      this.buffers.length = 0;
      this.programs.length = 0;
      try {
        this.initPipeline();
        this.gl.viewport(
          0,
          0,
          this.gl.drawingBufferWidth || this.glCanvas.width,
          this.gl.drawingBufferHeight || this.glCanvas.height
        );
        if (this.scene) {
          this.uploadSceneBuffers(this.scene);
        }
        this.updateResourceCounts();
        this.callbacks.onContextRestored?.();
        this.requestRender();
      } catch (err) {
        this.contextLost = true;
        this.callbacks.onContextLost?.(
          err instanceof Error ? err.message : 'WEBGL_CONTEXT_LOST'
        );
      }
    };

    glCanvas.addEventListener('webglcontextlost', this.onWebGLContextLostBound, false);
    glCanvas.addEventListener('webglcontextrestored', this.onWebGLContextRestoredBound, false);

    try {
      this.initPipeline();
    } catch (err) {
      this.dispose();
      throw err;
    }

    const tInit1 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    this.telemetry.sceneInitMs = Math.max(0, tInit1 - tInit0);
    this.updateResourceCounts();
  }

  private compileShader(type: number, source: string): WebGLShader {
    const { gl } = this;
    const shader = gl.createShader(type);
    if (!shader) throw new Error('Failed to allocate WebGL shader.');
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      const log = gl.getShaderInfoLog(shader) || 'Unknown GLSL compile error';
      gl.deleteShader(shader);
      throw new Error(`GLSL shader compile failed: ${log}`);
    }
    return shader;
  }

  private createProgram(vertSrc: string, fragSrc: string): WebGLProgram {
    const { gl } = this;
    const vs = this.compileShader(gl.VERTEX_SHADER, vertSrc);
    let fs: WebGLShader;
    try {
      fs = this.compileShader(gl.FRAGMENT_SHADER, fragSrc);
    } catch (err) {
      gl.deleteShader(vs);
      throw err;
    }
    const program = gl.createProgram();
    if (!program) {
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      throw new Error('Failed to allocate WebGL program.');
    }
    gl.attachShader(program, vs);
    gl.attachShader(program, fs);
    gl.linkProgram(program);
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      const log = gl.getProgramInfoLog(program) || 'Unknown GLSL link error';
      gl.deleteProgram(program);
      throw new Error(`GLSL program link failed: ${log}`);
    }
    this.programs.push(program);
    return program;
  }

  private allocBuffer(): WebGLBuffer {
    const buf = this.gl.createBuffer();
    if (!buf) throw new Error('Failed to allocate WebGL buffer.');
    this.buffers.push(buf);
    return buf;
  }

  private allocVao(): WebGLVertexArrayObject {
    const vao = this.gl.createVertexArray();
    if (!vao) throw new Error('Failed to allocate WebGL VAO.');
    this.vaos.push(vao);
    return vao;
  }

  private initPipeline(): void {
    const { gl } = this;

    this.planeProgram = this.createProgram(PLANE_VERT_SRC, PLANE_FRAG_SRC);
    this.nodeProgram = this.createProgram(NODE_VERT_SRC, NODE_FRAG_SRC);
    this.edgeProgram = this.createProgram(EDGE_VERT_SRC, EDGE_FRAG_SRC);
    this.tetherProgram = this.createProgram(TETHER_VERT_SRC, TETHER_FRAG_SRC);
    this.particleProgram = null;
    this.particleLocs = null;
    this.particleVao = null;
    this.particleInstBuf = null;
    this.particleBufCapacity = 0;

    // Cache all uniform locations once (0 string lookups per frame)
    this.planeLocs = {
      viewProj: gl.getUniformLocation(this.planeProgram, 'uViewProj'),
      layerY: gl.getUniformLocation(this.planeProgram, 'uLayerY'),
      layerOpacity: gl.getUniformLocation(this.planeProgram, 'uLayerOpacity'),
      themeLight: gl.getUniformLocation(this.planeProgram, 'uThemeLight'),
      planeBaseColor: gl.getUniformLocation(this.planeProgram, 'uPlaneBaseColor'),
    };
    this.nodeLocs = {
      viewProj: gl.getUniformLocation(this.nodeProgram, 'uViewProj'),
      layerY: gl.getUniformLocation(this.nodeProgram, 'uLayerY'),
      layerOpacity: gl.getUniformLocation(this.nodeProgram, 'uLayerOpacity'),
      nodeBodyColor: gl.getUniformLocation(this.nodeProgram, 'uNodeBodyColor'),
      selectedGlowColor: gl.getUniformLocation(this.nodeProgram, 'uSelectedGlowColor'),
      themeLight: gl.getUniformLocation(this.nodeProgram, 'uThemeLight'),
      alphaPass: gl.getUniformLocation(this.nodeProgram, 'uAlphaPass'),
      overlayActive: gl.getUniformLocation(this.nodeProgram, 'uOverlayActive'),
    };
    this.edgeLocs = {
      viewProj: gl.getUniformLocation(this.edgeProgram, 'uViewProj'),
      layerY: gl.getUniformLocation(this.edgeProgram, 'uLayerY'),
      layerOpacity: gl.getUniformLocation(this.edgeProgram, 'uLayerOpacity'),
      edgeSegments: gl.getUniformLocation(this.edgeProgram, 'uEdgeSegments'),
    };
    this.tetherLocs = {
      viewProj: gl.getUniformLocation(this.tetherProgram, 'uViewProj'),
      layerY: gl.getUniformLocation(this.tetherProgram, 'uLayerY'),
      layerOpacity: gl.getUniformLocation(this.tetherProgram, 'uLayerOpacity'),
    };

    // 1. Layer Planes VAO
    this.planeVao = this.allocVao();
    gl.bindVertexArray(this.planeVao);
    const quadVerts = new Float32Array([-1, -1, 1, -1, 1, 1, -1, 1]);
    const quadIdx = new Uint16Array([0, 1, 2, 0, 2, 3]);
    const quadVbo = this.allocBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, quadVbo);
    gl.bufferData(gl.ARRAY_BUFFER, quadVerts, gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);

    const quadIbo = this.allocBuffer();
    gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, quadIbo);
    gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, quadIdx, gl.STATIC_DRAW);

    // Per-plane instance buffer: 12 floats (layerIdx[1], centerXZ[2], halfExtXZ[2], color[3], flags[4])
    this.planeInstBuf = this.allocBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.planeInstBuf);
    gl.bufferData(gl.ARRAY_BUFFER, 12 * 4, gl.DYNAMIC_DRAW);
    const pStride = 12 * 4;
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 1, gl.FLOAT, false, pStride, 0);
    gl.vertexAttribDivisor(1, 1);
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 2, gl.FLOAT, false, pStride, 4);
    gl.vertexAttribDivisor(2, 1);
    gl.enableVertexAttribArray(3);
    gl.vertexAttribPointer(3, 2, gl.FLOAT, false, pStride, 12);
    gl.vertexAttribDivisor(3, 1);
    gl.enableVertexAttribArray(4);
    gl.vertexAttribPointer(4, 3, gl.FLOAT, false, pStride, 20);
    gl.vertexAttribDivisor(4, 1);
    gl.enableVertexAttribArray(5);
    gl.vertexAttribPointer(5, 4, gl.FLOAT, false, pStride, 32);
    gl.vertexAttribDivisor(5, 1);

    // 2. Component Blocks VAO
    this.nodeVao = this.allocVao();
    gl.bindVertexArray(this.nodeVao);
    const box = createUnitBoxGeometry();
    const boxVbo = this.allocBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, boxVbo);
    gl.bufferData(gl.ARRAY_BUFFER, box.vertices, gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 6 * 4, 0);
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 3, gl.FLOAT, false, 6 * 4, 3 * 4);

    const boxIbo = this.allocBuffer();
    gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, boxIbo);
    gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, box.indices, gl.STATIC_DRAW);

    // Static node geometry buffer: 6 floats (baseXZ[2], scale[3], layerIdx[1])
    this.nodeStaticBuf = this.allocBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.nodeStaticBuf);
    gl.bufferData(gl.ARRAY_BUFFER, 6 * 4, gl.DYNAMIC_DRAW);
    const nsStride = 6 * 4;
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 2, gl.FLOAT, false, nsStride, 0);
    gl.vertexAttribDivisor(2, 1);
    gl.enableVertexAttribArray(3);
    gl.vertexAttribPointer(3, 3, gl.FLOAT, false, nsStride, 8);
    gl.vertexAttribDivisor(3, 1);
    gl.enableVertexAttribArray(4);
    gl.vertexAttribPointer(4, 1, gl.FLOAT, false, nsStride, 20);
    gl.vertexAttribDivisor(4, 1);

    // Visual node attribute buffer: 7 floats (accent[3], flags[4]) - patched incrementally on selection/overlay
    this.nodeVisualBuf = this.allocBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.nodeVisualBuf);
    gl.bufferData(gl.ARRAY_BUFFER, 7 * 4, gl.DYNAMIC_DRAW);
    const nvStride = 7 * 4;
    gl.enableVertexAttribArray(5);
    gl.vertexAttribPointer(5, 3, gl.FLOAT, false, nvStride, 0);
    gl.vertexAttribDivisor(5, 1);
    gl.enableVertexAttribArray(6);
    gl.vertexAttribPointer(6, 4, gl.FLOAT, false, nvStride, 12);
    gl.vertexAttribDivisor(6, 1);

    // 3. Edges Batched Bezier VAO (uses gl_VertexID + uEdgeSegments — no template VBO needed)
    this.edgeVao = this.allocVao();
    gl.bindVertexArray(this.edgeVao);
    // Per-edge instance buffer: 13 floats (srcXZ[2], dstXZ[2], layerPair[2], color[3], flags[4])
    this.edgeInstBuf = this.allocBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.edgeInstBuf);
    gl.bufferData(gl.ARRAY_BUFFER, 13 * 4, gl.DYNAMIC_DRAW);
    const eStride = 13 * 4;
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 2, gl.FLOAT, false, eStride, 0);
    gl.vertexAttribDivisor(1, 1);
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 2, gl.FLOAT, false, eStride, 8);
    gl.vertexAttribDivisor(2, 1);
    gl.enableVertexAttribArray(3);
    gl.vertexAttribPointer(3, 2, gl.FLOAT, false, eStride, 16);
    gl.vertexAttribDivisor(3, 1);
    gl.enableVertexAttribArray(4);
    gl.vertexAttribPointer(4, 3, gl.FLOAT, false, eStride, 24);
    gl.vertexAttribDivisor(4, 1);
    gl.enableVertexAttribArray(5);
    gl.vertexAttribPointer(5, 4, gl.FLOAT, false, eStride, 36);
    gl.vertexAttribDivisor(5, 1);

    // 4. Multi-layer Vertical Tethers VAO
    this.tetherVao = this.allocVao();
    gl.bindVertexArray(this.tetherVao);
    const tetherTpl = new Float32Array([0, 1]);
    const tetherVbo = this.allocBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, tetherVbo);
    gl.bufferData(gl.ARRAY_BUFFER, tetherTpl, gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 1, gl.FLOAT, false, 0, 0);

    // Per-tether instance buffer: 8 floats (xz[2], layerPair[2], color[3], selected[1])
    this.tetherInstBuf = this.allocBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.tetherInstBuf);
    gl.bufferData(gl.ARRAY_BUFFER, 8 * 4, gl.DYNAMIC_DRAW);
    const tStride = 8 * 4;
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 2, gl.FLOAT, false, tStride, 0);
    gl.vertexAttribDivisor(1, 1);
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 2, gl.FLOAT, false, tStride, 8);
    gl.vertexAttribDivisor(2, 1);
    gl.enableVertexAttribArray(3);
    gl.vertexAttribPointer(3, 3, gl.FLOAT, false, tStride, 16);
    gl.vertexAttribDivisor(3, 1);
    gl.enableVertexAttribArray(4);
    gl.vertexAttribPointer(4, 1, gl.FLOAT, false, tStride, 28);
    gl.vertexAttribDivisor(4, 1);

    gl.bindVertexArray(null);
    gl.enable(gl.DEPTH_TEST);
    gl.depthFunc(gl.LEQUAL);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
    gl.cullFace(gl.BACK);
  }

  private updateResourceCounts(): void {
    this.telemetry.gpuBuffersAllocated = this.buffers.length;
    this.telemetry.gpuProgramsAllocated = this.programs.length;
    this.telemetry.gpuVaosAllocated = this.vaos.length;
  }

  private recomputeHasTranslucentNodes(): void {
    if (!this.scene || this.nodeCount === 0) {
      this.hasTranslucentNodes = false;
      return;
    }
    for (let i = 0; i < this.nodeCount; i += 1) {
      const n = this.scene.nodes[i];
      const layerAlpha =
        n.layerIndex >= 0 && n.layerIndex < LAYER3D_LIMITS.MAX_LAYERS
          ? this.layerOpacities[n.layerIndex]
          : 1;
      const hasVisualSlice = this.nodeVisualData.length >= (i + 1) * 7;
      const baseAlpha = hasVisualSlice ? this.nodeVisualData[i * 7 + 3] : n.opacity;
      const isSelected = hasVisualSlice
        ? this.nodeVisualData[i * 7 + 4] > 0.5
        : n.isSelected || n.componentId === this.selectedComponentId;
      const eff = clamp(baseAlpha * Math.max(layerAlpha, isSelected ? 0.95 : 0), 0, 1);
      if (eff > 0.02 && eff < 0.98) {
        this.hasTranslucentNodes = true;
        return;
      }
    }
    this.hasTranslucentNodes = false;
  }

  resize(width: number, height: number, dpr = typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1): void {
    if (this.disposed) return;
    const safeW = Math.max(1, Math.floor(width));
    const safeH = Math.max(1, Math.floor(height));
    const safeDpr = Math.min(2, Math.max(1, dpr));
    if (safeW === this.width && safeH === this.height && safeDpr === this.dpr) return;

    this.width = safeW;
    this.height = safeH;
    this.dpr = safeDpr;

    this.glCanvas.width = Math.round(safeW * safeDpr);
    this.glCanvas.height = Math.round(safeH * safeDpr);
    if (this.hudCanvas) {
      this.hudCanvas.width = Math.round(safeW * safeDpr);
      this.hudCanvas.height = Math.round(safeH * safeDpr);
    }
    if (!this.contextLost) {
      this.gl.viewport(
        0,
        0,
        this.gl.drawingBufferWidth || this.glCanvas.width,
        this.gl.drawingBufferHeight || this.glCanvas.height
      );
    }
    this.requestRender();
  }

  setTheme(theme: ThemePalette3D): void {
    this.theme = theme;
    this.requestRender();
  }

  setGraphDetail(detail: GraphDetail): void {
    if (this.graphDetail === detail) return;
    this.graphDetail = detail;
    this.requestRender();
  }

  setCamera(state: CameraState3D, projection: CameraProjection3D): void {
    this.cameraState = {
      ...state,
      target: [state.target[0], state.target[1], state.target[2]],
    };
    this.cameraProjection = projection;
    this.requestRender();
  }

  getLayerElevations(): Float32Array {
    return new Float32Array(this.layerElevations);
  }

  private ensureParticlePipeline(): void {
    if (this.particleProgram && this.particleVao && this.particleInstBuf) return;
    const { gl } = this;
    this.particleProgram = this.createProgram(PARTICLE_VERT_SRC, PARTICLE_FRAG_SRC);
    this.particleLocs = {
      viewProj: gl.getUniformLocation(this.particleProgram, 'uViewProj'),
      camRight: gl.getUniformLocation(this.particleProgram, 'uCamRight'),
      camUp: gl.getUniformLocation(this.particleProgram, 'uCamUp'),
    };
    this.particleVao = this.allocVao();
    gl.bindVertexArray(this.particleVao);
    const pQuadVerts = new Float32Array([-1, -1, 1, -1, 1, 1, -1, -1, 1, 1, -1, 1]);
    const pQuadVbo = this.allocBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, pQuadVbo);
    gl.bufferData(gl.ARRAY_BUFFER, pQuadVerts, gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);
    gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);

    this.particleInstBuf = this.allocBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, this.particleInstBuf);
    gl.bufferData(gl.ARRAY_BUFFER, 8 * 4, gl.DYNAMIC_DRAW);
    this.particleBufCapacity = 1;
    const partStride = 8 * 4;
    gl.enableVertexAttribArray(1);
    gl.vertexAttribPointer(1, 3, gl.FLOAT, false, partStride, 0);
    gl.vertexAttribDivisor(1, 1);
    gl.enableVertexAttribArray(2);
    gl.vertexAttribPointer(2, 3, gl.FLOAT, false, partStride, 12);
    gl.vertexAttribDivisor(2, 1);
    gl.enableVertexAttribArray(3);
    gl.vertexAttribPointer(3, 2, gl.FLOAT, false, partStride, 24);
    gl.vertexAttribDivisor(3, 1);
    gl.bindVertexArray(null);
    this.updateResourceCounts();
  }

  /**
   * Uploads preallocated GPU-instanced particle buffer (8 floats per particle: x,y,z, r,g,b, size, alpha).
   * Strictly presentation-only: particle rendering never feeds back into simulation state.
   */
  uploadParticles(data: Float32Array, count: number): void {
    if (this.disposed || this.contextLost) return;
    const safeCount = Math.max(0, Math.min(count, Math.floor(data.length / 8)));
    this.particleCount = safeCount;
    if (safeCount > 0) {
      this.ensureParticlePipeline();
      const { gl } = this;
      gl.bindBuffer(gl.ARRAY_BUFFER, this.particleInstBuf);
      const slice = data.subarray(0, safeCount * 8);
      if (safeCount > this.particleBufCapacity) {
        gl.bufferData(gl.ARRAY_BUFFER, slice, gl.DYNAMIC_DRAW);
        this.particleBufCapacity = safeCount;
      } else {
        gl.bufferSubData(gl.ARRAY_BUFFER, 0, slice);
      }
      gl.bindBuffer(gl.ARRAY_BUFFER, null);
    }
    this.requestRender();
  }

  /**
   * Configures Playground visual HUD overlays (spatial plane heatmap aid, No-Data markers).
   */
  setPlaygroundOverlays(opts: {
    spatialHeatSamples?: HeatmapPlaneSample3D[];
    noDataNodeIds?: ReadonlySet<string> | null;
  }): void {
    if (this.disposed) return;
    if (opts.spatialHeatSamples !== undefined) {
      this.spatialHeatSamples = opts.spatialHeatSamples;
    }
    if (opts.noDataNodeIds !== undefined) {
      this.noDataNodeIds = opts.noDataNodeIds;
    }
    this.requestRender();
  }

  /**
   * Uploads full projected scene topology to GPU buffers.
   * Stores scene state even during context loss so `webglcontextrestored` restores latest topology.
   */
  uploadScene(scene: ProjectedScene3D): void {
    if (this.disposed) return;
    this.scene = scene;
    this.pickIndex = new SpatialPickIndex3D(scene.nodes);

    // Sync selection & prune stale hover so deselected components never remain stuck highlighted
    const sceneSelected = scene.nodes.find((n) => n.isSelected)?.componentId ?? null;
    this.selectedComponentId = sceneSelected;
    if (
      this.hoveredComponentId &&
      !scene.instanceIndicesByComponentId.has(this.hoveredComponentId)
    ) {
      this.hoveredComponentId = null;
    }
    this.selectedLayerKey = scene.layers.find((l) => l.isSelected)?.key ?? null;

    this.layerSpacingByKey.clear();
    for (const layer of scene.layers) {
      this.layerSpacingByKey.set(layer.key, layer.spacingScale);
    }

    if (this.contextLost) return;
    this.uploadSceneBuffers(scene);
    this.requestRender();
  }

  private buildPlaneInstanceBuffers(scene: ProjectedScene3D): void {
    if (scene.viewMode === 'flattened') {
      // Single unified base plane at Y = 0 (no N-fold coincident overdraw or colliding labels)
      this.planeCount = scene.layers.length > 0 ? 1 : 0;
      const baseLayer = scene.layers[0];
      const planeData = new Float32Array(12);
      if (baseLayer) {
        const rgb = parseColorToRgb01(this.theme.accentCss);
        planeData[0] = baseLayer.layerIndex;
        planeData[1] = scene.bounds.centerX;
        planeData[2] = scene.bounds.centerZ;
        planeData[3] = scene.bounds.planeHalfWidth;
        planeData[4] = scene.bounds.planeHalfDepth;
        planeData[5] = rgb[0];
        planeData[6] = rgb[1];
        planeData[7] = rgb[2];
        planeData[8] = 1; // showGrid
        planeData[9] = 1; // showBorder
        planeData[10] = 0;
        planeData[11] = 1;
      }
      this.planeDataAsc = planeData;
      this.planeDataDesc = planeData;
      this.planeOrderInverted = false;
      return;
    }

    const count = scene.layers.length;
    this.planeCount = count;
    const asc = new Float32Array(Math.max(1, count) * 12);
    const desc = new Float32Array(Math.max(1, count) * 12);
    for (let i = 0; i < count; i += 1) {
      const layer = scene.layers[i];
      const rgb = parseColorToRgb01(layer.color);
      const isSelected = layer.key === this.selectedLayerKey || layer.isSelected || layer.isIsolated;
      const writeAt = (target: Float32Array, slot: number) => {
        const off = slot * 12;
        target[off] = layer.layerIndex;
        target[off + 1] = scene.bounds.centerX;
        target[off + 2] = scene.bounds.centerZ;
        target[off + 3] = scene.bounds.planeHalfWidth;
        target[off + 4] = scene.bounds.planeHalfDepth;
        target[off + 5] = rgb[0];
        target[off + 6] = rgb[1];
        target[off + 7] = rgb[2];
        target[off + 8] = layer.showGrid ? 1 : 0;
        target[off + 9] = layer.showBorder ? 1 : 0;
        target[off + 10] = isSelected ? 1 : 0;
        target[off + 11] = layer.visibility === 'hidden' ? 0 : 1;
      };
      writeAt(asc, i);
      writeAt(desc, count - 1 - i);
    }
    this.planeDataAsc = asc;
    this.planeDataDesc = desc;
    this.planeOrderInverted = false;
  }

  private uploadSceneBuffers(scene: ProjectedScene3D): void {
    const { gl } = this;

    // Layer elevations & opacities uniforms
    this.layerElevations.fill(0);
    this.layerOpacities.fill(1);
    for (const layer of scene.layers) {
      if (layer.layerIndex >= 0 && layer.layerIndex < LAYER3D_LIMITS.MAX_LAYERS) {
        this.layerElevations[layer.layerIndex] = layer.elevationY;
        this.layerOpacities[layer.layerIndex] = layer.opacity;
      }
    }

    // 1. Upload Layer Planes
    this.buildPlaneInstanceBuffers(scene);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.planeInstBuf);
    gl.bufferData(gl.ARRAY_BUFFER, this.planeDataAsc, gl.DYNAMIC_DRAW);

    // 2. Upload Component Nodes (static + visual buffers)
    this.nodeCount = scene.nodes.length;
    this.overlayActive = scene.nodes.some((n) => Boolean(n.overlaySeverity || n.overlayBadge));
    const staticData = new Float32Array(Math.max(1, this.nodeCount) * 6);
    this.nodeVisualData = new Float32Array(Math.max(1, this.nodeCount) * 7);
    this.nodeRuntimeColors = new Array<string>(this.nodeCount);
    this.nodeRuntimeBadges = new Array<string | undefined>(this.nodeCount);
    this.nodeRuntimeHighlighted = new Array<boolean>(this.nodeCount);
    this.nodeRuntimeUnknown = new Array<boolean>(this.nodeCount);
    this.nodeRuntimeSeverity = new Array<string | undefined>(this.nodeCount);

    for (let i = 0; i < this.nodeCount; i += 1) {
      const n = scene.nodes[i];
      const sOff = i * 6;
      staticData[sOff] = n.x;
      staticData[sOff + 1] = n.z;
      staticData[sOff + 2] = n.scaleX;
      staticData[sOff + 3] = n.scaleY;
      staticData[sOff + 4] = n.scaleZ;
      staticData[sOff + 5] = n.layerIndex;

      this.nodeRuntimeColors[i] = n.accentColor;
      this.nodeRuntimeBadges[i] = n.overlayBadge;
      this.nodeRuntimeHighlighted[i] = n.isHighlighted;
      this.nodeRuntimeUnknown[i] = this.overlayActive && n.overlaySeverity === 'unknown';
      this.nodeRuntimeSeverity[i] = n.overlaySeverity;
      this.writeNodeVisualSlice(i, n);
    }
    gl.bindBuffer(gl.ARRAY_BUFFER, this.nodeStaticBuf);
    gl.bufferData(gl.ARRAY_BUFFER, staticData, gl.DYNAMIC_DRAW);
    gl.bindBuffer(gl.ARRAY_BUFFER, this.nodeVisualBuf);
    gl.bufferData(gl.ARRAY_BUFFER, this.nodeVisualData, gl.DYNAMIC_DRAW);

    // 3. Upload Batched Edges
    this.edgeCount = scene.edges.length;
    const edgeData = new Float32Array(Math.max(1, this.edgeCount) * 13);
    for (let i = 0; i < this.edgeCount; i += 1) {
      const e = scene.edges[i];
      const sn = scene.nodes[e.sourceInstanceIndex];
      const dn = scene.nodes[e.targetInstanceIndex];
      const rgb = parseColorToRgb01(e.color);
      const off = i * 13;
      edgeData[off] = sn.x;
      edgeData[off + 1] = sn.z;
      edgeData[off + 2] = dn.x;
      edgeData[off + 3] = dn.z;
      edgeData[off + 4] = e.sourceLayerIndex;
      edgeData[off + 5] = e.targetLayerIndex;
      edgeData[off + 6] = rgb[0];
      edgeData[off + 7] = rgb[1];
      edgeData[off + 8] = rgb[2];
      edgeData[off + 9] = e.opacity;
      edgeData[off + 10] = e.dashed ? 1 : 0;
      edgeData[off + 11] = e.isHighlighted ? 1 : 0;
      edgeData[off + 12] = e.isInterLayer ? 1 : 0;
    }
    gl.bindBuffer(gl.ARRAY_BUFFER, this.edgeInstBuf);
    gl.bufferData(gl.ARRAY_BUFFER, edgeData, gl.DYNAMIC_DRAW);

    // 4. Upload Multi-layer Tethers
    this.tetherCount = scene.tethers.length;
    const tetherData = new Float32Array(Math.max(1, this.tetherCount) * 8);
    for (let i = 0; i < this.tetherCount; i += 1) {
      const t = scene.tethers[i];
      const rgb = parseColorToRgb01(t.color);
      const off = i * 8;
      tetherData[off] = t.x;
      tetherData[off + 1] = t.z;
      tetherData[off + 2] = t.fromLayerIndex;
      tetherData[off + 3] = t.toLayerIndex;
      tetherData[off + 4] = rgb[0];
      tetherData[off + 5] = rgb[1];
      tetherData[off + 6] = rgb[2];
      tetherData[off + 7] = t.isSelected ? 1 : 0;
    }
    gl.bindBuffer(gl.ARRAY_BUFFER, this.tetherInstBuf);
    gl.bufferData(gl.ARRAY_BUFFER, tetherData, gl.DYNAMIC_DRAW);

    this.recomputeHasTranslucentNodes();
  }

  private writeNodeVisualSlice(index: number, node: ProjectedNodeInstance3D): void {
    const color = this.nodeRuntimeColors[index] ?? node.accentColor;
    const rgb = parseColorToRgb01(color);
    const vOff = index * 7;
    const isSelected = node.componentId === this.selectedComponentId;
    const isHovered = node.componentId === this.hoveredComponentId;
    const isHighlighted = this.nodeRuntimeHighlighted[index] ?? node.isHighlighted;
    const isSecondaryRep = node.membershipRole === 'secondary' && !node.isExternalAnchor;
    this.nodeVisualData[vOff] = rgb[0];
    this.nodeVisualData[vOff + 1] = rgb[1];
    this.nodeVisualData[vOff + 2] = rgb[2];
    this.nodeVisualData[vOff + 3] = isSecondaryRep
      ? isSelected
        ? 1.0
        : isHovered
          ? Math.max(node.opacity, 0.82)
          : Math.min(node.opacity, 0.54)
      : node.opacity;
    this.nodeVisualData[vOff + 4] = isSelected ? 1 : 0;
    this.nodeVisualData[vOff + 5] = isHovered || isHighlighted ? 1 : 0;
    this.nodeVisualData[vOff + 6] =
      this.overlayActive && this.nodeRuntimeUnknown[index]
        ? -1
        : isSecondaryRep
          ? 3
          : node.representationCount > 1
            ? 2
            : node.isGhost
              ? 0.5
              : 1;
  }

  /**
   * O(L) fast uniform update for Explode Factor & per-layer spacing without rebuilding GPU VBOs
   * and without mutating React-memoized `this.scene.layers` objects!
   */
  updateExplodeFactorFast(
    viewMode: ViewMode3D,
    explodeFactor: number,
    isolatedLayerKey: string | null,
    spacingOverrides?: Record<string, number>
  ): void {
    if (!this.scene || this.disposed) return;
    if (spacingOverrides) {
      for (const layer of this.scene.layers) {
        const nextScale = spacingOverrides[layer.key];
        this.layerSpacingByKey.set(
          layer.key,
          nextScale !== undefined ? clamp(nextScale, 0.25, 3.0) : 1.0
        );
      }
    }
    const layerInputs = this.scene.layers.map((layer) => ({
      key: layer.key,
      spacingScale: this.layerSpacingByKey.get(layer.key) ?? layer.spacingScale,
      isIsolated: layer.isIsolated,
    }));
    this.layerElevations = computeLayerElevations({
      layers: layerInputs,
      viewMode,
      explodeFactor,
      isolatedLayerKey,
    });
    this.requestRender();
  }

  /**
   * O(L) fast uniform update for layer opacity without rebuilding geometry or mutating `this.scene.layers`.
   * Preserves isolated-mode softening and hidden planes cleanly.
   */
  updateLayerOpacitiesFast(
    layerOpacity: Record<string, number>,
    sharedLayerOpacity?: Record<string, number>
  ): void {
    if (!this.scene || this.disposed) return;
    const isIsolatedMode = this.scene.viewMode === 'isolated';
    for (const layer of this.scene.layers) {
      if (layer.layerIndex < 0 || layer.layerIndex >= LAYER3D_LIMITS.MAX_LAYERS) continue;
      if (layer.visibility === 'hidden') {
        this.layerOpacities[layer.layerIndex] = 0;
        continue;
      }
      const configured = layerOpacity[layer.key] ?? sharedLayerOpacity?.[layer.key];
      let next =
        configured !== undefined
          ? clamp(configured, 0.05, 1)
          : layer.visibility === 'ghost'
            ? 0.28
            : 1;
      if (isIsolatedMode) {
        if (layer.isIsolated) {
          next = Math.max(next, 0.92);
        } else {
          next = Math.min(next, layer.opacity);
        }
      }
      this.layerOpacities[layer.layerIndex] = next;
    }
    this.recomputeHasTranslucentNodes();
    this.requestRender();
  }

  /**
   * Fast visual-only update for selected layer ring without rebuilding node/edge topology buffers.
   */
  updateSelectedLayerFast(selectedLayerKey: string | null): void {
    if (!this.scene || this.disposed || this.contextLost) return;
    if (this.selectedLayerKey === selectedLayerKey) return;
    this.selectedLayerKey = selectedLayerKey;
    this.buildPlaneInstanceBuffers(this.scene);
    this.gl.bindBuffer(this.gl.ARRAY_BUFFER, this.planeInstBuf);
    this.gl.bufferData(
      this.gl.ARRAY_BUFFER,
      this.planeOrderInverted ? this.planeDataDesc : this.planeDataAsc,
      this.gl.DYNAMIC_DRAW
    );
    this.requestRender();
  }

  /**
   * Fast appearance-only overlay update via `gl.bufferSubData` on `nodeVisualBuf` without rebuilding
   * static geometry, spatial pick index, or edge topology.
   */
  updateOverlayVisualsFast(
    overlayEval: OverlayEvaluationResult | null,
    highlightedNodeIds?: ReadonlySet<string> | null
  ): void {
    if (!this.scene || this.disposed || this.contextLost) return;
    this.overlayActive = Boolean(overlayEval);
    if (this.nodeCount === 0) {
      this.requestRender();
      return;
    }
    const layerColorByIdx = new Map<number, string>();
    for (const l of this.scene.layers) {
      layerColorByIdx.set(l.layerIndex, l.color);
    }
    for (let i = 0; i < this.nodeCount; i += 1) {
      const n = this.scene.nodes[i];
      const ov = overlayEval?.nodes.get(n.componentId);
      this.nodeRuntimeColors[i] = ov?.borderColor ?? layerColorByIdx.get(n.layerIndex) ?? n.accentColor;
      this.nodeRuntimeBadges[i] = ov ? sanitizeLabelText(ov.badgeText || ov.badgeIconTag, 22) : undefined;
      this.nodeRuntimeHighlighted[i] = Boolean(highlightedNodeIds?.has(n.componentId));
      this.nodeRuntimeUnknown[i] = Boolean(overlayEval && (!ov || ov.isUnknown || ov.severity === 'unknown'));
      this.nodeRuntimeSeverity[i] = ov?.severity;
      this.writeNodeVisualSlice(i, n);
    }
    const { gl } = this;
    gl.bindBuffer(gl.ARRAY_BUFFER, this.nodeVisualBuf);
    gl.bufferSubData(gl.ARRAY_BUFFER, 0, this.nodeVisualData);
    this.recomputeHasTranslucentNodes();
    this.requestRender();
  }

  /**
   * O(k) incremental GPU visual patch for selection/hover (highlights ALL multi-layer representations
   * of the selected or hovered component via `gl.bufferSubData`).
   */
  updateInteractionHighlightFast(
    selectedComponentId: string | null,
    hoveredComponentId: string | null
  ): void {
    if (!this.scene || this.disposed || this.contextLost) return;
    if (
      this.selectedComponentId === selectedComponentId &&
      this.hoveredComponentId === hoveredComponentId
    ) {
      return;
    }

    const dirtyIds = new Set<string>();
    if (this.selectedComponentId) dirtyIds.add(this.selectedComponentId);
    if (this.hoveredComponentId) dirtyIds.add(this.hoveredComponentId);
    if (selectedComponentId) dirtyIds.add(selectedComponentId);
    if (hoveredComponentId) dirtyIds.add(hoveredComponentId);

    this.selectedComponentId = selectedComponentId;
    this.hoveredComponentId = hoveredComponentId;

    const { gl } = this;
    gl.bindBuffer(gl.ARRAY_BUFFER, this.nodeVisualBuf);
    for (const cid of dirtyIds) {
      const indices = this.scene.instanceIndicesByComponentId.get(cid);
      if (!indices) continue;
      for (const idx of indices) {
        this.writeNodeVisualSlice(idx, this.scene.nodes[idx]);
        const byteOffset = idx * 7 * 4;
        gl.bufferSubData(
          gl.ARRAY_BUFFER,
          byteOffset,
          this.nodeVisualData.subarray(idx * 7, idx * 7 + 7)
        );
      }
    }
    this.recomputeHasTranslucentNodes();
    this.requestRender();
  }

  getElevations(): Float32Array {
    return this.layerElevations;
  }

  pickAtClientOffset(offsetX: number, offsetY: number): {
    node: ProjectedNodeInstance3D | null;
    layerKey: string | null;
  } {
    if (!this.scene || !this.lastMatrices || !this.pickIndex) {
      return { node: null, layerKey: null };
    }
    const ray = unprojectScreenRay(
      offsetX,
      offsetY,
      this.width,
      this.height,
      this.lastMatrices.invViewProj
    );
    if (!ray) return { node: null, layerKey: null };

    const hit = this.pickIndex.pickNode(ray, this.layerElevations);
    if (hit) {
      return { node: hit.node, layerKey: hit.node.layerKey };
    }

    // In flattened mode, empty-space clicks do not ambiguously select layer 0
    if (this.scene.viewMode === 'flattened') {
      return { node: null, layerKey: null };
    }

    // Fallback: pick closest visible layer plane hit
    let bestLayer: string | null = null;
    let bestDist = Infinity;
    const { centerX, centerZ, planeHalfWidth, planeHalfDepth } = this.scene.bounds;
    for (const layer of this.scene.layers) {
      if (layer.visibility === 'hidden') continue;
      if (layer.layerIndex < 0 || layer.layerIndex >= LAYER3D_LIMITS.MAX_LAYERS) continue;
      const y = this.layerElevations[layer.layerIndex];
      const pt = rayIntersectHorizontalPlane(ray, y);
      if (!pt) continue;
      if (
        Math.abs(pt[0] - centerX) <= planeHalfWidth &&
        Math.abs(pt[2] - centerZ) <= planeHalfDepth
      ) {
        const d = Math.hypot(
          pt[0] - ray.origin[0],
          pt[1] - ray.origin[1],
          pt[2] - ray.origin[2]
        );
        if (d < bestDist) {
          bestDist = d;
          bestLayer = layer.key;
        }
      }
    }
    return { node: null, layerKey: bestLayer };
  }

  requestRender(): void {
    if (this.disposed || this.contextLost) return;
    this.dirty = true;
    if (this.rafId === null && typeof requestAnimationFrame === 'function') {
      this.rafId = requestAnimationFrame(() => {
        this.rafId = null;
        if (this.dirty) {
          this.renderFrameNow();
        }
      });
    }
  }

  renderFrameNow(): Scene3DTelemetry {
    if (this.disposed || this.contextLost) return { ...this.telemetry };
    this.dirty = false;
    const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    const { gl } = this;

    const matrices = computeCameraMatrices(
      this.cameraState,
      this.cameraProjection,
      this.width,
      this.height
    );
    this.lastMatrices = matrices;

    const bg = this.theme.canvasBg;
    gl.clearColor(bg[0], bg[1], bg[2], 1.0);
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);

    let drawCalls = 0;

    // 1. Opaque 3D Component Blocks first (depth write ON, backface culling ON, blending OFF)
    if (this.nodeCount > 0) {
      gl.enable(gl.CULL_FACE);
      gl.disable(gl.BLEND);
      gl.depthMask(true);
      gl.useProgram(this.nodeProgram);
      gl.uniformMatrix4fv(this.nodeLocs.viewProj, false, matrices.viewProj);
      gl.uniform1fv(this.nodeLocs.layerY, this.layerElevations);
      gl.uniform1fv(this.nodeLocs.layerOpacity, this.layerOpacities);
      gl.uniform3fv(this.nodeLocs.nodeBodyColor, this.theme.nodeBody);
      gl.uniform3fv(this.nodeLocs.selectedGlowColor, this.theme.selectedGlow);
      gl.uniform1f(this.nodeLocs.themeLight, this.theme.isLight ? 1 : 0);
      gl.uniform1f(this.nodeLocs.alphaPass, 0.0);
      gl.uniform1f(this.nodeLocs.overlayActive, this.overlayActive ? 1 : 0);

      gl.bindVertexArray(this.nodeVao);
      gl.drawElementsInstanced(gl.TRIANGLES, 36, gl.UNSIGNED_SHORT, 0, this.nodeCount);
      drawCalls += 1;
      gl.enable(gl.BLEND);
    }

    // 2. Translucent Layer Planes (sorted back-to-front relative to camera Y, depth write OFF)
    if (this.planeCount > 0) {
      const shouldInvertPlanes =
        this.planeCount > 1 && this.scene !== null && matrices.eye[1] < this.scene.bounds.centerY;
      if (shouldInvertPlanes !== this.planeOrderInverted) {
        this.planeOrderInverted = shouldInvertPlanes;
        gl.bindBuffer(gl.ARRAY_BUFFER, this.planeInstBuf);
        gl.bufferSubData(
          gl.ARRAY_BUFFER,
          0,
          shouldInvertPlanes ? this.planeDataDesc : this.planeDataAsc
        );
      }

      gl.disable(gl.CULL_FACE);
      gl.depthMask(false);
      gl.useProgram(this.planeProgram);
      gl.uniformMatrix4fv(this.planeLocs.viewProj, false, matrices.viewProj);
      gl.uniform1fv(this.planeLocs.layerY, this.layerElevations);
      gl.uniform1fv(this.planeLocs.layerOpacity, this.layerOpacities);
      gl.uniform1f(this.planeLocs.themeLight, this.theme.isLight ? 1 : 0);
      gl.uniform3fv(this.planeLocs.planeBaseColor, this.theme.planeBase);

      gl.bindVertexArray(this.planeVao);
      gl.drawElementsInstanced(gl.TRIANGLES, 6, gl.UNSIGNED_SHORT, 0, this.planeCount);
      drawCalls += 1;
    }

    // 3. Multi-layer Vertical Tethers (respecting layer opacity)
    if (this.tetherCount > 0) {
      gl.depthMask(false);
      gl.useProgram(this.tetherProgram);
      gl.uniformMatrix4fv(this.tetherLocs.viewProj, false, matrices.viewProj);
      gl.uniform1fv(this.tetherLocs.layerY, this.layerElevations);
      gl.uniform1fv(this.tetherLocs.layerOpacity, this.layerOpacities);

      gl.bindVertexArray(this.tetherVao);
      gl.drawArraysInstanced(gl.LINES, 0, 2, this.tetherCount);
      drawCalls += 1;
    }

    // 4. Batched Relationship Curves (exact t in [0, 1] for both 14-seg and 6-seg LOD)
    if (this.edgeCount > 0) {
      const activeSegments = this.edgeCount > 15_000 ? 6 : this.edgeSegments;
      gl.depthMask(false);
      gl.useProgram(this.edgeProgram);
      gl.uniformMatrix4fv(this.edgeLocs.viewProj, false, matrices.viewProj);
      gl.uniform1fv(this.edgeLocs.layerY, this.layerElevations);
      gl.uniform1fv(this.edgeLocs.layerOpacity, this.layerOpacities);
      gl.uniform1f(this.edgeLocs.edgeSegments, activeSegments);

      gl.bindVertexArray(this.edgeVao);
      gl.drawArraysInstanced(gl.LINES, 0, activeSegments * 2, this.edgeCount);
      drawCalls += 1;
    }

    // 5. Optional Translucent Component Blocks Pass (only when ghost/translucent/anchor blocks exist)
    if (this.nodeCount > 0 && this.hasTranslucentNodes) {
      gl.enable(gl.CULL_FACE);
      gl.depthMask(false);
      gl.enable(gl.BLEND);
      gl.useProgram(this.nodeProgram);
      gl.uniformMatrix4fv(this.nodeLocs.viewProj, false, matrices.viewProj);
      gl.uniform1fv(this.nodeLocs.layerY, this.layerElevations);
      gl.uniform1fv(this.nodeLocs.layerOpacity, this.layerOpacities);
      gl.uniform3fv(this.nodeLocs.nodeBodyColor, this.theme.nodeBody);
      gl.uniform3fv(this.nodeLocs.selectedGlowColor, this.theme.selectedGlow);
      gl.uniform1f(this.nodeLocs.themeLight, this.theme.isLight ? 1 : 0);
      gl.uniform1f(this.nodeLocs.alphaPass, 1.0);
      gl.uniform1f(this.nodeLocs.overlayActive, this.overlayActive ? 1 : 0);

      gl.bindVertexArray(this.nodeVao);
      gl.drawElementsInstanced(gl.TRIANGLES, 36, gl.UNSIGNED_SHORT, 0, this.nodeCount);
      drawCalls += 1;
    }

    // 6. Optional GPU-Instanced Simulation Particles Pass (0 draw calls when particleCount === 0)
    if (this.particleCount > 0 && this.particleProgram && this.particleLocs && this.particleVao) {
      gl.disable(gl.CULL_FACE);
      gl.depthMask(false);
      gl.enable(gl.BLEND);
      gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
      gl.useProgram(this.particleProgram);
      gl.uniformMatrix4fv(this.particleLocs.viewProj, false, matrices.viewProj);
      const vm = matrices.view;
      gl.uniform3f(this.particleLocs.camRight, vm[0], vm[4], vm[8]);
      gl.uniform3f(this.particleLocs.camUp, vm[1], vm[5], vm[9]);
      gl.bindVertexArray(this.particleVao);
      gl.drawArraysInstanced(gl.TRIANGLES, 0, 6, this.particleCount);
      drawCalls += 1;
    }

    gl.disable(gl.CULL_FACE);
    gl.depthMask(true);
    gl.bindVertexArray(null);

    const renderedLabels = this.renderHudOverlay(matrices);

    const t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();
    this.telemetry.drawCalls = drawCalls;
    this.telemetry.renderedInstances = this.nodeCount;
    this.telemetry.renderedEdges = this.edgeCount;
    this.telemetry.renderedPlanes = this.planeCount;
    this.telemetry.renderedLabels = renderedLabels;
    this.telemetry.renderedParticles = this.particleCount;
    this.telemetry.lastFrameMs = Math.max(0, t1 - t0);
    this.updateResourceCounts();
    return { ...this.telemetry };
  }

  private drawRoundedBox(
    ctx: CanvasRenderingContext2D,
    x: number,
    y: number,
    w: number,
    h: number,
    radius: number
  ): void {
    ctx.beginPath();
    if (typeof ctx.roundRect === 'function') {
      ctx.roundRect(x, y, w, h, radius);
    } else {
      ctx.rect(x, y, w, h);
    }
  }

  /**
   * Renders crisp frustum-culled, LOD-budgeted layer nameplates and component labels
   * on the synchronized 2D HUD canvas using Canvas fillText (XSS-safe).
   */
  private renderHudOverlay(matrices: CameraMatrices3D): number {
    const ctx = this.hudCtx;
    if (!ctx || !this.scene) return 0;

    ctx.save();
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
    ctx.clearRect(0, 0, this.width, this.height);

    // 0a. Optional Spatial Plane Heatmap visual aid gradients (strictly visual interpolation aid, never domain truth)
    if (this.spatialHeatSamples.length > 0) {
      for (let i = 0; i < this.spatialHeatSamples.length; i += 1) {
        const s = this.spatialHeatSamples[i];
        if (s.layerIndex < 0 || s.layerIndex >= LAYER3D_LIMITS.MAX_LAYERS) continue;
        const y = this.layerElevations[s.layerIndex] ?? 0;
        const sp = projectWorldToScreen(s.x, y + 0.05, s.z, matrices.viewProj, this.width, this.height);
        if (!sp.visible) continue;
        const pxRadius = clamp(32 + s.intensity * 68, 22, 115);
        const rgb = parseColorToRgb01(s.color);
        const r255 = Math.round(rgb[0] * 255);
        const g255 = Math.round(rgb[1] * 255);
        const b255 = Math.round(rgb[2] * 255);
        const grad = ctx.createRadialGradient(sp.x, sp.y, 4, sp.x, sp.y, pxRadius);
        const peakAlpha = clamp(0.14 + s.intensity * 0.28, 0.08, 0.44);
        grad.addColorStop(0, `rgba(${r255},${g255},${b255},${peakAlpha.toFixed(3)})`);
        grad.addColorStop(1, `rgba(${r255},${g255},${b255},0)`);
        ctx.fillStyle = grad;
        ctx.beginPath();
        ctx.arc(sp.x, sp.y, pxRadius, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    let drawnLabels = 0;
    const occupiedRects: { x: number; y: number; w: number; h: number }[] = [];

    const overlaps = (x: number, y: number, w: number, h: number): boolean => {
      for (let i = 0; i < occupiedRects.length; i += 1) {
        const r = occupiedRects[i];
        if (x < r.x + r.w && x + w > r.x && y < r.y + r.h && y + h > r.y) return true;
      }
      return false;
    };

    // 1. Layer Nameplates at front-left corner of each visible plane (or single plate in Flattened 3D)
    ctx.font = '600 11px Inter, system-ui, sans-serif';
    ctx.textBaseline = 'middle';
    const plateX = this.scene.bounds.centerX - this.scene.bounds.planeHalfWidth + 0.5;
    const plateZ = this.scene.bounds.centerZ + this.scene.bounds.planeHalfDepth - 0.5;

    if (this.scene.viewMode === 'flattened') {
      if (this.scene.layers.length > 0) {
        const sp = projectWorldToScreen(plateX, 0.1, plateZ, matrices.viewProj, this.width, this.height);
        if (sp.visible) {
          const text = `Flattened 3D (${this.scene.nodes.length})`;
          const boxW = ctx.measureText(text).width + 24;
          const boxH = 20;
          const bx = Math.max(6, Math.min(this.width - boxW - 6, sp.x));
          const by = Math.max(6, Math.min(this.height - boxH - 6, sp.y - boxH * 0.5));
          occupiedRects.push({ x: bx, y: by, w: boxW, h: boxH });
          ctx.fillStyle = this.theme.hudGlass;
          ctx.strokeStyle = this.theme.hudBorder;
          ctx.lineWidth = 1;
          this.drawRoundedBox(ctx, bx, by, boxW, boxH, 4);
          ctx.fill();
          ctx.stroke();
          ctx.fillStyle = this.theme.accentCss;
          ctx.beginPath();
          ctx.arc(bx + 9, by + boxH * 0.5, 3.5, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = this.theme.hudTextStrong;
          ctx.fillText(text, bx + 17, by + boxH * 0.5);
          drawnLabels += 1;
        }
      }
    } else {
      for (const layer of this.scene.layers) {
        if (layer.visibility === 'hidden') continue;
        if (layer.layerIndex < 0 || layer.layerIndex >= LAYER3D_LIMITS.MAX_LAYERS) continue;
        const y = this.layerElevations[layer.layerIndex];
        const sp = projectWorldToScreen(plateX, y + 0.1, plateZ, matrices.viewProj, this.width, this.height);
        if (!sp.visible) continue;

        const isSelected = layer.key === this.selectedLayerKey || layer.isSelected || layer.isIsolated;
        ctx.font = isSelected
          ? '700 11.5px Inter, system-ui, sans-serif'
          : '600 11px Inter, system-ui, sans-serif';
        const text = `${layer.name} (${layer.componentCount})`;
        const textW = ctx.measureText(text).width;
        const boxW = textW + (isSelected ? 28 : 24);
        const boxH = isSelected ? 22 : 20;
        const bx = Math.max(6, Math.min(this.width - boxW - 6, sp.x));
        let by = Math.max(6, Math.min(this.height - boxH - 6, sp.y - boxH * 0.5));
        // Gentle vertical nudge so closely stacked layer nameplates stay visible instead of vanishing
        if (overlaps(bx, by, boxW, boxH)) {
          const nudges = [-boxH - 2, boxH + 2, -(boxH + 2) * 2, (boxH + 2) * 2];
          let placed = false;
          for (const dy of nudges) {
            const candidateY = Math.max(6, Math.min(this.height - boxH - 6, by + dy));
            if (!overlaps(bx, candidateY, boxW, boxH)) {
              by = candidateY;
              placed = true;
              break;
            }
          }
          if (!placed) continue;
        }
        occupiedRects.push({ x: bx, y: by, w: boxW, h: boxH });

        if (isSelected) {
          const glowColor = layer.color || this.theme.accentCss;

          // Highlight selected / isolated layer with a gentle, crisp glow
          ctx.save();
          ctx.shadowColor = glowColor;
          ctx.shadowBlur = this.theme.isLight ? 4 : 9;
          ctx.fillStyle = this.theme.hudGlass;
          ctx.strokeStyle = glowColor;
          ctx.lineWidth = 1.5;
          this.drawRoundedBox(ctx, bx, by, boxW, boxH, 5);
          ctx.fill();

          ctx.shadowBlur = 0;
          ctx.globalAlpha = this.theme.isLight ? 0.09 : 0.13;
          ctx.fillStyle = glowColor;
          ctx.fill();

          ctx.globalAlpha = 1;
          ctx.shadowColor = glowColor;
          ctx.shadowBlur = this.theme.isLight ? 3 : 6;
          ctx.stroke();
          ctx.restore();

          ctx.save();
          ctx.globalAlpha = 0.24;
          ctx.fillStyle = glowColor;
          ctx.beginPath();
          ctx.arc(bx + 10, by + boxH * 0.5, 5.2, 0, Math.PI * 2);
          ctx.fill();

          ctx.globalAlpha = 1;
          ctx.shadowColor = glowColor;
          ctx.shadowBlur = this.theme.isLight ? 2.5 : 5;
          ctx.beginPath();
          ctx.arc(bx + 10, by + boxH * 0.5, 3.5, 0, Math.PI * 2);
          ctx.fill();
          ctx.restore();

          ctx.save();
          if (!this.theme.isLight) {
            ctx.shadowColor = glowColor;
            ctx.shadowBlur = 2.5;
          }
          ctx.fillStyle = this.theme.hudTextStrong;
          ctx.fillText(text, bx + 19, by + boxH * 0.5);
          ctx.restore();
        } else {
          // Normal understated nameplate for non-selected layers (softly dimmed in isolated ghost context)
          const dimmedAlpha =
            this.scene.viewMode === 'isolated' && layer.visibility === 'ghost'
              ? Math.max(0.45, Math.min(0.75, layer.opacity + 0.32))
              : 1;
          ctx.save();
          ctx.globalAlpha = dimmedAlpha;
          ctx.fillStyle = this.theme.hudGlass;
          ctx.strokeStyle = this.theme.hudBorder;
          ctx.lineWidth = 1;
          this.drawRoundedBox(ctx, bx, by, boxW, boxH, 4);
          ctx.fill();
          ctx.stroke();

          ctx.fillStyle = layer.color;
          ctx.beginPath();
          ctx.arc(bx + 9, by + boxH * 0.5, 3.5, 0, Math.PI * 2);
          ctx.fill();

          ctx.fillStyle = this.theme.hudTextStrong;
          ctx.fillText(text, bx + 17, by + boxH * 0.5);
          ctx.restore();
        }
        drawnLabels += 1;
      }
    }

    // 2. LOD-budgeted, frustum-culled component labels with strict tuple priority & viewport culling
    const labelBudget =
      this.graphDetail === 'overview'
        ? LAYER3D_LIMITS.MAX_HUD_LABELS_OVERVIEW
        : this.graphDetail === 'detailed'
          ? LAYER3D_LIMITS.MAX_HUD_LABELS_DETAILED
          : LAYER3D_LIMITS.MAX_HUD_LABELS_STANDARD;

    interface HudCandidate {
      index: number;
      node: ProjectedNodeInstance3D;
      sx: number;
      sy: number;
      tier: number; // 0 = selected/hovered, 1 = highlighted/crit, 2 = multi-layer, 3 = normal
      distSq: number;
    }

    const candidates: HudCandidate[] = [];
    const { eye, frustum, viewProj } = matrices;

    // For massive graphs (>3k), keep candidate scan bounded while ALWAYS scanning selected/hovered instances
    const totalNodes = this.scene.nodes.length;
    const stride = totalNodes > 3000 ? Math.ceil(totalNodes / 500) : 1;
    const priorityIndices = new Set<number>();
    if (this.selectedComponentId) {
      for (const idx of this.scene.instanceIndicesByComponentId.get(this.selectedComponentId) ?? []) {
        priorityIndices.add(idx);
      }
    }
    if (this.hoveredComponentId) {
      for (const idx of this.scene.instanceIndicesByComponentId.get(this.hoveredComponentId) ?? []) {
        priorityIndices.add(idx);
      }
    }

    const considerNode = (i: number) => {
      const n = this.scene!.nodes[i];
      if (n.layerIndex < 0 || n.layerIndex >= LAYER3D_LIMITS.MAX_LAYERS) return;
      const isSelectedOrHovered =
        n.componentId === this.selectedComponentId || n.componentId === this.hoveredComponentId;
      const liveSeverity = this.nodeRuntimeSeverity[i] ?? n.overlaySeverity;
      const isCritOrHighlighted =
        this.nodeRuntimeHighlighted[i] || liveSeverity === 'crit' || liveSeverity === 'warn';

      const y = (this.layerElevations[n.layerIndex] ?? 0) + n.scaleY + 0.25;
      if (!isSphereInFrustum(frustum, n.x, y, n.z, 1.5)) return;
      const sp = projectWorldToScreen(n.x, y, n.z, viewProj, this.width, this.height);
      if (!sp.visible || sp.x < 12 || sp.x > this.width - 12 || sp.y < 22 || sp.y > this.height - 6) {
        return;
      }

      const distSq = (n.x - eye[0]) ** 2 + (y - eye[1]) ** 2 + (n.z - eye[2]) ** 2;
      const tier = isSelectedOrHovered
        ? 0
        : isCritOrHighlighted
          ? 1
          : n.representationCount > 1
            ? 2
            : 3;
      candidates.push({ index: i, node: n, sx: sp.x, sy: sp.y, tier, distSq });
    };

    for (const idx of priorityIndices) {
      considerNode(idx);
    }
    for (let i = 0; i < totalNodes; i += stride) {
      if (priorityIndices.has(i)) continue;
      considerNode(i);
    }

    candidates.sort((a, b) => a.tier - b.tier || a.distSq - b.distSq);

    ctx.font = '500 10.5px Inter, system-ui, sans-serif';
    let compLabelsDrawn = 0;
    for (let i = 0; i < candidates.length && compLabelsDrawn < labelBudget; i += 1) {
      const { index, node, sx, sy } = candidates[i];
      const isSelected = node.componentId === this.selectedComponentId;
      const runtimeBadge = this.noDataNodeIds?.has(node.componentId)
        ? 'NO DATA'
        : this.nodeRuntimeBadges[index];
      const runtimeColor = this.nodeRuntimeColors[index] ?? node.accentColor;
      const showOverlayBadge = Boolean(this.overlayActive && runtimeBadge);
      const baseText =
        !showOverlayBadge && node.representationCount > 1
          ? `${node.name} ×${node.representationCount}`
          : node.name;
      const baseTw = ctx.measureText(baseText).width;
      const badgePad = showOverlayBadge ? 10 : 0;
      const badgeTw = showOverlayBadge ? ctx.measureText(runtimeBadge!).width : 0;
      const bw = baseTw + 12 + (showOverlayBadge ? badgeTw + badgePad + 8 : 0);
      const bh = showOverlayBadge ? 19 : 17;
      const bx = Math.max(4, Math.min(this.width - bw - 4, sx - bw * 0.5));
      const by = Math.max(4, Math.min(this.height - bh - 4, sy - bh - 4));

      if (!isSelected && overlaps(bx, by, bw, bh)) continue;
      occupiedRects.push({ x: bx, y: by, w: bw, h: bh });

      const isHovered = node.componentId === this.hoveredComponentId;
      const isSecondaryLabel = node.membershipRole === 'secondary' && !node.isExternalAnchor;
      ctx.save();
      if (isSecondaryLabel && !isSelected && !isHovered) {
        ctx.globalAlpha = 0.78;
      }

      ctx.fillStyle = this.theme.hudGlass;
      ctx.strokeStyle = isSelected ? this.theme.accentCss : showOverlayBadge ? runtimeColor : this.theme.hudBorder;
      ctx.lineWidth = isSelected ? 1.6 : showOverlayBadge ? 1.25 : 0.9;
      this.drawRoundedBox(ctx, bx, by, bw, bh, 3.5);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = isSelected ? this.theme.hudTextStrong : this.theme.hudText;
      ctx.fillText(baseText, bx + 6, by + bh * 0.5);

      if (showOverlayBadge) {
        const pillX = bx + 6 + baseTw + 5;
        const pillW = badgeTw + badgePad;
        const pillH = bh - 4;
        const pillY = by + 2;
        const badgeRgb = parseColorToRgb01(runtimeColor);
        const badgeLum = 0.2126 * badgeRgb[0] + 0.7152 * badgeRgb[1] + 0.0722 * badgeRgb[2];
        ctx.fillStyle = runtimeColor;
        this.drawRoundedBox(ctx, pillX, pillY, pillW, pillH, 2.5);
        ctx.fill();
        ctx.fillStyle = badgeLum > 0.54 ? this.theme.hudOnLight : this.theme.hudOnDark;
        ctx.fillText(runtimeBadge!, pillX + badgePad * 0.5, by + bh * 0.5);
      }
      ctx.restore();

      compLabelsDrawn += 1;
      drawnLabels += 1;
    }

    ctx.restore();
    return drawnLabels;
  }

  getTelemetry(): Scene3DTelemetry {
    return { ...this.telemetry };
  }

  isContextLost(): boolean {
    return this.contextLost;
  }

  /**
   * Explicitly releases ALL GPU buffers, VAOs, shader programs, listeners, and animation frames.
   */
  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;

    if (this.rafId !== null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }

    this.glCanvas.removeEventListener('webglcontextlost', this.onWebGLContextLostBound, false);
    this.glCanvas.removeEventListener('webglcontextrestored', this.onWebGLContextRestoredBound, false);

    const { gl } = this;
    try {
      gl.bindVertexArray(null);
      gl.bindBuffer(gl.ARRAY_BUFFER, null);
      gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, null);
      gl.useProgram(null);
      for (const vao of this.vaos) gl.deleteVertexArray(vao);
      for (const buf of this.buffers) gl.deleteBuffer(buf);
      for (const prog of this.programs) gl.deleteProgram(prog);
    } catch {
      // Context may already be lost
    }

    if (this.hudCtx && this.hudCanvas) {
      this.hudCtx.clearRect(0, 0, this.hudCanvas.width, this.hudCanvas.height);
    }

    this.vaos.length = 0;
    this.buffers.length = 0;
    this.programs.length = 0;
    this.scene = null;
    this.pickIndex = null;
    this.nodeVisualData = new Float32Array(0);
    this.nodeRuntimeColors = [];
    this.nodeRuntimeBadges = [];
    this.nodeRuntimeHighlighted = [];
    this.nodeRuntimeUnknown = [];
    this.nodeRuntimeSeverity = [];
    this.overlayActive = false;
    this.planeDataAsc = new Float32Array(0);
    this.planeDataDesc = new Float32Array(0);

    try {
      this.glCanvas.width = 0;
      this.glCanvas.height = 0;
      if (this.hudCanvas) {
        this.hudCanvas.width = 0;
        this.hudCanvas.height = 0;
      }
      gl.getExtension?.('WEBGL_lose_context')?.loseContext?.();
    } catch {
      // Safe fallback in mock/jsdom environments
    }

    this.updateResourceCounts();
  }
}
