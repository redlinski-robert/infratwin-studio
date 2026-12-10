/**
 * Zero-dependency 3D Math, Camera Projection, Frustum Culling, Raycasting & Color Parsing
 * for the Experimental 3D Exploded Layer View.
 *
 * Column-major 4x4 matrices matching OpenGL / WebGL2 conventions.
 */
import {
  DEFAULT_CAMERA_STATE_3D,
  LAYER3D_LIMITS,
  type CameraPreset3D,
  type CameraProjection3D,
  type CameraState3D,
  type SceneBounds3D,
} from './types3d';

export type Vec3 = [number, number, number];
export type Mat4 = Float32Array; // length 16, column-major

export interface Ray3D {
  origin: Vec3;
  dir: Vec3;
}

export interface FrustumPlane {
  a: number;
  b: number;
  c: number;
  d: number;
}

export const MIN_PITCH = -Math.PI * 0.485;
export const MAX_PITCH = Math.PI * 0.485;
export const MIN_DISTANCE = 3.5;
export const MAX_DISTANCE = 650;
export const MIN_ORTHO_ZOOM = 2.0;
export const MAX_ORTHO_ZOOM = 380;

export function clamp(value: number, min: number, max: number): number {
  if (Number.isNaN(value)) return min;
  if (value === Infinity) return max;
  if (value === -Infinity) return min;
  return value < min ? min : value > max ? max : value;
}

export function sanitizeCoordinate(value: unknown, fallback = 0): { value: number; sanitized: boolean } {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return { value: fallback, sanitized: true };
  }
  if (Math.abs(value) > LAYER3D_LIMITS.MAX_COORD_ABS) {
    return {
      value: Math.sign(value) * LAYER3D_LIMITS.MAX_COORD_ABS,
      sanitized: true,
    };
  }
  return { value, sanitized: false };
}

/**
 * Strips ASCII control characters, BiDi spoofing marks, and line separators,
 * truncating safely on Unicode code-point boundaries for Canvas/HUD rendering.
 */
export function sanitizeLabelText(raw: unknown, maxLen: number = LAYER3D_LIMITS.MAX_LABEL_LENGTH): string {
  const str = typeof raw === 'string' ? raw : raw == null ? '' : String(raw);
  // Strip C0/C1 control chars, BiDi marks/overrides, and Unicode line/paragraph separators
  const clean = str
    .replace(/[\u0000-\u001F\u007F-\u009F\u061C\u200E\u200F\u2028\u2029\u202A-\u202E\u2066-\u2069]/g, '')
    .trim();
  if (maxLen <= 0) return '';
  const codePoints = Array.from(clean);
  if (codePoints.length <= maxLen) return clean;
  if (maxLen === 1) return codePoints[0];
  return `${codePoints.slice(0, maxLen - 1).join('')}…`;
}

export function normalizeVec3(v: Vec3): Vec3 {
  const len = Math.hypot(v[0], v[1], v[2]);
  if (len <= 1e-8) return [0, 0, 0];
  return [v[0] / len, v[1] / len, v[2] / len];
}

export function crossVec3(a: Vec3, b: Vec3): Vec3 {
  return [
    a[1] * b[2] - a[2] * b[1],
    a[2] * b[0] - a[0] * b[2],
    a[0] * b[1] - a[1] * b[0],
  ];
}

export function dotVec3(a: Vec3, b: Vec3): number {
  return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

export function mat4Identity(): Mat4 {
  const m = new Float32Array(16);
  m[0] = 1;
  m[5] = 1;
  m[10] = 1;
  m[15] = 1;
  return m;
}

export function mat4Multiply(a: Mat4, b: Mat4, out = new Float32Array(16)): Mat4 {
  const dst = out === a || out === b ? new Float32Array(16) : out;
  for (let col = 0; col < 4; col += 1) {
    const b0 = b[col * 4];
    const b1 = b[col * 4 + 1];
    const b2 = b[col * 4 + 2];
    const b3 = b[col * 4 + 3];
    dst[col * 4] = a[0] * b0 + a[4] * b1 + a[8] * b2 + a[12] * b3;
    dst[col * 4 + 1] = a[1] * b0 + a[5] * b1 + a[9] * b2 + a[13] * b3;
    dst[col * 4 + 2] = a[2] * b0 + a[6] * b1 + a[10] * b2 + a[14] * b3;
    dst[col * 4 + 3] = a[3] * b0 + a[7] * b1 + a[11] * b2 + a[15] * b3;
  }
  if (dst !== out) {
    out.set(dst);
  }
  return out;
}

export function mat4Perspective(fovRad: number, aspect: number, near: number, far: number): Mat4 {
  const safeAspect = Number.isFinite(aspect) && aspect > 0.01 ? aspect : 1;
  const f = 1.0 / Math.tan(fovRad / 2);
  const nf = 1 / (near - far);
  const m = new Float32Array(16);
  m[0] = f / safeAspect;
  m[5] = f;
  m[10] = (far + near) * nf;
  m[11] = -1;
  m[14] = 2 * far * near * nf;
  return m;
}

export function mat4Orthographic(
  left: number,
  right: number,
  bottom: number,
  top: number,
  near: number,
  far: number
): Mat4 {
  const lr = 1 / (left - right);
  const bt = 1 / (bottom - top);
  const nf = 1 / (near - far);
  const m = new Float32Array(16);
  m[0] = -2 * lr;
  m[5] = -2 * bt;
  m[10] = 2 * nf;
  m[12] = (left + right) * lr;
  m[13] = (top + bottom) * bt;
  m[14] = (far + near) * nf;
  m[15] = 1;
  return m;
}

export function mat4LookAt(eye: Vec3, target: Vec3, up: Vec3 = [0, 1, 0]): Mat4 {
  let zx = eye[0] - target[0];
  let zy = eye[1] - target[1];
  let zz = eye[2] - target[2];
  let len = Math.hypot(zx, zy, zz);
  if (len <= 1e-6) {
    zx = 0;
    zy = 0;
    zz = 1;
  } else {
    zx /= len;
    zy /= len;
    zz /= len;
  }

  let xx = up[1] * zz - up[2] * zy;
  let xy = up[2] * zx - up[0] * zz;
  let xz = up[0] * zy - up[1] * zx;
  len = Math.hypot(xx, xy, xz);
  if (len <= 1e-6) {
    // Near vertical view (Top preset): fall back to -Z as reference up
    const altUp: Vec3 = [0, 0, -1];
    xx = altUp[1] * zz - altUp[2] * zy;
    xy = altUp[2] * zx - altUp[0] * zz;
    xz = altUp[0] * zy - altUp[1] * zx;
    len = Math.hypot(xx, xy, xz) || 1;
  }
  xx /= len;
  xy /= len;
  xz /= len;

  const yx = zy * xz - zz * xy;
  const yy = zz * xx - zx * xz;
  const yz = zx * xy - zy * xx;

  const m = new Float32Array(16);
  m[0] = xx;
  m[1] = yx;
  m[2] = zx;
  m[3] = 0;
  m[4] = xy;
  m[5] = yy;
  m[6] = zy;
  m[7] = 0;
  m[8] = xz;
  m[9] = yz;
  m[10] = zz;
  m[11] = 0;
  m[12] = -(xx * eye[0] + xy * eye[1] + xz * eye[2]);
  m[13] = -(yx * eye[0] + yy * eye[1] + yz * eye[2]);
  m[14] = -(zx * eye[0] + zy * eye[1] + zz * eye[2]);
  m[15] = 1;
  return m;
}

export function mat4Invert(m: Mat4): Mat4 | null {
  const a00 = m[0], a01 = m[1], a02 = m[2], a03 = m[3];
  const a10 = m[4], a11 = m[5], a12 = m[6], a13 = m[7];
  const a20 = m[8], a21 = m[9], a22 = m[10], a23 = m[11];
  const a30 = m[12], a31 = m[13], a32 = m[14], a33 = m[15];

  const b00 = a00 * a11 - a01 * a10;
  const b01 = a00 * a12 - a02 * a10;
  const b02 = a00 * a13 - a03 * a10;
  const b03 = a01 * a12 - a02 * a11;
  const b04 = a01 * a13 - a03 * a11;
  const b05 = a02 * a13 - a03 * a12;
  const b06 = a20 * a31 - a21 * a30;
  const b07 = a20 * a32 - a22 * a30;
  const b08 = a20 * a33 - a23 * a30;
  const b09 = a21 * a32 - a22 * a31;
  const b10 = a21 * a33 - a23 * a31;
  const b11 = a22 * a33 - a23 * a32;

  let det = b00 * b11 - b01 * b10 + b02 * b09 + b03 * b08 - b04 * b07 + b05 * b06;
  if (!Number.isFinite(det) || Math.abs(det) < 1e-14) return null;
  det = 1.0 / det;

  const out = new Float32Array(16);
  out[0] = (a11 * b11 - a12 * b10 + a13 * b09) * det;
  out[1] = (a02 * b10 - a01 * b11 - a03 * b09) * det;
  out[2] = (a31 * b05 - a32 * b04 + a33 * b03) * det;
  out[3] = (a22 * b04 - a21 * b05 - a23 * b03) * det;
  out[4] = (a12 * b08 - a10 * b11 - a13 * b07) * det;
  out[5] = (a00 * b11 - a02 * b08 + a03 * b07) * det;
  out[6] = (a32 * b02 - a30 * b05 - a33 * b01) * det;
  out[7] = (a20 * b05 - a22 * b02 + a23 * b01) * det;
  out[8] = (a10 * b10 - a11 * b08 + a13 * b06) * det;
  out[9] = (a01 * b08 - a00 * b10 - a03 * b06) * det;
  out[10] = (a30 * b04 - a31 * b02 + a33 * b00) * det;
  out[11] = (a21 * b02 - a20 * b04 - a23 * b00) * det;
  out[12] = (a11 * b07 - a10 * b09 - a12 * b06) * det;
  out[13] = (a00 * b09 - a01 * b07 + a02 * b06) * det;
  out[14] = (a31 * b01 - a30 * b03 - a32 * b00) * det;
  out[15] = (a20 * b03 - a21 * b01 + a22 * b00) * det;
  return out;
}

export function sanitizeCameraState3D(
  cam: Partial<CameraState3D> | null | undefined,
  fallback: CameraState3D = DEFAULT_CAMERA_STATE_3D
): CameraState3D {
  const maxTarget = LAYER3D_LIMITS.MAX_COORD_ABS * LAYER3D_LIMITS.COORD_SCALE;
  const rawTarget = Array.isArray(cam?.target) && cam.target.length === 3 ? cam.target : fallback.target;
  const tx = typeof rawTarget[0] === 'number' && Number.isFinite(rawTarget[0])
    ? clamp(rawTarget[0], -maxTarget, maxTarget)
    : fallback.target[0];
  const ty = typeof rawTarget[1] === 'number' && Number.isFinite(rawTarget[1])
    ? clamp(rawTarget[1], -maxTarget, maxTarget)
    : fallback.target[1];
  const tz = typeof rawTarget[2] === 'number' && Number.isFinite(rawTarget[2])
    ? clamp(rawTarget[2], -maxTarget, maxTarget)
    : fallback.target[2];

  const rawYaw = typeof cam?.yaw === 'number' && Number.isFinite(cam.yaw) ? cam.yaw : fallback.yaw;
  const normalizedYaw = ((rawYaw + Math.PI) % (Math.PI * 2) + Math.PI * 2) % (Math.PI * 2) - Math.PI;
  const pitch =
    typeof cam?.pitch === 'number' && Number.isFinite(cam.pitch)
      ? clamp(cam.pitch, MIN_PITCH, MAX_PITCH)
      : clamp(fallback.pitch, MIN_PITCH, MAX_PITCH);
  const distance =
    typeof cam?.distance === 'number' && Number.isFinite(cam.distance)
      ? clamp(cam.distance, MIN_DISTANCE, MAX_DISTANCE)
      : clamp(fallback.distance, MIN_DISTANCE, MAX_DISTANCE);
  const orthoZoom =
    typeof cam?.orthoZoom === 'number' && Number.isFinite(cam.orthoZoom)
      ? clamp(cam.orthoZoom, MIN_ORTHO_ZOOM, MAX_ORTHO_ZOOM)
      : clamp(fallback.orthoZoom, MIN_ORTHO_ZOOM, MAX_ORTHO_ZOOM);

  return {
    yaw: normalizedYaw,
    pitch,
    distance,
    target: [tx, ty, tz],
    orthoZoom,
  };
}

export function getCameraEyePosition(cam: CameraState3D): Vec3 {
  const safe = sanitizeCameraState3D(cam);
  const cosP = Math.cos(safe.pitch);
  return [
    safe.target[0] + safe.distance * cosP * Math.sin(safe.yaw),
    safe.target[1] + safe.distance * Math.sin(safe.pitch),
    safe.target[2] + safe.distance * cosP * Math.cos(safe.yaw),
  ];
}

export interface CameraMatrices3D {
  eye: Vec3;
  view: Mat4;
  proj: Mat4;
  viewProj: Mat4;
  invViewProj: Mat4 | null;
  frustum: FrustumPlane[];
}

export function computeCameraMatrices(
  cam: CameraState3D,
  projection: CameraProjection3D,
  width: number,
  height: number
): CameraMatrices3D {
  const safeCam = sanitizeCameraState3D(cam);
  const safeW = Math.max(1, width);
  const safeH = Math.max(1, height);
  const aspect = safeW / safeH;
  const eye = getCameraEyePosition(safeCam);
  const view = mat4LookAt(eye, safeCam.target);
  const dynamicFar = Math.max(2400, safeCam.distance * 5 + 1600);
  const proj =
    projection === 'orthographic'
      ? (() => {
          const halfH = clamp(safeCam.orthoZoom, MIN_ORTHO_ZOOM, MAX_ORTHO_ZOOM);
          const halfW = halfH * aspect;
          const orthoNear = -Math.max(900, safeCam.distance * 2 + 600);
          const orthoFar = Math.max(1600, safeCam.distance * 3 + 1000);
          return mat4Orthographic(-halfW, halfW, -halfH, halfH, orthoNear, orthoFar);
        })()
      : mat4Perspective((44 * Math.PI) / 180, aspect, 0.25, dynamicFar);
  const viewProj = mat4Multiply(proj, view);
  const invViewProj = mat4Invert(viewProj);
  const frustum = extractFrustumPlanes(viewProj);
  return { eye, view, proj, viewProj, invViewProj, frustum };
}

/**
 * Gribb-Hartmann frustum plane extraction from column-major view-projection matrix.
 */
export function extractFrustumPlanes(vp: Mat4): FrustumPlane[] {
  const planes: FrustumPlane[] = [
    // Left: row3 + row0
    { a: vp[3] + vp[0], b: vp[7] + vp[4], c: vp[11] + vp[8], d: vp[15] + vp[12] },
    // Right: row3 - row0
    { a: vp[3] - vp[0], b: vp[7] - vp[4], c: vp[11] - vp[8], d: vp[15] - vp[12] },
    // Bottom: row3 + row1
    { a: vp[3] + vp[1], b: vp[7] + vp[5], c: vp[11] + vp[9], d: vp[15] + vp[13] },
    // Top: row3 - row1
    { a: vp[3] - vp[1], b: vp[7] - vp[5], c: vp[11] - vp[9], d: vp[15] - vp[13] },
    // Near: row3 + row2
    { a: vp[3] + vp[2], b: vp[7] + vp[6], c: vp[11] + vp[10], d: vp[15] + vp[14] },
    // Far: row3 - row2
    { a: vp[3] - vp[2], b: vp[7] - vp[6], c: vp[11] - vp[10], d: vp[15] - vp[14] },
  ];
  for (const p of planes) {
    const len = Math.hypot(p.a, p.b, p.c);
    if (len > 1e-8) {
      p.a /= len;
      p.b /= len;
      p.c /= len;
      p.d /= len;
    }
  }
  return planes;
}

export function isSphereInFrustum(
  frustum: readonly FrustumPlane[],
  x: number,
  y: number,
  z: number,
  radius: number
): boolean {
  for (let i = 0; i < frustum.length; i += 1) {
    const p = frustum[i];
    if (p.a * x + p.b * y + p.c * z + p.d < -radius) {
      return false;
    }
  }
  return true;
}

export interface ProjectedScreenPoint {
  x: number;
  y: number;
  ndcZ: number;
  visible: boolean;
}

export function projectWorldToScreen(
  worldX: number,
  worldY: number,
  worldZ: number,
  viewProj: Mat4,
  width: number,
  height: number
): ProjectedScreenPoint {
  const cx = viewProj[0] * worldX + viewProj[4] * worldY + viewProj[8] * worldZ + viewProj[12];
  const cy = viewProj[1] * worldX + viewProj[5] * worldY + viewProj[9] * worldZ + viewProj[13];
  const cz = viewProj[2] * worldX + viewProj[6] * worldY + viewProj[10] * worldZ + viewProj[14];
  const cw = viewProj[3] * worldX + viewProj[7] * worldY + viewProj[11] * worldZ + viewProj[15];
  if (cw <= 1e-5) {
    return { x: -9999, y: -9999, ndcZ: 2, visible: false };
  }
  const ndcX = cx / cw;
  const ndcY = cy / cw;
  const ndcZ = cz / cw;
  const visible = ndcX >= -1.1 && ndcX <= 1.1 && ndcY >= -1.1 && ndcY <= 1.1 && ndcZ >= -1 && ndcZ <= 1;
  return {
    x: (ndcX * 0.5 + 0.5) * width,
    y: (0.5 - ndcY * 0.5) * height,
    ndcZ,
    visible,
  };
}

export function unprojectScreenRay(
  clientOffsetX: number,
  clientOffsetY: number,
  width: number,
  height: number,
  invViewProj: Mat4 | null
): Ray3D | null {
  if (!invViewProj || width <= 0 || height <= 0) return null;
  const ndcX = (clientOffsetX / width) * 2 - 1;
  const ndcY = 1 - (clientOffsetY / height) * 2;

  const transformNdc = (z: number): Vec3 | null => {
    const x = invViewProj[0] * ndcX + invViewProj[4] * ndcY + invViewProj[8] * z + invViewProj[12];
    const y = invViewProj[1] * ndcX + invViewProj[5] * ndcY + invViewProj[9] * z + invViewProj[13];
    const zp = invViewProj[2] * ndcX + invViewProj[6] * ndcY + invViewProj[10] * z + invViewProj[14];
    const w = invViewProj[3] * ndcX + invViewProj[7] * ndcY + invViewProj[11] * z + invViewProj[15];
    if (Math.abs(w) < 1e-8) return null;
    return [x / w, y / w, zp / w];
  };

  const nearPt = transformNdc(-1);
  const farPt = transformNdc(1);
  if (!nearPt || !farPt) return null;
  const dir = normalizeVec3([farPt[0] - nearPt[0], farPt[1] - nearPt[1], farPt[2] - nearPt[2]]);
  return { origin: nearPt, dir };
}

/**
 * Exact slab intersection returning `[tEnter, tExit]` for a ray and AABB, or `null` on miss.
 * Rejects degenerate zero/non-finite rays.
 */
export function rayIntersectAABBInterval(
  ray: Ray3D,
  minX: number,
  minY: number,
  minZ: number,
  maxX: number,
  maxY: number,
  maxZ: number
): [number, number] | null {
  const dx = ray.dir[0];
  const dy = ray.dir[1];
  const dz = ray.dir[2];
  if (
    !Number.isFinite(dx) ||
    !Number.isFinite(dy) ||
    !Number.isFinite(dz) ||
    !Number.isFinite(ray.origin[0]) ||
    !Number.isFinite(ray.origin[1]) ||
    !Number.isFinite(ray.origin[2]) ||
    dx * dx + dy * dy + dz * dz <= 1e-16
  ) {
    return null;
  }

  let tMin = -Infinity;
  let tMax = Infinity;

  const axes: [number, number, number, number][] = [
    [ray.origin[0], dx, minX, maxX],
    [ray.origin[1], dy, minY, maxY],
    [ray.origin[2], dz, minZ, maxZ],
  ];

  for (const [o, d, bMin, bMax] of axes) {
    if (Math.abs(d) < 1e-8) {
      if (o < bMin || o > bMax) return null;
    } else {
      let t1 = (bMin - o) / d;
      let t2 = (bMax - o) / d;
      if (t1 > t2) {
        const tmp = t1;
        t1 = t2;
        t2 = tmp;
      }
      if (t1 > tMin) tMin = t1;
      if (t2 < tMax) tMax = t2;
      if (tMin > tMax) return null;
    }
  }

  if (tMax < 0) return null;
  return [tMin, tMax];
}

/**
 * Exact slab intersection of ray with axis-aligned bounding box.
 * Returns parametric hit distance `t >= 0` (0 when origin starts inside AABB) or `null`.
 */
export function rayIntersectAABB(
  ray: Ray3D,
  minX: number,
  minY: number,
  minZ: number,
  maxX: number,
  maxY: number,
  maxZ: number
): number | null {
  const interval = rayIntersectAABBInterval(ray, minX, minY, minZ, maxX, maxY, maxZ);
  if (!interval) return null;
  return interval[0] >= 0 ? interval[0] : 0;
}

export function rayIntersectHorizontalPlane(ray: Ray3D, planeY: number): Vec3 | null {
  if (Math.abs(ray.dir[1]) < 1e-6) return null;
  const t = (planeY - ray.origin[1]) / ray.dir[1];
  if (t < 0) return null;
  return [
    ray.origin[0] + ray.dir[0] * t,
    planeY,
    ray.origin[2] + ray.dir[2] * t,
  ];
}

export function buildCameraPresetState(
  preset: Exclude<CameraPreset3D, 'free'>,
  bounds: SceneBounds3D
): CameraState3D {
  const radius = Math.max(6, bounds.radius);
  const dist = clamp(radius * 2.15, 10, MAX_DISTANCE * 0.85);
  const orthoZoom = clamp(radius * 1.15, MIN_ORTHO_ZOOM, MAX_ORTHO_ZOOM * 0.85);
  const target: Vec3 = [bounds.centerX, bounds.centerY, bounds.centerZ];

  switch (preset) {
    case 'top':
      return { yaw: 0, pitch: MAX_PITCH, distance: dist * 1.05, target, orthoZoom };
    case 'front':
      return { yaw: 0, pitch: 0.08, distance: dist, target, orthoZoom };
    case 'side':
      return { yaw: Math.PI * 0.5, pitch: 0.08, distance: dist, target, orthoZoom };
    case 'isometric':
    default:
      return { yaw: Math.PI * 0.25, pitch: 0.54, distance: dist, target, orthoZoom };
  }
}

export function buildFitTargetCamera(
  current: CameraState3D,
  target: Vec3,
  targetRadius: number
): CameraState3D {
  const r = Math.max(3, targetRadius);
  return {
    yaw: Number.isFinite(current.yaw) ? current.yaw : DEFAULT_CAMERA_STATE_3D.yaw,
    pitch: clamp(current.pitch, MIN_PITCH, MAX_PITCH),
    distance: clamp(r * 2.2, MIN_DISTANCE * 1.6, MAX_DISTANCE * 0.85),
    target: [target[0], target[1], target[2]],
    orthoZoom: clamp(r * 1.2, MIN_ORTHO_ZOOM * 1.2, MAX_ORTHO_ZOOM * 0.85),
  };
}

/**
 * Parses CSS hex (`#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`) or `rgb(r,g,b)` / `rgba(r,g,b,a)`
 * strings to normalized sRGB [0..1] RGB. Always returns a fresh tuple.
 */
export function parseColorToRgb01(cssColor: string | null | undefined, fallback: Vec3 = [0.38, 0.65, 0.98]): Vec3 {
  if (!cssColor || typeof cssColor !== 'string') return [...fallback];
  const s = cssColor.trim();
  const hexMatch = s.match(/^#([0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$/i);
  if (hexMatch) {
    const hex = hexMatch[1];
    if (hex.length === 3 || hex.length === 4) {
      const r = parseInt(hex[0] + hex[0], 16);
      const g = parseInt(hex[1] + hex[1], 16);
      const b = parseInt(hex[2] + hex[2], 16);
      return [r / 255, g / 255, b / 255];
    }
    const r = parseInt(hex.slice(0, 2), 16);
    const g = parseInt(hex.slice(2, 4), 16);
    const b = parseInt(hex.slice(4, 6), 16);
    return [r / 255, g / 255, b / 255];
  }
  const rgbMatch = s.match(
    /^rgba?\(\s*([0-9.]+%?)\s*[,\s]\s*([0-9.]+%?)\s*[,\s]\s*([0-9.]+%?)(?:\s*[,/]\s*[0-9.]+%?)?\s*\)$/i
  );
  if (rgbMatch) {
    const parseChannel = (tok: string): number => {
      if (tok.endsWith('%')) {
        const pct = Number(tok.slice(0, -1));
        return Number.isFinite(pct) ? clamp(pct / 100, 0, 1) : NaN;
      }
      const num = Number(tok);
      return Number.isFinite(num) ? clamp(num / 255, 0, 1) : NaN;
    };
    const r = parseChannel(rgbMatch[1]);
    const g = parseChannel(rgbMatch[2]);
    const b = parseChannel(rgbMatch[3]);
    if (Number.isFinite(r) && Number.isFinite(g) && Number.isFinite(b)) {
      return [r, g, b];
    }
  }
  return [...fallback];
}

/**
 * Normalizes any valid CSS hex/rgb color to lowercase `#rrggbb` required by `<input type="color">`.
 */
export function toHex6Color(cssColor: string | null | undefined, fallback = '#64748b'): string {
  const fbRgb = parseColorToRgb01(fallback, [0.392, 0.455, 0.545]);
  const [r, g, b] = parseColorToRgb01(cssColor, fbRgb);
  const toByte = (v: number) => Math.round(clamp(v, 0, 1) * 255).toString(16).padStart(2, '0');
  return `#${toByte(r)}${toByte(g)}${toByte(b)}`;
}
