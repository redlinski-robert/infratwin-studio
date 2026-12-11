/**
 * Procedural Authoring Editors for Simulation Playground V2:
 * 1. CustomFunctionEditorV2 (Section 10) — zero-eval expression editor, typed args/units, test cases, live plot, "Use as Blueprint Tile".
 * 2. CurveEditorV2 (Section 11) — interactive SVG keyframe/Bezier/step/linear/smooth editor with drag handles, repeat, reverse, scale.
 * 3. NoiseLibraryEditorV2 (Section 13) — shared procedural signal library (10 noise kinds, shared vs independent stream, live stats & waveform).
 */
import { useMemo, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Plus, Sparkles, Trash2 } from 'lucide-react';
import { NOISE_KINDS_META } from './playgroundEngine';
import {
  computeNoisePreviewLocal,
  evaluateCurveLocal,
  evaluateSafeExpressionLocal,
} from './playgroundV2Local';
import type { NoiseKind, NoiseMode } from './types';
import type {
  CurveInterpolation,
  CurveKeyframe,
  CurveRepeatMode,
  CurveSpec,
  CustomExpressionSpec,
  NamedNoiseSource,
  NoiseSharingMode,
} from './typesV2';

// ---------------------------------------------------------------------------
// 1. Custom Function Editor (Section 10)
// ---------------------------------------------------------------------------

export interface CustomFunctionEditorV2Props {
  functions: CustomExpressionSpec[];
  noiseLibrary: NamedNoiseSource[];
  curves: CurveSpec[];
  onChangeFunctions: (next: CustomExpressionSpec[], label: string) => void;
  onInsertAsBlueprintTile: (fn: CustomExpressionSpec) => void;
}

export function CustomFunctionEditorV2({
  functions,
  noiseLibrary,
  curves,
  onChangeFunctions,
  onInsertAsBlueprintTile,
}: CustomFunctionEditorV2Props) {
  const [selectedId, setSelectedId] = useState(functions[0]?.id ?? '');
  const activeFn = useMemo(
    () => functions.find((f) => f.id === selectedId) ?? functions[0],
    [functions, selectedId]
  );

  const patchFn = (patch: Partial<CustomExpressionSpec>, label: string) => {
    if (!activeFn) return;
    onChangeFunctions(
      functions.map((f) => (f.id === activeFn.id ? { ...f, ...patch } : f)),
      label
    );
  };

  const sampleArg = activeFn?.arguments[0]?.name ?? 't';
  const sampleMax = sampleArg === 'attempt' ? 8 : 120;

  const evalState = useMemo(() => {
    if (!activeFn) return { valid: false, error: 'No function', points: [] as { x: number; y: number }[], tests: [] as { name: string; actual: number | null; expected?: number | null; passed: boolean; error?: string }[] };
    const baseVars: Record<string, number> = { t: 0, dt: 1, attempt: 1, x: 0, y: 0 };
    for (const a of activeFn.arguments) baseVars[a.name] = a.default;

    const probe = evaluateSafeExpressionLocal(activeFn.expression, baseVars, noiseLibrary, curves);
    if (!probe.ok) {
      return { valid: false, error: probe.error, points: [], tests: [] };
    }

    const points: { x: number; y: number }[] = [];
    const steps = 60;
    for (let i = 0; i <= steps; i++) {
      const x = (sampleMax * i) / steps;
      const r = evaluateSafeExpressionLocal(activeFn.expression, { ...baseVars, [sampleArg]: x }, noiseLibrary, curves);
      let y = r.ok ? r.value : 0;
      if (activeFn.min_output !== null && activeFn.min_output !== undefined) y = Math.max(activeFn.min_output, y);
      if (activeFn.max_output !== null && activeFn.max_output !== undefined) y = Math.min(activeFn.max_output, y);
      points.push({ x, y });
    }

    const tests = activeFn.test_cases.map((tc) => {
      const r = evaluateSafeExpressionLocal(activeFn.expression, { ...baseVars, ...tc.inputs }, noiseLibrary, curves);
      if (!r.ok) return { name: tc.name, actual: null, expected: tc.expected, passed: false, error: r.error };
      const tol = tc.tolerance ?? 1e-3;
      const passed = tc.expected === null || tc.expected === undefined ? true : Math.abs(r.value - tc.expected) <= tol;
      return { name: tc.name, actual: r.value, expected: tc.expected, passed };
    });

    return { valid: true, error: null, points, tests };
  }, [activeFn, noiseLibrary, curves, sampleArg, sampleMax]);

  const addFunction = () => {
    const id = `fn_${Date.now().toString(36).slice(-4)}`;
    const created: CustomExpressionSpec = {
      id,
      name: `Custom Function #${functions.length + 1}`,
      description: 'Safe mathematical function usable in Actors, Timeline & Blueprints.',
      version: 1,
      expression: '40 + 15 * sin(t / 10)',
      arguments: [{ name: 't', port_type: 'time', unit: 's', default: 0, min_value: 0, max_value: 120 }],
      return_type: 'rate',
      return_unit: 'rps',
      min_output: 0,
      max_output: 100,
      test_cases: [{ name: 'T=0 -> 40', inputs: { t: 0 }, expected: 40 }],
    };
    onChangeFunctions([...functions, created], `Created function '${created.name}'`);
    setSelectedId(id);
  };

  if (!activeFn) return <div className="pg2-empty">No custom functions defined.</div>;

  const yMin = Math.min(0, ...evalState.points.map((p) => p.y));
  const yMax = Math.max(1, ...evalState.points.map((p) => p.y));
  const spanY = Math.max(1e-6, yMax - yMin);
  const poly = evalState.points
    .map((pt) => {
      const px = 38 + (pt.x / Math.max(1e-6, sampleMax)) * 490;
      const py = 165 - ((pt.y - yMin) / spanY) * 140;
      return `${px.toFixed(1)},${py.toFixed(1)}`;
    })
    .join(' ');

  return (
    <div className="pg2-split-editor" data-testid="pg2-function-editor">
      <aside className="pg2-list-sidebar">
        <div className="pg2-section-head">
          <strong>Custom Functions</strong>
          <button type="button" className="pg2-btn-sm" onClick={addFunction}><Plus size={12} /> Add</button>
        </div>
        {functions.map((fn) => (
          <button
            key={fn.id}
            type="button"
            className={`pg2-list-item ${fn.id === activeFn.id ? 'active' : ''}`}
            onClick={() => setSelectedId(fn.id)}
          >
            <div>
              <strong>{fn.name}</strong>
              <div className="pg2-code-mini">{fn.expression}</div>
            </div>
            <span className="pg2-muted">v{fn.version}</span>
          </button>
        ))}
      </aside>

      <div className="pg2-editor-main">
        <div className="pg2-editor-topbar">
          <input
            type="text"
            className="pg2-title-input"
            value={activeFn.name}
            onChange={(e) => patchFn({ name: e.target.value }, `Renamed function '${e.target.value}'`)}
          />
          <button
            type="button"
            className="pg2-btn primary"
            disabled={!evalState.valid}
            onClick={() => onInsertAsBlueprintTile(activeFn)}
          >
            <Sparkles size={13} /> Use as Blueprint Tile
          </button>
        </div>

        <div className="pg2-form-grid">
          <label className="pg2-field pg2-field-wide">
            <span>Safe Expression (no eval/scripts · supports sin, cos, clamp, min, max, if, noise, curve)</span>
            <input
              type="text"
              className="pg2-expr-input"
              data-testid="pg2-function-expr-input"
              value={activeFn.expression}
              onChange={(e) => patchFn({ expression: e.target.value }, `Edited expression '${activeFn.name}'`)}
            />
          </label>
          <label className="pg2-field">
            <span>Return Unit</span>
            <input
              type="text"
              value={activeFn.return_unit ?? ''}
              onChange={(e) => patchFn({ return_unit: e.target.value || null }, 'Updated return unit')}
            />
          </label>
          <label className="pg2-field">
            <span>Min Output</span>
            <input
              type="number"
              value={activeFn.min_output ?? ''}
              onChange={(e) => patchFn({ min_output: e.target.value === '' ? null : Number(e.target.value) }, 'Updated min output')}
            />
          </label>
          <label className="pg2-field">
            <span>Max Output</span>
            <input
              type="number"
              value={activeFn.max_output ?? ''}
              onChange={(e) => patchFn({ max_output: e.target.value === '' ? null : Number(e.target.value) }, 'Updated max output')}
            />
          </label>
        </div>

        {evalState.valid ? (
          <div className="pg2-pill ok"><CheckCircle2 size={12} /> Validated AST · Safe deterministic execution</div>
        ) : (
          <div className="pg2-inline-alert" data-testid="pg2-function-error">
            <AlertTriangle size={13} /> {evalState.error}
          </div>
        )}

        {/* Live Function Preview Plot */}
        <div className="pg2-card">
          <div className="pg2-section-head">
            <strong>Function Plot Preview ({sampleArg} ∈ [0, {sampleMax}])</strong>
            <span className="pg2-muted">Unit: {activeFn.return_unit ?? 'scalar'}</span>
          </div>
          <svg viewBox="0 0 550 185" className="pg2-svg-plot">
            <line x1="38" y1="25" x2="38" y2="165" stroke="var(--border)" />
            <line x1="38" y1="165" x2="528" y2="165" stroke="var(--border)" />
            <text x="34" y="30" textAnchor="end" fontSize="10" fill="var(--text-muted)">{yMax.toFixed(1)}</text>
            <text x="34" y="168" textAnchor="end" fontSize="10" fill="var(--text-muted)">{yMin.toFixed(1)}</text>
            <text x="528" y="180" textAnchor="end" fontSize="10" fill="var(--text-muted)">{sampleArg}={sampleMax}</text>
            {poly && <polyline fill="none" stroke="#38bdf8" strokeWidth="2.4" points={poly} />}
          </svg>
        </div>

        {/* Test Cases Table */}
        <div className="pg2-card">
          <div className="pg2-section-head">
            <strong>Validation Test Cases</strong>
            <button
              type="button"
              className="pg2-btn-sm"
              onClick={() =>
                patchFn(
                  {
                    test_cases: [
                      ...activeFn.test_cases,
                      { name: `Case ${activeFn.test_cases.length + 1}`, inputs: { [sampleArg]: 2 }, expected: null },
                    ],
                  },
                  'Added function test case'
                )
              }
            >
              <Plus size={12} /> Add Case
            </button>
          </div>
          <table className="pg2-table">
            <thead>
              <tr>
                <th>Case</th>
                <th>Inputs</th>
                <th>Expected</th>
                <th>Actual</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {evalState.tests.map((tc, i) => (
                <tr key={i}>
                  <td>{tc.name}</td>
                  <td><code>{JSON.stringify(activeFn.test_cases[i]?.inputs)}</code></td>
                  <td>{tc.expected ?? 'any'}</td>
                  <td><strong>{tc.actual ?? 'ERR'}</strong></td>
                  <td>
                    <span className={`pg2-pill ${tc.passed ? 'ok' : 'crit'}`}>
                      {tc.passed ? 'PASS' : 'FAIL'}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 2. Interactive Curve Editor (Section 11)
// ---------------------------------------------------------------------------

export interface CurveEditorV2Props {
  curves: CurveSpec[];
  onChangeCurves: (next: CurveSpec[], label: string) => void;
}

export function CurveEditorV2({ curves, onChangeCurves }: CurveEditorV2Props) {
  const [selectedId, setSelectedId] = useState(curves[0]?.id ?? '');
  const [dragIdx, setDragIdx] = useState<number | null>(null);
  const [dragPreviewPts, setDragPreviewPts] = useState<CurveKeyframe[] | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const activeCurve = useMemo(
    () => curves.find((c) => c.id === selectedId) ?? curves[0],
    [curves, selectedId]
  );

  const displayCurve = useMemo(
    () => (activeCurve && dragPreviewPts ? { ...activeCurve, points: dragPreviewPts } : activeCurve),
    [activeCurve, dragPreviewPts]
  );

  const patchCurve = (patch: Partial<CurveSpec>, label: string) => {
    if (!activeCurve) return;
    onChangeCurves(
      curves.map((c) => (c.id === activeCurve.id ? { ...c, ...patch } : c)),
      label
    );
  };

  const tMax = 120;
  const vMin = activeCurve?.min_value ?? 0;
  const vMax = activeCurve?.max_value ?? 1;
  const vSpan = Math.max(1e-6, vMax - vMin);

  const toX = (t: number) => 42 + (t / tMax) * 520;
  const toY = (v: number) => 200 - ((v - vMin) / vSpan) * 170;

  const polyline = useMemo(() => {
    if (!displayCurve) return '';
    const pts: string[] = [];
    for (let i = 0; i <= 120; i++) {
      const y = evaluateCurveLocal(displayCurve, i);
      pts.push(`${toX(i).toFixed(1)},${toY(y).toFixed(1)}`);
    }
    return pts.join(' ');
  }, [displayCurve, vMin, vSpan]);

  const handleSvgPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (dragIdx === null || !activeCurve || !svgRef.current || !Number.isFinite(e.clientX) || !Number.isFinite(e.clientY)) return;
    const rect = svgRef.current.getBoundingClientRect();
    const sx = ((e.clientX - rect.left) / Math.max(1, rect.width)) * 580;
    const sy = ((e.clientY - rect.top) / Math.max(1, rect.height)) * 225;
    const nt = Math.max(0, Math.min(tMax, Math.round(((sx - 42) / 520) * tMax)));
    const nv = Math.max(vMin, Math.min(vMax, Math.round((vMin + ((200 - sy) / 170) * vSpan) * 100) / 100));
    const basePts = dragPreviewPts ?? activeCurve.points;
    const nextPts = basePts.map((pt, idx) => (idx === dragIdx ? { ...pt, t: nt, value: nv } : pt));
    setDragPreviewPts(nextPts);
  };

  const commitCurveDrag = () => {
    const idx = dragIdx;
    const preview = dragPreviewPts;
    setDragIdx(null);
    setDragPreviewPts(null);
    if (idx === null || !preview || !activeCurve) return;
    const sorted = [...preview].sort((a, b) => a.t - b.t);
    patchCurve({ points: sorted }, `Dragged curve keyframe #${idx + 1}`);
  };

  const addCurve = () => {
    const id = `curve_${Date.now().toString(36).slice(-4)}`;
    const next: CurveSpec = {
      id,
      name: `Curve #${curves.length + 1}`,
      description: 'Temporal procedural curve.',
      input_unit: 's',
      output_unit: 'ratio',
      points: [
        { t: 0, value: 0.3, interpolation: 'smooth' },
        { t: 45, value: 0.9, interpolation: 'bezier', handle_out_dt: 15, handle_out_dv: 0.1 },
        { t: 90, value: 0.4, interpolation: 'linear' },
        { t: 120, value: 0.5, interpolation: 'linear' },
      ],
      min_value: 0,
      max_value: 1,
      repeat_mode: 'none',
      reverse: false,
      time_scale: 1,
      value_scale: 1,
      value_offset: 0,
    };
    onChangeCurves([...curves, next], `Added curve '${next.name}'`);
    setSelectedId(id);
  };

  if (!activeCurve) return <div className="pg2-empty">No curves available.</div>;

  return (
    <div className="pg2-split-editor" data-testid="pg2-curve-editor">
      <aside className="pg2-list-sidebar">
        <div className="pg2-section-head">
          <strong>Curves</strong>
          <button type="button" className="pg2-btn-sm" onClick={addCurve}><Plus size={12} /> Add</button>
        </div>
        {curves.map((c) => (
          <button
            key={c.id}
            type="button"
            className={`pg2-list-item ${c.id === activeCurve.id ? 'active' : ''}`}
            onClick={() => setSelectedId(c.id)}
          >
            <div>
              <strong>{c.name}</strong>
              <div className="pg2-muted">{c.points.length} keyframes · {c.repeat_mode}</div>
            </div>
          </button>
        ))}
      </aside>

      <div className="pg2-editor-main">
        <div className="pg2-editor-topbar">
          <input
            type="text"
            className="pg2-title-input"
            value={activeCurve.name}
            onChange={(e) => patchCurve({ name: e.target.value }, 'Renamed curve')}
          />
          <button
            type="button"
            className="pg2-btn"
            onClick={() =>
              patchCurve(
                {
                  points: [...activeCurve.points, { t: 60, value: (vMin + vMax) / 2, interpolation: 'smooth' as CurveInterpolation }].sort(
                    (a, b) => a.t - b.t
                  ),
                },
                'Added curve keyframe'
              )
            }
          >
            <Plus size={13} /> Add Keyframe
          </button>
        </div>

        <div className="pg2-form-grid">
          <label className="pg2-field">
            <span>Repeat Mode</span>
            <select
              value={activeCurve.repeat_mode}
              onChange={(e) => patchCurve({ repeat_mode: e.target.value as CurveRepeatMode }, 'Changed curve repeat mode')}
            >
              <option value="none">None (Clamp)</option>
              <option value="loop">Loop</option>
              <option value="pingpong">Ping-Pong</option>
            </select>
          </label>
          <label className="pg2-field">
            <span>Time Scale</span>
            <input
              type="number"
              step="0.1"
              min="0.1"
              max="10"
              value={activeCurve.time_scale}
              onChange={(e) => patchCurve({ time_scale: Math.max(0.1, Number(e.target.value)) }, 'Changed time scale')}
            />
          </label>
          <label className="pg2-field">
            <span>Value Scale</span>
            <input
              type="number"
              step="0.1"
              value={activeCurve.value_scale}
              onChange={(e) => patchCurve({ value_scale: Number(e.target.value) }, 'Changed value scale')}
            />
          </label>
          <label className="pg2-field pg2-check">
            <input
              type="checkbox"
              checked={activeCurve.reverse}
              onChange={(e) => patchCurve({ reverse: e.target.checked }, 'Toggled curve reverse')}
            />
            <span>Reverse Curve</span>
          </label>
        </div>

        <div className="pg2-card">
          <div className="pg2-section-head">
            <strong>Interactive Curve Canvas (drag vertices directly)</strong>
            <span className="pg2-muted">[{vMin}..{vMax}] {activeCurve.output_unit}</span>
          </div>
          <svg
            ref={svgRef}
            viewBox="0 0 580 225"
            className="pg2-svg-plot pg2-curve-canvas"
            data-testid="pg2-curve-svg"
            onPointerMove={handleSvgPointerMove}
            onPointerUp={commitCurveDrag}
            onPointerLeave={commitCurveDrag}
          >
            {[0, 30, 60, 90, 120].map((t) => (
              <g key={t}>
                <line x1={toX(t)} y1="25" x2={toX(t)} y2="200" stroke="var(--border)" strokeDasharray="3 3" />
                <text x={toX(t)} y="216" textAnchor="middle" fontSize="10" fill="var(--text-muted)">T={t}s</text>
              </g>
            ))}
            <polyline fill="none" stroke="#a855f7" strokeWidth="2.6" points={polyline} />
            {(displayCurve?.points ?? []).map((pt, idx) => (
              <g key={idx}>
                <circle
                  cx={toX(pt.t)}
                  cy={toY(pt.value)}
                  r={dragIdx === idx ? 7 : 5.5}
                  fill="#f59e0b"
                  stroke="#0b1017"
                  strokeWidth="1.8"
                  style={{ cursor: 'grab' }}
                  data-testid={`pg2-curve-pt-${idx}`}
                  onPointerDown={() => {
                    setDragIdx(idx);
                    setDragPreviewPts(activeCurve.points);
                  }}
                />
                <text x={toX(pt.t)} y={toY(pt.value) - 10} textAnchor="middle" fontSize="9.5" fill="var(--text-strong)">
                  {pt.value.toFixed(2)}
                </text>
              </g>
            ))}
          </svg>
        </div>

        <div className="pg2-card">
          <strong>Keyframes</strong>
          <table className="pg2-table">
            <thead>
              <tr>
                <th>Time (s)</th>
                <th>Value</th>
                <th>Interpolation</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {activeCurve.points.map((pt, idx) => (
                <tr key={idx}>
                  <td>
                    <input
                      type="number"
                      value={pt.t}
                      onChange={(e) => {
                        const pts = activeCurve.points.map((p, i) => (i === idx ? { ...p, t: Number(e.target.value) } : p));
                        patchCurve({ points: pts }, 'Edited keyframe time');
                      }}
                    />
                  </td>
                  <td>
                    <input
                      type="number"
                      step="0.05"
                      value={pt.value}
                      onChange={(e) => {
                        const pts = activeCurve.points.map((p, i) => (i === idx ? { ...p, value: Number(e.target.value) } : p));
                        patchCurve({ points: pts }, 'Edited keyframe value');
                      }}
                    />
                  </td>
                  <td>
                    <select
                      value={pt.interpolation}
                      onChange={(e) => {
                        const pts = activeCurve.points.map((p, i) =>
                          i === idx ? { ...p, interpolation: e.target.value as CurveInterpolation } : p
                        );
                        patchCurve({ points: pts }, 'Changed keyframe interpolation');
                      }}
                    >
                      <option value="step">Step</option>
                      <option value="linear">Linear</option>
                      <option value="smooth">Smooth</option>
                      <option value="bezier">Bézier</option>
                    </select>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="pg2-icon-tiny"
                      disabled={activeCurve.points.length <= 2}
                      onClick={() =>
                        patchCurve({ points: activeCurve.points.filter((_, i) => i !== idx) }, 'Removed keyframe')
                      }
                    >
                      <Trash2 size={12} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 3. Shared Procedural Noise Signal Library (Section 13)
// ---------------------------------------------------------------------------

export interface NoiseLibraryEditorV2Props {
  noiseLibrary: NamedNoiseSource[];
  onChangeNoiseLibrary: (next: NamedNoiseSource[], label: string) => void;
}

export function NoiseLibraryEditorV2({ noiseLibrary, onChangeNoiseLibrary }: NoiseLibraryEditorV2Props) {
  const [selectedId, setSelectedId] = useState(noiseLibrary[0]?.id ?? '');
  const active = useMemo(
    () => noiseLibrary.find((n) => n.id === selectedId) ?? noiseLibrary[0],
    [noiseLibrary, selectedId]
  );

  const patch = (next: Partial<NamedNoiseSource>, label: string) => {
    if (!active) return;
    onChangeNoiseLibrary(
      noiseLibrary.map((n) => (n.id === active.id ? { ...n, ...next } : n)),
      label
    );
  };

  const preview = useMemo(() => (active ? computeNoisePreviewLocal(active, 120) : null), [active]);

  const addSource = () => {
    const id = `noise_${Date.now().toString(36).slice(-4)}`;
    const src: NamedNoiseSource = {
      id,
      name: `Signal #${noiseLibrary.length + 1}`,
      description: 'Shared deterministic procedural signal.',
      spec: { kind: 'gaussian', mode: 'temporal', amplitude: 0.25, frequency: 0.15, seed: 42 + noiseLibrary.length * 11, bias: 0, scale: 1, persistence: 0.5, correlation: 0.3 },
      duration_sec: 120,
      temporal_resolution_sec: 1,
      sharing_mode: 'shared_signal',
      render_only: false,
    };
    onChangeNoiseLibrary([...noiseLibrary, src], `Added Noise Signal '${src.name}'`);
    setSelectedId(id);
  };

  if (!active || !preview) return <div className="pg2-empty">No noise sources defined.</div>;

  const span = Math.max(1e-6, preview.stats.max - preview.stats.min);
  const poly = preview.values
    .map((v, idx) => {
      const x = 32 + (idx / Math.max(1, preview.values.length - 1)) * 500;
      const y = 148 - ((v - preview.stats.min) / span) * 120;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');

  return (
    <div className="pg2-split-editor" data-testid="pg2-noise-editor">
      <aside className="pg2-list-sidebar">
        <div className="pg2-section-head">
          <strong>Shared Noise Library</strong>
          <button type="button" className="pg2-btn-sm" onClick={addSource}><Plus size={12} /> Add</button>
        </div>
        {noiseLibrary.map((src) => (
          <button
            key={src.id}
            type="button"
            className={`pg2-list-item ${src.id === active.id ? 'active' : ''}`}
            onClick={() => setSelectedId(src.id)}
          >
            <div>
              <strong>{src.name}</strong>
              <div className="pg2-muted">{src.spec.kind} · {src.sharing_mode === 'shared_signal' ? 'Shared' : 'Independent'}</div>
            </div>
          </button>
        ))}
      </aside>

      <div className="pg2-editor-main">
        <div className="pg2-editor-topbar">
          <input
            type="text"
            className="pg2-title-input"
            value={active.name}
            onChange={(e) => patch({ name: e.target.value }, 'Renamed noise source')}
          />
          <span className="pg2-pill ok">ID: <code>{active.id}</code></span>
        </div>

        <div className="pg2-form-grid">
          <label className="pg2-field">
            <span>Generator Kind</span>
            <select
              value={active.spec.kind}
              onChange={(e) => patch({ spec: { ...active.spec, kind: e.target.value as NoiseKind } }, 'Changed noise kind')}
            >
              {NOISE_KINDS_META.map((m) => (
                <option key={m.kind} value={m.kind}>{m.label}</option>
              ))}
            </select>
          </label>
          <label className="pg2-field">
            <span>Mode</span>
            <select
              value={active.spec.mode}
              onChange={(e) => patch({ spec: { ...active.spec, mode: e.target.value as NoiseMode } }, 'Changed noise mode')}
            >
              <option value="temporal">Temporal</option>
              <option value="spatial">Spatial</option>
              <option value="correlated">Correlated</option>
              <option value="independent">Independent</option>
              <option value="visual">Visual Only</option>
            </select>
          </label>
          <label className="pg2-field">
            <span>Consumer Stream Semantics</span>
            <select
              value={active.sharing_mode}
              onChange={(e) => patch({ sharing_mode: e.target.value as NoiseSharingMode }, 'Changed noise sharing mode')}
            >
              <option value="shared_signal">Shared Signal (identical across consumers)</option>
              <option value="independent_stream">Independent Stream (per-consumer seed)</option>
            </select>
          </label>
          <label className="pg2-field">
            <span>Seed</span>
            <input
              type="number"
              value={active.spec.seed}
              onChange={(e) => patch({ spec: { ...active.spec, seed: Number(e.target.value) } }, 'Changed noise seed')}
            />
          </label>
          <label className="pg2-field">
            <span>Amplitude</span>
            <input
              type="number"
              step="0.05"
              value={active.spec.amplitude}
              onChange={(e) => patch({ spec: { ...active.spec, amplitude: Number(e.target.value) } }, 'Changed noise amplitude')}
            />
          </label>
          <label className="pg2-field">
            <span>Frequency</span>
            <input
              type="number"
              step="0.02"
              value={active.spec.frequency}
              onChange={(e) => patch({ spec: { ...active.spec, frequency: Number(e.target.value) } }, 'Changed noise frequency')}
            />
          </label>
          <label className="pg2-field">
            <span>Bias</span>
            <input
              type="number"
              step="0.1"
              value={active.spec.bias}
              onChange={(e) => patch({ spec: { ...active.spec, bias: Number(e.target.value) } }, 'Changed noise bias')}
            />
          </label>
          <label className="pg2-field">
            <span>Persistence</span>
            <input
              type="number"
              step="0.05"
              min="0"
              max="1"
              value={active.spec.persistence}
              onChange={(e) => patch({ spec: { ...active.spec, persistence: Number(e.target.value) } }, 'Changed noise persistence')}
            />
          </label>
          <label className="pg2-field pg2-check">
            <input
              type="checkbox"
              checked={active.render_only}
              onChange={(e) => patch({ render_only: e.target.checked }, 'Toggled render-only noise')}
            />
            <span>Render-Only (never affects simulation)</span>
          </label>
        </div>

        <div className="pg2-card">
          <div className="pg2-section-head">
            <strong>Waveform Preview & Statistics</strong>
            <span className="pg2-muted">
              min {preview.stats.min} · p10 {preview.stats.p10} · mean {preview.stats.mean} · p90 {preview.stats.p90} · max {preview.stats.max} · σ={preview.stats.std}
            </span>
          </div>
          <svg viewBox="0 0 550 165" className="pg2-svg-plot">
            <line x1="32" y1="20" x2="32" y2="148" stroke="var(--border)" />
            <line x1="32" y1="148" x2="532" y2="148" stroke="var(--border)" />
            <polyline fill="none" stroke="#14b8a6" strokeWidth="2.2" points={poly} />
          </svg>
        </div>
      </div>
    </div>
  );
}
