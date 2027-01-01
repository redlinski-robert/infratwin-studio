import { useState } from 'react';
import { Activity, Copy, LineChart, Plus, Trash2, X } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import type {
  SignalDefinitionItem,
  SignalPreviewResponse,
  SignalSharingMode,
} from '../types/infratwin';

interface Props {
  projectId: string;
  signal: SignalDefinitionItem;
  onClose: () => void;
  onSaved: (updated: SignalDefinitionItem) => void;
  onCloneAndEdit: (signal: SignalDefinitionItem) => Promise<void>;
}

interface CurvePointDraft {
  t: number;
  value: number;
  interpolation: 'linear' | 'smooth' | 'step';
}

function num(val: unknown, fallback: number): number {
  return typeof val === 'number' && Number.isFinite(val) ? val : fallback;
}

function str(val: unknown, fallback = ''): string {
  return typeof val === 'string' ? val : fallback;
}

function extractCurvePoints(spec: Record<string, unknown>): CurvePointDraft[] {
  const raw = spec.points;
  if (!Array.isArray(raw) || raw.length === 0) {
    return [
      { t: 0, value: 0.5, interpolation: 'smooth' },
      { t: 60, value: 1.4, interpolation: 'smooth' },
      { t: 120, value: 0.5, interpolation: 'smooth' },
    ];
  }
  return raw.map((pt, idx) => {
    const obj = (pt && typeof pt === 'object' ? pt : {}) as Record<string, unknown>;
    const interp = str(obj.interpolation, 'smooth');
    return {
      t: num(obj.t, idx * 30),
      value: num(obj.value, 1.0),
      interpolation: interp === 'linear' || interp === 'step' ? interp : 'smooth',
    };
  });
}

/**
 * Dedicated modal editor for global BAS SignalDefinitions (`noise`, `curve`, `expression`, `distribution`).
 * Built-in entries open read-only with a one-click Clone & Edit workflow.
 */
export function SignalEditorModal({
  projectId,
  signal,
  onClose,
  onSaved,
  onCloneAndEdit,
}: Props) {
  const { locale, t } = useI18n();
  const readOnly = signal.is_builtin;
  const spec = signal.spec || {};

  const [name, setName] = useState(locale === 'pl' ? signal.name_pl || signal.name : signal.name);
  const [description, setDescription] = useState(signal.description || '');
  const [unit, setUnit] = useState(signal.unit || 'ratio');
  const [sharingMode, setSharingMode] = useState<SignalSharingMode>(signal.sharing_mode);

  // Noise fields
  const [noiseKind, setNoiseKind] = useState(str(spec.kind, 'gaussian'));
  const [noiseAmp, setNoiseAmp] = useState<number>(num(spec.amplitude, 0.25));
  const [noiseFreq, setNoiseFreq] = useState<number>(num(spec.frequency, 0.2));
  const [noiseMin, setNoiseMin] = useState<number>(num(spec.minimum, -0.5));
  const [noiseMax, setNoiseMax] = useState<number>(num(spec.maximum, 0.5));
  const [noiseSeed, setNoiseSeed] = useState<number>(num(spec.seed, 42));

  // Curve fields
  const [curvePoints, setCurvePoints] = useState<CurvePointDraft[]>(() => extractCurvePoints(spec));

  // Expression fields
  const [exprText, setExprText] = useState(str(spec.expression, '1.0 + 0.4 * sin(t * 0.1)'));
  const [exprMin, setExprMin] = useState<string>(spec.min_output != null ? String(spec.min_output) : '');
  const [exprMax, setExprMax] = useState<string>(spec.max_output != null ? String(spec.max_output) : '');

  // Distribution fields
  const [distKind, setDistKind] = useState(str(spec.dist_kind, 'poisson'));
  const [distParamA, setDistParamA] = useState<number>(num(spec.param_a, 20));
  const [distParamB, setDistParamB] = useState<number>(num(spec.param_b, 1));
  const [distMin, setDistMin] = useState<string>(spec.min_value != null ? String(spec.min_value) : '');
  const [distMax, setDistMax] = useState<string>(spec.max_value != null ? String(spec.max_value) : '');
  const [distSeed, setDistSeed] = useState<number>(num(spec.seed, 42));

  const [preview, setPreview] = useState<SignalPreviewResponse | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const buildSpec = (): Record<string, unknown> => {
    if (signal.kind === 'noise') {
      return {
        ...spec,
        kind: noiseKind,
        mode: str(spec.mode, 'independent'),
        amplitude: noiseAmp,
        frequency: noiseFreq,
        minimum: noiseMin,
        maximum: noiseMax,
        seed: Math.max(0, Math.round(noiseSeed)),
        bias: num(spec.bias, 0.0),
        scale: num(spec.scale, 1.0),
        stream_key: str(spec.stream_key, signal.key),
      };
    }
    if (signal.kind === 'curve') {
      const sortedPts = [...curvePoints].sort((a, b) => a.t - b.t);
      return {
        ...spec,
        id: str(spec.id, signal.key),
        name: name.trim() || signal.name,
        input_unit: str(spec.input_unit, 's'),
        output_unit: unit.trim() || 'ratio',
        points: sortedPts,
      };
    }
    if (signal.kind === 'expression') {
      return {
        ...spec,
        id: str(spec.id, signal.key),
        name: name.trim() || signal.name,
        expression: exprText.trim(),
        return_type: str(spec.return_type, 'float'),
        return_unit: unit.trim() || 'ratio',
        min_output: exprMin.trim() !== '' ? Number(exprMin) : null,
        max_output: exprMax.trim() !== '' ? Number(exprMax) : null,
      };
    }
    return {
      ...spec,
      dist_kind: distKind,
      param_a: distParamA,
      param_b: distParamB,
      min_value: distMin.trim() !== '' ? Number(distMin) : null,
      max_value: distMax.trim() !== '' ? Number(distMax) : null,
      seed: Math.max(0, Math.round(distSeed)),
    };
  };

  const handleSave = async () => {
    if (readOnly || saving) return;
    setSaving(true);
    setError('');
    try {
      const trimmed = name.trim();
      const updated = await api.updateSignal(projectId, signal.id, {
        ...(locale === 'pl'
          ? { name_pl: trimmed || signal.name_pl || signal.name }
          : { name: trimmed || signal.name }),
        description: description.trim(),
        unit: unit.trim() || signal.unit,
        sharing_mode: sharingMode,
        spec: buildSpec(),
      });
      onSaved(updated);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };

  const handleRefreshPreview = async () => {
    setError('');
    try {
      const payload = readOnly
        ? { steps: 48, dt_sec: 1.0, seed: 42 }
        : {
            steps: 48,
            dt_sec: 1.0,
            seed: 42,
            spec_override: buildSpec(),
            sharing_mode_override: sharingMode,
          };
      const res = await api.previewSignal(projectId, signal.id, payload);
      setPreview(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const sparklinePoly = (() => {
    if (!preview || preview.values.length === 0) return '';
    const minV = preview.stats.min;
    const span = Math.max(1e-6, preview.stats.max - minV);
    return preview.values
      .map((v, i) => {
        const x = preview.values.length > 1 ? (i / (preview.values.length - 1)) * 260 : 0;
        const y = 44 - ((v - minV) / span) * 36;
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  })();

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={name}
      data-testid={`signal-editor-modal-${signal.kind}`}
    >
      <div className="modal-card behavioral-editor-modal">
        <header className="behavioral-editor-header">
          <div className="behavioral-editor-title">
            <Activity size={16} />
            <strong>{t('behavioral.signalEditor.title')}: {name}</strong>
            <span className="behavioral-dock-type-pill">
              {t(`behavioral.signalKind.${signal.kind}`)}
            </span>
            <span className={`behavioral-dock-badge scope-${signal.scope}`}>{signal.scope}</span>
          </div>
          <button type="button" className="btn-xs" aria-label={t('common.close')} onClick={onClose}>
            <X size={14} />
          </button>
        </header>

        {readOnly && (
          <div className="behavioral-editor-readonly-banner" data-testid="signal-editor-readonly">
            <span>{t('behavioral.readOnlyBuiltin')}</span>
            <button
              type="button"
              className="btn-xs primary"
              data-testid="signal-editor-clone-btn"
              onClick={() => void onCloneAndEdit(signal)}
            >
              <Copy size={12} />
              {t('behavioral.cloneAndEdit')}
            </button>
          </div>
        )}

        {error && (
          <div className="behavioral-dock-error" role="alert">
            {error}
          </div>
        )}

        <div className="behavioral-editor-body">
          <section className="behavioral-editor-section">
            <div className="behavioral-editor-grid-3">
              <label>
                <span>{t('behavioral.fieldName')}</span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  data-testid="signal-editor-name"
                />
              </label>
              <label>
                <span>{t('behavioral.signalEditor.unit')}</span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={unit}
                  onChange={(e) => setUnit(e.target.value)}
                  data-testid="signal-editor-unit"
                />
              </label>
              <label>
                <span>{t('behavioral.signalEditor.sharingMode')}</span>
                <select
                  disabled={readOnly}
                  value={sharingMode}
                  onChange={(e) => setSharingMode(e.target.value as SignalSharingMode)}
                  data-testid="signal-editor-sharing-mode"
                >
                  <option value="shared_signal">shared_signal</option>
                  <option value="independent_stream">independent_stream</option>
                </select>
              </label>
            </div>
            <label>
              <span>{t('behavioral.fieldDescription')}</span>
              <textarea
                rows={2}
                disabled={readOnly}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </label>
          </section>

          {signal.kind === 'noise' && (
            <section className="behavioral-editor-section" data-testid="signal-editor-noise-fields">
              <div className="behavioral-editor-grid-3">
                <label>
                  <span>{t('behavioral.signalEditor.noiseKind')}</span>
                  <select disabled={readOnly} value={noiseKind} onChange={(e) => setNoiseKind(e.target.value)}>
                    <option value="gaussian">gaussian</option>
                    <option value="uniform">uniform</option>
                    <option value="perlin">perlin</option>
                    <option value="bursty">bursty</option>
                  </select>
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.amplitude')}</span>
                  <input
                    type="number"
                    step={0.05}
                    disabled={readOnly}
                    value={noiseAmp}
                    onChange={(e) => setNoiseAmp(Number(e.target.value))}
                    data-testid="signal-editor-noise-amp"
                  />
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.frequency')}</span>
                  <input
                    type="number"
                    step={0.05}
                    disabled={readOnly}
                    value={noiseFreq}
                    onChange={(e) => setNoiseFreq(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.minOutput')}</span>
                  <input
                    type="number"
                    step={0.1}
                    disabled={readOnly}
                    value={noiseMin}
                    onChange={(e) => setNoiseMin(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.maxOutput')}</span>
                  <input
                    type="number"
                    step={0.1}
                    disabled={readOnly}
                    value={noiseMax}
                    onChange={(e) => setNoiseMax(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.seed')}</span>
                  <input
                    type="number"
                    min={0}
                    disabled={readOnly}
                    value={noiseSeed}
                    onChange={(e) => setNoiseSeed(Number(e.target.value))}
                  />
                </label>
              </div>
            </section>
          )}

          {signal.kind === 'expression' && (
            <section className="behavioral-editor-section" data-testid="signal-editor-expr-fields">
              <label>
                <span>{t('behavioral.signalEditor.expression')}</span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={exprText}
                  onChange={(e) => setExprText(e.target.value)}
                  data-testid="signal-editor-expression"
                />
              </label>
              <div className="behavioral-editor-grid-3">
                <label>
                  <span>{t('behavioral.signalEditor.minOutput')}</span>
                  <input
                    type="number"
                    step="any"
                    disabled={readOnly}
                    value={exprMin}
                    onChange={(e) => setExprMin(e.target.value)}
                  />
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.maxOutput')}</span>
                  <input
                    type="number"
                    step="any"
                    disabled={readOnly}
                    value={exprMax}
                    onChange={(e) => setExprMax(e.target.value)}
                  />
                </label>
              </div>
            </section>
          )}

          {signal.kind === 'distribution' && (
            <section className="behavioral-editor-section" data-testid="signal-editor-dist-fields">
              <div className="behavioral-editor-grid-3">
                <label>
                  <span>{t('behavioral.signalEditor.distKind')}</span>
                  <select disabled={readOnly} value={distKind} onChange={(e) => setDistKind(e.target.value)}>
                    <option value="poisson">poisson</option>
                    <option value="normal">normal</option>
                    <option value="uniform">uniform</option>
                    <option value="lognormal">lognormal</option>
                    <option value="bernoulli">bernoulli</option>
                    <option value="exponential">exponential</option>
                  </select>
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.paramA')}</span>
                  <input
                    type="number"
                    step="any"
                    disabled={readOnly}
                    value={distParamA}
                    onChange={(e) => setDistParamA(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.paramB')}</span>
                  <input
                    type="number"
                    step="any"
                    disabled={readOnly}
                    value={distParamB}
                    onChange={(e) => setDistParamB(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.minOutput')}</span>
                  <input
                    type="number"
                    step="any"
                    disabled={readOnly}
                    value={distMin}
                    onChange={(e) => setDistMin(e.target.value)}
                  />
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.maxOutput')}</span>
                  <input
                    type="number"
                    step="any"
                    disabled={readOnly}
                    value={distMax}
                    onChange={(e) => setDistMax(e.target.value)}
                  />
                </label>
                <label>
                  <span>{t('behavioral.signalEditor.seed')}</span>
                  <input
                    type="number"
                    min={0}
                    disabled={readOnly}
                    value={distSeed}
                    onChange={(e) => setDistSeed(Number(e.target.value))}
                  />
                </label>
              </div>
            </section>
          )}

          {signal.kind === 'curve' && (
            <section className="behavioral-editor-section" data-testid="signal-editor-curve-fields">
              <div className="behavioral-dock-card-head">
                <strong>{t('behavioral.signalEditor.curvePoints')}</strong>
                {!readOnly && (
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() =>
                      setCurvePoints((prev) => [
                        ...prev,
                        {
                          t: (prev[prev.length - 1]?.t ?? 0) + 30,
                          value: 1.0,
                          interpolation: 'smooth',
                        },
                      ])
                    }
                  >
                    <Plus size={11} /> {t('behavioral.signalEditor.addPoint')}
                  </button>
                )}
              </div>
              <div className="behavioral-bindings-group">
                {curvePoints.map((pt, idx) => (
                  <div key={idx} className="behavioral-editor-grid-3">
                    <input
                      type="number"
                      step="any"
                      disabled={readOnly}
                      value={pt.t}
                      aria-label={`t-${idx}`}
                      onChange={(e) =>
                        setCurvePoints((prev) =>
                          prev.map((item, i) => (i === idx ? { ...item, t: Number(e.target.value) } : item))
                        )
                      }
                    />
                    <input
                      type="number"
                      step="any"
                      disabled={readOnly}
                      value={pt.value}
                      aria-label={`val-${idx}`}
                      onChange={(e) =>
                        setCurvePoints((prev) =>
                          prev.map((item, i) => (i === idx ? { ...item, value: Number(e.target.value) } : item))
                        )
                      }
                    />
                    <div className="behavioral-inline-control">
                      <select
                        disabled={readOnly}
                        value={pt.interpolation}
                        onChange={(e) =>
                          setCurvePoints((prev) =>
                            prev.map((item, i) =>
                              i === idx
                                ? { ...item, interpolation: e.target.value as CurvePointDraft['interpolation'] }
                                : item
                            )
                          )
                        }
                      >
                        <option value="smooth">smooth</option>
                        <option value="linear">linear</option>
                        <option value="step">step</option>
                      </select>
                      {!readOnly && curvePoints.length > 2 && (
                        <button
                          type="button"
                          className="btn-xs danger"
                          onClick={() => setCurvePoints((prev) => prev.filter((_, i) => i !== idx))}
                        >
                          <Trash2 size={11} />
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

          <section className="behavioral-editor-section">
            <div className="behavioral-dock-card-head">
              <button
                type="button"
                className="btn-xs"
                data-testid="signal-editor-preview-btn"
                onClick={() => void handleRefreshPreview()}
              >
                <LineChart size={12} /> {t('behavioral.signalEditor.testPreview')}
              </button>
            </div>
            {preview && (
              <div className="behavioral-sparkline-box" data-testid="signal-editor-sparkline">
                <svg viewBox="0 0 260 50" className="behavioral-sparkline-svg" role="img" aria-label={name}>
                  <polyline points={sparklinePoly} className="behavioral-sparkline-line" />
                </svg>
                <div className="behavioral-sparkline-stats">
                  <span>min {preview.stats.min}</span>
                  <span>avg {preview.stats.mean}</span>
                  <span>p90 {preview.stats.p90}</span>
                  <span>max {preview.stats.max}</span>
                </div>
              </div>
            )}
          </section>
        </div>

        <footer className="behavioral-editor-footer">
          <button type="button" className="btn-xs" onClick={onClose}>
            {t('behavioral.cancel')}
          </button>
          {!readOnly && (
            <button
              type="button"
              className="btn-xs primary"
              disabled={saving}
              data-testid="signal-editor-save-btn"
              onClick={() => void handleSave()}
            >
              {t('behavioral.saveChanges')}
            </button>
          )}
        </footer>
      </div>
    </div>
  );
}
