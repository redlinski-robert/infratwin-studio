import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CloudLightning,
  Copy,
  Play,
  ShieldCheck,
  Workflow,
  X,
  Zap,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n, type I18nKey } from '../i18n';
import type {
  BehaviorFlowItem,
  FailureMode,
  InfraModel,
  SignalDefinitionItem,
  SimulationEventDomain,
  SimulationEventEvaluationResponse,
  SimulationEventItem,
  SimulationEventKind,
  SimulationEventSeverity,
  SimulationEventSupportStatus,
  SimulationEventTargetScope,
} from '../types/infratwin';

interface Props {
  projectId: string;
  eventItem: SimulationEventItem;
  signals: SignalDefinitionItem[];
  flows: BehaviorFlowItem[];
  model?: InfraModel;
  onClose: () => void;
  onSaved: (updated: SimulationEventItem) => void;
  onCloneAndEdit: (eventItem: SimulationEventItem) => Promise<void>;
  onOpenFlowEditor?: (flowKey: string) => void;
  onSimulateEvent?: (eventItem: SimulationEventItem) => void;
}

const EVENT_DOMAINS: readonly SimulationEventDomain[] = [
  'physical',
  'os_process',
  'network',
  'data_storage',
  'application',
  'operational',
];

const EVENT_KINDS: readonly SimulationEventKind[] = [
  'disruption',
  'degradation',
  'environmental',
  'maintenance',
  'operational_change',
  'recovery',
];

const EVENT_SEVERITIES: readonly SimulationEventSeverity[] = ['low', 'medium', 'high', 'critical'];

const EVENT_TARGET_SCOPES: readonly SimulationEventTargetScope[] = [
  'component',
  'failure_domain',
  'location',
  'relationship',
  'architecture',
];

const EVENT_SUPPORT_STATUSES: readonly SimulationEventSupportStatus[] = [
  'SIMULATION_SUPPORTED',
  'PARTIALLY_SUPPORTED',
  'DETECTION_ONLY',
  'NOT_SUPPORTED',
];

const FAILURE_MODE_OPTIONS: readonly FailureMode[] = [
  'power_outage',
  'crash_outage',
  'hardware_destruction',
  'degradation_50pct',
  'network_partition',
  'data_corruption',
  'disk_exhaustion',
  'dns_failure',
  'iam_outage',
  'certificate_expiration',
];

/**
 * Modular editor & interactive Monte Carlo dry-run preview modal for SimulationEvent definitions.
 * Built-in 6-domain YAML catalog entries open read-only with one-click Clone & Edit.
 */
export function SimulationEventEditorModal({
  projectId,
  eventItem,
  signals,
  flows,
  model,
  onClose,
  onSaved,
  onCloneAndEdit,
  onOpenFlowEditor,
  onSimulateEvent,
}: Props) {
  const { locale, t } = useI18n();
  const readOnly = eventItem.is_builtin;
  const spec = eventItem.spec || {
    failure_mode: 'power_outage' as FailureMode,
    default_duration_min: 45,
    reversible: true,
    replace_mult: 0,
    data_loss_risk: false,
    degrade_only: false,
  };

  const [name, setName] = useState(locale === 'pl' ? eventItem.name_pl || eventItem.name : eventItem.name);
  const [description, setDescription] = useState(eventItem.description || '');
  const [domain, setDomain] = useState<SimulationEventDomain>(eventItem.domain);
  const [eventKind, setEventKind] = useState<SimulationEventKind>(eventItem.event_kind);
  const [severity, setSeverity] = useState<SimulationEventSeverity>(eventItem.severity);
  const [targetScope, setTargetScope] = useState<SimulationEventTargetScope>(eventItem.target_scope);
  const [simulationSupport, setSimulationSupport] = useState<SimulationEventSupportStatus>(
    eventItem.simulation_support
  );

  // Event physics & temporal parameters
  const [failureMode, setFailureMode] = useState<FailureMode>(spec.failure_mode || 'power_outage');
  const [defaultDurationMin, setDefaultDurationMin] = useState<number>(
    typeof spec.default_duration_min === 'number' ? spec.default_duration_min : 45
  );
  const [reversible, setReversible] = useState<boolean>(Boolean(spec.reversible));
  const [replaceMult, setReplaceMult] = useState<number>(
    typeof spec.replace_mult === 'number' ? spec.replace_mult : 0
  );
  const [dataLossRisk, setDataLossRisk] = useState<boolean>(Boolean(spec.data_loss_risk));
  const [degradeOnly, setDegradeOnly] = useState<boolean>(Boolean(spec.degrade_only));
  const [graceProp, setGraceProp] = useState<string>(spec.grace_period_property || '');

  // Modular bindings (Signals & Event Flow)
  const [durationSignalKey, setDurationSignalKey] = useState<string>(spec.duration_signal_key || '');
  const [mitigationSignalKey, setMitigationSignalKey] = useState<string>(
    spec.mitigation_failure_signal_key || ''
  );
  const [intensitySignalKey, setIntensitySignalKey] = useState<string>(spec.intensity_signal_key || '');
  const [eventFlowKey, setEventFlowKey] = useState<string>(spec.event_flow_key || '');

  // Interactive Dry-Run & Monte Carlo preview state
  const [previewSeed, setPreviewSeed] = useState<number>(42);
  const [previewMcRuns, setPreviewMcRuns] = useState<number>(25);
  const [previewUseStochastic, setPreviewUseStochastic] = useState<boolean>(
    Boolean(spec.duration_signal_key)
  );
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewResult, setPreviewResult] = useState<SimulationEventEvaluationResponse | null>(null);

  const [saving, setSaving] = useState(false);
  const [cloning, setCloning] = useState(false);
  const [error, setError] = useState('');

  const eventFlows = flows.filter((f) => f.flow_kind === 'event_flow');

  const handleClone = async () => {
    if (cloning) return;
    setCloning(true);
    setError('');
    try {
      await onCloneAndEdit(eventItem);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setCloning(false);
    }
  };

  const handleSave = async () => {
    if (readOnly || saving) return;
    setSaving(true);
    setError('');
    try {
      const trimmedName = name.trim();
      const namePatch =
        locale === 'pl'
          ? { name_pl: trimmedName || eventItem.name_pl || eventItem.name }
          : { name: trimmedName || eventItem.name };
      const updated = await api.updateSimulationEvent(projectId, eventItem.id, {
        ...namePatch,
        description: description.trim(),
        domain,
        event_kind: eventKind,
        severity,
        target_scope: targetScope,
        simulation_support: simulationSupport,
        spec: {
          ...spec,
          failure_mode: failureMode,
          default_duration_min: Math.max(0.5, Number(defaultDurationMin) || 45),
          reversible,
          replace_mult: Math.max(0, Math.min(1, Number(replaceMult) || 0)),
          data_loss_risk: dataLossRisk,
          degrade_only: degradeOnly,
          grace_period_property: graceProp.trim() || null,
          duration_signal_key: durationSignalKey || null,
          mitigation_failure_signal_key: mitigationSignalKey || null,
          intensity_signal_key: intensitySignalKey || null,
          event_flow_key: eventFlowKey || null,
        },
      });
      onSaved(updated);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };

  const handleDryRun = async () => {
    if (previewBusy) return;
    setPreviewBusy(true);
    setError('');
    try {
      const res = await api.evaluateSimulationEvent(projectId, eventItem.id, {
        model: model && model.components.length > 0 ? model : undefined,
        seed: Math.max(0, Math.round(previewSeed)),
        monte_carlo_runs: Math.max(1, Math.min(50, Math.round(previewMcRuns))),
        use_stochastic_duration: previewUseStochastic,
      });
      setPreviewResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setPreviewBusy(false);
    }
  };

  const limitations = spec.limitations ?? [];
  const caseStudies = spec.reference_case_studies ?? [];

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={t('behavioral.eventEditor.title')}
      data-testid={`simulation-event-editor-${eventItem.key}`}
    >
      <div className="modal-card behavioral-editor-modal">
        <header className="behavioral-editor-header">
          <div className="behavioral-editor-title">
            <CloudLightning size={16} />
            <strong>{name}</strong>
            <span className="behavioral-dock-type-pill">
              {t(`behavioral.eventDomain.${domain}` as I18nKey)}
            </span>
            <span className={`sim-event-pill sev-${severity}`}>
              {t(`behavioral.eventSeverity.${severity}` as I18nKey)}
            </span>
            <span className={`behavioral-dock-badge scope-${eventItem.scope}`}>{eventItem.scope}</span>
          </div>
          <button type="button" className="btn-xs" aria-label={t('common.close')} onClick={onClose}>
            <X size={14} />
          </button>
        </header>

        {readOnly && (
          <div className="behavioral-editor-readonly-banner" data-testid="event-editor-readonly">
            <span>{t('behavioral.readOnlyBuiltin')}</span>
            <button
              type="button"
              className="btn-xs primary"
              disabled={cloning}
              data-testid="event-editor-clone-btn"
              onClick={() => void handleClone()}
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
          {/* Core metadata */}
          <section className="behavioral-editor-section">
            <div className="behavioral-editor-grid-3">
              <label>
                <span>{t('behavioral.fieldName')}</span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  data-testid="event-editor-name"
                />
              </label>
              <label>
                <span>{t('behavioral.fieldEventDomain')}</span>
                <select
                  disabled={readOnly}
                  value={domain}
                  onChange={(e) => setDomain(e.target.value as SimulationEventDomain)}
                  data-testid="event-editor-domain"
                >
                  {EVENT_DOMAINS.map((d) => (
                    <option key={d} value={d}>
                      {t(`behavioral.eventDomain.${d}` as I18nKey)}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>{t('behavioral.fieldEventKind')}</span>
                <select
                  disabled={readOnly}
                  value={eventKind}
                  onChange={(e) => setEventKind(e.target.value as SimulationEventKind)}
                >
                  {EVENT_KINDS.map((k) => (
                    <option key={k} value={k}>
                      {t(`behavioral.eventKind.${k}` as I18nKey)}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>{t('behavioral.fieldEventSeverity')}</span>
                <select
                  disabled={readOnly}
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as SimulationEventSeverity)}
                >
                  {EVENT_SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {t(`behavioral.eventSeverity.${s}` as I18nKey)}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>{t('behavioral.fieldEventTargetScope')}</span>
                <select
                  disabled={readOnly}
                  value={targetScope}
                  onChange={(e) => setTargetScope(e.target.value as SimulationEventTargetScope)}
                >
                  {EVENT_TARGET_SCOPES.map((ts) => (
                    <option key={ts} value={ts}>
                      {t(`behavioral.eventScope.${ts}` as I18nKey)}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>Support</span>
                <select
                  disabled={readOnly}
                  value={simulationSupport}
                  onChange={(e) =>
                    setSimulationSupport(e.target.value as SimulationEventSupportStatus)
                  }
                >
                  {EVENT_SUPPORT_STATUSES.map((st) => (
                    <option key={st} value={st}>
                      {t(`behavioral.eventSupport.${st}` as I18nKey)}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <label style={{ marginTop: 8, display: 'grid', gap: 4 }}>
              <span>{t('behavioral.fieldDescription')}</span>
              <textarea
                rows={2}
                disabled={readOnly}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </label>
          </section>

          {/* Physics & temporal parameters */}
          <section className="behavioral-editor-section">
            <h4 className="behavioral-editor-heading">{t('behavioral.eventEditor.physicsTitle')}</h4>
            <div className="behavioral-editor-grid-3">
              <label>
                <span>{t('behavioral.eventEditor.failureMode')}</span>
                <select
                  disabled={readOnly}
                  value={failureMode}
                  onChange={(e) => setFailureMode(e.target.value as FailureMode)}
                  data-testid="event-editor-failure-mode"
                >
                  {FAILURE_MODE_OPTIONS.map((fm) => (
                    <option key={fm} value={fm}>
                      {fm}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>{t('behavioral.eventEditor.defaultDuration')}</span>
                <input
                  type="number"
                  min={0.5}
                  max={525600}
                  step="any"
                  disabled={readOnly}
                  value={defaultDurationMin}
                  onChange={(e) => setDefaultDurationMin(Number(e.target.value))}
                  data-testid="event-editor-duration"
                />
              </label>
              <label>
                <span>{t('behavioral.eventEditor.replaceMult')}</span>
                <input
                  type="number"
                  min={0}
                  max={1}
                  step={0.05}
                  disabled={readOnly}
                  value={replaceMult}
                  onChange={(e) => setReplaceMult(Number(e.target.value))}
                  data-testid="event-editor-replace-mult"
                />
              </label>
            </div>
            <div className="behavioral-editor-grid-2" style={{ marginTop: 8 }}>
              <label>
                <span>{t('behavioral.eventEditor.graceProp')}</span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={graceProp}
                  placeholder="battery_runtime_minutes"
                  onChange={(e) => setGraceProp(e.target.value)}
                />
              </label>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, justifyContent: 'center' }}>
                <label className="check-box-row">
                  <input
                    type="checkbox"
                    disabled={readOnly}
                    checked={reversible}
                    onChange={(e) => setReversible(e.target.checked)}
                  />
                  <span>{t('behavioral.eventEditor.reversible')}</span>
                </label>
                <label className="check-box-row">
                  <input
                    type="checkbox"
                    disabled={readOnly}
                    checked={dataLossRisk}
                    onChange={(e) => setDataLossRisk(e.target.checked)}
                  />
                  <span>{t('behavioral.eventEditor.dataLossRisk')}</span>
                </label>
                <label className="check-box-row">
                  <input
                    type="checkbox"
                    disabled={readOnly}
                    checked={degradeOnly}
                    onChange={(e) => setDegradeOnly(e.target.checked)}
                    data-testid="event-editor-degrade-only"
                  />
                  <span>{t('behavioral.eventEditor.degradeOnly')}</span>
                </label>
              </div>
            </div>
          </section>

          {/* Modular bindings: Signals & Event Flow */}
          <section className="behavioral-editor-section">
            <h4 className="behavioral-editor-heading">
              <Activity size={13} style={{ verticalAlign: 'middle', marginRight: 5 }} />
              {t('behavioral.eventEditor.modularTitle')}
            </h4>
            <div className="behavioral-editor-grid-2">
              <label>
                <span>{t('behavioral.eventEditor.durationSignal')}</span>
                <select
                  disabled={readOnly}
                  value={durationSignalKey}
                  onChange={(e) => setDurationSignalKey(e.target.value)}
                  data-testid="event-editor-duration-signal"
                >
                  <option value="">{t('behavioral.editor.noSignal')}</option>
                  {signals.map((sig) => (
                    <option key={sig.id} value={sig.key}>
                      [{sig.kind}] {locale === 'pl' ? sig.name_pl || sig.name : sig.name} ({sig.unit})
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>{t('behavioral.eventEditor.mitigationSignal')}</span>
                <select
                  disabled={readOnly}
                  value={mitigationSignalKey}
                  onChange={(e) => setMitigationSignalKey(e.target.value)}
                >
                  <option value="">{t('behavioral.editor.noSignal')}</option>
                  {signals.map((sig) => (
                    <option key={sig.id} value={sig.key}>
                      [{sig.kind}] {locale === 'pl' ? sig.name_pl || sig.name : sig.name} ({sig.unit})
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>{t('behavioral.eventEditor.intensitySignal')}</span>
                <select
                  disabled={readOnly}
                  value={intensitySignalKey}
                  onChange={(e) => setIntensitySignalKey(e.target.value)}
                >
                  <option value="">{t('behavioral.editor.noSignal')}</option>
                  {signals.map((sig) => (
                    <option key={sig.id} value={sig.key}>
                      [{sig.kind}] {locale === 'pl' ? sig.name_pl || sig.name : sig.name} ({sig.unit})
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>{t('behavioral.eventEditor.eventFlow')}</span>
                <div style={{ display: 'flex', gap: 6 }}>
                  <select
                    style={{ flex: 1 }}
                    disabled={readOnly}
                    value={eventFlowKey}
                    onChange={(e) => setEventFlowKey(e.target.value)}
                    data-testid="event-editor-event-flow"
                  >
                    <option value="">{t('behavioral.editor.noFlow')}</option>
                    {eventFlows.map((fl) => (
                      <option key={fl.id} value={fl.key}>
                        {locale === 'pl' ? fl.name_pl || fl.name : fl.name} ({fl.key})
                      </option>
                    ))}
                  </select>
                  {eventFlowKey && onOpenFlowEditor && (
                    <button
                      type="button"
                      className="btn-xs"
                      data-testid="event-editor-open-flow-btn"
                      onClick={() => onOpenFlowEditor(eventFlowKey)}
                    >
                      <Workflow size={12} />
                      {t('behavioral.editor.openFlowEditor')}
                    </button>
                  )}
                </div>
              </label>
            </div>
          </section>

          {/* Interactive Dry-Run & Monte Carlo Preview */}
          <section className="behavioral-editor-section">
            <h4 className="behavioral-editor-heading">{t('behavioral.eventEditor.dryRunTitle')}</h4>
            <div className="behavioral-runner-options" style={{ marginBottom: 8 }}>
              <label>
                <span>{t('behavioral.eventEditor.seed')}</span>
                <input
                  type="number"
                  min={0}
                  style={{ width: 72 }}
                  value={previewSeed}
                  onChange={(e) => setPreviewSeed(Number(e.target.value))}
                />
              </label>
              <label>
                <span>{t('behavioral.eventEditor.mcRuns')}</span>
                <select
                  value={previewMcRuns}
                  onChange={(e) => setPreviewMcRuns(Number(e.target.value))}
                >
                  <option value={1}>1 (Deterministic)</option>
                  <option value={10}>10</option>
                  <option value={25}>25</option>
                  <option value={50}>50</option>
                </select>
              </label>
              <label className="check-box-row">
                <input
                  type="checkbox"
                  checked={previewUseStochastic}
                  onChange={(e) => setPreviewUseStochastic(e.target.checked)}
                />
                <span>{t('behavioral.eventEditor.useStochastic')}</span>
              </label>
              <button
                type="button"
                className="btn-xs primary"
                disabled={previewBusy}
                data-testid="event-editor-dry-run-btn"
                onClick={() => void handleDryRun()}
              >
                <Play size={12} />
                {previewBusy
                  ? t('behavioral.eventEditor.dryRunRunning')
                  : t('behavioral.eventEditor.dryRunBtn')}
              </button>
            </div>

            {previewResult && (
              <div
                className={`sim-event-eval-card ${previewResult.event_absorbed ? 'is-absorbed' : 'is-triggered'}`}
                data-testid="event-editor-preview-result"
              >
                <div className="behavioral-bridge-result-head">
                  <strong>
                    {previewResult.event_absorbed ? (
                      <>
                        <ShieldCheck size={14} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                        {t('behavioral.eventEditor.absorbedBadge')}
                      </>
                    ) : (
                      <>
                        <Zap size={14} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                        {t('behavioral.eventEditor.triggeredBadge')} ({previewResult.effective_failure_mode})
                      </>
                    )}
                  </strong>
                  {previewResult.reversible && previewResult.replace_mult === 0 && (
                    <span className="sim-event-pill is-ok">
                      {t('behavioral.eventEditor.reversibleBadge')}
                    </span>
                  )}
                </div>

                {previewResult.absorbed_reason && (
                  <small>{previewResult.absorbed_reason}</small>
                )}

                <div className="sim-event-eval-grid">
                  <div className="sim-event-eval-stat">
                    <span>{t('behavioral.eventEditor.effectiveDuration')}</span>
                    <strong>{previewResult.duration_minutes} min</strong>
                  </div>
                  <div className="sim-event-eval-stat">
                    <span>{t('behavioral.eventEditor.graceDelay')}</span>
                    <strong>{previewResult.grace_delay_minutes} min</strong>
                  </div>
                  {!previewResult.event_absorbed &&
                    previewResult.grace_delay_minutes > 0 &&
                    typeof previewResult.effective_outage_minutes === 'number' && (
                      <div className="sim-event-eval-stat" data-testid="event-editor-effective-outage">
                        <span>{t('behavioral.eventEditor.effectiveOutage')}</span>
                        <strong>{previewResult.effective_outage_minutes} min</strong>
                      </div>
                    )}
                  {previewResult.stochastic_summary && (
                    <>
                      <div className="sim-event-eval-stat">
                        <span>{t('behavioral.eventEditor.outageProb')}</span>
                        <strong>
                          {previewResult.stochastic_summary.outage_probability_pct}% (
                          {previewResult.stochastic_summary.outage_triggered_count}/
                          {previewResult.stochastic_summary.runs})
                        </strong>
                      </div>
                      <div className="sim-event-eval-stat">
                        <span>Duration P50 / P95</span>
                        <strong>
                          {previewResult.stochastic_summary.duration_p50_min} /{' '}
                          {previewResult.stochastic_summary.duration_p95_min} min
                        </strong>
                      </div>
                    </>
                  )}
                </div>

                {previewResult.indeterminate_inputs.length > 0 && (
                  <div className="sim-event-3vl-warn" data-testid="event-editor-3vl-warn">
                    <AlertTriangle size={13} />
                    <span>
                      {t('behavioral.eventEditor.missing3vl')}:{' '}
                      <code>{previewResult.indeterminate_inputs.join(', ')}</code>
                    </span>
                  </div>
                )}

                {previewResult.secondary_events.length > 0 && (
                  <div className="sim-event-badges">
                    <small className="muted-text">{t('behavioral.eventEditor.secondaryEvents')}:</small>
                    {previewResult.secondary_events.map((se, i) => (
                      <span key={`${se.event_type}-${i}`} className="sim-event-pill">
                        {se.event_type} (+{se.delay_min} min)
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Limitations & Reference Case Studies */}
          {(limitations.length > 0 || caseStudies.length > 0) && (
            <section className="behavioral-editor-section">
              {caseStudies.length > 0 && (
                <div className="sim-event-badges" style={{ marginBottom: 6 }}>
                  <small className="muted-text">{t('behavioral.eventEditor.caseStudies')}:</small>
                  {caseStudies.map((cs) => (
                    <span key={cs} className="sim-event-pill sev-medium">
                      {cs}
                    </span>
                  ))}
                </div>
              )}
              {limitations.length > 0 && (
                <div>
                  <small className="muted-text">
                    <strong>{t('behavioral.eventEditor.limitations')}:</strong>
                  </small>
                  <ul style={{ margin: '4px 0 0 16px', fontSize: 11, color: 'var(--text-muted)' }}>
                    {limitations.map((lim, idx) => (
                      <li key={idx}>{lim}</li>
                    ))}
                  </ul>
                </div>
              )}
            </section>
          )}
        </div>

        <footer className="behavioral-editor-footer">
          <button type="button" className="btn-xs" onClick={onClose}>
            {t('behavioral.cancel')}
          </button>
          {onSimulateEvent && (
            <button
              type="button"
              className="btn-xs"
              data-testid="event-editor-simulate-btn"
              onClick={() => {
                onClose();
                onSimulateEvent(eventItem);
              }}
            >
              <Zap size={12} />
              {t('behavioral.eventEditor.simulateBtn')}
            </button>
          )}
          {!readOnly && (
            <button
              type="button"
              className="btn-xs primary"
              disabled={saving}
              data-testid="event-editor-save-btn"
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
