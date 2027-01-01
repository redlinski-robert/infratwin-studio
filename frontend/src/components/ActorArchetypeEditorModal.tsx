import { useMemo, useState } from 'react';
import { Bot, Copy, Shield, Sparkles, User, Workflow, X } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import type {
  ActorDefinitionItem,
  BehaviorFlowItem,
  ComponentNode,
  SignalDefinitionItem,
} from '../types/infratwin';

interface Props {
  projectId: string;
  actor: ActorDefinitionItem;
  signals: SignalDefinitionItem[];
  flows: BehaviorFlowItem[];
  components: ComponentNode[];
  onClose: () => void;
  onSaved: (updated: ActorDefinitionItem) => void;
  onCloneAndEdit: (actor: ActorDefinitionItem) => Promise<void>;
  onOpenFlowEditor?: (flowKeyOrId: string) => void;
}

const HUMAN_DIMENSIONS: readonly { key: string; label: string; labelPl: string }[] = [
  { key: 'patience', label: 'Patience', labelPl: 'Cierpliwość' },
  { key: 'frustration_accumulation', label: 'Frustration', labelPl: 'Frustracja' },
  { key: 'persistence', label: 'Persistence', labelPl: 'Wytrwałość' },
  { key: 'reaction_time', label: 'Reaction Speed', labelPl: 'Szybkość reakcji' },
  { key: 'retry_tendency', label: 'Retry Tendency', labelPl: 'Skłonność do ponowień' },
  { key: 'abandonment_tendency', label: 'Abandonment', labelPl: 'Porzucanie' },
  { key: 'adaptability', label: 'Adaptability', labelPl: 'Adaptacyjność' },
  { key: 'technical_skill', label: 'Tech Skill', labelPl: 'Kompetencje tech.' },
  { key: 'error_probability', label: 'Error Prob.', labelPl: 'Prawd. błędu' },
  { key: 'risk_tolerance', label: 'Risk Tolerance', labelPl: 'Tolerancja ryzyka' },
];

function num(val: unknown, fallback: number): number {
  return typeof val === 'number' && Number.isFinite(val) ? val : fallback;
}

function str(val: unknown, fallback = ''): string {
  return typeof val === 'string' ? val : fallback;
}

function bool(val: unknown, fallback: boolean): boolean {
  return typeof val === 'boolean' ? val : fallback;
}

function strList(val: unknown): string[] {
  return Array.isArray(val) ? val.filter((x): x is string => typeof x === 'string' && x.trim().length > 0) : [];
}

function parseCsvList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function ActorArchetypeEditorModal({
  projectId,
  actor,
  signals,
  flows,
  components,
  onClose,
  onSaved,
  onCloneAndEdit,
  onOpenFlowEditor,
}: Props) {
  const { locale, t } = useI18n();
  const readOnly = actor.is_builtin;
  const spec = actor.archetype_spec || {};
  const caps = actor.capabilities || {};

  const [name, setName] = useState(locale === 'pl' ? actor.name_pl || actor.name : actor.name);
  const [description, setDescription] = useState(actor.description || '');
  const [roleTag, setRoleTag] = useState(actor.role_tag || 'end_user');
  const [instanceCount, setInstanceCount] = useState<number>(actor.default_instance_count || 10);

  // Capabilities (shared across all 3 archetypes, decoupled from behavior)
  const [maxRpsCap, setMaxRpsCap] = useState<number>(num(caps.max_requests_per_sec_cap, 5000));
  const [canSwitchTarget, setCanSwitchTarget] = useState<boolean>(bool(caps.can_switch_target, true));
  const [canUseBackoff, setCanUseBackoff] = useState<boolean>(bool(caps.can_use_backoff, true));

  // Archetype 1: Human state
  const initialDims = useMemo(() => {
    const rawDims = (spec.dimensions as Record<string, unknown> | undefined) ?? {};
    const out: Record<string, number> = {};
    for (const d of HUMAN_DIMENSIONS) {
      out[d.key] = Math.max(0, Math.min(1, num(rawDims[d.key], 0.5)));
    }
    return out;
  }, [spec.dimensions]);
  const [dimensions, setDimensions] = useState<Record<string, number>>(initialDims);
  const [humanBaseRps, setHumanBaseRps] = useState<number>(num(spec.base_request_rate_rps, 50));
  const [humanVariability, setHumanVariability] = useState<number>(num(spec.behavioral_variability, 0.2));
  const [humanBurstMult, setHumanBurstMult] = useState<number>(num(spec.manual_refresh_burst_multiplier, 1.8));
  const [humanDemandSignal, setHumanDemandSignal] = useState<string>(str(spec.demand_signal_key));

  // Archetype 2: Bot state (ZERO frustration, ZERO patience!)
  const [botTriggerKind, setBotTriggerKind] = useState<string>(str(spec.trigger_kind, 'fixed_interval'));
  const [botIntervalSec, setBotIntervalSec] = useState<number>(num(spec.interval_sec, 5));
  const [botRateRps, setBotRateRps] = useState<number>(num(spec.rate_rps, 20));
  const [botJitterSignal, setBotJitterSignal] = useState<string>(str(spec.jitter_signal_key));
  const [botFlowKey, setBotFlowKey] = useState<string>(str(spec.workflow_flow_key, 'builtin_exp_backoff_cb_bot'));
  const [botRetryStrategy, setBotRetryStrategy] = useState<string>(str(spec.retry_strategy, 'exponential_backoff'));
  const [botMaxRetries, setBotMaxRetries] = useState<number>(num(spec.max_retries, 3));
  const [botTimeoutSec, setBotTimeoutSec] = useState<number>(num(spec.timeout_sec, 2));
  const [botConcurrency, setBotConcurrency] = useState<number>(num(spec.concurrency_limit, 32));
  const [botCbEnabled, setBotCbEnabled] = useState<boolean>(bool(spec.circuit_breaker_enabled, true));
  const [botCbThreshold, setBotCbThreshold] = useState<number>(num(spec.circuit_breaker_failure_threshold_pct, 50));
  const [botCbOpenSec, setBotCbOpenSec] = useState<number>(num(spec.circuit_breaker_open_duration_sec, 15));
  const [botCbProbes, setBotCbProbes] = useState<number>(num(spec.circuit_breaker_half_open_probes, 3));
  const [botRespectRetryAfter, setBotRespectRetryAfter] = useState<boolean>(bool(spec.respect_retry_after, true));
  const initialBotFallbacks = strList(spec.fallback_target_uids);
  const [botFallbackUid, setBotFallbackUid] = useState<string>(initialBotFallbacks[0] ?? '');

  // Archetype 3: AI Agent state
  const [aiRole, setAiRole] = useState<string>(str(spec.agent_role, 'worker'));
  const [aiPolicyFlowKey, setAiPolicyFlowKey] = useState<string>(str(spec.policy_flow_key, 'builtin_ai_coordinator_loop'));
  const [aiMaxTurns, setAiMaxTurns] = useState<number>(num(spec.max_turns_per_task, 12));
  const [aiMaxDepth, setAiMaxDepth] = useState<number>(num(spec.max_delegation_depth, 3));
  const [aiPromptTokens, setAiPromptTokens] = useState<number>(num(spec.avg_prompt_tokens, 1800));
  const [aiCompTokens, setAiCompTokens] = useState<number>(num(spec.avg_completion_tokens, 450));
  const [aiMaxTokens, setAiMaxTokens] = useState<number>(num(spec.max_total_tokens_per_task, 64000));
  const [aiBaseLatMs, setAiBaseLatMs] = useState<number>(num(spec.llm_base_latency_ms, 850));
  const [aiLatSignal, setAiLatSignal] = useState<string>(str(spec.llm_latency_signal_key));
  const [aiLlmGwUid, setAiLlmGwUid] = useState<string>(str(spec.llm_gateway_component_uid));
  const [aiToolTargetUids, setAiToolTargetUids] = useState<string[]>(() => strList(spec.tool_target_uids));
  const [aiReplanProb, setAiReplanProb] = useState<number>(num(spec.replan_probability_on_tool_error, 0.65));
  const [aiBlackboardId, setAiBlackboardId] = useState<string>(str(spec.blackboard_id));
  const [aiSharedMemId, setAiSharedMemId] = useState<string>(str(spec.shared_memory_id));
  const [aiPherRead, setAiPherRead] = useState<string>(strList(spec.pheromone_channels_read).join(', '));
  const [aiPherWrite, setAiPherWrite] = useState<string>(strList(spec.pheromone_channels_write).join(', '));
  const [aiA2aChannels, setAiA2aChannels] = useState<string>(strList(spec.a2a_outbound_channel_ids).join(', '));
  const [aiSupervisorKey, setAiSupervisorKey] = useState<string>(str(spec.supervisor_actor_key));

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const botFlows = useMemo(() => flows.filter((f) => f.flow_kind === 'bot_workflow'), [flows]);
  const aiFlows = useMemo(() => flows.filter((f) => f.flow_kind === 'ai_agent_policy'), [flows]);

  const radarGeometry = useMemo(() => {
    const cx = 120;
    const cy = 120;
    const r = 82;
    const pts = HUMAN_DIMENSIONS.map((d, i) => {
      const angle = (Math.PI * 2 * i) / HUMAN_DIMENSIONS.length - Math.PI / 2;
      const val = dimensions[d.key] ?? 0.5;
      const px = cx + Math.cos(angle) * r * val;
      const py = cy + Math.sin(angle) * r * val;
      const lx = cx + Math.cos(angle) * (r + 22);
      const ly = cy + Math.sin(angle) * (r + 16);
      const ax = cx + Math.cos(angle) * r;
      const ay = cy + Math.sin(angle) * r;
      return { d, px, py, lx, ly, ax, ay, val };
    });
    const polygon = pts.map((p) => `${p.px.toFixed(1)},${p.py.toFixed(1)}`).join(' ');
    return { cx, cy, r, pts, polygon };
  }, [dimensions]);

  const handleSave = async () => {
    if (readOnly || saving) return;
    setSaving(true);
    setError('');
    try {
      let nextArchetypeSpec: Record<string, unknown>;
      if (actor.archetype === 'human') {
        nextArchetypeSpec = {
          ...spec,
          base_request_rate_rps: humanBaseRps,
          demand_signal_key: humanDemandSignal || null,
          dimensions,
          behavioral_variability: humanVariability,
          manual_refresh_burst_multiplier: humanBurstMult,
          optional_decision_flow_key: str(spec.optional_decision_flow_key) || null,
        };
      } else if (actor.archetype === 'bot') {
        const extraFallbacks = strList(spec.fallback_target_uids).slice(1).filter((uid) => uid !== botFallbackUid);
        const nextFallbacks = botFallbackUid ? [botFallbackUid, ...extraFallbacks] : extraFallbacks;
        nextArchetypeSpec = {
          ...spec,
          trigger_kind: botTriggerKind,
          interval_sec: botIntervalSec,
          rate_rps: botRateRps,
          jitter_signal_key: botJitterSignal || null,
          workflow_flow_key: botFlowKey || null,
          retry_strategy: botRetryStrategy,
          max_retries: botMaxRetries,
          timeout_sec: botTimeoutSec,
          concurrency_limit: botConcurrency,
          circuit_breaker_enabled: botCbEnabled,
          circuit_breaker_failure_threshold_pct: botCbThreshold,
          circuit_breaker_open_duration_sec: botCbOpenSec,
          circuit_breaker_half_open_probes: botCbProbes,
          respect_retry_after: botRespectRetryAfter,
          fallback_target_uids: nextFallbacks,
        };
      } else {
        nextArchetypeSpec = {
          ...spec,
          agent_role: aiRole,
          policy_flow_key: aiPolicyFlowKey || null,
          max_turns_per_task: aiMaxTurns,
          max_delegation_depth: aiMaxDepth,
          avg_prompt_tokens: aiPromptTokens,
          avg_completion_tokens: aiCompTokens,
          context_growth_tokens_per_turn: num(spec.context_growth_tokens_per_turn, 350),
          max_total_tokens_per_task: aiMaxTokens,
          llm_base_latency_ms: aiBaseLatMs,
          llm_latency_signal_key: aiLatSignal || null,
          llm_gateway_component_uid: aiLlmGwUid || null,
          tool_target_uids: aiToolTargetUids,
          replan_probability_on_tool_error: aiReplanProb,
          blackboard_id: aiBlackboardId || null,
          shared_memory_id: aiSharedMemId || null,
          pheromone_channels_read: parseCsvList(aiPherRead),
          pheromone_channels_write: parseCsvList(aiPherWrite),
          a2a_outbound_channel_ids: parseCsvList(aiA2aChannels),
          supervisor_actor_key: aiSupervisorKey || null,
        };
      }

      const trimmedName = name.trim();
      const updated = await api.updateActor(projectId, actor.id, {
        ...(locale === 'pl'
          ? { name_pl: trimmedName || actor.name_pl || actor.name }
          : { name: trimmedName || actor.name }),
        description: description.trim(),
        role_tag: roleTag.trim() || actor.role_tag,
        default_instance_count: Math.max(1, Math.min(100000, Math.round(instanceCount || 1))),
        capabilities: {
          ...caps,
          max_requests_per_sec_cap: maxRpsCap,
          can_switch_target: canSwitchTarget,
          can_use_backoff: canUseBackoff,
          ...(actor.archetype === 'ai_agent' ? { max_tokens_per_task: aiMaxTokens } : {}),
        },
        archetype_spec: nextArchetypeSpec,
      });
      onSaved(updated);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };

  const ArchetypeIcon = actor.archetype === 'bot' ? Bot : actor.archetype === 'ai_agent' ? Sparkles : User;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={name}
      data-testid={`actor-archetype-editor-${actor.archetype}`}
    >
      <div className="modal-card behavioral-editor-modal">
        <header className="behavioral-editor-header">
          <div className="behavioral-editor-title">
            <ArchetypeIcon size={16} />
            <strong>{name}</strong>
            <span className="behavioral-dock-type-pill">
              {t(`behavioral.archetype.${actor.archetype}`)}
            </span>
            <span className={`behavioral-dock-badge scope-${actor.scope}`}>
              {actor.scope}
            </span>
          </div>
          <button type="button" className="btn-xs" aria-label={t('common.close')} onClick={onClose}>
            <X size={14} />
          </button>
        </header>

        {readOnly && (
          <div className="behavioral-editor-readonly-banner" data-testid="actor-editor-readonly">
            <span>{t('behavioral.readOnlyBuiltin')}</span>
            <button
              type="button"
              className="btn-xs primary"
              data-testid="actor-editor-clone-btn"
              onClick={() => void onCloneAndEdit(actor)}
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
                  data-testid="actor-editor-name"
                />
              </label>
              <label>
                <span>{t('behavioral.fieldInstances')}</span>
                <input
                  type="number"
                  min={1}
                  max={100000}
                  disabled={readOnly}
                  value={instanceCount}
                  onChange={(e) => setInstanceCount(Number(e.target.value))}
                  data-testid="actor-editor-instances"
                />
              </label>
              <label>
                <span>{t('behavioral.flowEditor.actorRoleTag')}</span>
                <input
                  type="text"
                  disabled={readOnly}
                  value={roleTag}
                  onChange={(e) => setRoleTag(e.target.value)}
                />
              </label>
            </div>
            <label className="behavioral-editor-full">
              <span>{t('behavioral.fieldDescription')}</span>
              <textarea
                rows={2}
                disabled={readOnly}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </label>
          </section>

          {actor.archetype === 'human' && (
            <section className="behavioral-editor-section" data-testid="actor-editor-human-section">
              <h4 className="behavioral-editor-heading">{t('behavioral.editor.humanRadarTitle')}</h4>
              <div className="behavioral-human-layout">
                <svg
                  className="behavioral-radar-svg"
                  viewBox="0 0 240 240"
                  role="img"
                  aria-label={t('behavioral.editor.humanRadarTitle')}
                  data-testid="actor-editor-human-radar"
                >
                  {[0.25, 0.5, 0.75, 1].map((ring) => (
                    <circle
                      key={ring}
                      cx={radarGeometry.cx}
                      cy={radarGeometry.cy}
                      r={radarGeometry.r * ring}
                      className="behavioral-radar-ring"
                    />
                  ))}
                  {radarGeometry.pts.map((p) => (
                    <g key={p.d.key}>
                      <line
                        x1={radarGeometry.cx}
                        y1={radarGeometry.cy}
                        x2={p.ax}
                        y2={p.ay}
                        className="behavioral-radar-axis"
                      />
                      <text
                        x={p.lx}
                        y={p.ly}
                        textAnchor="middle"
                        className="behavioral-radar-label"
                      >
                        {(locale === 'pl' ? p.d.labelPl : p.d.label).slice(0, 12)}
                      </text>
                    </g>
                  ))}
                  <polygon points={radarGeometry.polygon} className="behavioral-radar-area" />
                  {radarGeometry.pts.map((p) => (
                    <circle key={p.d.key} cx={p.px} cy={p.py} r={3.5} className="behavioral-radar-dot" />
                  ))}
                </svg>

                <div className="behavioral-dim-sliders">
                  {HUMAN_DIMENSIONS.map((d) => (
                    <label key={d.key} className="behavioral-dim-row">
                      <span>{locale === 'pl' ? d.labelPl : d.label}</span>
                      <input
                        type="range"
                        min={0}
                        max={1}
                        step={0.05}
                        disabled={readOnly}
                        value={dimensions[d.key] ?? 0.5}
                        onChange={(e) =>
                          setDimensions((prev) => ({ ...prev, [d.key]: Number(e.target.value) }))
                        }
                        data-testid={`actor-dim-${d.key}`}
                      />
                      <code>{(dimensions[d.key] ?? 0.5).toFixed(2)}</code>
                    </label>
                  ))}
                </div>
              </div>

              <div className="behavioral-editor-grid-3">
                <label>
                  <span>{t('behavioral.editor.humanSignal')}</span>
                  <select
                    disabled={readOnly}
                    value={humanDemandSignal}
                    onChange={(e) => setHumanDemandSignal(e.target.value)}
                    data-testid="actor-editor-demand-signal"
                  >
                    <option value="">{t('behavioral.editor.noSignal')}</option>
                    {signals.map((s) => (
                      <option key={s.id} value={s.key}>
                        {locale === 'pl' ? s.name_pl || s.name : s.name} ({s.kind})
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  <span>{t('behavioral.editor.baseRps')}</span>
                  <input
                    type="number"
                    min={0}
                    max={500000}
                    disabled={readOnly}
                    value={humanBaseRps}
                    onChange={(e) => setHumanBaseRps(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.editor.refreshBurst')}</span>
                  <input
                    type="number"
                    min={1}
                    max={10}
                    step={0.1}
                    disabled={readOnly}
                    value={humanBurstMult}
                    onChange={(e) => setHumanBurstMult(Number(e.target.value))}
                  />
                </label>
              </div>
              <label className="behavioral-editor-full">
                <span>
                  {t('behavioral.editor.variability')}: {humanVariability.toFixed(2)}
                </span>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  disabled={readOnly}
                  value={humanVariability}
                  onChange={(e) => setHumanVariability(Number(e.target.value))}
                />
              </label>
            </section>
          )}

          {actor.archetype === 'bot' && (
            <section className="behavioral-editor-section" data-testid="actor-editor-bot-section">
              <h4 className="behavioral-editor-heading">{t('behavioral.editor.botProtocolTitle')}</h4>
              <div className="behavioral-editor-grid-2">
                <label>
                  <span>{t('behavioral.editor.botFlow')}</span>
                  <div className="behavioral-inline-control">
                    <select
                      disabled={readOnly}
                      value={botFlowKey}
                      onChange={(e) => setBotFlowKey(e.target.value)}
                      data-testid="actor-editor-bot-flow"
                    >
                      <option value="">{t('behavioral.editor.noFlow')}</option>
                      {botFlows.map((f) => (
                        <option key={f.id} value={f.key}>
                          {locale === 'pl' ? f.name_pl || f.name : f.name}
                        </option>
                      ))}
                    </select>
                    {botFlowKey && onOpenFlowEditor && (
                      <button
                        type="button"
                        className="btn-xs"
                        data-testid="actor-editor-open-bot-flow"
                        onClick={() => onOpenFlowEditor(botFlowKey)}
                      >
                        <Workflow size={12} />
                        {t('behavioral.editor.openFlowEditor')}
                      </button>
                    )}
                  </div>
                </label>
                <label>
                  <span>{t('behavioral.editor.jitterSignal')}</span>
                  <select
                    disabled={readOnly}
                    value={botJitterSignal}
                    onChange={(e) => setBotJitterSignal(e.target.value)}
                    data-testid="actor-editor-bot-jitter-signal"
                  >
                    <option value="">{t('behavioral.editor.noSignal')}</option>
                    {signals.map((s) => (
                      <option key={s.id} value={s.key}>
                        {locale === 'pl' ? s.name_pl || s.name : s.name} ({s.kind})
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="behavioral-editor-grid-3">
                <label>
                  <span>{t('behavioral.editor.triggerKind')}</span>
                  <select
                    disabled={readOnly}
                    value={botTriggerKind}
                    onChange={(e) => setBotTriggerKind(e.target.value)}
                    data-testid="actor-editor-bot-trigger"
                  >
                    <option value="fixed_interval">fixed_interval</option>
                    <option value="cron_burst">cron_burst</option>
                    <option value="continuous_rate">continuous_rate</option>
                    <option value="event_driven">event_driven</option>
                    <option value="queue_poll">queue_poll</option>
                  </select>
                </label>
                <label>
                  <span>{t('behavioral.editor.intervalSec')}</span>
                  <input
                    type="number"
                    min={0.25}
                    max={3600}
                    step={0.25}
                    disabled={readOnly}
                    value={botIntervalSec}
                    onChange={(e) => setBotIntervalSec(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.editor.rateRps')}</span>
                  <input
                    type="number"
                    min={0}
                    max={500000}
                    disabled={readOnly}
                    value={botRateRps}
                    onChange={(e) => setBotRateRps(Number(e.target.value))}
                  />
                </label>
              </div>

              <div className="behavioral-editor-grid-4">
                <label>
                  <span>{t('behavioral.editor.retryStrategy')}</span>
                  <select
                    disabled={readOnly}
                    value={botRetryStrategy}
                    onChange={(e) => setBotRetryStrategy(e.target.value)}
                  >
                    <option value="none">none</option>
                    <option value="fixed_interval">fixed_interval</option>
                    <option value="linear_backoff">linear_backoff</option>
                    <option value="exponential_backoff">exponential_backoff</option>
                  </select>
                </label>
                <label>
                  <span>{t('behavioral.editor.maxRetries')}</span>
                  <input
                    type="number"
                    min={0}
                    max={50}
                    disabled={readOnly}
                    value={botMaxRetries}
                    onChange={(e) => setBotMaxRetries(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.editor.timeoutSec')}</span>
                  <input
                    type="number"
                    min={0.05}
                    max={120}
                    step={0.1}
                    disabled={readOnly}
                    value={botTimeoutSec}
                    onChange={(e) => setBotTimeoutSec(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.editor.concurrency')}</span>
                  <input
                    type="number"
                    min={1}
                    max={100000}
                    disabled={readOnly}
                    value={botConcurrency}
                    onChange={(e) => setBotConcurrency(Number(e.target.value))}
                  />
                </label>
              </div>

              <div className="behavioral-cb-panel" data-testid="actor-editor-cb-panel">
                <div className="behavioral-cb-header">
                  <strong>{t('behavioral.editor.circuitBreakerTitle')}</strong>
                  <label className="behavioral-checkbox-inline">
                    <input
                      type="checkbox"
                      disabled={readOnly}
                      checked={botCbEnabled}
                      onChange={(e) => setBotCbEnabled(e.target.checked)}
                      data-testid="actor-editor-cb-enabled"
                    />
                    <span>{t('behavioral.editor.cbEnabled')}</span>
                  </label>
                </div>
                <div className="behavioral-editor-grid-4">
                  <label>
                    <span>{t('behavioral.editor.cbThreshold')}</span>
                    <input
                      type="number"
                      min={1}
                      max={100}
                      disabled={readOnly || !botCbEnabled}
                      value={botCbThreshold}
                      onChange={(e) => setBotCbThreshold(Number(e.target.value))}
                      data-testid="actor-editor-cb-threshold"
                    />
                  </label>
                  <label>
                    <span>{t('behavioral.editor.cbOpenSec')}</span>
                    <input
                      type="number"
                      min={1}
                      max={600}
                      disabled={readOnly || !botCbEnabled}
                      value={botCbOpenSec}
                      onChange={(e) => setBotCbOpenSec(Number(e.target.value))}
                    />
                  </label>
                  <label>
                    <span>{t('behavioral.editor.cbProbes')}</span>
                    <input
                      type="number"
                      min={1}
                      max={50}
                      disabled={readOnly || !botCbEnabled}
                      value={botCbProbes}
                      onChange={(e) => setBotCbProbes(Number(e.target.value))}
                    />
                  </label>
                  <label>
                    <span>{t('behavioral.editor.fallbackTarget')}</span>
                    <select
                      disabled={readOnly}
                      value={botFallbackUid}
                      onChange={(e) => setBotFallbackUid(e.target.value)}
                    >
                      <option value="">{t('behavioral.editor.noComponent')}</option>
                      {components.map((c) => (
                        <option key={c.id} value={c.component_uid || c.id}>
                          {c.name}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
                <label className="behavioral-checkbox-inline">
                  <input
                    type="checkbox"
                    disabled={readOnly}
                    checked={botRespectRetryAfter}
                    onChange={(e) => setBotRespectRetryAfter(e.target.checked)}
                    data-testid="actor-editor-respect-retry-after"
                  />
                  <span>{t('behavioral.editor.respectRetryAfter')}</span>
                </label>
              </div>
            </section>
          )}

          {actor.archetype === 'ai_agent' && (
            <section className="behavioral-editor-section" data-testid="actor-editor-ai-section">
              <h4 className="behavioral-editor-heading">{t('behavioral.editor.aiPolicyTitle')}</h4>
              <div className="behavioral-editor-grid-3">
                <label>
                  <span>{t('behavioral.editor.agentRole')}</span>
                  <select
                    disabled={readOnly}
                    value={aiRole}
                    onChange={(e) => setAiRole(e.target.value)}
                    data-testid="actor-editor-ai-role"
                  >
                    <option value="coordinator">coordinator</option>
                    <option value="planner">planner</option>
                    <option value="worker">worker</option>
                    <option value="evaluator">evaluator</option>
                    <option value="monitor">monitor</option>
                    <option value="tool_runner">tool_runner</option>
                  </select>
                </label>
                <label>
                  <span>{t('behavioral.editor.policyFlow')}</span>
                  <div className="behavioral-inline-control">
                    <select
                      disabled={readOnly}
                      value={aiPolicyFlowKey}
                      onChange={(e) => setAiPolicyFlowKey(e.target.value)}
                    >
                      <option value="">{t('behavioral.editor.noFlow')}</option>
                      {aiFlows.map((f) => (
                        <option key={f.id} value={f.key}>
                          {locale === 'pl' ? f.name_pl || f.name : f.name}
                        </option>
                      ))}
                    </select>
                    {aiPolicyFlowKey && onOpenFlowEditor && (
                      <button
                        type="button"
                        className="btn-xs"
                        onClick={() => onOpenFlowEditor(aiPolicyFlowKey)}
                      >
                        <Workflow size={12} />
                      </button>
                    )}
                  </div>
                </label>
                <label>
                  <span>{t('behavioral.editor.llmGateway')}</span>
                  <select
                    disabled={readOnly}
                    value={aiLlmGwUid}
                    onChange={(e) => setAiLlmGwUid(e.target.value)}
                  >
                    <option value="">{t('behavioral.editor.noComponent')}</option>
                    {components.map((c) => (
                      <option key={c.id} value={c.component_uid || c.id}>
                        {c.name}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="behavioral-editor-grid-4">
                <label>
                  <span>{t('behavioral.editor.maxTurns')}</span>
                  <input
                    type="number"
                    min={1}
                    max={100}
                    disabled={readOnly}
                    value={aiMaxTurns}
                    onChange={(e) => setAiMaxTurns(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.editor.maxDepth')}</span>
                  <input
                    type="number"
                    min={0}
                    max={8}
                    disabled={readOnly}
                    value={aiMaxDepth}
                    onChange={(e) => setAiMaxDepth(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.editor.promptTokens')}</span>
                  <input
                    type="number"
                    min={50}
                    max={200000}
                    disabled={readOnly}
                    value={aiPromptTokens}
                    onChange={(e) => setAiPromptTokens(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.editor.completionTokens')}</span>
                  <input
                    type="number"
                    min={16}
                    max={64000}
                    disabled={readOnly}
                    value={aiCompTokens}
                    onChange={(e) => setAiCompTokens(Number(e.target.value))}
                  />
                </label>
              </div>

              <div className="behavioral-editor-grid-4">
                <label>
                  <span>{t('behavioral.editor.maxTotalTokens')}</span>
                  <input
                    type="number"
                    min={256}
                    max={2000000}
                    disabled={readOnly}
                    value={aiMaxTokens}
                    onChange={(e) => setAiMaxTokens(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.editor.llmLatencyMs')}</span>
                  <input
                    type="number"
                    min={10}
                    max={60000}
                    disabled={readOnly}
                    value={aiBaseLatMs}
                    onChange={(e) => setAiBaseLatMs(Number(e.target.value))}
                  />
                </label>
                <label>
                  <span>{t('behavioral.editor.llmLatencySignal')}</span>
                  <select
                    disabled={readOnly}
                    value={aiLatSignal}
                    onChange={(e) => setAiLatSignal(e.target.value)}
                  >
                    <option value="">{t('behavioral.editor.noSignal')}</option>
                    {signals.map((s) => (
                      <option key={s.id} value={s.key}>
                        {locale === 'pl' ? s.name_pl || s.name : s.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label>
                  <span>{t('behavioral.editor.replanProb')}</span>
                  <input
                    type="number"
                    min={0}
                    max={1}
                    step={0.05}
                    disabled={readOnly}
                    value={aiReplanProb}
                    onChange={(e) => setAiReplanProb(Number(e.target.value))}
                  />
                </label>
              </div>

              <div className="behavioral-cb-panel">
                <strong>{t('behavioral.editor.masHooksTitle')}</strong>
                <div className="behavioral-editor-grid-3">
                  <label>
                    <span>{t('behavioral.editor.blackboardId')}</span>
                    <input
                      type="text"
                      disabled={readOnly}
                      value={aiBlackboardId}
                      onChange={(e) => setAiBlackboardId(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>{t('behavioral.editor.sharedMemoryId')}</span>
                    <input
                      type="text"
                      disabled={readOnly}
                      value={aiSharedMemId}
                      onChange={(e) => setAiSharedMemId(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>{t('behavioral.editor.supervisorKey')}</span>
                    <input
                      type="text"
                      disabled={readOnly}
                      value={aiSupervisorKey}
                      onChange={(e) => setAiSupervisorKey(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>{t('behavioral.editor.pheromonesRead')}</span>
                    <input
                      type="text"
                      disabled={readOnly}
                      value={aiPherRead}
                      onChange={(e) => setAiPherRead(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>{t('behavioral.editor.pheromonesWrite')}</span>
                    <input
                      type="text"
                      disabled={readOnly}
                      value={aiPherWrite}
                      onChange={(e) => setAiPherWrite(e.target.value)}
                    />
                  </label>
                  <label>
                    <span>{t('behavioral.editor.a2aChannels')}</span>
                    <input
                      type="text"
                      disabled={readOnly}
                      value={aiA2aChannels}
                      onChange={(e) => setAiA2aChannels(e.target.value)}
                    />
                  </label>
                </div>
                {components.length > 0 && (
                  <div className="behavioral-bindings-group" data-testid="actor-editor-tool-targets">
                    <span className="behavioral-bindings-group-title">
                      {t('behavioral.editor.toolTargets')}
                    </span>
                    <div className="behavioral-dock-chips">
                      {components.map((c) => {
                        const refVal = c.component_uid || c.id;
                        const active = aiToolTargetUids.includes(refVal) || aiToolTargetUids.includes(c.id);
                        return (
                          <button
                            key={c.id}
                            type="button"
                            disabled={readOnly}
                            className={`behavioral-dock-chip${active ? ' is-active' : ''}`}
                            data-testid={`actor-editor-tool-target-${c.id}`}
                            onClick={() =>
                              setAiToolTargetUids((prev) =>
                                prev.includes(refVal) || prev.includes(c.id)
                                  ? prev.filter((x) => x !== refVal && x !== c.id)
                                  : [...prev, refVal]
                              )
                            }
                          >
                            {c.name}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            </section>
          )}

          <section className="behavioral-editor-section" data-testid="actor-editor-capabilities">
            <h4 className="behavioral-editor-heading">
              <Shield size={13} />
              {t('behavioral.editor.capabilitiesTitle')}
            </h4>
            <div className="behavioral-editor-grid-3">
              <label>
                <span>{t('behavioral.editor.maxRpsCap')}</span>
                <input
                  type="number"
                  min={0}
                  max={1000000}
                  disabled={readOnly}
                  value={maxRpsCap}
                  onChange={(e) => setMaxRpsCap(Number(e.target.value))}
                />
              </label>
              <label className="behavioral-checkbox-inline">
                <input
                  type="checkbox"
                  disabled={readOnly}
                  checked={canSwitchTarget}
                  onChange={(e) => setCanSwitchTarget(e.target.checked)}
                />
                <span>{t('behavioral.editor.canSwitchTarget')}</span>
              </label>
              <label className="behavioral-checkbox-inline">
                <input
                  type="checkbox"
                  disabled={readOnly}
                  checked={canUseBackoff}
                  onChange={(e) => setCanUseBackoff(e.target.checked)}
                />
                <span>{t('behavioral.editor.canUseBackoff')}</span>
              </label>
            </div>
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
              data-testid="actor-editor-save-btn"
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
