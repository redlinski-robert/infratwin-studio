import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  Activity,
  Bot,
  Briefcase,
  CloudLightning,
  Copy,
  LineChart,
  Pencil,
  Play,
  Plus,
  Search,
  Sparkles,
  Trash2,
  User,
  Users,
  Workflow,
  Zap,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n, type I18nKey } from '../i18n';
import { workspaceStore } from '../state/workspaceStore';
import { ActorArchetypeEditorModal } from './ActorArchetypeEditorModal';
import { BehaviorFlowEditorModal } from './BehaviorFlowEditorModal';
import { SignalEditorModal } from './SignalEditorModal';
import { SimulationEventEditorModal } from './SimulationEventEditorModal';
import type {
  ActorArchetype,
  ActorDefinitionItem,
  BehaviorFlowBlockMeta,
  BehavioralLibraryScope,
  BehavioralPersistedScope,
  BehaviorFlowItem,
  BehaviorFlowKind,
  ComponentNode,
  InfraModel,
  SignalDefinitionItem,
  SignalKind,
  SignalPreviewResponse,
  SimulationEventDomain,
  SimulationEventItem,
  SimulationEventKind,
  SimulationEventSeverity,
  SimulationEventTargetScope,
} from '../types/infratwin';

export type BehavioralDockMode = 'signals' | 'actors' | 'flows' | 'sim_events';

interface Props {
  mode: BehavioralDockMode;
  projectId: string;
  components?: ComponentNode[];
  model?: InfraModel;
  experimentalSimEnabled: boolean;
  onOpenSimulation: () => void;
  onOpenFailureSim?: () => void;
  onSimulateEvent?: (eventItem: SimulationEventItem) => void;
  onNotify?: (message: string) => void;
}

const SCOPE_OPTIONS: readonly ('all' | BehavioralLibraryScope)[] = [
  'all',
  'builtin',
  'project',
  'org',
  'private',
];

const SIGNAL_KINDS: readonly SignalKind[] = ['noise', 'curve', 'expression', 'distribution'];
const ACTOR_ARCHETYPES: readonly ActorArchetype[] = ['human', 'bot', 'ai_agent'];
const FLOW_KINDS: readonly BehaviorFlowKind[] = [
  'business_process',
  'bot_workflow',
  'ai_agent_policy',
  'event_flow',
  'decision_modifier',
  'subgraph',
];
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

function slugifyKey(raw: string, fallbackPrefix: string): string {
  const cleaned = raw
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9_-]+/g, '_')
    .replace(/^[_-]+|[_-]+$/g, '');
  if (cleaned.length >= 2 && /^[a-z0-9]/.test(cleaned)) {
    return cleaned.slice(0, 80);
  }
  return `${fallbackPrefix}_${Date.now().toString(36).slice(-5)}`;
}

function defaultSignalSpec(kind: SignalKind, key: string, name: string): Record<string, unknown> {
  if (kind === 'noise') {
    return {
      kind: 'gaussian',
      mode: 'independent',
      amplitude: 0.25,
      frequency: 0.2,
      seed: 42,
      bias: 0.0,
      scale: 1.0,
      minimum: -0.5,
      maximum: 0.5,
      stream_key: key,
    };
  }
  if (kind === 'curve') {
    return {
      id: key,
      name,
      input_unit: 's',
      output_unit: 'ratio',
      points: [
        { t: 0, value: 0.5, interpolation: 'smooth' },
        { t: 60, value: 1.4, interpolation: 'smooth' },
        { t: 120, value: 0.5, interpolation: 'smooth' },
      ],
    };
  }
  if (kind === 'expression') {
    return {
      id: key,
      name,
      expression: '1.0 + 0.4 * sin(t * 0.1)',
      return_type: 'float',
      return_unit: 'ratio',
    };
  }
  return {
    dist_kind: 'poisson',
    param_a: 20.0,
    param_b: 1.0,
    min_value: 0.0,
    max_value: 200.0,
    seed: 42,
  };
}

function defaultFlowGraph(flowKind: BehaviorFlowKind): Record<string, unknown> {
  if (flowKind === 'business_process') {
    return {
      schema_version: 'block_flow_v1',
      entry_node_id: 'start',
      sla_target_ms: 3000,
      nodes: [
        { id: 'start', block_type: 'business_trigger', label: 'Start Process', label_pl: 'Start procesu', x: 0, y: 60 },
        { id: 'step_1', block_type: 'component_call', label: 'Service Step', label_pl: 'Krok usługowy', x: 220, y: 60 },
        { id: 'finish', block_type: 'business_complete', label: 'Complete', label_pl: 'Zakończenie', x: 440, y: 60 },
      ],
      edges: [
        { id: 'e1', source: 'start', target: 'step_1', condition: 'always' },
        { id: 'e2', source: 'step_1', target: 'finish', condition: 'success' },
      ],
    };
  }
  if (flowKind === 'ai_agent_policy') {
    return {
      schema_version: 'block_flow_v1',
      entry_node_id: 'observe',
      nodes: [
        { id: 'observe', block_type: 'mas_observe', label: 'Observe State', label_pl: 'Obserwacja stanu', x: 0, y: 60 },
        { id: 'llm', block_type: 'llm_plan', label: 'LLM Turn', label_pl: 'Tura LLM', x: 220, y: 60 },
        { id: 'act', block_type: 'a2a_or_blackboard', label: 'Tool / Delegate', label_pl: 'Narzędzie / Delegacja', x: 440, y: 60 },
      ],
      edges: [
        { id: 'e1', source: 'observe', target: 'llm', condition: 'always' },
        { id: 'e2', source: 'llm', target: 'act', condition: 'always' },
      ],
    };
  }
  if (flowKind === 'event_flow') {
    return {
      schema_version: 'block_flow_v1',
      entry_node_id: 'evt_start',
      nodes: [
        {
          id: 'evt_start',
          block_type: 'event_trigger',
          label: 'Event Trigger',
          label_pl: 'Wyzwalacz zdarzenia',
          params: { duration_min: 45, severity: 3 },
          x: 20,
          y: 80,
        },
        {
          id: 'evt_effect',
          block_type: 'emit_state_effect',
          label: 'Emit Power Outage',
          label_pl: 'Emituj brak prądu',
          params: { failure_mode: 'power_outage', reversible: true, replace_mult: 0.0 },
          x: 310,
          y: 80,
        },
      ],
      edges: [
        {
          id: 'e1',
          source: 'evt_start',
          target: 'evt_effect',
          source_port: 'exec_out',
          target_port: 'exec_in',
          edge_kind: 'exec',
          condition: 'always',
        },
      ],
    };
  }
  return {
    schema_version: 'block_flow_v1',
    entry_node_id: 'trigger',
    nodes: [
      { id: 'trigger', block_type: 'trigger', label: 'Trigger', label_pl: 'Wyzwalacz', x: 0, y: 60 },
      { id: 'call', block_type: 'http_call', label: 'HTTP Call', label_pl: 'Wywołanie HTTP', x: 220, y: 60 },
    ],
    edges: [{ id: 'e1', source: 'trigger', target: 'call', condition: 'always' }],
  };
}

function defaultArchetypeSpec(archetype: ActorArchetype): Record<string, unknown> {
  if (archetype === 'bot') {
    return {
      trigger_kind: 'fixed_interval',
      interval_sec: 5.0,
      rate_rps: 20.0,
      workflow_flow_key: 'builtin_exp_backoff_cb_bot',
      retry_strategy: 'exponential_backoff',
      max_retries: 3,
      timeout_sec: 2.0,
      concurrency_limit: 32,
      circuit_breaker_enabled: true,
    };
  }
  if (archetype === 'ai_agent') {
    return {
      agent_role: 'worker',
      policy_flow_key: 'builtin_ai_coordinator_loop',
      max_turns_per_task: 12,
      max_delegation_depth: 2,
      avg_prompt_tokens: 1800,
      avg_completion_tokens: 450,
      max_total_tokens_per_task: 64000,
      llm_base_latency_ms: 850,
    };
  }
  return {
    base_request_rate_rps: 50.0,
    behavioral_variability: 0.2,
    manual_refresh_burst_multiplier: 1.8,
  };
}

function defaultRoleTag(archetype: ActorArchetype): string {
  if (archetype === 'bot') return 'api_client';
  if (archetype === 'ai_agent') return 'worker';
  return 'end_user';
}

function scopeI18nKey(scope: 'all' | BehavioralLibraryScope): I18nKey {
  if (scope === 'builtin') return 'behavioral.scopeBuiltin';
  if (scope === 'project') return 'behavioral.scopeProject';
  if (scope === 'org') return 'behavioral.scopeOrg';
  if (scope === 'private') return 'behavioral.scopePrivate';
  return 'behavioral.scopeAll';
}

export function BehavioralLibraryDock({
  mode,
  projectId,
  components = [],
  model,
  experimentalSimEnabled,
  onOpenSimulation,
  onOpenFailureSim,
  onSimulateEvent,
  onNotify,
}: Props) {
  const { locale, t } = useI18n();
  const [signals, setSignals] = useState<SignalDefinitionItem[]>([]);
  const [actors, setActors] = useState<ActorDefinitionItem[]>([]);
  const [flows, setFlows] = useState<BehaviorFlowItem[]>([]);
  const [simEvents, setSimEvents] = useState<SimulationEventItem[]>([]);
  const [blockCatalog, setBlockCatalog] = useState<BehaviorFlowBlockMeta[]>([]);
  const [signalPreviews, setSignalPreviews] = useState<Record<string, SignalPreviewResponse>>({});
  const [editingSignal, setEditingSignal] = useState<SignalDefinitionItem | null>(null);
  const [editingActor, setEditingActor] = useState<ActorDefinitionItem | null>(null);
  const [editingFlow, setEditingFlow] = useState<BehaviorFlowItem | null>(null);
  const [editingEvent, setEditingEvent] = useState<SimulationEventItem | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [scopeFilter, setScopeFilter] = useState<'all' | BehavioralLibraryScope>('all');
  const [subtypeFilter, setSubtypeFilter] = useState<string>('all');

  const [createOpen, setCreateOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [nameInput, setNameInput] = useState('');
  const [keyInput, setKeyInput] = useState('');
  const [descInput, setDescInput] = useState('');
  const [scopeInput, setScopeInput] = useState<BehavioralPersistedScope>('project');
  const [signalKindInput, setSignalKindInput] = useState<SignalKind>('noise');
  const [actorArchetypeInput, setActorArchetypeInput] = useState<ActorArchetype>('human');
  const [actorInstancesInput, setActorInstancesInput] = useState<number>(25);
  const [flowKindInput, setFlowKindInput] = useState<BehaviorFlowKind>('business_process');
  const [eventDomainInput, setEventDomainInput] = useState<SimulationEventDomain>('physical');
  const [eventKindInput, setEventKindInput] = useState<SimulationEventKind>('disruption');
  const [eventSeverityInput, setEventSeverityInput] = useState<SimulationEventSeverity>('high');
  const [eventTargetScopeInput, setEventTargetScopeInput] =
    useState<SimulationEventTargetScope>('failure_domain');

  useEffect(() => {
    setSubtypeFilter('all');
    setCreateOpen(false);
    setError('');
  }, [mode]);

  const loadData = useCallback(async () => {
    if (!projectId) {
      setSignals([]);
      setActors([]);
      setFlows([]);
      setSimEvents([]);
      return;
    }
    setLoading(true);
    setError('');
    try {
      if (mode === 'signals') {
        setSignals(await api.listSignals(projectId));
      } else if (mode === 'actors') {
        const [actList, sigList, flowList] = await Promise.all([
          api.listActors(projectId),
          api.listSignals(projectId).catch(() => []),
          api.listBehaviorFlows(projectId).catch(() => []),
        ]);
        setActors(actList);
        if (sigList.length > 0) setSignals(sigList);
        if (flowList.length > 0) setFlows(flowList);
      } else if (mode === 'sim_events') {
        const [evtList, sigList, flowList, cat] = await Promise.all([
          api.listSimulationEvents(projectId),
          api.listSignals(projectId).catch(() => []),
          api.listBehaviorFlows(projectId).catch(() => []),
          api.getBehavioralCatalog(projectId).catch(() => null),
        ]);
        setSimEvents(evtList);
        if (sigList.length > 0) setSignals(sigList);
        if (flowList.length > 0) setFlows(flowList);
        if (cat?.flow_blocks) setBlockCatalog(cat.flow_blocks);
      } else {
        const [flowList, cat, sigList] = await Promise.all([
          api.listBehaviorFlows(projectId),
          api.getBehavioralCatalog(projectId).catch(() => null),
          api.listSignals(projectId).catch(() => []),
        ]);
        setFlows(flowList);
        if (cat?.flow_blocks) setBlockCatalog(cat.flow_blocks);
        if (sigList.length > 0) setSignals(sigList);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [mode, projectId]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    const matchCommon = (item: { key: string; name: string; name_pl: string; description: string; scope: BehavioralLibraryScope }) => {
      if (scopeFilter !== 'all' && item.scope !== scopeFilter) return false;
      if (!q) return true;
      return `${item.name} ${item.name_pl} ${item.key} ${item.description}`.toLowerCase().includes(q);
    };

    if (mode === 'signals') {
      return signals.filter(
        (item) => matchCommon(item) && (subtypeFilter === 'all' || item.kind === subtypeFilter)
      );
    }
    if (mode === 'actors') {
      return actors.filter(
        (item) => matchCommon(item) && (subtypeFilter === 'all' || item.archetype === subtypeFilter)
      );
    }
    if (mode === 'sim_events') {
      return simEvents.filter(
        (item) => matchCommon(item) && (subtypeFilter === 'all' || item.domain === subtypeFilter)
      );
    }
    return flows.filter(
      (item) => matchCommon(item) && (subtypeFilter === 'all' || item.flow_kind === subtypeFilter)
    );
  }, [mode, signals, actors, flows, simEvents, search, scopeFilter, subtypeFilter]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!projectId || !nameInput.trim() || submitting) return;
    setSubmitting(true);
    setError('');
    const trimmedName = nameInput.trim();
    const resolvedKey = slugifyKey(keyInput.trim() || trimmedName, mode.slice(0, 3));
    try {
      if (mode === 'signals') {
        await api.createSignal(projectId, {
          key: resolvedKey,
          name: trimmedName,
          name_pl: trimmedName,
          description: descInput.trim(),
          kind: signalKindInput,
          sharing_mode: signalKindInput === 'curve' || signalKindInput === 'expression' ? 'shared_signal' : 'independent_stream',
          unit: signalKindInput === 'noise' ? 'ms' : 'ratio',
          scope: scopeInput,
          spec: defaultSignalSpec(signalKindInput, resolvedKey, trimmedName),
        });
      } else if (mode === 'actors') {
        await api.createActor(projectId, {
          key: resolvedKey,
          name: trimmedName,
          name_pl: trimmedName,
          description: descInput.trim(),
          archetype: actorArchetypeInput,
          role_tag: defaultRoleTag(actorArchetypeInput),
          default_instance_count: Math.max(1, Math.min(100000, Math.round(actorInstancesInput || 1))),
          scope: scopeInput,
          archetype_spec: defaultArchetypeSpec(actorArchetypeInput),
        });
      } else if (mode === 'sim_events') {
        await api.createSimulationEvent(projectId, {
          key: resolvedKey,
          name: trimmedName,
          name_pl: trimmedName,
          description: descInput.trim(),
          domain: eventDomainInput,
          event_kind: eventKindInput,
          severity: eventSeverityInput,
          target_scope: eventTargetScopeInput,
          scope: scopeInput,
          spec: {
            failure_mode: eventDomainInput === 'physical' ? 'power_outage' : 'crash_outage',
            default_duration_min: 45,
            reversible: true,
            replace_mult: 0.0,
          },
        });
      } else {
        await api.createBehaviorFlow(projectId, {
          key: resolvedKey,
          name: trimmedName,
          name_pl: trimmedName,
          description: descInput.trim(),
          flow_kind: flowKindInput,
          scope: scopeInput,
          graph: defaultFlowGraph(flowKindInput),
        });
      }
      setNameInput('');
      setKeyInput('');
      setDescInput('');
      setCreateOpen(false);
      workspaceStore.bumpBehavioralLibrariesVersion();
      onNotify?.(t('behavioral.createdNotice'));
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleClone = async (id: string) => {
    if (!projectId) return;
    setError('');
    try {
      if (mode === 'signals') {
        await api.cloneSignal(projectId, id, { scope: 'project' });
      } else if (mode === 'actors') {
        await api.cloneActor(projectId, id, { scope: 'project' });
      } else if (mode === 'sim_events') {
        await api.cloneSimulationEvent(projectId, id, { scope: 'project' });
      } else {
        await api.cloneBehaviorFlow(projectId, id, { scope: 'project' });
      }
      workspaceStore.bumpBehavioralLibrariesVersion();
      onNotify?.(t('behavioral.clonedNotice'));
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDelete = async (id: string) => {
    if (!projectId) return;
    setError('');
    try {
      if (mode === 'signals') {
        await api.deleteSignal(projectId, id);
      } else if (mode === 'actors') {
        await api.deleteActor(projectId, id);
      } else if (mode === 'sim_events') {
        await api.deleteSimulationEvent(projectId, id);
      } else {
        await api.deleteBehaviorFlow(projectId, id);
      }
      workspaceStore.bumpBehavioralLibrariesVersion();
      onNotify?.(t('behavioral.deletedNotice'));
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handlePreviewSignal = async (signalId: string) => {
    if (!projectId) return;
    if (signalPreviews[signalId]) {
      setSignalPreviews((prev) => {
        const next = { ...prev };
        delete next[signalId];
        return next;
      });
      return;
    }
    try {
      const preview = await api.previewSignal(projectId, signalId, { steps: 48, dt_sec: 1.0, seed: 42 });
      setSignalPreviews((prev) => ({ ...prev, [signalId]: preview }));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleOpenFlowByKey = async (flowKeyOrId: string) => {
    let target = flows.find((f) => f.key === flowKeyOrId || f.id === flowKeyOrId) ?? null;
    if (!target && projectId) {
      const loaded = await api.listBehaviorFlows(projectId).catch(() => []);
      setFlows(loaded);
      target = loaded.find((f) => f.key === flowKeyOrId || f.id === flowKeyOrId) ?? null;
    }
    if (target) {
      setEditingActor(null);
      setEditingEvent(null);
      setEditingFlow(target);
    }
  };

  const HeaderIcon =
    mode === 'signals'
      ? Activity
      : mode === 'actors'
        ? Users
        : mode === 'sim_events'
          ? CloudLightning
          : Workflow;
  const titleKey: I18nKey =
    mode === 'signals'
      ? 'behavioral.signalsTitle'
      : mode === 'actors'
        ? 'behavioral.actorsTitle'
        : mode === 'sim_events'
          ? 'behavioral.eventsTitle'
          : 'behavioral.flowsTitle';
  const subtitleKey: I18nKey =
    mode === 'signals'
      ? 'behavioral.signalsSubtitle'
      : mode === 'actors'
        ? 'behavioral.actorsSubtitle'
        : mode === 'sim_events'
          ? 'behavioral.eventsSubtitle'
          : 'behavioral.flowsSubtitle';

  const subtypeOptions: readonly { value: string; label: string }[] =
    mode === 'signals'
      ? SIGNAL_KINDS.map((k) => ({ value: k, label: t(`behavioral.signalKind.${k}` as I18nKey) }))
      : mode === 'actors'
        ? ACTOR_ARCHETYPES.map((a) => ({ value: a, label: t(`behavioral.archetype.${a}` as I18nKey) }))
        : mode === 'sim_events'
          ? EVENT_DOMAINS.map((d) => ({ value: d, label: t(`behavioral.eventDomain.${d}` as I18nKey) }))
          : FLOW_KINDS.map((fk) => ({ value: fk, label: t(`behavioral.flowKind.${fk}` as I18nKey) }));

  return (
    <aside className="behavioral-dock" data-testid={`behavioral-dock-${mode}`} aria-label={t(titleKey)}>
      <div className="behavioral-dock-header">
        <div className="behavioral-dock-title-row">
          <HeaderIcon size={15} />
          <strong>{t(titleKey)}</strong>
          {projectId && (
            <button
              type="button"
              className="btn-xs behavioral-dock-add-btn"
              data-testid="behavioral-dock-add-btn"
              onClick={() => setCreateOpen((v) => !v)}
            >
              <Plus size={12} />
              {createOpen ? t('behavioral.cancel') : t('behavioral.addNew')}
            </button>
          )}
        </div>
        <p className="behavioral-dock-subtitle">{t(subtitleKey)}</p>
      </div>

      {!projectId ? (
        <div className="behavioral-dock-empty" data-testid="behavioral-dock-no-project">
          {t('behavioral.noProject')}
        </div>
      ) : (
        <>
          <div className="behavioral-dock-controls">
            <div className="behavioral-dock-search">
              <Search size={13} />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t('behavioral.searchPlaceholder')}
                aria-label={t('behavioral.searchPlaceholder')}
                data-testid="behavioral-dock-search"
              />
            </div>

            <div className="behavioral-dock-chips" role="group" aria-label={t('behavioral.fieldScope')}>
              {SCOPE_OPTIONS.map((sc) => (
                <button
                  key={sc}
                  type="button"
                  className={`behavioral-dock-chip${scopeFilter === sc ? ' is-active' : ''}`}
                  data-testid={`behavioral-scope-filter-${sc}`}
                  onClick={() => setScopeFilter(sc)}
                >
                  {t(scopeI18nKey(sc))}
                </button>
              ))}
            </div>

            <div className="behavioral-dock-chips" role="group" aria-label={t('behavioral.kindAll')}>
              <button
                type="button"
                className={`behavioral-dock-chip${subtypeFilter === 'all' ? ' is-active' : ''}`}
                data-testid="behavioral-subtype-filter-all"
                onClick={() => setSubtypeFilter('all')}
              >
                {t('behavioral.kindAll')}
              </button>
              {subtypeOptions.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  className={`behavioral-dock-chip${subtypeFilter === opt.value ? ' is-active' : ''}`}
                  data-testid={`behavioral-subtype-filter-${opt.value}`}
                  onClick={() => setSubtypeFilter(opt.value)}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          {createOpen && (
            <form className="behavioral-dock-form" data-testid="behavioral-dock-create-form" onSubmit={handleCreate}>
              <label>
                <span>{t('behavioral.fieldName')}</span>
                <input
                  type="text"
                  required
                  value={nameInput}
                  onChange={(e) => setNameInput(e.target.value)}
                  data-testid="behavioral-form-name"
                />
              </label>
              <label>
                <span>{t('behavioral.fieldKey')}</span>
                <input
                  type="text"
                  value={keyInput}
                  onChange={(e) => setKeyInput(e.target.value)}
                  placeholder="auto_generated_key"
                  data-testid="behavioral-form-key"
                />
              </label>

              {mode === 'signals' && (
                <label>
                  <span>{t('behavioral.fieldKind')}</span>
                  <select
                    value={signalKindInput}
                    onChange={(e) => setSignalKindInput(e.target.value as SignalKind)}
                    data-testid="behavioral-form-signal-kind"
                  >
                    {SIGNAL_KINDS.map((k) => (
                      <option key={k} value={k}>
                        {t(`behavioral.signalKind.${k}` as I18nKey)}
                      </option>
                    ))}
                  </select>
                </label>
              )}

              {mode === 'actors' && (
                <>
                  <label>
                    <span>{t('behavioral.fieldArchetype')}</span>
                    <select
                      value={actorArchetypeInput}
                      onChange={(e) => setActorArchetypeInput(e.target.value as ActorArchetype)}
                      data-testid="behavioral-form-archetype"
                    >
                      {ACTOR_ARCHETYPES.map((a) => (
                        <option key={a} value={a}>
                          {t(`behavioral.archetype.${a}` as I18nKey)}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    <span>{t('behavioral.fieldInstances')}</span>
                    <input
                      type="number"
                      min={1}
                      max={100000}
                      value={actorInstancesInput}
                      onChange={(e) => setActorInstancesInput(Number(e.target.value))}
                      data-testid="behavioral-form-instances"
                    />
                  </label>
                </>
              )}

              {mode === 'flows' && (
                <label>
                  <span>{t('behavioral.fieldFlowKind')}</span>
                  <select
                    value={flowKindInput}
                    onChange={(e) => setFlowKindInput(e.target.value as BehaviorFlowKind)}
                    data-testid="behavioral-form-flow-kind"
                  >
                    {FLOW_KINDS.map((fk) => (
                      <option key={fk} value={fk}>
                        {t(`behavioral.flowKind.${fk}` as I18nKey)}
                      </option>
                    ))}
                  </select>
                </label>
              )}

              {mode === 'sim_events' && (
                <>
                  <label>
                    <span>{t('behavioral.fieldEventDomain')}</span>
                    <select
                      value={eventDomainInput}
                      onChange={(e) => setEventDomainInput(e.target.value as SimulationEventDomain)}
                      data-testid="behavioral-form-event-domain"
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
                      value={eventKindInput}
                      onChange={(e) => setEventKindInput(e.target.value as SimulationEventKind)}
                      data-testid="behavioral-form-event-kind"
                    >
                      {EVENT_KINDS.map((ek) => (
                        <option key={ek} value={ek}>
                          {t(`behavioral.eventKind.${ek}` as I18nKey)}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    <span>{t('behavioral.fieldEventSeverity')}</span>
                    <select
                      value={eventSeverityInput}
                      onChange={(e) => setEventSeverityInput(e.target.value as SimulationEventSeverity)}
                    >
                      {EVENT_SEVERITIES.map((sv) => (
                        <option key={sv} value={sv}>
                          {t(`behavioral.eventSeverity.${sv}` as I18nKey)}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    <span>{t('behavioral.fieldEventTargetScope')}</span>
                    <select
                      value={eventTargetScopeInput}
                      onChange={(e) =>
                        setEventTargetScopeInput(e.target.value as SimulationEventTargetScope)
                      }
                    >
                      {EVENT_TARGET_SCOPES.map((ts) => (
                        <option key={ts} value={ts}>
                          {t(`behavioral.eventScope.${ts}` as I18nKey)}
                        </option>
                      ))}
                    </select>
                  </label>
                </>
              )}

              <label>
                <span>{t('behavioral.fieldScope')}</span>
                <select
                  value={scopeInput}
                  onChange={(e) => setScopeInput(e.target.value as BehavioralPersistedScope)}
                  data-testid="behavioral-form-scope"
                >
                  <option value="project">{t('behavioral.scopeProject')}</option>
                  <option value="private">{t('behavioral.scopePrivate')}</option>
                  <option value="org">{t('behavioral.scopeOrg')}</option>
                </select>
              </label>

              <label>
                <span>{t('behavioral.fieldDescription')}</span>
                <textarea
                  rows={2}
                  value={descInput}
                  onChange={(e) => setDescInput(e.target.value)}
                  data-testid="behavioral-form-description"
                />
              </label>

              <div className="behavioral-dock-form-actions">
                <button
                  type="submit"
                  className="btn-xs primary"
                  disabled={submitting || !nameInput.trim()}
                  data-testid="behavioral-form-submit"
                >
                  {t('behavioral.create')}
                </button>
              </div>
            </form>
          )}

          {error && (
            <div className="behavioral-dock-error" role="alert" data-testid="behavioral-dock-error">
              {error}
            </div>
          )}

          <div className="behavioral-dock-list" data-testid="behavioral-dock-list">
            {loading ? (
              <div className="behavioral-dock-empty">{t('behavioral.loading')}</div>
            ) : filteredItems.length === 0 ? (
              <div className="behavioral-dock-empty">{t('behavioral.empty')}</div>
            ) : (
              filteredItems.map((item) => {
                const displayName = locale === 'pl' ? item.name_pl || item.name : item.name;
                let typeLabel = '';
                let metaText = '';
                let TypeIcon = Activity;

                if (mode === 'signals') {
                  const sig = item as SignalDefinitionItem;
                  typeLabel = t(`behavioral.signalKind.${sig.kind}` as I18nKey);
                  metaText = `${sig.unit} · ${sig.sharing_mode}`;
                  TypeIcon = Activity;
                } else if (mode === 'actors') {
                  const act = item as ActorDefinitionItem;
                  typeLabel = t(`behavioral.archetype.${act.archetype}` as I18nKey);
                  metaText = `${act.default_instance_count} ${t('behavioral.instancesShort')} · ${act.role_tag}`;
                  TypeIcon = act.archetype === 'bot' ? Bot : act.archetype === 'ai_agent' ? Sparkles : User;
                } else if (mode === 'sim_events') {
                  const evt = item as SimulationEventItem;
                  typeLabel = t(`behavioral.eventDomain.${evt.domain}` as I18nKey);
                  metaText = `${evt.spec.default_duration_min} min · ${evt.spec.failure_mode}${evt.spec.reversible ? ' · rev' : ''}`;
                  TypeIcon = CloudLightning;
                } else {
                  const fl = item as BehaviorFlowItem;
                  typeLabel = t(`behavioral.flowKind.${fl.flow_kind}` as I18nKey);
                  const nodes = Array.isArray((fl.graph as { nodes?: unknown[] })?.nodes)
                    ? ((fl.graph as { nodes?: unknown[] }).nodes?.length ?? 0)
                    : 0;
                  metaText = `${nodes} ${t('behavioral.nodesShort')} · v${fl.version}`;
                  TypeIcon =
                    fl.flow_kind === 'business_process'
                      ? Briefcase
                      : fl.flow_kind === 'event_flow'
                        ? CloudLightning
                        : Workflow;
                }

                return (
                  <article
                    key={item.id}
                    className="behavioral-dock-card"
                    data-testid={`behavioral-item-${item.key}`}
                  >
                    <div className="behavioral-dock-card-head">
                      <span className="behavioral-dock-card-title">
                        <TypeIcon size={13} />
                        <strong>{displayName}</strong>
                      </span>
                      <span className={`behavioral-dock-badge scope-${item.scope}`}>
                        {t(scopeI18nKey(item.scope))}
                      </span>
                    </div>

                    <div className="behavioral-dock-card-meta">
                      <span className="behavioral-dock-type-pill">{typeLabel}</span>
                      <span className="behavioral-dock-meta-text">{metaText}</span>
                    </div>

                    {item.description && (
                      <p className="behavioral-dock-card-desc">{item.description}</p>
                    )}

                    {mode === 'sim_events' && (() => {
                      const evt = item as SimulationEventItem;
                      return (
                        <div className="sim-event-badges">
                          <span className={`sim-event-pill sev-${evt.severity}`}>
                            {t(`behavioral.eventSeverity.${evt.severity}` as I18nKey)}
                          </span>
                          {evt.spec.event_flow_key && (
                            <span className="sim-event-pill">
                              <Workflow size={10} /> EventFlow
                            </span>
                          )}
                          {evt.spec.duration_signal_key && (
                            <span className="sim-event-pill">
                              <Activity size={10} /> SignalRef
                            </span>
                          )}
                        </div>
                      );
                    })()}

                    {mode === 'signals' && signalPreviews[item.id] && (() => {
                      const prev = signalPreviews[item.id];
                      const vals = prev.values;
                      const minV = prev.stats.min;
                      const span = Math.max(1e-6, prev.stats.max - minV);
                      const poly = vals
                        .map((v, i) => {
                          const x = vals.length > 1 ? (i / (vals.length - 1)) * 180 : 0;
                          const y = 34 - ((v - minV) / span) * 28;
                          return `${x.toFixed(1)},${y.toFixed(1)}`;
                        })
                        .join(' ');
                      return (
                        <div className="behavioral-sparkline-box" data-testid={`behavioral-signal-sparkline-${item.key}`}>
                          <svg viewBox="0 0 180 40" className="behavioral-sparkline-svg" role="img" aria-label={displayName}>
                            <polyline points={poly} className="behavioral-sparkline-line" />
                          </svg>
                          <div className="behavioral-sparkline-stats">
                            <span>min {prev.stats.min}</span>
                            <span>avg {prev.stats.mean}</span>
                            <span>max {prev.stats.max}</span>
                          </div>
                        </div>
                      );
                    })()}

                    <div className="behavioral-dock-card-footer">
                      <code className="behavioral-dock-key">{item.key}</code>
                      <div className="behavioral-dock-card-actions">
                        {mode === 'signals' ? (
                          <>
                            <button
                              type="button"
                              className="btn-xs"
                              data-testid={`behavioral-preview-${item.key}`}
                              onClick={() => void handlePreviewSignal(item.id)}
                            >
                              <LineChart size={11} />
                              {t('behavioral.previewSignal')}
                            </button>
                            <button
                              type="button"
                              className="btn-xs"
                              data-testid={`behavioral-edit-${item.key}`}
                              onClick={() => setEditingSignal(item as SignalDefinitionItem)}
                            >
                              <Pencil size={11} />
                              {item.is_builtin ? t('behavioral.inspect') : t('behavioral.edit')}
                            </button>
                          </>
                        ) : mode === 'sim_events' ? (
                          <>
                            {onSimulateEvent && (
                              <button
                                type="button"
                                className="btn-xs primary"
                                title={t('behavioral.eventEditor.simulateBtn')}
                                data-testid={`behavioral-simulate-${item.key}`}
                                onClick={() => onSimulateEvent(item as SimulationEventItem)}
                              >
                                <Zap size={11} />
                              </button>
                            )}
                            <button
                              type="button"
                              className="btn-xs"
                              data-testid={`behavioral-edit-${item.key}`}
                              onClick={() => setEditingEvent(item as SimulationEventItem)}
                            >
                              <Pencil size={11} />
                              {item.is_builtin ? t('behavioral.inspect') : t('behavioral.edit')}
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            className="btn-xs"
                            data-testid={`behavioral-edit-${item.key}`}
                            onClick={() => {
                              if (mode === 'actors') setEditingActor(item as ActorDefinitionItem);
                              else setEditingFlow(item as BehaviorFlowItem);
                            }}
                          >
                            <Pencil size={11} />
                            {item.is_builtin ? t('behavioral.inspect') : t('behavioral.edit')}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-xs"
                          title={item.is_builtin ? t('behavioral.readOnlyBuiltin') : t('behavioral.clone')}
                          data-testid={`behavioral-clone-${item.key}`}
                          onClick={() => void handleClone(item.id)}
                        >
                          <Copy size={11} />
                          {t('behavioral.clone')}
                        </button>
                        {!item.is_builtin && (
                          <button
                            type="button"
                            className="btn-xs danger"
                            title={t('behavioral.delete')}
                            data-testid={`behavioral-delete-${item.key}`}
                            onClick={() => void handleDelete(item.id)}
                          >
                            <Trash2 size={11} />
                          </button>
                        )}
                      </div>
                    </div>
                  </article>
                );
              })
            )}
          </div>

          {mode === 'sim_events' && onOpenFailureSim ? (
            <div className="behavioral-dock-footer">
              <button
                type="button"
                className="btn-xs primary behavioral-dock-open-sim"
                data-testid="behavioral-dock-open-failure-sim"
                onClick={onOpenFailureSim}
              >
                <Zap size={12} />
                {t('behavioral.openFailureSim')}
              </button>
            </div>
          ) : (
            experimentalSimEnabled && (
              <div className="behavioral-dock-footer">
                <button
                  type="button"
                  className="btn-xs primary behavioral-dock-open-sim"
                  data-testid="behavioral-dock-open-sim"
                  onClick={onOpenSimulation}
                >
                  <Play size={12} />
                  {t('behavioral.openSimulation')}
                </button>
              </div>
            )
          )}

          {editingSignal && (
            <SignalEditorModal
              key={editingSignal.id}
              projectId={projectId}
              signal={editingSignal}
              onClose={() => setEditingSignal(null)}
              onSaved={(updated) => {
                setEditingSignal(null);
                setSignals((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
                workspaceStore.bumpBehavioralLibrariesVersion();
                onNotify?.(t('behavioral.updatedNotice'));
              }}
              onCloneAndEdit={async (src) => {
                const cloned = await api.cloneSignal(projectId, src.id, { scope: 'project' });
                workspaceStore.bumpBehavioralLibrariesVersion();
                onNotify?.(t('behavioral.clonedNotice'));
                await loadData();
                setEditingSignal(cloned);
              }}
            />
          )}

          {editingActor && (
            <ActorArchetypeEditorModal
              key={editingActor.id}
              projectId={projectId}
              actor={editingActor}
              signals={signals}
              flows={flows}
              components={components}
              onClose={() => setEditingActor(null)}
              onSaved={(updated) => {
                setEditingActor(null);
                setActors((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
                workspaceStore.bumpBehavioralLibrariesVersion();
                onNotify?.(t('behavioral.updatedNotice'));
              }}
              onCloneAndEdit={async (src) => {
                const cloned = await api.cloneActor(projectId, src.id, { scope: 'project' });
                workspaceStore.bumpBehavioralLibrariesVersion();
                onNotify?.(t('behavioral.clonedNotice'));
                await loadData();
                setEditingActor(cloned);
              }}
              onOpenFlowEditor={(flowKey) => {
                void handleOpenFlowByKey(flowKey);
              }}
            />
          )}

          {editingFlow && (
            <BehaviorFlowEditorModal
              key={editingFlow.id}
              projectId={projectId}
              flow={editingFlow}
              blockCatalog={blockCatalog}
              components={components}
              signals={signals}
              onClose={() => setEditingFlow(null)}
              onSaved={(updated) => {
                setEditingFlow(null);
                setFlows((prev) => prev.map((f) => (f.id === updated.id ? updated : f)));
                workspaceStore.bumpBehavioralLibrariesVersion();
                onNotify?.(t('behavioral.updatedNotice'));
              }}
              onCloneAndEdit={async (src) => {
                const cloned = await api.cloneBehaviorFlow(projectId, src.id, { scope: 'project' });
                workspaceStore.bumpBehavioralLibrariesVersion();
                onNotify?.(t('behavioral.clonedNotice'));
                await loadData();
                setEditingFlow(cloned);
              }}
            />
          )}

          {editingEvent && (
            <SimulationEventEditorModal
              key={editingEvent.id}
              projectId={projectId}
              eventItem={editingEvent}
              signals={signals}
              flows={flows}
              model={model}
              onClose={() => setEditingEvent(null)}
              onSaved={(updated) => {
                setEditingEvent(null);
                setSimEvents((prev) => prev.map((ev) => (ev.id === updated.id ? updated : ev)));
                workspaceStore.bumpBehavioralLibrariesVersion();
                onNotify?.(t('behavioral.updatedNotice'));
              }}
              onCloneAndEdit={async (src) => {
                const cloned = await api.cloneSimulationEvent(projectId, src.id, { scope: 'project' });
                workspaceStore.bumpBehavioralLibrariesVersion();
                onNotify?.(t('behavioral.clonedNotice'));
                await loadData();
                setEditingEvent(cloned);
              }}
              onOpenFlowEditor={(flowKey) => {
                void handleOpenFlowByKey(flowKey);
              }}
              onSimulateEvent={onSimulateEvent}
            />
          )}
        </>
      )}
    </aside>
  );
}
