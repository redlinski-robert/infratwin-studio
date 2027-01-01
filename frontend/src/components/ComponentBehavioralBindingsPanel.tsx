import { useEffect, useState } from 'react';
import { ChevronRight, GitBranch, Network, Users } from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import { useWorkspaceStore, workspaceStore } from '../state/workspaceStore';
import type { ComponentBehavioralBindingsResponse } from '../types/infratwin';

interface ComponentBehavioralBindingsPanelProps {
  projectId: string;
  componentId: string;
  componentUid?: string | null;
}

const MAS_ROLE_LABELS: Record<string, { pl: string; en: string }> = {
  blackboard: { pl: 'Tablica (Blackboard)', en: 'Blackboard' },
  shared_memory: { pl: 'Wspólna pamięć AI', en: 'Shared Memory' },
  a2a_broker: { pl: 'Broker A2A', en: 'A2A Broker' },
  llm_gateway: { pl: 'Brama LLM Gateway', en: 'LLM Gateway' },
  tool_endpoint: { pl: 'Narzędzie (Tool Endpoint)', en: 'Tool Endpoint' },
};

const FLOW_KIND_LABELS: Record<string, { pl: string; en: string }> = {
  business_process: { pl: 'Proces biznesowy', en: 'Business Process' },
  bot_workflow: { pl: 'Przepływ bota', en: 'Bot Workflow' },
  ai_agent_policy: { pl: 'Polityka agenta AI', en: 'AI Agent Policy' },
  decision_modifier: { pl: 'Modyfikator decyzji', en: 'Decision Modifier' },
  subgraph: { pl: 'Podgraf', en: 'Subgraph' },
};

/**
 * ADR-016 Phase 4: Read-only section inside 2D/3D PropertiesPanel showing all
 * BAS Actors, Behavior Flows (incl. business_process), Scenarios, and MAS roles
 * referencing the selected component. Never mutates InfraModel or Twin.revision.
 */
export function ComponentBehavioralBindingsPanel({
  projectId,
  componentId,
  componentUid,
}: ComponentBehavioralBindingsPanelProps) {
  const { locale, t } = useI18n();
  const isEn = locale === 'en';
  const librariesVersion = useWorkspaceStore((s) => s.view.behavioralLibrariesVersion);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [bindings, setBindings] = useState<ComponentBehavioralBindingsResponse | null>(null);

  useEffect(() => {
    let active = true;
    if (!projectId || !componentId || typeof api.getComponentBehavioralBindings !== 'function') {
      setBindings(null);
      return;
    }
    setLoading(true);
    api
      .getComponentBehavioralBindings(projectId, componentId, componentUid)
      .then((res) => {
        if (!active) return;
        setBindings(res);
        if (res.total_bindings > 0) {
          setOpen(true);
        }
      })
      .catch(() => {
        if (!active) return;
        setBindings(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [projectId, componentId, componentUid, librariesVersion]);

  const totalCount = bindings?.total_bindings ?? 0;

  return (
    <details
      className="inspector-disclosure"
      open={open}
      data-testid="inspector-behavioral-bindings"
    >
      <summary
        onClick={(event) => {
          event.preventDefault();
          setOpen((prev) => !prev);
        }}
      >
        <ChevronRight className="inspector-disclosure-chevron" size={13} aria-hidden="true" />
        <Network size={13} aria-hidden="true" />
        <span>{t('inspector.behavioral.title')}</span>
        <span className="count-pill">{totalCount}</span>
      </summary>
      {open && (
        <div className="inspector-disclosure-body behavioral-bindings-body">
          <div className="behavioral-bindings-meta">
            <span>{loading ? t('common.loading') : t('inspector.behavioral.readOnlyBadge')}</span>
          </div>

          {!loading && (!bindings || totalCount === 0) ? (
            <p className="muted-text">{t('inspector.behavioral.empty')}</p>
          ) : (
            bindings && (
              <>
                {bindings.mas_roles.length > 0 && (
                  <div className="behavioral-bindings-group">
                    <span className="behavioral-bindings-group-title">
                      {t('inspector.behavioral.masRoles')}
                    </span>
                    <div className="behavioral-bindings-chips">
                      {bindings.mas_roles.map((r) => {
                        const lbl = MAS_ROLE_LABELS[r.role];
                        return (
                          <span
                            key={`${r.role}:${r.source_kind}:${r.source_id}`}
                            className="behavioral-mas-role-chip"
                            data-testid="inspector-mas-role-chip"
                            title={`${r.source_kind}: ${r.source_name}`}
                          >
                            {lbl ? (isEn ? lbl.en : lbl.pl) : r.role}
                          </span>
                        );
                      })}
                    </div>
                  </div>
                )}

                {bindings.bound_actors.length > 0 && (
                  <div className="behavioral-bindings-group">
                    <span className="behavioral-bindings-group-title">
                      {t('inspector.behavioral.actors')} ({bindings.bound_actors.length})
                    </span>
                    {bindings.bound_actors.map((actor) => (
                      <div
                        key={`${actor.id}:${actor.binding_kind}`}
                        className="behavioral-binding-row"
                        data-testid="inspector-bound-actor-row"
                      >
                        <div className="behavioral-binding-row-main">
                          <strong>{isEn ? actor.name : actor.name_pl || actor.name}</strong>
                          <small>
                            {actor.archetype}
                            {actor.role_tag ? ` · ${actor.role_tag}` : ''} · {actor.binding_kind}
                          </small>
                        </div>
                        <span className="unit-tag">{actor.scope}</span>
                      </div>
                    ))}
                  </div>
                )}

                {bindings.bound_flows.length > 0 && (
                  <div className="behavioral-bindings-group">
                    <span className="behavioral-bindings-group-title">
                      {t('inspector.behavioral.flows')} ({bindings.bound_flows.length})
                    </span>
                    {bindings.bound_flows.map((flow) => {
                      const fk = FLOW_KIND_LABELS[flow.flow_kind];
                      return (
                        <div
                          key={flow.id}
                          className="behavioral-binding-row"
                          data-testid="inspector-bound-flow-row"
                        >
                          <div className="behavioral-binding-row-main">
                            <strong>{isEn ? flow.name : flow.name_pl || flow.name}</strong>
                            <small>
                              {fk ? (isEn ? fk.en : fk.pl) : flow.flow_kind}
                              {flow.sla_target_ms ? ` · SLA ${flow.sla_target_ms} ms` : ''}
                              {flow.block_labels.length > 0 ? ` · ${flow.block_labels.join(', ')}` : ''}
                            </small>
                          </div>
                          <span className="unit-tag">{flow.scope}</span>
                        </div>
                      );
                    })}
                  </div>
                )}

                {bindings.bound_scenarios.length > 0 && (
                  <div className="behavioral-bindings-group">
                    <span className="behavioral-bindings-group-title">
                      {t('inspector.behavioral.scenarios')} ({bindings.bound_scenarios.length})
                    </span>
                    {bindings.bound_scenarios.map((scen) => (
                      <div
                        key={scen.id}
                        className="behavioral-binding-row"
                        data-testid="inspector-bound-scenario-row"
                      >
                        <div className="behavioral-binding-row-main">
                          <strong>{scen.name}</strong>
                          <small>{scen.key}</small>
                        </div>
                        <span className="unit-tag">{scen.scope}</span>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )
          )}

          <div className="behavioral-bindings-actions">
            <button
              type="button"
              className="btn-xs"
              onClick={() => workspaceStore.setLeftSidebarMode('actors')}
            >
              <Users size={11} /> {t('inspector.behavioral.openActors')}
            </button>
            <button
              type="button"
              className="btn-xs"
              onClick={() => workspaceStore.setLeftSidebarMode('flows')}
            >
              <GitBranch size={11} /> {t('inspector.behavioral.openFlows')}
            </button>
          </div>
        </div>
      )}
    </details>
  );
}
