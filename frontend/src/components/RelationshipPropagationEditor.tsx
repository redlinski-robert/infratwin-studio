import { useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, Info, RotateCcw, X } from 'lucide-react';
import type {
  DependencyGroupOperator,
  EdgePropValue,
  InfraModel,
  JsonSchema,
  RelationshipEdge,
} from '../types/infratwin';
import { useI18n } from '../i18n';
import {
  ALLOWED_DEPENDENCY_OPERATORS,
  DEPENDENCY_GROUP_OPERATORS,
  MAX_GROUP_ID_LENGTH,
  extractComponentDependencyGroups,
  isFiniteUnitFloat,
  isSafeConfigIdentifier,
  resolveEffectiveEdgeWeight,
} from '../utils/dependencyGroups';

interface RelationshipPropagationEditorProps {
  edge: RelationshipEdge;
  model: InfraModel;
  schema?: JsonSchema;
  disabled?: boolean;
  onPatchEdge: (patch: Partial<RelationshipEdge>) => void;
  onPatchEdgesBatch?: (updates: Array<{ id: string; patch: Partial<RelationshipEdge> }>) => void;
}

const WEIGHT_PRESETS = [0.0, 0.3, 0.6, 0.8, 1.0] as const;

export function RelationshipPropagationEditor({
  edge,
  model,
  schema,
  disabled = false,
  onPatchEdge,
  onPatchEdgesBatch,
}: RelationshipPropagationEditorProps) {
  const { t } = useI18n();
  const [creatingNewGroup, setCreatingNewGroup] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');
  const [forceOverrideNonProp, setForceOverrideNonProp] = useState(false);

  const weightInfo = useMemo(() => resolveEffectiveEdgeWeight(edge), [edge]);

  const sourceComponent = useMemo(
    () => model.components.find((c) => c.id === edge.source),
    [model.components, edge.source]
  );

  const existingEdgeGroupsOnSource = useMemo(() => {
    const names = new Set<string>();
    for (const rel of model.relationships) {
      if (rel.source !== edge.source) continue;
      const g = rel.properties.dependency_group;
      if (typeof g === 'string' && g.trim()) names.add(g.trim());
    }
    return Array.from(names).sort((a, b) => a.localeCompare(b));
  }, [model.relationships, edge.source]);

  const currentGroup =
    typeof edge.properties.dependency_group === 'string' && edge.properties.dependency_group.trim()
      ? edge.properties.dependency_group.trim()
      : '';

  const siblingEdges = useMemo(() => {
    if (!currentGroup) return [];
    return model.relationships.filter(
      (rel) =>
        rel.source === edge.source &&
        typeof rel.properties.dependency_group === 'string' &&
        rel.properties.dependency_group.trim() === currentGroup
    );
  }, [model.relationships, edge.source, currentGroup]);

  const sourceHasShadowedComponentGroup = useMemo(() => {
    if (!currentGroup || !sourceComponent) return false;
    return extractComponentDependencyGroups(sourceComponent.properties).some(
      (g) => g.group_id === currentGroup
    );
  }, [currentGroup, sourceComponent]);

  const currentOperator: DependencyGroupOperator =
    typeof edge.properties.dependency_operator === 'string' &&
    ALLOWED_DEPENDENCY_OPERATORS.has(edge.properties.dependency_operator.trim().toUpperCase())
      ? (edge.properties.dependency_operator.trim().toUpperCase() as DependencyGroupOperator)
      : 'AND';

  const currentMinReq =
    typeof edge.properties.minimum_required === 'number' &&
    Number.isInteger(edge.properties.minimum_required)
      ? edge.properties.minimum_required
      : undefined;

  const updateEdgeProp = (patchProps: Record<string, EdgePropValue | undefined>) => {
    const nextProps: Record<string, EdgePropValue> = { ...edge.properties };
    for (const [k, v] of Object.entries(patchProps)) {
      if (v === undefined) delete nextProps[k];
      else nextProps[k] = v;
    }
    onPatchEdge({ properties: nextProps });
  };

  const syncGroupRuleAcrossSiblings = (
    nextOperator: DependencyGroupOperator,
    nextMinReq: number | undefined
  ) => {
    const targets = siblingEdges.length > 0 ? siblingEdges : [edge];
    const updates = targets.map((rel) => {
      const nextProps: Record<string, EdgePropValue> = {
        ...rel.properties,
        dependency_operator: nextOperator,
      };
      if (nextOperator === 'K_OF_N') {
        const cap = Math.max(1, targets.length);
        nextProps.minimum_required = Math.max(1, Math.min(nextMinReq ?? 1, cap));
      } else {
        delete nextProps.minimum_required;
      }
      return { id: rel.id, patch: { properties: nextProps } };
    });

    if (onPatchEdgesBatch && updates.length > 1) {
      onPatchEdgesBatch(updates);
    } else {
      const selfUpdate = updates.find((u) => u.id === edge.id);
      if (selfUpdate) onPatchEdge(selfUpdate.patch);
    }
  };

  const assignToGroup = (groupName: string) => {
    const trimmed = groupName.trim();
    if (!trimmed || !isSafeConfigIdentifier(trimmed, MAX_GROUP_ID_LENGTH)) return;
    // Inherit operator & minimum_required from existing group sibling if joining an existing group
    const existingSibling = model.relationships.find(
      (rel) =>
        rel.id !== edge.id &&
        rel.source === edge.source &&
        typeof rel.properties.dependency_group === 'string' &&
        rel.properties.dependency_group.trim() === trimmed
    );
    const inheritedOp =
      existingSibling &&
      typeof existingSibling.properties.dependency_operator === 'string' &&
      ALLOWED_DEPENDENCY_OPERATORS.has(existingSibling.properties.dependency_operator.toUpperCase())
        ? (existingSibling.properties.dependency_operator.toUpperCase() as DependencyGroupOperator)
        : currentOperator;
    const inheritedMinReq =
      existingSibling && typeof existingSibling.properties.minimum_required === 'number'
        ? existingSibling.properties.minimum_required
        : inheritedOp === 'K_OF_N'
          ? 1
          : undefined;

    updateEdgeProp({
      dependency_group: trimmed,
      dependency_operator: inheritedOp,
      minimum_required: inheritedMinReq,
    });
    setCreatingNewGroup(false);
    setNewGroupName('');
  };

  const removeFromGroup = () => {
    updateEdgeProp({
      dependency_group: undefined,
      dependency_operator: undefined,
      minimum_required: undefined,
    });
    setCreatingNewGroup(false);
    setNewGroupName('');
  };

  const showReplicationControls =
    (edge.type_key === 'REPLICATES_TO' || edge.type_key === 'FAILOVER_TO') &&
    Boolean(
      schema?.properties?.replication_lag_ms ||
        schema?.properties?.max_rpo_ms ||
        schema?.properties?.replication_state
    );

  const repLag =
    typeof edge.properties.replication_lag_ms === 'number'
      ? edge.properties.replication_lag_ms
      : undefined;
  const maxRpo =
    typeof edge.properties.max_rpo_ms === 'number' ? edge.properties.max_rpo_ms : undefined;
  const repState =
    typeof edge.properties.replication_state === 'string' ? edge.properties.replication_state : '';
  const replicationStateOptions: string[] = Array.isArray(schema?.properties?.replication_state?.enum)
    ? schema.properties.replication_state.enum.map(String)
    : ['in_sync', 'lagging', 'split_brain', 'broken'];
  const rpoExceeded =
    repState === 'broken' ||
    repState === 'split_brain' ||
    (repLag !== undefined && maxRpo !== undefined && repLag > maxRpo);
  const rpoExplicitOk =
    !rpoExceeded &&
    (repState === 'in_sync' || (repLag !== undefined && maxRpo !== undefined && repLag <= maxRpo));

  const showWeightControls =
    !weightInfo.isNonPropagatingType || weightInfo.isExplicit || forceOverrideNonProp;

  return (
    <div className="rel-propagation-editor" data-testid="relationship-propagation-editor">
      {/* Dependency Weight */}
      <div className="prop-subcard">
        <div className="prop-subcard-head">
          <strong>{t('inspector.relPropagation.weightLabel')}</strong>
          <div className="prop-subcard-meta">
            <span className={`dep-origin-pill ${weightInfo.isExplicit ? 'origin-component' : 'origin-edge'}`}>
              {weightInfo.isExplicit
                ? t('inspector.relPropagation.explicitOverride')
                : `${t('inspector.relPropagation.inheritedFromType')} ${edge.type_key}: ${weightInfo.inheritedDefault.toFixed(2)}`}
            </span>
            {weightInfo.isExplicit && (
              <button
                type="button"
                className="icon-btn"
                disabled={disabled}
                title={t('inspector.relPropagation.resetWeight')}
                aria-label={t('inspector.relPropagation.resetWeight')}
                data-testid="rel-weight-reset"
                onClick={() => {
                  updateEdgeProp({ dependency_weight: undefined });
                  setForceOverrideNonProp(false);
                }}
              >
                <RotateCcw size={11} />
              </button>
            )}
          </div>
        </div>

        {weightInfo.isNonPropagatingType && !showWeightControls ? (
          <div className="rel-nonprop-box">
            <div className="dep-diag-row severity-info">
              <Info size={12} />
              <span>{t('inspector.relPropagation.nonPropagatingNote')}</span>
            </div>
            <button
              type="button"
              className="btn-xs"
              disabled={disabled}
              data-testid="rel-override-nonprop-btn"
              onClick={() => setForceOverrideNonProp(true)}
            >
              {t('inspector.relPropagation.overrideNonPropagating')}
            </button>
          </div>
        ) : (
          <>
            <div className="dep-weight-row">
              <input
                type="range"
                min={0}
                max={1}
                step={0.05}
                value={weightInfo.value}
                data-testid="rel-weight-slider"
                onChange={(e) => {
                  const n = Number(e.target.value);
                  if (isFiniteUnitFloat(n)) {
                    updateEdgeProp({ dependency_weight: Math.round(n * 1000) / 1000 });
                  }
                }}
              />
              <input
                type="number"
                min={0}
                max={1}
                step={0.05}
                value={weightInfo.isExplicit ? String(weightInfo.value) : ''}
                placeholder={weightInfo.inheritedDefault.toFixed(2)}
                data-testid="rel-dependency-weight"
                onChange={(e) => {
                  const raw = e.target.value;
                  if (raw === '') {
                    updateEdgeProp({ dependency_weight: undefined });
                    return;
                  }
                  const n = Number(raw);
                  if (isFiniteUnitFloat(n)) {
                    updateEdgeProp({ dependency_weight: Math.round(n * 1000) / 1000 });
                  }
                }}
              />
            </div>

            <div className="weight-preset-row">
              {WEIGHT_PRESETS.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  className={`btn-xs${weightInfo.isExplicit && Math.abs(weightInfo.value - preset) < 0.001 ? ' btn-active' : ''}`}
                  disabled={disabled}
                  onClick={() => updateEdgeProp({ dependency_weight: preset })}
                >
                  {preset.toFixed(1)}
                </button>
              ))}
            </div>
          </>
        )}
      </div>

      {/* Edge Dependency Group assignment */}
      {!weightInfo.isNonPropagatingType && (
        <div className="prop-subcard">
          <div className="prop-subcard-head">
            <strong>{t('inspector.relPropagation.groupLabel')}</strong>
            {currentGroup && (
              <button
                type="button"
                className="icon-btn icon-btn-danger"
                disabled={disabled}
                title={t('inspector.relPropagation.removeGroupBtn')}
                aria-label={t('inspector.relPropagation.removeGroupBtn')}
                data-testid="rel-group-remove-btn"
                onClick={removeFromGroup}
              >
                <X size={11} />
              </button>
            )}
          </div>

          <select
            value={creatingNewGroup ? '__new__' : currentGroup}
            data-testid="rel-dep-group-select"
            onChange={(e) => {
              const v = e.target.value;
              if (v === '') {
                removeFromGroup();
              } else if (v === '__new__') {
                setCreatingNewGroup(true);
              } else {
                assignToGroup(v);
              }
            }}
          >
            <option value="">{t('inspector.relPropagation.noGroup')}</option>
            {existingEdgeGroupsOnSource.map((g) => (
              <option key={g} value={g}>
                {g}
              </option>
            ))}
            <option value="__new__">{t('inspector.relPropagation.newGroupOption')}</option>
          </select>

          {creatingNewGroup && (
            <div className="fd-add-row">
              <input
                type="text"
                maxLength={MAX_GROUP_ID_LENGTH}
                value={newGroupName}
                placeholder={t('inspector.relPropagation.newGroupPlaceholder')}
                data-testid="rel-dep-group-new-input"
                onChange={(e) => setNewGroupName(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    assignToGroup(newGroupName);
                  }
                }}
              />
              <button
                type="button"
                className="btn-xs"
                disabled={disabled || !isSafeConfigIdentifier(newGroupName, MAX_GROUP_ID_LENGTH)}
                data-testid="rel-dep-group-apply-btn"
                onClick={() => assignToGroup(newGroupName)}
              >
                {t('inspector.relPropagation.applyGroupBtn')}
              </button>
            </div>
          )}

          {currentGroup && (
            <div className="rel-group-controls">
              <div className="rel-group-siblings-meta">
                <span>
                  {t('inspector.relPropagation.siblingsInfo')}: <strong>{siblingEdges.length}</strong>
                </span>
              </div>

              <div className="threshold-pair-grid">
                <label className="prop-field">
                  <div className="prop-field-label">
                    <span>{t('inspector.depGroups.operatorLabel')}</span>
                  </div>
                  <select
                    value={currentOperator}
                    data-testid="rel-dep-operator"
                    onChange={(e) => {
                      const nextOp = e.target.value as DependencyGroupOperator;
                      syncGroupRuleAcrossSiblings(
                        nextOp,
                        nextOp === 'K_OF_N' ? Math.max(1, Math.min(currentMinReq ?? 1, siblingEdges.length || 1)) : undefined
                      );
                    }}
                  >
                    {DEPENDENCY_GROUP_OPERATORS.map((op) => (
                      <option key={op} value={op}>
                        {op}
                      </option>
                    ))}
                  </select>
                </label>

                {currentOperator === 'K_OF_N' && (
                  <label className="prop-field">
                    <div className="prop-field-label">
                      <span>{t('inspector.depGroups.minRequiredLabel')}</span>
                      <span className="unit-tag">1..{Math.max(1, siblingEdges.length)}</span>
                    </div>
                    <input
                      type="number"
                      min={1}
                      max={Math.max(1, siblingEdges.length)}
                      step={1}
                      value={currentMinReq ?? 1}
                      data-testid="rel-dep-min-required"
                      onChange={(e) => {
                        const n = Math.trunc(Number(e.target.value));
                        if (!Number.isNaN(n) && n >= 1) {
                          syncGroupRuleAcrossSiblings('K_OF_N', n);
                        }
                      }}
                    />
                  </label>
                )}
              </div>

              {siblingEdges.length > 1 && (
                <small className="field-hint">{t('inspector.relPropagation.syncNotice')}</small>
              )}

              {sourceHasShadowedComponentGroup && (
                <div className="dep-diag-row severity-warn" data-testid="rel-group-shadow-warning">
                  <AlertTriangle size={11} />
                  <span>{t('inspector.relPropagation.shadowWarning')}</span>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Replication / Failover Readiness */}
      {showReplicationControls && (
        <div className="prop-subcard" data-testid="rel-replication-readiness">
          <div className="prop-subcard-head">
            <strong>{t('inspector.relPropagation.replicationTitle')}</strong>
          </div>

          <label className="prop-field">
            <div className="prop-field-label">
              <span>{t('inspector.relPropagation.replicationState')}</span>
            </div>
            <select
              value={repState}
              data-testid="rel-replication-state"
              onChange={(e) =>
                updateEdgeProp({
                  replication_state: e.target.value === '' ? undefined : e.target.value,
                })
              }
            >
              <option value="">—</option>
              {replicationStateOptions.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </label>

          <div className="threshold-pair-grid">
            <label className="prop-field">
              <div className="prop-field-label">
                <span>{t('inspector.relPropagation.replicationLag')}</span>
              </div>
              <input
                type="number"
                min={0}
                step={10}
                value={repLag === undefined ? '' : String(repLag)}
                placeholder="ms"
                data-testid="rel-replication-lag"
                onChange={(e) => {
                  if (e.target.value === '') {
                    updateEdgeProp({ replication_lag_ms: undefined });
                  } else {
                    const n = Number(e.target.value);
                    if (Number.isFinite(n) && n >= 0) updateEdgeProp({ replication_lag_ms: n });
                  }
                }}
              />
            </label>

            <label className="prop-field">
              <div className="prop-field-label">
                <span>{t('inspector.relPropagation.maxRpo')}</span>
              </div>
              <input
                type="number"
                min={0}
                step={10}
                value={maxRpo === undefined ? '' : String(maxRpo)}
                placeholder="ms"
                data-testid="rel-max-rpo"
                onChange={(e) => {
                  if (e.target.value === '') {
                    updateEdgeProp({ max_rpo_ms: undefined });
                  } else {
                    const n = Number(e.target.value);
                    if (Number.isFinite(n) && n >= 0) updateEdgeProp({ max_rpo_ms: n });
                  }
                }}
              />
            </label>
          </div>

          {rpoExceeded && (
            <div className="dep-diag-row severity-error" data-testid="rel-rpo-status-exceeded">
              <AlertTriangle size={11} />
              <span>{t('inspector.relPropagation.rpoExceeded')}</span>
            </div>
          )}
          {rpoExplicitOk && (
            <div className="dep-diag-row severity-ok" data-testid="rel-rpo-status-ok">
              <CheckCircle2 size={11} />
              <span>{t('inspector.relPropagation.rpoOk')}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
