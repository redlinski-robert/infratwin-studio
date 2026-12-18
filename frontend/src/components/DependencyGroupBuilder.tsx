import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Edit3,
  GitMerge,
  Plus,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type {
  ComponentDependencyGroupProp,
  ComponentNode,
  DependencyGroupHighlightScope,
  DependencyGroupOperator,
  InfraModel,
} from '../types/infratwin';
import { useI18n, type I18nKey } from '../i18n';
import {
  DEPENDENCY_GROUP_OPERATORS,
  MAX_DEPENDENCY_GROUPS_PER_COMPONENT,
  collectComponentDependencyGroups,
  extractCausalDependencyCandidates,
  extractComponentDependencyGroups,
  findSharedFailureDomains,
  formatDependencyFormula,
  formatOperatorBadge,
  normalizeDependencyGroupForSave,
  suggestNextGroupId,
  validateDependencyGroupDraft,
  type CausalDependencyCandidate,
  type DependencyGroupDiagnostic,
  type UnifiedDependencyGroupView,
} from '../utils/dependencyGroups';

interface DependencyGroupBuilderProps {
  component: ComponentNode;
  model: InfraModel;
  disabled?: boolean;
  onUpdateGroups: (nextGroups: ComponentDependencyGroupProp[]) => void;
  onConvertEdgeGroup?: (
    edgeGroup: UnifiedDependencyGroupView,
    nextComponentGroups: ComponentDependencyGroupProp[]
  ) => void;
  onHoverGroup?: (scope: DependencyGroupHighlightScope | null) => void;
  onSelectComponent?: (componentId: string) => void;
}

const OP_DESC_KEYS: Record<DependencyGroupOperator, I18nKey> = {
  AND: 'inspector.depGroups.opDesc.AND',
  OR: 'inspector.depGroups.opDesc.OR',
  K_OF_N: 'inspector.depGroups.opDesc.K_OF_N',
  QUORUM: 'inspector.depGroups.opDesc.QUORUM',
  ACTIVE_STANDBY: 'inspector.depGroups.opDesc.ACTIVE_STANDBY',
};

const DIAG_KEYS: Record<DependencyGroupDiagnostic['code'], I18nKey> = {
  edge_shadows_component: 'inspector.depGroups.diag.edge_shadows_component',
  edge_operator_mismatch: 'inspector.depGroups.diag.edge_operator_mismatch',
  edge_min_required_mismatch: 'inspector.depGroups.diag.edge_min_required_mismatch',
  missing_members: 'inspector.depGroups.diag.missing_members',
  missing_standby: 'inspector.depGroups.diag.missing_standby',
  shared_failure_domain: 'inspector.depGroups.diag.shared_failure_domain',
  invalid_k_exceeds_n: 'inspector.depGroups.diag.invalid_k_exceeds_n',
};

const ERR_KEYS: Record<string, I18nKey> = {
  group_id_invalid: 'inspector.depGroups.err.group_id_invalid',
  group_id_duplicate: 'inspector.depGroups.err.group_id_duplicate',
  members_invalid: 'inspector.depGroups.err.members_invalid',
  minimum_required_invalid: 'inspector.depGroups.err.minimum_required_invalid',
  quorum_size_invalid: 'inspector.depGroups.err.quorum_size_invalid',
  weight_invalid: 'inspector.depGroups.err.weight_invalid',
};

function createEmptyDraft(
  operator: DependencyGroupOperator,
  existingIds: ReadonlySet<string>,
  defaultMembers: string[]
): ComponentDependencyGroupProp {
  return {
    group_id: suggestNextGroupId(operator, existingIds),
    operator,
    member_ids: defaultMembers,
    minimum_required: operator === 'K_OF_N' ? Math.max(1, Math.min(2, defaultMembers.length || 1)) : undefined,
    quorum_size: undefined,
    standby_ids: [],
    required: true,
    allow_degraded_member: true,
    weight: undefined,
  };
}

export function DependencyGroupBuilder({
  component,
  model,
  disabled = false,
  onUpdateGroups,
  onConvertEdgeGroup,
  onHoverGroup,
  onSelectComponent,
}: DependencyGroupBuilderProps) {
  const { t } = useI18n();
  const [editingIndex, setEditingIndex] = useState<number | 'new' | null>(null);
  const [draft, setDraft] = useState<ComponentDependencyGroupProp | null>(null);
  const [showOtherComponents, setShowOtherComponents] = useState(false);
  const [memberSearch, setMemberSearch] = useState('');
  const [useCustomWeight, setUseCustomWeight] = useState(false);

  const componentsById = useMemo(
    () => new Map(model.components.map((c) => [c.id, c])),
    [model.components]
  );

  const storedGroups = useMemo(
    () => extractComponentDependencyGroups(component.properties),
    [component.properties]
  );

  const unifiedGroups = useMemo(
    () => collectComponentDependencyGroups(component, model),
    [component, model]
  );

  const candidates = useMemo(
    () => extractCausalDependencyCandidates(component.id, model),
    [component.id, model]
  );

  const formulaPreview = useMemo(
    () => formatDependencyFormula(unifiedGroups, componentsById),
    [unifiedGroups, componentsById]
  );

  const existingComponentGroupIds = useMemo(
    () => new Set(storedGroups.map((g) => g.group_id)),
    [storedGroups]
  );

  const editingOriginalGroupId =
    typeof editingIndex === 'number' ? storedGroups[editingIndex]?.group_id : undefined;

  const draftValidation = useMemo(() => {
    if (!draft) return { valid: true, errors: [] };
    return validateDependencyGroupDraft(draft, existingComponentGroupIds, editingOriginalGroupId);
  }, [draft, existingComponentGroupIds, editingOriginalGroupId]);

  const draftSharedFailureDomains = useMemo(() => {
    if (!draft || draft.operator === 'AND') return [];
    const ids =
      draft.operator === 'ACTIVE_STANDBY'
        ? [...draft.member_ids, ...(draft.standby_ids ?? [])]
        : draft.member_ids;
    return findSharedFailureDomains(ids, componentsById, model.relationships);
  }, [draft, componentsById, model.relationships]);

  const openNewForm = () => {
    const defaultMembers = candidates.directDependencies.slice(0, 2).map((d) => d.componentId);
    const defaultOp: DependencyGroupOperator = defaultMembers.length >= 2 ? 'OR' : 'AND';
    setDraft(createEmptyDraft(defaultOp, existingComponentGroupIds, defaultMembers));
    setUseCustomWeight(false);
    setMemberSearch('');
    setShowOtherComponents(candidates.directDependencies.length === 0);
    setEditingIndex('new');
  };

  const openEditForm = (rawIndex: number) => {
    const existing = storedGroups[rawIndex];
    if (!existing) return;
    setDraft({
      ...existing,
      member_ids: [...existing.member_ids],
      standby_ids: [...(existing.standby_ids ?? [])],
      required: existing.required !== false,
      allow_degraded_member: existing.allow_degraded_member !== false,
    });
    setUseCustomWeight(existing.weight !== undefined);
    setMemberSearch('');
    const directSet = new Set(candidates.directDependencies.map((d) => d.componentId));
    setShowOtherComponents(existing.member_ids.some((id) => !directSet.has(id)));
    setEditingIndex(rawIndex);
  };

  const closeForm = () => {
    setEditingIndex(null);
    setDraft(null);
    setMemberSearch('');
  };

  const handleSaveDraft = () => {
    if (!draft || !draftValidation.valid) return;
    const normalized = normalizeDependencyGroupForSave({
      ...draft,
      weight: useCustomWeight ? draft.weight : undefined,
    });
    const next = [...storedGroups];
    if (editingIndex === 'new') {
      next.push(normalized);
    } else if (typeof editingIndex === 'number') {
      next[editingIndex] = normalized;
    }
    onUpdateGroups(next);
    closeForm();
  };

  const handleDeleteGroup = (rawIndex: number) => {
    const next = storedGroups.filter((_, idx) => idx !== rawIndex);
    onUpdateGroups(next);
    if (editingIndex === rawIndex) closeForm();
    onHoverGroup?.(null);
  };

  const handlePromoteEdgeGroup = (edgeGroup: UnifiedDependencyGroupView) => {
    if (!onConvertEdgeGroup) return;
    const nextId = existingComponentGroupIds.has(edgeGroup.group_id)
      ? suggestNextGroupId(edgeGroup.operator, existingComponentGroupIds)
      : edgeGroup.group_id;
    const promoted = normalizeDependencyGroupForSave({
      group_id: nextId,
      operator: edgeGroup.operator,
      member_ids: edgeGroup.member_ids,
      minimum_required: edgeGroup.minimum_required,
      quorum_size: edgeGroup.quorum_size,
      required: edgeGroup.required,
      allow_degraded_member: edgeGroup.allow_degraded_member,
      weight: edgeGroup.weight,
    });
    onConvertEdgeGroup(edgeGroup, [...storedGroups, promoted]);
    onHoverGroup?.(null);
  };

  const toggleMember = (id: string) => {
    if (!draft) return;
    const exists = draft.member_ids.includes(id);
    const nextMembers = exists
      ? draft.member_ids.filter((m) => m !== id)
      : [...draft.member_ids, id];
    const nextStandby = (draft.standby_ids ?? []).filter((s) => !nextMembers.includes(s));
    let nextMinReq = draft.minimum_required;
    if (draft.operator === 'K_OF_N') {
      const cap = Math.max(1, nextMembers.length);
      nextMinReq = Math.max(1, Math.min(nextMinReq ?? 1, cap));
    }
    let nextQuorum = draft.quorum_size;
    if (nextQuorum !== undefined && nextMembers.length > 0 && nextQuorum > nextMembers.length) {
      nextQuorum = nextMembers.length;
    }
    setDraft({
      ...draft,
      member_ids: nextMembers,
      standby_ids: nextStandby,
      minimum_required: nextMinReq,
      quorum_size: nextQuorum,
    });
  };

  const toggleStandby = (id: string) => {
    if (!draft) return;
    const cur = draft.standby_ids ?? [];
    const exists = cur.includes(id);
    const nextStandby = exists ? cur.filter((s) => s !== id) : [...cur, id];
    const nextMembers = draft.member_ids.filter((m) => m !== id);
    setDraft({
      ...draft,
      member_ids: nextMembers,
      standby_ids: nextStandby,
    });
  };

  const query = memberSearch.trim().toLowerCase();
  const filterCandidate = (c: CausalDependencyCandidate) =>
    !query ||
    c.name.toLowerCase().includes(query) ||
    c.typeKey.toLowerCase().includes(query) ||
    c.relTypes.some((r) => r.toLowerCase().includes(query));

  const visibleDirect = candidates.directDependencies.filter(filterCandidate);
  const visibleOther = showOtherComponents
    ? [...candidates.standbyCandidates, ...candidates.otherComponents]
        .filter((c, idx, arr) => arr.findIndex((x) => x.componentId === c.componentId) === idx)
        .filter((c) => !candidates.directDependencies.some((d) => d.componentId === c.componentId))
        .filter(filterCandidate)
    : [];

  const standbyPool = useMemo(() => {
    const byId = new Map<string, CausalDependencyCandidate>();
    for (const s of candidates.standbyCandidates) byId.set(s.componentId, s);
    for (const d of candidates.directDependencies) {
      if (!byId.has(d.componentId)) byId.set(d.componentId, d);
    }
    if (showOtherComponents) {
      for (const o of candidates.otherComponents) {
        if (!byId.has(o.componentId)) byId.set(o.componentId, o);
      }
    }
    return Array.from(byId.values()).filter(
      (c) => !draft?.member_ids.includes(c.componentId) && filterCandidate(c)
    );
  }, [candidates, showOtherComponents, draft?.member_ids, query]);

  const totalCandidates =
    candidates.directDependencies.length +
    candidates.standbyCandidates.length +
    candidates.otherComponents.length;

  return (
    <div className="dep-groups-builder" data-testid="dependency-group-builder">
      {formulaPreview && (
        <div className="dep-formula-box" data-testid="dep-groups-formula-preview">
          <span className="dep-formula-label">{t('inspector.depGroups.formulaLabel')}</span>
          <code className="dep-formula-code">{formulaPreview}</code>
        </div>
      )}

      {unifiedGroups.length === 0 && editingIndex === null && (
        <p className="muted-text dep-groups-empty">{t('inspector.depGroups.empty')}</p>
      )}

      {unifiedGroups.length > 0 && (
        <div className="dep-group-cards">
          {unifiedGroups.map((grp) => {
            const badge = formatOperatorBadge(
              grp.operator,
              grp.member_ids.length,
              grp.minimum_required,
              grp.quorum_size
            );
            return (
              <div
                key={`${grp.origin}:${grp.group_id}`}
                className={`dep-group-card${grp.diagnostics.some((d) => d.severity === 'error') ? ' has-error' : grp.diagnostics.length > 0 ? ' has-warn' : ''}`}
                data-testid={`dep-group-card-${grp.origin}-${grp.group_id}`}
                onMouseEnter={() =>
                  onHoverGroup?.({
                    consumerId: component.id,
                    groupId: grp.group_id,
                    memberIds: grp.member_ids,
                    standbyIds: grp.standby_ids,
                    edgeIds: grp.edge_ids,
                  })
                }
                onMouseLeave={() => onHoverGroup?.(null)}
              >
                <div className="dep-group-card-head">
                  <div className="dep-group-title-row">
                    <span className={`dep-op-badge op-${grp.operator.toLowerCase()}`}>{badge}</span>
                    <strong className="dep-group-id">{grp.group_id}</strong>
                    <span className={`dep-origin-pill origin-${grp.origin}`}>
                      {grp.origin === 'component'
                        ? t('inspector.depGroups.originComponent')
                        : t('inspector.depGroups.originEdge')}
                    </span>
                    {!grp.required && (
                      <span className="dep-meta-pill">{t('inspector.depGroups.softTag')}</span>
                    )}
                    {grp.weight !== undefined && (
                      <span className="dep-meta-pill">w={grp.weight.toFixed(2)}</span>
                    )}
                  </div>
                  <div className="dep-group-actions">
                    {grp.origin === 'edge' && onConvertEdgeGroup && (
                      <button
                        type="button"
                        className="icon-btn"
                        disabled={disabled}
                        title={t('inspector.depGroups.convertTitle')}
                        aria-label={t('inspector.depGroups.convertBtn')}
                        data-testid={`dep-group-convert-${grp.group_id}`}
                        onClick={() => handlePromoteEdgeGroup(grp)}
                      >
                        <GitMerge size={12} />
                      </button>
                    )}
                    {grp.origin === 'component' && grp.rawIndex !== undefined && (
                      <>
                        <button
                          type="button"
                          className="icon-btn"
                          disabled={disabled}
                          title={t('inspector.depGroups.editBtn')}
                          aria-label={t('inspector.depGroups.editBtn')}
                          data-testid={`dep-group-edit-${grp.group_id}`}
                          onClick={() => openEditForm(grp.rawIndex!)}
                        >
                          <Edit3 size={12} />
                        </button>
                        <button
                          type="button"
                          className="icon-btn icon-btn-danger"
                          disabled={disabled}
                          title={t('inspector.depGroups.deleteBtn')}
                          aria-label={t('inspector.depGroups.deleteBtn')}
                          data-testid={`dep-group-delete-${grp.group_id}`}
                          onClick={() => handleDeleteGroup(grp.rawIndex!)}
                        >
                          <Trash2 size={12} />
                        </button>
                      </>
                    )}
                  </div>
                </div>

                <div className="dep-member-chips">
                  {grp.member_ids.map((mid) => {
                    const node = componentsById.get(mid);
                    return (
                      <button
                        key={mid}
                        type="button"
                        className={`dep-member-chip${node ? '' : ' is-missing'}`}
                        disabled={!node || !onSelectComponent}
                        onClick={() => node && onSelectComponent?.(node.id)}
                      >
                        <span>{node?.name ?? mid}</span>
                        {node && onSelectComponent && <ArrowUpRight size={10} />}
                      </button>
                    );
                  })}
                  {grp.standby_ids.map((sid) => {
                    const node = componentsById.get(sid);
                    return (
                      <button
                        key={`stb:${sid}`}
                        type="button"
                        className={`dep-member-chip is-standby${node ? '' : ' is-missing'}`}
                        disabled={!node || !onSelectComponent}
                        onClick={() => node && onSelectComponent?.(node.id)}
                      >
                        <span className="dep-stb-prefix">{t('inspector.depGroups.standbyBadge')}:</span>
                        <span>{node?.name ?? sid}</span>
                      </button>
                    );
                  })}
                </div>

                {grp.diagnostics.length > 0 && (
                  <div className="dep-diag-list">
                    {grp.diagnostics.map((d, dIdx) => (
                      <div
                        key={`${d.code}-${dIdx}`}
                        className={`dep-diag-row severity-${d.severity}`}
                        data-testid={`dep-group-diag-${d.code}`}
                      >
                        {d.severity === 'error' ? <ShieldAlert size={11} /> : <AlertTriangle size={11} />}
                        <span>
                          {t(DIAG_KEYS[d.code])}
                          {d.detail && d.code !== 'edge_shadows_component' && d.code !== 'missing_standby'
                            ? `: ${d.detail}`
                            : ''}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {editingIndex === null ? (
        <button
          type="button"
          className="btn-outline-full dep-add-btn"
          disabled={disabled || storedGroups.length >= MAX_DEPENDENCY_GROUPS_PER_COMPONENT}
          data-testid="dep-group-add-btn"
          onClick={openNewForm}
        >
          <Plus size={13} />
          {t('inspector.depGroups.addBtn')}
        </button>
      ) : (
        draft && (
          <div className="dep-group-form" data-testid="dep-group-form">
            <label className="prop-field">
              <div className="prop-field-label">
                <span>{t('inspector.depGroups.groupIdLabel')} *</span>
              </div>
              <input
                type="text"
                maxLength={80}
                value={draft.group_id}
                placeholder={t('inspector.depGroups.groupIdPlaceholder')}
                data-testid="dep-group-id-input"
                onChange={(e) => setDraft({ ...draft, group_id: e.target.value })}
              />
            </label>

            <label className="prop-field">
              <div className="prop-field-label">
                <span>{t('inspector.depGroups.operatorLabel')} *</span>
              </div>
              <select
                value={draft.operator}
                data-testid="dep-group-operator-select"
                onChange={(e) => {
                  const nextOp = e.target.value as DependencyGroupOperator;
                  const memberCount = Math.max(1, draft.member_ids.length);
                  setDraft({
                    ...draft,
                    operator: nextOp,
                    minimum_required:
                      nextOp === 'K_OF_N'
                        ? Math.max(1, Math.min(draft.minimum_required ?? 2, memberCount))
                        : undefined,
                    quorum_size: nextOp === 'QUORUM' ? draft.quorum_size : undefined,
                    standby_ids: nextOp === 'ACTIVE_STANDBY' ? draft.standby_ids ?? [] : [],
                  });
                }}
              >
                {DEPENDENCY_GROUP_OPERATORS.map((op) => (
                  <option key={op} value={op}>
                    {op}
                  </option>
                ))}
              </select>
              <small className="field-hint">{t(OP_DESC_KEYS[draft.operator])}</small>
            </label>

            <div className="dep-picker-block">
              <div className="prop-field-label">
                <span>
                  {t('inspector.depGroups.membersLabel')} * ({draft.member_ids.length})
                </span>
              </div>
              {totalCandidates > 4 && (
                <input
                  type="text"
                  className="dep-search-input"
                  value={memberSearch}
                  placeholder={t('inspector.depGroups.searchPlaceholder')}
                  onChange={(e) => setMemberSearch(e.target.value)}
                />
              )}

              {candidates.directDependencies.length === 0 ? (
                <small className="field-hint">{t('inspector.depGroups.noDirectDeps')}</small>
              ) : (
                <>
                  <small className="dep-subhead">{t('inspector.depGroups.directDepsLabel')}</small>
                  <div className="dep-checklist">
                    {visibleDirect.map((c) => {
                      const checked = draft.member_ids.includes(c.componentId);
                      return (
                        <label key={c.componentId} className="dep-check-row">
                          <input
                            type="checkbox"
                            checked={checked}
                            data-testid={`dep-member-check-${c.componentId}`}
                            onChange={() => toggleMember(c.componentId)}
                          />
                          <span className="dep-check-name">{c.name}</span>
                          <span className="dep-check-meta">
                            {c.relTypes.slice(0, 2).join(', ')}
                            {c.failureDomains.length > 0 ? ` · ${c.failureDomains[0]}` : ''}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </>
              )}

              {candidates.otherComponents.length + candidates.standbyCandidates.length > 0 && (
                <label className="check-box-row dep-other-toggle">
                  <input
                    type="checkbox"
                    checked={showOtherComponents}
                    data-testid="dep-show-other-toggle"
                    onChange={(e) => setShowOtherComponents(e.target.checked)}
                  />
                  <span>{t('inspector.depGroups.otherCompsToggle')}</span>
                </label>
              )}

              {visibleOther.length > 0 && (
                <div className="dep-checklist">
                  {visibleOther.map((c) => {
                    const checked = draft.member_ids.includes(c.componentId);
                    return (
                      <label key={c.componentId} className="dep-check-row">
                        <input
                          type="checkbox"
                          checked={checked}
                          data-testid={`dep-member-check-${c.componentId}`}
                          onChange={() => toggleMember(c.componentId)}
                        />
                        <span className="dep-check-name">{c.name}</span>
                        <span className="dep-check-meta">{c.typeKey}</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>

            {draft.operator === 'K_OF_N' && (
              <label className="prop-field">
                <div className="prop-field-label">
                  <span>{t('inspector.depGroups.minRequiredLabel')} *</span>
                  <span className="unit-tag">1..{Math.max(1, draft.member_ids.length)}</span>
                </div>
                <input
                  type="number"
                  min={1}
                  max={Math.max(1, draft.member_ids.length)}
                  step={1}
                  value={draft.minimum_required ?? ''}
                  data-testid="dep-group-min-req-input"
                  onChange={(e) => {
                    const n = Number(e.target.value);
                    setDraft({
                      ...draft,
                      minimum_required: e.target.value === '' || Number.isNaN(n) ? undefined : Math.trunc(n),
                    });
                  }}
                />
              </label>
            )}

            {draft.operator === 'QUORUM' && (
              <label className="prop-field">
                <div className="prop-field-label">
                  <span>{t('inspector.depGroups.quorumSizeLabel')}</span>
                  <span className="unit-tag">
                    {t('inspector.depGroups.quorumAutoHint')}: {Math.floor(Math.max(1, draft.member_ids.length) / 2) + 1}
                  </span>
                </div>
                <input
                  type="number"
                  min={1}
                  max={Math.max(1, draft.member_ids.length)}
                  step={1}
                  value={draft.quorum_size ?? ''}
                  placeholder={String(Math.floor(Math.max(1, draft.member_ids.length) / 2) + 1)}
                  data-testid="dep-group-quorum-input"
                  onChange={(e) => {
                    const n = Number(e.target.value);
                    setDraft({
                      ...draft,
                      quorum_size: e.target.value === '' || Number.isNaN(n) ? undefined : Math.trunc(n),
                    });
                  }}
                />
              </label>
            )}

            {draft.operator === 'ACTIVE_STANDBY' && (
              <div className="dep-picker-block">
                <div className="prop-field-label">
                  <span>
                    {t('inspector.depGroups.standbyLabel')} ({(draft.standby_ids ?? []).length})
                  </span>
                </div>
                <small className="field-hint">{t('inspector.depGroups.standbyHint')}</small>
                <div className="dep-checklist">
                  {standbyPool.map((c) => {
                    const checked = (draft.standby_ids ?? []).includes(c.componentId);
                    return (
                      <label key={c.componentId} className="dep-check-row">
                        <input
                          type="checkbox"
                          checked={checked}
                          data-testid={`dep-standby-check-${c.componentId}`}
                          onChange={() => toggleStandby(c.componentId)}
                        />
                        <span className="dep-check-name">{c.name}</span>
                        <span className="dep-check-meta">
                          {c.isStandbyCandidate ? c.relTypes.join(', ') : c.typeKey}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="dep-options-block">
              <label className="check-box-row">
                <input
                  type="checkbox"
                  checked={draft.required !== false}
                  data-testid="dep-group-required-check"
                  onChange={(e) => setDraft({ ...draft, required: e.target.checked })}
                />
                <span>{t('inspector.depGroups.requiredLabel')}</span>
              </label>

              <label className="check-box-row">
                <input
                  type="checkbox"
                  checked={draft.allow_degraded_member !== false}
                  data-testid="dep-group-allow-degraded-check"
                  onChange={(e) => setDraft({ ...draft, allow_degraded_member: e.target.checked })}
                />
                <span>{t('inspector.depGroups.allowDegradedLabel')}</span>
              </label>

              <label className="check-box-row">
                <input
                  type="checkbox"
                  checked={useCustomWeight}
                  data-testid="dep-group-custom-weight-toggle"
                  onChange={(e) => {
                    const checked = e.target.checked;
                    setUseCustomWeight(checked);
                    setDraft({
                      ...draft,
                      weight: checked ? (draft.weight ?? 0.8) : undefined,
                    });
                  }}
                />
                <span>{t('inspector.depGroups.customWeightLabel')}</span>
              </label>

              {useCustomWeight && (
                <div className="dep-weight-row">
                  <input
                    type="range"
                    min={0}
                    max={1}
                    step={0.05}
                    value={draft.weight ?? 0.8}
                    onChange={(e) => setDraft({ ...draft, weight: Number(e.target.value) })}
                  />
                  <input
                    type="number"
                    min={0}
                    max={1}
                    step={0.05}
                    value={draft.weight ?? 0.8}
                    data-testid="dep-group-weight-input"
                    onChange={(e) => {
                      const n = Number(e.target.value);
                      if (!Number.isNaN(n)) setDraft({ ...draft, weight: n });
                    }}
                  />
                </div>
              )}
              {useCustomWeight && (
                <small className="field-hint">{t('inspector.depGroups.weightHint')}</small>
              )}
            </div>

            {draftSharedFailureDomains.length > 0 && (
              <div className="dep-diag-row severity-warn" data-testid="dep-draft-spof-warning">
                <AlertTriangle size={12} />
                <span>
                  {t('inspector.depGroups.diag.shared_failure_domain')}: {draftSharedFailureDomains.join(', ')}
                </span>
              </div>
            )}

            {!draftValidation.valid && (
              <div className="dep-diag-list" data-testid="dep-draft-errors">
                {draftValidation.errors.map((errCode) => (
                  <div key={errCode} className="dep-diag-row severity-error">
                    <ShieldAlert size={11} />
                    <span>{ERR_KEYS[errCode] ? t(ERR_KEYS[errCode]) : errCode}</span>
                  </div>
                ))}
              </div>
            )}

            <div className="dep-form-actions">
              <button
                type="button"
                className="btn-primary-xs"
                disabled={disabled || !draftValidation.valid}
                data-testid="dep-group-save-btn"
                onClick={handleSaveDraft}
              >
                {t('inspector.depGroups.saveBtn')}
              </button>
              <button
                type="button"
                className="btn-xs"
                data-testid="dep-group-cancel-btn"
                onClick={closeForm}
              >
                {t('inspector.depGroups.cancelBtn')}
              </button>
            </div>
          </div>
        )
      )}
    </div>
  );
}
