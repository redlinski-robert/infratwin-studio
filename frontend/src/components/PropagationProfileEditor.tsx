import { useEffect, useId, useMemo, useState } from 'react';
import { AlertTriangle, Plus, RotateCcw, ShieldAlert, X } from 'lucide-react';
import type {
  ComponentNode,
  ComponentPropValue,
  InfraModel,
  JsonSchema,
} from '../types/infratwin';
import { useI18n } from '../i18n';
import {
  DEFAULT_COMPONENT_DEGRADATION_THRESHOLD,
  DEFAULT_COMPONENT_FAILURE_THRESHOLD,
  MAX_FAILURE_DOMAINS_PER_COMPONENT,
  MAX_FAILURE_DOMAIN_LENGTH,
  collectModelFailureDomainSuggestions,
  extractComponentFailureDomains,
  isSafeConfigIdentifier,
  resolveComponentFailureDomains,
  validateThresholdPair,
} from '../utils/dependencyGroups';

interface PropagationProfileEditorProps {
  component: ComponentNode;
  model: InfraModel;
  schema?: JsonSchema;
  disabled?: boolean;
  onPatchProperties: (nextProps: Record<string, ComponentPropValue>) => void;
}

export function PropagationProfileEditor({
  component,
  model,
  schema,
  disabled = false,
  onPatchProperties,
}: PropagationProfileEditorProps) {
  const { t } = useI18n();
  const datalistId = useId();
  const props = component.properties;

  const storedDeg = typeof props.degradation_threshold === 'number' ? props.degradation_threshold : undefined;
  const storedFail = typeof props.failure_threshold === 'number' ? props.failure_threshold : undefined;

  const [degInput, setDegInput] = useState<string>(storedDeg === undefined ? '' : String(storedDeg));
  const [failInput, setFailInput] = useState<string>(storedFail === undefined ? '' : String(storedFail));
  const [thresholdError, setThresholdError] = useState<'order' | 'range' | null>(null);
  const [extraDomainDraft, setExtraDomainDraft] = useState('');
  const [domainError, setDomainError] = useState(false);

  useEffect(() => {
    setDegInput(storedDeg === undefined ? '' : String(storedDeg));
    setFailInput(storedFail === undefined ? '' : String(storedFail));
    setThresholdError(null);
  }, [component.id, storedDeg, storedFail]);

  const componentsById = useMemo(
    () => new Map(model.components.map((c) => [c.id, c])),
    [model.components]
  );

  const modelDomainSuggestions = useMemo(
    () => collectModelFailureDomainSuggestions(model.components),
    [model.components]
  );

  const resolvedDomains = useMemo(
    () => resolveComponentFailureDomains(component.id, componentsById, model.relationships),
    [component.id, componentsById, model.relationships]
  );

  const extraDomains = useMemo(() => extractComponentFailureDomains(props), [props]);
  const primaryDomain = typeof props.failure_domain === 'string' ? props.failure_domain : '';

  const effectiveDeg = storedDeg ?? DEFAULT_COMPONENT_DEGRADATION_THRESHOLD;
  const effectiveFail = storedFail ?? DEFAULT_COMPONENT_FAILURE_THRESHOLD;
  const hasThresholdOverride = storedDeg !== undefined || storedFail !== undefined;

  const commitThresholds = (rawDeg: string, rawFail: string) => {
    const parsedDeg = rawDeg.trim() === '' ? undefined : Number(rawDeg);
    const parsedFail = rawFail.trim() === '' ? undefined : Number(rawFail);

    // Also validate against effective partner default if only one side is explicitly set
    const checkDeg = parsedDeg ?? (parsedFail !== undefined ? Math.min(DEFAULT_COMPONENT_DEGRADATION_THRESHOLD, parsedFail) : undefined);
    const checkFail = parsedFail ?? (parsedDeg !== undefined ? Math.max(DEFAULT_COMPONENT_FAILURE_THRESHOLD, parsedDeg) : undefined);

    const directCheck = validateThresholdPair(parsedDeg, parsedFail);
    if (!directCheck.valid) {
      setThresholdError(directCheck.errorCode === 'deg_exceeds_fail' ? 'order' : 'range');
      return;
    }
    const effectiveCheck = validateThresholdPair(
      parsedDeg ?? checkDeg,
      parsedFail ?? checkFail
    );
    if (!effectiveCheck.valid) {
      setThresholdError(effectiveCheck.errorCode === 'deg_exceeds_fail' ? 'order' : 'range');
      return;
    }

    setThresholdError(null);
    const next: Record<string, ComponentPropValue> = { ...props };
    if (parsedDeg === undefined) delete next.degradation_threshold;
    else next.degradation_threshold = Math.round(parsedDeg * 1000) / 1000;
    if (parsedFail === undefined) delete next.failure_threshold;
    else next.failure_threshold = Math.round(parsedFail * 1000) / 1000;
    onPatchProperties(next);
  };

  const handleResetThresholds = () => {
    setThresholdError(null);
    setDegInput('');
    setFailInput('');
    const next: Record<string, ComponentPropValue> = { ...props };
    delete next.degradation_threshold;
    delete next.failure_threshold;
    onPatchProperties(next);
  };

  const handlePrimaryDomainChange = (value: string) => {
    const next: Record<string, ComponentPropValue> = { ...props };
    const trimmed = value.trim();
    if (!trimmed) {
      delete next.failure_domain;
      setDomainError(false);
    } else if (!isSafeConfigIdentifier(value, MAX_FAILURE_DOMAIN_LENGTH)) {
      setDomainError(true);
      return;
    } else {
      setDomainError(false);
      next.failure_domain = trimmed;
    }
    onPatchProperties(next);
  };

  const handleAddExtraDomain = () => {
    const trimmed = extraDomainDraft.trim();
    if (!trimmed) return;
    if (
      extraDomains.length >= MAX_FAILURE_DOMAINS_PER_COMPONENT ||
      !isSafeConfigIdentifier(trimmed, MAX_FAILURE_DOMAIN_LENGTH)
    ) {
      setDomainError(true);
      return;
    }
    setDomainError(false);
    if (extraDomains.includes(trimmed)) {
      setExtraDomainDraft('');
      return;
    }
    onPatchProperties({ ...props, failure_domains: [...extraDomains, trimmed] });
    setExtraDomainDraft('');
  };

  const handleRemoveExtraDomain = (target: string) => {
    const nextList = extraDomains.filter((d) => d !== target);
    const next: Record<string, ComponentPropValue> = { ...props };
    if (nextList.length > 0) next.failure_domains = nextList;
    else delete next.failure_domains;
    onPatchProperties(next);
  };

  const supportsQuorum =
    Boolean(schema?.properties?.quorum_size) || props.quorum_size !== undefined;
  const supportsMinHealthy =
    Boolean(schema?.properties?.min_healthy_targets) || props.min_healthy_targets !== undefined;

  const outgoingCount = useMemo(
    () =>
      model.relationships.filter(
        (e) =>
          e.source === component.id &&
          (e.type_key === 'ROUTES_TO' || e.type_key === 'REPLICATES_TO' || e.type_key === 'FAILOVER_TO')
      ).length,
    [component.id, model.relationships]
  );

  const degPct = Math.max(0, Math.min(100, Math.round(effectiveDeg * 100)));
  const failPct = Math.max(degPct, Math.min(100, Math.round(effectiveFail * 100)));

  return (
    <div className="prop-propagation-editor" data-testid="propagation-profile-editor">
      {/* Thresholds block */}
      <div className="prop-subcard">
        <div className="prop-subcard-head">
          <strong>{t('inspector.propagation.thresholdsTitle')}</strong>
          <div className="prop-subcard-meta">
            <span className={`dep-origin-pill ${hasThresholdOverride ? 'origin-component' : 'origin-edge'}`}>
              {hasThresholdOverride
                ? t('inspector.propagation.sourceExplicit')
                : t('inspector.propagation.sourceDefault')}
            </span>
            {hasThresholdOverride && (
              <button
                type="button"
                className="icon-btn"
                disabled={disabled}
                title={t('inspector.propagation.resetThresholds')}
                aria-label={t('inspector.propagation.resetThresholds')}
                data-testid="prop-thresholds-reset"
                onClick={handleResetThresholds}
              >
                <RotateCcw size={11} />
              </button>
            )}
          </div>
        </div>

        {/* 3-zone visual bar */}
        <div className="threshold-zone-bar" aria-hidden="true">
          <div className="threshold-zone is-healthy" style={{ width: `${degPct}%` }} />
          <div className="threshold-zone is-degraded" style={{ width: `${failPct - degPct}%` }} />
          <div className="threshold-zone is-failed" style={{ width: `${100 - failPct}%` }} />
        </div>
        <div className="threshold-zone-legend">
          <span>
            {t('inspector.propagation.zoneHealthy')} &lt; {effectiveDeg.toFixed(2)}
          </span>
          <span>
            {t('inspector.propagation.zoneDegraded')} {effectiveDeg.toFixed(2)}–{effectiveFail.toFixed(2)}
          </span>
          <span>
            {t('inspector.propagation.zoneFailed')} ≥ {effectiveFail.toFixed(2)}
          </span>
        </div>

        <div className="threshold-pair-grid">
          <label className="prop-field" data-field-key="degradation_threshold">
            <div className="prop-field-label">
              <span>{t('inspector.propagation.degThreshold')}</span>
              <span className="unit-tag">0..1</span>
            </div>
            <input
              type="number"
              min={0}
              max={1}
              step={0.05}
              value={degInput}
              placeholder={String(DEFAULT_COMPONENT_DEGRADATION_THRESHOLD)}
              data-testid="prop-degradation-threshold"
              onChange={(e) => {
                const v = e.target.value;
                setDegInput(v);
                commitThresholds(v, failInput);
              }}
            />
          </label>

          <label className="prop-field" data-field-key="failure_threshold">
            <div className="prop-field-label">
              <span>{t('inspector.propagation.failThreshold')}</span>
              <span className="unit-tag">0..1</span>
            </div>
            <input
              type="number"
              min={0}
              max={1}
              step={0.05}
              value={failInput}
              placeholder={String(DEFAULT_COMPONENT_FAILURE_THRESHOLD)}
              data-testid="prop-failure-threshold"
              onChange={(e) => {
                const v = e.target.value;
                setFailInput(v);
                commitThresholds(degInput, v);
              }}
            />
          </label>
        </div>

        {thresholdError && (
          <div className="dep-diag-row severity-error" data-testid="prop-threshold-error">
            <ShieldAlert size={11} />
            <span>
              {thresholdError === 'order'
                ? t('inspector.propagation.thresholdErrOrder')
                : t('inspector.propagation.thresholdErrRange')}
            </span>
          </div>
        )}
      </div>

      {/* Failure domains block */}
      <div className="prop-subcard">
        <div className="prop-subcard-head">
          <strong>{t('inspector.propagation.failureDomainsTitle')}</strong>
        </div>

        <label className="prop-field" data-field-key="failure_domain">
          <div className="prop-field-label">
            <span>{t('inspector.propagation.primaryDomain')}</span>
          </div>
          <input
            type="text"
            list={datalistId}
            maxLength={MAX_FAILURE_DOMAIN_LENGTH}
            value={primaryDomain}
            placeholder={t('inspector.propagation.primaryDomainPlaceholder')}
            data-testid="prop-failure-domain"
            onChange={(e) => handlePrimaryDomainChange(e.target.value)}
          />
          <datalist id={datalistId}>
            {modelDomainSuggestions.map((fd) => (
              <option key={fd} value={fd} />
            ))}
          </datalist>
        </label>

        <div className="prop-field">
          <div className="prop-field-label">
            <span>{t('inspector.propagation.extraDomains')}</span>
            <span className="unit-tag">
              {extraDomains.length}/{MAX_FAILURE_DOMAINS_PER_COMPONENT}
            </span>
          </div>

          {extraDomains.length > 0 && (
            <div className="fd-chip-list" data-testid="prop-failure-domains-list">
              {extraDomains.map((fd) => (
                <span key={fd} className="fd-chip">
                  <span>{fd}</span>
                  <button
                    type="button"
                    className="fd-chip-remove"
                    disabled={disabled}
                    aria-label={`${t('inspector.depGroups.deleteBtn')} ${fd}`}
                    onClick={() => handleRemoveExtraDomain(fd)}
                  >
                    <X size={10} />
                  </button>
                </span>
              ))}
            </div>
          )}

          <div className="fd-add-row">
            <input
              type="text"
              list={datalistId}
              maxLength={MAX_FAILURE_DOMAIN_LENGTH}
              value={extraDomainDraft}
              placeholder={t('inspector.propagation.extraDomainPlaceholder')}
              data-testid="prop-failure-domains-input"
              onChange={(e) => {
                setExtraDomainDraft(e.target.value);
                setDomainError(false);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  handleAddExtraDomain();
                }
              }}
            />
            <button
              type="button"
              className="btn-xs"
              disabled={disabled || !extraDomainDraft.trim()}
              data-testid="prop-failure-domains-add-btn"
              onClick={handleAddExtraDomain}
            >
              <Plus size={11} /> {t('inspector.propagation.addDomainBtn')}
            </button>
          </div>
        </div>

        {domainError && (
          <div className="dep-diag-row severity-error">
            <AlertTriangle size={11} />
            <span>{t('inspector.propagation.domainLimitErr')}</span>
          </div>
        )}

        {resolvedDomains.inheritedHosts.length > 0 && (
          <div className="fd-inherited-note">
            <small className="field-hint">
              {t('inspector.propagation.inheritedDomains')}:{' '}
              {resolvedDomains.inheritedHosts
                .map((tok) => {
                  const hid = tok.replace(/^host:/, '');
                  return componentsById.get(hid)?.name ?? hid;
                })
                .join(' → ')}
            </small>
          </div>
        )}
      </div>

      {/* Quorum / HA targets (when schema supports them) */}
      {(supportsQuorum || supportsMinHealthy) && (
        <div className="prop-subcard">
          <div className="prop-subcard-head">
            <strong>{t('inspector.propagation.haQuorumTitle')}</strong>
            {outgoingCount > 0 && (
              <span className="unit-tag">
                {t('inspector.propagation.targetsHint')}: {outgoingCount}
              </span>
            )}
          </div>
          <div className="threshold-pair-grid">
            {supportsQuorum && (
              <label className="prop-field" data-field-key="quorum_size">
                <div className="prop-field-label">
                  <span>{t('inspector.propagation.quorumSize')}</span>
                </div>
                <input
                  type="number"
                  min={1}
                  step={1}
                  value={typeof props.quorum_size === 'number' ? String(props.quorum_size) : ''}
                  placeholder="—"
                  data-testid="prop-quorum-size"
                  onChange={(e) => {
                    const next: Record<string, ComponentPropValue> = { ...props };
                    if (e.target.value === '') {
                      delete next.quorum_size;
                    } else {
                      const n = Math.trunc(Number(e.target.value));
                      if (!Number.isNaN(n) && n >= 1) next.quorum_size = n;
                    }
                    onPatchProperties(next);
                  }}
                />
              </label>
            )}
            {supportsMinHealthy && (
              <label className="prop-field" data-field-key="min_healthy_targets">
                <div className="prop-field-label">
                  <span>{t('inspector.propagation.minHealthyTargets')}</span>
                </div>
                <input
                  type="number"
                  min={1}
                  step={1}
                  value={
                    typeof props.min_healthy_targets === 'number'
                      ? String(props.min_healthy_targets)
                      : ''
                  }
                  placeholder="—"
                  data-testid="prop-min-healthy-targets"
                  onChange={(e) => {
                    const next: Record<string, ComponentPropValue> = { ...props };
                    if (e.target.value === '') {
                      delete next.min_healthy_targets;
                    } else {
                      const n = Math.trunc(Number(e.target.value));
                      if (!Number.isNaN(n) && n >= 1) next.min_healthy_targets = n;
                    }
                    onPatchProperties(next);
                  }}
                />
              </label>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
