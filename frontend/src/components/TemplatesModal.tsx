import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  BookOpen,
  CheckCircle2,
  ExternalLink,
  Play,
  ShieldAlert,
  Sparkles,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import type {
  CaseStudyDetail,
  CaseValidationReport,
  EmpiricalCheckStatus,
  TemplateSummary,
} from '../types/infratwin';
import { sanitizeHttpUrl } from '../utils/safeUrl';

const CASE_STUDY_CATEGORY = 'Historical Case Studies';

type CategoryTab = 'all' | 'reference' | 'case_studies';

interface TemplatesModalProps {
  open: boolean;
  templates: TemplateSummary[];
  busy: boolean;
  initialTab?: CategoryTab;
  initialCaseId?: string | null;
  onClose: () => void;
  onSelectTemplate: (key: string) => void;
  onLoadAndOpenFailureSim?: (key: string) => void;
}

interface GroupedCaseStudyCard {
  caseId: string;
  primary: TemplateSummary;
  variants: TemplateSummary[];
}

function statusBadgeClass(status: EmpiricalCheckStatus): string {
  switch (status) {
    case 'MATCH':
      return 'empirical-status empirical-status--match';
    case 'PARTIAL_MATCH':
      return 'empirical-status empirical-status--partial';
    case 'MISMATCH':
      return 'empirical-status empirical-status--mismatch';
    case 'INSUFFICIENT_DATA':
      return 'empirical-status empirical-status--insufficient';
    case 'UNSUPPORTED':
      return 'empirical-status empirical-status--unsupported';
    case 'NOT_EVALUATED':
      return 'empirical-status empirical-status--not-evaluated';
  }
}

export function TemplatesModal({
  open,
  templates,
  busy,
  initialTab = 'all',
  initialCaseId = null,
  onClose,
  onSelectTemplate,
  onLoadAndOpenFailureSim,
}: TemplatesModalProps) {
  const { t } = useI18n();
  const [activeTab, setActiveTab] = useState<CategoryTab>(initialTab);
  const [infraFilter, setInfraFilter] = useState<string>('all');
  const [failureFilter, setFailureFilter] = useState<string>('all');
  const [selectedVariantByCase, setSelectedVariantByCase] = useState<Record<string, string>>({});

  // Inline detail & empirical validation view state
  const [inspectedCaseId, setInspectedCaseId] = useState<string | null>(null);
  const [caseDetail, setCaseDetail] = useState<CaseStudyDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [validationReport, setValidationReport] = useState<CaseValidationReport | null>(null);
  const [validating, setValidating] = useState(false);
  const [validateError, setValidateError] = useState<string | null>(null);
  const detailReqIdRef = useRef(0);
  const validateReqIdRef = useRef(0);

  useEffect(() => {
    if (!open) {
      detailReqIdRef.current += 1;
      validateReqIdRef.current += 1;
      setInspectedCaseId(null);
      setCaseDetail(null);
      setValidationReport(null);
      setDetailLoading(false);
      setValidating(false);
      setDetailError(null);
      setValidateError(null);
      return;
    }
    setActiveTab(initialTab);
    if (initialCaseId) {
      const reqId = ++detailReqIdRef.current;
      validateReqIdRef.current += 1;
      setInspectedCaseId(initialCaseId);
      setDetailLoading(true);
      setValidating(false);
      setDetailError(null);
      setValidationReport(null);
      setValidateError(null);
      void api
        .getCaseStudy(initialCaseId)
        .then((data) => {
          if (detailReqIdRef.current !== reqId) return;
          setCaseDetail(data);
        })
        .catch((err) => {
          if (detailReqIdRef.current !== reqId) return;
          setCaseDetail(null);
          setDetailError(err instanceof Error ? err.message : t('caseStudies.loadError'));
        })
        .finally(() => {
          if (detailReqIdRef.current === reqId) {
            setDetailLoading(false);
          }
        });
    }
  }, [open, initialTab, initialCaseId, t]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (inspectedCaseId) {
          detailReqIdRef.current += 1;
          validateReqIdRef.current += 1;
          setInspectedCaseId(null);
          setCaseDetail(null);
          setValidationReport(null);
          setDetailLoading(false);
          setValidating(false);
        } else {
          onClose();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, inspectedCaseId, onClose]);

  const referenceTemplates = useMemo(
    () => templates.filter((tpl) => tpl.category !== CASE_STUDY_CATEGORY && !tpl.case_study_meta),
    [templates]
  );

  const groupedCaseStudies = useMemo<GroupedCaseStudyCard[]>(() => {
    const map = new Map<string, TemplateSummary[]>();
    for (const tpl of templates) {
      if (tpl.category !== CASE_STUDY_CATEGORY && !tpl.case_study_meta) continue;
      const cid = tpl.case_study_meta?.case_id ?? tpl.key;
      const bucket = map.get(cid);
      if (bucket) {
        bucket.push(tpl);
      } else {
        map.set(cid, [tpl]);
      }
    }
    return Array.from(map.entries()).map(([caseId, variants]) => ({
      caseId,
      primary: variants[0],
      variants,
    }));
  }, [templates]);

  const infraCategories = useMemo(() => {
    const set = new Set<string>();
    for (const grp of groupedCaseStudies) {
      const cat = grp.primary.case_study_meta?.infrastructure_category;
      if (cat) set.add(cat);
    }
    return Array.from(set).sort();
  }, [groupedCaseStudies]);

  const failureClasses = useMemo(() => {
    const set = new Set<string>();
    for (const grp of groupedCaseStudies) {
      for (const fc of grp.primary.case_study_meta?.failure_classification ?? []) {
        set.add(fc);
      }
    }
    return Array.from(set).sort();
  }, [groupedCaseStudies]);

  const filteredCaseStudies = useMemo(() => {
    return groupedCaseStudies.filter((grp) => {
      const meta = grp.primary.case_study_meta;
      if (infraFilter !== 'all' && meta?.infrastructure_category !== infraFilter) {
        return false;
      }
      if (
        failureFilter !== 'all' &&
        !(meta?.failure_classification ?? []).includes(failureFilter)
      ) {
        return false;
      }
      return true;
    });
  }, [groupedCaseStudies, infraFilter, failureFilter]);

  const handleOpenCaseDetail = async (caseId: string) => {
    const reqId = ++detailReqIdRef.current;
    validateReqIdRef.current += 1;
    setInspectedCaseId(caseId);
    setDetailLoading(true);
    setValidating(false);
    setDetailError(null);
    setValidationReport(null);
    setValidateError(null);
    try {
      const data = await api.getCaseStudy(caseId);
      if (detailReqIdRef.current !== reqId) return;
      setCaseDetail(data);
    } catch (err) {
      if (detailReqIdRef.current !== reqId) return;
      setCaseDetail(null);
      setDetailError(err instanceof Error ? err.message : t('caseStudies.loadError'));
    } finally {
      if (detailReqIdRef.current === reqId) {
        setDetailLoading(false);
      }
    }
  };

  const handleRunValidation = async (caseId: string) => {
    const reqId = ++validateReqIdRef.current;
    setValidating(true);
    setValidateError(null);
    try {
      const report = await api.validateCaseStudy(caseId, {
        include_sensitivity: true,
        verify_determinism: false,
      });
      if (validateReqIdRef.current !== reqId) return;
      setValidationReport(report);
    } catch (err) {
      if (validateReqIdRef.current !== reqId) return;
      setValidateError(err instanceof Error ? err.message : t('caseStudies.validateError'));
    } finally {
      if (validateReqIdRef.current === reqId) {
        setValidating(false);
      }
    }
  };

  if (!open) return null;

  const showReference = activeTab === 'all' || activeTab === 'reference';
  const showCaseStudies = activeTab === 'all' || activeTab === 'case_studies';

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onClick={onClose}
    >
      <div
        className="modal-card modal-lg case-studies-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="templates-modal-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <h3 id="templates-modal-title">
            <Sparkles size={16} /> {t('templates.modalTitle')}
          </h3>
          <button
            type="button"
            className="icon-btn"
            aria-label={t('templates.close')}
            onClick={onClose}
          >
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          {inspectedCaseId ? (
            <div className="case-study-detail-view">
              <div className="case-study-detail-toolbar">
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => {
                    detailReqIdRef.current += 1;
                    validateReqIdRef.current += 1;
                    setInspectedCaseId(null);
                    setCaseDetail(null);
                    setValidationReport(null);
                    setDetailLoading(false);
                    setValidating(false);
                  }}
                >
                  <ArrowLeft size={14} /> {t('caseStudies.backToCatalog')}
                </button>
                {caseDetail && (
                  <button
                    type="button"
                    className="btn-primary"
                    disabled={validating}
                    onClick={() => void handleRunValidation(caseDetail.metadata.id)}
                  >
                    <Play size={14} />{' '}
                    {validating
                      ? t('caseStudies.runningValidation')
                      : t('caseStudies.runValidation')}
                  </button>
                )}
              </div>

              {detailLoading && <p className="muted-text">{t('docks.working')}</p>}
              {detailError && (
                <div className="case-study-alert" role="alert">
                  <AlertTriangle size={14} /> {detailError}
                </div>
              )}

              {caseDetail && (
                <>
                  <div className="case-study-detail-header">
                    <h4>{caseDetail.metadata.title}</h4>
                    <div className="case-study-badges">
                      <span className="template-badge">
                        {caseDetail.metadata.organization} · {caseDetail.metadata.incident_date}
                      </span>
                      <span className="template-badge">
                        {t('caseStudies.completeness')}: {caseDetail.metadata.completeness_status}
                      </span>
                      <span className="template-badge">
                        {t('caseStudies.reconstructionScope')}: {caseDetail.metadata.reconstruction_scope}
                      </span>
                      <span className="template-badge">
                        {t('caseStudies.engineSupport')}: {caseDetail.metadata.engine_support_status}
                      </span>
                    </div>
                    <p className="muted-text">{caseDetail.metadata.summary}</p>
                    <p className="muted-text">{caseDetail.metadata.engine_support_notes}</p>
                  </div>

                  {/* Variants & Independent Copy Import */}
                  <div className="case-study-section">
                    <h5>{t('caseStudies.variantLabel')}</h5>
                    {caseDetail.variants.length > 1 && (
                      <p className="muted-text case-study-note">
                        <ShieldAlert size={13} /> {t('caseStudies.beforeAfterNote')}
                      </p>
                    )}
                    <div className="case-study-variants-row">
                      {caseDetail.variants.map((v) => (
                        <div key={v.variant_id} className="case-study-variant-box">
                          <div>
                            <strong>{v.label}</strong>
                            <div className="muted-text">
                              {v.component_count} {t('templates.componentsLabel')} ·{' '}
                              {v.relationship_count} {t('templates.relationshipsLabel')} ·{' '}
                              <code>{v.comparability_scope}</code>
                            </div>
                          </div>
                          <div className="case-study-card-actions">
                            <button
                              type="button"
                              className="btn-secondary"
                              disabled={busy}
                              onClick={() => {
                                onSelectTemplate(v.template_key);
                                onClose();
                              }}
                            >
                              {t('templates.loadCopy')}
                            </button>
                            {onLoadAndOpenFailureSim && v.failure_sim_preset && (
                              <button
                                type="button"
                                className="btn-primary"
                                disabled={busy}
                                onClick={() => {
                                  onLoadAndOpenFailureSim(v.template_key);
                                  onClose();
                                }}
                              >
                                <Play size={13} /> {t('templates.loadAndSimulate')}
                              </button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Primary Sources */}
                  <div className="case-study-section">
                    <h5>
                      <BookOpen size={14} /> {t('caseStudies.sourcesTitle')}
                    </h5>
                    <ul className="case-study-source-list">
                      {caseDetail.sources.map((src) => {
                        const safeHref = sanitizeHttpUrl(src.url);
                        return (
                          <li key={src.id}>
                            {safeHref ? (
                              <a href={safeHref} target="_blank" rel="noopener noreferrer">
                                {src.title} <ExternalLink size={12} />
                              </a>
                            ) : (
                              <span>{src.title}</span>
                            )}{' '}
                            <span className="muted-text">
                              ({src.publisher}, {src.published_at})
                            </span>
                          </li>
                        );
                      })}
                    </ul>
                  </div>

                  {/* Assumptions & Unknowns */}
                  <div className="case-study-section">
                    <h5>
                      <AlertTriangle size={14} /> {t('caseStudies.assumptionsTitle')}
                    </h5>
                    <p className="muted-text">{caseDetail.assumptions.reconstruction_disclaimer}</p>
                    <ul className="case-study-assumption-list">
                      {caseDetail.assumptions.topology_simplifications.map((s) => (
                        <li key={s.id}>
                          <span className="provenance-pill">{s.provenance.provenance_class}</span>{' '}
                          {s.description}
                        </li>
                      ))}
                      {caseDetail.assumptions.property_provenance
                        .filter(
                          (p) =>
                            p.provenance.provenance_class === 'ASSUMED' ||
                            p.provenance.provenance_class === 'UNKNOWN'
                        )
                        .map((p, idx) => (
                          <li key={`${p.variant_id}-${p.target_id}-${p.property_key}-${idx}`}>
                            <span className="provenance-pill">{p.provenance.provenance_class}</span>{' '}
                            <code>
                              {p.target_id}.{p.property_key}
                            </code>
                            {p.provenance.justification ? ` — ${p.provenance.justification}` : ''}
                          </li>
                        ))}
                    </ul>
                    {caseDetail.assumptions.unknown_dependencies.length > 0 && (
                      <>
                        <h6>{t('caseStudies.unknownDepsTitle')}</h6>
                        <ul className="case-study-assumption-list">
                          {caseDetail.assumptions.unknown_dependencies.map((u) => (
                            <li key={u.id}>
                              <span className="provenance-pill">{u.provenance.provenance_class}</span>{' '}
                              {u.description}
                            </li>
                          ))}
                        </ul>
                      </>
                    )}
                  </div>

                  {/* Validation Error / Report */}
                  {validateError && (
                    <div className="case-study-alert" role="alert">
                      <AlertTriangle size={14} /> {validateError}
                    </div>
                  )}

                  {validationReport && (
                    <div className="case-study-section case-study-results">
                      <h5>
                        <CheckCircle2 size={14} /> {t('caseStudies.validationResultsTitle')}
                      </h5>
                      <p className="muted-text">
                        {t('caseStudies.noAggregateScoreNote')} ·{' '}
                        {t('caseStudies.unmutatedVerified')}:{' '}
                        <strong>{String(validationReport.source_model_unmutated)}</strong>
                      </p>
                      <div className="empirical-status-summary">
                        {(
                          [
                            'MATCH',
                            'PARTIAL_MATCH',
                            'MISMATCH',
                            'INSUFFICIENT_DATA',
                            'UNSUPPORTED',
                            'NOT_EVALUATED',
                          ] as EmpiricalCheckStatus[]
                        ).map((st) => (
                          <span key={st} className={statusBadgeClass(st)}>
                            {st}: {validationReport.status_counts[st] ?? 0}
                          </span>
                        ))}
                      </div>

                      <div className="case-study-table-wrap">
                        <table className="case-study-table">
                          <thead>
                            <tr>
                              <th>{t('caseStudies.colCheck')}</th>
                              <th>{t('caseStudies.colVariant')}</th>
                              <th>{t('caseStudies.colStatus')}</th>
                              <th>{t('caseStudies.colAssumptions')}</th>
                              <th>{t('caseStudies.colSummary')}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {validationReport.checks.map((chk) => (
                              <tr key={chk.check_id}>
                                <td>
                                  <strong>{chk.title}</strong>
                                  <div className="muted-text">
                                    <code>{chk.check_id}</code>
                                  </div>
                                </td>
                                <td>
                                  <code>{chk.variant_id}</code>
                                </td>
                                <td>
                                  <span className={statusBadgeClass(chk.status)}>{chk.status}</span>
                                </td>
                                <td>
                                  {chk.depends_on_assumptions
                                    ? t('caseStudies.assumptionsYes')
                                    : t('caseStudies.assumptionsNo')}
                                </td>
                                <td>{chk.rationale}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>

                      {validationReport.sensitivity && (
                        <div className="case-study-sensitivity-box">
                          <h6>{t('caseStudies.sensitivityTitle')}</h6>
                          <p className="muted-text">{validationReport.sensitivity.methodology_note}</p>
                          <div>
                            <strong>{t('caseStudies.invariantChecks')}:</strong>{' '}
                            {validationReport.sensitivity.empirically_invariant_check_ids.join(', ') || '—'}
                          </div>
                          <div>
                            <strong>{t('caseStudies.sensitiveChecks')}:</strong>{' '}
                            {validationReport.sensitivity.assumption_sensitive_check_ids.join(', ') || '—'}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </>
              )}
            </div>
          ) : (
            <>
              <p className="muted-text">{t('templates.modalIntro')}</p>

              {/* Category Tabs */}
              <div className="case-study-tabs" role="tablist" aria-label={t('templates.modalTitle')}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'all'}
                  className={activeTab === 'all' ? 'case-study-tab active' : 'case-study-tab'}
                  onClick={() => setActiveTab('all')}
                >
                  {t('templates.tabAll')} ({referenceTemplates.length + groupedCaseStudies.length})
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'reference'}
                  className={activeTab === 'reference' ? 'case-study-tab active' : 'case-study-tab'}
                  onClick={() => setActiveTab('reference')}
                >
                  {t('templates.tabReference')} ({referenceTemplates.length})
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === 'case_studies'}
                  className={activeTab === 'case_studies' ? 'case-study-tab active' : 'case-study-tab'}
                  onClick={() => setActiveTab('case_studies')}
                >
                  {t('templates.tabCaseStudies')} ({groupedCaseStudies.length})
                </button>
              </div>

              {/* Historical Case Studies Filters */}
              {showCaseStudies && groupedCaseStudies.length > 0 && (
                <div className="case-study-filters">
                  <label>
                    <span>{t('templates.filterCategory')}</span>
                    <select
                      aria-label={t('templates.filterCategory')}
                      value={infraFilter}
                      onChange={(e) => setInfraFilter(e.target.value)}
                    >
                      <option value="all">{t('templates.filterAll')}</option>
                      {infraCategories.map((cat) => (
                        <option key={cat} value={cat}>
                          {cat}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    <span>{t('templates.filterFailureClass')}</span>
                    <select
                      aria-label={t('templates.filterFailureClass')}
                      value={failureFilter}
                      onChange={(e) => setFailureFilter(e.target.value)}
                    >
                      <option value="all">{t('templates.filterAll')}</option>
                      {failureClasses.map((fc) => (
                        <option key={fc} value={fc}>
                          {fc}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
              )}

              <div className="template-grid">
                {showReference &&
                  referenceTemplates.map((tpl) => (
                    <div key={tpl.key} className="template-card">
                      <span className="template-badge">{tpl.category}</span>
                      <h4>{tpl.name}</h4>
                      <p>{tpl.description}</p>
                      <div className="template-foot">
                        <small>
                          {tpl.component_count} {t('templates.componentsLabel')} ·{' '}
                          {tpl.relationship_count} {t('templates.relationshipsLabel')}
                        </small>
                        <button
                          type="button"
                          className="btn-primary"
                          disabled={busy}
                          onClick={() => {
                            onSelectTemplate(tpl.key);
                            onClose();
                          }}
                        >
                          {t('templates.loadTemplate')}
                        </button>
                      </div>
                    </div>
                  ))}

                {showCaseStudies &&
                  filteredCaseStudies.map((grp) => {
                    const chosenKey = selectedVariantByCase[grp.caseId] ?? grp.primary.key;
                    const activeVariant =
                      grp.variants.find((v) => v.key === chosenKey) ?? grp.primary;
                    const meta = activeVariant.case_study_meta;
                    return (
                      <div key={grp.caseId} className="template-card template-card--case-study">
                        <div className="case-study-card-badges">
                          <span className="template-badge">{CASE_STUDY_CATEGORY}</span>
                          {meta && (
                            <span className="template-badge template-badge--subtle">
                              {meta.completeness_status} · {meta.engine_support_status}
                            </span>
                          )}
                        </div>
                        <h4>{activeVariant.name}</h4>
                        {meta && (
                          <div className="case-study-card-meta">
                            <span>
                              {meta.organization} · {meta.incident_date}
                            </span>
                            <span>{meta.infrastructure_category}</span>
                          </div>
                        )}
                        <p>{activeVariant.description}</p>

                        {grp.variants.length > 1 && (
                          <label className="case-study-variant-select">
                            <span>{t('caseStudies.variantLabel')}</span>
                            <select
                              aria-label={`${t('caseStudies.variantLabel')} ${grp.caseId}`}
                              value={activeVariant.key}
                              onChange={(e) =>
                                setSelectedVariantByCase((prev) => ({
                                  ...prev,
                                  [grp.caseId]: e.target.value,
                                }))
                              }
                            >
                              {grp.variants.map((v) => (
                                <option key={v.key} value={v.key}>
                                  {v.case_study_meta?.variant_label ?? v.name}
                                </option>
                              ))}
                            </select>
                          </label>
                        )}

                        <div className="template-foot template-foot--case-study">
                          <small>
                            {activeVariant.component_count} {t('templates.componentsLabel')} ·{' '}
                            {activeVariant.relationship_count} {t('templates.relationshipsLabel')}
                          </small>
                          <div className="case-study-card-actions">
                            {meta && (
                              <button
                                type="button"
                                className="btn-secondary"
                                disabled={busy}
                                onClick={() => void handleOpenCaseDetail(meta.case_id)}
                              >
                                {t('caseStudies.inspectAndValidate')}
                              </button>
                            )}
                            <button
                              type="button"
                              className={
                                onLoadAndOpenFailureSim && meta?.failure_sim_preset
                                  ? 'btn-secondary'
                                  : 'btn-primary'
                              }
                              disabled={busy}
                              onClick={() => {
                                onSelectTemplate(activeVariant.key);
                                onClose();
                              }}
                            >
                              {t('templates.loadCopy')}
                            </button>
                            {onLoadAndOpenFailureSim && meta?.failure_sim_preset && (
                              <button
                                type="button"
                                className="btn-primary"
                                disabled={busy}
                                onClick={() => {
                                  onLoadAndOpenFailureSim(activeVariant.key);
                                  onClose();
                                }}
                              >
                                <Play size={13} /> {t('templates.loadAndSimulate')}
                              </button>
                            )}
                          </div>
                        </div>
                      </div>
                    );
                  })}
              </div>

              {((showReference && referenceTemplates.length === 0) || !showReference) &&
                ((showCaseStudies && filteredCaseStudies.length === 0) || !showCaseStudies) && (
                  <p className="muted-text">{t('templates.emptyFiltered')}</p>
                )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
