import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Calculator, Receipt, Scale, X } from 'lucide-react';
import { useI18n } from '../i18n';
import type { CostLedgerEntry, LegalPenaltiesSummary } from '../types/infratwin';
import {
  formatMetricStateDescription,
  type IndividualScenarioCostSummary,
} from '../utils/attackResultScope';
import { formatPln } from '../utils/format';
import { MetricStatusLegendSection } from './MetricStatusLegend';

export type LedgerFilterKey = 'all' | 'data_breach' | 'data_loss' | 'legal' | 'downtime_sla' | 'other';

interface CostLedgerModalProps {
  open: boolean;
  title: string;
  subtitle?: string;
  scopeKind?: 'global_propagation' | 'individual_scenario' | 'failure';
  scopeLabel?: string;
  methodologyNote?: string;
  scenarioSummary?: IndividualScenarioCostSummary | null;
  evaluatingAdditional?: boolean;
  onEvaluateAdditional?: () => void;
  initialFilter?: LedgerFilterKey;
  entries: CostLedgerEntry[];
  totalExpectedPln: number;
  totalWorstCasePln?: number;
  legalPenalties?: LegalPenaltiesSummary;
  onClose: () => void;
  onFocusComponent: (componentId: string) => void;
}

const CAT_COLORS: Record<string, string> = {
  data_breach: 'var(--crit-strong)',
  data_loss: 'var(--crit-strong)',
  legal: 'var(--purple)',
  downtime: 'var(--warn-strong)',
  sla: 'var(--orange)',
  incident_response: 'var(--accent)',
  replacement: 'var(--crit)',
  ransom: 'var(--crit-strong)',
  reputation: 'var(--text-subtle)',
};

const SOURCE_LABELS: Record<string, { pl: string; en: string; cls: string }> = {
  declared: { pl: 'Zadeklarowane w komponencie', en: 'Declared on component', cls: 'chip chip-cost' },
  calculated: { pl: 'Wyliczone ze wzoru / regulacji', en: 'Calculated from formula / regulation', cls: 'chip chip-accent' },
  estimated: { pl: 'Stawka domyślna / heurystyka', en: 'Default rate / heuristic', cls: 'chip chip-warn' },
};

export function CostLedgerModal({
  open,
  title,
  subtitle,
  scopeKind,
  scopeLabel,
  methodologyNote,
  scenarioSummary,
  evaluatingAdditional = false,
  onEvaluateAdditional,
  initialFilter = 'all',
  entries,
  totalExpectedPln,
  totalWorstCasePln,
  legalPenalties,
  onClose,
  onFocusComponent,
}: CostLedgerModalProps) {
  const { locale } = useI18n();
  const isEn = locale === 'en';
  const [filter, setFilter] = useState<LedgerFilterKey>(initialFilter);
  const [showStatusGuide, setShowStatusGuide] = useState(false);

  useEffect(() => {
    if (open) {
      setFilter(initialFilter);
      setShowStatusGuide(false);
    }
  }, [open, initialFilter]);

  const isIndividualScope = scopeKind === 'individual_scenario';

  const filtered = useMemo(() => {
    if (isIndividualScope) return [];
    if (filter === 'all') return entries;
    if (filter === 'downtime_sla') {
      return entries.filter((e) => e.category === 'downtime' || e.category === 'sla');
    }
    if (filter === 'other') {
      return entries.filter(
        (e) => !['data_breach', 'data_loss', 'legal', 'downtime', 'sla'].includes(e.category)
      );
    }
    return entries.filter((e) => e.category === filter);
  }, [entries, filter, isIndividualScope]);

  const filteredWithRunning = useMemo(() => {
    let acc = 0;
    return filtered.map((item) => {
      acc = Math.round((acc + item.amount_pln) * 100) / 100;
      return { ...item, view_running_pln: acc };
    });
  }, [filtered]);

  if (!open) return null;

  const filteredSum = filteredWithRunning.length
    ? filteredWithRunning[filteredWithRunning.length - 1].view_running_pln
    : 0;

  const hasDataBreach = !isIndividualScope && entries.some((e) => e.category === 'data_breach');
  const hasDataLoss = !isIndividualScope && entries.some((e) => e.category === 'data_loss');
  const hasLegal = !isIndividualScope && entries.some((e) => e.category === 'legal');
  const hasDowntime = !isIndividualScope && entries.some((e) => e.category === 'downtime' || e.category === 'sla');
  const hasOther =
    !isIndividualScope &&
    entries.some((e) => !['data_breach', 'data_loss', 'legal', 'downtime', 'sla'].includes(e.category));

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-card modal-xl"
        data-testid="cost-ledger-modal"
        data-scope-kind={scopeKind ?? 'global_propagation'}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <h3 style={{ margin: 0 }}>
                <Receipt size={16} /> {title}
              </h3>
              {scopeLabel && (
                <span
                  className={isIndividualScope ? 'chip chip-accent' : 'chip chip-warn'}
                  data-testid="cost-ledger-scope-badge"
                >
                  {scopeLabel}
                </span>
              )}
            </div>
            {subtitle && <small className="muted-text">{subtitle}</small>}
          </div>
          <button className="icon-btn" onClick={onClose} title={isEn ? 'Close' : 'Zamknij'}>
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          {methodologyNote && (
            <div className="scope-info-banner" style={{ marginBottom: 10 }}>
              <AlertTriangle size={14} />
              <span>{methodologyNote}</span>
            </div>
          )}

          {isIndividualScope ? (
            <div className="individual-cost-ledger" data-testid="individual-cost-summary">
              {!scenarioSummary ? (
                <div className="empty-card">
                  {isEn
                    ? 'No individual scenario is currently selected.'
                    : 'Nie wybrano indywidualnego scenariusza ataku.'}
                </div>
              ) : (
                <>
                  <div className="ledger-summary-strip">
                    <div className="ledger-stat">
                      <span>{isEn ? 'Estimated Scenario Loss' : 'Szacowana strata scenariuszowa'}</span>
                      <strong className={scenarioSummary.estimatedScenarioLossPln !== null ? 'text-crit' : 'muted-text'}>
                        {scenarioSummary.estimatedScenarioLossPln !== null
                          ? `-${formatPln(scenarioSummary.estimatedScenarioLossPln)}`
                          : scenarioSummary.needsAdditionalEvaluation
                            ? isEn ? 'Not evaluated' : 'Nieobliczona'
                            : isEn ? 'Unavailable' : 'Niedostępna'}
                      </strong>
                    </div>
                    <div className="ledger-stat">
                      <span>{isEn ? 'Worst-Case Scenario Loss' : 'Scenariusz pesymistyczny'}</span>
                      <strong className={scenarioSummary.worstCaseScenarioLossPln !== null ? 'text-warn' : 'muted-text'}>
                        {scenarioSummary.worstCaseScenarioLossPln !== null
                          ? `-${formatPln(scenarioSummary.worstCaseScenarioLossPln)}`
                          : scenarioSummary.needsAdditionalEvaluation
                            ? isEn ? 'Not evaluated' : 'Nieobliczona'
                            : isEn ? 'Unavailable' : 'Niedostępna'}
                      </strong>
                    </div>
                    <div className="ledger-stat">
                      <span>{isEn ? 'Downtime Cost' : 'Koszt niedostępności'}</span>
                      <strong className={scenarioSummary.downtimeCostPln !== null ? 'text-warn' : 'muted-text'}>
                        {scenarioSummary.downtimeCostPln !== null
                          ? `-${formatPln(scenarioSummary.downtimeCostPln)}`
                          : scenarioSummary.needsAdditionalEvaluation
                            ? isEn ? 'Not evaluated' : 'Nieobliczona'
                            : isEn ? 'Unavailable' : 'Niedostępna'}
                      </strong>
                    </div>
                    <div className="ledger-stat">
                      <span>{isEn ? 'Recovery Cost' : 'Koszt odtworzenia'}</span>
                      <strong className={scenarioSummary.recoveryCostPln !== null ? 'text-accent' : 'muted-text'}>
                        {scenarioSummary.recoveryCostPln !== null
                          ? `-${formatPln(scenarioSummary.recoveryCostPln)}`
                          : scenarioSummary.needsAdditionalEvaluation
                            ? isEn ? 'Not evaluated' : 'Nieobliczona'
                            : isEn ? 'Unavailable' : 'Niedostępna'}
                      </strong>
                    </div>
                  </div>

                  {scenarioSummary.missingNotice && (
                    <div className="scope-warn-banner" style={{ marginBottom: 10 }}>
                      <AlertTriangle size={14} />
                      <div style={{ flex: 1 }}>{scenarioSummary.missingNotice}</div>
                      {scenarioSummary.needsAdditionalEvaluation && onEvaluateAdditional && (
                        <button
                          type="button"
                          className="btn-xs btn-primary"
                          disabled={evaluatingAdditional}
                          onClick={onEvaluateAdditional}
                        >
                          <Calculator size={12} />{' '}
                          {evaluatingAdditional
                            ? isEn ? 'Evaluating…' : 'Oceniam…'
                            : isEn ? 'Evaluate Additional Consequences' : 'Oceń dodatkowe konsekwencje'}
                        </button>
                      )}
                    </div>
                  )}

                  <MetricStatusLegendSection
                    open={showStatusGuide}
                    onToggle={() => setShowStatusGuide((prev) => !prev)}
                    marginBottom={6}
                    headerLeft={
                      <small className="muted-text">
                        {isEn
                          ? 'Hover any status badge or open the guide to see what each metric reliability state means.'
                          : 'Najedź na dowolny status lub otwórz legendę, aby zobaczyć znaczenie poszczególnych stanów metryk.'}
                      </small>
                    }
                  />

                  <div className="ledger-list">
                    <div className="ledger-row ledger-head">
                      <span>{isEn ? 'State' : 'Status'}</span>
                      <span>{isEn ? 'Economic Category & Methodology' : 'Kategoria ekonomiczna i metodologia'}</span>
                      <span style={{ textAlign: 'right' }}>{isEn ? 'Scenario Value' : 'Wartość scenariuszowa'}</span>
                      <span style={{ textAlign: 'right' }}>{isEn ? 'Upper Ceiling' : 'Pułap maks.'}</span>
                    </div>
                    {scenarioSummary.lines.map((line) => (
                      <div key={line.key} className="ledger-row" data-testid={`individual-cost-line-${line.key}`}>
                        <div>
                          <span
                            className={`metric-state-badge is-${line.state}`}
                            title={formatMetricStateDescription(line.state, locale)}
                          >
                            {line.stateLabel}
                          </span>
                        </div>
                        <div className="ledger-tx-main">
                          <div className="ledger-tx-top">
                            <strong>{line.label}</strong>
                          </div>
                          <div className="ledger-tx-formula">{line.note}</div>
                        </div>
                        <div className="ledger-tx-amount">
                          {line.valuePln !== null ? (
                            <strong className="text-crit">-{formatPln(line.valuePln)}</strong>
                          ) : (
                            <span className="muted-text">{line.stateLabel}</span>
                          )}
                        </div>
                        <div className="ledger-tx-balance">
                          {line.maxValuePln != null ? (
                            <span className="text-warn">-{formatPln(line.maxValuePln)}</span>
                          ) : (
                            <span className="muted-text">—</span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>

                  {scenarioSummary.dataBreachesDetail.length > 0 && (
                    <div style={{ marginTop: 12 }}>
                      <h4 style={{ margin: '0 0 6px' }}>
                        {isEn ? 'Isolated Scenario Data Exposure' : 'Ekspozycja danych w tym scenariuszu'}
                      </h4>
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>{isEn ? 'Component' : 'Komponent'}</th>
                            <th>{isEn ? 'Classification' : 'Klasyfikacja'}</th>
                            <th>{isEn ? 'Exposed Records' : 'Ujawnione rekordy'}</th>
                            <th>{isEn ? 'Estimated Breach Cost' : 'Szacowany koszt wycieku'}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {scenarioSummary.dataBreachesDetail.map((db) => (
                            <tr key={db.component_id}>
                              <td>
                                <button
                                  type="button"
                                  className="link-btn"
                                  onClick={() => {
                                    onFocusComponent(db.component_id);
                                    onClose();
                                  }}
                                >
                                  {db.component_name}
                                </button>
                              </td>
                              <td>{db.data_classification_label}</td>
                              <td>{db.exposed_records.toLocaleString(isEn ? 'en-US' : 'pl-PL')}</td>
                              <td className="text-crit">{formatPln(db.breach_cost_pln)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {scenarioSummary.regulatoryRegimesDetail.length > 0 && (
                    <div className="obligations-box" style={{ marginTop: 12 }}>
                      <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <Scale size={13} />{' '}
                        {isEn
                          ? 'Potential Regulatory Regimes (indicative only — NOT automatic penalties):'
                          : 'Potencjalne reżimy regulacyjne (wyłącznie orientacyjne — NIE są automatycznymi karami):'}
                      </strong>
                      <ul>
                        {scenarioSummary.regulatoryRegimesDetail.map((r) => (
                          <li key={r.regime}>
                            <strong>{r.name}</strong> ({r.affected_components.join(', ')}):{' '}
                            {isEn ? 'potential estimate' : 'orientacyjnie'} {formatPln(r.potential_penalty_pln)} ·{' '}
                            {isEn ? 'statutory max' : 'pułap ustawowy'} {formatPln(r.max_penalty_pln)}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </>
              )}
            </div>
          ) : (
            <>
              {/* Statement Summary Strip (Global Propagation / Failure Simulation) */}
              <div className="ledger-summary-strip">
                <div className="ledger-stat">
                  <span>{isEn ? 'Ledger Entries' : 'Pozycje w wyciągu'}</span>
                  <strong>{filteredWithRunning.length}</strong>
                </div>
                <div className="ledger-stat">
                  <span>{isEn ? 'Filtered View Sum' : 'Suma wybranego widoku'}</span>
                  <strong className="text-crit">-{formatPln(filteredSum)}</strong>
                </div>
                <div className="ledger-stat">
                  <span>
                    {scopeKind === 'global_propagation'
                      ? isEn
                        ? 'Estimated Scenario Loss (Cost Model)'
                        : 'Szacowana strata (model kosztowy)'
                      : isEn
                        ? 'Total Scenario Loss'
                        : 'Łączna strata scenariusza'}
                  </span>
                  <strong className="text-crit">-{formatPln(totalExpectedPln)}</strong>
                </div>
                {filter === 'legal' && legalPenalties ? (
                  <div className="ledger-stat">
                    <span>{isEn ? 'Statutory Ceiling (Potential)' : 'Pułap ustawowy (potencjalny)'}</span>
                    <strong className="text-warn">-{formatPln(legalPenalties.total_max_pln)}</strong>
                  </div>
                ) : totalWorstCasePln !== undefined ? (
                  <div className="ledger-stat">
                    <span>{isEn ? 'Worst-Case Scenario (Max)' : 'Scenariusz pesymistyczny (max)'}</span>
                    <strong className="text-warn">-{formatPln(totalWorstCasePln)}</strong>
                  </div>
                ) : null}
              </div>

              {/* Filter Pills */}
              <div className="ledger-filter-bar">
                <button
                  className={`btn-xs${filter === 'all' ? ' btn-active' : ''}`}
                  onClick={() => setFilter('all')}
                >
                  {isEn ? `All entries (${entries.length})` : `Wszystkie pozycje (${entries.length})`}
                </button>
                {hasDataBreach && (
                  <button
                    className={`btn-xs${filter === 'data_breach' ? ' btn-active' : ''}`}
                    onClick={() => setFilter('data_breach')}
                  >
                    {isEn ? 'Data Breach' : 'Wyciek danych'}
                  </button>
                )}
                {hasDataLoss && (
                  <button
                    className={`btn-xs${filter === 'data_loss' ? ' btn-active' : ''}`}
                    onClick={() => setFilter('data_loss')}
                  >
                    {isEn ? 'Data Loss (RPO)' : 'Utrata danych (RPO)'}
                  </button>
                )}
                {hasLegal && (
                  <button
                    className={`btn-xs${filter === 'legal' ? ' btn-active' : ''}`}
                    onClick={() => setFilter('legal')}
                  >
                    {isEn ? 'Potential Regulatory Penalties' : 'Potencjalne kary regulacyjne'}
                  </button>
                )}
                {hasDowntime && (
                  <button
                    className={`btn-xs${filter === 'downtime_sla' ? ' btn-active' : ''}`}
                    onClick={() => setFilter('downtime_sla')}
                  >
                    {isEn ? 'Downtime & SLA' : 'Przestój i SLA'}
                  </button>
                )}
                {hasOther && (
                  <button
                    className={`btn-xs${filter === 'other' ? ' btn-active' : ''}`}
                    onClick={() => setFilter('other')}
                  >
                    {isEn ? 'DFIR / Recovery / Reputation' : 'DFIR / Odtworzenie / Wizerunek'}
                  </button>
                )}
              </div>

              {/* Bank-Statement Ledger Table */}
              {filteredWithRunning.length === 0 ? (
                <div className="empty-card">
                  {isEn
                    ? 'No cost entries recorded for the selected filter (0 PLN).'
                    : 'Brak naliczonych pozycji kosztowych dla wybranego filtra (0 PLN).'}
                </div>
              ) : (
                <div className="ledger-list">
                  <div className="ledger-row ledger-head">
                    <span>{isEn ? 'No.' : 'Nr'}</span>
                    <span>
                      {isEn
                        ? 'Entry, Component & Calculation Basis'
                        : 'Pozycja, komponent i sposób wyliczenia'}
                    </span>
                    <span style={{ textAlign: 'right' }}>{isEn ? 'Charge' : 'Obciążenie'}</span>
                    <span style={{ textAlign: 'right' }}>
                      {isEn ? 'Running Total' : 'Saldo narastająco'}
                    </span>
                  </div>
                  {filteredWithRunning.map((item) => {
                    const dotColor = CAT_COLORS[item.category] ?? 'var(--accent)';
                    const srcBadge = SOURCE_LABELS[item.source] ?? SOURCE_LABELS.calculated;
                    return (
                      <div key={item.id} className="ledger-row">
                        <div className="ledger-tx-id">
                          <code>{item.id}</code>
                        </div>
                        <div className="ledger-tx-main">
                          <div className="ledger-tx-top">
                            <span className="rel-dot" style={{ background: dotColor }} />
                            <strong>{item.title}</strong>
                            <span className="chip">{item.category_label}</span>
                            <span className={srcBadge.cls}>{isEn ? srcBadge.en : srcBadge.pl}</span>
                          </div>
                          <div className="ledger-tx-meta">
                            <span>
                              {isEn ? 'Component:' : 'Dotyczy:'}{' '}
                              {item.component_id ? (
                                <button
                                  className="link-btn"
                                  onClick={() => {
                                    onFocusComponent(item.component_id!);
                                    onClose();
                                  }}
                                >
                                  {item.component_name}
                                </button>
                              ) : (
                                <strong>{item.component_name}</strong>
                              )}
                            </span>
                          </div>
                          <div className="ledger-tx-formula">{item.formula}</div>
                        </div>
                        <div className="ledger-tx-amount">
                          <strong className="text-crit">-{formatPln(item.amount_pln)}</strong>
                          {item.max_amount_pln !== null && item.max_amount_pln > item.amount_pln && (
                            <small className="muted-text">
                              {isEn ? 'ceiling:' : 'pułap:'} {formatPln(item.max_amount_pln)}
                            </small>
                          )}
                        </div>
                        <div className="ledger-tx-balance">
                          <span>-{formatPln(item.view_running_pln)}</span>
                        </div>
                      </div>
                    );
                  })}

                  <div className="ledger-row ledger-total-row">
                    <span />
                    <strong>
                      {isEn
                        ? `TOTAL (${filter === 'all' ? 'ALL LOSS ENTRIES' : 'SELECTED CATEGORY'})`
                        : `RAZEM (${filter === 'all' ? 'WSZYSTKIE POZYCJE STRAT' : 'WYBRANA KATEGORIA'})`}
                    </strong>
                    <strong className="text-crit" style={{ textAlign: 'right' }}>
                      -{formatPln(filteredSum)}
                    </strong>
                    <strong className="text-crit" style={{ textAlign: 'right' }}>
                      -{formatPln(filteredSum)}
                    </strong>
                  </div>
                </div>
              )}

              {/* Legal obligations note when inspecting legal penalties */}
              {(filter === 'legal' || filter === 'all') &&
                legalPenalties &&
                legalPenalties.obligations.length > 0 && (
                  <div className="obligations-box">
                    <strong style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                      <Scale size={13} />{' '}
                      {isEn
                        ? 'Potential Regulatory Obligations & Notification Deadlines (penalties are NOT automatic obligations):'
                        : 'Potencjalne obowiązki prawne i terminy zgłoszeń (kary regulacyjne NIE są automatycznym zobowiązaniem):'}
                    </strong>
                    <ul>
                      {legalPenalties.obligations.map((o) => (
                        <li key={o}>{o}</li>
                      ))}
                    </ul>
                  </div>
                )}
            </>
          )}
        </div>

        <div className="modal-footer">
          <small className="muted-text" style={{ marginRight: 'auto' }}>
            {isIndividualScope
              ? isEn
                ? 'Individual Attack Scenario economics are strictly isolated and never include Global Attack Propagation ledger items.'
                : 'Ekonomika Indywidualnego scenariusza ataku jest ściśle izolowana i nigdy nie kopiuje pozycji z Globalnej propagacji ataku.'
              : isEn
                ? 'Click any component name to inspect and adjust its financial parameters in the Editor.'
                : 'Kliknij nazwę dowolnego komponentu na wyciągu, aby przejść do jego parametrów w Edytorze i skorygować stawki.'}
          </small>
          <button className="btn-primary" onClick={onClose}>
            {isEn ? 'Close' : 'Zamknij wyciąg'}
          </button>
        </div>
      </div>
    </div>
  );
}
