import { useEffect, useMemo, useState } from 'react';
import { Receipt, Scale, X } from 'lucide-react';
import type { CostLedgerEntry, LegalPenaltiesSummary } from '../types/infratwin';
import { formatPln } from '../utils/format';

export type LedgerFilterKey = 'all' | 'data_breach' | 'data_loss' | 'legal' | 'downtime_sla' | 'other';

interface CostLedgerModalProps {
  open: boolean;
  title: string;
  subtitle?: string;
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

const SOURCE_LABELS: Record<string, { label: string; cls: string }> = {
  declared: { label: 'Zadeklarowane w komponencie', cls: 'chip chip-cost' },
  calculated: { label: 'Wyliczone ze wzoru / regulacji', cls: 'chip chip-accent' },
  estimated: { label: 'Stawka domyślna / heurystyka', cls: 'chip chip-warn' },
};

export function CostLedgerModal({
  open,
  title,
  subtitle,
  initialFilter = 'all',
  entries,
  totalExpectedPln,
  totalWorstCasePln,
  legalPenalties,
  onClose,
  onFocusComponent,
}: CostLedgerModalProps) {
  const [filter, setFilter] = useState<LedgerFilterKey>(initialFilter);

  useEffect(() => {
    if (open) setFilter(initialFilter);
  }, [open, initialFilter]);

  const filtered = useMemo(() => {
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
  }, [entries, filter]);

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

  const hasDataBreach = entries.some((e) => e.category === 'data_breach');
  const hasDataLoss = entries.some((e) => e.category === 'data_loss');
  const hasLegal = entries.some((e) => e.category === 'legal');
  const hasDowntime = entries.some((e) => e.category === 'downtime' || e.category === 'sla');
  const hasOther = entries.some(
    (e) => !['data_breach', 'data_loss', 'legal', 'downtime', 'sla'].includes(e.category)
  );

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card modal-xl" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h3>
              <Receipt size={16} /> {title}
            </h3>
            {subtitle && <small className="muted-text">{subtitle}</small>}
          </div>
          <button className="icon-btn" onClick={onClose} title="Zamknij">
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          {/* Statement Summary Strip */}
          <div className="ledger-summary-strip">
            <div className="ledger-stat">
              <span>Pozycje w wyciągu</span>
              <strong>{filteredWithRunning.length}</strong>
            </div>
            <div className="ledger-stat">
              <span>Suma wybranego widoku</span>
              <strong className="text-crit">-{formatPln(filteredSum)}</strong>
            </div>
            <div className="ledger-stat">
              <span>Łączna strata scenariusza</span>
              <strong className="text-crit">-{formatPln(totalExpectedPln)}</strong>
            </div>
            {filter === 'legal' && legalPenalties ? (
              <div className="ledger-stat">
                <span>Pułap maksymalny (ustawowy)</span>
                <strong className="text-warn">-{formatPln(legalPenalties.total_max_pln)}</strong>
              </div>
            ) : totalWorstCasePln !== undefined ? (
              <div className="ledger-stat">
                <span>Scenariusz pesymistyczny (max)</span>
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
              Wszystkie pozycje ({entries.length})
            </button>
            {hasDataBreach && (
              <button
                className={`btn-xs${filter === 'data_breach' ? ' btn-active' : ''}`}
                onClick={() => setFilter('data_breach')}
              >
                Wyciek danych
              </button>
            )}
            {hasDataLoss && (
              <button
                className={`btn-xs${filter === 'data_loss' ? ' btn-active' : ''}`}
                onClick={() => setFilter('data_loss')}
              >
                Utrata danych (RPO)
              </button>
            )}
            {hasLegal && (
              <button
                className={`btn-xs${filter === 'legal' ? ' btn-active' : ''}`}
                onClick={() => setFilter('legal')}
              >
                Kary prawne
              </button>
            )}
            {hasDowntime && (
              <button
                className={`btn-xs${filter === 'downtime_sla' ? ' btn-active' : ''}`}
                onClick={() => setFilter('downtime_sla')}
              >
                Przestój i SLA
              </button>
            )}
            {hasOther && (
              <button
                className={`btn-xs${filter === 'other' ? ' btn-active' : ''}`}
                onClick={() => setFilter('other')}
              >
                DFIR / Odtworzenie / Wizerunek
              </button>
            )}
          </div>

          {/* Bank-Statement Ledger Table */}
          {filteredWithRunning.length === 0 ? (
            <div className="empty-card">
              Brak naliczonych pozycji kosztowych dla wybranego filtra (0 PLN).
            </div>
          ) : (
            <div className="ledger-list">
              <div className="ledger-row ledger-head">
                <span>Nr</span>
                <span>Pozycja, komponent i sposób wyliczenia</span>
                <span style={{ textAlign: 'right' }}>Obciążenie</span>
                <span style={{ textAlign: 'right' }}>Saldo narastająco</span>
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
                        <span className={srcBadge.cls}>{srcBadge.label}</span>
                      </div>
                      <div className="ledger-tx-meta">
                        <span>
                          Dotyczy:{' '}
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
                          pułap: {formatPln(item.max_amount_pln)}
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
                  RAZEM ({filter === 'all' ? 'WSZYSTKIE POZYCJE STRAT' : 'WYBRANA KATEGORIA'})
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
                  <Scale size={13} /> Obowiązki prawne i terminy zgłoszeń wynikające z kar:
                </strong>
                <ul>
                  {legalPenalties.obligations.map((o) => (
                    <li key={o}>{o}</li>
                  ))}
                </ul>
              </div>
            )}
        </div>

        <div className="modal-footer">
          <small className="muted-text" style={{ marginRight: 'auto' }}>
            Kliknij nazwę dowolnego komponentu na wyciągu, aby przejść do jego parametrów w Edytorze i skorygować stawki.
          </small>
          <button className="btn-primary" onClick={onClose}>
            Zamknij wyciąg
          </button>
        </div>
      </div>
    </div>
  );
}
