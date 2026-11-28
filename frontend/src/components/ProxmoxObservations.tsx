import { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import type { ProxmoxComparison, ProxmoxComparisonRow, ProxmoxObservation } from '../types/infratwin';

const dateFormat = new Intl.DateTimeFormat('pl-PL', { dateStyle: 'medium', timeStyle: 'medium' });
const numberFormat = new Intl.NumberFormat('pl-PL', { maximumFractionDigits: 2 });
const statusLabels = { ok: 'Udany', partial: 'Częściowy', failed: 'Nieudany' };
const fieldLabels = { resource: 'Zasób', cpu_cores: 'CPU', memory_gb: 'RAM', storage_gb: 'Dysk', version: 'Wersja' };
const fieldUnits = { resource: '', cpu_cores: ' vCPU', memory_gb: ' GiB', storage_gb: ' GiB', version: '' };
const comparisonLabels = {
  same: 'Zgodne', changed: 'Różnica', missing: 'Brak odczytu', unplanned: 'Brak w planie', conflict: 'Niejednoznaczne powiązanie',
};
const PAGE_SIZE = 50;

function sourceLabel(observation: ProxmoxObservation): string {
  if (observation.mode === 'payload') return 'Plik';
  return observation.source_host ? `API · ${observation.source_host}` : 'API';
}

function displayValue(value: ProxmoxComparisonRow['desired'], field: ProxmoxComparisonRow['field']): string {
  if (typeof value === 'number') return `${numberFormat.format(value)}${fieldUnits[field]}`;
  return value ?? '–';
}

function ComparisonTable({ rows, revision, onInspect }: {
  rows: ProxmoxComparisonRow[];
  revision: number;
  onInspect: (id: string) => void;
}) {
  const [showSame, setShowSame] = useState(false);
  const [page, setPage] = useState(0);
  const visible = showSame ? rows : rows.filter((row) => row.status !== 'same');
  const totalPages = Math.ceil(visible.length / PAGE_SIZE);
  const currentPage = Math.min(page, Math.max(0, totalPages - 1));
  if (!rows.length) return <p>Odczyt nie zawiera wartości do porównania.</p>;

  return (
    <>
      {rows.some((row) => row.status === 'same') && (
        <label className="check-box-row">
          <input type="checkbox" checked={showSame} onChange={(event) => {
            setShowSame(event.target.checked);
            setPage(0);
          }} />
          <span>Pokaż także zgodne pola</span>
        </label>
      )}
      {!visible.length ? <p>Brak różnic w porównanych polach.</p> : (
        <div className="inventory-table-wrap">
          <table className="inventory-table">
            <thead>
              <tr>
                <th scope="col">Zasób</th><th scope="col">Parametr</th>
                <th scope="col">Planowane · rew. {revision}</th><th scope="col">Odczytane</th><th scope="col">Wynik</th>
              </tr>
            </thead>
            <tbody>
              {visible.slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE).map((row) => {
                const componentId = row.component_id;
                return (
                  <tr key={`${componentId ?? row.external_id}:${row.field}`}>
                    <td>
                      {componentId ? <button type="button" className="link-btn" onClick={() => onInspect(componentId)}>{row.resource}</button> : row.resource}
                      {row.external_id && <small className="inventory-observation-identity">{row.external_id}</small>}
                    </td>
                    <td>{fieldLabels[row.field]}</td>
                    <td>{displayValue(row.desired, row.field)}</td>
                    <td>{displayValue(row.observed, row.field)}</td>
                    <td className={row.status === 'changed' || row.status === 'conflict' ? 'inventory-observation-warning' : undefined}>
                      {comparisonLabels[row.status]}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {totalPages > 1 && (
        <div className="inventory-pagination">
          <button type="button" className="btn-xs" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Poprzednia</button>
          <span>Strona {currentPage + 1} z {totalPages}</span>
          <button type="button" className="btn-xs" disabled={currentPage + 1 === totalPages} onClick={() => setPage(currentPage + 1)}>Następna</button>
        </div>
      )}
    </>
  );
}

export function ProxmoxObservations({ twinId, scopeId, scopeName, revision, captureVersion, onCapture, onInspect }: {
  twinId: string;
  scopeId: string;
  scopeName: string;
  revision: number;
  captureVersion: number;
  onCapture: () => void;
  onInspect: (id: string) => void;
}) {
  const [selection, setSelection] = useState<{ id: string; version: number } | null>(null);
  const [result, setResult] = useState<ProxmoxComparison | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const selectedId = selection?.version === captureVersion ? selection.id : '';

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    void api.getProxmoxObservations(twinId, scopeId, selectedId || undefined).then((comparison) => {
      if (active) setResult(comparison);
    }).catch((reason) => {
      if (active) setError(reason instanceof Error ? reason.message : String(reason));
    }).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [twinId, scopeId, selectedId, revision, captureVersion]);

  const selectObservation = (id: string) => setSelection({ id, version: captureVersion });
  const history = result?.history ?? [];
  const selected = history.find((item) => item.id === result?.selected_id);
  const usable = history.find((item) => item.status === 'ok' || (item.status === 'partial' && item.resource_count > 0));

  return (
    <section className="inventory-observations" aria-labelledby="inventory-observations-title" aria-busy={loading}>
      <div className="inventory-observation-toolbar">
        <h3 id="inventory-observations-title">Odczyty Proxmox VE <small>{scopeName}</small></h3>
        <div className="inventory-observation-actions">
          {history.length > 0 && (
            <select aria-label="Historia odczytów" value={selectedId} onChange={(event) => selectObservation(event.target.value)}>
              <option value="">Najnowszy odczyt</option>
              {history.map((item) => (
                <option key={item.id} value={item.id}>
                  {dateFormat.format(new Date(item.captured_at))} · {statusLabels[item.status]} · {sourceLabel(item)}
                </option>
              ))}
            </select>
          )}
          <button type="button" className="btn-primary" disabled={loading || !!error} onClick={onCapture}>
            <RefreshCw size={14} /> Pobierz odczyt
          </button>
        </div>
      </div>
      {loading && <p role="status">Wczytuję odczyty…</p>}
      {!loading && error && <p className="inline-error" role="alert">{error}</p>}
      {!loading && !error && !selected && <p>Zapisz pierwszy odczyt z API lub pliku, aby porównać stan klastra z modelem.</p>}
      {!loading && !error && selected && result && (
        <>
          <p className="inventory-observation-meta">
            <strong className={selected.status === 'ok' ? undefined : 'inventory-observation-warning'}>{statusLabels[selected.status]}</strong>
            <span>{dateFormat.format(new Date(selected.captured_at))}</span>
            <span>{sourceLabel(selected)}</span>
            {selected.status !== 'failed' && <span>Zasoby w odczycie · {selected.resource_count}</span>}
            {selected.id !== history[0]?.id && <strong>Odczyt archiwalny</strong>}
          </p>
          {selected.warnings.length > 0 && (
            <ul className="inline-warn inventory-observation-warnings">
              {selected.warnings.map((warning) => <li key={warning}>{warning}</li>)}
            </ul>
          )}
          {selected.status !== 'ok' && usable && usable.id !== selected.id && (
            <button type="button" onClick={() => selectObservation(usable.id)}>Pokaż ostatni odczyt z danymi</button>
          )}
          {selected.status !== 'failed' && (
            <ComparisonTable key={selected.id} rows={result.rows} revision={result.desired_revision} onInspect={onInspect} />
          )}
        </>
      )}
    </section>
  );
}
