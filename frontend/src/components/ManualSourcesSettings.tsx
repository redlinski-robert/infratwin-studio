import { useState } from 'react';
import { BookOpen, GripVertical, Plus, X } from 'lucide-react';
import {
  customManualSource,
  loadManualSourceOrder,
  manualSourceLabels,
  maxManualSupplementarySources,
  primaryManualSource,
  saveManualSourceOrder,
} from '../utils/manualSources';

export function ManualSourcesSettings({ onClose }: { onClose: () => void }) {
  const [order, setOrder] = useState(() => loadManualSourceOrder().slice(1));
  const [selected, setSelected] = useState('');
  const [domain, setDomain] = useState('');
  const [error, setError] = useState('');
  const [dragged, setDragged] = useState<string | null>(null);
  const [dropTarget, setDropTarget] = useState<string | null>(null);

  const move = (source: string, index: number) => {
    setOrder((current) => {
      const previous = current.indexOf(source);
      if (previous < 0 || previous === index || index < 0 || index >= current.length) return current;
      const updated = [...current];
      updated.splice(previous, 1);
      updated.splice(index, 0, source);
      return updated;
    });
  };

  const finishDragging = () => {
    setDragged(null);
    setDropTarget(null);
  };

  const add = () => {
    const source = selected === 'custom' ? customManualSource(domain) : selected;
    if (!source || order.includes(source)) {
      setError(source ? 'To źródło jest już na liście.' : 'Wpisz nazwę domeny, np. docs.example.org.');
      return;
    }
    setOrder([...order, source]);
    setSelected('');
    setDomain('');
    setError('');
  };

  return (
    <section id="manual-source-settings" className="sec-panel-card manual-source-settings" aria-labelledby="manual-source-title">
      <h3 id="manual-source-title">Preferencje źródeł</h3>
      <p className="sec-muted">
        Zbiorcze AI proponuje źródła wyższej pozycji. Przy pojedynczej zmianie możesz wybrać źródło uzupełniające.
      </p>
      <div className="manual-source-primary">
        <BookOpen size={16} aria-hidden="true" />
        <strong>{manualSourceLabels[primaryManualSource]}</strong>
        <small>Pierwszy wybór</small>
      </div>
      <div className="manual-source-list-heading">
        <h4 id="manual-supplementary-title">Źródła uzupełniające</h4>
        {order.length > 1 && <small className="sec-muted">Przeciągnij lub wybierz pozycję</small>}
      </div>
      {order.length === 0 && <p className="sec-muted">Dodaj źródło, aby uzyskać dodatkowe linki.</p>}
      {order.length > 0 && <ol className="manual-source-list" aria-labelledby="manual-supplementary-title">
        {order.map((source, index) => {
          const label = source.startsWith('site:') ? source.slice(5) : manualSourceLabels[source];
          return (
            <li key={source} className={`manual-source-row${dropTarget === source ? ' is-drop-target' : ''}`}
              onDragOver={(event) => {
                if (!dragged || dragged === source) return;
                event.preventDefault();
                event.dataTransfer.dropEffect = 'move';
                setDropTarget(source);
              }}
              onDrop={(event) => {
                if (!dragged) return;
                event.preventDefault();
                move(dragged, index);
                finishDragging();
              }}>
              <span className="manual-source-grip" draggable={order.length > 1} aria-hidden="true"
                onDragStart={(event) => {
                  event.dataTransfer.setData('text/plain', source);
                  event.dataTransfer.effectAllowed = 'move';
                  setDragged(source);
                }}
                onDragEnd={finishDragging}>
                <GripVertical size={16} />
              </span>
              <span className="manual-source-label">{label}</span>
              <select aria-label={`Pozycja ${label}`} className="manual-source-position" value={index}
                disabled={order.length === 1} onChange={(event) => move(source, Number(event.target.value))}>
                {order.map((item, position) => <option key={item} value={position}>{position + 1}</option>)}
              </select>
              <button type="button" className="icon-btn" aria-label={`Usuń ${label}`}
                onClick={() => setOrder((current) => current.filter((item) => item !== source))}>
                <X size={14} />
              </button>
            </li>
          );
        })}
      </ol>}
      {order.length < maxManualSupplementarySources && (
        <div className="manual-source-controls">
          <select aria-label="Źródło do dodania" value={selected} onChange={(event) => { setSelected(event.target.value); setError(''); }}>
            <option value="">Wybierz źródło</option>
            {Object.entries(manualSourceLabels).filter(([key]) => key !== primaryManualSource && !order.includes(key)).map(([key, label]) => (
              <option key={key} value={key}>{label}</option>
            ))}
            <option value="custom">Własna domena</option>
          </select>
          {selected === 'custom' && (
            <input aria-label="Domena źródła" placeholder="docs.example.org" value={domain} onChange={(event) => setDomain(event.target.value)} />
          )}
          <button type="button" className="btn-xs" disabled={!selected} onClick={add}><Plus size={14} /> Dodaj źródło</button>
        </div>
      )}
      {error && <p className="sec-crit-text" role="alert">{error}</p>}
      <div className="manual-source-controls manual-source-actions">
        <button type="button" className="btn-xs" onClick={onClose}>Anuluj</button>
        <button type="button" className="btn-primary btn-xs" onClick={() => {
          try {
            saveManualSourceOrder(order);
            onClose();
          } catch {
            setError('Nie udało się zapisać ustawień w tej przeglądarce.');
          }
        }}>Zapisz kolejność</button>
      </div>
    </section>
  );
}
