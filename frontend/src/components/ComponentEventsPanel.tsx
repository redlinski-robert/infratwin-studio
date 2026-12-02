import { useCallback, useEffect, useRef, useState } from 'react';
import { ExternalLink, RefreshCw, Terminal } from 'lucide-react';
import { api } from '../api/client';
import type { EventExplorerItem, EventExplorerPreset } from '../types/infratwin';

interface ComponentEventsPanelProps {
  projectId: string;
  componentId: string;
  onOpenEventExplorer: (preset: EventExplorerPreset) => void;
}

function isAbortError(err: unknown): boolean {
  return (
    (err instanceof DOMException && err.name === 'AbortError') ||
    (typeof err === 'object' &&
      err !== null &&
      'name' in err &&
      (err as { name?: string }).name === 'AbortError')
  );
}

export function ComponentEventsPanel({
  projectId,
  componentId,
  onOpenEventExplorer,
}: ComponentEventsPanelProps) {
  const [expanded, setExpanded] = useState(false);
  const [items, setItems] = useState<EventExplorerItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const reqSeqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

  const fetchLogs = useCallback(async () => {
    if (!projectId || !componentId) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++reqSeqRef.current;

    setLoading(true);
    setError('');
    try {
      const res = await api.listEvents(
        {
          tab: 'technical',
          project_id: projectId,
          component_id: componentId,
          limit: 8,
        },
        { signal: controller.signal }
      );
      if (seq !== reqSeqRef.current || controller.signal.aborted) return;
      setItems(res.items);
    } catch (e) {
      if (seq !== reqSeqRef.current || controller.signal.aborted || isAbortError(e)) return;
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (seq === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }, [projectId, componentId]);

  useEffect(() => {
    abortRef.current?.abort();
    reqSeqRef.current += 1;
    setItems([]);
    setError('');
    setLoading(false);
    if (expanded) {
      void fetchLogs();
    }
    return () => {
      abortRef.current?.abort();
      reqSeqRef.current += 1;
    };
  }, [expanded, fetchLogs]);

  return (
    <details
      className="component-events-box"
      open={expanded}
      onToggle={(e) => setExpanded((e.currentTarget as HTMLDetailsElement).open)}
    >
      <summary className="component-events-summary">
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
          <Terminal size={12} /> Logi komponentu
        </span>
        <span className="count-pill">{expanded ? items.length : '...'}</span>
      </summary>

      <div className="component-events-body">
        <div className="component-events-actions">
          <button
            type="button"
            className="btn-xs"
            disabled={loading}
            onClick={() => void fetchLogs()}
          >
            <RefreshCw size={11} /> Odswiez
          </button>
          <button
            type="button"
            className="btn-xs"
            onClick={() =>
              onOpenEventExplorer({
                tab: 'technical',
                projectId,
                componentId,
                nonce: Date.now(),
              })
            }
          >
            <ExternalLink size={11} /> Otworz w Event Explorer
          </button>
        </div>

        {error && <p className="manual-link-err">{error}</p>}

        {loading && items.length === 0 ? (
          <p className="muted-text" style={{ fontSize: 11 }}>
            Ladowanie zdarzen komponentu...
          </p>
        ) : items.length === 0 ? (
          <p className="muted-text" style={{ fontSize: 11 }}>
            Brak zarejestrowanych zdarzen dla tego komponentu.
          </p>
        ) : (
          <ul className="component-events-list">
            {items.map((ev) => (
              <li key={ev.event_id} className="component-event-item">
                <button
                  type="button"
                  className="component-event-btn"
                  onClick={() =>
                    onOpenEventExplorer({
                      tab: ev.tab,
                      projectId: ev.project_id ?? projectId,
                      componentId,
                      q: ev.event_id,
                      nonce: Date.now(),
                    })
                  }
                >
                  <div className="component-event-row">
                    <strong>{ev.action}</strong>
                    <span className="muted-text">{ev.level}</span>
                  </div>
                  <small className="muted-text">
                    {new Date(ev.timestamp).toLocaleTimeString('pl-PL')} · {ev.outcome}
                  </small>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </details>
  );
}
