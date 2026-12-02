import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Clock,
  Copy,
  Download,
  ExternalLink,
  FileJson,
  FileSpreadsheet,
  Filter,
  GitBranch,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  AuditChainVerifyReport,
  ComponentNode,
  EventCorrelationResponse,
  EventExplorerItem,
  EventExplorerMeta,
  EventExplorerPreset,
  EventExplorerQueryParams,
  EventSortOrder,
  EventTab,
  NamedEntity,
  SnapshotSummary,
} from '../types/infratwin';
import { downloadTextFile } from '../utils/format';

interface EventExplorerTabProps {
  projects: NamedEntity[];
  activeProjectId: string;
  components: ComponentNode[];
  snapshots: SnapshotSummary[];
  preset?: EventExplorerPreset | null;
  onSelectProject: (projectId: string) => void;
  onFocusComponent: (componentId: string, projectId?: string | null) => void;
  onLoadSnapshot: (snapshotId: string, projectId?: string | null) => void;
}

const TAB_META: Record<EventTab, { label: string; subtitle: string }> = {
  technical: {
    label: 'Techniczne',
    subtitle: 'Zdarzenia API, workera, modelu, grafu, symulacji i integracji (structured_events)',
  },
  security: {
    label: 'Bezpieczenstwo',
    subtitle: 'Uwierzytelnianie, odmowy RBAC, alerty anty-spoofingowe i guardy bezpieczenstwa',
  },
  audit: {
    label: 'Audyt (SHA-256)',
    subtitle: 'Niezmienny dziennik audytu append-only z lancuchem hashy (wymaga audit:read)',
  },
};

const TIME_PRESETS: Array<{ key: string; label: string; minutes: number | null }> = [
  { key: 'all', label: 'Wszystkie', minutes: null },
  { key: '15m', label: '15 min', minutes: 15 },
  { key: '1h', label: '1 godz.', minutes: 60 },
  { key: '24h', label: '24 godz.', minutes: 60 * 24 },
  { key: '7d', label: '7 dni', minutes: 60 * 24 * 7 },
];

const AUTO_REFRESH_OPTIONS: Array<{ value: number; label: string }> = [
  { value: 0, label: 'Auto-odswiezanie: Wyl.' },
  { value: 5000, label: 'Co 5 s' },
  { value: 15000, label: 'Co 15 s' },
  { value: 30000, label: 'Co 30 s' },
];

const FILTER_DEBOUNCE_MS = 400;

function isAbortError(err: unknown): boolean {
  return (
    (err instanceof DOMException && err.name === 'AbortError') ||
    (typeof err === 'object' &&
      err !== null &&
      'name' in err &&
      (err as { name?: string }).name === 'AbortError')
  );
}

function isRetryable503Error(err: unknown): { retry: boolean; delayMs: number } {
  if (typeof err === 'object' && err !== null && 'status' in err) {
    const status = (err as { status?: number }).status;
    if (status === 503) {
      const sec = (err as { retryAfterSeconds?: number }).retryAfterSeconds ?? 1;
      return { retry: true, delayMs: Math.min(Math.max(Math.round(sec * 1000), 100), 3000) };
    }
  }
  return { retry: false, delayMs: 0 };
}

function sleepAbortable(ms: number, signal: AbortSignal): Promise<boolean> {
  if (signal.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const onAbort = () => {
      window.clearTimeout(timer);
      resolve(false);
    };
    const timer = window.setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

function levelBadgeClass(level: string): string {
  const up = level.toUpperCase();
  if (up === 'CRITICAL' || up === 'ERROR') return 'ev-badge ev-badge-err';
  if (up === 'WARNING') return 'ev-badge ev-badge-warn';
  if (up === 'DEBUG' || up === 'TRACE') return 'ev-badge ev-badge-muted';
  return 'ev-badge ev-badge-info';
}

function outcomeBadgeClass(outcome: string): string {
  const low = outcome.toLowerCase();
  if (low === 'denied' || low === 'failure' || low === 'error') return 'ev-badge ev-badge-err';
  if (low === 'partial' || low === 'skipped') return 'ev-badge ev-badge-warn';
  return 'ev-badge ev-badge-ok';
}

function formatUtcDisplay(ts: string): string {
  const dt = new Date(ts);
  if (Number.isNaN(dt.getTime())) return ts;
  return dt.toLocaleString('pl-PL', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function toDatetimeLocalInput(iso: string): string {
  if (!iso) return '';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}

export function EventExplorerTab({
  projects,
  activeProjectId,
  components,
  snapshots,
  preset,
  onSelectProject,
  onFocusComponent,
  onLoadSnapshot,
}: EventExplorerTabProps) {
  const [meta, setMeta] = useState<EventExplorerMeta | null>(null);
  const [tab, setTab] = useState<EventTab>('technical');
  const [timePreset, setTimePreset] = useState<string>('all');
  const [fromTime, setFromTime] = useState<string>('');
  const [toTime, setToTime] = useState<string>('');
  const [level, setLevel] = useState<string>('');
  const [category, setCategory] = useState<string>('');
  const [outcome, setOutcome] = useState<string>('');
  const [actorId, setActorId] = useState<string>('');
  const [projectId, setProjectId] = useState<string>(activeProjectId || '');
  const [componentId, setComponentId] = useState<string>('');
  const [correlationFilter, setCorrelationFilter] = useState<string>('');
  const [searchText, setSearchText] = useState<string>('');
  const [debouncedActorId, setDebouncedActorId] = useState<string>('');
  const [debouncedComponentId, setDebouncedComponentId] = useState<string>('');
  const [debouncedCorrelationFilter, setDebouncedCorrelationFilter] = useState<string>('');
  const [debouncedSearchText, setDebouncedSearchText] = useState<string>('');
  const [order, setOrder] = useState<EventSortOrder>('desc');
  const [pageSize, setPageSize] = useState<number>(50);
  const [autoRefreshMs, setAutoRefreshMs] = useState<number>(0);

  // Cursor stack: cursorStack[i] is the cursor used to load page (i + 1). Page 1 has cursor undefined.
  const [cursorStack, setCursorStack] = useState<Array<string | undefined>>([undefined]);
  const [pageIndex, setPageIndex] = useState<number>(0);
  const [items, setItems] = useState<EventExplorerItem[]>([]);
  const [totalCount, setTotalCount] = useState<number>(0);
  const [totalCountCapped, setTotalCountCapped] = useState<boolean>(false);
  const [hasMore, setHasMore] = useState<boolean>(false);
  const [nextCursor, setNextCursor] = useState<string | null>(null);

  const [selectedEvent, setSelectedEvent] = useState<EventExplorerItem | null>(null);
  const [showRawJson, setShowRawJson] = useState<boolean>(false);
  const [timeline, setTimeline] = useState<EventCorrelationResponse | null>(null);
  const [timelineLoading, setTimelineLoading] = useState<boolean>(false);
  const [verifyReport, setVerifyReport] = useState<AuditChainVerifyReport | null>(null);
  const [verifying, setVerifying] = useState<boolean>(false);

  const [loading, setLoading] = useState<boolean>(false);
  const [exporting, setExporting] = useState<boolean>(false);
  const [error, setError] = useState<string>('');
  const [notice, setNotice] = useState<string>('');
  const [lastRefreshedAt, setLastRefreshedAt] = useState<string>('');

  const appliedPresetRef = useRef<number | null>(null);
  const eventsReqSeqRef = useRef<number>(0);
  const eventsAbortRef = useRef<AbortController | null>(null);
  const eventsInFlightRef = useRef<boolean>(false);
  const detailReqSeqRef = useRef<number>(0);
  const detailAbortRef = useRef<AbortController | null>(null);
  const timelineReqSeqRef = useRef<number>(0);
  const timelineAbortRef = useRef<AbortController | null>(null);

  // Cleanup any in-flight requests on unmount
  useEffect(() => {
    return () => {
      eventsAbortRef.current?.abort();
      detailAbortRef.current?.abort();
      timelineAbortRef.current?.abort();
      eventsReqSeqRef.current += 1;
      detailReqSeqRef.current += 1;
      timelineReqSeqRef.current += 1;
      eventsInFlightRef.current = false;
    };
  }, []);

  // Debounce free-text filter inputs (400 ms) to prevent audit.read floods and excess API churn.
  useEffect(() => {
    if (
      debouncedSearchText === searchText &&
      debouncedActorId === actorId &&
      debouncedComponentId === componentId &&
      debouncedCorrelationFilter === correlationFilter
    ) {
      return;
    }
    const timer = window.setTimeout(() => {
      setDebouncedSearchText(searchText);
      setDebouncedActorId(actorId);
      setDebouncedComponentId(componentId);
      setDebouncedCorrelationFilter(correlationFilter);
      setCursorStack([undefined]);
      setPageIndex(0);
    }, FILTER_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [
    searchText,
    actorId,
    componentId,
    correlationFilter,
    debouncedSearchText,
    debouncedActorId,
    debouncedComponentId,
    debouncedCorrelationFilter,
  ]);

  // Sync preset navigation (e.g. jump from PropertiesPanel component logs or PlatformSecurityModal)
  useEffect(() => {
    if (!preset || appliedPresetRef.current === preset.nonce) return;
    appliedPresetRef.current = preset.nonce;
    if (preset.tab) setTab(preset.tab);
    if (preset.projectId !== undefined) setProjectId(preset.projectId);
    if (preset.componentId !== undefined) {
      setComponentId(preset.componentId);
      setDebouncedComponentId(preset.componentId);
    }
    if (preset.correlationId !== undefined) {
      setCorrelationFilter(preset.correlationId);
      setDebouncedCorrelationFilter(preset.correlationId);
    }
    if (preset.q !== undefined) {
      setSearchText(preset.q);
      setDebouncedSearchText(preset.q);
    }
    detailAbortRef.current?.abort();
    detailReqSeqRef.current += 1;
    timelineAbortRef.current?.abort();
    timelineReqSeqRef.current += 1;
    setCursorStack([undefined]);
    setPageIndex(0);
    setSelectedEvent(null);
    setTimeline(null);
    setTimelineLoading(false);
  }, [preset]);

  useEffect(() => {
    void api
      .getEventExplorerMeta()
      .then((res) => setMeta(res))
      .catch(() => {
        // Keep safe defaults if metadata call fails transiently
      });
  }, []);

  const activeFilters = useMemo<EventExplorerQueryParams>(() => {
    let resolvedFrom = fromTime ? new Date(fromTime).toISOString() : undefined;
    if (timePreset !== 'all' && !fromTime) {
      const match = TIME_PRESETS.find((p) => p.key === timePreset);
      if (match && match.minutes !== null) {
        resolvedFrom = new Date(Date.now() - match.minutes * 60_000).toISOString();
      }
    }
    const resolvedTo = toTime ? new Date(toTime).toISOString() : undefined;
    return {
      tab,
      from_time: resolvedFrom,
      to_time: resolvedTo,
      level: level || undefined,
      category: category || undefined,
      outcome: outcome || undefined,
      actor_id: debouncedActorId.trim() || undefined,
      project_id: projectId || undefined,
      component_id: debouncedComponentId.trim() || undefined,
      correlation_id: debouncedCorrelationFilter.trim() || undefined,
      q: debouncedSearchText.trim() || undefined,
      order,
      limit: pageSize,
    };
  }, [
    tab,
    timePreset,
    fromTime,
    toTime,
    level,
    category,
    outcome,
    debouncedActorId,
    projectId,
    debouncedComponentId,
    debouncedCorrelationFilter,
    debouncedSearchText,
    order,
    pageSize,
  ]);

  const currentCursor = cursorStack[pageIndex];

  const loadEvents = useCallback(
    async (opts?: { silent?: boolean; autoRefresh?: boolean }) => {
      if (opts?.autoRefresh && eventsInFlightRef.current) return;

      eventsAbortRef.current?.abort();
      const controller = new AbortController();
      eventsAbortRef.current = controller;
      const seq = ++eventsReqSeqRef.current;
      eventsInFlightRef.current = true;

      if (!opts?.silent) setLoading(true);
      setError('');
      try {
        let res;
        try {
          res = await api.listEvents(
            {
              ...activeFilters,
              cursor: currentCursor,
            },
            { signal: controller.signal }
          );
        } catch (firstErr) {
          const retryInfo = isRetryable503Error(firstErr);
          if (
            activeFilters.tab === 'audit' &&
            retryInfo.retry &&
            seq === eventsReqSeqRef.current &&
            !controller.signal.aborted
          ) {
            const okToRetry = await sleepAbortable(retryInfo.delayMs, controller.signal);
            if (!okToRetry || seq !== eventsReqSeqRef.current) return;
            res = await api.listEvents(
              {
                ...activeFilters,
                cursor: currentCursor,
              },
              { signal: controller.signal }
            );
          } else {
            throw firstErr;
          }
        }
        if (seq !== eventsReqSeqRef.current || controller.signal.aborted) return;
        setItems(res.items);
        setTotalCount(res.total_count);
        setTotalCountCapped(Boolean(res.total_count_capped));
        setHasMore(res.has_more);
        setNextCursor(res.next_cursor);
        setLastRefreshedAt(new Date().toLocaleTimeString('pl-PL'));
      } catch (e) {
        if (seq !== eventsReqSeqRef.current || controller.signal.aborted || isAbortError(e)) return;
        setItems([]);
        setTotalCount(0);
        setTotalCountCapped(false);
        setHasMore(false);
        setNextCursor(null);
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (seq === eventsReqSeqRef.current) {
          eventsInFlightRef.current = false;
          if (!opts?.silent) setLoading(false);
        }
      }
    },
    [activeFilters, currentCursor]
  );

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  // Controlled auto-refresh: disabled on Audit tab, runs only on page 1 when document is visible,
  // and skips ticks while a request is already in-flight.
  useEffect(() => {
    if (!autoRefreshMs || pageIndex > 0 || tab === 'audit') return;
    const id = window.setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
      if (eventsInFlightRef.current) return;
      void loadEvents({ silent: true, autoRefresh: true });
    }, autoRefreshMs);
    return () => window.clearInterval(id);
  }, [autoRefreshMs, pageIndex, tab, loadEvents]);

  const resetPagination = () => {
    setCursorStack([undefined]);
    setPageIndex(0);
  };

  const flushTextFiltersNow = () => {
    const changed =
      debouncedSearchText !== searchText ||
      debouncedActorId !== actorId ||
      debouncedComponentId !== componentId ||
      debouncedCorrelationFilter !== correlationFilter;
    if (changed) {
      setDebouncedSearchText(searchText);
      setDebouncedActorId(actorId);
      setDebouncedComponentId(componentId);
      setDebouncedCorrelationFilter(correlationFilter);
      resetPagination();
    }
  };

  const handleSelectTab = (nextTab: EventTab) => {
    detailAbortRef.current?.abort();
    detailReqSeqRef.current += 1;
    timelineAbortRef.current?.abort();
    timelineReqSeqRef.current += 1;
    setTab(nextTab);
    setCategory('');
    setOutcome('');
    setSelectedEvent(null);
    setTimeline(null);
    setTimelineLoading(false);
    setVerifyReport(null);
    resetPagination();
  };

  const handleTimePreset = (key: string) => {
    setTimePreset(key);
    const match = TIME_PRESETS.find((p) => p.key === key);
    if (!match || match.minutes === null) {
      setFromTime('');
      setToTime('');
    } else {
      const start = new Date(Date.now() - match.minutes * 60_000).toISOString();
      setFromTime(toDatetimeLocalInput(start));
      setToTime('');
    }
    resetPagination();
  };

  const handleClearFilters = () => {
    setTimePreset('all');
    setFromTime('');
    setToTime('');
    setLevel('');
    setCategory('');
    setOutcome('');
    setActorId('');
    setDebouncedActorId('');
    setProjectId(activeProjectId || '');
    setComponentId('');
    setDebouncedComponentId('');
    setCorrelationFilter('');
    setDebouncedCorrelationFilter('');
    setSearchText('');
    setDebouncedSearchText('');
    setOrder('desc');
    resetPagination();
  };

  const copyId = (label: string, value: string | null | undefined) => {
    if (!value) return;
    void navigator.clipboard?.writeText(value);
    setNotice(`Skopiowano ${label}: ${value}`);
  };

  const handleOpenTimeline = async (corrId: string) => {
    timelineAbortRef.current?.abort();
    const controller = new AbortController();
    timelineAbortRef.current = controller;
    const seq = ++timelineReqSeqRef.current;

    setTimelineLoading(true);
    setError('');
    try {
      const res = await api.getCorrelatedEvents(corrId, 200, { signal: controller.signal });
      if (seq !== timelineReqSeqRef.current || controller.signal.aborted) return;
      setTimeline(res);
    } catch (e) {
      if (seq !== timelineReqSeqRef.current || controller.signal.aborted || isAbortError(e)) return;
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (seq === timelineReqSeqRef.current) {
        setTimelineLoading(false);
      }
    }
  };

  const handleInspectEvent = async (item: EventExplorerItem) => {
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    const seq = ++detailReqSeqRef.current;

    setSelectedEvent(item);
    try {
      const fresh = await api.getEventDetail(item.event_id, { signal: controller.signal });
      if (seq !== detailReqSeqRef.current || controller.signal.aborted) return;
      setSelectedEvent(fresh);
    } catch {
      // Keep already-loaded row if single lookup fails or is superseded
    }
  };

  const handleExport = async (format: 'json' | 'csv') => {
    setExporting(true);
    setError('');
    setNotice('');
    try {
      const content = await api.exportEvents(format, {
        ...activeFilters,
        actor_id: actorId.trim() || undefined,
        component_id: componentId.trim() || undefined,
        correlation_id: correlationFilter.trim() || undefined,
        q: searchText.trim() || undefined,
        limit: 1000,
      });
      const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      const mime = format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8';
      downloadTextFile(`infratwin-events-${tab}-${stamp}.${format}`, content, mime);
      setNotice(`Wyeksportowano zdarzenia (${tab}, ${format.toUpperCase()}) z zachowaniem zakresu RBAC.`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setExporting(false);
    }
  };

  const handleVerifyAuditChain = async () => {
    setVerifying(true);
    setError('');
    try {
      const rep = await api.verifyAuditChain();
      setVerifyReport(rep);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setVerifying(false);
    }
  };

  const handleNextPage = () => {
    if (!hasMore || !nextCursor) return;
    setCursorStack((prev) => [...prev.slice(0, pageIndex + 1), nextCursor]);
    setPageIndex((p) => p + 1);
  };

  const handlePrevPage = () => {
    if (pageIndex === 0) return;
    setPageIndex((p) => Math.max(0, p - 1));
  };

  const projectName = (pidVal: string | null) => {
    if (!pidVal) return 'Globalny';
    return projects.find((p) => p.id === pidVal)?.name ?? pidVal.slice(0, 8);
  };

  const availableCategories = meta?.categories?.[tab] ?? [];
  const availableOutcomes = meta?.outcomes?.[tab] ?? [];
  const availableLevels = meta?.levels ?? ['TRACE', 'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'];
  const auditAllowed = meta ? meta.tabs.audit : true;

  return (
    <section className="event-explorer-page" aria-label="Event Explorer">
      <div className="event-explorer-header">
        <div>
          <h2>
            <Terminal size={17} /> Event Explorer - logi techniczne, bezpieczenstwa i audytu
          </h2>
          <p className="muted-text">{TAB_META[tab].subtitle}</p>
        </div>

        <div className="event-explorer-header-actions">
          <select
            aria-label="Auto-odswiezanie"
            value={tab === 'audit' ? 0 : autoRefreshMs}
            disabled={tab === 'audit'}
            title={
              tab === 'audit'
                ? 'Auto-odswiezanie jest wylaczone na zakladce Audyt (ochrona przed powodzią wpisow audit.read)'
                : 'Interwal automatycznego odswiezania (strona 1)'
            }
            onChange={(e) => setAutoRefreshMs(Number(e.target.value))}
          >
            {AUTO_REFRESH_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <button
            type="button"
            className="btn-xs"
            disabled={loading}
            onClick={() => {
              flushTextFiltersNow();
              void loadEvents();
            }}
            title="Odswiez liste zdarzen"
          >
            <RefreshCw size={13} /> Odswiez
          </button>

          <button
            type="button"
            className="btn-xs"
            disabled={exporting}
            onClick={() => void handleExport('json')}
            title="Eksportuj aktualnie przefiltrowane zdarzenia do JSON (z redakcja sekretow i zakresem RBAC)"
          >
            <FileJson size={13} /> Eksport JSON
          </button>

          <button
            type="button"
            className="btn-xs"
            disabled={exporting}
            onClick={() => void handleExport('csv')}
            title="Eksportuj aktualnie przefiltrowane zdarzenia do CSV (ochrona przed formulami CSV)"
          >
            <FileSpreadsheet size={13} /> Eksport CSV
          </button>
        </div>
      </div>

      {/* Dedicated Technical / Security / Audit Tabs */}
      <div className="event-explorer-tabs" role="tablist" aria-label="Zakladki Event Explorer">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'technical'}
          className={`ev-tab-btn${tab === 'technical' ? ' active' : ''}`}
          onClick={() => handleSelectTab('technical')}
        >
          <Activity size={14} /> {TAB_META.technical.label}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'security'}
          className={`ev-tab-btn${tab === 'security' ? ' active' : ''}`}
          onClick={() => handleSelectTab('security')}
        >
          <ShieldAlert size={14} /> {TAB_META.security.label}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'audit'}
          className={`ev-tab-btn${tab === 'audit' ? ' active' : ''}`}
          onClick={() => handleSelectTab('audit')}
        >
          {auditAllowed ? <ShieldCheck size={14} /> : <Lock size={14} />} {TAB_META.audit.label}
        </button>

        {tab === 'audit' && (
          <button
            type="button"
            className="btn-xs"
            style={{ marginLeft: 'auto' }}
            disabled={verifying}
            onClick={() => void handleVerifyAuditChain()}
          >
            <ShieldCheck size={13} /> {verifying ? 'Weryfikacja...' : 'Zweryfikuj lancuch SHA-256'}
          </button>
        )}
      </div>

      {verifyReport && tab === 'audit' && (
        <div
          className={`event-explorer-banner ${verifyReport.valid ? 'ev-banner-ok' : 'ev-banner-err'}`}
          role="status"
        >
          <strong>
            {verifyReport.valid
              ? `Lancuch audytu spojny (${verifyReport.checked_count} wpisow, checkpointow: ${verifyReport.checkpoint_count})`
              : `Wykryto naruszenie spojnosci lancucha audytu (${verifyReport.issues.length} problemow)`}
          </strong>
          <code>head: {verifyReport.head_hash.slice(0, 16)}...</code>
          <button type="button" className="btn-xs" onClick={() => setVerifyReport(null)}>
            <X size={12} />
          </button>
        </div>
      )}

      {error && (
        <div className="event-explorer-banner ev-banner-err" role="alert">
          <span>{error}</span>
          <button type="button" className="btn-xs" onClick={() => setError('')}>
            <X size={12} />
          </button>
        </div>
      )}

      {notice && (
        <div className="event-explorer-banner ev-banner-ok" role="status">
          <span>{notice}</span>
          <button type="button" className="btn-xs" onClick={() => setNotice('')}>
            <X size={12} />
          </button>
        </div>
      )}

      {/* Filter Bar */}
      <div className="event-explorer-filters">
        <div className="ev-filter-row">
          <div className="ev-search-box">
            <Search size={13} />
            <input
              type="text"
              aria-label="Szukaj po pelnym ID lub akcji"
              placeholder="Szukaj po pelnym event_id / correlation_id / request_id / akcji..."
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') flushTextFiltersNow();
              }}
            />
          </div>

          <select
            aria-label="Projekt"
            value={projectId}
            onChange={(e) => {
              setProjectId(e.target.value);
              resetPagination();
            }}
          >
            <option value="">Wszystkie dostepne projekty</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                Projekt: {p.name}
              </option>
            ))}
          </select>

          <select
            aria-label="Poziom"
            value={level}
            onChange={(e) => {
              setLevel(e.target.value);
              resetPagination();
            }}
          >
            <option value="">Wszystkie poziomy</option>
            {availableLevels.map((lvl) => (
              <option key={lvl} value={lvl}>
                {lvl}
              </option>
            ))}
          </select>

          <select
            aria-label="Kategoria"
            value={category}
            onChange={(e) => {
              setCategory(e.target.value);
              resetPagination();
            }}
          >
            <option value="">Wszystkie kategorie</option>
            {availableCategories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>

          <select
            aria-label="Wynik"
            value={outcome}
            onChange={(e) => {
              setOutcome(e.target.value);
              resetPagination();
            }}
          >
            <option value="">Wszystkie wyniki</option>
            {availableOutcomes.map((out) => (
              <option key={out} value={out}>
                {out}
              </option>
            ))}
          </select>
        </div>

        <div className="ev-filter-row">
          <input
            type="text"
            aria-label="Uzytkownik lub agent"
            placeholder="Uzytkownik / agent (actor_id)"
            value={actorId}
            onChange={(e) => setActorId(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') flushTextFiltersNow();
            }}
          />

          <input
            type="text"
            list="ev-component-options"
            aria-label="Komponent"
            placeholder="Komponent (component_id)"
            value={componentId}
            onChange={(e) => setComponentId(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') flushTextFiltersNow();
            }}
          />
          <datalist id="ev-component-options">
            {components.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </datalist>

          <input
            type="text"
            aria-label="Correlation ID"
            placeholder="Filtr correlation_id"
            value={correlationFilter}
            onChange={(e) => setCorrelationFilter(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') flushTextFiltersNow();
            }}
          />

          <div className="ev-time-presets" role="group" aria-label="Zakres czasu">
            <Clock size={12} />
            {TIME_PRESETS.map((tp) => (
              <button
                key={tp.key}
                type="button"
                className={`btn-xs${timePreset === tp.key ? ' btn-active' : ''}`}
                onClick={() => handleTimePreset(tp.key)}
              >
                {tp.label}
              </button>
            ))}
          </div>

          <input
            type="datetime-local"
            aria-label="Czas od"
            value={fromTime}
            onChange={(e) => {
              setTimePreset('custom');
              setFromTime(e.target.value);
              resetPagination();
            }}
          />
          <input
            type="datetime-local"
            aria-label="Czas do"
            value={toTime}
            onChange={(e) => {
              setTimePreset('custom');
              setToTime(e.target.value);
              resetPagination();
            }}
          />

          <select
            aria-label="Kolejnosc"
            value={order}
            onChange={(e) => {
              setOrder(e.target.value as EventSortOrder);
              resetPagination();
            }}
          >
            <option value="desc">Najnowsze najpierw</option>
            <option value="asc">Chronologicznie (najstarsze)</option>
          </select>

          <select
            aria-label="Liczba na strone"
            value={pageSize}
            onChange={(e) => {
              setPageSize(Number(e.target.value));
              resetPagination();
            }}
          >
            <option value={25}>25 / str.</option>
            <option value={50}>50 / str.</option>
            <option value={100}>100 / str.</option>
          </select>

          <button type="button" className="btn-xs" onClick={handleClearFilters}>
            <Filter size={12} /> Wyczysc
          </button>
        </div>
      </div>

      {/* Main split view: Events Table + Detail/Timeline Drawer */}
      <div className="event-explorer-body">
        <div className="event-explorer-table-wrap">
          <div className="event-explorer-meta-bar">
            <span>
              Strona <strong>{pageIndex + 1}</strong> · Wyswietlono <strong>{items.length}</strong> z{' '}
              <strong>{totalCountCapped ? `${totalCount}+` : totalCount}</strong> zdarzen
              {lastRefreshedAt ? ` · Ostatnie odswiezenie: ${lastRefreshedAt}` : ''}
              {tab === 'audit' && autoRefreshMs > 0
                ? ' (auto-odswiezanie wylaczone na zakladce Audyt)'
                : autoRefreshMs > 0 && pageIndex > 0
                  ? ' (auto-odswiezanie wstrzymane na stronie > 1)'
                  : ''}
            </span>
            <div className="ev-pagination-controls">
              <button
                type="button"
                className="btn-xs"
                disabled={pageIndex === 0 || loading}
                onClick={handlePrevPage}
              >
                <ChevronLeft size={13} /> Poprzednia
              </button>
              <button
                type="button"
                className="btn-xs"
                disabled={!hasMore || !nextCursor || loading}
                onClick={handleNextPage}
              >
                Nastepna <ChevronRight size={13} />
              </button>
            </div>
          </div>

          <table className="data-table event-explorer-table">
            <thead>
              <tr>
                <th>Czas (UTC/lok.)</th>
                <th>Poziom</th>
                <th>Kategoria</th>
                <th>Akcja</th>
                <th>Wynik</th>
                <th>Aktor</th>
                <th>Projekt / Zasob</th>
                <th>Korelacja</th>
              </tr>
            </thead>
            <tbody>
              {loading && items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="muted-text">
                    Ladowanie zdarzen...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="muted-text">
                    Brak zdarzen dla wybranych filtrow.
                  </td>
                </tr>
              ) : (
                items.map((ev) => {
                  const isSel = selectedEvent?.event_id === ev.event_id;
                  return (
                    <tr
                      key={`${ev.source_store}-${ev.event_id}`}
                      className={isSel ? 'ev-row-selected' : 'ev-row-clickable'}
                      onClick={() => void handleInspectEvent(ev)}
                    >
                      <td className="ev-cell-mono">{formatUtcDisplay(ev.timestamp)}</td>
                      <td>
                        <span className={levelBadgeClass(ev.level)}>{ev.level}</span>
                      </td>
                      <td>
                        <code>{ev.category}</code>
                      </td>
                      <td>
                        <strong>{ev.action}</strong>
                        {ev.duration_ms !== null && (
                          <small className="muted-text"> ({ev.duration_ms.toFixed(1)} ms)</small>
                        )}
                        {ev.chain_seq !== null && (
                          <small className="muted-text"> #{ev.chain_seq}</small>
                        )}
                      </td>
                      <td>
                        <span className={outcomeBadgeClass(ev.outcome)}>{ev.outcome}</span>
                      </td>
                      <td>
                        <span>{ev.actor_name || ev.actor_id || '-'}</span>
                        {ev.actor_type && <small className="muted-text"> ({ev.actor_type})</small>}
                      </td>
                      <td>
                        <span>{projectName(ev.project_id)}</span>
                        {ev.component_id && (
                          <div className="muted-text" style={{ fontSize: 11 }}>
                            comp: <code>{ev.component_id}</code>
                          </div>
                        )}
                        {ev.snapshot_id && (
                          <div className="muted-text" style={{ fontSize: 11 }}>
                            snap: <code>{ev.snapshot_id.slice(0, 8)}</code>
                          </div>
                        )}
                      </td>
                      <td>
                        {ev.correlation_id ? (
                          <button
                            type="button"
                            className="btn-xs"
                            title={`Otworz os czasu korelacji: ${ev.correlation_id}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleOpenTimeline(ev.correlation_id!);
                            }}
                          >
                            <GitBranch size={11} /> {ev.correlation_id.slice(0, 8)}
                          </button>
                        ) : (
                          <span className="muted-text">-</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Side Drawer: Selected Event Details + Raw JSON + Correlation Timeline */}
        {(selectedEvent || timeline) && (
          <aside className="event-explorer-drawer" aria-label="Szczegoly zdarzenia">
            {selectedEvent && (
              <div className="ev-detail-card">
                <div className="ev-detail-head">
                  <div>
                    <span className={levelBadgeClass(selectedEvent.level)}>{selectedEvent.level}</span>{' '}
                    <span className={outcomeBadgeClass(selectedEvent.outcome)}>{selectedEvent.outcome}</span>
                    <h3>{selectedEvent.action}</h3>
                    <small className="muted-text">
                      {selectedEvent.timestamp} · {selectedEvent.module} ({selectedEvent.source})
                    </small>
                  </div>
                  <button
                    type="button"
                    className="btn-xs"
                    aria-label="Zamknij szczegoly"
                    onClick={() => {
                      detailAbortRef.current?.abort();
                      detailReqSeqRef.current += 1;
                      setSelectedEvent(null);
                    }}
                  >
                    <X size={13} />
                  </button>
                </div>

                {/* Copyable Full Identifiers */}
                <div className="ev-id-grid">
                  {(
                    [
                      ['event_id', selectedEvent.event_id],
                      ['correlation_id', selectedEvent.correlation_id],
                      ['parent_event_id', selectedEvent.parent_event_id],
                      ['request_id', selectedEvent.request_id],
                      ['operation_id', selectedEvent.operation_id],
                      ['trace_id', selectedEvent.trace_id],
                      ['event_hash', selectedEvent.event_hash],
                    ] as Array<[string, string | null]>
                  )
                    .filter(([, v]) => Boolean(v))
                    .map(([label, val]) => (
                      <div key={label} className="ev-id-row">
                        <span>{label}</span>
                        <code title={val!}>{val}</code>
                        <button
                          type="button"
                          className="btn-xs"
                          aria-label={`Kopiuj ${label}`}
                          title={`Kopiuj pelny ${label}`}
                          onClick={() => copyId(label, val)}
                        >
                          <Copy size={11} />
                        </button>
                      </div>
                    ))}
                </div>

                {/* Deep-links to Project, Component, Snapshot, Change */}
                <div className="ev-links-row">
                  {selectedEvent.project_id && (
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => onSelectProject(selectedEvent.project_id!)}
                    >
                      <ExternalLink size={11} /> Projekt: {projectName(selectedEvent.project_id)}
                    </button>
                  )}
                  {selectedEvent.component_id && (
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => onFocusComponent(selectedEvent.component_id!, selectedEvent.project_id)}
                    >
                      <ExternalLink size={11} /> Komponent: {selectedEvent.component_id}
                    </button>
                  )}
                  {selectedEvent.snapshot_id && (
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => onLoadSnapshot(selectedEvent.snapshot_id!, selectedEvent.project_id)}
                    >
                      <ExternalLink size={11} /> Snapshot:{' '}
                      {snapshots.find((s) => s.id === selectedEvent.snapshot_id)?.name ??
                        selectedEvent.snapshot_id.slice(0, 8)}
                    </button>
                  )}
                  {selectedEvent.change_id && (
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => copyId('change_id', selectedEvent.change_id)}
                    >
                      <Copy size={11} /> Zmiana: {selectedEvent.change_id}
                    </button>
                  )}
                  {selectedEvent.correlation_id && (
                    <button
                      type="button"
                      className="btn-xs btn-primary"
                      disabled={timelineLoading}
                      onClick={() => void handleOpenTimeline(selectedEvent.correlation_id!)}
                    >
                      <GitBranch size={11} /> Powiazane (correlation_id)
                    </button>
                  )}
                </div>

                {selectedEvent.error && (
                  <div className="ev-error-box">
                    <strong>{selectedEvent.error.type}</strong>: {selectedEvent.error.message}
                  </div>
                )}

                <div className="ev-json-controls">
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() => setShowRawJson((v) => !v)}
                  >
                    <Download size={11} /> {showRawJson ? 'Ukryj surowy JSON' : 'Pokaz surowy JSON'}
                  </button>
                  <button
                    type="button"
                    className="btn-xs"
                    onClick={() => copyId('JSON zdarzenia', JSON.stringify(selectedEvent, null, 2))}
                  >
                    <Copy size={11} /> Kopiuj JSON
                  </button>
                </div>

                {showRawJson ? (
                  <pre className="ev-json-pre">{JSON.stringify(selectedEvent, null, 2)}</pre>
                ) : (
                  <pre className="ev-json-pre">
                    {JSON.stringify(
                      {
                        details: selectedEvent.details,
                        ...(selectedEvent.before_ref ? { before_ref: selectedEvent.before_ref } : {}),
                        ...(selectedEvent.after_ref ? { after_ref: selectedEvent.after_ref } : {}),
                      },
                      null,
                      2
                    )}
                  </pre>
                )}
              </div>
            )}

            {/* Chronological Correlated Events Timeline */}
            {timeline && (
              <div className="ev-timeline-card">
                <div className="ev-detail-head">
                  <div>
                    <h3>
                      <GitBranch size={14} /> Os czasu korelacji (
                      {timeline.total_count_capped ? `${timeline.total_count}+` : timeline.total_count})
                    </h3>
                    <small className="muted-text">
                      <code>{timeline.correlation_id}</code>
                      {timeline.truncated ? ' (przycieto do limitu)' : ''}
                    </small>
                  </div>
                  <div style={{ display: 'flex', gap: 4 }}>
                    <button
                      type="button"
                      className="btn-xs"
                      onClick={() => {
                        setCorrelationFilter(timeline.correlation_id);
                        setDebouncedCorrelationFilter(timeline.correlation_id);
                        resetPagination();
                      }}
                    >
                      Filtruj tabele
                    </button>
                    <button
                      type="button"
                      className="btn-xs"
                      aria-label="Zamknij os czasu"
                      onClick={() => {
                        timelineAbortRef.current?.abort();
                        timelineReqSeqRef.current += 1;
                        setTimeline(null);
                        setTimelineLoading(false);
                      }}
                    >
                      <X size={13} />
                    </button>
                  </div>
                </div>

                <ol className="ev-timeline-list">
                  {timeline.items.map((ev) => (
                    <li
                      key={`tl-${ev.source_store}-${ev.event_id}`}
                      className={
                        selectedEvent?.event_id === ev.event_id
                          ? 'ev-timeline-item active'
                          : 'ev-timeline-item'
                      }
                      onClick={() => setSelectedEvent(ev)}
                    >
                      <div className="ev-timeline-row-top">
                        <span className="ev-offset-pill">
                          +{typeof ev.offset_ms === 'number' ? ev.offset_ms.toFixed(1) : '0.0'} ms
                        </span>
                        <span className={levelBadgeClass(ev.level)}>{ev.tab}</span>
                        <strong>{ev.action}</strong>
                        <span className={outcomeBadgeClass(ev.outcome)}>{ev.outcome}</span>
                      </div>
                      <div className="ev-timeline-row-sub">
                        <span>{ev.source}</span>
                        <span>{ev.module}</span>
                        <code>{ev.event_id.slice(0, 8)}</code>
                      </div>
                    </li>
                  ))}
                </ol>
              </div>
            )}
          </aside>
        )}
      </div>
    </section>
  );
}
