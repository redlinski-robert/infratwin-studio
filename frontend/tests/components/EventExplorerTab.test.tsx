import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ComponentEventsPanel } from '../../src/components/ComponentEventsPanel';
import { EventExplorerTab } from '../../src/components/EventExplorerTab';
import type { EventExplorerItem, EventExplorerResponse } from '../../src/types/infratwin';

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (err: unknown) => void;
}

function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const mockGetEventExplorerMeta = vi.fn();
const mockListEvents = vi.fn();
const mockGetEventDetail = vi.fn();
const mockGetCorrelatedEvents = vi.fn();
const mockExportEvents = vi.fn();
const mockVerifyAuditChain = vi.fn();

vi.mock('../../src/api/client', () => ({
  api: {
    getEventExplorerMeta: (...args: unknown[]) => mockGetEventExplorerMeta(...args),
    listEvents: (...args: unknown[]) => mockListEvents(...args),
    getEventDetail: (...args: unknown[]) => mockGetEventDetail(...args),
    getCorrelatedEvents: (...args: unknown[]) => mockGetCorrelatedEvents(...args),
    exportEvents: (...args: unknown[]) => mockExportEvents(...args),
    verifyAuditChain: (...args: unknown[]) => mockVerifyAuditChain(...args),
  },
}));

vi.mock('../../src/utils/format', async () => {
  const actual = await vi.importActual<typeof import('../../src/utils/format')>('../../src/utils/format');
  return {
    ...actual,
    downloadTextFile: vi.fn(),
  };
});

const SAMPLE_TECH_EVENT: EventExplorerItem = {
  id: 101,
  event_id: '11111111-2222-4333-8444-555555555555',
  schema_version: '1.0',
  timestamp: '2026-12-01T11:30:00.123456Z',
  tab: 'technical',
  source_store: 'structured_event',
  category: 'COMPONENT',
  level: 'INFO',
  module: 'infratwin.models',
  source: 'api',
  action: 'component.changed',
  outcome: 'success',
  duration_ms: 14.2,
  correlation_id: 'corr-abc123456789',
  parent_event_id: null,
  trace_id: '0123456789abcdef0123456789abcdef',
  span_id: '0123456789abcdef',
  request_id: 'req-99887766',
  session_id: null,
  operation_id: 'op-554433',
  actor_id: 'alice',
  actor_name: 'alice',
  actor_role: null,
  actor_type: 'user',
  project_id: 'proj-1',
  component_id: 'db-orders',
  change_id: 'chg-42',
  snapshot_id: 'snap-9',
  repository_id: null,
  job_id: null,
  resource_type: 'component',
  resource_id: 'db-orders',
  revision: null,
  chain_seq: null,
  event_hash: null,
  previous_event_hash: null,
  before_ref: null,
  after_ref: null,
  error: null,
  details: { change_kind: 'modified', revision: 4 },
};

const SAMPLE_AUDIT_EVENT: EventExplorerItem = {
  ...SAMPLE_TECH_EVENT,
  id: 202,
  event_id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
  tab: 'audit',
  source_store: 'audit_log',
  category: 'AUDIT',
  module: 'infratwin.audit',
  source: 'audit',
  action: 'model.save',
  outcome: 'allowed',
  actor_role: 'architect',
  chain_seq: 12,
  event_hash: 'f'.repeat(64),
  previous_event_hash: '0'.repeat(64),
};

describe('EventExplorerTab & ComponentEventsPanel (INFRA-29 / INFRA-31)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockGetEventExplorerMeta.mockResolvedValue({
      is_admin: true,
      tabs: { technical: true, security: true, audit: true },
      levels: ['TRACE', 'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'],
      categories: {
        technical: ['ACCESS', 'COMPONENT', 'GRAPH'],
        security: ['AUTHENTICATION', 'AUTHORIZATION', 'SECURITY'],
        audit: ['AUDIT'],
      },
      outcomes: {
        technical: ['success', 'failure', 'denied'],
        security: ['success', 'denied'],
        audit: ['allowed', 'denied', 'error'],
      },
    });
    mockListEvents.mockImplementation(async (params: { tab?: string; cursor?: string }) => {
      if (params?.tab === 'audit') {
        const res: EventExplorerResponse = {
          tab: 'audit',
          order: 'desc',
          limit: 50,
          total_count: 1,
          has_more: false,
          next_cursor: null,
          scope_project_ids: null,
          items: [SAMPLE_AUDIT_EVENT],
        };
        return res;
      }
      if (params?.cursor === 'cursor-page-2') {
        return {
          tab: 'technical',
          order: 'desc',
          limit: 50,
          total_count: 2,
          has_more: false,
          next_cursor: null,
          scope_project_ids: ['proj-1'],
          items: [{ ...SAMPLE_TECH_EVENT, event_id: 'page2-event-id', action: 'page2.action' }],
        };
      }
      return {
        tab: 'technical',
        order: 'desc',
        limit: 50,
        total_count: 2,
        has_more: true,
        next_cursor: 'cursor-page-2',
        scope_project_ids: ['proj-1'],
        items: [SAMPLE_TECH_EVENT],
      };
    });
    mockGetEventDetail.mockResolvedValue(SAMPLE_TECH_EVENT);
    mockGetCorrelatedEvents.mockResolvedValue({
      correlation_id: 'corr-abc123456789',
      total_count: 2,
      truncated: false,
      items: [
        { ...SAMPLE_TECH_EVENT, offset_ms: 0 },
        { ...SAMPLE_AUDIT_EVENT, offset_ms: 12.5 },
      ],
    });
    mockExportEvents.mockResolvedValue('event_id,action\n111,component.changed\n');
    mockVerifyAuditChain.mockResolvedValue({
      valid: true,
      checked_count: 12,
      first_seq: 1,
      last_seq: 12,
      head_hash: 'a'.repeat(64),
      checkpoint_count: 1,
      issues: [],
    });
  });

  it('switches tabs, inspects details/JSON, navigates to component, opens correlation timeline, paginates, and exports', async () => {
    const onSelectProject = vi.fn();
    const onFocusComponent = vi.fn();
    const onLoadSnapshot = vi.fn();

    render(
      <EventExplorerTab
        projects={[{ id: 'proj-1', name: 'Core Banking' }]}
        activeProjectId="proj-1"
        components={[
          {
            id: 'db-orders',
            name: 'Orders DB',
            type_key: 'postgresql',
            type_version: 1,
            properties: {},
            layout: { x: 0, y: 0 },
          },
        ]}
        snapshots={[{ id: 'snap-9', name: 'Release-v9', revision: 4, created_at: '2026-12-01T11:00:00Z' }]}
        onSelectProject={onSelectProject}
        onFocusComponent={onFocusComponent}
        onLoadSnapshot={onLoadSnapshot}
      />
    );

    // Wait for initial technical load
    expect(await screen.findByText('component.changed')).toBeInTheDocument();

    // Click row to inspect full details + deep-link to component & snapshot
    fireEvent.click(screen.getByText('component.changed'));
    expect(await screen.findByText('11111111-2222-4333-8444-555555555555')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Komponent: db-orders/i }));
    expect(onFocusComponent).toHaveBeenCalledWith('db-orders', 'proj-1');

    fireEvent.click(screen.getByRole('button', { name: /Snapshot: Release-v9/i }));
    expect(onLoadSnapshot).toHaveBeenCalledWith('snap-9', 'proj-1');

    // Open correlated chronological timeline
    fireEvent.click(screen.getByRole('button', { name: /Powiazane \(correlation_id\)/i }));
    expect(await screen.findByText(/Os czasu korelacji \(2\)/i)).toBeInTheDocument();
    expect(screen.getByText('+12.5 ms')).toBeInTheDocument();

    // Server-side cursor pagination preserves active project scope and passes AbortSignal
    fireEvent.click(screen.getByRole('button', { name: /Nastepna/i }));
    expect(await screen.findByText('page2.action')).toBeInTheDocument();
    expect(mockListEvents).toHaveBeenLastCalledWith(
      expect.objectContaining({ tab: 'technical', project_id: 'proj-1', cursor: 'cursor-page-2' }),
      expect.objectContaining({ signal: expect.any(AbortSignal) })
    );

    // CSV export preserves active filters & tab
    fireEvent.click(screen.getByRole('button', { name: /Eksport CSV/i }));
    await waitFor(() =>
      expect(mockExportEvents).toHaveBeenCalledWith(
        'csv',
        expect.objectContaining({ tab: 'technical', project_id: 'proj-1' })
      )
    );

    // Switch to Audit tab and run SHA-256 chain integrity verification
    fireEvent.click(screen.getByRole('tab', { name: /Audyt/i }));
    expect(await screen.findByText('model.save')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Zweryfikuj lancuch SHA-256/i }));
    expect(await screen.findByText(/Lancuch audytu spojny \(12 wpisow/i)).toBeInTheDocument();
  });

  it('shows RBAC 403 error clearly when a non-auditor tries to open Audit tab', async () => {
    mockListEvents.mockImplementation(async (params: { tab?: string }) => {
      if (params?.tab === 'audit') {
        throw new Error('Brak uprawnień (audit:read) dla tego zasobu.');
      }
      return {
        tab: 'technical',
        order: 'desc',
        limit: 50,
        total_count: 0,
        has_more: false,
        next_cursor: null,
        scope_project_ids: ['proj-1'],
        items: [],
      };
    });

    render(
      <EventExplorerTab
        projects={[{ id: 'proj-1', name: 'Core Banking' }]}
        activeProjectId="proj-1"
        components={[]}
        snapshots={[]}
        onSelectProject={vi.fn()}
        onFocusComponent={vi.fn()}
        onLoadSnapshot={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('tab', { name: /Audyt/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/audit:read/i);
  });

  it('ComponentEventsPanel lazy-loads component logs on expand and navigates to Event Explorer', async () => {
    const onOpenEventExplorer = vi.fn();

    render(
      <ComponentEventsPanel
        projectId="proj-1"
        componentId="db-orders"
        onOpenEventExplorer={onOpenEventExplorer}
      />
    );

    // Does not fetch while collapsed
    expect(mockListEvents).not.toHaveBeenCalled();

    // Expand details -> fetches component events with AbortSignal
    fireEvent.click(screen.getByText('Logi komponentu'));
    expect(await screen.findByText('component.changed')).toBeInTheDocument();
    expect(mockListEvents).toHaveBeenCalledWith(
      expect.objectContaining({ tab: 'technical', project_id: 'proj-1', component_id: 'db-orders' }),
      expect.objectContaining({ signal: expect.any(AbortSignal) })
    );

    // Clicking event opens Event Explorer focused on that exact event_id
    fireEvent.click(screen.getByText('component.changed'));
    expect(onOpenEventExplorer).toHaveBeenCalledWith(
      expect.objectContaining({
        tab: 'technical',
        projectId: 'proj-1',
        componentId: 'db-orders',
        q: SAMPLE_TECH_EVENT.event_id,
      })
    );
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('debounces q and actor_id by 400 ms on Audit tab and disables auto-refresh on Audit tab', async () => {
    vi.useFakeTimers();

    render(
      <EventExplorerTab
        projects={[{ id: 'proj-1', name: 'Core Banking' }]}
        activeProjectId="proj-1"
        components={[]}
        snapshots={[]}
        onSelectProject={vi.fn()}
        onFocusComponent={vi.fn()}
        onLoadSnapshot={vi.fn()}
      />
    );

    await act(async () => {
      await Promise.resolve();
    });

    // Enable 5s auto-refresh on Technical tab first
    const autoSelect = screen.getByLabelText('Auto-odswiezanie') as HTMLSelectElement;
    fireEvent.change(autoSelect, { target: { value: '5000' } });

    // Switch to Audit tab -> auto-refresh select becomes disabled and no interval fires
    fireEvent.click(screen.getByRole('tab', { name: /Audyt/i }));
    await act(async () => {
      await Promise.resolve();
    });
    expect(autoSelect.disabled).toBe(true);
    const auditCallsAfterSwitch = mockListEvents.mock.calls.filter(
      (c) => (c[0] as { tab?: string })?.tab === 'audit'
    ).length;
    expect(auditCallsAfterSwitch).toBe(1);

    // Advance 20 seconds -> ZERO auto-refresh calls on Audit tab
    await act(async () => {
      vi.advanceTimersByTime(20_000);
      await Promise.resolve();
    });
    expect(
      mockListEvents.mock.calls.filter((c) => (c[0] as { tab?: string })?.tab === 'audit').length
    ).toBe(1);

    // Rapid typing in q and actor_id within 350 ms MUST NOT trigger intermediate audit.read calls
    const searchInput = screen.getByLabelText(/Szukaj po pelnym ID lub akcji/i);
    const actorInput = screen.getByLabelText(/Uzytkownik lub agent/i);
    for (const val of ['m', 'mo', 'mod', 'mode', 'model']) {
      fireEvent.change(searchInput, { target: { value: val } });
      await act(async () => {
        vi.advanceTimersByTime(50);
      });
    }
    fireEvent.change(actorInput, { target: { value: 'alice' } });
    await act(async () => {
      vi.advanceTimersByTime(350);
    });
    expect(
      mockListEvents.mock.calls.filter((c) => (c[0] as { tab?: string })?.tab === 'audit').length
    ).toBe(1);

    // After 400 ms debounce window completes, exactly ONE audit query fires with final q and actor_id
    await act(async () => {
      vi.advanceTimersByTime(100);
      await Promise.resolve();
    });
    const auditCalls = mockListEvents.mock.calls.filter((c) => (c[0] as { tab?: string })?.tab === 'audit');
    expect(auditCalls.length).toBe(2);
    expect(auditCalls[1][0]).toEqual(
      expect.objectContaining({ tab: 'audit', q: 'model', actor_id: 'alice' })
    );
  });

  it('auto-refresh on Technical tab skips overlapping in-flight ticks and Audit retries once on 503 Retry-After', async () => {
    vi.useFakeTimers();
    const slowRefresh = createDeferred<EventExplorerResponse>();
    let techCalls = 0;
    let auditCalls = 0;
    mockListEvents.mockImplementation((params: { tab?: string }) => {
      if (params?.tab === 'audit') {
        auditCalls += 1;
        if (auditCalls === 1) {
          const busyErr = Object.assign(new Error('Audit trail is temporarily busy'), {
            status: 503,
            retryAfterSeconds: 1,
          });
          return Promise.reject(busyErr);
        }
        return Promise.resolve({
          tab: 'audit',
          order: 'desc',
          limit: 50,
          total_count: 1,
          has_more: false,
          next_cursor: null,
          scope_project_ids: null,
          items: [SAMPLE_AUDIT_EVENT],
        });
      }
      techCalls += 1;
      if (techCalls === 1) {
        return Promise.resolve({
          tab: 'technical',
          order: 'desc',
          limit: 50,
          total_count: 10000,
          total_count_capped: true,
          has_more: true,
          next_cursor: 'cur-1',
          scope_project_ids: ['proj-1'],
          items: [SAMPLE_TECH_EVENT],
        });
      }
      if (techCalls === 2) {
        return slowRefresh.promise;
      }
      return Promise.resolve({
        tab: 'technical',
        order: 'desc',
        limit: 50,
        total_count: 1,
        has_more: false,
        next_cursor: null,
        scope_project_ids: ['proj-1'],
        items: [SAMPLE_TECH_EVENT],
      });
    });

    render(
      <EventExplorerTab
        projects={[{ id: 'proj-1', name: 'Core Banking' }]}
        activeProjectId="proj-1"
        components={[]}
        snapshots={[]}
        onSelectProject={vi.fn()}
        onFocusComponent={vi.fn()}
        onLoadSnapshot={vi.fn()}
      />
    );

    await act(async () => {
      await Promise.resolve();
    });
    // Capped count displays as 10000+
    expect(screen.getByText('10000+')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Auto-odswiezanie'), { target: { value: '5000' } });

    // First tick starts slow auto-refresh; second and third ticks while in-flight MUST be skipped
    await act(async () => {
      vi.advanceTimersByTime(16_000);
      await Promise.resolve();
    });
    expect(techCalls).toBe(2);

    // Resolve slow tick -> next 5s tick fires normally
    await act(async () => {
      slowRefresh.resolve({
        tab: 'technical',
        order: 'desc',
        limit: 50,
        total_count: 10000,
        total_count_capped: true,
        has_more: true,
        next_cursor: 'cur-1',
        scope_project_ids: ['proj-1'],
        items: [SAMPLE_TECH_EVENT],
      });
      await Promise.resolve();
    });

    await act(async () => {
      vi.advanceTimersByTime(5000);
      await Promise.resolve();
    });
    expect(techCalls).toBe(3);

    // Switch to Audit tab -> first request returns 503 with Retry-After: 1s -> single automatic retry succeeds
    fireEvent.click(screen.getByRole('tab', { name: /Audyt/i }));
    await act(async () => {
      await Promise.resolve();
      vi.advanceTimersByTime(1100);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(auditCalls).toBe(2);
    expect(screen.getByText('model.save')).toBeInTheDocument();
  });

  it('ignores out-of-order responses and stale errors across tab switches, details (A->B), and timelines', async () => {
    const slowTech = createDeferred<EventExplorerResponse>();
    const fastAudit = createDeferred<EventExplorerResponse>();

    mockListEvents.mockImplementation((params: { tab?: string }) => {
      if (params?.tab === 'audit') return fastAudit.promise;
      return slowTech.promise;
    });

    const eventA: EventExplorerItem = {
      ...SAMPLE_AUDIT_EVENT,
      event_id: 'evt-a-11111111',
      action: 'audit.action.A',
      correlation_id: 'corr-111',
    };
    const eventB: EventExplorerItem = {
      ...SAMPLE_AUDIT_EVENT,
      id: 203,
      event_id: 'evt-b-22222222',
      action: 'audit.action.B',
      correlation_id: 'corr-222',
    };

    const detailA = createDeferred<EventExplorerItem>();
    const detailB = createDeferred<EventExplorerItem>();
    mockGetEventDetail.mockImplementation((id: string) =>
      id === eventA.event_id ? detailA.promise : detailB.promise
    );

    const tl1 = createDeferred<{
      correlation_id: string;
      total_count: number;
      truncated: boolean;
      items: EventExplorerItem[];
    }>();
    const tl2 = createDeferred<{
      correlation_id: string;
      total_count: number;
      truncated: boolean;
      items: EventExplorerItem[];
    }>();
    mockGetCorrelatedEvents.mockImplementation((corrId: string) =>
      corrId === 'corr-111' ? tl1.promise : tl2.promise
    );

    render(
      <EventExplorerTab
        projects={[{ id: 'proj-1', name: 'Core Banking' }]}
        activeProjectId="proj-1"
        components={[]}
        snapshots={[]}
        onSelectProject={vi.fn()}
        onFocusComponent={vi.fn()}
        onLoadSnapshot={vi.fn()}
      />
    );

    // Switch immediately to Audit while Technical is still pending -> Audit resolves first
    fireEvent.click(screen.getByRole('tab', { name: /Audyt/i }));
    await act(async () => {
      fastAudit.resolve({
        tab: 'audit',
        order: 'desc',
        limit: 50,
        total_count: 2,
        has_more: false,
        next_cursor: null,
        scope_project_ids: null,
        items: [eventA, eventB],
      });
      await Promise.resolve();
    });
    expect(await screen.findByText('audit.action.A')).toBeInTheDocument();

    // Late rejection from stale Technical request MUST NOT clear Audit list or show alert
    await act(async () => {
      slowTech.reject(new Error('Stale technical failure'));
      await Promise.resolve();
    });
    expect(screen.getByText('audit.action.A')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();

    // Rapid detail click A -> B: B resolves first, A resolves late -> panel MUST stay on B
    fireEvent.click(screen.getByText('audit.action.A'));
    fireEvent.click(screen.getByText('audit.action.B'));
    await act(async () => {
      detailB.resolve({ ...eventB, details: { winner: 'B' } });
      await Promise.resolve();
    });
    expect(await screen.findByText('evt-b-22222222')).toBeInTheDocument();

    await act(async () => {
      detailA.resolve({ ...eventA, details: { stale: 'A' } });
      await Promise.resolve();
    });
    expect(screen.getByText('evt-b-22222222')).toBeInTheDocument();
    expect(screen.queryByText('evt-a-11111111')).not.toBeInTheDocument();

    // Rapid timeline click corr-111 -> corr-222: corr-222 resolves first, corr-111 resolves late
    fireEvent.click(screen.getByTitle('Otworz os czasu korelacji: corr-111'));
    fireEvent.click(screen.getByTitle('Otworz os czasu korelacji: corr-222'));
    await act(async () => {
      tl2.resolve({ correlation_id: 'corr-222', total_count: 1, truncated: false, items: [eventB] });
      await Promise.resolve();
    });
    const timelineHeading = await screen.findByText(/Os czasu korelacji \(1\)/i);
    const timelineCard = timelineHeading.closest('.ev-timeline-card') as HTMLElement;
    expect(within(timelineCard).getByText('corr-222')).toBeInTheDocument();

    await act(async () => {
      tl1.resolve({ correlation_id: 'corr-111', total_count: 1, truncated: false, items: [eventA] });
      await Promise.resolve();
    });
    expect(within(timelineCard).getByText('corr-222')).toBeInTheDocument();
    expect(within(timelineCard).queryByText('corr-111')).not.toBeInTheDocument();
  });

  it('ComponentEventsPanel ignores stale responses when selected component changes rapidly', async () => {
    const slowCompA = createDeferred<EventExplorerResponse>();
    const fastCompB = createDeferred<EventExplorerResponse>();
    mockListEvents.mockImplementation((params: { component_id?: string }) =>
      params?.component_id === 'comp-A' ? slowCompA.promise : fastCompB.promise
    );

    const { rerender } = render(
      <ComponentEventsPanel
        projectId="proj-1"
        componentId="comp-A"
        onOpenEventExplorer={vi.fn()}
      />
    );

    fireEvent.click(screen.getByText('Logi komponentu'));

    // Rapidly switch selection from comp-A to comp-B before comp-A resolves
    rerender(
      <ComponentEventsPanel
        projectId="proj-1"
        componentId="comp-B"
        onOpenEventExplorer={vi.fn()}
      />
    );

    await act(async () => {
      fastCompB.resolve({
        tab: 'technical',
        order: 'desc',
        limit: 8,
        total_count: 1,
        has_more: false,
        next_cursor: null,
        scope_project_ids: ['proj-1'],
        items: [{ ...SAMPLE_TECH_EVENT, event_id: 'ev-comp-b', component_id: 'comp-B', action: 'compB.fresh.action' }],
      });
      await Promise.resolve();
    });
    expect(await screen.findByText('compB.fresh.action')).toBeInTheDocument();

    // Now stale comp-A resolves late -> MUST NOT overwrite comp-B logs
    await act(async () => {
      slowCompA.resolve({
        tab: 'technical',
        order: 'desc',
        limit: 8,
        total_count: 1,
        has_more: false,
        next_cursor: null,
        scope_project_ids: ['proj-1'],
        items: [{ ...SAMPLE_TECH_EVENT, event_id: 'ev-comp-a', component_id: 'comp-A', action: 'compA.stale.action' }],
      });
      await Promise.resolve();
    });
    expect(screen.getByText('compB.fresh.action')).toBeInTheDocument();
    expect(screen.queryByText('compA.stale.action')).not.toBeInTheDocument();
  });
});
