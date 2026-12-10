import { useEffect, useState } from 'react';
import { ArrowRight, Check, CheckSquare, RefreshCw, ShieldCheck, X } from 'lucide-react';
import type {
  DiscoveryChangeItem, DiscoveryInventoryChange, DiscoveryProbeResult,
  ProxmoxInventoryLink, ProxmoxInventoryLinkTarget,
} from '../types/infratwin';

interface DiscoveryChecklistModalProps {
  open: boolean;
  componentName: string;
  probeResult: DiscoveryProbeResult | null;
  onClose: () => void;
  onApplySelected: (selectedChanges: DiscoveryChangeItem[], proxmoxLinks: ProxmoxInventoryLink[]) => Promise<void>;
}

const SCOPE_LABELS: Record<DiscoveryChangeItem['scope'], string> = {
  property: 'Właściwość',
  runtime_stack: 'Stos technologiczny',
  logical_group: 'Vhost / Grupa',
  logical_node: 'Obiekt logiczny',
  logical_wire: 'Połączenie / Binding',
  logical_variable: 'Zmienna / Polityka',
  child_component: 'Zasób wewnętrzny',
  child_relationship: 'Relacja zasobów',
  inventory_resource: 'Zasób infrastruktury',
  inventory_relationship: 'Routing RabbitMQ',
};
const STATUS_LABELS = { add: 'NOWE', conflict: 'ZMIANA', unchanged: 'BEZ ZMIAN' };
const STATUS_CLASSES = { add: 'sev-ok', conflict: 'sev-medium', unchanged: 'sev-low' };

export function DiscoveryChecklistModal({
  open,
  componentName,
  probeResult,
  onClose,
  onApplySelected,
}: DiscoveryChecklistModalProps) {
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [showUnchanged, setShowUnchanged] = useState(false);
  const [applying, setApplying] = useState(false);
  const [applyError, setApplyError] = useState('');
  const [linkSelections, setLinkSelections] = useState(new Map<string, string>());
  const [openLinkId, setOpenLinkId] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !probeResult) return;
    // Non-destructive default: only newly discovered missing items (`add`) are checked;
    // existing conflicting values stay UNCHECKED so nothing is overwritten unless explicitly chosen!
    const initial = new Set(
      probeResult.changes.filter((c) => c.default_selected).map((c) => c.id)
    );
    setSelectedIds(initial);
    setLinkSelections(new Map());
    setOpenLinkId(null);
    setShowUnchanged(false);
    setApplyError('');
  }, [open, probeResult]);

  useEffect(() => {
    if (!open || applying) return;
    const handleEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleEscape);
    return () => window.removeEventListener('keydown', handleEscape);
  }, [open, applying, onClose]);

  if (!open || !probeResult) return null;

  const targetsByType = new Map<string, ProxmoxInventoryLinkTarget[]>();
  const targetsById = new Map<string, ProxmoxInventoryLinkTarget>();
  for (const target of probeResult.proxmox_link_targets ?? []) {
    const group = targetsByType.get(target.component.type_key) ?? [];
    group.push(target);
    targetsByType.set(target.component.type_key, group);
    targetsById.set(target.component.id, target);
  }
  for (const group of targetsByType.values()) {
    group.sort((a, b) => a.component.name.localeCompare(b.component.name, 'pl'));
  }
  const reservedTargets = new Set(linkSelections.values());
  const possibleDuplicate = (item: DiscoveryChangeItem) =>
    probeResult.connector === 'proxmox_api' && item.scope === 'inventory_resource' &&
    item.status === 'conflict' && item.payload.before === null;

  const toggle = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectOnlyNew = () => {
    setSelectedIds(new Set(probeResult.changes
      .filter((c) => c.status === 'add' && c.default_selected && !linkSelections.has(c.id)).map((c) => c.id)));
  };

  const selectAllActionable = () => {
    setSelectedIds(
      new Set(probeResult.changes.filter((c) => c.status !== 'unchanged' &&
        (!possibleDuplicate(c) || selectedIds.has(c.id) || linkSelections.has(c.id))).map((c) => c.id))
    );
  };

  const clearAll = () => setSelectedIds(new Set());

  const visibleChanges = probeResult.changes.filter(
    (c) => showUnchanged || c.status !== 'unchanged'
  );
  const selectedChanges = probeResult.changes.filter((c) => selectedIds.has(c.id));
  const selectedConflicts = selectedChanges.filter((c) => c.status === 'conflict' && !linkSelections.has(c.id)).length;
  const chooseLink = (id: string, targetId: string) => {
    setLinkSelections((current) => {
      const next = new Map(current);
      if (targetId) next.set(id, targetId);
      else next.delete(id);
      return next;
    });
    setSelectedIds((current) => new Set([...current, id]));
  };
  const requestClose = () => {
    if (!applying) onClose();
  };
  const applySelection = async () => {
    setApplying(true);
    setApplyError('');
    try {
      const changes: DiscoveryChangeItem[] = [];
      const links: ProxmoxInventoryLink[] = [];
      for (const item of selectedChanges) {
        const target = targetsById.get(linkSelections.get(item.id) ?? '');
        if (target) links.push({ before: target.component, external_id: item.field_key });
        else changes.push(item);
      }
      await onApplySelected(changes, links);
      onClose();
    } catch (error) {
      setApplyError(error instanceof Error ? error.message : String(error));
    } finally {
      setApplying(false);
    }
  };

  return (
    <div className="modal-backdrop disc-modal-backdrop" onClick={requestClose}>
      <div className="modal-card disc-checklist-modal" onClick={(e) => e.stopPropagation()}>
        <div className="bp-topbar">
          <div className="bp-topbar-title">
            <CheckSquare size={16} className="text-info" />
            <div>
              <h3>
                Lista zmian do zastosowania - {componentName}{' '}
                <small className="muted-text">({probeResult.source_summary})</small>
              </h3>
            </div>
          </div>
          <button type="button" className="icon-btn" onClick={requestClose} disabled={applying} title="Zamknij">
            <X size={15} />
          </button>
        </div>

        <div className="disc-summary-strip">
          <div className="disc-stat-pills">
            <span className="sev-pill sev-ok">+ {probeResult.stats.added} nowych elementów</span>
            <span className="sev-pill sev-medium">
              ⚡ {probeResult.stats.conflicts} pozycji do sprawdzenia
            </span>
            <span className="sev-pill sev-low">✓ {probeResult.stats.unchanged} bez zmian</span>
          </div>
          <div className="disc-bulk-actions">
            <button type="button" className="btn-xs" disabled={applying} onClick={selectOnlyNew}>
              Tylko nowe (bez nadpisywania)
            </button>
            <button type="button" className="btn-xs" disabled={applying} onClick={selectAllActionable}>
              {probeResult.connector === 'proxmox_api' ? 'Zaznacz propozycje' : 'Zaznacz wszystkie zmiany'}
            </button>
            <button type="button" className="btn-xs" disabled={applying} onClick={clearAll}>
              Odznacz wszystko
            </button>
            <label className="check-box-row" style={{ marginLeft: 4 }}>
              <input
                type="checkbox"
                checked={showUnchanged}
                onChange={(e) => setShowUnchanged(e.target.checked)}
              />
              <span>Pokaż bez zmian</span>
            </label>
          </div>
        </div>

        <div className="disc-safe-banner">
          <ShieldCheck size={14} className="text-ok" />
          <span>
            <strong>Podgląd importu.</strong> Zaznacz zasoby i zmiany, które chcesz wprowadzić do modelu.
          </span>
        </div>
        {probeResult.warnings?.map((warning) => (
          <div key={warning} className="inline-warn" role="status">{warning}</div>
        ))}

        <div className="disc-list-scroll">
          {visibleChanges.length === 0 ? (
            <div className="empty-card">
              {probeResult.warnings?.length
                ? 'W dostępnych danych nie ma zmian do zastosowania. Sprawdź zakres odczytu.'
                : 'Odczyt nie wykazał zmian do zastosowania.'}
            </div>
          ) : (
            visibleChanges.map((item) => {
              const checked = selectedIds.has(item.id);
              const disabled = item.status === 'unchanged';
              const draftChange = item.scope === 'inventory_resource' && item.payload.before === null
                ? item.payload as unknown as DiscoveryInventoryChange : undefined;
              const targets = draftChange ? targetsByType.get(draftChange.after.type_key) : undefined;
              const linked = targetsById.get(linkSelections.get(item.id) ?? '');
              const choosing = openLinkId === item.id;
              const statusText = possibleDuplicate(item) ? 'DO SPRAWDZENIA' : STATUS_LABELS[item.status];
              return (
                <div
                  key={item.id}
                  className={`disc-row disc-row-${item.status}${checked ? ' is-checked' : ''}`}
                >
                  <label className="disc-row-approval">
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={disabled || applying}
                      onChange={() => toggle(item.id)}
                    />
                    <div className="disc-row-main">
                      <div className="disc-row-head">
                        <span className={`sev-pill ${STATUS_CLASSES[item.status]}`}>{linked ? 'POWIĄZANIE' : statusText}</span>
                        <span className="role-tag">{SCOPE_LABELS[item.scope]}</span>
                        <strong>{linked ? linked.component.name : item.label}</strong>
                      </div>
                      <div className="disc-row-diff">
                        <span className="disc-val-old" title="Obecna wartość w modelu">
                          {linked ? `Planowane · ${linked.component.name} · ${linked.configuration}` : item.current_display}
                        </span>
                        {!linked && <ArrowRight size={12} className="muted-text" />}
                        <span className="disc-val-new" title="Wartość wykryta w systemie">
                          {linked ? `Odczytane · ${item.field_key} · ${item.discovered_display}` : item.discovered_display}
                        </span>
                      </div>
                      <small className="muted-text">
                        {linked ? 'Powiązanie zachowa konfigurację i relacje istniejącego zasobu.' : item.impact_note}
                      </small>
                    </div>
                  </label>
                  {targets && (
                    <div className="disc-link-controls">
                      <button type="button" className="btn-xs" aria-expanded={choosing} disabled={applying}
                        onClick={() => setOpenLinkId(choosing ? null : item.id)}>
                        {linked ? 'Zmień powiązanie' : 'Powiąż z istniejącym zasobem'}
                      </button>
                      {choosing && (
                        <select aria-label={`Istniejący zasób dla ${item.field_key}`} disabled={applying}
                          value={linked?.component.id ?? ''} onChange={(event) => chooseLink(item.id, event.target.value)}>
                          <option value="">Utwórz osobny zasób</option>
                          {targets.map(({ component, parent_name }) => (
                            <option key={component.id} value={component.id}
                              disabled={reservedTargets.has(component.id) && component.id !== linked?.component.id}>
                              {component.name}{parent_name ? ` · ${parent_name}` : ''} · {component.id}
                            </option>
                          ))}
                        </select>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        {applyError && <div className="inline-warn" role="alert">{applyError}</div>}
        <div className="disc-footer">
          <div className="muted-text" style={{ fontSize: 12 }}>
            Wybrano: <strong>{selectedChanges.length}</strong> zmian
            {selectedConflicts > 0 && (
              <span className="text-warn"> (w tym {selectedConflicts} pozycji do sprawdzenia)</span>
            )}
          </div>
          <div className="bp-topbar-actions">
            <button type="button" className="btn-xs" onClick={requestClose} disabled={applying}>
              Anuluj
            </button>
            <button
              type="button"
              className="btn-primary"
              disabled={selectedChanges.length === 0 || applying}
              onClick={() => void applySelection()}
            >
              <Check size={14} /> {applying ? 'Stosuję zmiany…' : `Zastosuj wybrane zmiany (${selectedChanges.length})`}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function getConnectorSample(connector: string): {
  cliHint: string;
  endpointHint: string;
  samplePayload: string;
} {
  switch (connector) {
    case 'rabbitmq_api':
      return {
        cliHint: 'rabbitmqctl export_definitions definitions.json',
        endpointHint: 'https://rabbitmq.example:15671',
        samplePayload: JSON.stringify(
          {
            overview: {
              rabbitmq_version: '3.13.7',
              erlang_version: '25.0.4',
              management_version: '3.12.4',
              listeners: [{ protocol: 'amqp/ssl', port: 5671 }],
              message_stats: { publish_details: { rate: 420.5 } },
            },
            definitions: {
              rabbit_version: '3.13.7',
              vhosts: [{ name: '/prod' }, { name: '/payments' }],
              exchanges: [
                { name: 'orders.events', vhost: '/prod', type: 'topic', durable: true },
                { name: 'payments.events', vhost: '/payments', type: 'direct', durable: true },
              ],
              queues: [
                { name: 'billing.orders.q', vhost: '/prod', durable: true, arguments: { 'x-queue-type': 'classic', 'x-max-length': 250000 } },
                { name: 'payments.settlement.q', vhost: '/payments', durable: true, arguments: { 'x-queue-type': 'quorum', 'x-max-length': 100000 } },
              ],
              bindings: [
                { source: 'payments.events', vhost: '/payments', destination: 'payments.settlement.q', destination_type: 'queue', routing_key: 'pay.settled' },
              ],
              users: [{ name: 'guest' }, { name: 'app_prod' }],
            },
          },
          null,
          2
        ),
      };
    case 'proxmox_api':
      return {
        cliHint: 'pvesh get /cluster/resources --output-format json',
        endpointHint: 'https://proxmox.local:8006',
        samplePayload: JSON.stringify(
          {
            data: [
              { id: 'node/pve-01', type: 'node', node: 'pve-01', maxcpu: 32, maxmem: 137438953472 },
              { id: 'qemu/100', type: 'qemu', node: 'pve-01', vmid: 100, name: 'app-01', maxcpu: 4, maxmem: 8589934592 },
              { id: 'lxc/101', type: 'lxc', node: 'pve-01', vmid: 101, name: 'backup-01', maxcpu: 2, maxmem: 2147483648 },
            ],
          },
          null,
          2
        ),
      };
    case 'kubernetes_api':
      return {
        cliHint: 'kubectl get ns,deploy,svc,ing,pod -n prod -o yaml',
        endpointHint: 'https://k8s-api.local:6443/apis/apps/v1/namespaces/prod/deployments',
        samplePayload: `apiVersion: v1
kind: Namespace
metadata:
  name: prod
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: order-api
  namespace: prod
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: api
          image: python:3.12.7-slim
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
          resources:
            limits:
              cpu: "2"
              memory: "2Gi"
---
apiVersion: v1
kind: Service
metadata:
  name: order-api
  namespace: prod
spec:
  type: ClusterIP
  selector:
    app: order-api
  ports:
    - port: 8080
      targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: public-gw
  namespace: prod
spec:
  tls:
    - hosts: [api.example.com]
  rules:
    - http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: order-api
                port:
                  number: 8080
`,
      };
    case 'postgresql_metadata':
      return {
        cliHint: 'psql -c "SELECT json_build_object(...)"  (eksport metadanych pg_catalog)',
        endpointHint: 'https://db-inventory.internal/api/pg/catalog',
        samplePayload: JSON.stringify(
          {
            version: '16.4',
            ssl: true,
            max_connections: 300,
            databases: [
              { name: 'orders_db', owner: 'orders_app', encoding: 'UTF8', data_size_gb: 42.5, backup_enabled: true, data_classification: 'pii_rodo' },
            ],
            schemas: [
              { name: 'billing', database: 'orders_db', owner: 'orders_app', row_level_security: true },
            ],
            tables: [
              { name: 'customer_invoices', database: 'orders_db', schema: 'billing', data_size_gb: 18.2, records_count: 1450000, data_classification: 'pii_rodo', encrypted_columns: true },
            ],
            roles: [
              { name: 'orders_app', database: 'orders_db', superuser: false, can_login: true, read_only: false, ssl_only: true },
              { name: 'bi_readonly', database: 'orders_db', superuser: false, can_login: true, read_only: true, ssl_only: true },
            ],
          },
          null,
          2
        ),
      };
    case 'artifactory_api':
      return {
        cliHint: 'curl -s -H "Authorization: Bearer $TOKEN" https://artifactory.local/artifactory/api/repositories',
        endpointHint: 'https://artifactory.local/artifactory',
        samplePayload: JSON.stringify(
          {
            version: '7.90.8',
            repositories: [
              { key: 'docker-prod-local', type: 'LOCAL', packageType: 'docker', xrayIndex: true, immutable_releases: true, anonymous_access: false, storage_gb: 320 },
              { key: 'docker-hub-remote', type: 'REMOTE', packageType: 'docker', url: 'https://registry-1.docker.io', xrayIndex: true, verify_tls: true },
              { key: 'docker-virtual', type: 'VIRTUAL', packageType: 'docker', defaultDeploymentRepo: 'docker-prod-local', repositories: ['docker-prod-local', 'docker-hub-remote'] },
            ],
          },
          null,
          2
        ),
      };
    case 'docker_api':
      return {
        cliHint: 'docker inspect my-container',
        endpointHint: 'http://docker-host:2375/containers/my-container/json',
        samplePayload: JSON.stringify(
          [
            {
              Name: '/prod-api-1',
              Config: { Image: 'postgres:17.2-alpine' },
              HostConfig: { Memory: 8589934592, NanoCpus: 4000000000 },
              NetworkSettings: { Ports: { '5432/tcp': [{ HostIp: '127.0.0.1', HostPort: '5432' }] } },
            },
          ],
          null,
          2
        ),
      };
    case 'rest_json':
      return {
        cliHint: 'curl -s http://elastic:9200/  (lub /api/health, /api/v1/status/buildinfo)',
        endpointHint: 'http://10.0.20.15:9200/',
        samplePayload: JSON.stringify(
          {
            name: 'es-node-1',
            version: { number: '8.15.2', lucene_version: '9.11.1' },
            cpu_cores: 8,
            memory_gb: 32,
            tls_enabled: true,
            auth_required: true,
          },
          null,
          2
        ),
      };
    default:
      return {
        cliHint: 'ansible prod-node-01 -m setup',
        endpointHint: '',
        samplePayload: JSON.stringify(
          {
            ansible_facts: {
              ansible_fqdn: 'prod-node-01.corp.local',
              ansible_distribution: 'Ubuntu',
              ansible_distribution_version: '24.04',
              ansible_kernel: '6.8.0-45-generic',
              ansible_processor_vcpus: 16,
              ansible_memtotal_mb: 65536,
              ansible_python_version: '3.12.4',
              openssl_version: '3.0.11',
              ansible_default_ipv4: { address: '10.20.1.14' },
              ansible_mounts: [{ mount: '/', size_total: 536870912000 }],
            },
          },
          null,
          2
        ),
      };
  }
}

export { RefreshCw };
