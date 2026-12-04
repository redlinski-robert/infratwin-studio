import { useMemo, useState } from 'react';
import { History, List, Search, Upload } from 'lucide-react';
import type { ComponentNode, ComponentTypeDef, InfraModel } from '../types/infratwin';
import { isInternalComponent } from '../utils/hierarchy';
import { getInventoryImportSource, resolveInventoryImportScope, type InventoryImportScope } from '../utils/inventoryImport';
import { ProxmoxObservations } from './ProxmoxObservations';
import { VirtualList } from './VirtualList';

interface InventoryTabProps {
  model: InfraModel;
  types: ComponentTypeDef[];
  twinId: string;
  revision: number;
  captureVersion: number;
  busy: boolean;
  onOpenArchitecture: () => void;
  onInspect: (id: string) => void;
  onImport: (scope: InventoryImportScope) => void;
  onCapture: (id: string) => void;
}

const PAGE_SIZE = 50;

function getSource(node: ComponentNode): string {
  const source = node.properties.discovery_source;
  if (source && typeof source === 'object' && 'connector' in source) {
    if (source.connector === 'ansible_facts') return 'Ansible';
    if (source.connector === 'proxmox_api') return 'Proxmox VE';
    if (source.connector === 'rabbitmq_api') return 'RabbitMQ';
  }
  return 'Model';
}

export function InventoryTab({
  model, types, twinId, revision, captureVersion, busy, onOpenArchitecture, onInspect, onImport, onCapture,
}: InventoryTabProps) {
  const [query, setQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [scopeId, setScopeId] = useState('');
  const [observedScopeId, setObservedScopeId] = useState('');
  const [page, setPage] = useState(0);
  const typeMap = useMemo(() => new Map(types.map((type) => [`${type.key}@${type.version}`, type])), [types]);
  const nodes = useMemo(() => new Map(model.components.map((node) => [node.id, node])), [model.components]);
  const rows = useMemo(() => model.components.map((node) => ({
    node,
    type: typeMap.get(`${node.type_key}@${node.type_version}`)?.label ?? node.type_key,
    parent: node.parent_id ? nodes.get(node.parent_id)?.name ?? '' : '',
    source: getSource(node),
    address: typeof node.properties.inventory_address === 'string' ? node.properties.inventory_address : '',
  })).sort((a, b) => a.node.name.localeCompare(b.node.name, 'pl')), [model.components, nodes, typeMap]);

  const scopeOptions = rows.filter(({ node }) =>
    getInventoryImportSource(node.type_key).connector !== 'ansible_facts' || !isInternalComponent(node, typeMap));
  const selectedScope = scopeOptions.find(({ node }) => node.id === scopeId) ??
    (scopeOptions.length === 1 ? scopeOptions[0] : undefined);
  const importScope = selectedScope ? resolveInventoryImportScope(selectedScope.node, nodes) : undefined;
  const proxmoxScope = importScope?.source.connector === 'proxmox_api' ? importScope.component : undefined;
  const observationsOpen = !!proxmoxScope && observedScopeId === proxmoxScope.id;
  const searchText = query.trim().toLocaleLowerCase('pl');
  const matches = rows.filter(({ node, type, parent, source, address }) =>
    (!sourceFilter || source === sourceFilter) &&
    [node.name, node.id, type, parent, source, address].some((value) => value.toLocaleLowerCase('pl').includes(searchText))
  );
  const totalPages = Math.max(1, Math.ceil(matches.length / PAGE_SIZE));
  const currentPage = Math.min(page, totalPages - 1);

  return (
    <main className="sec-workspace inventory-workspace">
      <div className="sec-topbar">
        <div className="sec-title-group">
          <List size={19} className="sec-accent-icon" />
          <div>
            <h2>Inwentarz</h2>
            {twinId && <small>Zasoby bieżącego modelu · {rows.length}</small>}
          </div>
        </div>
        {twinId && scopeOptions.length > 0 && (
          <div className="inventory-import">
            <label htmlFor="inventory-scope">Zakres</label>
            <select id="inventory-scope" value={selectedScope?.node.id ?? ''} onChange={(e) => setScopeId(e.target.value)}>
              <option value="">Wybierz komponent</option>
              {scopeOptions.map(({ node, parent, type }) => (
                <option key={node.id} value={node.id}>{parent ? `${parent} / ` : ''}{node.name} · {type}</option>
              ))}
            </select>
            {importScope && importScope.component.id !== selectedScope?.node.id && (
              <small className="muted-text">Źródło · {importScope.component.name}</small>
            )}
            {selectedScope && !importScope && <small className="text-warn" role="status">Źródło tego zasobu jest niedostępne w modelu.</small>}
            <button type="button" className="btn-primary" disabled={busy || !importScope} onClick={() => {
              if (selectedScope && importScope) {
                setScopeId(selectedScope.node.id);
                onImport(importScope);
              }
            }}>
              <Upload size={14} /> Importuj zasoby
            </button>
            {proxmoxScope && (
              <button type="button" aria-expanded={observationsOpen} onClick={() => setObservedScopeId(observationsOpen ? '' : proxmoxScope.id)}>
                <History size={14} /> Odczyty Proxmox
              </button>
            )}
          </div>
        )}
      </div>

      {!twinId ? (
        <div className="sec-empty-workspace"><p>Wybierz projekt, środowisko i wariant modelu.</p></div>
      ) : rows.length === 0 ? (
        <div className="sec-empty-workspace">
          <p>Dodaj komponent nadrzędny, aby móc wskazać miejsce importu.</p>
          <button type="button" onClick={onOpenArchitecture}>Przejdź do architektury</button>
        </div>
      ) : (
        <div className="inventory-content">
          {proxmoxScope && observationsOpen && (
            <ProxmoxObservations
              key={proxmoxScope.id}
              twinId={twinId}
              scopeId={proxmoxScope.id}
              scopeName={proxmoxScope.name}
              revision={revision}
              captureVersion={captureVersion}
              onCapture={() => onCapture(proxmoxScope.id)}
              onInspect={onInspect}
            />
          )}
          <div className="inventory-filters">
            <label className="manuals-search">
              <Search size={14} aria-hidden="true" />
              <input
                type="search"
                aria-label="Szukaj zasobu"
                placeholder="Szukaj po nazwie, typie lub adresie"
                value={query}
                onChange={(e) => { setQuery(e.target.value); setPage(0); }}
              />
            </label>
            <select aria-label="Filtr źródła" value={sourceFilter} onChange={(e) => { setSourceFilter(e.target.value); setPage(0); }}>
              <option value="">Wszystkie źródła</option>
              {[...new Set(rows.map((row) => row.source))].sort().map((source) => (
                <option key={source}>{source}</option>
              ))}
            </select>
          </div>
          {matches.length === 0 ? (
            <div className="empty-card">Brak zasobów pasujących do filtrów.</div>
          ) : matches.length > 100 ? (
            <div className="inventory-table-wrap inventory-virtual-wrap">
              <div className="inventory-virtual-header" role="row">
                <span>Nazwa</span>
                <span>Typ</span>
                <span>Nadrzędny</span>
                <span>Adres hosta</span>
                <span>Źródło</span>
              </div>
              <VirtualList
                items={matches}
                rowHeight={38}
                maxHeight={560}
                ariaLabel="Wirtualizowana lista zasobów inwentarza"
                getKey={(item) => item.node.id}
                renderRow={({ node, type, parent, source, address }) => (
                  <div className="inventory-virtual-row" role="row">
                    <span>
                      <button type="button" className="link-btn" onClick={() => onInspect(node.id)}>
                        {node.name}
                      </button>
                    </span>
                    <span>{type}</span>
                    <span>{parent || '-'}</span>
                    <span>{address || '-'}</span>
                    <span>{source}</span>
                  </div>
                )}
              />
            </div>
          ) : (
            <div className="inventory-table-wrap">
              <table className="inventory-table">
                <thead>
                  <tr>
                    <th scope="col">Nazwa</th><th scope="col">Typ</th><th scope="col">Nadrzędny</th>
                    <th scope="col">Adres hosta</th><th scope="col">Źródło</th>
                  </tr>
                </thead>
                <tbody>
                  {matches.slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE).map(({ node, type, parent, source, address }) => (
                    <tr key={node.id}>
                      <td><button type="button" className="link-btn" onClick={() => onInspect(node.id)}>{node.name}</button></td>
                      <td>{type}</td><td>{parent || '-'}</td><td>{address || '-'}</td><td>{source}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {matches.length <= 100 && totalPages > 1 && (
            <div className="inventory-pagination">
              <button type="button" className="btn-xs" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Poprzednia</button>
              <span>Strona {currentPage + 1} z {totalPages}</span>
              <button type="button" className="btn-xs" disabled={currentPage + 1 === totalPages} onClick={() => setPage(currentPage + 1)}>Następna</button>
            </div>
          )}
        </div>
      )}
    </main>
  );
}
