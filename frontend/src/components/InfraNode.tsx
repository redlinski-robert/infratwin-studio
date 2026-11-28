import { useEffect } from 'react';
import { Handle, useUpdateNodeInternals, type NodeProps } from '@xyflow/react';
import { AlertTriangle, Cpu, GitBranch } from 'lucide-react';
import type { BlueprintEditorTab, CustomPortConfig } from '../types/infratwin';
import { CATEGORY_COLORS } from '../utils/format';
import { getComponentPorts, getPortHandlePositionStyle } from '../utils/ports';
import { CategoryIcon } from './CategoryIcon';

export interface InfraNodeData {
  [key: string]: unknown;
  nodeId?: string;
  name: string;
  typeKey?: string;
  typeLabel: string;
  category: string;
  role: 'provider' | 'consumer' | 'logical';
  version?: string;
  cpu?: number;
  ram?: number;
  storage?: number;
  costPln?: number;
  replicas?: number;
  cpuUtilPct?: number | null;
  ramUtilPct?: number | null;
  hasWarning?: boolean;
  cveCount?: number;
  propagatedCveCount?: number;
  propagatedWarningCount?: number;
  stackCount?: number;
  logicalCount?: number;
  childCount?: number;
  crossEdgeCount?: number;
  blueprintDomain?: string | null;
  customPorts?: CustomPortConfig[];
  onOpenBlueprint?: (componentId: string, tab: BlueprintEditorTab) => void;
  impactState?: 'root' | 'affected' | 'dependency' | 'dimmed' | null;
}

export function InfraNode({ id, data, selected }: NodeProps) {
  const d = data as InfraNodeData;
  const updateNodeInternals = useUpdateNodeInternals();
  const accent = CATEGORY_COLORS[d.category] ?? '#60a5fa';
  const impactClass = d.impactState ? ` impact-${d.impactState}` : '';

  const ports = getComponentPorts(d.role, d.category, d.typeKey, d.customPorts);
  const portsSig = ports.map((p) => `${p.id}:${p.type}:${p.position}`).join('|');

  useEffect(() => {
    updateNodeInternals(id);
  }, [id, portsSig, updateNodeInternals]);

  const utilBar = (label: string, pct: number | null | undefined) => {
    if (pct === null || pct === undefined) return null;
    const clamped = Math.min(100, Math.max(0, pct));
    const cls = pct > 100 ? 'bar-crit' : pct >= 85 ? 'bar-warn' : 'bar-ok';
    return (
      <div className="node-util-row" key={label}>
        <span>{label}</span>
        <div className="node-util-track">
          <div className={`node-util-fill ${cls}`} style={{ width: `${clamped}%` }} />
        </div>
        <span className={pct > 100 ? 'text-crit' : ''}>{pct}%</span>
      </div>
    );
  };

  return (
    <div
      className={`studio-node role-${d.role}${selected ? ' is-selected' : ''}${impactClass}`}
      style={{ '--node-accent': accent } as React.CSSProperties}
    >
      {ports.map((port) => {
        const posStyle = getPortHandlePositionStyle(ports, port);
        const dirTag = port.type === 'target' ? 'WE' : 'WY';
        return (
          <Handle
            key={port.id}
            id={port.id}
            type={port.type}
            position={port.position}
            className={`studio-handle studio-handle-${port.type}${port.isCustom ? ' studio-handle-custom' : ''}`}
            style={{ background: port.color, ...posStyle }}
            title={`${port.label} (${dirTag}) – ${port.hint}`}
          />
        );
      })}

      <div className="studio-node-stripe" />
      <div className="studio-node-head">
        <span className="studio-node-icon" style={{ color: accent }}>
          <CategoryIcon category={d.category} size={15} />
        </span>
        <div className="studio-node-titles">
          <div className="studio-node-name" title={d.name}>
            {d.name}
          </div>
          <div className="studio-node-type">
            {d.typeLabel}
            {d.version ? ` · ${d.version}` : ''}
          </div>
        </div>
        {(d.hasWarning || (d.propagatedWarningCount ?? 0) > 0) && (
          <span
            className="node-warn-badge"
            title={
              (d.propagatedWarningCount ?? 0) > 0
                ? `Wykryto ostrzeżenie (w tym ${d.propagatedWarningCount} z zasobów wewnętrznych)`
                : 'Wykryto ostrzeżenie analizy'
            }
          >
            <AlertTriangle size={13} />
          </span>
        )}
      </div>

      {(d.cpu !== undefined ||
        d.ram !== undefined ||
        d.storage !== undefined ||
        d.costPln !== undefined ||
        (d.replicas && d.replicas > 1) ||
        (d.cveCount && d.cveCount > 0) ||
        (d.propagatedCveCount && d.propagatedCveCount > 0) ||
        (d.crossEdgeCount && d.crossEdgeCount > 0)) && (
        <div className="studio-node-chips">
          {d.cpu !== undefined && <span className="chip">{d.cpu} vCPU</span>}
          {d.ram !== undefined && <span className="chip">{d.ram} GB</span>}
          {d.storage !== undefined && <span className="chip">{d.storage} GB dysk</span>}
          {d.replicas !== undefined && d.replicas > 1 && <span className="chip chip-accent">×{d.replicas}</span>}
          {d.costPln !== undefined && <span className="chip chip-cost">{d.costPln} zł</span>}
          {d.cveCount !== undefined && d.cveCount > 0 && (
            <span className="chip chip-crit" title="Dopasowane podatności CVE">
              {d.cveCount} CVE
            </span>
          )}
          {d.propagatedCveCount !== undefined && d.propagatedCveCount > 0 && (
            <span className="chip chip-crit" title="Podatności propagowane z zasobów wewnętrznych blueprintu">
              +{d.propagatedCveCount} CVE wew.
            </span>
          )}
          {d.crossEdgeCount !== undefined && d.crossEdgeCount > 0 && (
            <span className="chip chip-accent" title="Powiązania zasobów wewnętrznych z innymi komponentami / blueprintami">
              ⇢ {d.crossEdgeCount} pow.
            </span>
          )}
        </div>
      )}

      {d.role === 'provider' && (d.cpuUtilPct !== undefined || d.ramUtilPct !== undefined) && (
        <div className="node-util-block">
          {utilBar('CPU', d.cpuUtilPct)}
          {utilBar('RAM', d.ramUtilPct)}
        </div>
      )}

      {d.nodeId && d.onOpenBlueprint && d.category !== 'Business' && (
        <div className="node-bp-actions nodrag nopan">
          <button
            type="button"
            className="node-bp-btn node-bp-stack"
            title="Otwórz Stos wykonawczy (silniki, runtime, wersje i CVE pod spodem)"
            onClick={(e) => {
              e.stopPropagation();
              d.onOpenBlueprint?.(d.nodeId!, 'stack');
            }}
          >
            <Cpu size={10} /> Stos{d.stackCount ? ` (${d.stackCount})` : ''}
          </button>
          <button
            type="button"
            className="node-bp-btn node-bp-logical"
            title={
              d.blueprintDomain
                ? 'Otwórz topologię i powiązania zasobów'
                : 'Otwórz Obiekty logiczne / zasoby wewnętrzne'
            }
            onClick={(e) => {
              e.stopPropagation();
              d.onOpenBlueprint?.(d.nodeId!, 'logical');
            }}
          >
            <GitBranch size={10} /> {d.blueprintDomain ? 'Topologia' : 'Obiekty'}
            {(d.childCount ?? d.logicalCount) ? ` (${d.childCount ?? d.logicalCount})` : ''}
          </button>
        </div>
      )}
    </div>
  );
}
