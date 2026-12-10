import { memo, useEffect } from 'react';
import { Handle, useUpdateNodeInternals, type NodeProps } from '@xyflow/react';
import { AlertTriangle, Cpu, GitBranch, Lock } from 'lucide-react';
import { getComponentLayerColor } from '../utils/builtinLayers';
import { getComponentPorts, getPortHandlePositionStyle } from '../utils/ports';
import { CategoryIcon } from './CategoryIcon';
import { NodeLayerStrip, NodeOverlayBadge, NodeSecurityBadge, type InfraNodeData } from './InfraNode';

export const HostGroupNode = memo(function HostGroupNode({ id, data, selected }: NodeProps) {
  const d = data as InfraNodeData & { hostedCount?: number };
  const securityFindingCount = d.securityFindingCount ?? 0;
  const updateNodeInternals = useUpdateNodeInternals();
  const accent = d.layerColor ?? getComponentLayerColor(d.typeKey, d.category);
  const impactClass = d.impactState ? ` impact-${d.impactState}` : '';
  const ports = getComponentPorts(d.role, d.category, d.typeKey, d.customPorts);
  const portsSig = ports.map((p) => `${p.id}:${p.type}:${p.position}`).join('|');

  useEffect(() => {
    updateNodeInternals(id);
  }, [id, portsSig, updateNodeInternals]);

  return (
    <div
      className={`host-group-node${selected ? ' is-selected' : ''}${impactClass}`}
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
            title={`${port.label} (${dirTag}) - ${port.hint}`}
          />
        );
      })}
      <div className="host-group-header">
        <span className="studio-node-icon" style={{ '--layer-accent': accent } as React.CSSProperties}>
          <CategoryIcon category={d.category} size={15} />
        </span>
        <strong>{d.name}</strong>
        <span className="host-group-sub">
          {d.typeLabel}
          {d.version && <span className="node-detail-only"> · {d.version}</span>}
        </span>
        {d.layerIndicators && d.layerIndicators.length > 0 && (
          <NodeLayerStrip indicators={d.layerIndicators} nodeId={d.nodeId ?? id} />
        )}
        <div className="host-group-pills">
          {d.cpu !== undefined && (
            <span className={`chip node-detail-only${(d.cpuUtilPct ?? 0) > 100 ? ' chip-crit' : ''}`}>
              {d.cpu} vCPU{d.cpuUtilPct != null ? ` (${d.cpuUtilPct}%)` : ''}
            </span>
          )}
          {d.ram !== undefined && (
            <span className={`chip node-detail-only${(d.ramUtilPct ?? 0) > 100 ? ' chip-crit' : ''}`}>
              {d.ram} GB{d.ramUtilPct != null ? ` (${d.ramUtilPct}%)` : ''}
            </span>
          )}
          {(d.layoutLocked || d.editLocked) && (
            <span
              className="node-lock-badge"
              title={
                d.editLocked
                  ? 'Zablokowany w tym widoku (Lock Layout / Edit - nie zastępuje RBAC)'
                  : 'Zablokowana pozycja w tym widoku (Lock Layout)'
              }
            >
              <Lock size={11} />
            </span>
          )}
          {d.hasWarning && (
            <span className="node-warn-badge" title="Ostrzeżenie alokacji">
              <AlertTriangle size={13} />
            </span>
          )}
          {securityFindingCount > 0 && (
            <NodeSecurityBadge count={securityFindingCount} critical={d.criticalSecurity} />
          )}
          {d.nodeId && d.onOpenBlueprint && (
            <div className="host-bp-actions node-bp-detail nodrag nopan">
              <button
                type="button"
                className="node-bp-btn node-bp-stack"
                onClick={(e) => {
                  e.stopPropagation();
                  d.onOpenBlueprint?.(d.nodeId!, 'stack');
                }}
              >
                <Cpu size={10} /> Stos
              </button>
              <button
                type="button"
                className="node-bp-btn node-bp-logical"
                onClick={(e) => {
                  e.stopPropagation();
                  d.onOpenBlueprint?.(d.nodeId!, 'logical');
                }}
              >
                <GitBranch size={10} /> {d.blueprintDomain ? 'Blueprint' : 'Obiekty'}
                {(d.childCount ?? d.logicalCount) ? ` (${d.childCount ?? d.logicalCount})` : ''}
              </button>
            </div>
          )}
        </div>
        {d.overlay && <NodeOverlayBadge overlay={d.overlay} nodeId={d.nodeId ?? id} />}
      </div>
    </div>
  );
});
