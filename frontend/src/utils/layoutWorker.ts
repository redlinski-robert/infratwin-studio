/**
 * VIEW-PRESET-19 (INFRA-177): Web Worker for off-main-thread deterministic auto-layout on large graphs (1,000+ nodes).
 */
import type { ComponentTypeDef, InfraModel, LayoutAlgorithm, Position } from '../types/infratwin';
import { computeViewAutoLayout } from './layout';

export interface LayoutWorkerRequest {
  requestId: number;
  model: InfraModel;
  types: ComponentTypeDef[];
  algorithm: LayoutAlgorithm;
  pinnedIds: string[];
  currentPositions: Record<string, Position>;
}

export interface LayoutWorkerResponse {
  requestId: number;
  positions: Record<string, Position>;
}

self.onmessage = (event: MessageEvent<LayoutWorkerRequest>) => {
  const { requestId, model, types, algorithm, pinnedIds, currentPositions } = event.data;
  const positions = computeViewAutoLayout(
    model,
    types,
    algorithm,
    new Set(pinnedIds),
    currentPositions
  );
  const reply: LayoutWorkerResponse = { requestId, positions };
  self.postMessage(reply);
};
