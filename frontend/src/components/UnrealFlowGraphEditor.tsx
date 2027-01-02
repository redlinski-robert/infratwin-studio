import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  applyEdgeChanges,
  applyNodeChanges,
  type Connection,
  type Edge,
  type EdgeChange,
  type Node,
  type NodeChange,
  type NodeProps,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  AlertTriangle,
  ArrowRight,
  LayoutGrid,
  Play,
  Plus,
  Search,
  Trash2,
} from 'lucide-react';
import { api } from '../api/client';
import { useI18n } from '../i18n';
import type {
  BehaviorFlowBlockCategory,
  BehaviorFlowBlockMeta,
  BehaviorFlowKind,
  BehaviorFlowPinMeta,
  BehaviorFlowPinType,
  BehaviorFlowPreviewResponse,
  ComponentNode,
  SignalDefinitionItem,
} from '../types/infratwin';

export interface FlowGraphNodeSpec {
  id: string;
  block_type: string;
  label: string;
  label_pl?: string;
  component_uid?: string | null;
  actor_role_tag?: string | null;
  params?: Record<string, unknown>;
  x?: number;
  y?: number;
}

export interface FlowGraphEdgeSpec {
  id: string;
  source: string;
  target: string;
  source_port?: string | null;
  target_port?: string | null;
  edge_kind?: 'exec' | 'data';
  condition?: string;
  label?: string;
}

export interface UnrealFlowGraphEditorProps {
  projectId?: string;
  flowKind: BehaviorFlowKind;
  nodes: FlowGraphNodeSpec[];
  edges: FlowGraphEdgeSpec[];
  blockCatalog: BehaviorFlowBlockMeta[];
  components: ComponentNode[];
  connectedComponentIds?: string[];
  signals?: SignalDefinitionItem[];
  readOnly?: boolean;
  onChangeNodes: (updater: (prev: FlowGraphNodeSpec[]) => FlowGraphNodeSpec[]) => void;
  onChangeEdges: (updater: (prev: FlowGraphEdgeSpec[]) => FlowGraphEdgeSpec[]) => void;
}

const ENTRY_BLOCK_TYPES = new Set(['trigger', 'business_trigger', 'mas_observe', 'event_trigger']);
const PURE_DATA_BLOCK_TYPES = new Set([
  'const_number',
  'math_op',
  'compare_op',
  'logic_op',
  'signal_sample',
  'get_metric',
  'var_get',
  'read_component_prop',
]);

export function resolveEntryNodeId(nodes: FlowGraphNodeSpec[]): string | null {
  if (nodes.length === 0) return null;
  const trigger = nodes.find((n) => ENTRY_BLOCK_TYPES.has(n.block_type));
  if (trigger) return trigger.id;
  const execNode = nodes.find((n) => !PURE_DATA_BLOCK_TYPES.has(n.block_type));
  return execNode?.id ?? nodes[0]?.id ?? null;
}

const ALL_FLOW_KINDS: BehaviorFlowKind[] = [
  'bot_workflow',
  'ai_agent_policy',
  'business_process',
  'decision_modifier',
  'subgraph',
  'event_flow',
];

export const DEFAULT_UNREAL_FLOW_BLOCKS: BehaviorFlowBlockMeta[] = [
  // Control & Loops
  {
    block_type: 'branch_if',
    category: 'control',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Branch (If / Else)',
    label_pl: 'Rozgałęzienie (If / Else)',
    default_params: { default_cond: true },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'condition', pin_type: 'bool', label: 'Cond' },
    ],
    outputs: [
      { name: 'true', pin_type: 'exec', label: 'True' },
      { name: 'false', pin_type: 'exec', label: 'False' },
    ],
  },
  {
    block_type: 'for_loop',
    category: 'control',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'For Loop',
    label_pl: 'Pętla For',
    default_params: { count: 3, max_iterations: 32 },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'count', pin_type: 'number', label: 'Count' },
    ],
    outputs: [
      { name: 'loop_body', pin_type: 'exec', label: 'Body' },
      { name: 'completed', pin_type: 'exec', label: 'Done' },
      { name: 'index', pin_type: 'number', label: 'Index' },
    ],
  },
  {
    block_type: 'while_loop',
    category: 'control',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'While Loop',
    label_pl: 'Pętla While',
    default_params: { max_iterations: 16 },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'condition', pin_type: 'bool', label: 'Cond' },
    ],
    outputs: [
      { name: 'loop_body', pin_type: 'exec', label: 'Body' },
      { name: 'completed', pin_type: 'exec', label: 'Done' },
      { name: 'iteration', pin_type: 'number', label: 'Iter' },
    ],
  },
  {
    block_type: 'sequence',
    category: 'control',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Sequence (Then 0..2)',
    label_pl: 'Sekwencja (Kolejno 0..2)',
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [
      { name: 'then_0', pin_type: 'exec', label: 'Then 0' },
      { name: 'then_1', pin_type: 'exec', label: 'Then 1' },
      { name: 'then_2', pin_type: 'exec', label: 'Then 2' },
    ],
  },
  {
    block_type: 'delay_wait',
    category: 'control',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Delay / Wait',
    label_pl: 'Opóźnienie / Czekaj',
    default_params: { seconds: 0.5 },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'seconds', pin_type: 'number', label: 'Sec' },
    ],
    outputs: [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
  },
  // Math & Variables
  {
    block_type: 'const_number',
    category: 'math',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Constant Number',
    label_pl: 'Stała liczbowa',
    default_params: { value: 1.0 },
    inputs: [],
    outputs: [{ name: 'value', pin_type: 'number', label: 'Value' }],
  },
  {
    block_type: 'math_op',
    category: 'math',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Math (+ − × ÷)',
    label_pl: 'Matematyka (+ − × ÷)',
    default_params: { op: 'add', a: 1.0, b: 1.0, min: 0.0, max: 100.0 },
    inputs: [
      { name: 'a', pin_type: 'number', label: 'A' },
      { name: 'b', pin_type: 'number', label: 'B' },
    ],
    outputs: [{ name: 'result', pin_type: 'number', label: 'Result' }],
  },
  {
    block_type: 'var_get',
    category: 'math',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Get Variable',
    label_pl: 'Odczytaj zmienną',
    default_params: { var_name: 'counter', default_value: 0.0 },
    inputs: [],
    outputs: [{ name: 'value', pin_type: 'number', label: 'Value' }],
  },
  {
    block_type: 'var_set',
    category: 'math',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Set Variable',
    label_pl: 'Ustaw zmienną',
    default_params: { var_name: 'counter', value: 0.0 },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'value', pin_type: 'number', label: 'Value' },
    ],
    outputs: [
      { name: 'exec_out', pin_type: 'exec', label: 'Out' },
      { name: 'value', pin_type: 'number', label: 'Value' },
    ],
  },
  // Logic & Comparisons
  {
    block_type: 'compare_op',
    category: 'logic',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Compare (> < ==)',
    label_pl: 'Porównanie (> < ==)',
    default_params: { op: 'gt', a: 0.0, b: 0.5 },
    inputs: [
      { name: 'a', pin_type: 'number', label: 'A' },
      { name: 'b', pin_type: 'number', label: 'B' },
    ],
    outputs: [{ name: 'result', pin_type: 'bool', label: 'Result' }],
  },
  {
    block_type: 'logic_op',
    category: 'logic',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Logic (AND / OR / NOT)',
    label_pl: 'Logika (AND / OR / NOT)',
    default_params: { op: 'and' },
    inputs: [
      { name: 'a', pin_type: 'bool', label: 'A' },
      { name: 'b', pin_type: 'bool', label: 'B' },
    ],
    outputs: [{ name: 'result', pin_type: 'bool', label: 'Result' }],
  },
  // Signals & Metrics
  {
    block_type: 'signal_sample',
    category: 'signal',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Sample Signal',
    label_pl: 'Próbkuj sygnał',
    default_params: { signal_key: '', scale: 1.0, offset: 0.0 },
    inputs: [],
    outputs: [{ name: 'value', pin_type: 'number', label: 'Value' }],
  },
  {
    block_type: 'get_metric',
    category: 'signal',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Get Infra Metric',
    label_pl: 'Pobierz metrykę infra',
    default_params: { metric: 'error_rate_pct' },
    inputs: [],
    outputs: [{ name: 'value', pin_type: 'number', label: 'Value' }],
  },
  {
    block_type: 'emit_signal',
    category: 'signal',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Emit Signal / Metric',
    label_pl: 'Emituj sygnał / metrykę',
    default_params: { metric: 'custom_event' },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'value', pin_type: 'number', label: 'Value' },
    ],
    outputs: [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
  },
  // Bot domain
  {
    block_type: 'trigger',
    category: 'bot',
    flow_kinds: ['bot_workflow'],
    label: 'Trigger (Schedule / Event)',
    label_pl: 'Wyzwalacz (Harmonogram / Zdarzenie)',
    default_params: { interval_sec: 5 },
    inputs: [],
    outputs: [
      { name: 'exec_out', pin_type: 'exec', label: 'Out' },
      { name: 'tick', pin_type: 'number', label: 'Tick' },
    ],
  },
  {
    block_type: 'circuit_breaker_gate',
    category: 'bot',
    flow_kinds: ['bot_workflow'],
    label: 'Circuit Breaker Gate',
    label_pl: 'Bramka Circuit Breaker',
    default_params: { failure_threshold_pct: 50, open_sec: 15 },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'error_rate', pin_type: 'number', label: 'Err %' },
    ],
    outputs: [
      { name: 'closed', pin_type: 'exec', label: 'Closed' },
      { name: 'open', pin_type: 'exec', label: 'Open' },
      { name: 'open_flag', pin_type: 'bool', label: 'Is Open' },
    ],
  },
  {
    block_type: 'http_call',
    category: 'bot',
    flow_kinds: ['bot_workflow'],
    label: 'HTTP / gRPC Call',
    label_pl: 'Wywołanie HTTP / gRPC',
    default_params: { timeout_sec: 2.0, expected_latency_ms: 85 },
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [
      { name: 'ok', pin_type: 'exec', label: '2xx' },
      { name: 'error', pin_type: 'exec', label: '5xx/Err' },
      { name: 'latency_ms', pin_type: 'number', label: 'Lat ms' },
    ],
  },
  {
    block_type: 'status_branch',
    category: 'bot',
    flow_kinds: ['bot_workflow'],
    label: 'Status Code Branch',
    label_pl: 'Rozgałęzienie po kodzie HTTP',
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [
      { name: 'ok_2xx', pin_type: 'exec', label: '2xx' },
      { name: 'retry_429', pin_type: 'exec', label: '429/5xx' },
    ],
  },
  {
    block_type: 'backoff_delay',
    category: 'bot',
    flow_kinds: ['bot_workflow'],
    label: 'Exponential Backoff',
    label_pl: 'Opóźnienie Backoff',
    default_params: { base_sec: 1.0, max_sec: 16.0, max_retries: 3 },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'attempt', pin_type: 'number', label: 'Attempt' },
    ],
    outputs: [
      { name: 'exec_out', pin_type: 'exec', label: 'Out' },
      { name: 'delay_sec', pin_type: 'number', label: 'Delay s' },
    ],
  },
  {
    block_type: 'rate_limit_bucket',
    category: 'bot',
    flow_kinds: ['bot_workflow'],
    label: 'Token Bucket Rate Limit',
    label_pl: 'Limit przepustowości (Token Bucket)',
    default_params: { rps_cap: 50 },
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [
      { name: 'allowed', pin_type: 'exec', label: 'Allowed' },
      { name: 'throttled', pin_type: 'exec', label: 'Throttled' },
    ],
  },
  {
    block_type: 'switch_target',
    category: 'bot',
    flow_kinds: ['bot_workflow'],
    label: 'Switch Target / Failover',
    label_pl: 'Przełączenie celu / Failover',
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
  },
  {
    block_type: 'health_probe',
    category: 'bot',
    flow_kinds: ['bot_workflow'],
    label: 'Half-Open Health Probe',
    label_pl: 'Sonda zdrowia (Half-Open)',
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [
      { name: 'healthy', pin_type: 'exec', label: 'Healthy' },
      { name: 'unhealthy', pin_type: 'exec', label: 'Failed' },
    ],
  },
  {
    block_type: 'dead_letter',
    category: 'bot',
    flow_kinds: ['bot_workflow'],
    label: 'Dead Letter Queue',
    label_pl: 'Kolejka błędów (DLQ)',
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [],
  },
  {
    block_type: 'complete',
    category: 'bot',
    flow_kinds: ['bot_workflow'],
    label: 'Complete',
    label_pl: 'Zakończ',
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [],
  },
  // Business Process domain
  {
    block_type: 'business_trigger',
    category: 'business',
    flow_kinds: ['business_process'],
    label: 'Process Start',
    label_pl: 'Start procesu',
    default_params: {},
    inputs: [],
    outputs: [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
  },
  {
    block_type: 'business_step',
    category: 'business',
    flow_kinds: ['business_process'],
    label: 'Business Step',
    label_pl: 'Krok biznesowy',
    default_params: { expected_latency_ms: 120 },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'latency_ms', pin_type: 'number', label: 'Lat ms' },
    ],
    outputs: [
      { name: 'exec_out', pin_type: 'exec', label: 'Out' },
      { name: 'elapsed_ms', pin_type: 'number', label: 'Elapsed' },
    ],
  },
  {
    block_type: 'component_call',
    category: 'business',
    flow_kinds: ['business_process'],
    label: 'Infra Component Call',
    label_pl: 'Wywołanie komponentu infra',
    default_params: { expected_latency_ms: 180 },
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [
      { name: 'ok', pin_type: 'exec', label: 'OK' },
      { name: 'error', pin_type: 'exec', label: 'Error' },
      { name: 'latency_ms', pin_type: 'number', label: 'Lat ms' },
    ],
  },
  {
    block_type: 'decision_gate',
    category: 'business',
    flow_kinds: ['business_process', 'decision_modifier'],
    label: 'Decision Gate',
    label_pl: 'Bramka decyzyjna',
    default_params: { default_cond: true },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'condition', pin_type: 'bool', label: 'Cond' },
    ],
    outputs: [
      { name: 'true', pin_type: 'exec', label: 'Yes' },
      { name: 'false', pin_type: 'exec', label: 'No' },
    ],
  },
  {
    block_type: 'sla_timer',
    category: 'business',
    flow_kinds: ['business_process'],
    label: 'SLA Timer / Timeout',
    label_pl: 'Timer SLA / Timeout',
    default_params: { sla_limit_ms: 2500 },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'limit_ms', pin_type: 'number', label: 'Limit ms' },
    ],
    outputs: [
      { name: 'within_sla', pin_type: 'exec', label: 'OK' },
      { name: 'breached', pin_type: 'exec', label: 'Breach' },
      { name: 'elapsed_ms', pin_type: 'number', label: 'Elapsed' },
    ],
  },
  {
    block_type: 'business_complete',
    category: 'business',
    flow_kinds: ['business_process'],
    label: 'Process Complete',
    label_pl: 'Zakończenie procesu',
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [],
  },
  {
    block_type: 'business_compensate',
    category: 'business',
    flow_kinds: ['business_process'],
    label: 'Compensate / Rollback',
    label_pl: 'Kompensacja / Rollback',
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [],
  },
  // AI Agent / MAS domain
  {
    block_type: 'mas_observe',
    category: 'ai_mas',
    flow_kinds: ['ai_agent_policy'],
    label: 'Observe Blackboard & Pheromones',
    label_pl: 'Obserwuj tablicę i feromony',
    default_params: {},
    inputs: [],
    outputs: [
      { name: 'exec_out', pin_type: 'exec', label: 'Out' },
      { name: 'intensity', pin_type: 'number', label: 'Pheromone' },
    ],
  },
  {
    block_type: 'shared_memory_read',
    category: 'ai_mas',
    flow_kinds: ['ai_agent_policy'],
    label: 'Shared Memory Read',
    label_pl: 'Odczyt wspólnej pamięci',
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [
      { name: 'exec_out', pin_type: 'exec', label: 'Out' },
      { name: 'hit', pin_type: 'bool', label: 'Hit' },
      { name: 'poisoned', pin_type: 'bool', label: 'Poisoned' },
    ],
  },
  {
    block_type: 'shared_memory_write',
    category: 'ai_mas',
    flow_kinds: ['ai_agent_policy'],
    label: 'Shared Memory Write',
    label_pl: 'Zapis do wspólnej pamięci',
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
  },
  {
    block_type: 'llm_plan',
    category: 'ai_mas',
    flow_kinds: ['ai_agent_policy'],
    label: 'LLM Reasoning Turn',
    label_pl: 'Tura wnioskowania LLM',
    default_params: { tokens: 2200, latency_ms: 650 },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'max_tokens', pin_type: 'number', label: 'Budget' },
    ],
    outputs: [
      { name: 'exec_out', pin_type: 'exec', label: 'Next' },
      { name: 'budget_hit', pin_type: 'exec', label: 'Cap Hit' },
      { name: 'tokens_used', pin_type: 'number', label: 'Tokens' },
    ],
  },
  {
    block_type: 'tool_call',
    category: 'ai_mas',
    flow_kinds: ['ai_agent_policy'],
    label: 'Tool Service Call',
    label_pl: 'Wywołanie narzędzia',
    default_params: { expected_latency_ms: 140 },
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [
      { name: 'ok', pin_type: 'exec', label: 'OK' },
      { name: 'error', pin_type: 'exec', label: 'Error' },
      { name: 'latency_ms', pin_type: 'number', label: 'Lat ms' },
    ],
  },
  {
    block_type: 'a2a_or_blackboard',
    category: 'ai_mas',
    flow_kinds: ['ai_agent_policy'],
    label: 'Delegate (A2A / Blackboard)',
    label_pl: 'Deleguj (A2A / Tablica)',
    default_params: { mode: 'a2a' },
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
  },
  {
    block_type: 'pheromone_deposit',
    category: 'ai_mas',
    flow_kinds: ['ai_agent_policy'],
    label: 'Deposit Digital Pheromone',
    label_pl: 'Zdeponuj feromon cyfrowy',
    default_params: { channel: 'congestion', delta: 0.35 },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'delta', pin_type: 'number', label: 'Delta' },
    ],
    outputs: [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
  },
  // Simulation Event & Protective Buffer domain (`event_flow`)
  {
    block_type: 'event_trigger',
    category: 'event',
    flow_kinds: ['event_flow'],
    label: 'Event Trigger (Start)',
    label_pl: 'Wyzwalacz zdarzenia (Start)',
    default_params: { duration_min: 45.0, severity: 3.0 },
    inputs: [],
    outputs: [
      { name: 'exec_out', pin_type: 'exec', label: 'Start' },
      { name: 'duration_min', pin_type: 'number', label: 'Dur (min)' },
      { name: 'severity', pin_type: 'number', label: 'Severity' },
    ],
  },
  {
    block_type: 'read_component_prop',
    category: 'event',
    flow_kinds: ALL_FLOW_KINDS,
    label: 'Read Infrastructure Property (3VL)',
    label_pl: 'Odczytaj właściwość komponentu (3VL)',
    default_params: { property_key: 'battery_runtime_minutes', fallback_value: 0.0, fallback_bool: false },
    inputs: [],
    outputs: [
      { name: 'value', pin_type: 'number', label: 'Num' },
      { name: 'bool_val', pin_type: 'bool', label: 'Bool' },
      { name: 'is_known', pin_type: 'bool', label: 'Known' },
    ],
  },
  {
    block_type: 'check_control',
    category: 'event',
    flow_kinds: ['event_flow', 'decision_modifier'],
    label: 'Check Protection / Control (3VL)',
    label_pl: 'Sprawdź zabezpieczenie / mechanizm (3VL)',
    default_params: { control_key: 'auto_transfer_switch' },
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [
      { name: 'active', pin_type: 'exec', label: 'Active' },
      { name: 'inactive', pin_type: 'exec', label: 'Inactive' },
      { name: 'unknown', pin_type: 'exec', label: 'Unknown' },
      { name: 'is_active', pin_type: 'bool', label: 'Active?' },
    ],
  },
  {
    block_type: 'emit_state_effect',
    category: 'event',
    flow_kinds: ['event_flow'],
    label: 'Emit Infrastructure State Effect',
    label_pl: 'Emituj efekt stanu infrastruktury',
    default_params: {
      failure_mode: 'power_outage',
      availability: 'unavailable',
      execution: 'stopped',
      reversible: true,
      replace_mult: 0.0,
      degrade_only: false,
    },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'grace_delay_min', pin_type: 'number', label: 'Grace (min)' },
    ],
    outputs: [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
  },
  {
    block_type: 'emit_secondary_event',
    category: 'event',
    flow_kinds: ['event_flow'],
    label: 'Emit Follow-up Event',
    label_pl: 'Emituj zdarzenie wtórne',
    default_params: {
      event_type: 'evt.power_restored',
      delay_min: 0.0,
      reversible: true,
    },
    inputs: [
      { name: 'exec_in', pin_type: 'exec', label: 'In' },
      { name: 'delay_min', pin_type: 'number', label: 'Delay min' },
    ],
    outputs: [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
  },
  {
    block_type: 'absorb_event',
    category: 'event',
    flow_kinds: ['event_flow'],
    label: 'Absorb / Mitigate Locally',
    label_pl: 'Pochłoń zdarzenie (mitygacja lokalna)',
    default_params: { reason: 'Absorbed by local redundancy / buffer', degrade_redundancy: true },
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [],
  },
];

const FALLBACK_BY_TYPE = new Map(DEFAULT_UNREAL_FLOW_BLOCKS.map((b) => [b.block_type, b]));

const MATH_OP_SYMBOLS: Record<string, string> = {
  add: '+',
  sub: '−',
  mul: '×',
  div: '÷',
  mod: 'mod',
  pow: '^',
  min: 'min',
  max: 'max',
  clamp: 'clamp',
};

const COMPARE_OP_SYMBOLS: Record<string, string> = {
  gt: '>',
  gte: '≥',
  lt: '<',
  lte: '≤',
  eq: '==',
  neq: '≠',
};

function resolveBlockMeta(blockType: string, catalogByType: Map<string, BehaviorFlowBlockMeta>): BehaviorFlowBlockMeta {
  const fromCatalog = catalogByType.get(blockType);
  const fromFallback = FALLBACK_BY_TYPE.get(blockType);
  if (fromCatalog) {
    return {
      ...fromFallback,
      ...fromCatalog,
      category: fromCatalog.category ?? fromFallback?.category ?? 'control',
      inputs: fromCatalog.inputs && fromCatalog.inputs.length > 0 ? fromCatalog.inputs : fromFallback?.inputs ?? [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
      outputs: fromCatalog.outputs && fromCatalog.outputs.length > 0 ? fromCatalog.outputs : fromFallback?.outputs ?? [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
    };
  }
  if (fromFallback) return fromFallback;
  return {
    block_type: blockType,
    category: 'control',
    flow_kinds: ALL_FLOW_KINDS,
    label: blockType,
    label_pl: blockType,
    default_params: {},
    inputs: [{ name: 'exec_in', pin_type: 'exec', label: 'In' }],
    outputs: [{ name: 'exec_out', pin_type: 'exec', label: 'Out' }],
  };
}

function pinStrokeToken(pinType: BehaviorFlowPinType): string {
  if (pinType === 'exec') return 'var(--text-strong)';
  if (pinType === 'number') return 'var(--ok)';
  if (pinType === 'bool') return 'var(--crit)';
  return 'var(--purple)';
}

function parseHandle(handleId: string | null | undefined): { dir: 'in' | 'out'; pinName: string } | null {
  if (!handleId) return null;
  if (handleId.startsWith('in:')) return { dir: 'in', pinName: handleId.slice(3) };
  if (handleId.startsWith('out:')) return { dir: 'out', pinName: handleId.slice(4) };
  return null;
}

function formatDebugValue(val: unknown): string {
  if (typeof val === 'boolean') return val ? 'true' : 'false';
  if (typeof val === 'number') return Number.isInteger(val) ? String(val) : val.toFixed(2);
  if (val == null) return '';
  return String(val).slice(0, 14);
}

interface UnrealNodeData extends Record<string, unknown> {
  spec: FlowGraphNodeSpec;
  meta: BehaviorFlowBlockMeta;
  locale: 'pl' | 'en';
  boundCompName?: string;
  liveOutputs?: Record<string, unknown>;
  isVisited: boolean;
  readOnly: boolean;
  onDelete: (nodeId: string) => void;
}

function UnrealBlueprintNode({ id, data, selected }: NodeProps<Node<UnrealNodeData>>) {
  const { spec, meta, locale, boundCompName, liveOutputs, isVisited, readOnly, onDelete } = data;
  const inputs = meta.inputs ?? [];
  const outputs = meta.outputs ?? [];
  const cat = meta.category ?? 'control';
  const params = spec.params ?? {};

  const summaryChips: { text: string; isComp?: boolean }[] = [];
  if (boundCompName) {
    summaryChips.push({ text: boundCompName, isComp: true });
  }
  if (spec.block_type === 'const_number') {
    summaryChips.push({ text: `= ${String(params.value ?? 0)}` });
  } else if (spec.block_type === 'math_op') {
    const op = String(params.op ?? 'add');
    summaryChips.push({ text: `op: ${MATH_OP_SYMBOLS[op] ?? op}` });
  } else if (spec.block_type === 'compare_op') {
    const op = String(params.op ?? 'gt');
    summaryChips.push({ text: `A ${COMPARE_OP_SYMBOLS[op] ?? op} B` });
  } else if (spec.block_type === 'logic_op') {
    summaryChips.push({ text: String(params.op ?? 'and').toUpperCase() });
  } else if (spec.block_type === 'for_loop') {
    summaryChips.push({ text: `count: ${String(params.count ?? 3)}` });
  } else if (spec.block_type === 'while_loop') {
    summaryChips.push({ text: `max: ${String(params.max_iterations ?? 16)}` });
  } else if (spec.block_type === 'var_get' || spec.block_type === 'var_set') {
    summaryChips.push({ text: `$${String(params.var_name ?? 'counter')}` });
  } else if (spec.block_type === 'signal_sample' && params.signal_key) {
    summaryChips.push({ text: `sig: ${String(params.signal_key)}` });
  } else if (spec.block_type === 'get_metric') {
    summaryChips.push({ text: String(params.metric ?? 'error_rate_pct') });
  } else if (spec.block_type === 'sla_timer') {
    summaryChips.push({ text: `SLA ≤ ${String(params.sla_limit_ms ?? 2500)}ms` });
  } else if (spec.block_type === 'delay_wait') {
    summaryChips.push({ text: `${String(params.seconds ?? 0.5)}s` });
  } else if (spec.block_type === 'event_trigger') {
    summaryChips.push({ text: `${String(params.duration_min ?? 45)}m` });
  } else if (spec.block_type === 'read_component_prop') {
    summaryChips.push({ text: String(params.property_key ?? 'battery_runtime_minutes') });
  } else if (spec.block_type === 'check_control') {
    summaryChips.push({ text: String(params.control_key ?? 'auto_transfer_switch') });
  } else if (spec.block_type === 'emit_state_effect') {
    summaryChips.push({ text: String(params.failure_mode ?? 'power_outage') });
  }

  return (
    <div
      className={`uflow-node${selected ? ' is-selected' : ''}${isVisited ? ' is-visited' : ''}`}
      data-testid={`flow-block-${id}`}
    >
      <div className={`uflow-node-head cat-${cat}`}>
        <span className="uflow-node-title" title={spec.block_type}>
          {locale === 'pl' ? spec.label_pl || spec.label : spec.label}
        </span>
        <span className="uflow-node-head-right">
          <span className="uflow-node-type-badge">{spec.block_type}</span>
          {!readOnly && (
            <button
              type="button"
              className="uflow-node-del"
              title="Delete block"
              data-testid={`flow-delete-block-${id}`}
              onClick={(e) => {
                e.stopPropagation();
                onDelete(id);
              }}
            >
              <Trash2 size={10} />
            </button>
          )}
        </span>
      </div>

      <div className="uflow-node-body">
        <div className="uflow-pins-grid">
          <div className="uflow-pins-col left">
            {inputs.map((pin) => (
              <div key={pin.name} className={`uflow-pin-row pin-${pin.pin_type}`}>
                <Handle
                  id={`in:${pin.name}`}
                  type="target"
                  position={Position.Left}
                  className={`uflow-pin-handle pin-${pin.pin_type}`}
                  title={`${pin.label} (${pin.pin_type})`}
                />
                <span>{pin.pin_type === 'exec' ? `▶ ${pin.label}` : pin.label}</span>
              </div>
            ))}
          </div>

          <div className="uflow-pins-col right">
            {outputs.map((pin) => {
              const liveVal = liveOutputs && pin.name in liveOutputs ? liveOutputs[pin.name] : undefined;
              return (
                <div key={pin.name} className={`uflow-pin-row pin-${pin.pin_type}`}>
                  {liveVal !== undefined && (
                    <span className="uflow-live-val" data-testid={`flow-live-${id}-${pin.name}`}>
                      {formatDebugValue(liveVal)}
                    </span>
                  )}
                  <span>{pin.pin_type === 'exec' ? `${pin.label} ▶` : pin.label}</span>
                  <Handle
                    id={`out:${pin.name}`}
                    type="source"
                    position={Position.Right}
                    className={`uflow-pin-handle pin-${pin.pin_type}`}
                    title={`${pin.label} (${pin.pin_type})`}
                  />
                </div>
              );
            })}
          </div>
        </div>

        {summaryChips.length > 0 && (
          <div className="uflow-node-meta">
            {summaryChips.map((chip, idx) => (
              <span key={idx} className={`uflow-meta-chip${chip.isComp ? ' comp' : ''}`}>
                {chip.text}
              </span>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

const UFLOW_NODE_TYPES = {
  unrealBlock: UnrealBlueprintNode,
};

const UFLOW_FIT_VIEW_OPTIONS = { padding: 0.2 };
const UFLOW_DELETE_KEYS = ['Delete', 'Backspace'];

function computeAutoLayout(
  nodes: FlowGraphNodeSpec[],
  edges: FlowGraphEdgeSpec[],
  catalogByType: Map<string, BehaviorFlowBlockMeta>
): FlowGraphNodeSpec[] {
  if (nodes.length === 0) return nodes;
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const execAdj = new Map<string, string[]>();
  const inDeg = new Map<string, number>();
  for (const n of nodes) {
    execAdj.set(n.id, []);
    inDeg.set(n.id, 0);
  }
  for (const e of edges) {
    if (e.edge_kind === 'data') continue;
    if (byId.has(e.source) && byId.has(e.target)) {
      execAdj.get(e.source)!.push(e.target);
      inDeg.set(e.target, (inDeg.get(e.target) ?? 0) + 1);
    }
  }

  const pureIds = new Set<string>();
  const execIds: string[] = [];
  for (const n of nodes) {
    const meta = resolveBlockMeta(n.block_type, catalogByType);
    const hasExec =
      (meta.inputs ?? []).some((p) => p.pin_type === 'exec') ||
      (meta.outputs ?? []).some((p) => p.pin_type === 'exec');
    if (hasExec) execIds.push(n.id);
    else pureIds.add(n.id);
  }

  // BFS column assignment for exec nodes
  const col = new Map<string, number>();
  const queue: string[] = [];
  for (const id of execIds) {
    if ((inDeg.get(id) ?? 0) === 0) {
      col.set(id, 0);
      queue.push(id);
    }
  }
  if (queue.length === 0 && execIds.length > 0) {
    col.set(execIds[0], 0);
    queue.push(execIds[0]);
  }
  while (queue.length > 0) {
    const cur = queue.shift()!;
    const c = col.get(cur) ?? 0;
    for (const nxt of execAdj.get(cur) ?? []) {
      if (!col.has(nxt)) {
        col.set(nxt, c + 1);
        queue.push(nxt);
      }
    }
  }
  let maxCol = 0;
  for (const id of execIds) {
    if (!col.has(id)) col.set(id, maxCol + 1);
    maxCol = Math.max(maxCol, col.get(id)!);
  }

  const colRows = new Map<number, number>();
  const pos = new Map<string, { x: number; y: number }>();
  for (const id of execIds) {
    const c = col.get(id) ?? 0;
    const r = colRows.get(c) ?? 0;
    colRows.set(c, r + 1);
    pos.set(id, { x: 40 + c * 285, y: 40 + r * 155 });
  }

  // Place pure data nodes neatly on a lower swimlane aligned near their consumer
  let pureIdx = 0;
  for (const id of pureIds) {
    const consumerEdge = edges.find((e) => e.source === id && pos.has(e.target));
    const consumerPos = consumerEdge ? pos.get(consumerEdge.target) : undefined;
    const x = consumerPos ? Math.max(40, consumerPos.x - 120) : 40 + pureIdx * 240;
    const y = 260 + (pureIdx % 3) * 135;
    pos.set(id, { x, y });
    pureIdx += 1;
  }

  return nodes.map((n) => {
    const p = pos.get(n.id);
    return p ? { ...n, x: p.x, y: p.y } : n;
  });
}

function categoryOrderForFlow(flowKind: BehaviorFlowKind): BehaviorFlowBlockCategory[] {
  const domainFirst: BehaviorFlowBlockCategory =
    flowKind === 'business_process'
      ? 'business'
      : flowKind === 'ai_agent_policy'
        ? 'ai_mas'
        : flowKind === 'event_flow'
          ? 'event'
          : 'bot';
  const rest: BehaviorFlowBlockCategory[] = ['control', 'math', 'logic', 'signal', 'event', 'business', 'bot', 'ai_mas'];
  return [domainFirst, ...rest.filter((c) => c !== domainFirst)];
}

export function UnrealFlowGraphEditor({
  projectId,
  flowKind,
  nodes,
  edges,
  blockCatalog,
  components,
  connectedComponentIds,
  signals = [],
  readOnly = false,
  onChangeNodes,
  onChangeEdges,
}: UnrealFlowGraphEditorProps) {
  const { locale, t } = useI18n();
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(() => nodes[0]?.id ?? null);
  const [paletteSearch, setPaletteSearch] = useState('');
  const [activeCategory, setActiveCategory] = useState<BehaviorFlowBlockCategory | 'all'>('all');
  const [newEdgeTarget, setNewEdgeTarget] = useState('');
  const [newEdgeSourcePort, setNewEdgeSourcePort] = useState('');
  const [newEdgeTargetPort, setNewEdgeTargetPort] = useState('');
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewResult, setPreviewResult] = useState<BehaviorFlowPreviewResponse | null>(null);
  const [previewError, setPreviewError] = useState('');
  const [testEventDurationMin, setTestEventDurationMin] = useState<number>(45);
  const [testEventAts, setTestEventAts] = useState<'unknown' | 'true' | 'false'>('unknown');
  const [testEventBatteryMin, setTestEventBatteryMin] = useState<string>('');

  // Merge API catalog with full local Unreal definitions so every block always has typed pins
  const mergedCatalog = useMemo(() => {
    const map = new Map<string, BehaviorFlowBlockMeta>();
    for (const fb of DEFAULT_UNREAL_FLOW_BLOCKS) {
      map.set(fb.block_type, fb);
    }
    for (const item of blockCatalog) {
      const fb = map.get(item.block_type);
      map.set(item.block_type, {
        ...fb,
        ...item,
        category: item.category ?? fb?.category ?? 'control',
        inputs: item.inputs && item.inputs.length > 0 ? item.inputs : fb?.inputs ?? [],
        outputs: item.outputs && item.outputs.length > 0 ? item.outputs : fb?.outputs ?? [],
      });
    }
    return Array.from(map.values());
  }, [blockCatalog]);

  const catalogByType = useMemo(
    () => new Map(mergedCatalog.map((b) => [b.block_type, b])),
    [mergedCatalog]
  );

  const visiblePalette = useMemo(() => {
    const q = paletteSearch.trim().toLowerCase();
    return mergedCatalog.filter((b) => {
      const fitsKind = b.flow_kinds.includes(flowKind) || b.category === 'control' || b.category === 'math' || b.category === 'logic' || b.category === 'signal';
      if (!fitsKind) return false;
      if (activeCategory !== 'all' && (b.category ?? 'control') !== activeCategory) return false;
      if (!q) return true;
      return (
        b.block_type.toLowerCase().includes(q) ||
        b.label.toLowerCase().includes(q) ||
        b.label_pl.toLowerCase().includes(q)
      );
    });
  }, [mergedCatalog, flowKind, activeCategory, paletteSearch]);

  const groupedPalette = useMemo(() => {
    const order = categoryOrderForFlow(flowKind);
    const groups: { category: BehaviorFlowBlockCategory; items: BehaviorFlowBlockMeta[] }[] = [];
    for (const cat of order) {
      const items = visiblePalette.filter((b) => (b.category ?? 'control') === cat);
      if (items.length > 0) groups.push({ category: cat, items });
    }
    return groups;
  }, [visiblePalette, flowKind]);

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) ?? null,
    [nodes, selectedNodeId]
  );
  const selectedMeta = useMemo(
    () => (selectedNode ? resolveBlockMeta(selectedNode.block_type, catalogByType) : null),
    [selectedNode, catalogByType]
  );
  const outgoingEdges = useMemo(
    () => edges.filter((e) => e.source === selectedNodeId),
    [edges, selectedNodeId]
  );

  const categoryLabel = (cat: BehaviorFlowBlockCategory): string => {
    switch (cat) {
      case 'control': return t('behavioral.flowEditor.catControl');
      case 'math': return t('behavioral.flowEditor.catMath');
      case 'logic': return t('behavioral.flowEditor.catLogic');
      case 'signal': return t('behavioral.flowEditor.catSignal');
      case 'bot': return t('behavioral.flowEditor.catBot');
      case 'business': return t('behavioral.flowEditor.catBusiness');
      case 'ai_mas': return t('behavioral.flowEditor.catAiMas');
      case 'event': return t('behavioral.flowEditor.catEvent');
    }
  };

  const handleDeleteNode = useCallback(
    (nodeId: string) => {
      if (readOnly) return;
      onChangeNodes((prev) => prev.filter((n) => n.id !== nodeId));
      onChangeEdges((prev) => prev.filter((e) => e.source !== nodeId && e.target !== nodeId));
      setSelectedNodeId((cur) => (cur === nodeId ? null : cur));
    },
    [readOnly, onChangeNodes, onChangeEdges]
  );

  const handleAddBlock = (meta: BehaviorFlowBlockMeta) => {
    if (readOnly) return;
    let idx = nodes.length + 1;
    let id = `${meta.block_type}_${idx}`;
    const existingIds = new Set(nodes.map((n) => n.id));
    while (existingIds.has(id)) {
      idx += 1;
      id = `${meta.block_type}_${idx}`;
    }

    const sel = nodes.find((n) => n.id === selectedNodeId);
    const hasExecIn = (meta.inputs ?? []).some((p) => p.pin_type === 'exec');
    const newX = sel ? (sel.x ?? 80) + 275 : 40 + (nodes.length % 4) * 265;
    const newY = sel ? (hasExecIn ? (sel.y ?? 60) : (sel.y ?? 60) + 150) : 40 + Math.floor(nodes.length / 4) * 160;

    const newNode: FlowGraphNodeSpec = {
      id,
      block_type: meta.block_type,
      label: meta.label,
      label_pl: meta.label_pl,
      params: { ...meta.default_params },
      x: newX,
      y: newY,
    };
    onChangeNodes((prev) => [...prev, newNode]);

    // Auto-wire exec chain when adding an exec-enabled block while an exec-output node is selected
    if (sel && hasExecIn) {
      const selMeta = resolveBlockMeta(sel.block_type, catalogByType);
      const firstExecOut = (selMeta.outputs ?? []).find((p) => p.pin_type === 'exec');
      const firstExecIn = (meta.inputs ?? []).find((p) => p.pin_type === 'exec');
      if (firstExecOut && firstExecIn) {
        const edgeId = `e_${Date.now().toString(36).slice(-4)}_${edges.length + 1}`;
        onChangeEdges((prev) => [
          ...prev,
          {
            id: edgeId,
            source: sel.id,
            target: id,
            source_port: firstExecOut.name,
            target_port: firstExecIn.name,
            edge_kind: 'exec',
            condition: firstExecOut.name === 'exec_out' ? 'always' : firstExecOut.name,
          },
        ]);
      }
    }
    setSelectedNodeId(id);
  };

  const patchSelectedNode = (patch: Partial<FlowGraphNodeSpec>) => {
    if (readOnly || !selectedNodeId) return;
    onChangeNodes((prev) => prev.map((n) => (n.id === selectedNodeId ? { ...n, ...patch } : n)));
  };

  const patchSelectedParam = (key: string, value: unknown) => {
    if (readOnly || !selectedNodeId) return;
    onChangeNodes((prev) =>
      prev.map((n) =>
        n.id === selectedNodeId ? { ...n, params: { ...(n.params ?? {}), [key]: value } } : n
      )
    );
  };

  const handleAutoLayout = () => {
    if (readOnly) return;
    onChangeNodes((prev) => computeAutoLayout(prev, edges, catalogByType));
  };

  const handleTestGraph = async () => {
    if (!projectId || previewBusy) return;
    setPreviewBusy(true);
    setPreviewError('');
    try {
      let eventContext: Record<string, unknown> | undefined;
      if (flowKind === 'event_flow') {
        const targetProps: Record<string, unknown> = {};
        const targetControls: Record<string, unknown> = {};
        if (testEventAts === 'true') {
          targetProps.auto_transfer_switch = true;
          targetControls.auto_transfer_switch = true;
        } else if (testEventAts === 'false') {
          targetProps.auto_transfer_switch = false;
          targetControls.auto_transfer_switch = false;
        }
        const parsedBat = testEventBatteryMin.trim() !== '' ? Number(testEventBatteryMin) : Number.NaN;
        if (Number.isFinite(parsedBat) && parsedBat >= 0) {
          targetProps.battery_runtime_minutes = parsedBat;
        }
        eventContext = {
          duration_min: Math.max(0.5, Number.isFinite(testEventDurationMin) ? testEventDurationMin : 45),
          target_properties: targetProps,
          target_controls: targetControls,
        };
      }
      const res = await api.previewBehaviorFlow(projectId, {
        flow_kind: flowKind,
        graph: {
          schema_version: 'block_flow_v1',
          entry_node_id: resolveEntryNodeId(nodes),
          nodes,
          edges,
        },
        ...(eventContext ? { event_context: eventContext } : {}),
      });
      setPreviewResult(res);
    } catch (e) {
      setPreviewError(e instanceof Error ? e.message : String(e));
    } finally {
      setPreviewBusy(false);
    }
  };

  const visitedSet = useMemo(
    () => new Set(previewResult?.visited_node_ids ?? []),
    [previewResult]
  );

  // Preserve ReactFlow v12 measured node dimensions across controlled state updates so dragging / editing
  // NEVER resets `node.measured` (which causes `@xyflow/react` to hide nodes with `visibility: hidden`).
  const measuredSizesRef = useRef<Map<string, { width: number; height: number }>>(new Map());

  // Build ReactFlow nodes & edges
  const rfNodes = useMemo<Node<UnrealNodeData>[]>(() => {
    return nodes.map((n, idx) => {
      const meta = resolveBlockMeta(n.block_type, catalogByType);
      const boundComp = components.find(
        (c) => c.id === n.component_uid || c.component_uid === n.component_uid
      );
      const knownMeasured = measuredSizesRef.current.get(n.id);
      return {
        id: n.id,
        type: 'unrealBlock',
        position: { x: typeof n.x === 'number' ? n.x : 40 + (idx % 4) * 270, y: typeof n.y === 'number' ? n.y : 40 + Math.floor(idx / 4) * 155 },
        selected: n.id === selectedNodeId,
        ...(knownMeasured ? { measured: knownMeasured } : {}),
        data: {
          spec: n,
          meta,
          locale,
          boundCompName: boundComp?.name ?? (n.component_uid || undefined),
          liveOutputs: previewResult?.node_outputs?.[n.id],
          isVisited: visitedSet.has(n.id),
          readOnly,
          onDelete: handleDeleteNode,
        },
      };
    });
  }, [nodes, catalogByType, components, selectedNodeId, locale, previewResult, visitedSet, readOnly, handleDeleteNode]);

  const rfEdges = useMemo<Edge[]>(() => {
    const nodeById = new Map(nodes.map((n) => [n.id, n]));
    return edges
      .filter((e) => nodeById.has(e.source) && nodeById.has(e.target))
      .map((e) => {
        const srcMeta = resolveBlockMeta(nodeById.get(e.source)!.block_type, catalogByType);
        const tgtMeta = resolveBlockMeta(nodeById.get(e.target)!.block_type, catalogByType);

        // Auto-resolve legacy untagged edges to matching pins
        let srcPin: BehaviorFlowPinMeta | undefined = e.source_port
          ? (srcMeta.outputs ?? []).find((p) => p.name === e.source_port)
          : undefined;
        if (!srcPin && e.condition) {
          srcPin = (srcMeta.outputs ?? []).find((p) => p.name === e.condition);
        }
        if (!srcPin) {
          srcPin =
            (srcMeta.outputs ?? []).find((p) => p.pin_type === (e.edge_kind === 'data' ? 'number' : 'exec')) ??
            (srcMeta.outputs ?? [])[0];
        }

        let tgtPin: BehaviorFlowPinMeta | undefined = e.target_port
          ? (tgtMeta.inputs ?? []).find((p) => p.name === e.target_port)
          : undefined;
        if (!tgtPin) {
          tgtPin =
            (tgtMeta.inputs ?? []).find((p) => p.pin_type === (srcPin?.pin_type ?? 'exec')) ??
            (tgtMeta.inputs ?? [])[0];
        }

        const pinType: BehaviorFlowPinType = srcPin?.pin_type ?? (e.edge_kind === 'data' ? 'number' : 'exec');
        const isExec = pinType === 'exec';
        const stroke = pinStrokeToken(pinType);

        return {
          id: e.id,
          source: e.source,
          target: e.target,
          sourceHandle: srcPin ? `out:${srcPin.name}` : undefined,
          targetHandle: tgtPin ? `in:${tgtPin.name}` : undefined,
          type: isExec ? 'smoothstep' : 'default',
          animated: isExec && visitedSet.has(e.source) && visitedSet.has(e.target),
          label: e.label || (isExec && srcPin && srcPin.name !== 'exec_out' ? srcPin.label : undefined),
          markerEnd: isExec
            ? { type: MarkerType.ArrowClosed, width: 16, height: 16, color: stroke }
            : undefined,
          style: {
            stroke,
            strokeWidth: isExec ? 2.4 : 2.0,
          },
        };
      });
  }, [edges, nodes, catalogByType, visitedSet]);

  const [localNodes, setLocalNodes] = useState<Node<UnrealNodeData>[]>(rfNodes);
  const [localEdges, setLocalEdges] = useState<Edge[]>(rfEdges);

  useEffect(() => {
    setLocalNodes((prev) => {
      const prevById = new Map(prev.map((n) => [n.id, n]));
      return rfNodes.map((n) => {
        const old = prevById.get(n.id);
        if (!old) return n;
        const measured = old.measured ?? n.measured;
        return {
          ...n,
          ...(measured ? { measured } : {}),
          ...(old.width !== undefined ? { width: old.width } : {}),
          ...(old.height !== undefined ? { height: old.height } : {}),
          dragging: old.dragging,
          position: old.dragging ? old.position : n.position,
        };
      });
    });
  }, [rfNodes]);

  useEffect(() => {
    setLocalEdges(rfEdges);
  }, [rfEdges]);

  const onNodesChange = useCallback(
    (changes: NodeChange<Node<UnrealNodeData>>[]) => {
      // Cache measured dimensions so any subsequent sync from parent preserves visibility
      for (const ch of changes) {
        if (ch.type === 'dimensions' && ch.dimensions && ch.dimensions.width > 0 && ch.dimensions.height > 0) {
          measuredSizesRef.current.set(ch.id, {
            width: ch.dimensions.width,
            height: ch.dimensions.height,
          });
        }
      }

      setLocalNodes((prev) => applyNodeChanges(changes, prev));

      for (const ch of changes) {
        if (ch.type === 'select' && ch.selected) {
          setSelectedNodeId(ch.id);
        } else if (ch.type === 'remove' && !readOnly) {
          handleDeleteNode(ch.id);
        }
      }
    },
    [readOnly, handleDeleteNode]
  );

  const onNodeDragStop = useCallback(
    (_evt: unknown, draggedNode: Node<UnrealNodeData>, draggedNodes?: Node<UnrealNodeData>[]) => {
      if (readOnly) return;
      const moved = new Map<string, { x: number; y: number }>();
      const list = draggedNodes && draggedNodes.length > 0 ? draggedNodes : [draggedNode];
      for (const item of list) {
        if (item?.position && Number.isFinite(item.position.x) && Number.isFinite(item.position.y)) {
          moved.set(item.id, {
            x: Math.round(item.position.x),
            y: Math.round(item.position.y),
          });
        }
      }
      if (moved.size > 0) {
        onChangeNodes((prev) =>
          prev.map((n) => {
            const np = moved.get(n.id);
            return np ? { ...n, x: np.x, y: np.y } : n;
          })
        );
      }
    },
    [readOnly, onChangeNodes]
  );

  const onEdgesChange = useCallback(
    (changes: EdgeChange[]) => {
      setLocalEdges((prev) => applyEdgeChanges(changes, prev));
      if (readOnly) return;
      const removedIds = new Set(changes.filter((c) => c.type === 'remove').map((c) => c.id));
      if (removedIds.size > 0) {
        onChangeEdges((prev) => prev.filter((e) => !removedIds.has(e.id)));
      }
    },
    [readOnly, onChangeEdges]
  );

  const isValidConnection = useCallback(
    (conn: Edge | Connection): boolean => {
      if (readOnly || !conn.source || !conn.target || conn.source === conn.target) return false;
      const srcNode = nodes.find((n) => n.id === conn.source);
      const tgtNode = nodes.find((n) => n.id === conn.target);
      if (!srcNode || !tgtNode) return false;
      const sParsed = parseHandle(conn.sourceHandle);
      const tParsed = parseHandle(conn.targetHandle);
      const srcMeta = resolveBlockMeta(srcNode.block_type, catalogByType);
      const tgtMeta = resolveBlockMeta(tgtNode.block_type, catalogByType);
      const sPin = (srcMeta.outputs ?? []).find((p) => p.name === sParsed?.pinName);
      const tPin = (tgtMeta.inputs ?? []).find((p) => p.name === tParsed?.pinName);
      if (!sPin || !tPin) return true;
      if (sPin.pin_type === 'exec' || tPin.pin_type === 'exec') {
        return sPin.pin_type === 'exec' && tPin.pin_type === 'exec';
      }
      return sPin.pin_type === tPin.pin_type;
    },
    [readOnly, nodes, catalogByType]
  );

  const onConnect = useCallback(
    (conn: Connection) => {
      if (!isValidConnection(conn) || !conn.source || !conn.target) return;
      const sParsed = parseHandle(conn.sourceHandle);
      const tParsed = parseHandle(conn.targetHandle);
      const srcNode = nodes.find((n) => n.id === conn.source);
      const srcMeta = srcNode ? resolveBlockMeta(srcNode.block_type, catalogByType) : null;
      const sPin = (srcMeta?.outputs ?? []).find((p) => p.name === sParsed?.pinName);
      const isExec = (sPin?.pin_type ?? 'exec') === 'exec';
      const edgeId = `e_${Date.now().toString(36).slice(-4)}_${edges.length + 1}`;
      onChangeEdges((prev) => {
        // For data input pins, replace existing wire into the same input pin (Unreal Blueprints semantics)
        const base = !isExec && tParsed?.pinName
          ? prev.filter((e) => !(e.target === conn.target && e.target_port === tParsed.pinName))
          : prev;
        return [
          ...base,
          {
            id: edgeId,
            source: conn.source!,
            target: conn.target!,
            source_port: sParsed?.pinName ?? null,
            target_port: tParsed?.pinName ?? null,
            edge_kind: isExec ? 'exec' : 'data',
            condition: isExec ? (sParsed?.pinName && sParsed.pinName !== 'exec_out' ? sParsed.pinName : 'always') : 'data',
          },
        ];
      });
    },
    [isValidConnection, nodes, catalogByType, edges.length, onChangeEdges]
  );

  const handleAddManualEdge = () => {
    if (readOnly || !selectedNode || !newEdgeTarget || selectedNode.id === newEdgeTarget) return;
    const tgtNode = nodes.find((n) => n.id === newEdgeTarget);
    if (!tgtNode || !selectedMeta) return;
    const tgtMeta = resolveBlockMeta(tgtNode.block_type, catalogByType);
    const sPin =
      (selectedMeta.outputs ?? []).find((p) => p.name === newEdgeSourcePort) ??
      (selectedMeta.outputs ?? [])[0];
    const tPin =
      (tgtMeta.inputs ?? []).find((p) => p.name === newEdgeTargetPort) ??
      (tgtMeta.inputs ?? []).find((p) => p.pin_type === sPin?.pin_type) ??
      (tgtMeta.inputs ?? [])[0];
    const isExec = (sPin?.pin_type ?? 'exec') === 'exec';
    const edgeId = `e_${edges.length + 1}_${Date.now().toString(36).slice(-3)}`;
    onChangeEdges((prev) => [
      ...prev,
      {
        id: edgeId,
        source: selectedNode.id,
        target: newEdgeTarget,
        source_port: sPin?.name ?? null,
        target_port: tPin?.name ?? null,
        edge_kind: isExec ? 'exec' : 'data',
        condition: isExec ? (sPin?.name && sPin.name !== 'exec_out' ? sPin.name : 'always') : 'data',
      },
    ]);
    setNewEdgeTarget('');
  };

  const canRenderReactFlow = typeof ResizeObserver !== 'undefined';

  return (
    <div className="uflow-shell" data-testid="unreal-flow-graph-editor">
      <div className="uflow-toolbar">
        <div className="uflow-toolbar-group">
          <div className="uflow-legend">
            <span className="uflow-legend-item">
              <span className="uflow-pin-swatch pin-exec" />
              {t('behavioral.flowEditor.execPin')}
            </span>
            <span className="uflow-legend-item">
              <span className="uflow-pin-swatch pin-number" />
              {t('behavioral.flowEditor.dataNumber')}
            </span>
            <span className="uflow-legend-item">
              <span className="uflow-pin-swatch pin-bool" />
              {t('behavioral.flowEditor.dataBool')}
            </span>
            <span className="uflow-legend-item">
              <span className="uflow-pin-swatch pin-string" />
              {t('behavioral.flowEditor.dataString')}
            </span>
          </div>
        </div>

        <div className="uflow-toolbar-group">
          {!readOnly && (
            <button
              type="button"
              className="btn-xs"
              data-testid="uflow-auto-layout-btn"
              onClick={handleAutoLayout}
            >
              <LayoutGrid size={12} />
              {t('behavioral.flowEditor.autoLayout')}
            </button>
          )}
          {projectId && (
            <button
              type="button"
              className="btn-xs primary"
              disabled={previewBusy || nodes.length === 0}
              data-testid="uflow-preview-btn"
              onClick={() => void handleTestGraph()}
            >
              <Play size={12} />
              {previewBusy ? t('behavioral.flowEditor.testing') : t('behavioral.flowEditor.testGraph')}
            </button>
          )}
        </div>
      </div>

      {flowKind === 'event_flow' && (
        <div className="uflow-event-ctx-bar" data-testid="uflow-event-test-context">
          <label className="uflow-event-ctx-field">
            <span>{t('behavioral.flowEditor.eventCtxDuration')}</span>
            <input
              type="number"
              min={0.5}
              step="any"
              value={testEventDurationMin}
              onChange={(e) => setTestEventDurationMin(Number(e.target.value))}
              data-testid="uflow-test-duration"
            />
          </label>
          <label className="uflow-event-ctx-field">
            <span>{t('behavioral.flowEditor.eventCtxAts')}</span>
            <select
              value={testEventAts}
              onChange={(e) => setTestEventAts(e.target.value as 'unknown' | 'true' | 'false')}
              data-testid="uflow-test-ats"
            >
              <option value="unknown">{t('behavioral.flowEditor.eventCtxUnknown')}</option>
              <option value="true">true</option>
              <option value="false">false</option>
            </select>
          </label>
          <label className="uflow-event-ctx-field">
            <span>{t('behavioral.flowEditor.eventCtxBattery')}</span>
            <input
              type="number"
              min={0}
              step="any"
              placeholder={t('behavioral.flowEditor.eventCtxUnknown')}
              value={testEventBatteryMin}
              onChange={(e) => setTestEventBatteryMin(e.target.value)}
              data-testid="uflow-test-battery"
            />
          </label>
        </div>
      )}

      {previewError && (
        <div className="behavioral-dock-error" role="alert">
          {previewError}
        </div>
      )}

      {previewResult && (
        <div
          className={`uflow-preview-bar${previewResult.terminated_by_step_cap || previewResult.sla_breached ? ' has-warning' : ''}`}
          data-testid="uflow-preview-summary"
        >
          <span className="uflow-preview-chip">
            {t('behavioral.flowEditor.stepsExecuted')}: <strong>{previewResult.steps_executed}</strong>
          </span>
          <span className="uflow-preview-chip">
            {t('behavioral.flowEditor.totalLatency')}: <strong>{previewResult.total_latency_ms} ms</strong>
          </span>
          {Object.keys(previewResult.called_components).length > 0 && (
            <span className="uflow-preview-chip">
              {t('behavioral.flowEditor.calledComponents')}:{' '}
              <strong>
                {Object.entries(previewResult.called_components)
                  .map(([k, v]) => `${k} ×${v}`)
                  .join(', ')}
              </strong>
            </span>
          )}
          {Object.keys(previewResult.variables).length > 0 && (
            <span className="uflow-preview-chip">
              {t('behavioral.flowEditor.variables')}:{' '}
              <strong>
                {Object.entries(previewResult.variables)
                  .map(([k, v]) => `${k}=${v}`)
                  .join(', ')}
              </strong>
            </span>
          )}
          {previewResult.terminated_by_step_cap && (
            <span className="uflow-preview-chip warn">
              <AlertTriangle size={11} />
              {t('behavioral.flowEditor.stepCapWarning')}
            </span>
          )}
          {previewResult.sla_breached && (
            <span className="uflow-preview-chip crit">{t('behavioral.flowEditor.slaBreached')}</span>
          )}
          {previewResult.compensated && (
            <span className="uflow-preview-chip warn">{t('behavioral.flowEditor.compensated')}</span>
          )}
          {previewResult.event_absorbed && (
            <span className="uflow-preview-chip">
              <strong>{t('behavioral.eventEditor.absorbedBadge')}</strong>
            </span>
          )}
          {typeof previewResult.grace_delay_min === 'number' && previewResult.grace_delay_min > 0 && (
            <span className="uflow-preview-chip">
              {t('behavioral.eventEditor.graceDelay')}: <strong>{previewResult.grace_delay_min} min</strong>
            </span>
          )}
          {previewResult.indeterminate_inputs && previewResult.indeterminate_inputs.length > 0 && (
            <span className="uflow-preview-chip warn">
              3VL: <strong>{previewResult.indeterminate_inputs.join(', ')}</strong>
            </span>
          )}
        </div>
      )}

      <div className="uflow-workspace">
        {/* Left: Categorized Searchable Palette */}
        <aside className="uflow-palette" data-testid="flow-editor-palette">
          <h4 className="behavioral-editor-heading">{t('behavioral.flowEditor.palette')}</h4>
          <div className="uflow-search-box">
            <Search size={12} />
            <input
              type="text"
              value={paletteSearch}
              onChange={(e) => setPaletteSearch(e.target.value)}
              placeholder={t('behavioral.flowEditor.searchBlocks')}
              data-testid="uflow-palette-search"
            />
          </div>
          <div className="uflow-cat-pills">
            <button
              type="button"
              className={`uflow-cat-pill${activeCategory === 'all' ? ' active' : ''}`}
              onClick={() => setActiveCategory('all')}
            >
              {t('behavioral.flowEditor.catAll')}
            </button>
            {(['control', 'math', 'logic', 'signal', ...(flowKind === 'event_flow' ? (['event'] as const) : [])] as BehaviorFlowBlockCategory[]).map((cat) => (
              <button
                key={cat}
                type="button"
                className={`uflow-cat-pill${activeCategory === cat ? ' active' : ''}`}
                onClick={() => setActiveCategory(cat)}
              >
                {categoryLabel(cat)}
              </button>
            ))}
          </div>
          <div className="uflow-palette-scroll">
            {groupedPalette.map((grp) => (
              <div key={grp.category} className="uflow-palette-group">
                <div className="uflow-palette-group-title">{categoryLabel(grp.category)}</div>
                {grp.items.map((meta) => (
                  <button
                    key={meta.block_type}
                    type="button"
                    className={`uflow-palette-btn cat-${meta.category ?? 'control'}`}
                    disabled={readOnly}
                    data-testid={`flow-palette-${meta.block_type}`}
                    onClick={() => handleAddBlock(meta)}
                  >
                    <Plus size={11} />
                    <span>{locale === 'pl' ? meta.label_pl : meta.label}</span>
                  </button>
                ))}
              </div>
            ))}
          </div>
        </aside>

        {/* Center: Unreal Blueprints Visual Graph Canvas */}
        <section className="uflow-canvas-wrap" data-testid="flow-editor-canvas">
          {canRenderReactFlow ? (
            <ReactFlowProvider>
              <ReactFlow
                nodes={localNodes}
                edges={localEdges}
                nodeTypes={UFLOW_NODE_TYPES}
                onNodesChange={onNodesChange}
                onNodeDragStop={onNodeDragStop}
                onEdgesChange={onEdgesChange}
                onConnect={onConnect}
                isValidConnection={isValidConnection}
                onNodeClick={(_e, n) => setSelectedNodeId(n.id)}
                onPaneClick={() => setSelectedNodeId(null)}
                fitView
                fitViewOptions={UFLOW_FIT_VIEW_OPTIONS}
                nodesDraggable={!readOnly}
                nodesConnectable={!readOnly}
                elementsSelectable
                deleteKeyCode={readOnly ? null : UFLOW_DELETE_KEYS}
              >
                <Background variant={BackgroundVariant.Dots} gap={18} size={1} color="var(--canvas-dot)" />
                <Controls showInteractive={!readOnly} />
                <MiniMap
                  pannable
                  zoomable
                  maskColor="var(--minimap-mask)"
                  nodeColor="var(--accent-strong)"
                />
              </ReactFlow>
            </ReactFlowProvider>
          ) : (
            <div className="behavioral-flow-blocks-grid" style={{ padding: 10 }}>
              {nodes.map((node) => {
                const isSelected = node.id === selectedNodeId;
                const outEdges = edges.filter((e) => e.source === node.id);
                return (
                  <div
                    key={node.id}
                    role="button"
                    tabIndex={0}
                    className={`behavioral-flow-block${isSelected ? ' is-selected' : ''}`}
                    data-testid={`flow-block-${node.id}`}
                    onClick={() => setSelectedNodeId(node.id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') setSelectedNodeId(node.id);
                    }}
                  >
                    <div className="behavioral-flow-block-head">
                      <code>{node.block_type}</code>
                      {!readOnly && (
                        <button
                          type="button"
                          className="btn-xs danger"
                          data-testid={`flow-delete-block-${node.id}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            handleDeleteNode(node.id);
                          }}
                        >
                          <Trash2 size={10} />
                        </button>
                      )}
                    </div>
                    <strong className="behavioral-flow-block-label">
                      {locale === 'pl' ? node.label_pl || node.label : node.label}
                    </strong>
                    {outEdges.length > 0 && (
                      <div className="behavioral-flow-block-edges">
                        {outEdges.map((edge) => (
                          <span key={edge.id} className="behavioral-flow-edge-chip">
                            <ArrowRight size={10} />
                            {edge.target}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Right: Selected Block & Pin Parameters Inspector */}
        <aside className="uflow-inspector" data-testid="flow-editor-inspector">
          <h4 className="behavioral-editor-heading">{t('behavioral.flowEditor.inspector')}</h4>
          {!selectedNode || !selectedMeta ? (
            <p className="behavioral-dock-empty">{t('behavioral.flowEditor.noSelection')}</p>
          ) : (
            <div className="uflow-inspector-scroll">
              <div className="behavioral-flow-inspector-form">
                <label>
                  <span>{t('behavioral.flowEditor.blockLabel')}</span>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={locale === 'pl' ? selectedNode.label_pl || selectedNode.label : selectedNode.label}
                    onChange={(e) =>
                      patchSelectedNode({ label: e.target.value, label_pl: e.target.value })
                    }
                    data-testid="flow-inspector-label"
                  />
                </label>

                <label>
                  <span>{t('behavioral.flowEditor.boundComponent')}</span>
                  <select
                    disabled={readOnly}
                    value={selectedNode.component_uid || ''}
                    onChange={(e) => patchSelectedNode({ component_uid: e.target.value || null })}
                    data-testid="flow-inspector-component"
                  >
                    <option value="">{t('behavioral.editor.noComponent')}</option>
                    {(() => {
                      const connSet = new Set(connectedComponentIds ?? []);
                      const connected = connSet.size > 0
                        ? components.filter((c) => connSet.has(c.id) || (c.component_uid ? connSet.has(c.component_uid) : false))
                        : [];
                      const others = connected.length > 0
                        ? components.filter((c) => !connected.includes(c))
                        : components;
                      if (connected.length === 0) {
                        return components.map((c) => (
                          <option key={c.id} value={c.component_uid || c.id}>
                            {c.name}
                          </option>
                        ));
                      }
                      return (
                        <>
                          <optgroup label={t('behavioral.flowEditor.connectedComponentsGroup')}>
                            {connected.map((c) => (
                              <option key={c.id} value={c.component_uid || c.id}>
                                {c.name}
                              </option>
                            ))}
                          </optgroup>
                          {others.length > 0 && (
                            <optgroup label={t('behavioral.flowEditor.otherComponentsGroup')}>
                              {others.map((c) => (
                                <option key={c.id} value={c.component_uid || c.id}>
                                  {c.name}
                                </option>
                              ))}
                            </optgroup>
                          )}
                        </>
                      );
                    })()}
                  </select>
                </label>

                {/* Block-specific parameters */}
                <div className="behavioral-flow-edges-panel">
                  <strong>{t('behavioral.flowEditor.paramsTitle')}</strong>
                  {selectedNode.block_type === 'const_number' && (
                    <label>
                      <span>Value</span>
                      <input
                        type="number"
                        step="any"
                        disabled={readOnly}
                        value={Number(selectedNode.params?.value ?? 0)}
                        onChange={(e) => patchSelectedParam('value', Number(e.target.value))}
                        data-testid="flow-param-value"
                      />
                    </label>
                  )}

                  {selectedNode.block_type === 'math_op' && (
                    <>
                      <label>
                        <span>Operation</span>
                        <select
                          disabled={readOnly}
                          value={String(selectedNode.params?.op ?? 'add')}
                          onChange={(e) => patchSelectedParam('op', e.target.value)}
                          data-testid="flow-param-math-op"
                        >
                          {Object.entries(MATH_OP_SYMBOLS).map(([k, sym]) => (
                            <option key={k} value={k}>
                              {k} ({sym})
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        <span>Default A</span>
                        <input
                          type="number"
                          step="any"
                          disabled={readOnly}
                          value={Number(selectedNode.params?.a ?? 0)}
                          onChange={(e) => patchSelectedParam('a', Number(e.target.value))}
                        />
                      </label>
                      <label>
                        <span>Default B</span>
                        <input
                          type="number"
                          step="any"
                          disabled={readOnly}
                          value={Number(selectedNode.params?.b ?? 0)}
                          onChange={(e) => patchSelectedParam('b', Number(e.target.value))}
                        />
                      </label>
                      {selectedNode.params?.op === 'clamp' && (
                        <>
                          <label>
                            <span>Min</span>
                            <input
                              type="number"
                              step="any"
                              disabled={readOnly}
                              value={Number(selectedNode.params?.min ?? 0)}
                              onChange={(e) => patchSelectedParam('min', Number(e.target.value))}
                            />
                          </label>
                          <label>
                            <span>Max</span>
                            <input
                              type="number"
                              step="any"
                              disabled={readOnly}
                              value={Number(selectedNode.params?.max ?? 100)}
                              onChange={(e) => patchSelectedParam('max', Number(e.target.value))}
                            />
                          </label>
                        </>
                      )}
                    </>
                  )}

                  {selectedNode.block_type === 'compare_op' && (
                    <>
                      <label>
                        <span>Operator</span>
                        <select
                          disabled={readOnly}
                          value={String(selectedNode.params?.op ?? 'gt')}
                          onChange={(e) => patchSelectedParam('op', e.target.value)}
                          data-testid="flow-param-compare-op"
                        >
                          {Object.entries(COMPARE_OP_SYMBOLS).map(([k, sym]) => (
                            <option key={k} value={k}>
                              {sym} ({k})
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        <span>Default A</span>
                        <input
                          type="number"
                          step="any"
                          disabled={readOnly}
                          value={Number(selectedNode.params?.a ?? 0)}
                          onChange={(e) => patchSelectedParam('a', Number(e.target.value))}
                        />
                      </label>
                      <label>
                        <span>Default B</span>
                        <input
                          type="number"
                          step="any"
                          disabled={readOnly}
                          value={Number(selectedNode.params?.b ?? 0.5)}
                          onChange={(e) => patchSelectedParam('b', Number(e.target.value))}
                        />
                      </label>
                    </>
                  )}

                  {selectedNode.block_type === 'logic_op' && (
                    <label>
                      <span>Gate</span>
                      <select
                        disabled={readOnly}
                        value={String(selectedNode.params?.op ?? 'and')}
                        onChange={(e) => patchSelectedParam('op', e.target.value)}
                      >
                        <option value="and">AND</option>
                        <option value="or">OR</option>
                        <option value="not">NOT (A)</option>
                        <option value="xor">XOR</option>
                      </select>
                    </label>
                  )}

                  {selectedNode.block_type === 'for_loop' && (
                    <>
                      <label>
                        <span>Iterations (Count)</span>
                        <input
                          type="number"
                          min={0}
                          max={64}
                          disabled={readOnly}
                          value={Number(selectedNode.params?.count ?? 3)}
                          onChange={(e) => patchSelectedParam('count', Number(e.target.value))}
                          data-testid="flow-param-loop-count"
                        />
                      </label>
                      <label>
                        <span>Max Iterations Cap</span>
                        <input
                          type="number"
                          min={1}
                          max={64}
                          disabled={readOnly}
                          value={Number(selectedNode.params?.max_iterations ?? 32)}
                          onChange={(e) => patchSelectedParam('max_iterations', Number(e.target.value))}
                        />
                      </label>
                    </>
                  )}

                  {selectedNode.block_type === 'while_loop' && (
                    <label>
                      <span>Max Iterations Cap</span>
                      <input
                        type="number"
                        min={1}
                        max={64}
                        disabled={readOnly}
                        value={Number(selectedNode.params?.max_iterations ?? 16)}
                        onChange={(e) => patchSelectedParam('max_iterations', Number(e.target.value))}
                      />
                    </label>
                  )}

                  {(selectedNode.block_type === 'var_get' || selectedNode.block_type === 'var_set') && (
                    <>
                      <label>
                        <span>Variable Name</span>
                        <input
                          type="text"
                          disabled={readOnly}
                          value={String(selectedNode.params?.var_name ?? 'counter')}
                          onChange={(e) => patchSelectedParam('var_name', e.target.value)}
                        />
                      </label>
                      <label>
                        <span>{selectedNode.block_type === 'var_get' ? 'Default' : 'Fallback Value'}</span>
                        <input
                          type="number"
                          step="any"
                          disabled={readOnly}
                          value={Number(
                            selectedNode.block_type === 'var_get'
                              ? (selectedNode.params?.default_value ?? 0)
                              : (selectedNode.params?.value ?? 0)
                          )}
                          onChange={(e) =>
                            patchSelectedParam(
                              selectedNode.block_type === 'var_get' ? 'default_value' : 'value',
                              Number(e.target.value)
                            )
                          }
                        />
                      </label>
                    </>
                  )}

                  {selectedNode.block_type === 'signal_sample' && (
                    <>
                      <label>
                        <span>Signal</span>
                        <select
                          disabled={readOnly}
                          value={String(selectedNode.params?.signal_key ?? '')}
                          onChange={(e) => patchSelectedParam('signal_key', e.target.value)}
                        >
                          <option value="">{t('behavioral.flowEditor.selectSignal')}</option>
                          {signals.map((sig) => (
                            <option key={sig.id} value={sig.key}>
                              {locale === 'pl' ? sig.name_pl || sig.name : sig.name} ({sig.key})
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        <span>Scale</span>
                        <input
                          type="number"
                          step="any"
                          disabled={readOnly}
                          value={Number(selectedNode.params?.scale ?? 1)}
                          onChange={(e) => patchSelectedParam('scale', Number(e.target.value))}
                        />
                      </label>
                    </>
                  )}

                  {selectedNode.block_type === 'get_metric' && (
                    <label>
                      <span>Metric</span>
                      <select
                        disabled={readOnly}
                        value={String(selectedNode.params?.metric ?? 'error_rate_pct')}
                        onChange={(e) => patchSelectedParam('metric', e.target.value)}
                      >
                        <option value="latency_ms">latency_ms</option>
                        <option value="error_rate_pct">error_rate_pct</option>
                        <option value="rps">rps</option>
                      </select>
                    </label>
                  )}

                  {selectedNode.block_type === 'delay_wait' && (
                    <label>
                      <span>Seconds</span>
                      <input
                        type="number"
                        step="0.1"
                        min={0}
                        disabled={readOnly}
                        value={Number(selectedNode.params?.seconds ?? 0.5)}
                        onChange={(e) => patchSelectedParam('seconds', Number(e.target.value))}
                      />
                    </label>
                  )}

                  {selectedNode.block_type === 'sla_timer' && (
                    <label>
                      <span>SLA Limit (ms)</span>
                      <input
                        type="number"
                        min={1}
                        disabled={readOnly}
                        value={Number(selectedNode.params?.sla_limit_ms ?? 2500)}
                        onChange={(e) => patchSelectedParam('sla_limit_ms', Number(e.target.value))}
                      />
                    </label>
                  )}

                  {(selectedNode.block_type === 'business_step' ||
                    selectedNode.block_type === 'component_call' ||
                    selectedNode.block_type === 'http_call' ||
                    selectedNode.block_type === 'tool_call') && (
                    <label>
                      <span>Expected Latency (ms)</span>
                      <input
                        type="number"
                        min={0}
                        disabled={readOnly}
                        value={Number(selectedNode.params?.expected_latency_ms ?? 120)}
                        onChange={(e) => patchSelectedParam('expected_latency_ms', Number(e.target.value))}
                      />
                    </label>
                  )}

                  {selectedNode.block_type === 'circuit_breaker_gate' && (
                    <label>
                      <span>Failure Threshold (%)</span>
                      <input
                        type="number"
                        min={1}
                        max={100}
                        disabled={readOnly}
                        value={Number(selectedNode.params?.failure_threshold_pct ?? 50)}
                        onChange={(e) => patchSelectedParam('failure_threshold_pct', Number(e.target.value))}
                      />
                    </label>
                  )}

                  {selectedNode.block_type === 'event_trigger' && (
                    <>
                      <label>
                        <span>Default Duration (min)</span>
                        <input
                          type="number"
                          min={0.5}
                          step="any"
                          disabled={readOnly}
                          value={Number(selectedNode.params?.duration_min ?? 45)}
                          onChange={(e) => patchSelectedParam('duration_min', Number(e.target.value))}
                          data-testid="flow-param-duration-min"
                        />
                      </label>
                      <label>
                        <span>Severity (1–4)</span>
                        <input
                          type="number"
                          min={1}
                          max={4}
                          step={1}
                          disabled={readOnly}
                          value={Number(selectedNode.params?.severity ?? 3)}
                          onChange={(e) => patchSelectedParam('severity', Number(e.target.value))}
                        />
                      </label>
                    </>
                  )}

                  {selectedNode.block_type === 'read_component_prop' && (
                    <>
                      <label>
                        <span>Property Key</span>
                        <input
                          type="text"
                          disabled={readOnly}
                          value={String(selectedNode.params?.property_key ?? 'battery_runtime_minutes')}
                          onChange={(e) => patchSelectedParam('property_key', e.target.value)}
                          data-testid="flow-param-property-key"
                        />
                      </label>
                      <label>
                        <span>Fallback Value</span>
                        <input
                          type="number"
                          step="any"
                          disabled={readOnly}
                          value={Number(selectedNode.params?.fallback_value ?? 0)}
                          onChange={(e) => patchSelectedParam('fallback_value', Number(e.target.value))}
                          data-testid="flow-param-fallback-value"
                        />
                      </label>
                    </>
                  )}

                  {selectedNode.block_type === 'check_control' && (
                    <label>
                      <span>Control Key</span>
                      <input
                        type="text"
                        disabled={readOnly}
                        value={String(selectedNode.params?.control_key ?? 'auto_transfer_switch')}
                        onChange={(e) => patchSelectedParam('control_key', e.target.value)}
                        data-testid="flow-param-control-key"
                      />
                    </label>
                  )}

                  {selectedNode.block_type === 'emit_state_effect' && (
                    <>
                      <label>
                        <span>Failure Mode</span>
                        <select
                          disabled={readOnly}
                          value={String(selectedNode.params?.failure_mode ?? 'power_outage')}
                          onChange={(e) => patchSelectedParam('failure_mode', e.target.value)}
                        >
                          <option value="power_outage">power_outage</option>
                          <option value="crash_outage">crash_outage</option>
                          <option value="hardware_destruction">hardware_destruction</option>
                          <option value="degradation_50pct">degradation_50pct</option>
                          <option value="network_partition">network_partition</option>
                          <option value="data_corruption">data_corruption</option>
                          <option value="disk_exhaustion">disk_exhaustion</option>
                          <option value="dns_failure">dns_failure</option>
                          <option value="iam_outage">iam_outage</option>
                          <option value="certificate_expiration">certificate_expiration</option>
                        </select>
                      </label>
                      <label>
                        <span>CAPEX Replace Mult</span>
                        <input
                          type="number"
                          min={0}
                          max={1}
                          step={0.05}
                          disabled={readOnly}
                          value={Number(selectedNode.params?.replace_mult ?? 0)}
                          onChange={(e) => patchSelectedParam('replace_mult', Number(e.target.value))}
                        />
                      </label>
                      <label className="check-box-row">
                        <input
                          type="checkbox"
                          disabled={readOnly}
                          checked={selectedNode.params?.reversible !== false}
                          onChange={(e) => patchSelectedParam('reversible', e.target.checked)}
                        />
                        <span>Reversible</span>
                      </label>
                      <label className="check-box-row">
                        <input
                          type="checkbox"
                          disabled={readOnly}
                          checked={Boolean(selectedNode.params?.degrade_only)}
                          onChange={(e) => patchSelectedParam('degrade_only', e.target.checked)}
                        />
                        <span>Degrade Only</span>
                      </label>
                    </>
                  )}

                  {selectedNode.block_type === 'emit_secondary_event' && (
                    <>
                      <label>
                        <span>Secondary Event Type</span>
                        <input
                          type="text"
                          disabled={readOnly}
                          value={String(selectedNode.params?.event_type ?? 'evt.power_restored')}
                          onChange={(e) => patchSelectedParam('event_type', e.target.value)}
                        />
                      </label>
                      <label>
                        <span>Default Delay (min)</span>
                        <input
                          type="number"
                          min={0}
                          step="any"
                          disabled={readOnly}
                          value={Number(selectedNode.params?.delay_min ?? 0)}
                          onChange={(e) => patchSelectedParam('delay_min', Number(e.target.value))}
                        />
                      </label>
                    </>
                  )}

                  {selectedNode.block_type === 'absorb_event' && (
                    <label>
                      <span>Absorption Reason</span>
                      <input
                        type="text"
                        disabled={readOnly}
                        value={String(selectedNode.params?.reason ?? '')}
                        onChange={(e) => patchSelectedParam('reason', e.target.value)}
                      />
                    </label>
                  )}
                </div>

                <label>
                  <span>{t('behavioral.flowEditor.actorRoleTag')}</span>
                  <input
                    type="text"
                    disabled={readOnly}
                    value={selectedNode.actor_role_tag || ''}
                    onChange={(e) => patchSelectedNode({ actor_role_tag: e.target.value || null })}
                    placeholder="end_user / api_client / coordinator"
                  />
                </label>

                <div className="behavioral-flow-edges-panel">
                  <strong>{t('behavioral.flowEditor.edgesTitle')}</strong>
                  {outgoingEdges.map((e) => (
                    <div key={e.id} className="behavioral-flow-edge-row">
                      <span>
                        <code>{e.source_port || e.condition || 'exec'}</code> → <code>{e.target}</code>
                        {e.target_port ? `.${e.target_port}` : ''}
                      </span>
                      {!readOnly && (
                        <button
                          type="button"
                          className="btn-xs danger"
                          onClick={() => onChangeEdges((prev) => prev.filter((x) => x.id !== e.id))}
                        >
                          <Trash2 size={10} />
                        </button>
                      )}
                    </div>
                  ))}
                  {!readOnly && (selectedMeta.outputs ?? []).length > 0 && (
                    <div className="behavioral-flow-add-edge">
                      <select
                        value={newEdgeSourcePort}
                        onChange={(e) => setNewEdgeSourcePort(e.target.value)}
                      >
                        <option value="">out pin…</option>
                        {(selectedMeta.outputs ?? []).map((p) => (
                          <option key={p.name} value={p.name}>
                            {p.label} ({p.pin_type})
                          </option>
                        ))}
                      </select>
                      <select
                        value={newEdgeTarget}
                        onChange={(e) => {
                          setNewEdgeTarget(e.target.value);
                          setNewEdgeTargetPort('');
                        }}
                        data-testid="flow-edge-target-select"
                      >
                        <option value="">→ target…</option>
                        {nodes
                          .filter((n) => n.id !== selectedNode.id)
                          .map((n) => (
                            <option key={n.id} value={n.id}>
                              {locale === 'pl' ? n.label_pl || n.label : n.label}
                            </option>
                          ))}
                      </select>
                      {newEdgeTarget && (() => {
                        const tn = nodes.find((x) => x.id === newEdgeTarget);
                        const tm = tn ? resolveBlockMeta(tn.block_type, catalogByType) : null;
                        if (!tm || (tm.inputs ?? []).length === 0) return null;
                        return (
                          <select
                            value={newEdgeTargetPort}
                            onChange={(e) => setNewEdgeTargetPort(e.target.value)}
                          >
                            <option value="">in pin…</option>
                            {(tm.inputs ?? []).map((p) => (
                              <option key={p.name} value={p.name}>
                                {p.label} ({p.pin_type})
                              </option>
                            ))}
                          </select>
                        );
                      })()}
                      <button
                        type="button"
                        className="btn-xs"
                        disabled={!newEdgeTarget}
                        onClick={handleAddManualEdge}
                      >
                        <Plus size={11} />
                        {t('behavioral.flowEditor.addEdge')}
                      </button>
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
