"""Deterministic, step-bounded, zero-eval interpreter for Unreal Blueprints-style `block_flow_v1` graphs.

Supports:
- Dual pin semantics: white Execution flow (`exec`) + typed Data pins (`number`, `bool`, `string`)
- Flow control & bounded loops: `branch_if`, `decision_gate`, `for_loop`, `while_loop`, `sequence`, `delay_wait`
- Math, Logic & Variables: `const_number`, `math_op`, `compare_op`, `logic_op`, `var_get`, `var_set`
- Signals & Infrastructure metrics: `signal_sample` (global `signal_definitions`), `get_metric`
- Domain blocks across Bot, Business Process, and AI Agent / MAS workflows
- Strict safety caps (`MAX_EXEC_STEPS = 128`, `MAX_LOOP_ITERS = 64`) preventing infinite loops
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

from app.domain.sim_engine.behavioral.signal_eval import CompiledSignal, evaluate_signal_value

MAX_EXEC_STEPS = 128
MAX_LOOP_ITERS = 64
MAX_CALL_DEPTH = 32

_ENTRY_BLOCK_TYPES = frozenset({"trigger", "business_trigger", "mas_observe"})
_DATA_ONLY_BLOCK_TYPES = frozenset({"const_number", "math_op", "compare_op", "logic_op", "signal_sample", "get_metric", "var_get"})


@dataclass
class FlowEvalResult:
    steps_executed: int = 0
    total_latency_ms: float = 0.0
    called_components: dict[str, int] = field(default_factory=dict)
    variables: dict[str, float] = field(default_factory=dict)
    node_outputs: dict[str, dict[str, Any]] = field(default_factory=dict)
    visited_node_ids: list[str] = field(default_factory=list)
    sla_breached: bool = False
    compensated: bool = False
    terminated_by_step_cap: bool = False
    http_calls: int = 0
    untargeted_http_calls: int = 0
    http_called_components: dict[str, int] = field(default_factory=dict)
    llm_turns: int = 0
    llm_tokens: int = 0
    tool_calls: int = 0
    untargeted_tool_calls: int = 0
    tool_called_components: dict[str, int] = field(default_factory=dict)
    dead_lettered: bool = False
    emitted_signals: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "steps_executed": self.steps_executed,
            "total_latency_ms": round(self.total_latency_ms, 2),
            "called_components": dict(self.called_components),
            "variables": {k: round(v, 4) for k, v in self.variables.items()},
            "node_outputs": self.node_outputs,
            "visited_node_ids": self.visited_node_ids,
            "sla_breached": self.sla_breached,
            "compensated": self.compensated,
            "terminated_by_step_cap": self.terminated_by_step_cap,
        }


def _to_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool):
        return 1.0 if val else 0.0
    if isinstance(val, (int, float)) and math.isfinite(val):
        return float(val)
    try:
        parsed = float(val)
        return parsed if math.isfinite(parsed) else default
    except (TypeError, ValueError):
        return default


def _to_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        low = val.strip().lower()
        if low in {"true", "1", "yes", "ok"}:
            return True
        if low in {"false", "0", "no"}:
            return False
    return default


def _safe_math(op: str, a: float, b: float, params: dict[str, Any]) -> float:
    if op == "add":
        res = a + b
    elif op == "sub":
        res = a - b
    elif op == "mul":
        res = a * b
    elif op == "div":
        res = a / b if abs(b) > 1e-9 else 0.0
    elif op == "mod":
        res = math.fmod(a, b) if abs(b) > 1e-9 else 0.0
    elif op == "pow":
        base = max(-1e6, min(1e6, a))
        exp = max(-12.0, min(12.0, b))
        try:
            res = math.pow(abs(base), exp) * (-1.0 if base < 0 and int(exp) % 2 == 1 else 1.0)
        except (OverflowError, ValueError):
            res = 0.0
    elif op == "min":
        res = min(a, b)
    elif op == "max":
        res = max(a, b)
    elif op == "clamp":
        lo = _to_float(params.get("min"), 0.0)
        hi = _to_float(params.get("max"), 100.0)
        res = max(min(lo, hi), min(max(lo, hi), a))
    else:
        res = a + b
    return round(res, 6) if math.isfinite(res) else 0.0


def _safe_compare(op: str, a: float, b: float) -> bool:
    if op == "gt":
        return a > b
    if op == "gte":
        return a >= b
    if op == "lt":
        return a < b
    if op == "lte":
        return a <= b
    if op == "eq":
        return abs(a - b) <= 1e-9
    if op == "neq":
        return abs(a - b) > 1e-9
    return a > b


def _safe_logic(op: str, a: bool, b: bool) -> bool:
    if op == "and":
        return a and b
    if op == "or":
        return a or b
    if op == "not":
        return not a
    if op == "xor":
        return a != b
    return a and b


def evaluate_block_flow_graph(
    graph: dict[str, Any],
    *,
    signals_by_key: dict[str, dict[str, Any]] | None = None,
    compiled_signals: dict[str, CompiledSignal] | None = None,
    component_metrics: dict[str, dict[str, float]] | None = None,
    time_sec: float = 0.0,
    dt_sec: float = 1.0,
    seed: int = 42,
    consumer_id: str = "flow",
) -> FlowEvalResult:
    """Deterministically execute one step of an Unreal-style `block_flow_v1` graph."""
    res = FlowEvalResult()
    raw_nodes = graph.get("nodes") or []
    raw_edges = graph.get("edges") or []
    if not isinstance(raw_nodes, list) or not raw_nodes:
        return res

    nodes_by_id: dict[str, dict[str, Any]] = {}
    node_order: list[str] = []
    for n in raw_nodes:
        if isinstance(n, dict) and n.get("id"):
            nid = str(n["id"])
            nodes_by_id[nid] = n
            node_order.append(nid)
    if not nodes_by_id:
        return res

    # Separate exec edges vs data edges
    exec_out_edges: dict[str, list[dict[str, Any]]] = {nid: [] for nid in nodes_by_id}
    data_in_edges: dict[tuple[str, str], dict[str, Any]] = {}
    for e in raw_edges:
        if not isinstance(e, dict):
            continue
        src = str(e.get("source") or "")
        tgt = str(e.get("target") or "")
        if src not in nodes_by_id or tgt not in nodes_by_id:
            continue
        kind = str(e.get("edge_kind") or "exec")
        t_port = str(e.get("target_port") or "")
        if kind == "data" or (t_port and t_port != "exec_in" and not t_port.startswith("exec")):
            data_in_edges[(tgt, t_port or "a")] = e
        else:
            exec_out_edges[src].append(e)

    signals = signals_by_key or {}
    compiled = compiled_signals or {}
    comp_metrics = component_metrics or {}
    variables: dict[str, float] = {}
    runtime_outputs: dict[str, dict[str, Any]] = {}

    def _eval_data_port(node_id: str, port_name: str, stack: set[str]) -> Any:
        if node_id in runtime_outputs and port_name in runtime_outputs[node_id]:
            return runtime_outputs[node_id][port_name]
        if node_id in stack:
            return 0.0
        node = nodes_by_id.get(node_id)
        if node is None:
            return 0.0
        bt = str(node.get("block_type") or "")
        params = node.get("params") if isinstance(node.get("params"), dict) else {}
        next_stack = stack | {node_id}

        if bt == "const_number":
            val = _to_float(params.get("value"), 0.0)
            runtime_outputs.setdefault(node_id, {})["value"] = val
            return val

        if bt == "var_get":
            vname = str(params.get("var_name") or "counter")
            val = variables.get(vname, _to_float(params.get("default_value"), 0.0))
            runtime_outputs.setdefault(node_id, {})["value"] = val
            return val

        if bt == "math_op":
            a = _to_float(_read_input(node_id, "a", params.get("a", 0.0), next_stack), 0.0)
            b = _to_float(_read_input(node_id, "b", params.get("b", 0.0), next_stack), 0.0)
            out = _safe_math(str(params.get("op") or "add"), a, b, params)
            runtime_outputs.setdefault(node_id, {})["result"] = out
            return out

        if bt == "compare_op":
            a = _to_float(_read_input(node_id, "a", params.get("a", 0.0), next_stack), 0.0)
            b = _to_float(_read_input(node_id, "b", params.get("b", 0.5), next_stack), 0.5)
            out = _safe_compare(str(params.get("op") or "gt"), a, b)
            runtime_outputs.setdefault(node_id, {})["result"] = out
            return out

        if bt == "logic_op":
            a = _to_bool(_read_input(node_id, "a", params.get("a", False), next_stack), False)
            b = _to_bool(_read_input(node_id, "b", params.get("b", False), next_stack), False)
            out = _safe_logic(str(params.get("op") or "and"), a, b)
            runtime_outputs.setdefault(node_id, {})["result"] = out
            return out

        if bt == "signal_sample":
            sig_key = str(params.get("signal_key") or "")
            sig_def = signals.get(sig_key)
            if sig_def is not None:
                raw = evaluate_signal_value(
                    sig_def,
                    time_sec=time_sec,
                    dt_sec=dt_sec,
                    consumer_id=f"{consumer_id}::{node_id}",
                    base_seed=seed,
                    compiled=compiled.get(sig_key),
                )
            else:
                raw = 1.0
            scale = _to_float(params.get("scale"), 1.0)
            offset = _to_float(params.get("offset"), 0.0)
            val = round(raw * scale + offset, 6)
            runtime_outputs.setdefault(node_id, {})["value"] = val
            return val

        if bt == "get_metric":
            cref = str(node.get("component_uid") or params.get("component_uid") or "")
            mkey = str(params.get("metric") or "error_rate_pct")
            val = _to_float((comp_metrics.get(cref) or {}).get(mkey), 0.0)
            runtime_outputs.setdefault(node_id, {})["value"] = val
            return val

        return runtime_outputs.get(node_id, {}).get(port_name, 0.0)

    def _read_input(node_id: str, port_name: str, fallback: Any, stack: set[str] | None = None) -> Any:
        edge = data_in_edges.get((node_id, port_name))
        if edge is None:
            return fallback
        src_id = str(edge["source"])
        src_port = str(edge.get("source_port") or "value")
        return _eval_data_port(src_id, src_port, stack or {node_id})

    def _next_exec_targets(node_id: str, preferred_ports: tuple[str, ...]) -> list[str]:
        edges = exec_out_edges.get(node_id) or []
        if not edges:
            return []
        matched: list[str] = []
        for port in preferred_ports:
            for e in edges:
                sp = str(e.get("source_port") or "")
                cond = str(e.get("condition") or "").lower()
                if sp == port or (not sp and cond in {port, "always", ""}):
                    tgt = str(e["target"])
                    if tgt not in matched:
                        matched.append(tgt)
        if matched:
            return matched
        # Fallback for legacy untagged edges
        if any(p in {"exec_out", "ok", "true", "closed", "within_sla", "allowed", "healthy", "completed"} for p in preferred_ports):
            return [str(e["target"]) for e in edges if not e.get("source_port")]
        return []

    def _clear_pure_cache() -> None:
        for dnid in list(runtime_outputs.keys()):
            if str(nodes_by_id.get(dnid, {}).get("block_type") or "") in _DATA_ONLY_BLOCK_TYPES:
                runtime_outputs.pop(dnid, None)

    def _exec_from(start_id: str, depth: int = 0) -> None:
        if depth > MAX_CALL_DEPTH:
            res.terminated_by_step_cap = True
            return
        cur: str | None = start_id
        while cur is not None:
            if res.steps_executed >= MAX_EXEC_STEPS:
                res.terminated_by_step_cap = True
                return
            node = nodes_by_id.get(cur)
            if node is None:
                return
            res.steps_executed += 1
            if cur not in res.visited_node_ids:
                res.visited_node_ids.append(cur)

            bt = str(node.get("block_type") or "")
            params = node.get("params") if isinstance(node.get("params"), dict) else {}

            if bt in {"branch_if", "decision_gate"}:
                cond = _to_bool(_read_input(cur, "condition", params.get("default_cond", True)), True)
                runtime_outputs[cur] = {"condition": cond}
                next_ids = _next_exec_targets(cur, ("true",) if cond else ("false",))
                cur = next_ids[0] if next_ids else None
                continue

            if bt == "sequence":
                for p in ("then_0", "then_1", "then_2"):
                    for nxt in _next_exec_targets(cur, (p,)):
                        _exec_from(nxt, depth + 1)
                        if res.terminated_by_step_cap:
                            return
                return

            if bt == "for_loop":
                raw_cnt = int(round(_to_float(_read_input(cur, "count", params.get("count", 3)), 3.0)))
                cap = max(1, min(MAX_LOOP_ITERS, int(_to_float(params.get("max_iterations"), 32))))
                iters = max(0, min(cap, raw_cnt))
                body_targets = _next_exec_targets(cur, ("loop_body",))
                for idx in range(iters):
                    _clear_pure_cache()
                    runtime_outputs[cur] = {"index": float(idx), "count": float(iters)}
                    for btgt in body_targets:
                        _exec_from(btgt, depth + 1)
                        if res.terminated_by_step_cap:
                            return
                done_targets = _next_exec_targets(cur, ("completed",))
                cur = done_targets[0] if done_targets else None
                continue

            if bt == "while_loop":
                cap = max(1, min(MAX_LOOP_ITERS, int(_to_float(params.get("max_iterations"), 16))))
                body_targets = _next_exec_targets(cur, ("loop_body",))
                iter_idx = 0
                while iter_idx < cap:
                    # Re-evaluate pure condition dynamically each iteration (clear cached data outputs!)
                    _clear_pure_cache()
                    cond = _to_bool(_read_input(cur, "condition", False), False)
                    runtime_outputs[cur] = {"iteration": float(iter_idx), "condition": cond}
                    if not cond:
                        break
                    for btgt in body_targets:
                        _exec_from(btgt, depth + 1)
                        if res.terminated_by_step_cap:
                            return
                    iter_idx += 1
                done_targets = _next_exec_targets(cur, ("completed",))
                cur = done_targets[0] if done_targets else None
                continue

            if bt == "var_set":
                vname = str(params.get("var_name") or "counter")
                # Clear cached pure nodes so expressions reading the variable compute freshly
                _clear_pure_cache()
                val = _to_float(_read_input(cur, "value", params.get("value", 0.0)), 0.0)
                variables[vname] = val
                runtime_outputs[cur] = {"value": val}
                next_ids = _next_exec_targets(cur, ("exec_out",))
                cur = next_ids[0] if next_ids else None
                continue

            if bt == "delay_wait":
                sec = max(0.0, _to_float(_read_input(cur, "seconds", params.get("seconds", 0.5)), 0.5))
                res.total_latency_ms += sec * 1000.0
                runtime_outputs[cur] = {"seconds": sec}
                next_ids = _next_exec_targets(cur, ("exec_out",))
                cur = next_ids[0] if next_ids else None
                continue

            if bt in {"component_call", "http_call", "tool_call"}:
                cref = str(node.get("component_uid") or params.get("component_uid") or "")
                cm = comp_metrics.get(cref) or {}
                lat = _to_float(cm.get("latency_ms"), _to_float(params.get("expected_latency_ms"), 120.0))
                err_pct = _to_float(cm.get("error_rate_pct"), 0.0)
                if bt == "http_call":
                    res.http_calls += 1
                    if cref:
                        res.http_called_components[cref] = res.http_called_components.get(cref, 0) + 1
                    else:
                        res.untargeted_http_calls += 1
                elif bt == "tool_call":
                    res.tool_calls += 1
                    if cref:
                        res.tool_called_components[cref] = res.tool_called_components.get(cref, 0) + 1
                    else:
                        res.untargeted_tool_calls += 1
                if cref:
                    res.called_components[cref] = res.called_components.get(cref, 0) + 1
                res.total_latency_ms += lat
                runtime_outputs[cur] = {"latency_ms": round(lat, 2)}
                branch_port = "error" if err_pct >= 50.0 else "ok"
                next_ids = _next_exec_targets(cur, (branch_port, "exec_out"))
                cur = next_ids[0] if next_ids else None
                continue

            if bt == "business_step":
                lat = max(0.0, _to_float(_read_input(cur, "latency_ms", params.get("expected_latency_ms", 120.0)), 120.0))
                res.total_latency_ms += lat
                runtime_outputs[cur] = {"elapsed_ms": round(res.total_latency_ms, 2)}
                next_ids = _next_exec_targets(cur, ("exec_out",))
                cur = next_ids[0] if next_ids else None
                continue

            if bt == "sla_timer":
                sla_lim = _to_float(_read_input(cur, "limit_ms", params.get("sla_limit_ms", 2500.0)), 2500.0)
                breached = res.total_latency_ms > sla_lim
                if breached:
                    res.sla_breached = True
                runtime_outputs[cur] = {"elapsed_ms": round(res.total_latency_ms, 2)}
                next_ids = _next_exec_targets(cur, ("breached",) if breached else ("within_sla", "exec_out"))
                cur = next_ids[0] if next_ids else None
                continue

            if bt == "circuit_breaker_gate":
                thr = _to_float(params.get("failure_threshold_pct"), 50.0)
                err_rate = _to_float(_read_input(cur, "error_rate", 0.0), 0.0)
                is_open = err_rate >= thr
                runtime_outputs[cur] = {"open_flag": is_open}
                next_ids = _next_exec_targets(cur, ("open",) if is_open else ("closed", "exec_out"))
                cur = next_ids[0] if next_ids else None
                continue

            if bt == "llm_plan":
                tok = max(0.0, _to_float(params.get("tokens"), 2200.0))
                lat = max(0.0, _to_float(params.get("latency_ms"), 650.0))
                budget = _to_float(_read_input(cur, "max_tokens", 64_000.0), 64_000.0)
                res.llm_turns += 1
                res.llm_tokens += int(round(tok))
                res.total_latency_ms += lat
                runtime_outputs[cur] = {"tokens_used": tok}
                next_ids = _next_exec_targets(cur, ("budget_hit",) if tok > budget else ("exec_out",))
                cur = next_ids[0] if next_ids else None
                continue

            if bt == "business_compensate":
                res.compensated = True
                return

            if bt == "dead_letter":
                res.dead_lettered = True
                return

            if bt in {"business_complete", "complete"}:
                return

            # Generic passthrough (trigger, business_trigger, mas_observe, shared_memory_*, backoff_delay, etc.)
            if bt == "backoff_delay":
                base_s = _to_float(params.get("base_sec"), 1.0)
                attempt = max(0.0, _to_float(_read_input(cur, "attempt", 1.0), 1.0))
                delay_s = min(_to_float(params.get("max_sec"), 16.0), base_s * (2.0 ** min(6.0, attempt)))
                res.total_latency_ms += delay_s * 1000.0
                runtime_outputs[cur] = {"delay_sec": round(delay_s, 3)}
            elif bt == "emit_signal":
                v = _to_float(_read_input(cur, "value", 0.0), 0.0)
                mname = str(params.get("metric") or "custom_event")
                res.emitted_signals[mname] = v
                runtime_outputs[cur] = {"value": v}

            next_ids = _next_exec_targets(cur, ("exec_out", "ok", "ok_2xx", "allowed", "healthy", "closed", "true"))
            cur = next_ids[0] if next_ids else None

    # Find entry node (never let a pure data node hijack execution entry)
    raw_entry = graph.get("entry_node_id")
    entry_id: str | None = (
        str(raw_entry)
        if raw_entry
        and str(raw_entry) in nodes_by_id
        and str(nodes_by_id[str(raw_entry)].get("block_type") or "") not in _DATA_ONLY_BLOCK_TYPES
        else None
    )
    if entry_id is None:
        entry_id = next(
            (nid for nid in node_order if str(nodes_by_id[nid].get("block_type") or "") in _ENTRY_BLOCK_TYPES),
            None,
        )
    if entry_id is None:
        entry_id = next(
            (nid for nid in node_order if str(nodes_by_id[nid].get("block_type") or "") not in _DATA_ONLY_BLOCK_TYPES),
            node_order[0],
        )

    _exec_from(str(entry_id))

    # Also evaluate any pure data nodes so the Unreal editor shows live debug badges on them too!
    for nid in node_order:
        if str(nodes_by_id[nid].get("block_type") or "") in _DATA_ONLY_BLOCK_TYPES and nid not in runtime_outputs:
            _eval_data_port(nid, "value", set())
            if nid not in runtime_outputs:
                _eval_data_port(nid, "result", set())

    res.variables = variables
    res.node_outputs = runtime_outputs
    return res
