"""
graph.py — Graph construction.

Two graphs are built here:

1. worker_graph  — A compiled subgraph run once per module.
   Nodes: module_planner → module_coder → reviewer ↔ fixer → complete
   State: WorkerState  (private, no shared variables)

2. main_graph  — The outer orchestration graph.
   Nodes: planner → architect → dispatcher (fan-out) → [workers…] → qa → delivery
   The dispatcher uses LangGraph's Send API to launch all workers in parallel.

Fan-out pattern
---------------
  dispatcher_node returns a list[Send] — one Send per module.
  Each Send targets "worker_entry" (the compiled worker subgraph wrapped as a node)
  and carries that module's fully initialised WorkerState as payload.
  LangGraph executes all Sends concurrently.
  When each worker finishes, its WorkerState fields
  (completed_modules, generated_code, tests) are merged back into
  SoftwareState using the reducer functions defined in state.py.
"""

from __future__ import annotations

from typing import Literal

from langgraph.checkpoint.memory import MemorySaver
from langgraph.constants import Send
from langgraph.graph import END, StateGraph

from agents import (
    _build_worker_payload,
    architect_node,
    delivery_node,
    planner_node,
    qa_node,
    worker_coder,
    worker_complete,
    worker_fixer,
    worker_module_planner,
    worker_reviewer,
)
from state import SoftwareState, WorkerState


# ═══════════════════════════════════════════════════════════════
# WORKER SUBGRAPH
# ═══════════════════════════════════════════════════════════════

def _route_after_review(state: WorkerState) -> Literal["worker_fixer", "worker_complete"]:
    """Route inside the worker review loop."""
    score    = state.get("review_score", 0) or 0
    attempts = state.get("fix_attempts", 0)
    max_att  = state.get("max_fix_attempts", 3)
    threshold = 8

    if score >= threshold:
        print(f"      ✓  Score {score}/{threshold} — PASS")
        return "worker_complete"

    if attempts >= max_att:
        print(f"      ⚠  Max fix attempts ({attempts}/{max_att}) reached — force-complete")
        return "worker_complete"

    print(f"      ✗  Score {score}/{threshold}, attempt {attempts}/{max_att} — RETRY")
    return "worker_fixer"


worker_builder = StateGraph(WorkerState)

worker_builder.add_node("worker_module_planner", worker_module_planner)
worker_builder.add_node("worker_coder",          worker_coder)
worker_builder.add_node("worker_reviewer",       worker_reviewer)
worker_builder.add_node("worker_fixer",          worker_fixer)
worker_builder.add_node("worker_complete",       worker_complete)

worker_builder.set_entry_point("worker_module_planner")
worker_builder.add_edge("worker_module_planner", "worker_coder")
worker_builder.add_edge("worker_coder",          "worker_reviewer")

worker_builder.add_conditional_edges(
    "worker_reviewer",
    _route_after_review,
    {
        "worker_fixer":    "worker_fixer",
        "worker_complete": "worker_complete",
    },
)

worker_builder.add_edge("worker_fixer",    "worker_reviewer")   # loop back
worker_builder.add_edge("worker_complete", END)

worker_graph = worker_builder.compile()


# ═══════════════════════════════════════════════════════════════
# MAIN GRAPH — dispatcher (fan-out node)
# ═══════════════════════════════════════════════════════════════

def dispatcher_node(state: SoftwareState) -> list[Send]:
    """
    Convert each module name into a Send targeting 'worker_entry'.
    LangGraph will execute all Sends in parallel.
    """
    modules = state.get("modules", [])
    print("─" * 60)
    print(f"🚀  DISPATCHER: Spawning {len(modules)} parallel workers …")
    for m in modules:
        print(f"   → Worker: {m}")

    return [
        Send("worker_entry", _build_worker_payload(state, module))
        for module in modules
    ]


# ═══════════════════════════════════════════════════════════════
# MAIN GRAPH construction
# ═══════════════════════════════════════════════════════════════

main_builder = StateGraph(SoftwareState)

# ── Register nodes ──────────────────────────────────────────────
main_builder.add_node("planner",      planner_node)
main_builder.add_node("architect",    architect_node)
# dispatcher is used as a conditional-edge source, not a regular node,
# but we still register a no-op node so the graph validates correctly.
# The real fan-out happens via add_conditional_edges below.
main_builder.add_node("dispatcher",   lambda s: {})   # pass-through
main_builder.add_node("worker_entry", worker_graph)   # compiled subgraph
main_builder.add_node("qa",           qa_node)
main_builder.add_node("delivery",     delivery_node)

# ── Linear backbone ──────────────────────────────────────────────
main_builder.set_entry_point("planner")
main_builder.add_edge("planner",   "architect")
main_builder.add_edge("architect", "dispatcher")

# ── Fan-out: dispatcher → parallel workers ───────────────────────
# add_conditional_edges with a function that returns list[Send]
# triggers LangGraph's parallel Send execution.
main_builder.add_conditional_edges(
    "dispatcher",
    dispatcher_node,          # returns list[Send("worker_entry", payload)]
    ["worker_entry"],         # all possible destination node names
)

# ── Fan-in: after ALL workers complete → qa ──────────────────────
main_builder.add_edge("worker_entry", "qa")

# ── Final linear tail ────────────────────────────────────────────
main_builder.add_edge("qa",       "delivery")
main_builder.add_edge("delivery", END)

# ── Compile with checkpointing ───────────────────────────────────
memory   = MemorySaver()
app = main_builder.compile(checkpointer=memory)
