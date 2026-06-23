"""
main.py — Entry point for the Parallel AI Software Factory.

Usage
-----
    python main.py

Environment variables (optional, set in .env or shell):
    OLLAMA_BASE_URL   — Ollama server URL          (default: https://ollama.com)
    OLLAMA_MODEL      — Model name                 (default: minimax-m2.1:cloud)
    OUTPUT_DIR        — Where to write output files (default: outputs/)
"""

from __future__ import annotations

import sys
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from graph import app
from state import SoftwareState


# ─────────────────────────────────────────────
# Initial state
# ─────────────────────────────────────────────

REQUIREMENT = (
    "Build an Inventory Management System with Authentication and User Management. "
    "Include role-based access control (admin / staff), JWT authentication, "
    "a product catalogue, stock tracking, and audit logging."
)

initial_state: SoftwareState = {
    "requirement":       REQUIREMENT,
    "stories":           [],
    "architecture":      None,
    "modules":           [],
    "completed_modules": [],
    "generated_code":    {},
    "tests":             {},
    "delivery_package":  None,
}

# ─────────────────────────────────────────────
# Run
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print()
    print("╔══════════════════════════════════════════════════════╗")
    print("║   🏭  PARALLEL AI SOFTWARE FACTORY  (LangGraph)     ║")
    print("╚══════════════════════════════════════════════════════╝")
    print()

    config = {
        "configurable": {"thread_id": "parallel-factory-1"},
        "recursion_limit": 300,
    }

    t0 = time.time()

    try:
        result = app.invoke(initial_state, config=config)
    except Exception as exc:
        print(f"\n❌  Fatal error: {exc}")
        raise

    elapsed = time.time() - t0

    # ─── Summary ──────────────────────────────────────────────────
    print()
    print("═" * 60)
    print("🎉  WORKFLOW COMPLETE")
    print("═" * 60)
    print(f"\n⏱  Total time        : {elapsed:.1f}s")
    print(f"📦  Modules completed : {result.get('completed_modules', [])}")
    print(f"📄  Code files        : {len(result.get('generated_code', {}))}")
    print(f"🧪  Test files        : {len(result.get('tests', {}))}")

    print("\n── Architecture (first 600 chars) ──────────────────────")
    arch = result.get("architecture") or ""
    print((arch[:600] + "…") if len(arch) > 600 else arch)

    print("\n── Generated Modules ────────────────────────────────────")
    for module, code in result.get("generated_code", {}).items():
        snippet = code[:200].replace("\n", " ")
        print(f"\n  [{module}]  ({len(code):,} chars)")
        print(f"  {snippet}…")

    print("\n── Delivery Package ─────────────────────────────────────")
    pkg = result.get("delivery_package") or ""
    print(f"  Size  : {len(pkg):,} chars")
    print(f"  Saved : outputs/delivery_package.md")
    print(f"  Saved : outputs/architecture.md")
    print()
