from __future__ import annotations

import sys
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from graph import app
from state import SoftwareState
from langgraph.types import Command


# Initial state

REQUIREMENT = (
    "Build a Hospital Management System with Authentication and User Management. "
    "Include role-based access control (admin, doctor, receptionist), "
    "patient registration, appointment scheduling, medical records management, "
    "prescription tracking, and billing management."
)

initial_state: SoftwareState = {
    "requirement": REQUIREMENT,

    "stories": [],
    "architecture": None,
    "modules": [],

    "completed_modules": [],

    "generated_code": {},
    "tests": {},

    "human_approved": False,
    "human_feedback": "",

    "delivery_package": None,
}

# Run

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
        # Start the workflow
        result = app.invoke(initial_state, config=config)

        # Human-in-the-Loop
        while "__interrupt__" in result:

            interrupt_data = result["__interrupt__"][0].value

            print("\n" + "=" * 60)
            print(" HUMAN REVIEW REQUIRED ")
            print("=" * 60)

            print(f"Module : {interrupt_data['module']}")
            print(f"Score  : {interrupt_data['review_score']}/10")

            print("\nReviewer Issues:")
            for issue in interrupt_data["review_issues"]:
                print(f"- {issue}")

            print("\nGenerated Code:\n")
            print(interrupt_data["generated_code"])

            choice = input("\nApprove? (yes/no): ").strip().lower()

            feedback = ""

            if choice == "no":
                feedback = input("Enter feedback: ")

            result = app.invoke(
                Command(
                    resume={
                        "approved": choice == "yes",
                        "feedback": feedback,
                    }
                ),
                config=config,
            )
    except Exception as exc:
        print(f"\n❌  Fatal error: {exc}")
        raise

    elapsed = time.time() - t0

    # Summary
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
