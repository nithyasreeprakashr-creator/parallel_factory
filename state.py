"""
state.py — Shared graph state and Pydantic structured-output models.

Key design decisions for parallel execution:
  - generated_code and tests use operator.or_ reducers so parallel workers
    can each write their own module key without clobbering each other.
  - completed_modules uses a list-append reducer for the same reason.
  - There is NO current_module / review_score / fix_attempts in the top-level
    state — those live exclusively inside each worker's private WorkerState.
"""

from __future__ import annotations

import operator
from typing import Annotated, Dict, List, Optional, TypedDict

from pydantic import BaseModel, Field


# ─────────────────────────────────────────────
# Pydantic models (structured LLM output)
# ─────────────────────────────────────────────

class ModuleList(BaseModel):
    stories: List[str] = Field(description="User stories derived from requirements")
    modules: List[str] = Field(description="Backend module names, e.g. auth, users, inventory")


class ArchitectureDoc(BaseModel):
    tech_stack: str = Field(description="Primary tech stack description")
    db_schema: str = Field(description="Database schema definitions")
    api_endpoints: str = Field(description="Key API endpoint designs")
    folder_structure: str = Field(description="Project folder structure as ASCII tree")
    architecture_diagram: str = Field(description="ASCII diagram of module communication")


class ModuleFile(BaseModel):
    path: str
    purpose: str
    exports: List[str]


class ModulePlan(BaseModel):
    module_name: str
    files: List[ModuleFile]
    dependencies: List[str]
    api_routes: List[str]


class CodeReview(BaseModel):
    score: int = Field(description="Code quality score 1–10")
    issues: List[str] = Field(description="Issues found in the code")
    logic_correctness: str = Field(description="Brief logic analysis")
    security_check: str = Field(description="Brief security analysis")


# ─────────────────────────────────────────────
# Reducer helpers
# ─────────────────────────────────────────────

def _merge_dicts(a: Dict[str, str], b: Dict[str, str]) -> Dict[str, str]:
    """Merge two dicts; b wins on key collision (latest write)."""
    return {**a, **b}


def _append_list(a: List[str], b: List[str]) -> List[str]:
    """Append without duplicates."""
    seen = set(a)
    return a + [x for x in b if x not in seen]


# ─────────────────────────────────────────────
# Top-level graph state  (shared across all nodes)
# ─────────────────────────────────────────────

class SoftwareState(TypedDict):
    # ── Input ──────────────────────────────────
    requirement: str

    # ── Planning artifacts ─────────────────────
    stories: List[str]
    architecture: Optional[str]
    modules: List[str]

    # ── Parallel worker tracking ───────────────
    # Each completed worker appends its module name here.
    completed_modules: Annotated[List[str], _append_list]

    # ── Code artifacts (merged from all workers) ──
    # operator.or_ merges dicts: {module: code_string}
    generated_code: Annotated[Dict[str, str], operator.or_]
    tests: Annotated[Dict[str, str], operator.or_]

    # ── Final output ───────────────────────────
    delivery_package: Optional[str]


# ─────────────────────────────────────────────
# Per-worker private state  (NOT part of main graph state)
# Each parallel worker gets its own isolated copy.
# ─────────────────────────────────────────────

class WorkerState(TypedDict):
    # Inherited from the dispatcher Send payload
    module_name: str
    requirement: str
    architecture: str
    stories: List[str]
    quality_guide: str

    # Worker-local working data
    module_plan: Optional[str]
    generated_code: Dict[str, str]   # {module_name: code}
    tests: Dict[str, str]            # {module_name: test_code}

    # Review loop (fully local — no race conditions)
    review_score: Optional[int]
    review_issues: List[str]
    fix_attempts: int
    max_fix_attempts: int

    # Worker completion signal — merged back into SoftwareState
    completed_modules: List[str]
