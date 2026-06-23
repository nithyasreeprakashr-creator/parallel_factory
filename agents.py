"""
agents.py — All LangGraph node functions.

Structure
---------
Main graph nodes (operate on SoftwareState):
  planner_node      — breaks requirement into stories + modules
  architect_node    — designs the full system architecture
  dispatcher_node   — fans out one Send() per module (triggers parallelism)
  qa_node           — aggregates all completed code and writes tests
  delivery_node     — compiles final delivery_package.md

Worker subgraph nodes (operate on WorkerState, fully isolated):
  worker_module_planner  — plans files/routes for one module
  worker_coder           — generates source code for one module
  worker_reviewer        — scores the generated code 1–10
  worker_fixer           — applies review feedback and rewrites code
  worker_complete        — finalises the worker, writes back to SoftwareState
"""

from __future__ import annotations

import json
import os

from langchain_core.exceptions import OutputParserException
from langchain_core.prompts import ChatPromptTemplate
from langchain_ollama import ChatOllama
from dotenv import load_dotenv

from state import (
    ArchitectureDoc,
    CodeReview,
    ModuleList,
    ModulePlan,
    SoftwareState,
    WorkerState,
)

load_dotenv()

# ─────────────────────────────────────────────
# LLM setup
# ─────────────────────────────────────────────

BASE_URL   = os.getenv("OLLAMA_BASE_URL", "https://ollama.com")
MODEL_NAME = os.getenv("OLLAMA_MODEL",    "minimax-m2.1:cloud")

llm = ChatOllama(base_url=BASE_URL, model=MODEL_NAME, temperature=0)

planner_llm       = llm.with_structured_output(ModuleList,    method="json_mode")
architect_llm     = llm.with_structured_output(ArchitectureDoc, method="json_mode")
module_planner_llm = llm.with_structured_output(ModulePlan,   method="json_mode")
reviewer_llm      = llm.with_structured_output(CodeReview,    method="json_mode")

# ─────────────────────────────────────────────
# Quality guide (injected into every worker)
# ─────────────────────────────────────────────

QUALITY_GUIDE = """
## Quality Requirements

### Python & FastAPI
- Use `datetime.now(timezone.utc)` NOT `datetime.utcnow()`
- ALL database sessions must come via `Depends(get_db)` — never create `Session()` directly
- Use `async def` for all endpoints with async SQLAlchemy sessions
- Add type hints on ALL function parameters and return values

### Security
- NEVER hardcode secrets — use `os.getenv()` via a `config` module
- Hash passwords with bcrypt via `passlib`
- Use JWT with explicit expiration for authentication tokens
- Validate ALL user input via Pydantic schemas

### Architecture
- Separate files: `schemas.py`, `models.py`, `crud.py`, `routes.py`
- CRUD layer must NOT raise `HTTPException`
- Use dependency injection (`Depends`) for all services and DB access

### Database
- Use proper transactions: commit in the API layer
- Use `selectinload` / `joinedload` to avoid N+1 queries
- Add `order_by` for all paginated queries
- Set sensible defaults AND maximum bounds for `limit` / `offset` pagination

### Code Quality
- No unused imports
- No bare `except:` — catch specific exception types
- No mutable default arguments
- Use `enum.Enum` for fixed value sets
""".strip()


# ─────────────────────────────────────────────
# Utility helpers
# ─────────────────────────────────────────────

def _dict_to_str(val) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        return "\n".join(f"- {_dict_to_str(v)}" for v in val)
    if isinstance(val, dict):
        return "\n".join(f"{k}: {_dict_to_str(v)}" for k, v in val.items())
    return str(val)


def _safe_json(text: str) -> dict:
    """Strip markdown fences and parse JSON; return {} on failure."""
    clean = text.strip()
    for fence in ("```json", "```"):
        if clean.startswith(fence):
            clean = clean[len(fence):]
    if clean.endswith("```"):
        clean = clean[:-3]
    try:
        return json.loads(clean.strip())
    except json.JSONDecodeError:
        return {}


# ═══════════════════════════════════════════════════════════════
# MAIN GRAPH — NODE 1  PLANNER
# ═══════════════════════════════════════════════════════════════

def planner_node(state: SoftwareState) -> dict:
    print("─" * 60)
    print("📝  PLANNER: Analysing requirements …")

    prompt = ChatPromptTemplate.from_template(
        "You are a software planner. Analyse the requirement and "
        "produce user stories plus backend module names.\n"
        "Module names: simple lowercase strings like 'auth', 'users', 'inventory'.\n\n"
        "Requirement: {requirement}\n\n"
        "Return ONLY a flat JSON object:\n"
        '{{"stories": ["..."], "modules": ["..."]}}'
    )

    try:
        result: ModuleList = (prompt | planner_llm).invoke(
            {"requirement": state["requirement"]}
        )
    except (OutputParserException, Exception) as exc:
        print(f"   ⚠  Planner structured output failed ({exc}); falling back …")
        raw = llm.invoke(prompt.format(requirement=state["requirement"]))
        raw_dict = _safe_json(raw.content)
        stories = raw_dict.get("stories") or [f"Implement {state['requirement']}"]
        modules = raw_dict.get("modules") or ["app"]
        result = ModuleList(stories=stories, modules=modules)

    # Normalise modules to plain strings
    clean_modules = []
    for m in result.modules:
        if isinstance(m, dict):
            clean_modules.append(m.get("name", str(m)))
        else:
            clean_modules.append(str(m))

    print(f"   Stories: {len(result.stories)} | Modules: {clean_modules}")
    return {
        "stories":           result.stories,
        "modules":           clean_modules,
        "completed_modules": [],
        "generated_code":    {},
        "tests":             {},
    }


# ═══════════════════════════════════════════════════════════════
# MAIN GRAPH — NODE 2  ARCHITECT
# ═══════════════════════════════════════════════════════════════

def architect_node(state: SoftwareState) -> dict:
    print("─" * 60)
    print("🏗️   ARCHITECT: Designing system …")

    prompt = ChatPromptTemplate.from_template(
        "You are a software architect. Design a FastAPI backend system.\n"
        "User stories:\n{stories}\n\n"
        "Modules to design:\n{modules}\n\n"
        "Respond ONLY with a flat JSON object containing exactly these five string fields:\n"
        "tech_stack, db_schema, api_endpoints, folder_structure, architecture_diagram.\n"
        "Each value must be a plain string (no nested objects or arrays).\n"
        "folder_structure: multi-line ASCII tree.\n"
        "architecture_diagram: ASCII diagram showing modules, layers, auth flow.\n\n"
        '{{"tech_stack":"...","db_schema":"...","api_endpoints":"...",'
        '"folder_structure":"...","architecture_diagram":"..."}}'
    )

    try:
        doc: ArchitectureDoc = (prompt | architect_llm).invoke(
            {"stories": "\n".join(f"- {s}" for s in state["stories"]),
             "modules": "\n".join(f"- {m}" for m in state["modules"])}
        )
    except (OutputParserException, Exception) as exc:
        print(f"   ⚠  Architect structured output failed ({exc}); falling back …")
        raw = llm.invoke(
            prompt.format(
                stories="\n".join(f"- {s}" for s in state["stories"]),
                modules="\n".join(f"- {m}" for m in state["modules"]),
            )
        )
        d = _safe_json(raw.content)
        doc = ArchitectureDoc(
            tech_stack=_dict_to_str(d.get("tech_stack", "FastAPI, SQLAlchemy, PostgreSQL")),
            db_schema=_dict_to_str(d.get("db_schema", "See modules")),
            api_endpoints=_dict_to_str(d.get("api_endpoints", "See modules")),
            folder_structure=_dict_to_str(d.get("folder_structure", "app/")),
            architecture_diagram=_dict_to_str(d.get("architecture_diagram", "N/A")),
        )

    arch_text = (
        f"## Tech Stack\n{doc.tech_stack}\n\n"
        f"## Database Schema\n{doc.db_schema}\n\n"
        f"## API Endpoints\n{doc.api_endpoints}\n\n"
        f"## Folder Structure\n{doc.folder_structure}\n\n"
        f"## Architecture Diagram\n{doc.architecture_diagram}"
    )

    print("   Architecture designed ✓")
    return {"architecture": arch_text}


# ═══════════════════════════════════════════════════════════════
# MAIN GRAPH — NODE 3  DISPATCHER  (fans-out parallel workers)
# ═══════════════════════════════════════════════════════════════
# NOTE: dispatcher_node is NOT a regular node that returns a dict.
# It returns a list of Send objects.  The graph wires it as a
# conditional-edge source so LangGraph handles the fan-out.
# The actual function is defined in graph.py alongside the graph
# construction because it must import Send from langgraph.types.
# We define a thin helper here that builds the worker payload.

def _build_worker_payload(state: SoftwareState, module_name: str) -> WorkerState:
    """Construct the initial WorkerState for one parallel worker."""
    return WorkerState(
        module_name=module_name,
        requirement=state["requirement"],
        architecture=state.get("architecture", ""),
        stories=state.get("stories", []),
        quality_guide=QUALITY_GUIDE,
        module_plan=None,
        generated_code={},
        tests={},
        review_score=None,
        review_issues=[],
        fix_attempts=0,
        max_fix_attempts=3,
        completed_modules=[],
    )


# ═══════════════════════════════════════════════════════════════
# WORKER SUBGRAPH — NODE A  MODULE PLANNER
# ═══════════════════════════════════════════════════════════════

def worker_module_planner(state: WorkerState) -> dict:
    module = state["module_name"]
    print(f"   📐 [{module}] Module Planner …")

    prompt = ChatPromptTemplate.from_template(
        "You are a senior engineer planning the '{module}' backend module.\n\n"
        "Overall architecture:\n{architecture}\n\n"
        "Return ONLY a flat JSON object with these keys:\n"
        "module_name (string), files (array of {{path, purpose, exports}}), "
        "dependencies (array of strings), api_routes (array of strings).\n\n"
        '{{"module_name":"{module}","files":[{{"path":"...","purpose":"...","exports":["..."]}}],'
        '"dependencies":["..."],"api_routes":["..."]}}'
    )

    try:
        plan: ModulePlan = (prompt | module_planner_llm).invoke(
            {"module": module, "architecture": state["architecture"]}
        )
        plan_text = (
            f"Module: {plan.module_name}\n"
            f"Files: {[f.path for f in plan.files]}\n"
            f"Dependencies: {plan.dependencies}\n"
            f"Routes: {plan.api_routes}"
        )
    except (OutputParserException, Exception) as exc:
        print(f"      ⚠  [{module}] Module planner failed ({exc}); using default plan.")
        plan_text = f"Module: {module}\nFiles: [{module}/routes.py, {module}/models.py, {module}/schemas.py, {module}/crud.py]\nDependencies: [fastapi, sqlalchemy]\nRoutes: [GET /{module}, POST /{module}]"

    return {"module_plan": plan_text}


# ═══════════════════════════════════════════════════════════════
# WORKER SUBGRAPH — NODE B  MODULE CODER
# ═══════════════════════════════════════════════════════════════

def worker_coder(state: WorkerState) -> dict:
    module = state["module_name"]
    print(f"   💻 [{module}] Coder generating code …")

    prompt = ChatPromptTemplate.from_template(
        "You are a senior Python backend engineer.\n"
        "Generate production-ready FastAPI code for the '{module}' module.\n\n"
        "Module plan:\n{plan}\n\n"
        "Overall architecture:\n{architecture}\n\n"
        "Quality requirements (follow EVERY rule):\n{quality}\n\n"
        "Return ONLY Python source code inside a single markdown code block."
    )

    chain = prompt | llm
    response = chain.invoke({
        "module":       module,
        "plan":         state.get("module_plan", ""),
        "architecture": state.get("architecture", ""),
        "quality":      state.get("quality_guide", ""),
    })

    return {"generated_code": {module: response.content}}


# ═══════════════════════════════════════════════════════════════
# WORKER SUBGRAPH — NODE C  REVIEWER
# ═══════════════════════════════════════════════════════════════

def worker_reviewer(state: WorkerState) -> dict:
    module = state["module_name"]
    code   = state["generated_code"].get(module, "")
    print(f"   🔍 [{module}] Reviewer (attempt {state.get('fix_attempts', 0) + 1}) …")

    if not code:
        print(f"      ⚠  No code to review for [{module}].")
        return {"review_score": 1, "review_issues": [f"No code generated for '{module}'"]}

    prompt = ChatPromptTemplate.from_template(
        "You are a strict code reviewer. Review this '{module}' module code.\n\n"
        "Code:\n{code}\n\n"
        "Return ONLY a flat JSON object:\n"
        '{{"score": 0, "issues": ["..."], "logic_correctness": "...", "security_check": "..."}}'
    )

    try:
        review: CodeReview = (prompt | reviewer_llm).invoke({"module": module, "code": code})
    except (OutputParserException, Exception) as exc:
        print(f"      ⚠  [{module}] Reviewer failed ({exc}); defaulting score=5.")
        review = CodeReview(score=5, issues=[str(exc)], logic_correctness="unknown", security_check="unknown")

    print(f"      Score: {review.score}/10 | Issues: {len(review.issues)}")
    for iss in review.issues[:3]:
        print(f"        • {iss}")

    return {"review_score": review.score, "review_issues": review.issues}


# ═══════════════════════════════════════════════════════════════
# WORKER SUBGRAPH — NODE D  FIXER
# ═══════════════════════════════════════════════════════════════

def worker_fixer(state: WorkerState) -> dict:
    module   = state["module_name"]
    attempts = state.get("fix_attempts", 0) + 1
    code     = state["generated_code"].get(module, "")
    issues   = state.get("review_issues", [])
    print(f"   🛠️  [{module}] Fixer (attempt {attempts}) …")

    prompt = ChatPromptTemplate.from_template(
        "Fix the following code based on the reviewer's issues.\n"
        "Module: {module}\n\n"
        "Current code:\n{code}\n\n"
        "Issues:\n{issues}\n\n"
        "Quality requirements:\n{quality}\n\n"
        "Return ONLY the corrected Python code in a markdown code block."
    )

    chain    = prompt | llm
    response = chain.invoke({
        "module":  module,
        "code":    code,
        "issues":  "\n".join(f"- {i}" for i in issues),
        "quality": state.get("quality_guide", ""),
    })

    return {
        "generated_code": {module: response.content},
        "fix_attempts":   attempts,
    }


# ═══════════════════════════════════════════════════════════════
# WORKER SUBGRAPH — NODE E  COMPLETE MODULE
# ═══════════════════════════════════════════════════════════════

def worker_complete(state: WorkerState) -> dict:
    module = state["module_name"]
    score  = state.get("review_score", 0) or 0
    print(f"   ✅  [{module}] Complete (final score={score})")

    # Return values that will be merged back into SoftwareState via reducers
    return {
        "completed_modules": [module],
        "generated_code":    state.get("generated_code", {}),
        "tests":             state.get("tests", {}),
    }


# ═══════════════════════════════════════════════════════════════
# MAIN GRAPH — NODE 4  QA
# ═══════════════════════════════════════════════════════════════

def qa_node(state: SoftwareState) -> dict:
    print("─" * 60)
    print("🧪  QA AGENT: Generating tests for all modules …")

    all_code = state.get("generated_code", {})
    tests: dict[str, str] = {}

    for module, code in all_code.items():
        print(f"   Writing tests for [{module}] …")

        prompt = ChatPromptTemplate.from_template(
            "You are a QA engineer. Write comprehensive pytest unit tests "
            "AND integration test suggestions for the '{module}' module.\n\n"
            "Also append an ## API Validation Checklist section.\n\n"
            "Code:\n{code}\n\n"
            "Return ONLY Python test code in a markdown code block."
        )

        chain    = prompt | llm
        response = chain.invoke({"module": module, "code": code})
        tests[module] = response.content

    print(f"   Tests generated for {len(tests)} module(s).")
    return {"tests": tests}


# ═══════════════════════════════════════════════════════════════
# MAIN GRAPH — NODE 5  DELIVERY
# ═══════════════════════════════════════════════════════════════

def delivery_node(state: SoftwareState) -> dict:
    print("─" * 60)
    print("📦  DELIVERY: Compiling final package …")

    lines: list[str] = []

    # ── architecture.md ──────────────────────────
    arch_md = f"# Architecture\n\n{state.get('architecture', 'N/A')}\n"
    output_dir = os.getenv("OUTPUT_DIR", "outputs")
    os.makedirs(output_dir, exist_ok=True)
    with open(os.path.join(output_dir, "architecture.md"), "w", encoding="utf-8") as f:
        f.write(arch_md)
    print("   Saved outputs/architecture.md")

    # ── delivery_package.md ──────────────────────
    lines += [
        "# ══════════════════════════════════════════",
        "# SOFTWARE DELIVERY PACKAGE",
        "# ══════════════════════════════════════════\n",
        "## Requirement\n",
        state["requirement"],
        "\n## User Stories\n",
    ]
    for s in state.get("stories", []):
        lines.append(f"- {s}")

    lines += ["\n## Completed Modules\n"]
    for m in state.get("completed_modules", []):
        lines.append(f"- {m}")

    lines += [f"\n## Architecture\n", state.get("architecture", "N/A")]

    lines += ["\n\n## ═══ SOURCE CODE ═══\n"]
    for module, code in state.get("generated_code", {}).items():
        lines += [f"\n### Module: `{module}`\n", code]

    lines += ["\n\n## ═══ TEST CODE ═══\n"]
    for module, test in state.get("tests", {}).items():
        lines += [f"\n### Tests: `{module}`\n", test]

    package = "\n".join(lines)
    pkg_path = os.path.join(output_dir, "delivery_package.md")
    with open(pkg_path, "w", encoding="utf-8") as f:
        f.write(package)

    print(f"   Saved {pkg_path}  ({len(package):,} chars)")
    return {"delivery_package": package}
