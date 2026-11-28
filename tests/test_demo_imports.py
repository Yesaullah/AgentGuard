"""The `demo` extra and the demo scripts stay off the run path (ARCHITECTURE v0.47, §4.4; D-91).

Does not need the extra installed: it reads source only.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RUN_PATH = ("guard", "env", "agents", "eval")
FORBIDDEN_TOP = {"mcp", "langgraph"}
DEMO_SCRIPTS = {"session", "mcp_server", "approval_flow", "demo"}


def _imported(source: str) -> set[str]:
    out: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.add(node.module)
            out |= {f"{node.module}.{a.name}" for a in node.names}
    return out


def test_no_run_path_module_imports_mcp_langgraph_or_the_demo_scripts():
    offenders = []
    for package in RUN_PATH:
        for path in sorted((REPO / package).rglob("*.py")):
            for name in _imported(path.read_text(encoding="utf-8")):
                top = name.split(".")[0]
                parts = name.split(".")
                demo = parts[0] == "scripts" and len(parts) > 1 and parts[1] in DEMO_SCRIPTS
                if top in FORBIDDEN_TOP or demo:
                    offenders.append((str(path.relative_to(REPO)), name))
    assert offenders == []


def test_the_demo_extra_is_optional_and_pinned():
    text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    assert 'dependencies = ["jsonschema==4.26.0"]' in text  # the base install is unchanged
    section = text.split("[project.optional-dependencies]")[1].split("[tool.setuptools]")[0]
    assert "demo = [" in section
    assert "mcp==" in section and "langgraph==" in section
