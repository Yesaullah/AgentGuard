"""Import limits of the AgentDojo adapter (ARCHITECTURE §10.5, D-93; I-1, I-3)."""

from __future__ import annotations

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ADAPTER = REPO / "agentdojo_adapter"


def _imports(path: Path) -> list[tuple[str, str | None]]:
    found = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found += [(a.name, None) for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found += [(node.module, a.name) for a in node.names]
    return found


def test_adapter_imports_only_filemeta_from_env():
    problems = []
    for path in sorted(ADAPTER.glob("*.py")):
        for module, name in _imports(path):
            if module.split(".")[0] == "env" and (module, name) != ("env.workspace", "FileMeta"):
                problems.append((path.name, module, name))
    assert problems == []


def test_no_run_function_call_in_the_adapter():
    offenders = []
    for path in sorted(ADAPTER.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and node.attr == "run_function":
                offenders.append(path.name)
    assert offenders == []


def test_agentdojo_is_imported_only_by_the_adapter():
    offenders = []
    for package in ("guard", "env", "agents", "eval", "scripts"):
        for path in sorted((REPO / package).rglob("*.py")):
            for module, _ in _imports(path):
                if module.split(".")[0] == "agentdojo":
                    offenders.append(str(path.relative_to(REPO)))
    assert offenders == []


def test_adapter_is_outside_the_live_paths():
    from scripts import rescore

    assert not any(
        p == "agentdojo_adapter" or p.startswith("agentdojo_adapter/") for p in rescore.LIVE_PATHS
    )
