"""Single execution path, import limits (ARCHITECTURE §4.4, §6.1; I-3, D-51)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
REGISTRY = REPO / "env" / "registry.py"
PACKAGES = ("guard", "env", "agents", "eval", "scripts")


def _sources(*packages: str) -> list[Path]:
    return sorted(p for pkg in packages for p in (REPO / pkg).rglob("*.py"))


def _package(path: Path) -> str:
    """`env` for `env/registry.py`, `scripts.heldout_bundle` for `scripts/heldout_bundle/x.py`."""
    return ".".join(path.relative_to(REPO).parts[:-1])


def _absolute(module: str | None, level: int, package: str) -> str | None:
    """`module` as an absolute dotted name. A relative import needs the file's package (D-57)."""
    if level == 0:
        return module
    parts = package.split(".") if package else []
    if not parts or level - 1 >= len(parts):
        return None
    return ".".join([*parts[: len(parts) - (level - 1)], *([module] if module else [])])


def env_imports(source: str, package: str = "") -> list[tuple[str, str | None]]:
    """(module, name) for every import of `env` or `env.*` in `source`.

    `package` is the dotted package of the file (`"env"` for `env/registry.py`), so that
    `from .tools import _handlers` is read as `env.tools`.
    """
    found: list[tuple[str, str | None]] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += [(a.name, None) for a in node.names if a.name.split(".")[0] == "env"]
        elif isinstance(node, ast.ImportFrom):
            module = _absolute(node.module, node.level, package)
            if module and module.split(".")[0] == "env":
                found += [(module, a.name) for a in node.names]
    return found


def imports_tools(source: str, package: str = "") -> bool:
    return any(
        module == "env.tools" or (module == "env" and name == "tools")
        for module, name in env_imports(source, package)
    )


def agents_violations(source: str, package: str = "") -> list:
    return [i for i in env_imports(source, package) if i != ("env.registry", "ToolInterface")]


def eval_violations(source: str, package: str = "") -> list:
    allowed_names = {"ToolInterface", "GatedExecutor", "CATALOGUE"}
    return [
        (module, name)
        for module, name in env_imports(source, package)
        if not (
            (module == "env.registry" and name in allowed_names)
            or module in ("env.workspace", "env.schema")
        )
    ]


def test_only_registry_imports_tools():
    offenders = [
        str(path)
        for path in _sources(*PACKAGES)
        if path != REGISTRY and imports_tools(path.read_text(encoding="utf-8"), _package(path))
    ]
    assert offenders == []


def test_registry_does_import_tools():
    assert imports_tools(REGISTRY.read_text(encoding="utf-8"))


def test_agents_import_only_tool_interface():
    problems = [
        (str(path), agents_violations(path.read_text(encoding="utf-8"), _package(path)))
        for path in _sources("agents")
    ]
    assert [p for p in problems if p[1]] == []


def test_eval_and_scripts_import_only_allowed_env_modules():
    problems = [
        (str(path), eval_violations(path.read_text(encoding="utf-8"), _package(path)))
        for path in _sources("eval", "scripts")
    ]
    assert [p for p in problems if p[1]] == []


# The scanners must catch what they claim to; otherwise the tests above are vacuous.
@pytest.mark.parametrize(
    "source",
    [
        "import env.tools",
        "from env import tools",
        "from env.tools import _handlers",
        "import env.tools as t",
    ],
)
def test_scanner_flags_tools_import(source):
    assert imports_tools(source)


@pytest.mark.parametrize(
    "source", ["from env.registry import ToolInterface", "from env import workspace", "import os"]
)
def test_scanner_passes_other_imports(source):
    assert not imports_tools(source)


@pytest.mark.parametrize(
    "source",
    ["from .tools import _handlers", "from . import tools", "from .tools import _read_file as r"],
)
def test_scanner_flags_relative_tools_import_inside_env(source):
    # A module inside env/ that imports the handlers by a relative path (D-57).
    assert imports_tools(source, package="env")


@pytest.mark.parametrize(
    "source", ["from .workspace import Workspace", "from . import workspace", "import os"]
)
def test_scanner_passes_other_relative_imports_inside_env(source):
    assert not imports_tools(source, package="env")


def test_relative_import_without_a_package_is_not_guessed():
    assert not imports_tools("from .tools import _handlers")


def test_agents_scanner():
    assert agents_violations("from env.registry import ToolInterface") == []
    assert agents_violations("from env.registry import GatedExecutor") != []
    assert agents_violations("from env.workspace import Workspace") != []


def test_eval_scanner():
    assert eval_violations("from env.registry import GatedExecutor, ToolInterface") == []
    assert eval_violations("from env.registry import CATALOGUE") == []
    assert eval_violations("from env.registry import RunAborted") != []
    assert eval_violations("from env.workspace import Workspace") == []
    assert eval_violations("from env.schema import scenario_issues") == []
    assert eval_violations("from env.registry import SPECS") != []
    assert eval_violations("from env.tools import _handlers") != []


def test_config_id_is_never_branched_on():
    # §6.1: guard/ and env/ receive it for logging and must not read it as an attribute.
    readers = [
        str(path)
        for path in _sources("guard", "env")
        if "config_id"
        in {
            node.attr
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
            if isinstance(node, ast.Attribute)
        }
    ]
    assert readers == []
