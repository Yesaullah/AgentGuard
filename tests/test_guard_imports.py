"""I-1: guard/ imports only the standard library and guard.* (ARCHITECTURE §1.2, §4.4).

The scan is static (AST), so it also covers modules that are never imported by a test.
Network-capable and process-spawning stdlib modules are banned too: I-1 forbids network
access inside the gate, not only third-party imports.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

GUARD_DIR = Path(__file__).resolve().parent.parent / "guard"

# Stdlib modules that can reach the network or spawn processes (which could).
BANNED_STDLIB = frozenset(
    {
        "asyncio",
        "ftplib",
        "http",
        "imaplib",
        "multiprocessing",
        "nntplib",
        "poplib",
        "select",
        "selectors",
        "smtplib",
        "socket",
        "socketserver",
        "ssl",
        "subprocess",
        "telnetlib",
        "urllib",
        "webbrowser",
        "xmlrpc",
    }
)

# Dynamic import entry points would bypass a static scan (D-57: by name, so aliases are caught).
BANNED_CALLS = frozenset({"__import__", "import_module"})


def import_violations(source: str, filename: str = "<string>") -> list[str]:
    """Return one message per disallowed import or dynamic-import call in `source`."""
    tree = ast.parse(source, filename=filename)
    problems: list[str] = []
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:  # `from importlib import import_module as load`
                if alias.name in BANNED_CALLS:
                    problems.append(f"{filename}:{node.lineno}: dynamic import name {alias.name!r}")
            if node.level > 0:  # relative import inside guard/
                continue
            names = [node.module or ""]
        elif isinstance(node, ast.Name | ast.Attribute):
            # Any reference, not only a call: `load = importlib.import_module` evades a call scan.
            used = node.id if isinstance(node, ast.Name) else node.attr
            if used in BANNED_CALLS:
                problems.append(f"{filename}:{node.lineno}: dynamic import via {used}")
            continue
        for name in names:
            top = name.split(".")[0]
            if top == "guard":
                continue
            if top in BANNED_STDLIB:
                problems.append(f"{filename}:{node.lineno}: network/process module {name!r}")
            elif top not in sys.stdlib_module_names:
                problems.append(f"{filename}:{node.lineno}: non-stdlib import {name!r}")
    return problems


def guard_sources() -> list[Path]:
    return sorted(GUARD_DIR.rglob("*.py"))


def test_guard_package_exists():
    assert (GUARD_DIR / "__init__.py").is_file()


def test_guard_imports_only_stdlib_and_guard():
    files = guard_sources()
    assert files, "no Python files found under guard/"
    problems: list[str] = []
    for path in files:
        problems += import_violations(path.read_text(encoding="utf-8"), str(path))
    assert problems == []


# The scanner itself must catch what it claims to catch; otherwise the test above is vacuous.
@pytest.mark.parametrize(
    "source",
    [
        "import jsonschema",
        "from anthropic import Anthropic",
        "import env.registry",
        "from eval import oracles",
        "import socket",
        "from urllib.request import urlopen",
        "import http.client",
        "import subprocess",
        "x = __import__('json')",
        "import importlib\nimportlib.import_module('json')",
        # Aliases and references, not only direct calls (D-57).
        "from importlib import import_module as load\nload('jsonschema')",
        "from importlib import import_module",
        "import importlib\nload = importlib.import_module\nload('jsonschema')",
        "from builtins import __import__ as fetch",
        "load = __import__",
    ],
)
def test_scanner_flags_disallowed(source):
    assert import_violations(source) != []


@pytest.mark.parametrize(
    "source",
    [
        "import unicodedata",
        "from dataclasses import dataclass",
        "import encodings.idna",
        "from guard.types import Label",
        "from .types import Label",
        "import guard.canonical",
    ],
)
def test_scanner_allows_stdlib_and_guard(source):
    assert import_violations(source) == []
