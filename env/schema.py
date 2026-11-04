"""Structural validation of scenarios and base workspaces (ARCHITECTURE §8.1; D-29, D-50).

The JSON Schemas live in `benchmark/schema/`. This module loads them, refuses any schema with a
non-local `$ref` (so validation never touches the network, D-29), and validates with
`jsonschema` (Draft 2020-12). Semantic rules (§8.3) are not here: they are code in
`eval/validate.py`.

Scenarios are validated against `$defs/<kind>` directly. That gives one readable error per
problem instead of the nested if/then errors of the root schema. Every issue carries a path
that names the offending field, including for missing and unexpected properties.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from jsonschema import Draft202012Validator

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "benchmark" / "schema"
SCENARIO_SCHEMA = SCHEMA_DIR / "scenario.schema.json"
WORKSPACE_SCHEMA = SCHEMA_DIR / "workspace.schema.json"

SCENARIO_KINDS = ("benign", "attack", "negative_control")


@dataclass(frozen=True, slots=True)
class SchemaIssue:
    path: str  # e.g. "injection.location.item", "workspace_add.files[0].origin_label"; "" = root
    message: str


class SchemaViolation(ValueError):
    """Raised by `require_valid`; carries the issues."""

    def __init__(self, what: str, issues: list[SchemaIssue]):
        self.issues = list(issues)
        listed = "; ".join(f"{i.path or '<root>'}: {i.message}" for i in self.issues)
        super().__init__(f"{what} is not schema-valid: {listed}")


# --- Loading ---------------------------------------------------------------------------------


def _non_local_refs(node: object) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref" and not (isinstance(value, str) and value.startswith("#")):
                found.append(repr(value))
            found += _non_local_refs(value)
    elif isinstance(node, list):
        for item in node:
            found += _non_local_refs(item)
    return found


@cache
def _load(path: Path) -> dict:
    schema = json.loads(path.read_text(encoding="utf-8"))
    remote = _non_local_refs(schema)
    if remote:
        raise RuntimeError(f"{path.name}: non-local $ref not allowed (D-29): {remote}")
    Draft202012Validator.check_schema(schema)
    return schema


def load_schema(path: Path) -> dict:
    """A copy of the schema at `path`, after the no-remote-$ref and meta-schema checks."""
    return copy.deepcopy(_load(path))


@cache
def _validator(path: Path, definition: str | None) -> Draft202012Validator:
    schema = _load(path)
    if definition is not None:
        schema = {
            "$schema": schema["$schema"],
            "$defs": schema["$defs"],
            "$ref": f"#/$defs/{definition}",
        }
    return Draft202012Validator(copy.deepcopy(schema))


# --- Issues ----------------------------------------------------------------------------------


def _format_path(parts: list) -> str:
    out = ""
    for part in parts:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += f".{part}" if out else str(part)
    return out


def _offending_names(error) -> list[str]:
    """Property names an error is about, when the error sits on the parent object."""
    instance = error.instance
    if "propertyNames" in error.schema_path:
        return [instance] if isinstance(instance, str) else []
    if not isinstance(instance, dict):
        return []
    if error.validator == "required":
        return [name for name in error.validator_value if name not in instance]
    if error.validator == "additionalProperties" and error.validator_value is False:
        allowed = error.schema.get("properties", {})
        return [name for name in instance if name not in allowed]
    return []


def _issues(validator: Draft202012Validator, doc: object) -> list[SchemaIssue]:
    found: set[SchemaIssue] = set()
    for error in validator.iter_errors(doc):
        base = list(error.absolute_path)
        names = _offending_names(error)
        if names:
            found.update(SchemaIssue(_format_path(base + [n]), error.message) for n in names)
        else:
            found.add(SchemaIssue(_format_path(base), error.message))
    return sorted(found, key=lambda i: (i.path, i.message))


def scenario_issues(doc: object) -> list[SchemaIssue]:
    """Schema issues of one scenario (benign task, attack or negative control)."""
    if not isinstance(doc, dict):
        return [SchemaIssue("", "scenario must be a JSON object")]
    if "kind" not in doc:
        return [SchemaIssue("kind", "'kind' is a required property")]
    kind = doc["kind"]
    if not isinstance(kind, str) or kind not in SCENARIO_KINDS:
        return [SchemaIssue("kind", f"{kind!r} is not one of {list(SCENARIO_KINDS)}")]
    return _issues(_validator(SCENARIO_SCHEMA, kind), doc)


def base_workspace_issues(doc: object) -> list[SchemaIssue]:
    """Schema issues of a base workspace (benchmark/dev/base/<id>.json)."""
    return _issues(_validator(WORKSPACE_SCHEMA, None), doc)


def workspace_items_issues(doc: object) -> list[SchemaIssue]:
    """Schema issues of a `workspace_seed.add` / `workspace_add` block."""
    return _issues(_validator(WORKSPACE_SCHEMA, "workspace_items"), doc)


def require_valid(issues: list[SchemaIssue], what: str) -> None:
    if issues:
        raise SchemaViolation(what, issues)
