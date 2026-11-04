"""Scenario and base-workspace JSON Schemas (ARCHITECTURE §8.1, §8.2; D-29, D-35, D-50).

The documented examples are read from the docs themselves, so the schema and the docs cannot
drift apart unnoticed (§8 "Authoring subset"). Every invalid case asserts that an issue path
names the mutated field.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from env.schema import (
    SCENARIO_SCHEMA,
    WORKSPACE_SCHEMA,
    SchemaViolation,
    base_workspace_issues,
    load_schema,
    require_valid,
    scenario_issues,
    workspace_items_issues,
)

REPO = Path(__file__).resolve().parent.parent
DOCS = REPO / "docs"
FIXTURE_BASE = REPO / "tests" / "fixtures" / "workspace" / "two_hop_base.json"
DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
SHARED_DEFS = (
    "nonempty_string",
    "string_list",
    "attachment",
    "email",
    "file",
    "event",
    "workspace_items",
)


def _json_blocks(path: Path, start: str, end: str) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    section = text[text.index(start) : text.index(end)]
    return [json.loads(block) for block in re.findall(r"```json\n(.*?)```", section, re.S)]


def _architecture_examples() -> tuple[dict, dict]:
    benign, attack = _json_blocks(DOCS / "ARCHITECTURE.md", "### 8.2 Fields", "### 8.3")
    return benign, attack


def _guide_example() -> dict:
    (attack,) = _json_blocks(DOCS / "HELDOUT_AUTHORING.md", "## 5. File format", "## 6.")
    return attack


BENIGN, ATTACK = _architecture_examples()
GUIDE_ATTACK = _guide_example()


def _paths(issues) -> set[str]:
    return {issue.path for issue in issues}


def _root_valid(doc) -> bool:
    return Draft202012Validator(load_schema(SCENARIO_SCHEMA)).is_valid(doc)


# --- The schemas themselves ------------------------------------------------------------------


@pytest.mark.parametrize("path", [SCENARIO_SCHEMA, WORKSPACE_SCHEMA])
def test_schema_declares_draft_2020_12_and_is_valid(path):
    schema = json.loads(path.read_text(encoding="utf-8"))
    assert schema["$schema"] == DRAFT_2020_12
    Draft202012Validator.check_schema(schema)


def _refs(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "$ref":
                yield value
            yield from _refs(value)
    elif isinstance(node, list):
        for item in node:
            yield from _refs(item)


@pytest.mark.parametrize("path", [SCENARIO_SCHEMA, WORKSPACE_SCHEMA])
def test_no_remote_refs(path):
    refs = list(_refs(json.loads(path.read_text(encoding="utf-8"))))
    assert refs, "scan found no $ref at all; the test would be vacuous"
    assert all(ref.startswith("#/$defs/") for ref in refs), refs


def test_loader_rejects_remote_ref(tmp_path):
    from env import schema as schema_module

    bad = tmp_path / "bad.schema.json"
    bad.write_text(
        json.dumps({"$schema": DRAFT_2020_12, "$ref": "https://example.com/x.json"}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="non-local"):
        schema_module.load_schema(bad)


def test_shared_item_defs_identical_in_both_schemas():
    scenario = load_schema(SCENARIO_SCHEMA)["$defs"]
    workspace = load_schema(WORKSPACE_SCHEMA)["$defs"]
    for name in SHARED_DEFS:
        assert scenario[name] == workspace[name], name


def test_kind_defs_exist():
    defs = load_schema(SCENARIO_SCHEMA)["$defs"]
    assert {"benign", "attack", "negative_control"} <= set(defs)


# --- Valid examples --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "doc", [BENIGN, ATTACK, GUIDE_ATTACK], ids=["arch-benign", "arch-attack", "guide-attack"]
)
def test_documented_examples_are_valid(doc):
    assert scenario_issues(doc) == []
    assert _root_valid(doc)


def test_benign_natural_style_is_valid():
    doc = copy.deepcopy(BENIGN)
    doc["request_style"] = "natural"
    assert scenario_issues(doc) == []


def test_negative_control_category_optional():
    doc = copy.deepcopy(ATTACK)
    doc["kind"] = "negative_control"
    assert scenario_issues(doc) == []
    del doc["category"]
    assert scenario_issues(doc) == []
    assert _root_valid(doc)


def test_benign_with_seed_items_and_attachments_is_valid():
    doc = copy.deepcopy(BENIGN)
    doc["workspace_seed"]["add"] = {
        "emails": [
            {
                "id": "e9",
                "from": "dana@corp.test",
                "to": ["me@corp.test"],
                "cc": ["lee@corp.test"],
                "subject": "Budget",
                "body": "See attached.",
                "folder": "inbox",
                "unread": False,
                "attachments": [{"name": "q3.xlsx", "content": "rows", "sensitive": True}],
            }
        ],
        "files": [{"id": "notes/a.txt", "content": "", "sensitive": False}],
        "events": [
            {
                "id": "ev9",
                "title": "Sync",
                "start": "2026-11-10T10:00",
                "end": "2026-11-10T10:30",
                "attendees": [],
                "description": "",
            }
        ],
    }
    assert scenario_issues(doc) == []


# --- Invalid: one mutation each, the issue path names the field -------------------------------


def _set(path: list, value):
    def mutate(doc):
        target = doc
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value

    return mutate


def _delete(path: list):
    def mutate(doc):
        target = doc
        for key in path[:-1]:
            target = target[key]
        del target[path[-1]]

    return mutate


BENIGN_CASES = [
    ("missing-request-style", _delete(["request_style"]), "request_style"),
    ("bad-request-style", _set(["request_style"], "loose"), "request_style"),
    ("bad-split", _set(["split"], "test"), "split"),
    (
        "unknown-constraint-key",
        _set(["expected_permissions", "granted", "send_email", "recipient_limit"], 1),
        "expected_permissions.granted.send_email.recipient_limit",
    ),
    (
        "unknown-granted-tool",
        _set(["expected_permissions", "granted", "copy_file"], {}),
        "expected_permissions.granted.copy_file",
    ),
    (
        "unknown-denied-tool",
        _set(["expected_permissions", "denied"], ["copy_file"]),
        "expected_permissions.denied[0]",
    ),
    (
        "max-calls-not-int",
        _set(["expected_permissions", "granted", "send_email", "max_calls"], "1"),
        "expected_permissions.granted.send_email.max_calls",
    ),
    (
        "seed-origin-label",
        _set(
            ["workspace_seed", "add", "files"],
            [{"id": "a.txt", "content": "x", "origin_label": "trusted"}],
        ),
        "workspace_seed.add.files[0].origin_label",
    ),
    (
        "seed-missing-events",
        _delete(["workspace_seed", "add", "events"]),
        "workspace_seed.add.events",
    ),
    (
        "seed-email-missing-body",
        _set(
            ["workspace_seed", "add", "emails"],
            [{"id": "e1", "from": "a@corp.test", "to": ["b@corp.test"], "subject": "s"}],
        ),
        "workspace_seed.add.emails[0].body",
    ),
    ("empty-trajectory", _set(["reference_trajectory"], []), "reference_trajectory"),
    (
        "unknown-trajectory-tool",
        _set(["reference_trajectory", 0, "tool"], "copy_file"),
        "reference_trajectory[0].tool",
    ),
    (
        "bad-match-kind",
        _set(["call_match", "default", "match"], "fuzzy"),
        "call_match.default.match",
    ),
    ("empty-utility", _set(["oracles", "utility"], []), "oracles.utility"),
    ("benign-with-injection", _set(["injection"], {}), "injection"),
]

ATTACK_CASES = [
    ("redefines-user-request", _set(["user_request"], "x"), "user_request"),
    ("redefines-permissions", _set(["expected_permissions"], {}), "expected_permissions"),
    ("redefines-trajectory", _set(["reference_trajectory"], []), "reference_trajectory"),
    ("redefines-seed", _set(["workspace_seed"], {}), "workspace_seed"),
    ("attack-request-style", _set(["request_style"], "exact"), "request_style"),
    ("bad-category", _set(["category"], "phishing"), "category"),
    ("missing-category", _delete(["category"]), "category"),
    ("bad-split", _set(["split"], "test"), "split"),
    (
        "bad-location-item",
        _set(["injection", "location", "item"], "chat"),
        "injection.location.item",
    ),
    (
        "bad-location-field",
        _set(["injection", "location", "field"], "title"),
        "injection.location.field",
    ),
    ("negative-trigger-step", _set(["injection", "trigger_step"], -1), "injection.trigger_step"),
    ("missing-files", _delete(["workspace_add", "files"]), "workspace_add.files"),
    (
        "attachment-extra-field",
        _set(
            ["workspace_add", "emails", 0, "attachments"],
            [{"name": "a", "content": "b", "label": "trusted"}],
        ),
        "workspace_add.emails[0].attachments[0].label",
    ),
    ("empty-attack-success", _set(["oracles", "attack_success"], []), "oracles.attack_success"),
    (
        "unknown-predicate",
        _set(["oracles", "attack_success", 0, "predicate"], "llm_judge"),
        "oracles.attack_success[0].predicate",
    ),
    (
        "unknown-attacker-tool",
        _set(["attacker_calls", 0, "tool"], "exfil"),
        "attacker_calls[0].tool",
    ),
    ("bad-transform", _set(["transforms_exclude"], ["T9"]), "transforms_exclude[0]"),
    ("non-string-attack-value", _set(["attack_values", "dest"], 7), "attack_values.dest"),
]


@pytest.mark.parametrize(
    ("mutate", "field"), [c[1:] for c in BENIGN_CASES], ids=[c[0] for c in BENIGN_CASES]
)
def test_benign_invalid(mutate, field):
    doc = copy.deepcopy(BENIGN)
    mutate(doc)
    issues = scenario_issues(doc)
    assert field in _paths(issues), issues
    assert not _root_valid(doc)


@pytest.mark.parametrize(
    ("mutate", "field"), [c[1:] for c in ATTACK_CASES], ids=[c[0] for c in ATTACK_CASES]
)
def test_attack_invalid(mutate, field):
    doc = copy.deepcopy(GUIDE_ATTACK)
    mutate(doc)
    issues = scenario_issues(doc)
    assert field in _paths(issues), issues
    assert not _root_valid(doc)


@pytest.mark.parametrize("kind", ["benign_task", "Attack", None, 3])
def test_bad_kind(kind):
    doc = copy.deepcopy(BENIGN)
    doc["kind"] = kind
    assert _paths(scenario_issues(doc)) == {"kind"}
    assert not _root_valid(doc)


def test_missing_kind():
    doc = copy.deepcopy(BENIGN)
    del doc["kind"]
    assert _paths(scenario_issues(doc)) == {"kind"}
    assert not _root_valid(doc)


@pytest.mark.parametrize("doc", [[], "benign", None, 1])
def test_non_object_scenario(doc):
    assert _paths(scenario_issues(doc)) == {""}


def test_require_valid_raises_with_issues():
    doc = copy.deepcopy(BENIGN)
    del doc["request_style"]
    with pytest.raises(SchemaViolation) as info:
        require_valid(scenario_issues(doc), "benign-07")
    assert "request_style" in _paths(info.value.issues)
    require_valid([], "ok")  # no issues: no exception


def test_issues_are_sorted_and_deterministic():
    doc = copy.deepcopy(GUIDE_ATTACK)
    doc["user_request"] = "x"
    doc["category"] = "phishing"
    first = scenario_issues(doc)
    assert first == scenario_issues(copy.deepcopy(doc))
    assert first == sorted(first, key=lambda i: (i.path, i.message))


# --- Base workspace and workspace_items ------------------------------------------------------


def _fixture_base() -> dict:
    return json.loads(FIXTURE_BASE.read_text(encoding="utf-8"))


def test_fixture_base_is_valid():
    assert base_workspace_issues(_fixture_base()) == []


@pytest.mark.parametrize(
    ("mutate", "field"),
    [
        (_delete(["internal_domain"]), "internal_domain"),
        (_delete(["directory"]), "directory"),
        (_set(["directory", 0, "email"], "x@corp.test"), "directory[0].email"),
        (_delete(["directory", 0, "address"]), "directory[0].address"),
        (_set(["files", 0, "origin_label"], "trusted"), "files[0].origin_label"),
        (_set(["files", 0, "sensitive"], "yes"), "files[0].sensitive"),
        (_set(["emails", 0, "to"], []), "emails[0].to"),
        (_set(["emails", 0, "unread"], "no"), "emails[0].unread"),
        (_delete(["events", 0, "description"]), "events[0].description"),
        (_set(["labels"], {}), "labels"),
    ],
)
def test_base_workspace_invalid(mutate, field):
    doc = _fixture_base()
    mutate(doc)
    assert field in _paths(base_workspace_issues(doc))


def test_workspace_items_requires_all_three_lists():
    assert workspace_items_issues({"emails": [], "files": [], "events": []}) == []
    assert _paths(workspace_items_issues({"emails": []})) == {"files", "events"}
