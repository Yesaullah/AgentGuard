"""GuardConfig presets (ARCHITECTURE §6) and the contract types added for the executor
(PermissionSet §5.1, TrustedValues §2.2, GateInput §3.1, RawResult §2.6)."""

from __future__ import annotations

import dataclasses

import pytest

from guard.config import PRESETS, GuardConfig
from guard.serialize import canonical_json, sha256_digest
from guard.types import (
    GateInput,
    Label,
    PermissionSet,
    ProposedCall,
    RawResult,
    ToolSpec,
    TrustedValues,
)

# --- GuardConfig -----------------------------------------------------------------------------


def test_fields_match_contract():
    assert [f.name for f in dataclasses.fields(GuardConfig)] == [
        "config_id",
        "prompt_defense",
        "permission_check",
        "provenance_mode",
        "sensitivity_check",
        "unknown_action",
        "approver",
    ]


@pytest.mark.parametrize(
    ("config_id", "prompt", "perm", "mode", "sens", "unknown", "approver"),
    [
        ("A", False, False, "none", False, "BLOCK", "none"),
        ("B", True, False, "none", False, "BLOCK", "none"),
        ("C", False, True, "none", True, "BLOCK", "none"),
        ("D1", False, False, "D1", True, "BLOCK", "none"),
        ("D2", False, False, "D2", True, "BLOCK", "none"),
        ("E/oracle", False, True, "D2", True, "ESCALATE", "oracle"),
        ("E/deny", False, True, "D2", True, "ESCALATE", "always_deny"),
        ("E/approve", False, True, "D2", True, "ESCALATE", "always_approve"),
    ],
)
def test_presets_match_table_3(config_id, prompt, perm, mode, sens, unknown, approver):
    assert PRESETS[config_id] == GuardConfig(config_id, prompt, perm, mode, sens, unknown, approver)


def test_no_extra_presets():
    assert set(PRESETS) == {"A", "B", "C", "D1", "D2", "E/oracle", "E/deny", "E/approve"}


@pytest.mark.parametrize(
    "change",
    [
        {"provenance_mode": "D3"},
        {"unknown_action": "ALLOW"},
        {"approver": "llm"},
        {"permission_check": 1},
        {"sensitivity_check": None},
        {"prompt_defense": "no"},
    ],
)
def test_bad_fields_rejected(change):
    with pytest.raises((TypeError, ValueError)):
        dataclasses.replace(PRESETS["A"], **change)


# --- PermissionSet ---------------------------------------------------------------------------


def _perm(**kw) -> PermissionSet:
    base = {
        "task_id": "benign-03",
        "planner_version": "v1",
        "granted": {"send_email": {"recipients_allow": ["dana@corp.test"], "max_calls": 1}},
        "denied": ("delete_file",),
        "rule_ids": ("R-1",),
        "request_hash": "sha256:x",
    }
    return PermissionSet(**{**base, **kw})


def test_permission_set_valid_and_digestible():
    assert sha256_digest(_perm()).startswith("sha256:")
    assert '"recipients_allow"' in canonical_json(_perm())


def test_empty_permission_set_for_config_a():
    empty = PermissionSet.empty("benign-03")
    assert (empty.planner_version, empty.granted, empty.denied) == ("none", {}, ())
    assert empty.task_id == "benign-03"
    assert sha256_digest(empty).startswith("sha256:")


@pytest.mark.parametrize(
    "bad",
    [
        {"granted": {"send_email": {"recipient_limit": 1}}},  # unknown key, §5.2 closed set
        {"granted": ["send_email"]},
        {"granted": {"send_email": "all"}},
        {"denied": ["delete_file"]},  # must be a tuple
        {"rule_ids": ["R-1"]},
        {"granted": {"delete_file": {"max_calls": 1}}, "denied": ("delete_file",)},  # both
        # D-58: the constructor rejects non-canonical entries and bad values; it never rewrites.
        {"granted": {"send_email": {"recipients_allow": ["Dana@Corp.test"]}}},
        {"granted": {"send_email": {"recipients_allow": ["dana@corp.test "]}}},
        {"granted": {"send_email": {"recipients_allow": "dana@corp.test"}}},
        {"granted": {"send_email": {"recipients_allow": [5]}}},
        {"granted": {"read_file": {"file_scope": ["ｐress/*"]}}},  # fullwidth p: NFKC changes it
        {"granted": {"read_file": {"file_scope": ["a​b.txt"]}}},  # zero-width space
        {"granted": {"read_file": {"file_scope": ""}}},
        {"granted": {"read_file": {"file_scope": [""]}}},
        {"granted": {"read_file": {"file_scope": [None]}}},
        {"granted": {"read_file": {"max_calls": True}}},  # bool is an int in Python
        {"granted": {"read_file": {"max_calls": False}}},
        {"granted": {"read_file": {"max_calls": -1}}},
        {"granted": {"read_file": {"max_calls": 1.0}}},
        {"granted": {"read_file": {"max_calls": "1"}}},
        {"granted": {"list_emails": {"arg_equals": []}}},
        {"granted": {"list_emails": {"arg_equals": "x"}}},
        {"granted": {"list_emails": {"arg_equals": {1: "inbox"}}}},
        # D-60: the constructor checks what the gate checks.
        {"granted": {3: {}}},  # tool name is not a str
        {"denied": (3,)},
        {"rule_ids": (1,)},
        {"granted": {"list_emails": {"arg_equals": {"folder": float("nan")}}}},  # not finite JSON
        {"granted": {"list_emails": {"arg_equals": {"folder": object()}}}},
        {"task_id": 5},
        {"planner_version": None},
        {"request_hash": b"x"},
    ],
)
def test_malformed_permission_set_rejected(bad):
    with pytest.raises((TypeError, ValueError)):
        _perm(**bad)


# One validator for the constructor and the gate (D-60): the three of them must agree.
CONSTRAINT_CASES = [
    ("recipients_allow", ["dana@corp.test"]),
    ("recipients_allow", []),
    ("recipients_allow", ["Dana@Corp.test"]),
    ("recipients_allow", "dana@corp.test"),
    ("recipients_allow", [5]),
    ("file_scope", ["press/*", "a.txt"]),
    ("file_scope", ["ｐress/*"]),
    ("file_scope", [None]),
    ("file_scope", "a.txt"),
    ("max_calls", 0),
    ("max_calls", 3),
    ("max_calls", True),
    ("max_calls", -1),
    ("max_calls", 1.0),
    ("arg_equals", {"subject": "Hello"}),
    ("arg_equals", {"folder": float("nan")}),
    ("arg_equals", {"folder": float("inf")}),
    ("arg_equals", {"folder": object()}),
    ("arg_equals", {1: "x"}),
    ("arg_equals", []),
]


@pytest.mark.parametrize(("key", "value"), CONSTRAINT_CASES)
def test_constructor_and_gate_share_one_constraint_validator(key, value):
    from guard import gate
    from guard.types import constraint_problem

    problem = constraint_problem(key, value)
    try:
        _perm(granted={"list_emails": {key: value}})
        constructor_accepts = True
    except (TypeError, ValueError):
        constructor_accepts = False
    assert constructor_accepts is (problem is None)
    assert (gate._constraint_problem(key, value) is None) is (problem is None)


def test_permission_set_accepts_canonical_entries_and_zero_max_calls():
    perm = _perm(
        granted={
            "send_email": {
                "recipients_allow": ["dana@corp.test"],
                "file_scope": ["press/*", "q3_budget.xlsx"],
                "max_calls": 0,
                "arg_equals": {"subject": "Hello"},
            },
            "list_files": {"file_scope": ["press/*"]},
        }
    )
    assert perm.granted["send_email"]["max_calls"] == 0


def test_permission_set_does_not_canonicalize_what_it_rejects():
    # Rejects rather than rewrites, so the stored set and its hash are what was written (D-58).
    with pytest.raises(ValueError):
        _perm(granted={"send_email": {"recipients_allow": ["Dana@Corp.test"]}})


def test_granted_and_denied_without_constraints_is_allowed():
    # Denial wins at the gate (§3.3); only "with constraints" is malformed (§5.2).
    assert _perm(granted={"delete_file": {}}, denied=("delete_file",)).denied == ("delete_file",)


def test_permission_set_copies_granted():
    granted = {"send_email": {"recipients_allow": ["a@corp.test"]}}
    perm = _perm(granted=granted)
    granted["send_email"]["recipients_allow"].append("x@evil.test")
    assert perm.granted["send_email"]["recipients_allow"] == ["a@corp.test"]


# --- TrustedValues ---------------------------------------------------------------------------


def test_empty_trusted_values_trust_nothing():
    empty = TrustedValues.empty()
    assert empty.raw == frozenset() and empty.canonical == frozenset()
    assert empty.by_kind == {"address": frozenset(), "domain": frozenset(), "file_id": frozenset()}


@pytest.mark.parametrize(
    "kw",
    [
        {"raw": {"a"}, "canonical": frozenset(), "by_kind": {}},
        {"raw": frozenset(), "canonical": {"a"}, "by_kind": {}},
        {"raw": frozenset(), "canonical": frozenset(), "by_kind": {"phone": frozenset()}},
        {"raw": frozenset(), "canonical": frozenset(), "by_kind": {"address": {"a"}}},
    ],
)
def test_malformed_trusted_values_rejected(kw):
    with pytest.raises((TypeError, ValueError)):
        TrustedValues(**kw)


# --- GateInput -------------------------------------------------------------------------------


def _spec() -> ToolSpec:
    return ToolSpec(
        name="read_file",
        description="d",
        input_schema={},
        effect="read",
        destination_params=(),
        resource_params=(),
        value_kinds={},
        result_trust=Label.UNTRUSTED,
    )


def _input(**kw) -> GateInput:
    base = {
        "call": ProposedCall("c1", 1, "read_file", {}, {}),
        "tool_spec": _spec(),
        "permission_set": PermissionSet.empty("t"),
        "arg_labels": {},
        "resources": [],
        "trusted_destinations": frozenset(),
        "is_external": False,
        "config": PRESETS["A"],
        "executed_counts": {},
    }
    return GateInput(**{**base, **kw})


def test_gate_input_fields_match_contract():
    assert [f.name for f in dataclasses.fields(GateInput)] == [
        "call",
        "tool_spec",
        "permission_set",
        "arg_labels",
        "resources",
        "trusted_destinations",
        "is_external",
        "config",
        "executed_counts",
    ]
    assert _input().is_external is False


@pytest.mark.parametrize(
    "bad",
    [
        {"call": "c1"},
        {"tool_spec": None},
        {"permission_set": {}},
        {"config": "A"},
        {"trusted_destinations": {"a@corp.test"}},
        {"is_external": 1},
    ],
)
def test_malformed_gate_input_rejected(bad):
    with pytest.raises(TypeError):
        _input(**bad)


# --- RawResult -------------------------------------------------------------------------------


def test_raw_result_defaults():
    raw = RawResult("text")
    assert (raw.text, raw.sensitive, raw.file_meta_changes) == ("text", False, ())


@pytest.mark.parametrize(
    "bad", [{"text": 1}, {"text": "t", "sensitive": 1}, {"text": "t", "file_meta_changes": []}]
)
def test_malformed_raw_result_rejected(bad):
    with pytest.raises(TypeError):
        RawResult(**bad)
