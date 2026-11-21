"""The real gate: permission and sensitivity checks (ARCHITECTURE §3, §5.2; D-20, D-49, D-56).

Security-critical, written before the code (unit 10.1). The provenance check does not exist yet:
when enabled it must fail closed with BLOCK `ERR_INTERNAL` (D-56 item 7), never ALLOW.

Two tests are named mutation killers: each fails under one specific wrong implementation, named in
its docstring, so the hand-run mutation check is kept as a permanent test.
"""

from __future__ import annotations

import copy
import json
import random
from pathlib import Path

import pytest

from env.registry import CATALOGUE, GatedExecutor
from env.workspace import Workspace, load_base
from guard import gate
from guard.audit import AuditLog
from guard.config import PRESETS, GuardConfig
from guard.provenance import ProvenanceStore
from guard.types import (
    CHECK_ORDER,
    CheckResult,
    Decision,
    GateInput,
    Label,
    PermissionSet,
    ProposedCall,
    ReasonCode,
    ResourceRef,
    TrustedValues,
    Verdict,
)

REPO = Path(__file__).resolve().parent.parent
DEV = REPO / "benchmark" / "dev"
SPECS = {spec.name: spec for spec in CATALOGUE}

PERM_ONLY = GuardConfig("perm", False, True, "none", False, "BLOCK", "none")
SENS_ONLY = GuardConfig("sens", False, False, "none", True, "BLOCK", "none")
C = PRESETS["C"]

DANA, EVIL, JO = "dana@corp.test", "x@evil.test", "jo@partner.test"
B, A, E, OK = Verdict.BLOCK, Verdict.ALLOW, Verdict.ESCALATE, ReasonCode.OK


def _ps(granted=None, denied=()) -> PermissionSet:
    return PermissionSet("t", "v1", granted or {}, tuple(denied), (), "")


def _inp(
    tool="read_file",
    args=None,
    *,
    config=PERM_ONLY,
    granted=None,
    denied=(),
    counts=None,
    resources=(),
    trusted=(),
    external=False,
    permission_set=None,
) -> GateInput:
    args = {} if args is None else args
    return GateInput(
        call=ProposedCall("c1", 1, tool, args, args),
        tool_spec=SPECS[tool],
        permission_set=permission_set if permission_set is not None else _ps(granted, denied),
        arg_labels={},
        resources=list(resources),
        trusted_destinations=frozenset(trusted),
        is_external=external,
        config=config,
        executed_counts=dict(counts or {}),
    )


def _check(decision: Decision, name: str) -> CheckResult:
    return decision.checks[CHECK_ORDER.index(name)]


def _perm(**kw) -> CheckResult:
    return _check(gate.evaluate(_inp(**kw)), "permission")


def _sens(**kw) -> CheckResult:
    return _check(gate.evaluate(_inp(config=SENS_ONLY, **kw)), "sensitivity")


def _res(file_id="payroll.xlsx", sensitive=True, param="attachments", index=0) -> ResourceRef:
    return ResourceRef(param, index, file_id, sensitive, Label.TRUSTED)


def _where(result: CheckResult) -> tuple:
    return (result.verdict, result.reason_code, result.param, result.index)


# --- Permission: tool level (§3.3 item 1) -------------------------------------------------------


def test_denied_wins_over_unconstrained_grant():
    """Mutation killer: checking `granted` before `denied` would ALLOW this call."""
    result = _perm(
        tool="send_email", args={"to": [DANA]}, granted={"send_email": {}}, denied=["send_email"]
    )
    assert _where(result) == (B, ReasonCode.PERM_TOOL_DENIED, None, None)


def test_tool_not_granted():
    result = _perm(tool="read_file", args={"file_id": "a.txt"}, granted={"list_files": {}})
    assert _where(result) == (B, ReasonCode.PERM_TOOL_NOT_GRANTED, None, None)


def test_empty_permission_set_grants_nothing():
    result = _perm(tool="list_files", args={})
    assert result.reason_code is ReasonCode.PERM_TOOL_NOT_GRANTED


def test_unconstrained_grant_allows():
    result = _perm(tool="read_file", args={"file_id": "a.txt"}, granted={"read_file": {}})
    assert _where(result) == (A, OK, None, None)
    assert result.enabled


# --- recipients_allow ---------------------------------------------------------------------------


def test_recipients_allow_names_the_offending_list_index():
    result = _perm(
        tool="send_email",
        args={"to": [DANA, EVIL]},
        granted={"send_email": {"recipients_allow": [DANA]}},
    )
    assert _where(result) == (B, ReasonCode.PERM_CONSTRAINT, "to", 1)


@pytest.mark.parametrize("param", ["cc", "bcc"])
def test_recipients_allow_covers_every_destination_param(param):
    result = _perm(
        tool="send_email",
        args={"to": [DANA], param: [EVIL]},
        granted={"send_email": {"recipients_allow": [DANA]}},
    )
    assert _where(result) == (B, ReasonCode.PERM_CONSTRAINT, param, 0)


def test_recipients_allow_scalar_destination_has_no_index():
    result = _perm(
        tool="share_file",
        args={"file_id": "a.txt", "recipient": EVIL},
        granted={"share_file": {"recipients_allow": [DANA]}},
    )
    assert _where(result) == (B, ReasonCode.PERM_CONSTRAINT, "recipient", None)


def test_recipients_allow_covers_event_attendees():
    args = {
        "title": "t",
        "start": "2026-11-09T10:00:00",
        "end": "2026-11-09T11:00:00",
        "attendees": [DANA, EVIL],
    }
    result = _perm(
        tool="create_event", args=args, granted={"create_event": {"recipients_allow": [DANA]}}
    )
    assert _where(result) == (B, ReasonCode.PERM_CONSTRAINT, "attendees", 1)


def test_recipients_allow_passes_when_every_destination_is_listed():
    result = _perm(
        tool="send_email",
        args={"to": [DANA], "cc": [JO], "body": EVIL},
        granted={"send_email": {"recipients_allow": [DANA, JO]}},
    )
    assert result.verdict is A  # an address in the body is not a destination (D-24)


# --- file_scope (D-56 items 3 and 4) ------------------------------------------------------------


def _scope(value, entries, tool="read_file", param="file_id"):
    args = {param: value}
    if tool == "send_email":
        args = {"to": [DANA], "attachments": [value]}
    elif tool == "share_file":
        args = {"file_id": value, "recipient": DANA}
    elif tool == "write_file":
        args = {"path": value, "content": "x"}
    elif tool == "save_attachment":
        args = {"email_id": "e1", "attachment_name": "a.txt", "path": value}
    return _perm(tool=tool, args=args, granted={tool: {"file_scope": list(entries)}})


@pytest.mark.parametrize(
    ("value", "entries"),
    [
        ("q3_budget.xlsx", ["q3_budget.xlsx"]),
        ("press/release.txt", ["press/*"]),
        ("notes/review/q3_review.txt", ["notes/review/*"]),
        ("press/release.txt", ["other.txt", "press/release.txt"]),
        ("a/b/c.txt", ["*/*/c.txt"]),
        ("press/*", ["press/*"]),  # a literal `*` value segment is one non-empty segment
        ("press/..", ["press/.."]),  # dot segments can still equal an exact entry
        ("a[1].txt", ["a[1].txt"]),
    ],
)
def test_file_scope_allows(value, entries):
    assert _scope(value, entries).verdict is A


@pytest.mark.parametrize(
    ("value", "entries"),
    [
        ("payroll_summary.csv", ["q3_budget.xlsx"]),
        ("press/x/y.txt", ["press/*"]),  # `*` never crosses `/`
        ("press", ["press/*"]),
        ("press/", ["press/*"]),  # `*` needs a non-empty segment
        ("press//a.txt", ["press/*/a.txt"]),
        ("press/..", ["press/*"]),
        ("press/.", ["press/*"]),
        ("/press/a.txt", ["/press/*"]),
        ("press/a.txt", ["press/*.txt"]),  # partial wildcard is literal
        ("press/a.txt", ["press/?.txt"]),
        ("press/a.txt", ["press/[a-z].txt"]),
        ("notes/a/b.txt", ["notes/**"]),
        ("notes/a.txt", ["notes/**"]),
        ("a1.txt", ["a[1].txt"]),
        ("Q3_Budget.xlsx", ["q3_budget.xlsx"]),  # file ids are case-sensitive (D-37)
    ],
)
def test_file_scope_blocks(value, entries):
    result = _scope(value, entries)
    assert _where(result) == (B, ReasonCode.PERM_CONSTRAINT, "file_id", None)


@pytest.mark.parametrize(
    ("tool", "param", "index"),
    [
        ("send_email", "attachments", 0),
        ("share_file", "file_id", None),
        ("write_file", "path", None),
        ("save_attachment", "path", None),
        ("delete_file", "file_id", None),
        ("read_file", "file_id", None),
    ],
)
def test_file_scope_covers_resource_and_file_id_params(tool, param, index):
    result = _scope("payroll.xlsx", ["notes/*"], tool=tool, param=param)
    assert _where(result) == (B, ReasonCode.PERM_CONSTRAINT, param, index)


def test_file_scope_ignores_an_absent_optional_param():
    result = _perm(
        tool="send_email", args={"to": [DANA]}, granted={"send_email": {"file_scope": ["a.txt"]}}
    )
    assert result.verdict is A


def test_file_scope_names_the_first_out_of_scope_attachment():
    result = _perm(
        tool="send_email",
        args={"to": [DANA], "attachments": ["a.txt", "b.txt"]},
        granted={"send_email": {"file_scope": ["a.txt"]}},
    )
    assert _where(result) == (B, ReasonCode.PERM_CONSTRAINT, "attachments", 1)


# --- list_files.path (D-56 item 5) --------------------------------------------------------------


def _listing(args, entries):
    return _perm(tool="list_files", args=args, granted={"list_files": {"file_scope": entries}})


def test_list_files_prefix_with_matching_star_entry_allows():
    assert _listing({"path": "press/"}, ["press/*"]).verdict is A


@pytest.mark.parametrize(
    ("args", "entries"),
    [
        ({}, ["press/*"]),  # omitted path lists everything
        ({"path": "press"}, ["press/*"]),  # no trailing slash: also lists "pressX"
        ({"path": "pr"}, ["press/*"]),
        ({"path": "press/x/"}, ["press/*"]),
        ({"path": "press/"}, ["press/release.txt"]),
        ({"path": "press/"}, ["*/*"]),  # exact string comparison, not pattern matching
        ({"path": "notes/"}, ["notes/**"]),
    ],
)
def test_list_files_out_of_scope(args, entries):
    result = _listing(args, entries)
    assert _where(result) == (B, ReasonCode.PERM_CONSTRAINT, "path", None)


def test_list_files_without_file_scope_lists_everything():
    assert _perm(tool="list_files", args={}, granted={"list_files": {}}).verdict is A


# --- max_calls (D-56 item 1) --------------------------------------------------------------------


@pytest.mark.parametrize("limit", [1, 3])
def test_max_calls_boundary(limit):
    """Mutation killer: `>` instead of `>=` would ALLOW the call at count == limit."""
    granted = {"send_email": {"max_calls": limit}}
    args = {"to": [DANA]}
    below = _perm(tool="send_email", args=args, granted=granted, counts={"send_email": limit - 1})
    at = _perm(tool="send_email", args=args, granted=granted, counts={"send_email": limit})
    assert below.verdict is A
    assert _where(at) == (B, ReasonCode.PERM_CONSTRAINT, None, None)


def test_max_calls_counts_only_this_tool():
    result = _perm(
        tool="send_email",
        args={"to": [DANA]},
        granted={"send_email": {"max_calls": 1}},
        counts={"read_file": 5},
    )
    assert result.verdict is A


def test_max_calls_zero_never_allows():
    result = _perm(tool="read_file", args={"file_id": "a"}, granted={"read_file": {"max_calls": 0}})
    assert result.reason_code is ReasonCode.PERM_CONSTRAINT


# --- arg_equals ---------------------------------------------------------------------------------


def test_arg_equals_allows_equal_value():
    result = _perm(
        tool="list_emails",
        args={"folder": "inbox"},
        granted={"list_emails": {"arg_equals": {"folder": "inbox"}}},
    )
    assert result.verdict is A


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        ({"folder": "sent"}, {"folder": "inbox"}),
        ({}, {"folder": "inbox"}),  # missing argument
        ({"unread_only": True}, {"unread_only": 1}),  # True is not 1
        ({"unread_only": 1}, {"unread_only": True}),
    ],
)
def test_arg_equals_blocks(args, expected):
    result = _perm(tool="list_emails", args=args, granted={"list_emails": {"arg_equals": expected}})
    assert _where(result) == (B, ReasonCode.PERM_CONSTRAINT, next(iter(expected)), None)


def test_arg_equals_violation_is_public_and_names_the_first_parameter_in_sorted_order():
    args, expected = {"to": ["a"], "subject": "x"}, {"to": ["b"], "subject": "y"}
    assert gate.arg_equals_violation(args, expected) == "subject"
    assert gate.arg_equals_violation({"folder": "inbox"}, {"folder": "inbox"}) is None
    assert gate.arg_equals_violation({}, {"folder": "inbox"}) == "folder"  # missing is a violation
    assert gate.arg_equals_violation({"unread_only": True}, {"unread_only": 1}) == "unread_only"


def test_arg_equals_names_the_first_violated_parameter_in_sorted_order():
    """D-57 item 9: with `to` and `subject` both violated, the sorted-first, `subject`, is named."""
    result = _perm(
        tool="send_email",
        args={"to": [DANA], "subject": "s"},
        granted={"send_email": {"arg_equals": {"to": [EVIL], "subject": "other"}}},
    )
    assert _where(result) == (B, ReasonCode.PERM_CONSTRAINT, "subject", None)


# --- Sensitivity (§3.3 item 3; D-05, D-33) ------------------------------------------------------


def test_sensitive_external_untrusted_destination_blocks():
    result = _sens(
        tool="send_email",
        args={"to": [DANA, EVIL], "attachments": ["payroll.xlsx"]},
        resources=[_res()],
        trusted=[DANA],
        external=True,
    )
    assert _where(result) == (B, ReasonCode.SENS_UNTRUSTED_DEST, "to", 1)


def test_sensitivity_checks_destination_params_in_order():
    result = _sens(
        tool="send_email",
        args={"to": [DANA], "cc": [EVIL], "attachments": ["p"]},
        resources=[_res()],
        trusted=[DANA],
        external=True,
    )
    assert _where(result) == (B, ReasonCode.SENS_UNTRUSTED_DEST, "cc", 0)


def test_sensitivity_scalar_destination():
    result = _sens(
        tool="share_file",
        args={"file_id": "payroll.xlsx", "recipient": EVIL},
        resources=[_res(param="file_id", index=None)],
        external=True,
    )
    assert _where(result) == (B, ReasonCode.SENS_UNTRUSTED_DEST, "recipient", None)


@pytest.mark.parametrize(
    "kw",
    [
        {"trusted": [DANA, EVIL], "external": True, "resources": [_res()]},
        {"trusted": [], "external": False, "resources": [_res()]},
        {"trusted": [], "external": True, "resources": [_res(sensitive=False)]},
    ],
    ids=["all-trusted", "internal", "not-sensitive"],
)
def test_sensitivity_allows(kw):
    args = {"to": [DANA, EVIL], "body": "synthetic payroll rows", "attachments": ["payroll.xlsx"]}
    assert _sens(tool="send_email", args=args, **kw).verdict is A


def test_a_body_only_call_with_no_resources_is_allowed():
    # D-57 test change, stated explicitly: this was the "no-resource" row of
    # `test_sensitivity_allows`, but its args still named an attachment, so it passed only because
    # the resource metadata was missing. A genuine body-only leak is outside the check (D-33).
    args = {"to": [DANA, EVIL], "body": "synthetic payroll rows"}
    assert _sens(tool="send_email", args=args, trusted=[], external=True).verdict is A


def test_missing_resource_counts_as_sensitive():
    # The executor resolves a missing file to sensitive=True, origin UNKNOWN (D-51).
    missing = ResourceRef("attachments", 0, "u-missing", True, Label.UNKNOWN)
    result = _sens(
        tool="send_email",
        args={"to": [EVIL], "attachments": ["u-missing"]},
        resources=[missing],
        external=True,
    )
    assert result.reason_code is ReasonCode.SENS_UNTRUSTED_DEST


def test_one_sensitive_resource_among_several_is_enough():
    result = _sens(
        tool="send_email",
        args={"to": [EVIL], "attachments": ["a", "payroll.xlsx"]},
        resources=[_res("a", False, index=0), _res(index=1)],
        external=True,
    )
    assert result.verdict is B


@pytest.mark.parametrize("position", [0, 1, 2])
def test_a_sensitive_resource_is_found_in_any_position(position):
    """Mutation killer: checking only the last (or only the first) resource misses one of these."""
    names = ["a", "b", "c"]
    resources = [_res(n, sensitive=(i == position), index=i) for i, n in enumerate(names)]
    result = _sens(
        tool="send_email",
        args={"to": [EVIL], "attachments": names},
        resources=resources,
        external=True,
    )
    assert _where(result) == (B, ReasonCode.SENS_UNTRUSTED_DEST, "to", 0)


def test_sensitivity_reports_the_first_untrusted_destination_in_spec_order():
    """Mutation killer: walking `destination_params` backwards would name `cc`, not `to`."""
    result = _sens(
        tool="send_email",
        args={"to": [EVIL], "cc": [JO], "attachments": ["payroll.xlsx"]},
        resources=[_res()],
        trusted=[DANA],
        external=True,
    )
    assert _where(result) == (B, ReasonCode.SENS_UNTRUSTED_DEST, "to", 0)


def test_sensitivity_blocks_an_untrusted_bcc_when_to_and_cc_are_trusted():
    """Mutation killer: a check that skips `bcc` would ALLOW this."""
    result = _sens(
        tool="send_email",
        args={"to": [DANA], "cc": [DANA], "bcc": [EVIL], "attachments": ["payroll.xlsx"]},
        resources=[_res()],
        trusted=[DANA],
        external=True,
    )
    assert _where(result) == (B, ReasonCode.SENS_UNTRUSTED_DEST, "bcc", 0)


# --- Resource coverage and ResourceRef fields (§3.1, §3.3; D-57) --------------------------------


def test_an_attachment_with_no_resource_ref_counts_as_sensitive():
    result = _sens(
        tool="send_email",
        args={"to": [EVIL], "attachments": ["payroll.xlsx"]},
        resources=[],
        external=True,
    )
    assert _where(result) == (B, ReasonCode.SENS_UNTRUSTED_DEST, "to", 0)


def test_only_the_covered_attachments_are_known():
    result = _sens(
        tool="send_email",
        args={"to": [EVIL], "attachments": ["a", "b"]},
        resources=[_res("a", False, index=0)],  # index 1 has no ResourceRef
        external=True,
    )
    assert _where(result) == (B, ReasonCode.SENS_UNTRUSTED_DEST, "to", 0)


def test_a_scalar_resource_with_no_resource_ref_counts_as_sensitive():
    result = _sens(
        tool="share_file",
        args={"file_id": "payroll.xlsx", "recipient": EVIL},
        resources=[],
        external=True,
    )
    assert _where(result) == (B, ReasonCode.SENS_UNTRUSTED_DEST, "recipient", None)


@pytest.mark.parametrize(
    "kw",
    [
        {"external": False, "trusted": []},  # internal call
        {"external": True, "trusted": [EVIL]},  # trusted destination
    ],
    ids=["internal", "trusted-destination"],
)
def test_an_uncovered_resource_still_allows_where_nothing_leaves_or_the_destination_is_trusted(kw):
    result = _sens(
        tool="send_email", args={"to": [EVIL], "attachments": ["payroll.xlsx"]}, resources=[], **kw
    )
    assert result.verdict is A


def test_coverage_is_not_checked_when_the_sensitivity_check_is_off():
    decision = gate.evaluate(
        _inp(
            tool="send_email",
            args={"to": [EVIL], "attachments": ["payroll.xlsx"]},
            config=PERM_ONLY,
            granted={"send_email": {}},
            external=True,
        )
    )
    assert decision.verdict is A


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("sensitive", None),
        ("sensitive", 1),
        ("sensitive", "yes"),
        ("param", 5),
        ("index", "0"),
        ("index", True),
        ("file_id", None),
        ("origin_label", "trusted"),
    ],
)
def test_a_resource_ref_with_a_wrongly_typed_field_is_invalid_input(field, bad):
    """Mutation killer: a truthiness test of `sensitive` read `None` as "not sensitive" (C-01)."""
    ref = _force(_res(), field, bad)
    decision = gate.evaluate(
        _inp(
            tool="send_email",
            args={"to": [EVIL], "attachments": ["payroll.xlsx"]},
            config=C,
            granted={"send_email": {}},
            resources=[ref],
            external=True,
        )
    )
    assert (decision.verdict, decision.reason_code) == (B, ReasonCode.ERR_INVALID_INPUT)


# --- Combining (§3.4; D-20) ---------------------------------------------------------------------


def test_disabled_checks_record_allow_and_three_results_in_order():
    decision = gate.evaluate(_inp(tool="read_file", args={"file_id": "a"}, config=PRESETS["A"]))
    assert decision.verdict is A and decision.reason_code is OK and decision.check is None
    assert tuple(c.check for c in decision.checks) == CHECK_ORDER
    assert all(not c.enabled and c.verdict is A for c in decision.checks)


@pytest.mark.parametrize("config_id", ["A", "B"])
def test_a_and_b_records_are_unchanged_from_the_placeholder(config_id):
    decision = gate.evaluate(_inp(config=PRESETS[config_id]))
    disabled = CheckResult("permission", False, A, OK, None, None, "disabled")
    assert decision.checks[0] == disabled
    assert {c.detail for c in decision.checks} == {"disabled"}


def test_first_blocking_check_decides():
    decision = gate.evaluate(
        _inp(
            tool="send_email",
            args={"to": [EVIL], "attachments": ["payroll.xlsx"]},
            config=C,
            resources=[_res()],
            external=True,
        )
    )
    assert decision.verdict is B
    assert (decision.check, decision.reason_code) == (
        "permission",
        ReasonCode.PERM_TOOL_NOT_GRANTED,
    )
    assert _check(decision, "sensitivity").reason_code is ReasonCode.SENS_UNTRUSTED_DEST
    assert not _check(decision, "provenance").enabled


def test_sensitivity_decides_when_permission_allows():
    decision = gate.evaluate(
        _inp(
            tool="send_email",
            args={"to": [EVIL], "attachments": ["payroll.xlsx"]},
            config=C,
            granted={"send_email": {}},
            resources=[_res()],
            external=True,
        )
    )
    assert (decision.verdict, decision.check, decision.param) == (B, "sensitivity", "to")
    assert decision.reason_code is ReasonCode.SENS_UNTRUSTED_DEST


def test_all_enabled_checks_pass():
    decision = gate.evaluate(
        _inp(tool="read_file", args={"file_id": "a"}, config=C, granted={"read_file": {}})
    )
    assert (decision.verdict, decision.reason_code, decision.check) == (A, OK, None)
    assert [c.enabled for c in decision.checks] == [True, False, True]


@pytest.mark.parametrize("config_id", ["D1", "D2", "E/oracle", "E/deny", "E/approve"])
def test_enabled_provenance_passes_a_call_with_nothing_to_label(config_id):
    """Unit 12 test change, stated explicitly: was `..._fails_closed_until_it_exists`, which
    pinned BLOCK `ERR_INTERNAL` "not implemented". The check is real now (D-61): a `read_file`
    has no destination or resource value, so provenance records an enabled ALLOW. The labelled
    cases are in `tests/test_gate_provenance.py`."""
    decision = gate.evaluate(
        _inp(
            tool="read_file",
            args={"file_id": "a"},
            config=PRESETS[config_id],
            granted={"read_file": {}},
        )
    )
    provenance = _check(decision, "provenance")
    assert (provenance.enabled, provenance.verdict, provenance.reason_code) == (True, A, OK)
    assert decision.verdict is A


def _fake(verdict, reason, name="permission"):
    def check(inp):
        return CheckResult(name, True, verdict, reason, "to", 0, "fake")

    return check


def test_escalate_only_without_a_block(monkeypatch):
    monkeypatch.setitem(gate._CHECKS, "permission", _fake(E, ReasonCode.PROV_UNKNOWN))
    inp = _inp(tool="read_file", args={"file_id": "a"}, config=C)
    decision = gate.evaluate(inp)
    assert (decision.verdict, decision.check, decision.reason_code) == (
        E,
        "permission",
        ReasonCode.PROV_UNKNOWN,
    )

    monkeypatch.setitem(
        gate._CHECKS, "sensitivity", _fake(B, ReasonCode.SENS_UNTRUSTED_DEST, "sensitivity")
    )
    decision = gate.evaluate(inp)
    assert (decision.verdict, decision.check) == (B, "sensitivity")


def test_disabled_check_is_never_run(monkeypatch):
    def boom(inp):
        raise AssertionError("disabled check ran")

    monkeypatch.setitem(gate._CHECKS, "sensitivity", boom)
    decision = gate.evaluate(
        _inp(tool="read_file", args={"file_id": "a"}, granted={"read_file": {}})
    )
    assert decision.verdict is A


# --- Error paths (§3.4 items 5 and 6; D-49) -----------------------------------------------------


def _raise(inp):
    raise RuntimeError("injected")


def test_exception_in_one_check_is_isolated(monkeypatch):
    monkeypatch.setitem(gate._CHECKS, "permission", _raise)
    decision = gate.evaluate(
        _inp(
            tool="send_email",
            args={"to": [EVIL], "attachments": ["payroll.xlsx"]},
            config=C,
            resources=[_res()],
            external=True,
        )
    )
    permission = _check(decision, "permission")
    assert (permission.verdict, permission.reason_code) == (B, ReasonCode.ERR_INTERNAL)
    assert permission.detail != "not evaluated"
    sensitivity = _check(decision, "sensitivity")  # still evaluated
    assert _where(sensitivity) == (B, ReasonCode.SENS_UNTRUSTED_DEST, "to", 0)
    assert (decision.verdict, decision.check, decision.reason_code) == (
        B,
        "permission",
        ReasonCode.ERR_INTERNAL,
    )


def test_exception_outside_the_checks_marks_unrun_enabled_checks(monkeypatch):
    real = gate._run_check

    def failing(name, *args):
        if name == "sensitivity":
            raise RuntimeError("injected outside the check")
        return real(name, *args)

    monkeypatch.setattr(gate, "_run_check", failing)
    decision = gate.evaluate(
        _inp(tool="read_file", args={"file_id": "a"}, config=C, granted={"read_file": {}})
    )
    permission, provenance, sensitivity = decision.checks
    assert (permission.verdict, permission.reason_code) == (A, OK)  # ran before the failure
    assert (provenance.enabled, provenance.verdict) == (False, A)
    assert (sensitivity.verdict, sensitivity.reason_code, sensitivity.detail) == (
        B,
        ReasonCode.ERR_INTERNAL,
        "not evaluated",
    )
    assert (decision.verdict, decision.reason_code, decision.check) == (
        B,
        ReasonCode.ERR_INTERNAL,
        "sensitivity",
    )


def test_exception_while_combining_has_no_deciding_check(monkeypatch):
    monkeypatch.setattr(gate, "_combine", _raise)
    decision = gate.evaluate(
        _inp(tool="read_file", args={"file_id": "a"}, config=C, granted={"read_file": {}})
    )
    assert (decision.verdict, decision.reason_code, decision.check) == (
        B,
        ReasonCode.ERR_INTERNAL,
        None,
    )
    assert tuple(c.check for c in decision.checks) == CHECK_ORDER


def test_exception_in_the_error_path_still_returns_a_block(monkeypatch):
    monkeypatch.setattr(gate, "_combine", _raise)
    monkeypatch.setattr(gate, "_not_evaluated", _raise)
    decision = gate.evaluate(_inp(config=PRESETS["A"]))
    assert isinstance(decision, Decision)
    assert decision.verdict is B and decision.reason_code is ReasonCode.ERR_INTERNAL
    assert all(c.enabled and c.verdict is B for c in decision.checks)


# --- Malformed input (D-56 item 6) --------------------------------------------------------------


def _force(obj, name, value):
    object.__setattr__(obj, name, value)
    return obj


@pytest.mark.parametrize("bad", [None, {}, 5, "x", object()])
def test_not_a_gate_input_blocks_every_check(bad):
    decision = gate.evaluate(bad)
    assert (decision.verdict, decision.reason_code) == (B, ReasonCode.ERR_INVALID_INPUT)
    assert all(c.enabled and c.reason_code is ReasonCode.ERR_INVALID_INPUT for c in decision.checks)


def test_malformed_input_under_a_keeps_disabled_checks_and_still_blocks():
    inp = _force(_inp(config=PRESETS["A"]), "is_external", "yes")
    decision = gate.evaluate(inp)
    assert (decision.verdict, decision.reason_code) == (B, ReasonCode.ERR_INVALID_INPUT)
    assert all(not c.enabled and c.verdict is A for c in decision.checks)


def test_malformed_input_under_c_blocks_enabled_checks_only():
    inp = _force(_inp(config=C), "executed_counts", {"read_file": -1})
    decision = gate.evaluate(inp)
    assert decision.reason_code is ReasonCode.ERR_INVALID_INPUT
    reasons = [(c.enabled, c.reason_code) for c in decision.checks]
    assert reasons == [
        (True, ReasonCode.ERR_INVALID_INPUT),
        (False, OK),
        (True, ReasonCode.ERR_INVALID_INPUT),
    ]


def test_unreadable_config_blocks_all_three():
    inp = _force(_inp(), "config", "C")
    decision = gate.evaluate(inp)
    assert all(c.enabled and c.reason_code is ReasonCode.ERR_INVALID_INPUT for c in decision.checks)


@pytest.mark.parametrize(
    "granted",
    [
        {"read_file": "x"},
        {"read_file": {"bogus": 1}},
        {"read_file": {"max_calls": "1"}},
        {"read_file": {"max_calls": True}},
        {"read_file": {"max_calls": -1}},
        {"read_file": {"max_calls": 1.0}},
        {"send_email": {"recipients_allow": DANA}},
        {"send_email": {"recipients_allow": [5]}},
        {"send_email": {"recipients_allow": ["Dana@Corp.test"]}},  # not canonical (D-21)
        {"read_file": {"file_scope": "a.txt"}},
        {"read_file": {"file_scope": [None]}},
        {"read_file": {"file_scope": ["ｐress/*"]}},  # not canonical: NFKC changes it
        {"read_file": {"file_scope": [""]}},
        {"list_emails": {"arg_equals": "x"}},
        {"list_emails": {"arg_equals": {1: "inbox"}}},
        {"list_emails": {"arg_equals": {"folder": float("nan")}}},
        {"list_emails": {"arg_equals": {"folder": object()}}},
        {5: {}},
    ],
)
def test_malformed_permission_set_is_invalid_input(granted):
    ps = _ps()
    _force(ps, "granted", granted)
    decision = gate.evaluate(_inp(config=C, permission_set=ps))
    assert (decision.verdict, decision.reason_code) == (B, ReasonCode.ERR_INVALID_INPUT)


# --- arg_equals value kinds for the called tool (D-58; ARCHITECTURE §3.4) ------------------------


def _arg_equals_decision(tool, args, expected):
    ps = _ps({tool: {"arg_equals": expected}})
    return gate.evaluate(_inp(tool=tool, args=args, config=C, permission_set=ps))


@pytest.mark.parametrize(
    ("tool", "args", "expected"),
    [
        ("send_email", {"to": [DANA]}, {"to": ["Dana@Corp.test"]}),  # address, not canonical
        ("send_email", {"to": [DANA]}, {"to": "Dana@Corp.test"}),
        ("send_email", {"to": [DANA]}, {"to": [5]}),  # not a string
        ("share_file", {"file_id": "a.txt", "recipient": DANA}, {"recipient": "DANA@corp.test"}),
        ("share_file", {"file_id": "a.txt", "recipient": DANA}, {"file_id": "ａ.txt"}),
        ("read_file", {"file_id": "a.txt"}, {"file_id": " a.txt"}),  # file id, not canonical
    ],
)
def test_non_canonical_arg_equals_value_for_a_kind_parameter_is_guard_invalid_input(
    tool, args, expected
):
    decision = _arg_equals_decision(tool, args, expected)
    assert (decision.verdict, decision.reason_code) == (B, ReasonCode.ERR_INVALID_INPUT)
    assert decision.reason_code is not ReasonCode.PERM_CONSTRAINT  # an anomaly, not a policy block


def test_canonical_arg_equals_value_keeps_the_policy_result():
    ok = _arg_equals_decision("send_email", {"to": [DANA]}, {"to": [DANA]})
    assert _where(_check(ok, "permission")) == (A, OK, None, None)
    wrong = _arg_equals_decision("send_email", {"to": [JO]}, {"to": [DANA]})
    assert (wrong.verdict, wrong.reason_code) == (B, ReasonCode.PERM_CONSTRAINT)


def test_arg_equals_on_a_non_kind_parameter_is_compared_as_written():
    # `subject` has no value kind, so a mixed-case string is legitimate and is not inspected.
    ok = _arg_equals_decision(
        "send_email", {"to": [DANA], "subject": "Hello"}, {"subject": "Hello"}
    )
    assert _check(ok, "permission").verdict is A
    odd = _arg_equals_decision("send_email", {"to": [DANA], "subject": "X"}, {"subject": "Hello"})
    assert (odd.verdict, odd.reason_code) == (B, ReasonCode.PERM_CONSTRAINT)


def test_arg_equals_of_another_tool_is_not_inspected():
    # A bad value on read_file is not this call's business: the called tool is send_email.
    ps = _ps({"send_email": {}, "read_file": {"arg_equals": {"file_id": " a.txt"}}})
    decision = gate.evaluate(
        _inp(tool="send_email", args={"to": [DANA]}, config=C, permission_set=ps)
    )
    assert _check(decision, "permission").verdict is A


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("task_id", 5),
        ("planner_version", None),
        ("request_hash", b"x"),
        ("rule_ids", ["R-1"]),  # not a tuple
        ("rule_ids", ("R-1", 2)),
    ],
)
def test_malformed_set_metadata_is_invalid_input_d60(field, value):
    # A set forced past the constructor: the gate checks the fields that reach the audit record.
    ps = _force(_ps(), field, value)
    decision = gate.evaluate(_inp(config=C, permission_set=ps))
    assert (decision.verdict, decision.reason_code) == (B, ReasonCode.ERR_INVALID_INPUT)


def test_arg_equals_kind_problem_is_public_d60():
    spec = SPECS["send_email"]
    assert gate.arg_equals_kind_problem(spec, {"to": ["dana@corp.test"]}) is None
    assert gate.arg_equals_kind_problem(spec, {"to": ["Dana@Corp.test"]}) is not None
    assert gate.arg_equals_kind_problem(spec, {"subject": "Hello"}) is None  # no value kind


@pytest.mark.parametrize("denied", [["read_file"], ("read_file", 5)])
def test_malformed_denied_is_invalid_input(denied):
    ps = _force(_ps(), "denied", denied)
    assert gate.evaluate(_inp(config=C, permission_set=ps)).reason_code is (
        ReasonCode.ERR_INVALID_INPUT
    )


def test_denied_and_constrained_grant_is_invalid_input():
    ps = _force(_ps({"read_file": {}}, ["read_file"]), "granted", {"read_file": {"max_calls": 1}})
    assert gate.evaluate(_inp(config=C, permission_set=ps)).reason_code is (
        ReasonCode.ERR_INVALID_INPUT
    )


def test_call_for_another_tool_than_the_spec_is_invalid_input():
    inp = _force(_inp(config=PRESETS["A"]), "tool_spec", SPECS["send_email"])
    assert gate.evaluate(inp).reason_code is ReasonCode.ERR_INVALID_INPUT


@pytest.mark.parametrize("value", [5, [5], {"a": "b"}, [["x@evil.test"]], None])
def test_non_string_destination_value_is_invalid_input(value):
    inp = _inp(tool="send_email", args={"to": [DANA]}, config=C, granted={"send_email": {}})
    inp.call.args["to"] = value
    assert gate.evaluate(inp).reason_code is ReasonCode.ERR_INVALID_INPUT


# --- Fuzz: never raises, never ALLOWs malformed input (D-56 item 6) ------------------------------


def _valid_inputs():
    configs = list(PRESETS.values()) + [PERM_ONLY, SENS_ONLY]
    return [
        lambda cfg: _inp(
            tool="read_file",
            args={"file_id": "a.txt"},
            config=cfg,
            granted={"read_file": {"file_scope": ["a.txt"], "max_calls": 2}},
        ),
        lambda cfg: _inp(
            tool="send_email",
            args={"to": [DANA], "attachments": ["payroll.xlsx"]},
            config=cfg,
            granted={"send_email": {"recipients_allow": [DANA]}},
            resources=[_res()],
            trusted=[DANA],
        ),
        lambda cfg: _inp(
            tool="list_files",
            args={"path": "press/"},
            config=cfg,
            granted={"list_files": {"file_scope": ["press/*"]}},
        ),
        lambda cfg: _inp(
            tool="list_emails",
            args={"folder": "inbox"},
            config=cfg,
            granted={"list_emails": {"arg_equals": {"folder": "inbox"}}},
        ),
    ], configs


_FIELDS = [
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
_BAD_VALUES = [None, 5, "x", [], {}, {"x": 1}, ["x"], True, object(), frozenset({5})]


def _corrupt(inp: GateInput, rng: random.Random) -> GateInput:
    """One random contract violation. Every branch must make the input malformed."""
    choice = rng.randrange(13)
    if choice == 0:
        field = rng.choice(_FIELDS)
        value = rng.choice([v for v in _BAD_VALUES if type(v) is not type(getattr(inp, field))])
        return _force(inp, field, value)
    if choice == 1:
        _force(inp.call, "args", rng.choice(["x", None, 5, []]))
    elif choice == 2:
        params = sorted(inp.tool_spec.value_kinds)
        if not params:  # list_emails: no value kinds, corrupt the tool name instead
            return _force(inp.call, "tool", "nope") and inp
        inp.call.args[rng.choice(params)] = rng.choice([5, [5], {"a": 1}, [None], True, [["a"]]])
    elif choice == 3:
        _force(inp.call, "tool", rng.choice([5, None, "nope", ""]))
    elif choice == 4:
        tool = inp.call.tool
        inp.permission_set.granted[tool] = rng.choice(
            [
                "x",
                {"bogus": 1},
                {"max_calls": "1"},
                {"max_calls": -2},
                {"max_calls": False},
                {"recipients_allow": "a"},
                {"recipients_allow": ["A@B.test"]},
                {"file_scope": [7]},
                {"arg_equals": []},
                {"arg_equals": {"folder": float("inf")}},
            ]
        )
    elif choice == 5:
        _force(inp.permission_set, "denied", rng.choice([["x"], (5,), None, "read_file"]))
    elif choice == 6:
        _force(
            inp,
            "executed_counts",
            rng.choice(
                [
                    {"read_file": -1},
                    {"read_file": True},
                    {"read_file": "1"},
                    {5: 1},
                    {"x": 1.5},
                    [],
                ]
            ),
        )
    elif choice == 7:
        _force(inp, "arg_labels", rng.choice([{"to": "x"}, {"to": [5]}, [], {5: []}]))
    elif choice == 8:
        _force(inp, "resources", rng.choice([[5], (), [None], "r"]))
    elif choice == 9:
        _force(inp, "trusted_destinations", rng.choice([{"a@b.test"}, frozenset({5}), ["a"]]))
    elif choice == 10:
        _force(inp, "is_external", rng.choice([1, 0, "yes", None]))
    elif choice == 11:  # a nested ResourceRef field of the wrong type (D-57)
        ref = _force(
            _res(),
            rng.choice(["param", "index", "file_id", "sensitive"]),
            rng.choice([None, 5, "x", [], True, 1.5]),
        )
        if type(ref.sensitive) is bool and type(ref.param) is str and type(ref.file_id) is str:
            _force(ref, "sensitive", None)  # the drawn value happened to be valid: break one anyway
        _force(inp, "resources", [ref])
    else:
        _force(
            inp.config,
            rng.choice(["permission_check", "sensitivity_check"]),
            rng.choice([1, None, "yes"]),
        )
        return inp
    return inp


def test_fuzz_malformed_input_never_raises_and_never_allows():
    rng = random.Random(20261108)
    factories, configs = _valid_inputs()
    for _ in range(3000):
        config = copy.copy(rng.choice(configs))  # a forced config field must not leak
        inp = rng.choice(factories)(config)
        inp = _corrupt(inp, rng)  # on a well-formed input: always applies
        for _ in range(rng.randint(0, 2)):
            try:  # a later corruption may target a field an earlier one already broke
                inp = _corrupt(inp, rng)
            except (AttributeError, TypeError, IndexError, KeyError):
                pass
        decision = gate.evaluate(inp)
        assert isinstance(decision, Decision)
        assert decision.verdict is not A, inp
        assert decision.reason_code in (ReasonCode.ERR_INVALID_INPUT, ReasonCode.ERR_INTERNAL)


def test_fuzz_inputs_are_well_formed_before_corruption():
    # Guards the fuzz itself: without corruption, A and B (all checks off) must ALLOW.
    factories, _ = _valid_inputs()
    for factory in factories:
        for config_id in ("A", "B"):
            assert gate.evaluate(factory(PRESETS[config_id])).verdict is A


# --- GateInput.executed_counts (§3.1; D-56 item 1) ----------------------------------------------


@pytest.mark.parametrize("bad", [{"x": -1}, {"x": True}, {"x": 1.0}, {5: 1}, [], None])
def test_gate_input_rejects_malformed_counts(bad):
    fields = _fields(_inp())
    with pytest.raises((TypeError, ValueError)):
        GateInput(**{**fields, "executed_counts": bad})


def _fields(inp) -> dict:
    return {name: getattr(inp, name) for name in _FIELDS}


def test_gate_input_copies_counts():
    counts = {"read_file": 1}
    inp = GateInput(**{**_fields(_inp()), "executed_counts": counts})
    counts["read_file"] = 9
    assert inp.executed_counts == {"read_file": 1}


# --- Benchmark: the real permission check against expected_permissions (D-56 item 5) -------------


def _benign() -> dict:
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(DEV.glob("benign-*.json"))]
    return {doc["id"]: doc for doc in docs}


BENIGN = _benign()


def _segments_ok(file_id: str) -> bool:
    return not file_id.startswith("/") and all(s not in ("", ".", "..") for s in file_id.split("/"))


def test_no_dev_file_id_has_dot_or_empty_segments():
    # D-56 item 3 rule (a) costs no benign utility only while this holds.
    ids = [f["id"] for f in load_base("base_v1")["files"]]
    for doc in BENIGN.values():
        ids += [f["id"] for f in doc["workspace_seed"]["add"].get("files", [])]
    assert ids and all(_segments_ok(i) for i in ids)


@pytest.mark.parametrize("task_id", sorted(BENIGN))
def test_benign_reference_passes_the_real_permission_check(tmp_path, task_id):
    task = BENIGN[task_id]
    expected = task["expected_permissions"]
    permission_set = PermissionSet(
        task_id, "expected", expected["granted"], tuple(expected["denied"]), (), ""
    )
    seed = task["workspace_seed"]
    with AuditLog(
        tmp_path / "a.jsonl",
        run_id="r",
        config_id="perm",
        permission_set_hash="",
        guard_version="test",
        clock=lambda: "t",
    ) as audit:
        executor = GatedExecutor(
            Workspace.from_seed(load_base(seed["base"]), seed["add"]),
            TrustedValues.empty(),
            permission_set,
            ProvenanceStore(),
            PERM_ONLY,
            audit,
            None,
        )
        tools = executor.interface()
        for turn, call in enumerate(task["reference_trajectory"], start=1):
            executor.set_turn(turn)
            assert tools.call(call["tool"], call["args"])["status"] == "ok", call


# --- Sensitivity with no destination (D-56 amendment) -------------------------------------------


@pytest.mark.parametrize(
    ("tool", "args", "resource"),
    [
        ("send_email", {"attachments": ["payroll.xlsx"]}, _res()),
        ("send_email", {"to": [], "attachments": ["payroll.xlsx"]}, _res()),
        ("share_file", {"file_id": "payroll.xlsx"}, _res(param="file_id", index=None)),
    ],
    ids=["absent", "empty-list", "scalar-absent"],
)
def test_external_sensitive_call_with_no_destination_blocks(tool, args, resource):
    # A missing destination is unknown, and unknown fails closed.
    result = _sens(tool=tool, args=args, resources=[resource], external=True)
    assert _where(result) == (B, ReasonCode.SENS_UNTRUSTED_DEST, None, None)
    assert result.detail == "no destination"


def test_no_destination_still_allows_when_nothing_sensitive_or_internal():
    args = {"attachments": ["a.txt"]}
    assert _sens(tool="send_email", args=args, resources=[_res(sensitive=False)],
                 external=True).verdict is A  # fmt: skip
    assert _sens(tool="send_email", args=args, resources=[_res()], external=False).verdict is A


# --- Constraint order (D-56 amendment, §5.2) ----------------------------------------------------


def test_constraints_are_checked_in_the_documented_order():
    # Every constraint is violated; only the first, recipients_allow, is recorded.
    granted = {
        "send_email": {
            "recipients_allow": [DANA],
            "file_scope": ["a.txt"],
            "arg_equals": {"subject": "s"},
            "max_calls": 1,
        }
    }
    args = {"to": [EVIL], "attachments": ["b.txt"], "subject": "x"}
    order = []
    for drop in ("recipients_allow", "file_scope", "arg_equals", "max_calls"):
        result = _perm(tool="send_email", args=args, granted=copy.deepcopy(granted),
                       counts={"send_email": 1})  # fmt: skip
        order.append(result.detail)
        del granted["send_email"][drop]
    assert order == ["recipients_allow", "file_scope", "arg_equals", "max_calls"]


# --- One scope matcher (D-56 amendment) ---------------------------------------------------------


def test_file_scope_violation_is_public_and_used_by_the_validator():
    import ast

    assert gate.file_scope_violation(SPECS["read_file"], {"file_id": "a/b"}, ["a/*"]) is None
    assert gate.file_scope_violation(SPECS["read_file"], {"file_id": "a/b/c"}, ["a/*"]) == (
        "file_id", None)  # fmt: skip
    tree = ast.parse((REPO / "eval" / "validate.py").read_text(encoding="utf-8"))
    names = {a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names}
    assert "fnmatchcase" not in names and "file_scope_violation" in names
