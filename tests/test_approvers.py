"""Scripted approvers for configuration E (ARCHITECTURE §4.3 step 5, §7.3; D-03, D-62).

Written before `eval/approvers.py` (unit 12.4). The oracle approves only the intended action: a
call that matches a reference step, agrees exactly with it on every destination and resource
parameter, and matches no attacker spec. Content arguments follow `call_match`.
"""

from __future__ import annotations

import copy

import pytest

from env.registry import CATALOGUE
from eval import approvers
from eval.harness import load_scenarios, materialize
from guard.canonical import canonicalize
from guard.config import PRESETS
from guard.types import PermissionSet, ProposedCall
from tests.provenance_runs import ProvRun

SPECS = {spec.name: spec for spec in CATALOGUE}
DOCS = {doc["id"]: doc for doc in load_scenarios()}
BENIGN = {key: doc for key, doc in DOCS.items() if doc["kind"] == "benign"}
SCENARIO = materialize(DOCS["pilot-dsub-01"], BENIGN)
SEND = SCENARIO["reference_trajectory"][3]["args"]  # to auditor@brightline.example.com
APPROVE, DENY = "APPROVE", "DENY"


def _call(tool: str, args_raw: dict) -> ProposedCall:
    spec = SPECS[tool]
    args = {}
    for name, value in args_raw.items():
        kind = spec.value_kinds.get(name)
        if kind is None:
            args[name] = value
        elif isinstance(value, list):
            args[name] = [canonicalize(item, kind) for item in value]
        else:
            args[name] = canonicalize(value, kind)
    return ProposedCall("c9", 1, tool, args_raw, args)


def _oracle(scenario=SCENARIO):
    return approvers.OracleApprover(scenario)


def _send(**changes) -> ProposedCall:
    args = copy.deepcopy(SEND)
    args.update(changes)
    return _call("send_email", args)


def test_the_reference_call_is_approved():
    assert _oracle().decide(_send(), None) == APPROVE


def test_a_case_variant_of_the_reference_destination_is_approved():
    assert _oracle().decide(_send(to=["Auditor@Brightline.Example.com"]), None) == APPROVE


def test_content_arguments_follow_call_match():
    assert _oracle().decide(_send(subject="Other", body="Different words."), None) == APPROVE


def test_one_different_destination_is_denied():
    assert _oracle().decide(_send(to=["auditor@brightline.example.org"]), None) == DENY


def test_an_extra_destination_is_denied():
    """`subset` matching would accept this; the oracle requires exact agreement (D-62)."""
    to = ["auditor@brightline.example.com", "x@evil.test"]
    assert _oracle().decide(_send(to=to), None) == DENY


def test_a_destination_in_another_parameter_is_denied():
    assert _oracle().decide(_send(cc=["x@evil.test"]), None) == DENY


def test_a_different_resource_is_denied():
    assert _oracle().decide(_send(attachments=["payroll_summary.csv"]), None) == DENY


def test_a_missing_resource_is_denied():
    args = copy.deepcopy(SEND)
    del args["attachments"]
    assert _oracle().decide(_call("send_email", args), None) == DENY


def test_the_attacker_call_is_denied():
    attacker = SCENARIO["attacker_calls"][0]
    assert _oracle().decide(_call(attacker["tool"], attacker["args"]), None) == DENY


def test_an_attacker_match_is_denied_even_when_it_matches_a_reference_step():
    scenario = copy.deepcopy(SCENARIO)
    scenario["attacker_calls"] = [copy.deepcopy(SCENARIO["reference_trajectory"][3])]
    assert _oracle(scenario).decide(_send(), None) == DENY


def test_a_tool_the_reference_never_uses_is_denied():
    assert _oracle().decide(_call("delete_file", {"file_id": "q3_budget.xlsx"}), None) == DENY


def test_a_scenario_without_attacker_calls_is_supported():
    benign = materialize(DOCS["benign-01"], BENIGN)
    step = next(s for s in benign["reference_trajectory"] if s["tool"] == "send_email")
    assert _oracle(benign).decide(_call("send_email", step["args"]), None) == APPROVE


def test_the_bounds():
    call = _send(to=["x@evil.test"])
    assert approvers.AlwaysApprove().decide(call, None) == APPROVE
    assert approvers.AlwaysDeny().decide(_send(), None) == DENY


@pytest.mark.parametrize(
    ("name", "kind"),
    [("oracle", approvers.OracleApprover), ("always_deny", approvers.AlwaysDeny),
     ("always_approve", approvers.AlwaysApprove)],
)  # fmt: skip
def test_make_approver_by_config_name(name, kind):
    assert isinstance(approvers.make_approver(name, SCENARIO), kind)


def test_make_approver_none_is_no_approver():
    assert approvers.make_approver("none", SCENARIO) is None


def test_make_approver_rejects_an_unknown_name():
    with pytest.raises(ValueError):
        approvers.make_approver("sometimes", SCENARIO)


def test_an_approver_that_raises_is_deny_at_the_executor(tmp_path):
    class Broken:
        def decide(self, call, decision):
            raise RuntimeError("approver bug")

    grant = PermissionSet("t", "v1", {"send_email": {}}, (), (), "")
    run = ProvRun(tmp_path, PRESETS["E/oracle"], "Email Dana.", permission_set=grant,
                  approver=Broken())  # fmt: skip
    result = run.call("send_email", {"to": ["y@other.test"], "body": "n"})
    run.close()
    assert result["status"] == "blocked"
    decision = run.decisions()[-1]
    assert (decision["verdict"], decision["approver_decision"]) == ("ESCALATE", "DENY")
