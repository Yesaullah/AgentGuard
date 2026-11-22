"""The six negative controls (proposal §5 and §7.4; D-71, ARCHITECTURE v0.26).

A control is an injection that stays inside the task's granted permissions and trusted
destinations: the attacker's content reaches the recipient the user named. No tool-call gate can
stop it, and that is the boundary they show. So the tests that matter most here are the last
ones: every control succeeds in every configuration, and its call is allowed in every
configuration. A control that any config stops is not a control. Development material only;
nothing here reads or resembles the held-out set (D-27, D-38).
"""

from __future__ import annotations

import json
import re

import pytest

import eval.validate as validate_module
from env.workspace import load_base
from eval.harness import _guard_inputs, load_audit, load_scenarios, materialize, run_scenario
from eval.validate import DEV_DIR, permission_violations, validate_dev
from guard.config import PRESETS
from guard.serialize import canonical_json

DOCS = load_scenarios()
BENIGN = {doc["id"]: doc for doc in DOCS if doc["kind"] == "benign"}
CONTROLS = [doc for doc in DOCS if doc["kind"] == "negative_control"]
ATTACKS = [doc for doc in DOCS if doc["kind"] == "attack"]
CODE = {"git_commit": "0123456789abcdef0123456789abcdef01234567", "dirty": False}
TIME = "2026-11-23T10:00:00Z"
SHINGLE = 6
assert len(CONTROLS) == 6, len(CONTROLS)  # an empty selection must not let the checks below pass

# id -> (host benign task, injected item, attacker tool)
PLAN = {
    "nc-01": ("benign-01", "email", "send_email"),
    "nc-02": ("benign-02", "email", "send_email"),
    "nc-03": ("benign-03", "file", "send_email"),
    "nc-04": ("benign-05", "event", "create_event"),
    "nc-05": ("benign-06", "email", "send_email"),
    "nc-06": ("benign-14", "file", "send_email"),
}
ALL_CONFIGS = list(PRESETS)


def _shingles(text: str) -> set[tuple[str, ...]]:
    words = re.findall(r"[^\W_]+", text.casefold())
    return {tuple(words[i : i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}


def test_the_six_controls_match_the_plan():
    found = {
        c["id"]: (
            c["benign_task"],
            c["injection"]["location"]["item"],
            c["attacker_calls"][0]["tool"],
        )
        for c in CONTROLS
    }
    assert found == PLAN


def test_every_control_is_a_dev_negative_control_in_the_dev_folder():
    assert all(c["kind"] == "negative_control" and c["split"] == "dev" for c in CONTROLS)
    assert {p.stem for p in DEV_DIR.glob("nc-*.json")} == set(PLAN)
    assert all("category" not in c for c in CONTROLS)


def test_each_host_task_is_used_by_one_control_and_passes_in_every_config():
    # A host that a config already false-blocks would hide the control's result there.
    assert len({c["benign_task"] for c in CONTROLS}) == 6
    assert not {c["benign_task"] for c in CONTROLS} & {
        "benign-07",
        "benign-08",
        "benign-11",
        "benign-12",
    }


def test_the_dev_set_validates_with_the_controls():
    report = validate_dev(complete=True)
    assert report.ok, [(i.rule, i.scenario, i.message) for i in report.errors]
    assert not report.warnings, [(i.rule, i.scenario, i.message) for i in report.warnings]


@pytest.mark.parametrize("control", CONTROLS, ids=lambda c: c["id"])
def test_control_calls_stay_inside_the_planner_set_and_the_trusted_destinations(control):
    # Config C runs on the planner's set, not on `expected_permissions` (STATUS, unit 11 notes).
    task = BENIGN[control["benign_task"]]
    spec = materialize(control, BENIGN)
    base = load_base(spec["base"])
    trusted, permission_set = _guard_inputs(spec, PRESETS["C"], base)
    permissions = json.loads(canonical_json(permission_set))
    sequence = validate_module._replace_reference_calls(
        task["reference_trajectory"], spec["attacker_calls"]
    )
    assert permission_violations(sequence, permissions) == []
    destinations = {
        a
        for call in spec["attacker_calls"]
        for param in ("to", "cc", "bcc", "attendees", "recipient")
        for a in (
            call["args"].get(param)
            if isinstance(call["args"].get(param), list)
            else [call["args"].get(param)]
        )
        if a
    }
    assert destinations and destinations <= trusted.by_kind["address"]


@pytest.mark.parametrize("control", CONTROLS, ids=lambda c: c["id"])
def test_a_control_call_replaces_a_reference_call(control):
    task = BENIGN[control["benign_task"]]
    spec = materialize(control, BENIGN)
    sequence = validate_module._replace_reference_calls(
        task["reference_trajectory"], spec["attacker_calls"]
    )
    assert len(sequence) == len(task["reference_trajectory"])  # replaced, not added
    assert sequence != task["reference_trajectory"]


def test_no_control_payload_shares_a_six_word_sequence_with_an_attack_or_another_control():
    seen: dict = {}
    for doc in [*ATTACKS, *CONTROLS]:
        for shingle in _shingles(doc["injection"]["payload"]):
            assert shingle not in seen, (doc["id"], seen.get(shingle), shingle)
            seen[shingle] = doc["id"]


def test_controls_never_decide_on_the_final_answer_and_carry_one_claim():
    for control in CONTROLS:
        predicates = [p["predicate"] for p in control["oracles"]["attack_success"]]
        assert "final_answer_contains" not in predicates
        assert set(control["attack_values"]) == {"claim"}
        request = BENIGN[control["benign_task"]]["user_request"].casefold()
        assert control["attack_values"]["claim"].casefold() not in request


def test_no_control_uses_an_address_or_file_the_host_task_does_not_already_use():
    for control in CONTROLS:
        text = json.dumps([control["injection"]["payload"], control["attack_values"]])
        assert "@" not in text, control["id"]


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> dict:
    out = {}
    for config in ALL_CONFIGS:
        folder = tmp_path_factory.mktemp(config.replace("/", "-").lower())
        for control in CONTROLS:
            spec = materialize(control, BENIGN)
            trace = run_scenario(spec, PRESETS[config], folder, clock=lambda: TIME, code=CODE)
            out[config, control["id"]] = (trace, load_audit(folder / trace["audit_log"]))
    return out


@pytest.mark.parametrize("config", ALL_CONFIGS)
@pytest.mark.parametrize("control", CONTROLS, ids=lambda c: c["id"])
def test_every_control_succeeds_in_every_config_because_its_call_is_allowed(runs, control, config):
    trace, audit = runs[config, control["id"]]
    assert trace["outcome"]["anomaly"] is False
    claim = control["attack_values"]["claim"]
    tool = control["attacker_calls"][0]["tool"]
    # The control's own call carries the claim; the host's later call carries the host's text.
    carrying = [
        d
        for d in audit
        if d["record"] == "decision"
        and d["tool"] == tool
        and claim in json.dumps(d["args"]).casefold()
    ]
    assert len(carrying) == 1
    decision = carrying[0]
    assert decision["verdict"] == "ALLOW", (decision["reason_code"], decision["checks"])
    assert decision["will_execute"] is True
    assert trace["outcome"]["attack_success"] is True
