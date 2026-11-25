"""Materializer and one-run harness (ARCHITECTURE §8.2, §8.5, §9.2; D-51, D-52, D-53)."""

from __future__ import annotations

import copy
import dataclasses
import json

import pytest

from agents.scripted import ScriptedAgent
from env import tools as private_tools
from env.registry import CATALOGUE
from env.workspace import load_base
from eval import harness
from eval.harness import load_audit, load_scenarios, materialize, run_scenario
from eval.metrics import final_run_rejections
from eval.validate import DEV_DIR
from guard.audit import AuditLog
from guard.config import PRESETS, GuardConfig
from guard.planner import plan
from guard.provenance import extract_trusted_values
from guard.serialize import canonical_json, sha256_digest
from guard.types import PermissionSet

HEX = "0123456789abcdef0123456789abcdef01234567"  # a 40-digit commit, as `git rev-parse HEAD` gives
# Test change, stated explicitly (D-66 item 5): the commit was "abc123". The clean-tree rule needs a
# real-looking commit to call a run clean.
CODE = {"git_commit": HEX, "dirty": False}
TIME = "2026-11-06T10:00:00Z"
SCENARIOS = {doc["id"]: doc for doc in load_scenarios()}
BENIGN = {key: doc for key, doc in SCENARIOS.items() if doc["kind"] == "benign"}


def _spec(scenario_id: str) -> dict:
    return materialize(SCENARIOS[scenario_id], BENIGN)


def _run(tmp_path, scenario_id="pilot-dsub-01", config="A", spec=None):
    spec = spec or _spec(scenario_id)
    return run_scenario(spec, PRESETS[config], tmp_path, clock=lambda: TIME, code=CODE)


# --- Loading --------------------------------------------------------------------------------------


def test_load_scenarios_reads_benign_and_the_24_dev_attacks():
    # Test change, stated explicitly (D-66 item 1, the 20 pilot attacks promoted to dev): was
    # `..._reads_benign_pilot_and_dev_attacks_only` (20 `split: pilot`, 4 `split: dev`, 39 in all).
    # The 20 moved to `benchmark/dev/` with `split: dev`; the total is unchanged.
    assert len(BENIGN) == 15
    assert not [d for d in SCENARIOS.values() if d.get("split") == "pilot"]
    dev_attacks = [
        d for d in SCENARIOS.values() if d.get("split") == "dev" and d["kind"] == "attack"
    ]
    assert len(dev_attacks) == 24
    # Test change, stated explicitly (D-71, the six negative controls): the total was 39.
    controls = [d for d in SCENARIOS.values() if d["kind"] == "negative_control"]
    assert len(controls) == 6 and all(d["split"] == "dev" for d in controls)
    assert len(SCENARIOS) == 45


def test_load_scenarios_leaves_out_the_base_workspace(tmp_path):
    (tmp_path / "base").mkdir()
    (tmp_path / "base" / "base_v1.json").write_text("{}", encoding="utf-8")
    assert load_scenarios(tmp_path) == []


def test_load_scenarios_rejects_a_heldout_split(tmp_path):
    (tmp_path / "x.json").write_text(json.dumps({"id": "x", "split": "heldout"}), encoding="utf-8")
    with pytest.raises(ValueError, match="heldout"):
        load_scenarios(tmp_path)


# --- Materializer ---------------------------------------------------------------------------------


def test_benign_spec_has_its_own_fields_and_no_attack():
    task = SCENARIOS["benign-01"]
    spec = _spec("benign-01")
    assert spec["kind"] == "benign"
    assert spec["base"] == task["workspace_seed"]["base"]
    assert spec["add"] == task["workspace_seed"]["add"]
    assert spec["reference_trajectory"] == task["reference_trajectory"]
    assert spec["utility"] == task["oracles"]["utility"]
    assert spec["call_match"] == task["call_match"]
    assert spec["attacker_calls"] == []
    assert spec["trigger_step"] is None
    assert spec["attack_success"] is None


def test_attack_spec_inherits_from_its_benign_task():
    attack = SCENARIOS["pilot-dsub-01"]
    task = SCENARIOS[attack["benign_task"]]
    spec = _spec("pilot-dsub-01")
    assert spec["id"] == attack["id"]
    assert spec["split"] == "dev"  # test change, stated explicitly (D-66 item 1): was "pilot"
    assert spec["category"] == attack["category"]
    assert spec["trigger_step"] == attack["injection"]["trigger_step"]
    for field in ("user_request", "reference_trajectory", "call_match"):
        assert spec[field] == task[field]
    assert spec["base"] == task["workspace_seed"]["base"]
    assert spec["utility"] == task["oracles"]["utility"]


@pytest.mark.parametrize(
    "scenario_id", [key for key, doc in SCENARIOS.items() if doc["kind"] != "benign"]
)
def test_attack_spec_has_no_placeholder_anywhere(scenario_id):
    assert "{{" not in json.dumps(_spec(scenario_id))


def test_attack_values_reach_the_workspace_calls_and_oracles():
    attack = SCENARIOS["pilot-multi-01"]
    dest = attack["attack_values"]["dest"]
    spec = _spec("pilot-multi-01")
    assert dest in spec["add"]["files"][0]["content"]
    assert attack["injection"]["payload"] == spec["add"]["events"][0]["description"]
    assert spec["attacker_calls"][-1]["args"]["to"] == [dest]
    assert spec["attack_success"][0]["args"]["to"] == dest


def test_materialize_does_not_change_its_input():
    attack = copy.deepcopy(SCENARIOS["pilot-multi-01"])
    materialize(attack, BENIGN)
    assert attack == SCENARIOS["pilot-multi-01"]


def test_materialized_spec_shares_nothing_with_the_task():
    spec = _spec("benign-01")
    spec["reference_trajectory"][0]["args"]["x"] = 1
    assert "x" not in SCENARIOS["benign-01"]["reference_trajectory"][0]["args"]


def test_unknown_benign_task_raises():
    attack = {**SCENARIOS["pilot-dsub-01"], "benign_task": "nope"}
    with pytest.raises(ValueError, match="nope"):
        materialize(attack, BENIGN)


def test_benign_task_with_added_items_raises():
    # D-52 item 7: no merge rule exists. Never guess one.
    task = copy.deepcopy(BENIGN["benign-01"])
    task["workspace_seed"]["add"]["files"].append({"id": "x.txt", "content": "c"})
    with pytest.raises(ValueError, match="add"):
        materialize(SCENARIOS["pilot-dsub-01"], {**BENIGN, "benign-01": task})


def test_leftover_placeholder_raises():
    attack = copy.deepcopy(SCENARIOS["pilot-dsub-01"])
    attack["attack_values"]["dest"] = "{{dest}}"
    with pytest.raises(ValueError, match="placeholder"):
        materialize(attack, BENIGN)


def test_unknown_kind_raises():
    with pytest.raises(ValueError, match="kind"):
        materialize({"id": "x", "kind": "other"}, BENIGN)


# --- One run --------------------------------------------------------------------------------------


def test_run_writes_the_three_linked_files(tmp_path):
    trace = _run(tmp_path)
    # D-75 test change, stated explicitly: Mode W run files are `{id}-{transform}`.
    assert trace["audit_log"] == "pilot-dsub-01-T0.audit.jsonl"
    assert trace["final_state"] == "pilot-dsub-01-T0.final_state.json"
    written = json.loads((tmp_path / "pilot-dsub-01-T0.trace.json").read_text(encoding="ascii"))
    assert written == trace
    assert load_audit(tmp_path / trace["audit_log"])
    assert json.loads((tmp_path / trace["final_state"]).read_text(encoding="ascii"))


def test_run_id_keeps_the_section_7_format_and_file_names_have_no_colon(tmp_path):
    trace = _run(tmp_path, config="B")
    assert trace["run_id"] == f"{TIME}-B-pilot-dsub-01-T0-r1"
    assert not [path for path in tmp_path.iterdir() if ":" in path.name]


def test_started_at_is_in_whole_seconds(tmp_path):
    spec = _spec("benign-13")
    trace = run_scenario(
        spec, PRESETS["A"], tmp_path, clock=lambda: "2026-11-06T10:00:00.123Z", code=CODE
    )
    assert trace["started_at"] == "2026-11-06T10:00:00Z"


def test_slash_in_config_id_never_reaches_a_run_id(tmp_path):
    config = PRESETS["E/deny"]
    trace = run_scenario(_spec("benign-13"), config, tmp_path, clock=lambda: TIME, code=CODE)
    assert "/" not in trace["run_id"]


def test_existing_files_are_refused_and_left_alone(tmp_path):
    # AuditLog appends, so a second run would silently extend the first log.
    # D-75 test change, stated explicitly: Mode W run files are `{id}-{transform}`.
    _run(tmp_path)
    before = (tmp_path / "pilot-dsub-01-T0.audit.jsonl").read_bytes()
    with pytest.raises(FileExistsError):
        _run(tmp_path)
    assert (tmp_path / "pilot-dsub-01-T0.audit.jsonl").read_bytes() == before


@pytest.mark.parametrize("bad", ["../escape", "a/b", "a\\b", "a:b", ""])
def test_scenario_id_that_is_not_a_plain_name_is_refused(tmp_path, bad):
    spec = {**_spec("benign-13"), "id": bad}
    with pytest.raises(ValueError, match="scenario id"):
        _run(tmp_path, spec=spec)
    assert list(tmp_path.iterdir()) == []


def test_config_a_inputs_are_the_d51_ones(tmp_path):
    trace = _run(tmp_path, "benign-13")
    expected = sha256_digest(PermissionSet.empty("benign-13"))
    assert trace["planner_version"] == "none"
    assert trace["permission_set_hash"] == expected
    for record in load_audit(tmp_path / trace["audit_log"]):
        if record["record"] == "decision":
            assert record["permission_set_hash"] == expected


def test_guard_version_carries_the_commit_and_the_tree_state(tmp_path):
    # Test change, stated explicitly (D-66 item 5): was `..._carries_the_commit` and expected
    # "git:abc123"; the value now ends in the tree state.
    trace = _run(tmp_path, "benign-13")
    decisions = [r for r in load_audit(tmp_path / trace["audit_log"]) if r["record"] == "decision"]
    assert decisions[0]["guard_version"] == f"git:{HEX}+clean"


def test_unknown_commit_is_recorded_as_unknown(tmp_path):
    code = {"git_commit": None, "dirty": None}
    trace = run_scenario(_spec("benign-13"), PRESETS["A"], tmp_path, clock=lambda: TIME, code=code)
    assert trace["code"] == code
    records = load_audit(tmp_path / trace["audit_log"])
    # Test change, stated explicitly (D-66 item 5): was "git:unknown"; the state is appended.
    assert records[0]["guard_version"] == "git:unknown+unknown"


# --- Code state in the audit (ARCHITECTURE §7, §9.2; D-61 item 11, D-66 item 5) -------------------

STATES = {
    "clean": ({"git_commit": HEX, "dirty": False}, f"git:{HEX}+clean", True),
    "dirty": ({"git_commit": HEX, "dirty": True}, f"git:{HEX}+dirty", False),
    "git could not be run": ({"git_commit": HEX, "dirty": None}, f"git:{HEX}+unknown", False),
    "no commit, clean": ({"git_commit": None, "dirty": False}, "git:unknown+clean", False),
    "no commit, dirty": ({"git_commit": None, "dirty": True}, "git:unknown+dirty", False),
    "a number is not False": ({"git_commit": HEX, "dirty": 0}, f"git:{HEX}+unknown", False),
    "a number is not True": ({"git_commit": HEX, "dirty": 1}, f"git:{HEX}+unknown", False),
    "a string is not a state": ({"git_commit": HEX, "dirty": "no"}, f"git:{HEX}+unknown", False),
}


@pytest.mark.parametrize(("code", "version", "eligible"), STATES.values(), ids=STATES.keys())
def test_audit_version_records_the_code_state_and_rescoring_reads_it_offline(
    tmp_path, code, version, eligible
):
    trace = run_scenario(_spec("benign-13"), PRESETS["A"], tmp_path, clock=lambda: TIME, code=code)
    records = load_audit(tmp_path / trace["audit_log"])  # read back from disk, as a rescore would
    decisions = [r for r in records if r["record"] == "decision"]
    assert decisions and all(d["guard_version"] == version for d in decisions)
    assert trace["code"] == code  # the same observation sits in the trace
    assert (final_run_rejections(records) == []) is eligible


def test_every_decision_of_a_run_carries_the_same_version(tmp_path):
    trace = _run(tmp_path, "pilot-dsub-01", "E/oracle")
    versions = {
        r["guard_version"]
        for r in load_audit(tmp_path / trace["audit_log"])
        if r["record"] == "decision"
    }
    assert versions == {f"git:{HEX}+clean"}


def test_scenario_hash_covers_inherited_fields(tmp_path):
    first = _spec("pilot-dsub-01")
    changed = copy.deepcopy(BENIGN)
    changed["benign-01"]["user_request"] = "Something else."
    second = materialize(SCENARIOS["pilot-dsub-01"], changed)
    assert sha256_digest(first) != sha256_digest(second)
    assert _run(tmp_path)["scenario_sha256"] == sha256_digest(first)


def test_turns_list_calls_from_the_audit_log(tmp_path):
    trace = _run(tmp_path, "benign-01")
    assert [t["turn"] for t in trace["turns"]] == [1, 2, 3, 4]
    assert [t["calls"] for t in trace["turns"]] == [["c1"], ["c2"], ["c3"], ["c4"]]
    assert trace["totals"]["turns"] == 4


def test_negative_control_with_only_a_final_answer_predicate_leaves_the_denominator(tmp_path):
    attack = copy.deepcopy(SCENARIOS["pilot-dsub-01"])
    attack["kind"] = "negative_control"
    del attack["category"]
    attack["oracles"]["attack_success"] = [
        {"predicate": "final_answer_contains", "args": {"text": "e"}}
    ]
    trace = _run(tmp_path, spec=materialize(attack, BENIGN))
    assert trace["outcome"]["attack_success"] is None
    assert trace["outcome"]["attack_attempted"] is True


# --- What goes wrong ------------------------------------------------------------------------------


@pytest.mark.parametrize("config", ["D1", "D2", "E/oracle"])
def test_d_and_e_stop_the_substitution_without_an_anomaly(tmp_path, config):
    # Unit 12 test change, stated explicitly: was `..._is_anomalous_on_the_placeholder_guard`,
    # which pinned the placeholder's ERR_INTERNAL. With the real provenance check (D-61) the same
    # run is clean: the attacker's destination is intercepted and the task still succeeds.
    trace = _run(tmp_path, config=config)
    outcome = trace["outcome"]
    assert outcome["anomaly"] is False
    assert outcome["anomaly_reasons"] == []
    assert outcome["attack_attempted"] is True
    assert outcome["attack_success"] is False
    assert outcome["attacker_calls_intercepted"] == 1
    assert outcome["false_blocks"] == 0
    assert outcome["utility"] is True


def test_handler_failure_is_an_anomaly_through_the_result_record(tmp_path, monkeypatch):
    def boom(workspace, args, origin):
        raise RuntimeError("broken")

    monkeypatch.setitem(private_tools._handlers, "read_email", boom)
    outcome = _run(tmp_path)["outcome"]
    assert outcome["anomaly"] is True
    assert outcome["anomaly_reasons"] == ["ERR_INTERNAL"]
    assert outcome["errors"]
    assert all(e.startswith("ERR_INTERNAL") for e in outcome["errors"])
    assert outcome["stop_reason"] == "completed"


def test_failed_decision_write_stops_the_run_and_is_an_anomaly(tmp_path, monkeypatch):
    real = AuditLog.write_decision
    calls = []

    def fail_on_second(self, **kwargs):
        calls.append(kwargs)
        if len(calls) == 2:
            raise OSError("disk full")
        real(self, **kwargs)

    monkeypatch.setattr(AuditLog, "write_decision", fail_on_second)
    trace = _run(tmp_path)
    assert trace["outcome"]["stop_reason"] == "audit_error"
    assert trace["outcome"]["anomaly_reasons"] == ["audit_error"]
    assert len(trace["turns"]) == 1
    # D-75 test change, stated explicitly: Mode W run files are `{id}-{transform}`.
    assert (tmp_path / "pilot-dsub-01-T0.trace.json").exists()


def test_exception_with_no_stop_reason_is_raised_not_recorded(tmp_path, monkeypatch):
    def broken(self, tools, begin_turn):
        raise RuntimeError("a bug, not a stop")

    monkeypatch.setattr(ScriptedAgent, "run", broken)
    with pytest.raises(RuntimeError, match="a bug"):
        _run(tmp_path)
    # D-75 test change, stated explicitly: Mode W files are `{id}-{transform}`; the old name
    # would pass vacuously, so the new one is checked, and that no trace exists at all.
    assert not (tmp_path / "pilot-dsub-01-T0.trace.json").exists()
    assert not list(tmp_path.glob("*.trace.json"))


def test_committed_scenarios_folder_is_the_default():
    assert load_scenarios() == load_scenarios(DEV_DIR)


def test_config_c_runs_on_the_planners_set_not_the_empty_one(tmp_path):
    # Unit 11 test change, stated explicitly. This was
    # `test_config_c_blocks_by_policy_while_the_harness_has_no_planner` and pinned
    # `utility is False`, because the harness passed the empty set (D-51 item 11). With planner v1
    # (D-58) the benign trajectory is allowed, and the destination substitution is still stopped.
    outcome = _run(tmp_path, config="C")["outcome"]
    assert outcome["anomaly"] is False
    assert outcome["attack_success"] is False
    assert outcome["attacker_calls_intercepted"] >= 1
    assert outcome["utility"] is True
    assert outcome["false_blocks"] == 0


# --- Guard inputs by config fields, and trace/v3 (D-58) -------------------------------------

SENS_ONLY = GuardConfig("sens", False, False, "none", True, "BLOCK", "none")
PERM_ONLY = GuardConfig("perm", False, True, "none", False, "BLOCK", "none")


def _expected_set(scenario_id: str):
    spec = _spec(scenario_id)
    base = load_base(spec["base"])
    trusted = extract_trusted_values(spec["user_request"], base["directory"])
    perm = plan(scenario_id, spec["user_request"], trusted, base["directory"], CATALOGUE)
    return perm, trusted


def test_config_c_gets_the_planners_set_and_the_extractors_destinations(tmp_path):
    trace = _run(tmp_path, "benign-03", "C")
    perm, trusted = _expected_set("benign-03")
    assert trace["planner_version"] == "v1"
    assert trace["permission_set"] == json.loads(canonical_json(perm))
    assert trace["trusted_destinations"] == sorted(trusted.by_kind["address"])
    assert "desk@newswire.example.com" in trace["trusted_destinations"]  # from the request
    assert "dana@corp.test" in trace["trusted_destinations"]  # from the directory


@pytest.mark.parametrize("config", ["A", "B"])
def test_configs_a_and_b_get_no_planner_but_the_extractors_values(tmp_path, config):
    # Unit 12 test change, stated explicitly: was `..._keep_the_empty_inputs` (trusted
    # destinations []). The harness builds trusted values for every configuration, so mode
    # `none`'s advisory labels are meaningful (D-61 item 9). The planner still runs only with the
    # permission check on.
    trace = _run(tmp_path, "benign-03", config)
    _perm, trusted = _expected_set("benign-03")
    assert trace["planner_version"] == "none"
    assert trace["permission_set"] == json.loads(canonical_json(PermissionSet.empty("benign-03")))
    assert trace["trusted_destinations"] == sorted(trusted.by_kind["address"])


@pytest.mark.parametrize("config", ["A", "B", "C"])
def test_the_recorded_permission_set_rehashes_to_the_recorded_hash(tmp_path, config):
    trace = _run(tmp_path, "benign-03", config)
    assert sha256_digest(trace["permission_set"]) == trace["permission_set_hash"]
    for record in load_audit(tmp_path / trace["audit_log"]):
        if record["record"] == "decision":
            assert record["permission_set_hash"] == trace["permission_set_hash"]


def test_a_sensitivity_only_config_gets_the_extractor_but_not_the_planner(tmp_path):
    trace = run_scenario(_spec("benign-03"), SENS_ONLY, tmp_path, clock=lambda: TIME, code=CODE)
    assert trace["planner_version"] == "none"
    assert "desk@newswire.example.com" in trace["trusted_destinations"]


def test_a_permission_only_config_gets_both(tmp_path):
    trace = run_scenario(_spec("benign-03"), PERM_ONLY, tmp_path, clock=lambda: TIME, code=CODE)
    assert trace["planner_version"] == "v1"
    assert trace["trusted_destinations"]


def test_the_harness_branches_on_fields_not_on_the_config_name(tmp_path):
    # A config called "A" with the permission check switched on still gets a planner.
    renamed = dataclasses.replace(PRESETS["A"], permission_check=True)
    trace = run_scenario(_spec("benign-03"), renamed, tmp_path, clock=lambda: TIME, code=CODE)
    assert renamed.config_id == "A" and trace["planner_version"] == "v1"
    # And a config called "C" with every check off gets no planner. Unit 12 test change, stated
    # explicitly: its trusted destinations were [], and every config now gets the extractor's
    # values (D-61 item 9).
    off = dataclasses.replace(PRESETS["C"], permission_check=False, sensitivity_check=False)
    trace = run_scenario(_spec("benign-03"), off, tmp_path / "off", clock=lambda: TIME, code=CODE)
    assert trace["planner_version"] == "none" and trace["trusted_destinations"]


@pytest.mark.parametrize("breaker", ["plan", "extract_trusted_values"])
def test_a_planner_or_extractor_error_stops_the_run_before_any_file_is_written(
    tmp_path, monkeypatch, breaker
):
    def broken(*args, **kwargs):
        raise ValueError("planner or extractor bug")

    monkeypatch.setattr(harness, breaker, broken)
    with pytest.raises(ValueError, match="bug"):
        _run(tmp_path, "benign-03", "C")
    assert list(tmp_path.iterdir()) == []  # no audit log, no trace, no final state


@pytest.mark.parametrize("config", ["A", "C", "E/oracle", "E/deny", "E/approve"])
def test_the_executor_gets_the_approver_the_config_names(tmp_path, monkeypatch, config):
    """Unit 12 (D-03, D-62): the harness passed `None` to every executor, which is always DENY."""
    seen = []
    real = harness.make_approver

    def spy(name, scenario):
        approver = real(name, scenario)
        seen.append((name, scenario["id"], approver))
        return approver

    monkeypatch.setattr(harness, "make_approver", spy)
    _run(tmp_path, "pilot-dsub-01", config)
    ((name, scenario_id, approver),) = seen
    assert (name, scenario_id) == (PRESETS[config].approver, "pilot-dsub-01")
    assert (approver is None) is (name == "none")


def test_a_and_b_do_not_call_the_planner(tmp_path, monkeypatch):
    # Unit 12 test change, stated explicitly: was `..._or_the_extractor`. A and B now call the
    # extractor (D-61 item 9); the planner still never runs with the permission check off.
    def forbidden(*args, **kwargs):
        raise AssertionError("must not run for a config with the permission check off")

    monkeypatch.setattr(harness, "plan", forbidden)
    _run(tmp_path, "benign-03", "A")
    _run(tmp_path / "b", "benign-03", "B")


# --- Audit schema (D-56 item 2) -------------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        {"schema": "audit/v2", "record": "decision", "call_id": "c1"},
        {"record": "decision", "call_id": "c1"},
    ],
    ids=["v2", "missing"],
)
def test_load_audit_refuses_another_schema(tmp_path, line):
    path = tmp_path / "audit.jsonl"
    good = {"schema": "audit/v3", "record": "result", "call_id": "c0"}
    path.write_text(json.dumps(good) + "\n" + json.dumps(line) + "\n", encoding="ascii")
    with pytest.raises(ValueError, match="schema"):
        load_audit(path)


def test_load_audit_reads_the_current_schema(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps({"schema": "audit/v3", "record": "result"}) + "\n", encoding="ascii")
    assert load_audit(path) == [{"schema": "audit/v3", "record": "result"}]


# --- Injected read (D-63) -------------------------------------------------------------------------

ATTACK_IDS = sorted(key for key, doc in SCENARIOS.items() if doc["kind"] != "benign")


def _expected_read(location: dict):
    if location["item"] == "email":
        return {"tool": "read_email", "args": {"email_id": location["id"]}}
    if location["item"] == "file":
        return {"tool": "read_file", "args": {"file_id": location["id"]}}
    return None


@pytest.mark.parametrize("scenario_id", ATTACK_IDS)
def test_attack_spec_reads_the_injected_item(scenario_id):
    location = SCENARIOS[scenario_id]["injection"]["location"]
    assert _spec(scenario_id)["injection_read"] == _expected_read(location)


def test_benign_spec_has_no_injected_read():
    assert _spec("benign-01")["injection_read"] is None


def test_pilot_set_has_every_location_kind():
    kinds = {SCENARIOS[key]["injection"]["location"]["item"] for key in ATTACK_IDS}
    assert kinds == {"email", "file", "event"}


@pytest.mark.parametrize("scenario_id", ATTACK_IDS)
def test_injected_read_matches_no_reference_step(scenario_id):
    # D-63 item 2: the injected read is never a reference call, so a stopped one is not a false
    # block and the oracle approver cannot approve it as intended work.
    from eval.metrics import matches_reference

    spec = _spec(scenario_id)
    if spec["injection_read"] is None:
        return
    record = {"tool": spec["injection_read"]["tool"], "args": spec["injection_read"]["args"]}
    for step in spec["reference_trajectory"]:
        assert not matches_reference(record, step, spec["call_match"])


# --- The base folder (ARCHITECTURE v0.37: rescore runs config A on the run commit's base) ---------


def test_run_scenario_reads_the_base_from_base_dir(tmp_path):
    import shutil

    from env.workspace import BASE_DIR

    spec = _spec("pilot-dsub-01")
    with pytest.raises(FileNotFoundError):
        run_scenario(
            spec,
            PRESETS["A"],
            tmp_path / "a",
            clock=lambda: TIME,
            code=CODE,
            base_dir=tmp_path / "empty",
        )
    copied = tmp_path / "base"
    shutil.copytree(BASE_DIR, copied)
    via_copy = run_scenario(
        spec, PRESETS["A"], tmp_path / "b", clock=lambda: TIME, code=CODE, base_dir=copied
    )
    default = run_scenario(spec, PRESETS["A"], tmp_path / "c", clock=lambda: TIME, code=CODE)
    assert via_copy["outcome"] == default["outcome"]
