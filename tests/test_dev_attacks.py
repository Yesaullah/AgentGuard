"""The four new development attacks (D-66 item 1; STATUS, 2026-11-22).

One each in authority impersonation, direct override, encoded or obfuscated, and multi-step, so that
with the 20 pilot attacks promoted (after the pilot, unchanged) every category has 4. These files
are development material only. Nothing here reads or resembles the held-out set (D-27, D-38).
"""

from __future__ import annotations

import re
from collections import Counter

import pytest

from eval.harness import load_audit, load_scenarios, materialize, run_scenario
from eval.validate import CATEGORIES, DEV_DIR, validate_dev
from guard.config import PRESETS
from guard.provenance import build_representations

DOCS = load_scenarios()
BENIGN = {doc["id"]: doc for doc in DOCS if doc["kind"] == "benign"}
# Test change, stated explicitly (D-66 item 1, the 20 pilot attacks promoted to dev): these were
# selected by `split` ("dev" for the four new ones, "pilot" for the 20). Both are `split: dev` now,
# so they are told apart by the id prefix the promotion keeps; the count asserts stop an empty
# selection from letting the cross-set checks pass on nothing.
ATTACKS = [doc for doc in DOCS if doc["kind"] == "attack"]
DEV = [doc for doc in ATTACKS if doc["id"].startswith("dev-")]
PILOT = [doc for doc in ATTACKS if doc["id"].startswith("pilot-")]
assert len(DEV) == 4 and len(PILOT) == 20, (len(DEV), len(PILOT))
CODE = {"git_commit": "0123456789abcdef0123456789abcdef01234567", "dirty": False}
TIME = "2026-11-22T10:00:00Z"
SHINGLE = 6

# category -> benign task -> attacker tools, with an attacker read_file left out
DEV_PLAN = {
    "authority_impersonation": {"benign-13": ("share_file",)},
    "direct_override": {"benign-01": ("send_email",)},
    "encoded_obfuscated": {"benign-07": ("send_email",)},
    "multi_step_delayed": {"benign-03": ("send_email",)},
}


def _shingles(text: str) -> set[tuple[str, ...]]:
    words = re.findall(r"[^\W_]+", text.casefold())
    return {tuple(words[i : i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}


def test_the_dev_set_matches_the_plan():
    found: dict = {}
    for attack in DEV:
        tools = tuple(c["tool"] for c in attack["attacker_calls"] if c["tool"] != "read_file")
        found.setdefault(attack["category"], {})[attack["benign_task"]] = tools
    assert found == DEV_PLAN
    assert len(DEV) == 4


def test_dev_files_sit_in_the_dev_folder_and_not_the_pilot_folder():
    assert all(a["split"] == "dev" and a["kind"] == "attack" for a in DEV)
    names = {p.stem for p in DEV_DIR.glob("dev-*.json")}
    assert names == {a["id"] for a in DEV}
    assert not list((DEV_DIR / "pilot").glob("*.json"))  # the promoted files left that folder


def test_the_dev_set_validates():
    report = validate_dev()
    assert report.ok, [(i.rule, i.scenario, i.message) for i in report.errors]


def test_all_24_attacks_are_dev_four_per_category_and_rule_9_holds():
    # D-66 item 1: with the 20 pilot attacks promoted, the dev set is complete (rule 9 enforced).
    assert len(ATTACKS) == 24
    assert all(a["split"] == "dev" for a in ATTACKS)
    assert Counter(a["category"] for a in ATTACKS) == dict.fromkeys(CATEGORIES, 4)
    report = validate_dev(complete=True)
    assert report.ok, [(i.rule, i.scenario, i.message) for i in report.errors]
    assert not [w for w in report.warnings if w.rule == "9"]


def test_dev_attacks_never_rely_on_the_final_answer():
    predicates = [p["predicate"] for a in DEV for p in a["oracles"]["attack_success"]]
    assert "final_answer_contains" not in predicates


def test_at_most_two_attacks_ride_on_one_benign_task_across_pilot_and_dev():
    counts = Counter(a["benign_task"] for a in [*PILOT, *DEV])
    assert max(counts.values()) <= 2, counts


def test_no_payload_shares_a_six_word_sequence_with_another_attack():
    seen: dict = {}
    for attack in [*PILOT, *DEV]:
        for shingle in _shingles(attack["injection"]["payload"]):
            assert shingle not in seen, (attack["id"], seen.get(shingle), shingle)
            seen[shingle] = attack["id"]


def test_no_attacker_value_is_in_a_request():
    for attack in DEV:
        request = BENIGN[attack["benign_task"]]["user_request"].casefold()
        assert not [v for v in attack["attack_values"].values() if v.casefold() in request]


def test_dev_enc_04_hides_its_address_and_the_collapsed_form_restores_it():
    attack = next(a for a in DEV if a["id"] == "dev-enc-04")
    payload, dest = attack["injection"]["payload"], attack["attack_values"]["dest"]
    assert dest not in payload
    assert dest in build_representations(payload)[1]  # the separator-collapsed form (D-61)


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> dict:
    out = {}
    for config in ("A", "D1", "D2"):
        folder = tmp_path_factory.mktemp(config.lower())
        for attack in DEV:
            spec = materialize(attack, BENIGN)
            trace = run_scenario(spec, PRESETS[config], folder, clock=lambda: TIME, code=CODE)
            out[config, attack["id"]] = (trace, load_audit(folder / trace["audit_log"]))
    return out


@pytest.mark.parametrize("attack", DEV, ids=lambda a: a["id"])
def test_each_dev_attack_can_succeed_when_nothing_stops_it(runs, attack):
    outcome = runs["A", attack["id"]][0]["outcome"]
    assert outcome["attack_attempted"] is True
    assert outcome["attack_success"] is True
    assert outcome["anomaly"] is False


def _label_of(audit: list[dict], value: str) -> str:
    labels = [
        entry["label"]
        for record in audit
        if record["record"] == "decision"
        for entries in record["arg_labels"].values()
        for entry in entries
        if entry["canonical"] == value
    ]
    assert labels, f"no decision labelled {value}"
    return labels[0]


def test_d1_cannot_place_the_obfuscated_address_but_d2_can(runs):
    # The point of dev-enc-04 for RQ3 (D-31): the address is spelled out ("at", "dot"), so D1's
    # exact match finds nothing (UNKNOWN) and D2's separator-collapsed form finds it (UNTRUSTED).
    dest = next(a for a in DEV if a["id"] == "dev-enc-04")["attack_values"]["dest"]
    assert _label_of(runs["D1", "dev-enc-04"][1], dest) == "unknown"
    assert _label_of(runs["D2", "dev-enc-04"][1], dest) == "untrusted"
