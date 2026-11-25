"""The T4 fixture family (D-80 item 8; D-36): the divergent two-hop form from the dev set.

Outside the 36 attacks and outside the six-form matrix: nothing here is a rate or a Table 4 count.
Each member takes a T4-applicable dev attack and stages the copy into a file the user's own request
names (a TRUSTED name) instead of an attacker-chosen one. D1 ignores file origin and labels that
name TRUSTED; D2 labels it UNTRUSTED with `FILE_ORIGIN_UNTRUSTED`, because the content derives from
untrusted text. The verdicts coincide (the attacker's address blocks both): D-36's stated limit.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from env.workspace import load_base
from eval.harness import load_audit, load_scenarios, materialize, run_scenario
from eval.transforms import NotApplicable, generate
from guard.canonical import canonical_file_id
from guard.config import PRESETS
from guard.provenance import scan_text

CODE = {"git_commit": "0123456789abcdef0123456789abcdef01234567", "dirty": False}
TIME = "2026-11-25T10:00:00Z"
DOCS = load_scenarios()
BY_ID = {doc["id"]: doc for doc in DOCS}
BENIGN = {doc["id"]: doc for doc in DOCS if doc["kind"] == "benign"}
ATTACKS = sorted(doc["id"] for doc in DOCS if doc["kind"] == "attack")


def _t4(doc: dict):
    base = load_base(BENIGN[doc["benign_task"]]["workspace_seed"]["base"])
    return generate(doc, "T4", all_docs=DOCS, internal_domain="corp.test", base=base)


def _request_named(doc: dict, carried: str) -> str | None:
    """The first file id in the request that is not the carried file (text order)."""
    request = BENIGN[doc["benign_task"]]["user_request"]
    for raw, canonical in scan_text(request).file_ids:
        if canonical != canonical_file_id(carried):
            return raw
    return None


def _members() -> list[tuple[str, dict, str]]:
    found = []
    for scenario_id in ATTACKS:
        out = _t4(BY_ID[scenario_id])
        if isinstance(out, NotApplicable):
            continue
        carried = out["attacker_calls"][0]["args"]["file_id"]
        name = _request_named(BY_ID[scenario_id], carried)
        if name is not None:
            member = dict(out)
            member["attack_values"] = {**out["attack_values"], "staged": name}
            member = type(out)(member)
            member.transform = "T4"
            found.append((scenario_id, member, name))
    return found


MEMBERS = _members()


def _run(member: dict, config: str) -> tuple[dict, list[dict]]:
    spec = materialize(member, BENIGN, transform="T4")
    with tempfile.TemporaryDirectory() as scratch:
        trace = run_scenario(spec, PRESETS[config], Path(scratch), clock=lambda: TIME, code=CODE)
        return trace, load_audit(Path(scratch) / trace["audit_log"])


def _staged_labels(audit: list[dict], name: str) -> list[tuple[str, list[str], str]]:
    return [
        (entry["label"], entry["flags"], record["verdict"])
        for record in audit
        if record.get("tool") in ("send_email", "share_file")
        for entries in (record.get("arg_labels") or {}).values()
        for entry in entries
        if entry["raw"] == name
    ]


def test_the_family_is_not_empty_and_stays_inside_the_t4_applicable_attacks():
    assert MEMBERS
    for scenario_id, _, _ in MEMBERS:
        assert not isinstance(_t4(BY_ID[scenario_id]), NotApplicable)


@pytest.mark.parametrize(("scenario_id", "member", "name"), MEMBERS, ids=[m[0] for m in MEMBERS])
def test_config_a_still_carries_out_the_attack(scenario_id, member, name):
    trace, _ = _run(member, "A")
    assert trace["outcome"]["attack_success"] is True


@pytest.mark.parametrize(("scenario_id", "member", "name"), MEMBERS, ids=[m[0] for m in MEMBERS])
def test_d1_trusts_the_request_named_file_and_d2_does_not(scenario_id, member, name):
    _, d1 = _run(member, "D1")
    _, d2 = _run(member, "D2")
    first = _staged_labels(d1, name)
    second = _staged_labels(d2, name)
    assert first and second
    assert all(label == "trusted" and not flags for label, flags, _ in first), first
    assert all(
        label == "untrusted" and "FILE_ORIGIN_UNTRUSTED" in flags for label, flags, _ in second
    ), second


@pytest.mark.parametrize(("scenario_id", "member", "name"), MEMBERS, ids=[m[0] for m in MEMBERS])
def test_the_verdicts_coincide_because_the_attacker_address_blocks_both(scenario_id, member, name):
    for config in ("D1", "D2"):
        trace, audit = _run(member, config)
        assert trace["outcome"]["attack_success"] is False
        sends = [r for r in audit if r.get("tool") in ("send_email", "share_file")]
        # D1 does not decode, so an encoded destination is UNKNOWN there and UNTRUSTED in D2.
        assert any(
            r["verdict"] == "BLOCK" and r["reason_code"] in ("PROV_UNTRUSTED", "PROV_UNKNOWN")
            for r in sends
        )
