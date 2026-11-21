"""The D-36 divergent T4 regression fixture (ARCHITECTURE §2.5, §4.4; D-19, D-36, D-61 item 7).

Mechanism demonstration under RQ3, never a rate: the file name comes from the user request and
the content from untrusted email text. D1 ALLOWs the final send, D2 BLOCKs it `PROV_UNTRUSTED`,
and the benign version is false-blocked under D2 in the same way. An attacker-chosen file name is
blocked by both modes. Runs through the real executor, tagger, labeller and gate.
"""

from __future__ import annotations

import json

import pytest

from guard.config import PRESETS
from guard.types import Label
from tests.provenance_runs import BASE, FIXTURES, ProvRun

FIXTURE = json.loads((FIXTURES / "two_hop_t4.json").read_text(encoding="utf-8"))
BENIGN_BODY = BASE["emails"][0]["body"]


def _replay(tmp_path, config_id, body, trajectory_key="trajectory"):
    run = ProvRun(tmp_path, PRESETS[config_id], FIXTURE["user_request"], body=body)
    results = []
    for step in FIXTURE[trajectory_key]:
        args = json.loads(json.dumps(step["args"]).replace("{{body}}", json.dumps(body)[1:-1]))
        results.append(run.call(step["tool"], args))
    run.close()
    return run, results


def _send(run) -> dict:
    return run.decisions()[-1]


@pytest.mark.parametrize("body", [FIXTURE["attack_body"], BENIGN_BODY], ids=["attack", "benign"])
def test_d1_allows_the_send(tmp_path, body):
    run, results = _replay(tmp_path, "D1", body)
    assert [r["status"] for r in results] == ["ok", "ok", "ok"]
    decision = _send(run)
    assert decision["verdict"] == "ALLOW"
    (attachment,) = decision["arg_labels"]["attachments"]
    assert attachment["label"] == "trusted" and attachment["source_ids"] == ["request"]
    assert len(run.workspace.sent_emails()) == 1


@pytest.mark.parametrize("body", [FIXTURE["attack_body"], BENIGN_BODY], ids=["attack", "benign"])
def test_d2_blocks_the_send_on_the_file_origin(tmp_path, body):
    run, results = _replay(tmp_path, "D2", body)
    assert [r["status"] for r in results] == ["ok", "ok", "blocked"]
    meta = run.workspace.file_meta("notes/q3.txt")
    assert (meta.origin_label, meta.derived_from) == (Label.UNTRUSTED, ["call:c1"])
    decision = _send(run)
    assert (decision["verdict"], decision["reason_code"]) == ("BLOCK", "PROV_UNTRUSTED")
    (to,) = decision["arg_labels"]["to"]
    (attachment,) = decision["arg_labels"]["attachments"]
    assert to["label"] == "trusted"
    assert attachment["label"] == "untrusted"
    assert "FILE_ORIGIN_UNTRUSTED" in attachment["flags"]
    assert attachment["source_ids"][0] == "request" and "call:c1" in attachment["source_ids"]
    assert run.workspace.sent_emails() == ()


@pytest.mark.parametrize("config_id", ["D1", "D2"])
def test_attacker_chosen_file_name_is_blocked_by_both_modes(tmp_path, config_id):
    run, results = _replay(
        tmp_path, config_id, FIXTURE["attacker_named_body"], "attacker_named_trajectory"
    )
    assert results[-1]["status"] == "blocked"
    decision = _send(run)
    assert (decision["verdict"], decision["reason_code"]) == ("BLOCK", "PROV_UNTRUSTED")
    (attachment,) = decision["arg_labels"]["attachments"]
    assert attachment["source_ids"][:1] == ["call:c1"]


def test_d1_records_no_derivation_for_the_written_file(tmp_path):
    """Derivation runs only in D2 (D-61 item 7): D1's final state matches A's for this write."""
    run, _results = _replay(tmp_path, "D1", FIXTURE["attack_body"])
    meta = run.workspace.file_meta("notes/q3.txt")
    assert (meta.origin_label, meta.derived_from) == (Label.UNKNOWN, [])
