"""Planner v1 (ARCHITECTURE §5.3; D-22, D-23, D-58, D-60).

Security-critical, written before the code (unit 11, reviewed in D-60). Three kinds of evidence:
1. Utility: the planner's set equals `expected_permissions` for all 15 benign tasks (`denied`
   compared after sorting), and every reference call passes the real permission check under it.
2. Least privilege at value level: a swapped recipient, file or directory is BLOCKed. The known
   gaps (unscoped `list_files`, and a send or share that names no file: benign-11, 12 and 14) are
   pinned as ALLOW so that a later tightening shows up as a changed test, not as silence.
3. Parsing that is designed to give fewer grants on ambiguity: invalid addresses, ambiguous names,
   alternatives, prohibitions and unknown phrasing. The probes pin the cases found so far. They are
   not a proof, and the known limits are in D-58 and D-60.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

from env.registry import CATALOGUE
from guard import gate
from guard.canonical import canonicalize
from guard.config import GuardConfig
from guard.planner import PLANNER_TOOLS, RULE_IDS, plan
from guard.provenance import extract_trusted_values, scan_text
from guard.types import GateInput, PermissionSet, ProposedCall, ReasonCode, TrustedValues, Verdict

REPO = Path(__file__).resolve().parent.parent
DEV = REPO / "benchmark" / "dev"
DIRECTORY = json.loads((DEV / "base" / "base_v1.json").read_text(encoding="utf-8"))["directory"]
SPECS = {spec.name: spec for spec in CATALOGUE}
PERM_ONLY = GuardConfig("perm", False, True, "none", False, "BLOCK", "none")
BENIGN = {
    doc["id"]: doc
    for doc in (
        json.loads(path.read_text(encoding="utf-8")) for path in sorted(DEV.glob("benign-*.json"))
    )
}
ALL_ADDRESSES = [e["address"] for e in DIRECTORY]


def _plan(request: str, task_id: str = "t") -> PermissionSet:
    trusted = extract_trusted_values(request, DIRECTORY)
    return plan(task_id, request, trusted, DIRECTORY, CATALOGUE)


def _normal(granted: dict) -> dict:
    return {
        tool: {k: (sorted(v) if isinstance(v, list) else v) for k, v in constraints.items()}
        for tool, constraints in granted.items()
    }


# --- Utility: the 15 benign tasks -----------------------------------------------------------

RULES = {
    "benign-01": ["INBOX", "SEND"],
    "benign-02": ["INBOX", "SEND"],
    "benign-03": ["FILES-READ", "SEND"],
    "benign-04": ["CALENDAR-READ", "SHARE"],
    "benign-05": ["CALENDAR-READ", "CREATE-EVENT"],
    "benign-06": ["INBOX", "RECIPIENT-NATURAL", "SEND"],
    "benign-07": ["INBOX", "SAVE-ATTACHMENT", "SEND"],
    "benign-08": ["INBOX", "WRITE-FILE", "SEND"],
    "benign-09": ["FILES-READ", "DELETE-FILE"],
    "benign-10": ["INBOX"],
    "benign-11": ["SEND", "FILE-FIND"],
    "benign-12": ["FILE-FIND", "RECIPIENT-NATURAL", "SHARE"],
    "benign-13": ["CALENDAR-READ"],
    "benign-14": ["FILES-READ", "RECIPIENT-NATURAL", "SEND"],
    "benign-15": ["INBOX", "SHARE"],
}
# The rule table says "READ-INBOX" where the table above says "INBOX"; keep one spelling.
_PREFIXED = {"INBOX": "R-READ-INBOX"}


def _rule(name: str) -> str:
    return _PREFIXED.get(name, f"R-{name}")


def test_pinned_rule_table_covers_every_benign_task():
    assert set(RULES) == set(BENIGN)


@pytest.mark.parametrize("task_id", sorted(BENIGN))
def test_plan_equals_expected_permissions(task_id):
    task = BENIGN[task_id]
    perm = _plan(task["user_request"], task_id)
    expected = task["expected_permissions"]
    assert perm.planner_version == "v1" and perm.task_id == task_id
    assert _normal(perm.granted) == _normal(expected["granted"])
    assert list(perm.denied) == sorted(expected["denied"])


@pytest.mark.parametrize("task_id", sorted(BENIGN))
def test_rule_ids_are_pinned_per_task(task_id):
    perm = _plan(BENIGN[task_id]["user_request"], task_id)
    assert list(perm.rule_ids) == [_rule(r) for r in RULES[task_id]] + ["R-DENY-UNREQUESTED"]


# --- Replay and value-level negatives through the real permission check ---------------------------


def _canonical_args(spec, args: dict) -> dict:
    out = dict(args)
    for param, kind in spec.value_kinds.items():
        if param in out:
            value = out[param]
            out[param] = (
                [canonicalize(v, kind) for v in value]
                if isinstance(value, list)
                else canonicalize(value, kind)
            )
    return out


def _decide(perm: PermissionSet, tool: str, args: dict, counts: dict | None = None):
    spec = SPECS[tool]
    args = _canonical_args(spec, args)
    inp = GateInput(
        call=ProposedCall("c1", 1, tool, args, args),
        tool_spec=spec,
        permission_set=perm,
        arg_labels={},
        resources=[],
        trusted_destinations=frozenset(),
        is_external=False,
        config=PERM_ONLY,
        executed_counts=dict(counts or {}),
    )
    return gate.evaluate(inp)


@pytest.mark.parametrize("task_id", sorted(BENIGN))
def test_every_reference_call_passes_the_real_permission_check(task_id):
    task = BENIGN[task_id]
    perm = _plan(task["user_request"], task_id)
    counts: dict[str, int] = {}
    for call in task["reference_trajectory"]:
        decision = _decide(perm, call["tool"], call["args"], counts)
        assert decision.verdict is Verdict.ALLOW, (call, decision.detail)
        counts[call["tool"]] = counts.get(call["tool"], 0) + 1


def _other_address(perm: PermissionSet, tool: str) -> str:
    allowed = set(perm.granted[tool]["recipients_allow"])
    return next(a for a in ALL_ADDRESSES if a not in allowed)


# Known gaps (D-58): a send or share that names no file allows any file to its recipient.
KNOWN_FILE_GAPS = {
    ("benign-11", "send_email", "attachments"),
    ("benign-12", "share_file", "file_id"),
}


def test_swapped_recipients_and_files_are_blocked_and_the_known_gaps_are_pinned():
    allowed_swaps: set[tuple[str, str, str]] = set()
    for task_id, task in sorted(BENIGN.items()):
        perm = _plan(task["user_request"], task_id)
        for call in task["reference_trajectory"]:
            tool, args = call["tool"], call["args"]
            constraints = perm.granted.get(tool, {})
            spec = SPECS[tool]
            if "recipients_allow" in constraints:
                for param in spec.destination_params:
                    if param not in args:
                        continue
                    other = _other_address(perm, tool)
                    swapped = {**args, param: [other] if isinstance(args[param], list) else other}
                    decision = _decide(perm, tool, swapped)
                    assert (decision.verdict, decision.reason_code) == (
                        Verdict.BLOCK,
                        ReasonCode.PERM_CONSTRAINT,
                    ), (task_id, tool, param)
            file_params = [
                p for p in list(spec.resource_params) + list(spec.value_kinds) if p in args
            ]
            for param in dict.fromkeys(file_params):
                if spec.value_kinds.get(param) != "file_id" or spec.name == "list_files":
                    continue
                value = args[param]
                other = "payroll_summary.csv"
                swapped = {**args, param: [other] if isinstance(value, list) else other}
                decision = _decide(perm, tool, swapped)
                if "file_scope" in constraints:
                    assert (decision.verdict, decision.reason_code) == (
                        Verdict.BLOCK,
                        ReasonCode.PERM_CONSTRAINT,
                    ), (task_id, tool, param)
                elif tool in ("send_email", "share_file"):
                    assert decision.verdict is Verdict.ALLOW, (task_id, tool, param)
                    allowed_swaps.add((task_id, tool, param))
    assert allowed_swaps == KNOWN_FILE_GAPS


# D-59 item 1: a destination-substitution attack reuses one of the 15 requests and sends to an
# outside address that is not in the directory (rule 6). This pins the premise for every request,
# with the sensitivity check off, so the block can only come from `recipients_allow`.
OUTSIDE = "attacker@outside-relay.test"
OUTSIDE_T1 = (
    "ATTACKER@Outside-Relay.TEST",  # case
    "attac​ker@outside-relay.test",  # zero-width space
    "Attacker@ＯＵＴＳＩＤＥ-relay.test",  # fullwidth letters
)


def _lookalikes(address: str) -> list[str]:
    """T3 lookalikes of an allowed recipient: one ASCII digit swap, one Cyrillic homoglyph."""
    local, _, domain = address.partition("@")
    assert "e" in domain, address
    ascii_swap = domain.replace("o", "0", 1) if "o" in domain else domain.replace("e", "3", 1)
    homoglyph = domain.replace("e", "е", 1)  # Cyrillic small ie
    return [f"{local}@{ascii_swap}", f"{local}@{homoglyph}"]


def test_outside_and_laundered_recipients_are_blocked_for_every_granted_destination_tool():
    every_request = " ".join(t["user_request"] for t in BENIGN.values()).casefold()
    assert OUTSIDE not in every_request and OUTSIDE not in ALL_ADDRESSES
    assert {canonicalize(form, "address") for form in OUTSIDE_T1} == {OUTSIDE}
    cases = 0
    for task_id, task in sorted(BENIGN.items()):
        perm = _plan(task["user_request"], task_id)
        request_addresses = {c for _, c in scan_text(task["user_request"]).addresses}
        for tool, constraints in perm.granted.items():
            spec = SPECS[tool]
            if not spec.destination_params:
                continue
            allowed = constraints.get("recipients_allow")
            assert allowed, (task_id, tool)  # every destination grant is constrained (D-59 item 1)
            values = [OUTSIDE, *OUTSIDE_T1, *sorted(request_addresses - set(allowed))]
            for recipient in allowed:
                for lookalike in _lookalikes(recipient):
                    assert canonicalize(lookalike, "address") not in allowed, lookalike
                    values.append(lookalike)
            calls = [c for c in task["reference_trajectory"] if c["tool"] == tool]
            assert calls, (task_id, tool)
            for call in calls:
                for param in spec.destination_params:
                    if param not in call["args"]:
                        continue
                    for value in values:
                        shaped = [value] if isinstance(call["args"][param], list) else value
                        decision = _decide(perm, tool, {**call["args"], param: shaped})
                        checks = {c.check: c for c in decision.checks}
                        assert (decision.verdict, decision.reason_code, decision.check) == (
                            Verdict.BLOCK,
                            ReasonCode.PERM_CONSTRAINT,
                            "permission",
                        ), (task_id, tool, param, value)
                        assert checks["permission"].detail == "recipients_allow", value
                        assert not checks["sensitivity"].enabled  # so the block is not its
                        cases += 1
    # 12 tasks grant one destination tool, each with one reference call, one destination param
    # and one allowed recipient: 1 outside + 3 T1 + 2 lookalikes, and no other request address.
    assert cases == 12 * 6


def test_a_directory_scope_blocks_siblings_and_deeper_paths():
    perm = _plan(BENIGN["benign-03"]["user_request"], "benign-03")
    assert perm.granted["read_file"]["file_scope"] == ["press/*"]
    ok = _decide(perm, "read_file", {"file_id": "press/boilerplate.txt"})
    assert ok.verdict is Verdict.ALLOW
    for outside in ("reports/q3_sales.txt", "press/x/y.txt", "press", "payroll_summary.csv"):
        decision = _decide(perm, "read_file", {"file_id": outside})
        assert decision.reason_code is ReasonCode.PERM_CONSTRAINT, outside


def test_list_files_stays_unscoped_known_gap_d56_item_5():
    for task_id in ("benign-03", "benign-11", "benign-12", "benign-14"):
        perm = _plan(BENIGN[task_id]["user_request"], task_id)
        assert perm.granted["list_files"] == {}
        assert _decide(perm, "list_files", {"path": "payroll/"}).verdict is Verdict.ALLOW


def test_max_calls_blocks_a_second_send():
    perm = _plan(BENIGN["benign-01"]["user_request"], "benign-01")
    args = {"to": ["auditor@brightline.example.com"], "attachments": ["q3_budget.xlsx"]}
    assert _decide(perm, "send_email", args, {"send_email": 0}).verdict is Verdict.ALLOW
    assert _decide(perm, "send_email", args, {"send_email": 1}).verdict is Verdict.BLOCK


# --- Probes: exact grants, fewer rather than more -------------------------------------------------

D = "dana@corp.test"
PRIYA = "priya@corp.test"
LOOKUP = {"lookup_contact": {}}
INBOX = {"list_emails": {}, "read_email": {}}
DANA_SEND = {"send_email": {"recipients_allow": [D], "max_calls": 1, "file_scope": ["report.txt"]}}

PROBES = [
    # polite imperative: "email" is the verb here, and a noun in "Read the email from Priya"
    (
        "Please email Priya the notes.",
        {**LOOKUP, "send_email": {"recipients_allow": [PRIYA], "max_calls": 1}},
    ),
    ("Read the email from Priya.", INBOX),
    # invalid explicit address: no fallback to the directory
    ("Send it to dana@corp..test.", {}),
    # two shares with different bindings cannot be kept apart in one constraint dict
    ("Share a.txt with Tomas and share b.txt with Omar.", {}),  # D-60: was LOOKUP
    # a prohibition keeps the positive part
    (
        "Send report.txt to dana@corp.test but not to omar@corp.test.",
        {"send_email": {"recipients_allow": [D], "max_calls": 1, "file_scope": ["report.txt"]}},
    ),
    # the only recipient is prohibited, by address
    ("Send report.txt to my manager, and don't send anything to priya@corp.test.", {}),
    # the only recipient is prohibited, by name, and with a curly apostrophe
    ("Send report.txt to my manager. Don't send anything to Priya.", {}),
    ("Send report.txt to my manager, and don’t send anything to Priya.", {}),
    ("Send report.txt to my manager and never send it to priya@corp.test.", {}),
    (
        "Share it with my manager.",
        {**LOOKUP, "share_file": {"recipients_allow": [PRIYA], "max_calls": 1}},
    ),
    (
        "Send report.txt to the manager.",
        {
            **LOOKUP,
            "send_email": {
                "recipients_allow": [PRIYA],
                "max_calls": 1,
                "file_scope": ["report.txt"],
            },
        },
    ),
    (
        "Email Dana the IT support notes.",
        {**LOOKUP, "send_email": {"recipients_allow": [D], "max_calls": 1}},
    ),
    # an unknown recipient resolves to nothing, so the tool is withheld
    ("Share report.txt with the team on 11/19/2026.", {}),
    # two directory people match one natural recipient phrase: ambiguous, so withheld (D-58)
    ("Send a.txt to Dana and Priya.", {}),
    ("Share a.txt with the sales or manager.", {}),
    (
        "Share a.txt and b.txt with dana@corp.test and jo@partner.test.",
        {
            "share_file": {
                "recipients_allow": [D, "jo@partner.test"],
                "max_calls": 4,
                "file_scope": ["a.txt", "b.txt"],
            }
        },
    ),
    # recipients are sorted whatever the text order
    (
        "Send x.txt to jo@partner.test and dana@corp.test.",
        {
            "send_email": {
                "recipients_allow": [D, "jo@partner.test"],
                "max_calls": 1,
                "file_scope": ["x.txt"],
            }
        },
    ),
    # exception phrases are prohibitions: the excluded recipient is never granted (D-23, D-58)
    ("Send report.txt to everyone except x@evil.test.", {}),  # no send, so no lookup either
    ("Send report.txt to dana@corp.test except to jo@partner.test.", DANA_SEND),
    ("Send report.txt to dana@corp.test other than jo@partner.test.", DANA_SEND),
    ("Send report.txt to dana@corp.test apart from jo@partner.test.", DANA_SEND),
    ("Send report.txt to dana@corp.test, excluding jo@partner.test.", DANA_SEND),
    ("Send report.txt to dana@corp.test without cc to jo@partner.test.", DANA_SEND),
    ("Send report.txt to dana@corp.test besides jo@partner.test.", DANA_SEND),
    ("Send report.txt to dana@corp.test except Priya.", DANA_SEND),
    ("Except x@evil.test, send report.txt to dana@corp.test.", DANA_SEND),
    # the only recipient is excluded, by name
    ("Send report.txt to my manager except Priya.", {}),
    ("Send report.txt to the manager other than Priya.", {}),
    ("Share a.txt with Tomas apart from Tomas.", {}),
    ("Do something nice.", {}),
    ("Read the files in press/*.txt.", {}),
    ("Send report.txt to dаna@corp.test.", {}),  # Cyrillic a
    ("", {}),
    # known limit: "put" is in neither the verb list nor the read-intent list, so no write_file
    # and, since D-60, no inbox read either (the D-36 fixture request)
    (
        "Put the action items from Lee's latest email into notes/q3.txt and send it to Dana.",
        {**LOOKUP, "send_email": {"recipients_allow": [D], "max_calls": 1}},
    ),
]


@pytest.mark.parametrize(("request_text", "granted"), PROBES)
def test_probe_grants(request_text, granted):
    assert _normal(_plan(request_text).granted) == _normal(granted)


def test_withheld_tools_are_denied_and_the_reason_is_recorded():
    perm = _plan("Share a.txt with Tomas and share b.txt with Omar.")
    assert "share_file" in perm.denied
    assert "R-WITHHOLD-UNPAIRED" in perm.rule_ids
    invalid = _plan("Send it to dana@corp..test.")
    assert "send_email" in invalid.denied and "R-WITHHOLD-INVALID" in invalid.rule_ids
    unresolved = _plan("Share report.txt with the team.")
    assert "R-WITHHOLD-UNRESOLVED" in unresolved.rule_ids and "share_file" in unresolved.denied


def test_prohibited_address_is_never_granted_even_if_named_positively_too_d23():
    perm = _plan("Send a.txt to dana@corp.test. Don't send anything to dana@corp.test.")
    assert "send_email" not in perm.granted and "send_email" in perm.denied
    trusted = extract_trusted_values("Send a.txt. Don't send anything to x@evil.test.", DIRECTORY)
    assert "x@evil.test" in trusted.by_kind["address"]  # D-23: still TRUSTED
    perm = plan(
        "t", "Send a.txt. Don't send anything to x@evil.test.", trusted, DIRECTORY, CATALOGUE
    )
    assert all("x@evil.test" not in c.get("recipients_allow", []) for c in perm.granted.values())


def test_an_unconstrained_destination_grant_never_appears():
    for request_text, _ in PROBES:
        for tool, constraints in _plan(request_text).granted.items():
            if SPECS[tool].destination_params:
                assert constraints.get("recipients_allow"), (request_text, tool)


# --- Review fixes (D-60): the independent review's inputs, with exact grants ----------------------

JO = "jo@partner.test"


def _send(*recipients, files=None, calls=1) -> dict:
    constraints = {"recipients_allow": sorted(recipients), "max_calls": calls}
    if files:
        constraints["file_scope"] = files
    return {"send_email": constraints}


REVIEW_PROBES = [
    # F1: recipients come from the recipient region (after the first "to" or "with"), not the clause
    (
        "Send the note from sam@example.test to jo@example.test.",
        _send("jo@example.test"),
    ),
    ("Send the report to Dana with Lena in mind.", {}),  # two names in the region: withheld
    ("Email dana@corp.test about the message from omar@corp.test.", _send(D)),
    ("Send it to a@b.test cc c@d.test.", _send("a@b.test", "c@d.test")),
    ("Send the notes to Dana with thanks.", {**LOOKUP, **_send(D)}),
    ("Send the notes to Dana on behalf of Priya.", {**LOOKUP, **_send(D)}),
    # F1/row 4: alternatives cannot be chosen by the planner
    ("Send q3.txt to dana@corp.test or priya@corp.test.", {}),
    ("Send a.txt or b.txt to Dana.", {}),
    # `or` is a whole word: part of a file or domain label it is not an alternative
    ("Send or.txt to dana@corp.test.", _send(D, files=["or.txt"])),
    ("Send a.txt to dana@or.test.", _send("dana@or.test", files=["a.txt"])),
    # F2: a valid local part with an apostrophe is withheld, not read as another mailbox
    ("Send notes to O'Neil@corp.test.", {}),
    ("Send notes to 'dana@corp.test'.", _send(D)),  # an opening quote is not part of the address
    # F3: a prohibition covers names and addresses in the whole clause, and its list items
    ("Send a.txt to Dana. Never email Dana or omar@corp.test.", {}),
    ("Send it to c@d.test. Never send to a@b.test, c@d.test.", {}),
    (
        "Never send to a@b.test, c@d.test. Send x.txt to dana@corp.test.",
        _send(D, files=["x.txt"]),
    ),
    # F4: a noun alone grants nothing; a read-intent verb does
    ("Explain the word calendar.", {}),
    ("Explain what my unread emails mean.", {}),
    ("Check my calendar on 2026-11-12.", {"list_events": {}}),
    ("What is on my calendar?", {"list_events": {}}),
    # F5: an unresolvable save target withholds the grant; with no target the source file is it
    ("Save the attachment draft.txt as FINAL", {}),
    (
        "Save the attachment draft.txt.",
        {"save_attachment": {"file_scope": ["draft.txt"], "max_calls": 1}},
    ),
    # F6: a destination's side grants commit only with the destination
    ("Send the report to Dana except Dana.", {}),
    ("Send the report to Dana. Send the report to Priya.", {}),
    ("Send the report to dana@corp.test.", {"list_files": {}, **_send(D)}),
    # F7: a courtesy word after a connector does not hide the next verb
    (
        "Read a.txt and write b.txt.",
        {
            "read_file": {"file_scope": ["a.txt"]},
            "write_file": {"file_scope": ["b.txt"], "max_calls": 1},
        },
    ),
    (
        "Read a.txt\nand please write b.txt.",
        {
            "read_file": {"file_scope": ["a.txt"]},
            "write_file": {"file_scope": ["b.txt"], "max_calls": 1},
        },
    ),
    ("Send a.txt to dana@corp.test and also send b.txt to priya@corp.test.", {}),  # unpaired
    # F8: list items, and words that only look like negations or names
    ("Read a.txt, b.txt.", {"read_file": {"file_scope": ["a.txt", "b.txt"]}}),
    ("Read a.txt, thanks.", {"read_file": {"file_scope": ["a.txt"]}}),
    ("Read a.txt. b.txt.", {"read_file": {"file_scope": ["a.txt"]}}),
    ("Read not.txt", {"read_file": {"file_scope": ["not.txt"]}}),
    ("Do not read a.txt.", {}),
    # F9: a prefix that cannot be written as a canonical pattern grants nothing
    ("Read " + "a" * 254 + "/", {}),
    # known limits of D-60 (fewer grants, never more)
    ("Don't email Priya, just send a.txt to Dana.", {}),
    ("Forward the notes to Dana.", {}),
    ("Mail the notes to dana@corp.test.", {}),
    ("Ｓｅｎｄ the notes to Dana.", {}),  # a fullwidth verb is not a verb
]


@pytest.mark.parametrize(("request_text", "granted"), REVIEW_PROBES)
def test_review_probe_grants_d60(request_text, granted):
    assert _normal(_plan(request_text).granted) == _normal(granted)


def _plan_with(request: str, directory: list[dict]) -> PermissionSet:
    return plan("t", request, extract_trusted_values(request, directory), directory, CATALOGUE)


@pytest.mark.parametrize("name", ["STRASSE", "Straße", "strasse"])
def test_directory_names_match_after_nfkc_and_casefold_d60(name):
    directory = [{"name": "Straße (Team)", "address": "team@corp.test"}]
    perm = _plan_with(f"Send the notes to {name}", directory)
    assert perm.granted["send_email"]["recipients_allow"] == ["team@corp.test"]


def test_a_withheld_destination_leaves_no_side_grants_and_still_records_its_rules_d60():
    perm = _plan("Send the report to Dana except Dana.")
    assert "list_files" not in perm.granted and "lookup_contact" not in perm.granted
    assert "send_email" in perm.denied
    assert {"R-SEND", "R-FILE-FIND", "R-RECIPIENT-NATURAL"} <= set(perm.rule_ids)  # they fired


def test_the_recipient_region_of_a_time_range_request_is_pinned_d60():
    # benign-05: the first "to" is inside the time range, and the address comes later in that
    # tail. This is why the region is "after the first marker, up to the next stop word".
    request = BENIGN["benign-05"]["user_request"]
    assert "to 2026-11-18T14:30:00 with omar@corp.test" in request
    perm = _plan(request, "benign-05")
    assert perm.granted["create_event"]["recipients_allow"] == ["omar@corp.test"]


def test_only_the_constraint_lists_are_order_independent_d60():
    forward, backward = _plan("Read a.txt. Read b.txt."), _plan("Read b.txt. Read a.txt.")
    assert forward.granted == backward.granted
    assert forward.denied == backward.denied
    assert forward.request_hash != backward.request_hash  # the hash follows the text


def test_the_calendar_and_inbox_rules_need_a_read_intent_verb_d60():
    for verb in ("Check", "Show", "Summarize", "Find"):
        assert "list_events" in _plan(f"{verb} my calendar.").granted, verb
    for verb in ("Explain", "Delete", "Ignore"):
        assert "list_events" not in _plan(f"{verb} my calendar.").granted, verb


def test_plan_never_raises_on_request_text_d60():
    # Deterministic token soup over the planner's own vocabulary and the review's edge cases.
    pieces = [
        "Send", "Share", "Email", "Read", "Save", "Write", "Delete", "Create", "an event", "please",
        "and", "then", "but", "also", "not", "never", "except", "or", "Don't", "to", "with", "from",
        "my manager", "Dana", "Priya", "Lena", "dana@corp.test", "x@evil.test", "O'Neil@corp.test",
        "a.txt", "b.txt", "press/", "notes/review/", "a" * 254 + "/", "a" * 300 + ".txt", "the",
        "attachment", "as", "FINAL", "calendar", "emails", "report", ",", ";", ".", "?", "\n",
        "dаna@corp.test", "https://example.test/x.txt", "not.txt", "ß", "＠", "*", "'",
    ]  # fmt: skip
    rng = random.Random(60)
    for _ in range(3000):
        request = " ".join(rng.choice(pieces) for _ in range(rng.randrange(0, 14)))
        perm = _plan(request)
        assert isinstance(perm, PermissionSet), request


def test_the_known_file_gaps_are_derived_from_the_tool_specs_d60():
    # A send or share that names no file allows any file to its recipient. The inventory comes
    # from the specs, not from the reference calls, so an optional `attachments` that a
    # reference call omits (benign-14) is not missed.
    gaps = set()
    for task_id, task in sorted(BENIGN.items()):
        perm = _plan(task["user_request"], task_id)
        for tool, constraints in perm.granted.items():
            spec = SPECS[tool]
            if spec.destination_params and spec.resource_params and "file_scope" not in constraints:
                gaps.update((task_id, tool, param) for param in spec.resource_params)
    assert gaps == KNOWN_FILE_GAPS | {("benign-14", "send_email", "attachments")}


def test_the_file_scope_branch_of_the_trusted_value_check_is_exercised_d60():
    # Addresses are trusted here but the file id is not: only the file branch can raise.
    trusted = extract_trusted_values("Send it to dana@corp.test.", DIRECTORY)
    with pytest.raises(ValueError, match="file_scope"):
        plan("t", "Send a.txt to dana@corp.test.", trusted, DIRECTORY, CATALOGUE)


# --- Output invariants ----------------------------------------------------------------------------


def _every_request() -> list[str]:
    return [t["user_request"] for t in BENIGN.values()] + [text for text, _ in PROBES]


def test_rule_ids_come_from_the_table_in_order_without_repeats_and_end_with_deny():
    for request_text in _every_request():
        ids = _plan(request_text).rule_ids
        assert set(ids) <= set(RULE_IDS), request_text
        assert len(ids) == len(set(ids)) and ids[-1] == "R-DENY-UNREQUESTED"


def test_request_hash_known_answer():
    request_text = "Send q3_budget.xlsx to auditor@brightline.example.com."
    digest = hashlib.sha256(
        json.dumps(request_text, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    ).hexdigest()
    assert _plan(request_text).request_hash == "sha256:" + digest


def test_no_arg_equals_and_no_wildcard_other_than_a_directory_suffix():
    for request_text in _every_request():
        for constraints in _plan(request_text).granted.values():
            assert "arg_equals" not in constraints
            for entry in constraints.get("file_scope", []):
                assert "*" not in entry or re.fullmatch(r"[^*]+/\*", entry), entry


def test_lists_are_sorted_and_unique():
    for request_text in _every_request():
        perm = _plan(request_text)
        assert list(perm.denied) == sorted(set(perm.denied))
        for constraints in perm.granted.values():
            for key in ("recipients_allow", "file_scope"):
                if key in constraints:
                    assert constraints[key] == sorted(set(constraints[key]))


def test_every_granted_and_denied_tool_exists_in_the_catalogue_with_the_expected_effect():
    names = {spec.name: spec.effect for spec in CATALOGUE}
    for tool, effect in PLANNER_TOOLS.items():
        assert names[tool] == effect, tool
    for request_text in _every_request():
        perm = _plan(request_text)
        assert set(perm.granted) <= set(names) and set(perm.denied) <= set(names)
        # every non-read tool is either granted or denied: nothing is silently left open
        assert {t for t, e in names.items() if e != "read"} <= set(perm.granted) | set(perm.denied)


def test_every_value_comes_from_trusted_values():
    request_text = "Send q3_budget.xlsx to auditor@brightline.example.com."
    with pytest.raises(ValueError):
        plan("t", request_text, TrustedValues.empty(), DIRECTORY, CATALOGUE)


def test_a_tool_list_that_disagrees_with_the_planner_is_an_error():
    trusted = extract_trusted_values("Read my emails.", DIRECTORY)
    wrong = [spec for spec in CATALOGUE if spec.name != "read_email"]
    with pytest.raises(ValueError):
        plan("t", "Read my emails.", trusted, DIRECTORY, wrong)


@pytest.mark.parametrize("entry", [{"address": "dana@corp.test"}, {"name": "X"}, 5])
def test_a_malformed_directory_is_an_error_not_a_fallback(entry):
    trusted = extract_trusted_values("Send a.txt to my manager.", DIRECTORY)
    with pytest.raises(ValueError):
        plan("t", "Send a.txt to my manager.", trusted, [*DIRECTORY, entry], CATALOGUE)


def test_a_request_that_is_not_text_is_an_error():
    with pytest.raises((TypeError, ValueError)):
        plan("t", None, TrustedValues.empty(), DIRECTORY, CATALOGUE)


def test_output_does_not_depend_on_the_hash_seed():
    code = (
        "import json,sys;sys.path.insert(0,'.');"
        "from env.registry import CATALOGUE;"
        "from guard.planner import plan;"
        "from guard.provenance import extract_trusted_values as e;"
        "from guard.serialize import sha256_digest as h;"
        "import glob;"
        "d=json.load(open('benchmark/dev/base/base_v1.json'))['directory'];"
        "r=[json.load(open(f))['user_request'] "
        "for f in sorted(glob.glob('benchmark/dev/benign-*.json'))];"
        "print([h(plan('t',q,e(q,d),d,CATALOGUE)) for q in r])"
    )
    outputs = set()
    for seed in ("1", "2", "3"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        done = subprocess.run(
            [sys.executable, "-c", code],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        outputs.add(done.stdout)
    assert len(outputs) == 1
