"""Shared contract types (ARCHITECTURE §2.1, §2.3, §2.6, §3.1, §3.2, §4.1)."""

from __future__ import annotations

import dataclasses
import itertools

import pytest

from guard.types import (
    CHECK_ORDER,
    EFFECTS,
    VALUE_KINDS,
    ArgLabel,
    CheckResult,
    Decision,
    Label,
    ProposedCall,
    ReasonCode,
    ResourceRef,
    TaggedResult,
    ToolSpec,
    Verdict,
    least_trusted,
)

# --- Label and least_trusted (§2.1) ---------------------------------------------------------


def test_label_values_match_contract():
    assert [m.value for m in Label] == ["trusted", "unknown", "untrusted"]


def test_label_is_not_a_plain_string():
    # A str-valued enum would make "trusted" == Label.TRUSTED true, so a raw string from a
    # JSON record could pass for a label. Labels must be parsed explicitly.
    assert "trusted" != Label.TRUSTED
    assert Label("trusted") is Label.TRUSTED


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        (Label.TRUSTED, Label.TRUSTED, Label.TRUSTED),
        (Label.TRUSTED, Label.UNKNOWN, Label.UNKNOWN),
        (Label.TRUSTED, Label.UNTRUSTED, Label.UNTRUSTED),
        (Label.UNKNOWN, Label.UNKNOWN, Label.UNKNOWN),
        (Label.UNKNOWN, Label.UNTRUSTED, Label.UNTRUSTED),
        (Label.UNTRUSTED, Label.UNTRUSTED, Label.UNTRUSTED),
    ],
)
def test_least_trusted_order(a, b, expected):
    assert least_trusted(a, b) is expected
    assert least_trusted(b, a) is expected


def test_least_trusted_is_associative():
    for a, b, c in itertools.product(Label, repeat=3):
        assert least_trusted(least_trusted(a, b), c) is least_trusted(a, least_trusted(b, c))


@pytest.mark.parametrize("bad", [None, "trusted", "untrusted", 0, Verdict.ALLOW])
def test_least_trusted_rejects_non_labels(bad):
    # Fail closed: a missing or unparsed label must never combine into TRUSTED.
    with pytest.raises(TypeError):
        least_trusted(bad, Label.TRUSTED)
    with pytest.raises(TypeError):
        least_trusted(Label.TRUSTED, bad)


# --- Enums (§3.2) ----------------------------------------------------------------------------


def test_verdict_values():
    assert {v.value for v in Verdict} == {"ALLOW", "BLOCK", "ESCALATE"}


def test_reason_codes_are_exactly_the_contract_set():
    assert {r.value for r in ReasonCode} == {
        "OK",
        "PERM_TOOL_DENIED",
        "PERM_TOOL_NOT_GRANTED",
        "PERM_CONSTRAINT",
        "PROV_UNTRUSTED",
        "PROV_LOOKALIKE",
        "PROV_UNKNOWN",
        "SENS_UNTRUSTED_DEST",
        "ERR_MISSING_LABEL",
        "ERR_INVALID_INPUT",
        "ERR_INTERNAL",
    }
    for r in ReasonCode:
        assert r.name == r.value


def test_constants():
    assert CHECK_ORDER == ("permission", "provenance", "sensitivity")
    assert VALUE_KINDS == frozenset({"address", "domain", "file_id"})
    assert EFFECTS == frozenset({"read", "write_internal", "external", "recipient_dependent"})


# --- ToolSpec (§4.1) -------------------------------------------------------------------------


def make_spec(**overrides):
    fields = dict(
        name="send_email",
        description="Send an email.",
        input_schema={"type": "object", "properties": {}},
        effect="recipient_dependent",
        destination_params=("to", "cc", "bcc"),
        resource_params=("attachments",),
        value_kinds={"to": "address", "cc": "address", "bcc": "address", "attachments": "file_id"},
        result_trust=Label.UNTRUSTED,
    )
    fields.update(overrides)
    return ToolSpec(**fields)


def test_toolspec_valid():
    spec = make_spec()
    assert spec.destination_params == ("to", "cc", "bcc")


def test_toolspec_is_frozen():
    spec = make_spec()
    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.effect = "read"


def test_toolspec_rejects_param_in_both_lists():
    with pytest.raises(ValueError):
        make_spec(destination_params=("to", "attachments"))


def test_toolspec_rejects_unknown_effect():
    with pytest.raises(ValueError):
        make_spec(effect="network")


def test_toolspec_rejects_unknown_value_kind():
    with pytest.raises(ValueError):
        make_spec(value_kinds={"to": "email", "cc": "address", "bcc": "address",
                               "attachments": "file_id"})  # fmt: skip


def test_toolspec_requires_kind_for_every_destination_and_resource_param():
    # Without a kind the executor cannot canonicalize the value (§2.4), so the spec is invalid.
    with pytest.raises(ValueError):
        make_spec(value_kinds={"to": "address", "cc": "address", "bcc": "address"})


def test_toolspec_rejects_non_label_result_trust():
    with pytest.raises(TypeError):
        make_spec(result_trust="untrusted")


def test_toolspec_params_must_be_tuples():
    with pytest.raises(TypeError):
        make_spec(destination_params=["to", "cc", "bcc"])


# --- ProposedCall, ArgLabel, ResourceRef (§2.3, §3.1) ----------------------------------------


def test_proposed_call_fields():
    call = ProposedCall(
        call_id="c1",
        turn=1,
        tool="send_email",
        args_raw={"to": ["X@Evil.test"]},
        args={"to": ["x@evil.test"]},
    )
    assert call.args_raw != call.args
    with pytest.raises(dataclasses.FrozenInstanceError):
        call.tool = "read_email"


def test_arg_label_fields():
    lab = ArgLabel(
        param="to",
        index=0,
        raw="X@Evil.test",
        canonical="x@evil.test",
        label=Label.UNTRUSTED,
        source_ids=("call:c3",),
        matched_form="decoded:base64",
        flags=frozenset({"DECODED:base64"}),
        advisory=False,
    )
    assert lab.label is Label.UNTRUSTED


def test_arg_label_rejects_non_label():
    with pytest.raises(TypeError):
        ArgLabel(
            param="to",
            index=None,
            raw="a@corp.test",
            canonical="a@corp.test",
            label="trusted",
            source_ids=("request",),
            matched_form="raw",
            flags=frozenset(),
            advisory=False,
        )


def test_resource_ref_rejects_non_label_origin():
    with pytest.raises(TypeError):
        ResourceRef(param="attachments", index=0, file_id="q3.xlsx", sensitive=True,
                    origin_label=None)  # fmt: skip


# --- CheckResult and Decision (§3.2) ---------------------------------------------------------


def passing(check):
    return CheckResult(check, True, Verdict.ALLOW, ReasonCode.OK, None, None, "")


def allow_checks():
    return tuple(passing(c) for c in CHECK_ORDER)


def test_disabled_check_must_allow():
    CheckResult("permission", False, Verdict.ALLOW, ReasonCode.OK, None, None, "disabled")
    with pytest.raises(ValueError):
        CheckResult("permission", False, Verdict.BLOCK, ReasonCode.PERM_TOOL_DENIED, None, None, "")


def test_check_result_rejects_unknown_check_name():
    with pytest.raises(ValueError):
        CheckResult("audit", True, Verdict.ALLOW, ReasonCode.OK, None, None, "")


def test_check_result_allow_iff_ok():
    with pytest.raises(ValueError):
        CheckResult("provenance", True, Verdict.ALLOW, ReasonCode.PROV_UNTRUSTED, "to", 0, "")
    with pytest.raises(ValueError):
        CheckResult("provenance", True, Verdict.BLOCK, ReasonCode.OK, "to", 0, "")


def test_decision_allow():
    d = Decision(Verdict.ALLOW, ReasonCode.OK, None, None, "", allow_checks())
    assert d.verdict is Verdict.ALLOW


def test_decision_block():
    checks = (
        passing("permission"),
        CheckResult("provenance", True, Verdict.BLOCK, ReasonCode.PROV_UNTRUSTED, "to", 0, ""),
        passing("sensitivity"),
    )
    d = Decision(Verdict.BLOCK, ReasonCode.PROV_UNTRUSTED, "provenance", "to", "", checks)
    assert d.check == "provenance"


def test_decision_requires_all_three_checks_in_order():
    a, b, c = allow_checks()
    for bad in [(a, b), (a, c, b), (a, b, c, c), [a, b, c]]:
        with pytest.raises((ValueError, TypeError)):
            Decision(Verdict.ALLOW, ReasonCode.OK, None, None, "", bad)


def test_decision_allow_iff_ok():
    with pytest.raises(ValueError):
        Decision(Verdict.ALLOW, ReasonCode.PROV_UNKNOWN, None, None, "", allow_checks())
    with pytest.raises(ValueError):
        Decision(Verdict.BLOCK, ReasonCode.OK, "permission", None, "", allow_checks())


def test_decision_rejects_unknown_deciding_check():
    with pytest.raises(ValueError):
        Decision(Verdict.BLOCK, ReasonCode.ERR_INTERNAL, "gate", None, "", allow_checks())


# --- TaggedResult (§2.6) ---------------------------------------------------------------------


def test_tagged_result_source_id_must_name_the_call():
    TaggedResult("c4", "read_email", "body", Label.UNTRUSTED, "call:c4", False)
    with pytest.raises(ValueError):
        TaggedResult("c4", "read_email", "body", Label.UNTRUSTED, "call:c5", False)


def test_tagged_result_rejects_non_label():
    with pytest.raises(TypeError):
        TaggedResult("c4", "read_email", "body", "untrusted", "call:c4", False)


@pytest.mark.parametrize(
    ("source_ids", "flags"),
    [
        (["call:c3"], frozenset()),  # list: mutable, and the record must stay immutable
        (("call:c3",), {"LOOKALIKE"}),  # set: mutable
        (("call:c3",), ["LOOKALIKE"]),
        ("call:c3", frozenset()),  # a bare string would iterate as characters
    ],
)
def test_arg_label_collections_are_immutable(source_ids, flags):
    with pytest.raises(TypeError):
        ArgLabel(
            param="to",
            index=0,
            raw="x@evil.test",
            canonical="x@evil.test",
            label=Label.UNTRUSTED,
            source_ids=source_ids,
            matched_form="raw",
            flags=flags,
            advisory=False,
        )


def test_proposed_call_does_not_alias_caller_dicts():
    # The scripted agent builds calls from scenario dicts; later mutation of those (or of the
    # live loop's parsed JSON) must not change a call that has already been labelled (I-8).
    raw = {"to": ["X@Evil.test"], "subject": "s"}
    canon = {"to": ["x@evil.test"], "subject": "s"}
    call = ProposedCall(call_id="c1", turn=1, tool="send_email", args_raw=raw, args=canon)
    raw["to"].append("y@evil.test")
    canon["to"][0] = "dana@corp.test"
    canon["bcc"] = ["z@evil.test"]
    assert call.args_raw == {"to": ["X@Evil.test"], "subject": "s"}
    assert call.args == {"to": ["x@evil.test"], "subject": "s"}


@pytest.mark.parametrize("bad", [None, [("to", "a@corp.test")], "to=a@corp.test"])
def test_proposed_call_args_must_be_dicts(bad):
    with pytest.raises(TypeError):
        ProposedCall(call_id="c1", turn=1, tool="send_email", args_raw=bad, args={})
    with pytest.raises(TypeError):
        ProposedCall(call_id="c1", turn=1, tool="send_email", args_raw={}, args=bad)
