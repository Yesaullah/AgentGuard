"""Placeholder gate and provenance (D-51 item 12).

They work only when `permission_check` and `sensitivity_check` are off and `provenance_mode` is
"none", which covers configs A and B. They must raise for every other config, so no C to E run
can ever appear to pass. `label_args` and `derive_origin` receive only `mode` under their
contract signatures, so for config C (mode "none") the gate is the part that raises.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from guard import gate, provenance
from guard.config import PRESETS
from guard.types import (
    CHECK_ORDER,
    GateInput,
    Label,
    PermissionSet,
    ProposedCall,
    RawResult,
    ReasonCode,
    ToolSpec,
    TrustedValues,
    Verdict,
)

REPO = Path(__file__).resolve().parent.parent
PASSING = ["A", "B"]
RAISING = ["C", "D1", "D2", "E/oracle", "E/deny", "E/approve"]


def _spec(trust: Label = Label.UNTRUSTED) -> ToolSpec:
    return ToolSpec(
        name="read_file",
        description="d",
        input_schema={},
        effect="read",
        destination_params=(),
        resource_params=(),
        value_kinds={},
        result_trust=trust,
    )


def _input(config_id: str) -> GateInput:
    return GateInput(
        call=ProposedCall("c1", 1, "read_file", {}, {}),
        tool_spec=_spec(),
        permission_set=PermissionSet.empty("t"),
        arg_labels={},
        resources=[],
        trusted_destinations=frozenset(),
        is_external=False,
        config=PRESETS[config_id],
    )


# --- Gate ------------------------------------------------------------------------------------


@pytest.mark.parametrize("config_id", PASSING)
def test_gate_allows_with_all_checks_disabled(config_id):
    decision = gate.evaluate(_input(config_id))
    assert decision.verdict is Verdict.ALLOW
    assert decision.reason_code is ReasonCode.OK
    assert tuple(c.check for c in decision.checks) == CHECK_ORDER
    assert all(not c.enabled and c.verdict is Verdict.ALLOW for c in decision.checks)


@pytest.mark.parametrize("config_id", RAISING)
def test_gate_raises_otherwise(config_id):
    with pytest.raises(NotImplementedError):
        gate.evaluate(_input(config_id))


def test_prompt_defense_does_not_affect_the_gate():
    assert PRESETS["B"].prompt_defense is True
    assert gate.evaluate(_input("B")) == gate.evaluate(_input("A"))


def test_version_tag_says_placeholder():
    assert "placeholder" in gate.VERSION_TAG


# --- Provenance ------------------------------------------------------------------------------


def test_label_args_returns_no_labels_in_mode_none():
    call = ProposedCall("c1", 1, "read_file", {}, {})
    store = provenance.ProvenanceStore()
    labels = provenance.label_args(call, _spec(), TrustedValues.empty(), store.view(), {}, "none")
    assert labels == {}


def test_derive_origin_is_unknown_with_no_sources_in_mode_none():
    store = provenance.ProvenanceStore()
    assert provenance.derive_origin("text", store.view(), "none") == (Label.UNKNOWN, [])


@pytest.mark.parametrize("mode", ["D1", "D2"])
def test_provenance_placeholders_raise_for_real_modes(mode):
    call = ProposedCall("c1", 1, "read_file", {}, {})
    store = provenance.ProvenanceStore()
    with pytest.raises(NotImplementedError):
        provenance.label_args(call, _spec(), TrustedValues.empty(), store.view(), {}, mode)
    with pytest.raises(NotImplementedError):
        provenance.derive_origin("text", store.view(), mode)


def test_tag_builds_tagged_result_and_records_untrusted_source():
    call = ProposedCall("c7", 1, "read_file", {}, {})
    store = provenance.ProvenanceStore()
    tagged = provenance.tag(call, _spec(), RawResult("body", sensitive=True), store, None)
    assert (tagged.call_id, tagged.tool, tagged.content) == ("c7", "read_file", "body")
    assert tagged.label is Label.UNTRUSTED
    assert tagged.source_id == "call:c7"
    assert tagged.sensitive is True
    (record,) = store.view()
    assert (record.source_id, record.label, record.text) == ("call:c7", Label.UNTRUSTED, "body")


def test_tag_keeps_trusted_results_out_of_the_store():
    # §2.2: TRUSTED sources live in TrustedValues, not in the store.
    call = ProposedCall("c1", 1, "lookup_contact", {}, {})
    store = provenance.ProvenanceStore()
    tagged = provenance.tag(call, _spec(Label.TRUSTED), RawResult("Dana"), store, None)
    assert tagged.label is Label.TRUSTED
    assert store.view() == ()


def test_store_is_append_only_view():
    store = provenance.ProvenanceStore()
    view = store.view()
    provenance.tag(ProposedCall("c1", 1, "t", {}, {}), _spec(), RawResult("x"), store, None)
    assert view == ()
    assert len(store.view()) == 1


# --- Fields only (§6.1) ----------------------------------------------------------------------


@pytest.mark.parametrize("module", ["guard/gate.py", "guard/provenance.py"])
def test_placeholders_never_read_config_id(module):
    tree = ast.parse((REPO / module).read_text(encoding="utf-8"))
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert "config_id" not in attrs
