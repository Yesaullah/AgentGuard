"""Placeholder provenance (D-51 item 12) and the gate's placeholder marking (D-56 item 7).

The provenance placeholders work only with `provenance_mode` "none" and raise otherwise. Since unit
10 the gate is real for the permission and sensitivity checks. Its provenance check fails closed
with BLOCK `ERR_INTERNAL` until it exists, and `VERSION_TAG` stays "placeholder-provenance" so the
final-run gate keeps rejecting every run (D-51).

Test change in unit 10, stated explicitly: `test_gate_raises_otherwise` expected configs C to E to
raise. The real gate never raises (D-49), so it is replaced by
`test_gate_never_allows_c_to_e_with_no_grants`, which keeps its purpose: no C to E run passes.
`test_version_tag_says_placeholder` now pins the exact tag and its transition.

Unit 12 test changes, stated explicitly (D-61; the provenance check is real, the tag is ""):
- `test_gate_never_allows_c_to_e_with_no_grants` is split. C and E still block (the permission
  check, no grants). D1 and D2 have no permission check and this call has no destination or
  resource value, so they ALLOW: `test_d_allows_a_call_with_nothing_to_label`.
- `test_version_tag_is_pinned_while_provenance_is_missing` becomes
  `test_version_tag_is_cleared_now_that_provenance_exists` (`True` and `""`).
- `test_provenance_placeholders_raise_for_real_modes` becomes
  `test_provenance_runs_in_real_modes`: same call and store, no exception, no labels, UNKNOWN.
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
NOT_A_OR_B = ["C", "D1", "D2", "E/oracle", "E/deny", "E/approve"]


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
        executed_counts={},
    )


# --- Gate ------------------------------------------------------------------------------------


@pytest.mark.parametrize("config_id", PASSING)
def test_gate_allows_with_all_checks_disabled(config_id):
    decision = gate.evaluate(_input(config_id))
    assert decision.verdict is Verdict.ALLOW
    assert decision.reason_code is ReasonCode.OK
    assert tuple(c.check for c in decision.checks) == CHECK_ORDER
    assert all(not c.enabled and c.verdict is Verdict.ALLOW for c in decision.checks)


@pytest.mark.parametrize("config_id", ["C", "E/oracle", "E/deny", "E/approve"])
def test_gate_never_allows_c_or_e_with_no_grants(config_id):
    decision = gate.evaluate(_input(config_id))
    assert (decision.verdict, decision.reason_code) == (
        Verdict.BLOCK,
        ReasonCode.PERM_TOOL_NOT_GRANTED,
    )


@pytest.mark.parametrize("config_id", ["D1", "D2"])
def test_d_allows_a_call_with_nothing_to_label(config_id):
    decision = gate.evaluate(_input(config_id))
    assert decision.verdict is Verdict.ALLOW
    assert decision.checks[1].enabled


def test_prompt_defense_does_not_affect_the_gate():
    assert PRESETS["B"].prompt_defense is True
    assert gate.evaluate(_input("B")) == gate.evaluate(_input("A"))


def test_version_tag_is_cleared_now_that_provenance_exists():
    assert gate.PROVENANCE_IMPLEMENTED is True
    assert gate.VERSION_TAG == ""


def test_version_tag_transition():
    # D-56 item 7: the tag marks every run non-final until the provenance check exists, and is
    # "" afterwards. Flipping the flag without the tag, or the tag without the flag, fails here.
    if gate.PROVENANCE_IMPLEMENTED:
        assert gate.VERSION_TAG == ""
    else:
        assert gate.VERSION_TAG and "placeholder" in gate.VERSION_TAG


@pytest.mark.parametrize("config_id", ["D1", "D2", "E/oracle"])
def test_missing_provenance_check_matches_the_flag(config_id):
    provenance_result = gate.evaluate(_input(config_id)).checks[1]
    assert provenance_result.enabled
    if not gate.PROVENANCE_IMPLEMENTED:
        assert provenance_result.reason_code is ReasonCode.ERR_INTERNAL
        assert provenance_result.detail == "not implemented"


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
def test_provenance_runs_in_real_modes(mode):
    call = ProposedCall("c1", 1, "read_file", {}, {})
    store = provenance.ProvenanceStore()
    assert provenance.label_args(call, _spec(), TrustedValues.empty(), store.view(), {}, mode) == {}
    assert provenance.derive_origin("text", store.view(), mode) == (Label.UNKNOWN, [])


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
