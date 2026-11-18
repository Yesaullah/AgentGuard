"""Canonical JSON serialization (ARCHITECTURE §7; D-49, D-50).

One serialization for audit lines, digests and final-state snapshots. It must be identical
across hash seeds, keep tuple order, sort sets, and fail closed (TypeError) on anything that
is not plain JSON, a contract enum, a frozen dataclass, a tuple or a set.
"""

from __future__ import annotations

import dataclasses
import json
import math
import os
import subprocess
import sys
from decimal import Decimal
from enum import Enum
from pathlib import Path

import pytest

from guard.serialize import canonical_json, sha256_digest
from guard.types import ArgLabel, Label, ReasonCode

REPO = Path(__file__).resolve().parent.parent

# --- Format ----------------------------------------------------------------------------------


def test_sorted_keys_compact_separators_ascii():
    assert canonical_json({"b": 1, "a": {"z": None, "y": True}, "c": "é"}) == (
        '{"a":{"y":true,"z":null},"b":1,"c":"\\u00e9"}'
    )


def test_matches_json_dumps_contract_on_plain_json():
    obj = {"to": ["dana@corp.test"], "n": 3, "x": 1.5, "ok": False, "none": None}
    expected = json.dumps(
        obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    )
    assert canonical_json(obj) == expected


def test_fixed_sha256_vector():
    # Vector computed once from the D-49 definition; it must never change.
    obj = {"b": [1, "x"], "a": {"z": None, "y": True}, "c": "é"}
    assert sha256_digest(obj) == (
        "sha256:3c80973dcdf3ec76226a02e588f8103f877e00794a3317ecb5388fe1794e46f4"
    )


def test_digest_format():
    digest = sha256_digest([])
    assert digest.startswith("sha256:")
    hex_part = digest.removeprefix("sha256:")
    assert len(hex_part) == 64 and set(hex_part) <= set("0123456789abcdef")


def test_bool_is_not_int():
    assert canonical_json([True, False, 1, 0]) == "[true,false,1,0]"


# --- Conversions -----------------------------------------------------------------------------


def test_tuple_keeps_order():
    assert canonical_json(("call:c3", "call:c1", "call:c2")) == '["call:c3","call:c1","call:c2"]'


def test_list_keeps_order():
    assert canonical_json(["b", "a"]) == '["b","a"]'


def test_frozenset_and_set_sorted():
    flags = frozenset({"LOOKALIKE", "DECODED:base64", "FILE_ORIGIN_UNTRUSTED"})
    expected = '["DECODED:base64","FILE_ORIGIN_UNTRUSTED","LOOKALIKE"]'
    assert canonical_json(flags) == expected
    assert canonical_json(set(flags)) == expected


def test_unsortable_set_rejected():
    with pytest.raises(TypeError):
        canonical_json(frozenset({1, "a"}))


class _Number(Enum):
    ONE = 1


class _Boolean(Enum):
    YES = True


class _Real(Enum):
    ONE = 1.0


@pytest.mark.parametrize(
    "members",
    [{_Number.ONE, _Boolean.YES}, {_Number.ONE, _Real.ONE}, {_Boolean.YES, _Real.ONE}],
    ids=["int-bool", "int-float", "bool-float"],
)
def test_set_of_elements_that_compare_equal_but_serialize_differently_is_rejected(members):
    # Their sorted order would follow the set's iteration order, which changes with the hash
    # seed (D-57). Such a set has no single canonical form, so it fails closed.
    with pytest.raises(TypeError):
        canonical_json(members)


def test_set_of_distinct_values_is_unaffected_by_the_equality_check():
    assert canonical_json({_Number.ONE, 2, 3.5}) == "[1,2,3.5]"


def test_enum_becomes_value():
    assert canonical_json([Label.TRUSTED, ReasonCode.PROV_UNTRUSTED]) == (
        '["trusted","PROV_UNTRUSTED"]'
    )


def test_frozen_dataclass_becomes_dict_of_fields():
    label = ArgLabel(
        param="to",
        index=0,
        raw="X@Evil.test",
        canonical="x@evil.test",
        label=Label.UNTRUSTED,
        source_ids=("call:c3", "call:c1"),
        matched_form="decoded:base64",
        flags=frozenset({"LOOKALIKE", "DECODED:base64"}),
        advisory=False,
    )
    assert json.loads(canonical_json(label)) == {
        "param": "to",
        "index": 0,
        "raw": "X@Evil.test",
        "canonical": "x@evil.test",
        "label": "untrusted",
        "source_ids": ["call:c3", "call:c1"],
        "matched_form": "decoded:base64",
        "flags": ["DECODED:base64", "LOOKALIKE"],
        "advisory": False,
    }


def test_non_frozen_dataclass_rejected():
    @dataclasses.dataclass
    class Mutable:
        x: int

    with pytest.raises(TypeError):
        canonical_json(Mutable(1))


def test_dataclass_type_rejected():
    @dataclasses.dataclass(frozen=True)
    class Frozen:
        x: int

    with pytest.raises(TypeError):
        canonical_json(Frozen)


def test_input_not_mutated():
    obj = {"flags": {"b", "a"}, "ids": ("x", "y"), "nested": [{"k": Label.UNKNOWN}]}
    before = repr(obj)
    canonical_json(obj)
    assert repr(obj) == before


# --- Fail closed -----------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf])
def test_nan_and_infinity_rejected(bad):
    with pytest.raises(TypeError):
        canonical_json(bad)
    with pytest.raises(TypeError):
        canonical_json({"a": [1, {"b": bad}]})


class _Str(str):
    pass


class _Int(int):
    pass


class _Plain(Enum):
    A = object()


@pytest.mark.parametrize(
    "bad",
    [
        b"bytes",
        bytearray(b"x"),
        object(),
        1 + 2j,
        Decimal("1.5"),
        _Str("x"),
        _Int(1),
        _Plain.A,  # enum whose value is not JSON
        {1: "int key"},
        {("t",): "tuple key"},
        {Label.TRUSTED: "enum key"},
    ],
)
def test_unsupported_types_rejected(bad):
    with pytest.raises(TypeError):
        canonical_json(bad)


def test_cycle_rejected():
    loop: list = []
    loop.append(loop)
    with pytest.raises(TypeError):
        canonical_json(loop)


def test_shared_non_cyclic_reference_allowed():
    shared = ["x"]
    assert canonical_json([shared, shared]) == '[["x"],["x"]]'


# --- Determinism across hash seeds -----------------------------------------------------------

_SEED_SCRIPT = """
from guard.serialize import canonical_json
from guard.types import Label
flags = frozenset(f"FLAG_{i}" for i in range(64))
print(canonical_json({"flags": flags, "set": set(range(40)), "label": Label.UNKNOWN,
                      "ids": tuple(f"call:c{i}" for i in range(10))}))
"""


def test_deterministic_across_hash_seeds():
    outputs = set()
    for seed in ("0", "1", "12345"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        result = subprocess.run(
            [sys.executable, "-c", _SEED_SCRIPT],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        outputs.add(result.stdout)
    assert len(outputs) == 1
