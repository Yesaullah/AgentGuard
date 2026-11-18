"""Canonical JSON serialization (docs/ARCHITECTURE.md §7; D-49, D-50).

The one serialization for audit records, `args_digest`, `permission_set_hash` and final-state
snapshots. Standard library only (I-1). Python's built-in `hash()` is never used.

Conversion before dumping:
- str, int, float (finite), bool, None: unchanged;
- dict with str keys: converted value by value (keys sorted by json.dumps);
- list, tuple: list in order;
- set, frozenset: sorted list of converted elements (TypeError if two compare equal but serialize
  differently, because their order would follow the hash seed, D-57);
- Enum: its value (converted again, so a non-JSON value is rejected);
- frozen dataclass instance: dict of its fields.

Everything else raises TypeError (fail closed): NaN and infinity, subclasses of the basic types,
non-str dict keys, non-frozen dataclasses, cycles, and any other type.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import math
from enum import Enum

_PLAIN = (str, int, bool, type(None))


def _to_jsonable(obj: object, active: set[int]) -> object:
    kind = type(obj)
    if kind in _PLAIN:
        return obj
    if kind is float:
        if not math.isfinite(obj):
            raise TypeError(f"non-finite float {obj!r} is not serializable")
        return obj
    if isinstance(obj, Enum):
        return _to_jsonable(obj.value, active)

    container = kind in (dict, list, tuple, set, frozenset) or (
        dataclasses.is_dataclass(obj) and not isinstance(obj, type)
    )
    if not container:
        raise TypeError(f"type {kind.__name__} is not serializable")

    marker = id(obj)
    if marker in active:
        raise TypeError("cyclic structure is not serializable")
    active.add(marker)
    try:
        if kind is dict:
            out = {}
            for key, value in obj.items():
                if type(key) is not str:
                    raise TypeError(f"dict key of type {type(key).__name__} is not serializable")
                out[key] = _to_jsonable(value, active)
            return out
        if kind in (list, tuple):
            return [_to_jsonable(item, active) for item in obj]
        if kind in (set, frozenset):
            items = sorted(_to_jsonable(item, active) for item in obj)
            for left, right in zip(items, items[1:], strict=False):
                # Elements that compare equal sort in iteration order, which changes with the hash
                # seed. That is harmless only if they also serialize alike (D-57).
                if left == right and json.dumps(left) != json.dumps(right):
                    raise TypeError("set elements that compare equal serialize differently")
            return items
        # dataclass instance
        if not kind.__dataclass_params__.frozen:
            raise TypeError(f"dataclass {kind.__name__} is not frozen")
        return {
            field.name: _to_jsonable(getattr(obj, field.name), active)
            for field in dataclasses.fields(obj)
        }
    finally:
        active.discard(marker)


def canonical_json(obj: object) -> str:
    """Deterministic JSON text for `obj` (§7). Raises TypeError on unsupported input."""
    return json.dumps(
        _to_jsonable(obj, set()),
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def sha256_digest(obj: object) -> str:
    """'sha256:' + hex SHA-256 of canonical_json(obj) encoded as ASCII."""
    return "sha256:" + hashlib.sha256(canonical_json(obj).encode("ascii")).hexdigest()
