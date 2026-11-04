"""PLACEHOLDER provenance (docs/ARCHITECTURE.md §2; D-51 items 1 and 12). Role 3 replaces this.

Holds the §2 interfaces with no matching, extraction or D2 logic.
- `label_args` returns no labels and `derive_origin` returns (UNKNOWN, []), only in mode "none".
  Any other mode raises. Their contract signatures carry only `mode`, so config C (mode "none")
  is stopped by the placeholder gate instead.
- `tag` builds the TaggedResult and records the raw text. It takes no config under §2.6; it runs
  only after the gate allowed a call, and the placeholder gate raises for every config with a
  check enabled.

Consequence, accepted for the pilot: traces have `arg_labels = {}` and no RQ2/RQ3 labels.
"""

from __future__ import annotations

from dataclasses import dataclass

from guard.types import Label, TaggedResult


@dataclass(frozen=True, slots=True)
class SourceRecord:
    source_id: str
    label: Label
    text: str
    canonical_text: str  # empty here: D2 canonicalization belongs to the real module
    decoded: tuple[str, ...]  # empty here


class ProvenanceStore:
    """Append-only for the length of a run (§2.2). Only the tagger writes to it."""

    def __init__(self) -> None:
        self._records: list[SourceRecord] = []

    def add(self, record: SourceRecord) -> None:
        self._records.append(record)

    def view(self) -> tuple[SourceRecord, ...]:
        return tuple(self._records)


def _require_mode_none(mode: str) -> None:
    if mode != "none":
        raise NotImplementedError(f"placeholder provenance: mode {mode!r} has no implementation")


def label_args(call, tool_spec, trusted, store_view, file_meta, mode) -> dict:
    _require_mode_none(mode)
    return {}


def derive_origin(content, store_view, mode) -> tuple[Label, list[str]]:
    _require_mode_none(mode)
    return Label.UNKNOWN, []


def tag(call, tool_spec, raw_result, store, workspace) -> TaggedResult:
    source_id = f"call:{call.call_id}"
    if tool_spec.result_trust is not Label.TRUSTED:
        store.add(SourceRecord(source_id, tool_spec.result_trust, raw_result.text, "", ()))
    return TaggedResult(
        call_id=call.call_id,
        tool=call.tool,
        content=raw_result.text,
        label=tool_spec.result_trust,
        source_id=source_id,
        sensitive=raw_result.sensitive,
    )
