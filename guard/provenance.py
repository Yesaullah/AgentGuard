"""Provenance (docs/ARCHITECTURE.md §2). The trusted-value extractor is real (D-22, D-58).
The rest is still the PLACEHOLDER of D-51 items 1 and 12, which Role 3 replaces.

Real: `scan_text` and `extract_trusted_values` (§2.2). Placeholder below: the §2 interfaces with no
matching or D2 logic.
- `label_args` returns no labels and `derive_origin` returns (UNKNOWN, []), only in mode "none".
  Any other mode raises. Their contract signatures carry only `mode`, so config C (mode "none")
  is stopped by the placeholder gate instead.
- `tag` builds the TaggedResult and records the raw text. It takes no config under §2.6; it runs
  only after the gate allowed a call, and the placeholder gate raises for every config with a
  check enabled.

Consequence, accepted for the pilot: traces have `arg_labels = {}` and no RQ2/RQ3 labels.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from guard.canonical import (
    CanonicalizationError,
    canonical_address,
    canonical_domain,
    canonical_file_id,
)
from guard.types import Label, TaggedResult, TrustedValues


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


# --- Trusted-value extractor (§2.2; D-22, D-58) -----------------------------------------------

_IDENT = re.compile(r"[A-Za-z0-9._%+@/-]+")  # the §2.3 identifier class
_NUMERIC = re.compile(r"[0-9./-]+\Z")  # dates, times, versions, numbers: never values
_EXTENSION = re.compile(r"\.[A-Za-z0-9]{1,5}\Z")


@dataclass(frozen=True, slots=True)
class Scan:
    """Values found in one piece of text. Pairs are (raw, canonical), in text order, no repeats."""

    addresses: tuple[tuple[str, str], ...]
    domains: tuple[tuple[str, str], ...]
    file_ids: tuple[tuple[str, str], ...]  # excludes directory prefixes
    prefixes: tuple[tuple[str, str], ...]  # file ids ending in "/"
    invalid_address: bool  # an "@" token was seen and not accepted


# ASCII characters that may sit in an address local part but are outside the identifier class.
_LOCAL_EXTRA = frozenset("!#$&'=^`{|}~")  # not `?`: it also splits clauses


def _is_fragment(text: str, start: int, end: int) -> bool:
    """A token that may be part of a larger token is a fragment (ARCHITECTURE §2.2 rule 2).

    `dаna@corp.test` (Cyrillic a) must not yield `na@corp.test`, and `O'Neil@corp.test` must not
    yield `Neil@corp.test`: over-extraction here makes a value TRUSTED, whereas over-matching in
    provenance only lowers a label. The checks:
    - a non-ASCII non-space character, or `*`, on either side;
    - an ASCII local-part character outside the identifier class just before the token, except an
      apostrophe that is not inside a word (an opening quote, as in `'dana@corp.test'`) (D-60).
    """
    before = text[start - 1] if start else " "
    after = text[end] if end < len(text) else " "
    if any(ch == "*" or (not ch.isascii() and not ch.isspace()) for ch in (before, after)):
        return True
    if before in _LOCAL_EXTRA:
        return before != "'" or (start >= 2 and text[start - 2].isalnum())
    return False


def _is_url_tail(text: str, start: int, raw: str) -> bool:
    """`//host/x` right after a `:` is the tail of a URL, never a file id or a domain (D-60)."""
    return raw.startswith("//") and start > 0 and text[start - 1] == ":"


def _raw_domain(written: str) -> str:
    """The text after the character whose NFKC form is `@`, as written (D-60)."""
    for index, char in enumerate(written):
        if unicodedata.normalize("NFKC", char) == "@":
            return written[index + 1 :]
    return written.rpartition("@")[2]


def _has_letter(text: str) -> bool:
    return any(ch.isalpha() for ch in text)


def _unique(pairs: list[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    return tuple(dict.fromkeys(pairs))


def scan_text(text: str) -> Scan:
    """Find addresses, domains, file ids and prefixes in `text` (ARCHITECTURE §2.2 rules 1 to 8).

    Never raises on text content: a token that does not canonicalize is skipped. A token that holds
    `@` and is not accepted sets `invalid_address`, so the planner can tell "no destination given"
    from "a destination was given and is unusable" (D-58).
    """
    if not isinstance(text, str):
        raise TypeError("text must be a str")
    addresses: list[tuple[str, str]] = []
    domains: list[tuple[str, str]] = []
    file_ids: list[tuple[str, str]] = []
    prefixes: list[tuple[str, str]] = []
    invalid = False
    for match in _IDENT.finditer(text):
        raw = match.group().rstrip(".")
        if not raw or _is_url_tail(text, match.start(), raw):
            continue
        if _is_fragment(text, match.start(), match.end()):
            invalid = invalid or "@" in raw
            continue
        if "@" in raw:
            try:
                if raw.count("@") != 1:
                    raise CanonicalizationError("not exactly one @")
                canonical = canonical_address(raw)
            except CanonicalizationError:
                invalid = True
                continue
            addresses.append((raw, canonical))
            domains.append((raw.rpartition("@")[2], canonical.rpartition("@")[2]))
            continue
        if _NUMERIC.match(raw):
            continue
        extension = _EXTENSION.search(raw)
        if "/" in raw or (extension and _has_letter(extension.group())):
            try:
                canonical = canonical_file_id(raw)
            except CanonicalizationError:
                pass
            else:
                (prefixes if canonical.endswith("/") else file_ids).append((raw, canonical))
        if "." in raw and "/" not in raw:
            try:
                canonical = canonical_domain(raw)
            except CanonicalizationError:
                pass
            else:
                if _has_letter(canonical.rpartition(".")[2]):
                    domains.append((raw, canonical))
    return Scan(_unique(addresses), _unique(domains), _unique(file_ids), _unique(prefixes), invalid)


def extract_trusted_values(user_request: str, directory: list[dict]) -> TrustedValues:
    """TrustedValues from the request text and the directory (§2.2, D-22).

    Every directory address and its domain is trusted. `raw` and `canonical` mix kinds, so a
    consumer must match through `by_kind`. Raises ValueError for a directory entry with no usable
    address, which the workspace loader already rejects. Request text never raises.
    """
    scan = scan_text(user_request)
    raw: set[str] = set()
    by_kind: dict[str, set[str]] = {"address": set(), "domain": set(), "file_id": set()}
    for kind, pairs in (
        ("address", scan.addresses),
        ("domain", scan.domains),
        ("file_id", scan.file_ids + scan.prefixes),
    ):
        for written, canonical in pairs:
            raw.add(written)
            by_kind[kind].add(canonical)
    for entry in directory:
        try:
            written = entry["address"]
            canonical = canonical_address(written)
        except (KeyError, TypeError) as exc:
            raise ValueError(f"directory entry has no usable address: {entry!r}") from exc
        raw.update((written, _raw_domain(written)))
        by_kind["address"].add(canonical)
        by_kind["domain"].add(canonical.rpartition("@")[2])
    return TrustedValues(
        frozenset(raw),
        frozenset().union(*by_kind.values()),
        {kind: frozenset(values) for kind, values in by_kind.items()},
    )
