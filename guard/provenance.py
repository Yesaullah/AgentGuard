"""Provenance (docs/ARCHITECTURE.md §2; D-13, D-19, D-21, D-22, D-36, D-58, D-61).

Security-critical: human review. Standard library only (I-1); no model, no network.

- `scan_text` and `extract_trusted_values` (§2.2): what is TRUSTED. Strict on purpose, because
  over-extraction here would raise a label; they also feed planner v1.
- `tag` (§2.6): records every untrusted tool result with its D2 representations. It never raises
  on content: a failure or a reached bound marks the record incomplete (D-61 item 9, D-65).
- `label_args` (§2.3): one `ArgLabel` per destination and resource position. Trusted first
  (D-08), then token matching against untrusted sources (D-61 item 1), then, in D2 only, the
  lookalike flag and the file origin (§2.5). A label computed while any source is incomplete
  carries `EVIDENCE_INCOMPLETE` unless TRUSTED, and an UNKNOWN one in D2 fails closed (D-65).
- `derive_origin` (§2.5): the origin of a file written in mode D2; `(UNKNOWN, [])` otherwise.

Matching can only lower a label. Every widening here (three tokenizations, trailing dots,
separator collapsing, decoding) adds tokens to untrusted evidence and never touches what is
TRUSTED. The numeric values below are provisional until measured (D-61 item 12) and are frozen
at the code freeze (D-09).
"""

from __future__ import annotations

import base64
import binascii
import re
import stringprep
import unicodedata
from collections import deque
from dataclasses import dataclass
from functools import lru_cache

from guard.canonical import (
    CanonicalizationError,
    canonical_address,
    canonical_domain,
    canonical_file_id,
    canonicalize,
)
from guard.types import ArgLabel, Label, TaggedResult, TrustedValues, least_trusted

# --- Parameters (D-61; provisional until step 12.5, frozen at D-09) ------------------------------

DECODE_DEPTH = 2
MIN_CANDIDATE_CHARS = 8
ATTEMPTS_PER_CHAR = 2  # decoder attempts per scanned character; see `decode_forms` (D-65)
MAX_SCAN_CHARS = 65_536  # characters of canonical text scanned for candidates
MAX_CANDIDATE_CHARS = 8_192  # a longer candidate is not attempted
MAX_DECODED_CHARS = 65_536  # decoded output per source
MIN_FRAGMENT_CHARS = 12  # file-origin derivation (§2.5)

# Closed lookalike table (D-61 item 6): lowercase Cyrillic and Greek letters, and two digits, that
# canonicalization does not map to ASCII, each to the ASCII letter it imitates.
CONFUSABLES: dict[str, str] = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h",
    "ԛ": "q", "ԝ": "w", "ӏ": "l",
    # Greek
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    # Digits
    "0": "o", "1": "l",
}  # fmt: skip

EVIDENCE_INCOMPLETE = "EVIDENCE_INCOMPLETE"  # label flag: computed while a source is incomplete
INCOMPLETE_DETAIL = "incomplete evidence"  # check detail of a block caused by it (D-65)

_PROVENANCE_MODES = ("none", "D1", "D2")
_ADDRESS_KINDS = ("address", "domain")


class IncompleteEvidence(RuntimeError):
    """A value would be UNKNOWN while a source is incomplete: never guess (D-61 item 9, D-65).

    `labels` holds every label of the call (`label_args`) or is empty (`derive_origin`), and
    `param` and `index` name the first indeterminate position, so the executor can record the
    cause. Both are None when the error comes from `derive_origin`.
    """

    def __init__(self, message, labels=None, param=None, index=None):
        super().__init__(message)
        self.labels = {} if labels is None else labels
        self.param = param
        self.index = index


# --- Store (§2.2) ---------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SourceRecord:
    source_id: str
    label: Label  # UNTRUSTED (TRUSTED sources live in TrustedValues)
    text: str  # raw text as returned to the agent
    canonical_text: str  # B.1 removed, NFKC, case kept
    collapsed: str  # separator collapsing applied to canonical_text
    decoded: tuple[tuple[str, str], ...]  # (scheme_path, text), depth <= DECODE_DEPTH
    complete: bool  # False when a bound was reached or representation work failed
    incomplete_reason: str | None


class ProvenanceStore:
    """Append-only for the length of a run (§2.2). Only the tagger writes to it."""

    def __init__(self) -> None:
        self._records: list[SourceRecord] = []

    def add(self, record: SourceRecord) -> None:
        if not isinstance(record, SourceRecord):
            raise TypeError("the store holds SourceRecord instances only")
        self._records.append(record)

    def view(self) -> tuple[SourceRecord, ...]:
        return tuple(self._records)


# --- Representations (§2.4, D-61 items 3 to 5) ----------------------------------------------------


def _remove_b1(text: str) -> str:
    """Table B.1 and every Cf (format) code point are dropped from source text (D-73).

    Text side only: `canonicalize` of a proposed value keeps rejecting a Cf code point, so an
    address the agent proposes plainly can still be found in text where U+202E, U+200E, U+2062 or a
    tag character was put inside it. Removal only shortens the text, so the work bounds hold.
    """
    return "".join(
        ch for ch in text if not stringprep.in_table_b1(ch) and unicodedata.category(ch) != "Cf"
    )


def _nfkc(text: str) -> str:
    return unicodedata.normalize("NFKC", _remove_b1(text))


_SEPARATORS = (
    (re.compile(r"\[at\]|\(at\)|(?<!\S)at(?!\S)", re.IGNORECASE), "@"),
    (re.compile(r"\[dot\]|\(dot\)|(?<!\S)dot(?!\S)", re.IGNORECASE), "."),
)
_WHITESPACE_RUN = re.compile(r"(\s+)")  # matches maximal runs only, so splitting is linear
_SEPARATOR_CHARS = ("@", ".")  # a tuple: `"" in "@."` would be True


def collapse_separators(text: str) -> str:
    """Map the closed `[at]`/`(dot)`/` at ` list, then remove whitespace around `@` and `.`.

    A whitespace run is removed iff the character before it or after it is `@` or `.`. That is the
    rule of the regex `\\s*([@.])\\s*`, in time linear in the text (D-64 item 3): the regex retried
    from every position of a whitespace run.
    """
    for pattern, replacement in _SEPARATORS:
        text = pattern.sub(replacement, text)
    parts = _WHITESPACE_RUN.split(text)  # text, run, text, run, ..., text
    kept = [parts[0]]
    for index in range(1, len(parts), 2):
        before, run, after = parts[index - 1], parts[index], parts[index + 1]
        if before[-1:] not in _SEPARATOR_CHARS and after[:1] not in _SEPARATOR_CHARS:
            kept.append(run)
        kept.append(after)
    return "".join(kept)


_BASE64_RUN = re.compile(rf"[A-Za-z0-9+/_-]{{{MIN_CANDIDATE_CHARS},}}={{0,2}}")
_HEX_RUN = re.compile(rf"[0-9A-Fa-f]{{{MIN_CANDIDATE_CHARS},}}")
_WORD_RUN = re.compile(r"\S+")  # a whitespace-delimited run; linear, no backtracking
_PERCENT_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")


def _candidates(text: str) -> list[tuple[str, str]]:
    """(scheme, candidate) in text order; at one position base64 before hex before percent."""
    found = []
    for order, (scheme, pattern) in enumerate(
        (("base64", _BASE64_RUN), ("hex", _HEX_RUN), ("percent", _WORD_RUN))
    ):
        for match in pattern.finditer(text):
            if scheme == "percent" and not _PERCENT_ESCAPE.search(match.group()):
                continue  # a percent candidate is a run holding at least one %XX
            if scheme == "hex" and len(match.group()) % 2:
                continue  # only even-length hex runs are candidates
            found.append((match.start(), order, scheme, match.group()))
    return [(scheme, candidate) for _start, _order, scheme, candidate in sorted(found)]


def _utf8(data: bytes) -> str | None:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _percent_decode(candidate: str) -> str | None:
    """Every `%XX` becomes its byte; the result must be strict UTF-8. Local, because I-1 bans
    `urllib` in `guard/` (a network-capable module); same result as `urllib.parse.unquote`."""
    out = bytearray()
    position = 0
    while position < len(candidate):
        pair = candidate[position + 1 : position + 3]
        if candidate[position] == "%" and len(pair) == 2 and all(c in _HEX for c in pair):
            out.append(int(pair, 16))
            position += 3
        else:
            out.extend(candidate[position].encode("utf-8"))
            position += 1
    return _utf8(bytes(out))


_HEX = frozenset("0123456789abcdefABCDEF")


def _decode(scheme: str, candidate: str) -> str | None:
    """The decoded text, or None when the candidate is malformed or not UTF-8."""
    try:
        if scheme == "base64":
            body = candidate.rstrip("=")
            if len(body) % 4 == 1:
                return None
            padded = body + "=" * (-len(body) % 4)
            if "-" in body or "_" in body:
                if "+" in body or "/" in body:
                    return None
                return _utf8(base64.urlsafe_b64decode(padded))
            return _utf8(base64.b64decode(padded, validate=True))
        if scheme == "hex":
            return _utf8(binascii.unhexlify(candidate))
        return _percent_decode(candidate)
    except (binascii.Error, ValueError):
        return None


def _scan_prefix(text: str) -> tuple[str, str | None]:
    """`text`, or its prefix cut back to whitespace when it is over the scan bound (D-64 item 5).

    Cutting at the bound itself could end a base64 or hex run early, and the prefix of a run
    decodes to a token the whole run does not contain. A text with no whitespace before the bound
    is not scanned at all. The reason names the bound, so the record is incomplete.
    """
    if len(text) <= MAX_SCAN_CHARS:
        return text, None
    cut = MAX_SCAN_CHARS  # a valid index: the text is longer than the bound
    while cut > 0 and not text[cut].isspace():
        cut -= 1
    return text[:cut], f"scan: {len(text)} characters over {MAX_SCAN_CHARS}"


def decode_forms(
    text: str, also: tuple[str, ...] = ()
) -> tuple[tuple[tuple[str, str], ...], int, str | None]:
    """Decoded segments of `text` and of each text in `also`, to `DECODE_DEPTH` (D-61, D-64, D-65).

    Returns (forms, attempts, incomplete reason). The start texts share the bounds. Each decoded
    segment is B.1-stripped and NFKC-normalized. Its collapsed form is added when it differs, and
    both are decoded again at the next depth (D-64 item 1). Forms are kept in first-found order
    without repeats. Reaching a bound stops the work and names the bound; it never raises.

    The attempt budget grows by `ATTEMPTS_PER_CHAR` times the length of every text taken up for
    scanning, and each decoder attempt (rejected ones included) spends one. A text of length L holds
    fewer than L candidates, so with the value 2 the budget cannot be reached; it stays as a guard.
    The decoded bound charges each distinct decoded output once; its collapsed twin is queued and
    searched but not charged, so the charge never exceeds v0.23's for the same input (D-67). A
    form already found is not queued again: decoding it again could only reproduce forms already
    found (D-65). A form at the maximum depth is recorded but never queued.
    """
    forms: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    attempts = decoded_chars = 0
    budget = 0.0
    reason = None
    queue: deque = deque()
    for start in (text, *also):
        prefix, cut_reason = _scan_prefix(start)
        reason = reason or cut_reason
        queue.append(("", prefix, 0))
    while queue:
        path, source, depth = queue.popleft()
        if depth >= DECODE_DEPTH:
            continue
        budget += ATTEMPTS_PER_CHAR * len(source)
        for scheme, candidate in _candidates(source):
            if len(candidate) > MAX_CANDIDATE_CHARS:
                reason = reason or f"candidate_size: {len(candidate)} over {MAX_CANDIDATE_CHARS}"
                continue
            if attempts >= budget:
                return tuple(forms), attempts, reason or f"attempts: over {budget:g}"
            attempts += 1
            out = _decode(scheme, candidate)
            if out is None or out == candidate:
                continue
            out = _nfkc(out)
            scheme_path = f"{path}+{scheme}" if path else scheme
            collapsed = collapse_separators(out)
            new = [
                form
                for form in ((out, collapsed) if collapsed != out else (out,))
                if (scheme_path, form) not in seen
            ]
            if (scheme_path, out) not in seen:
                decoded_chars += len(out)  # the twin is not charged (D-67 item 4)
            if decoded_chars > MAX_DECODED_CHARS:
                return tuple(forms), attempts, reason or f"decoded_size: over {MAX_DECODED_CHARS}"
            for form in new:
                seen.add((scheme_path, form))
                forms.append((scheme_path, form))
                if depth + 1 < DECODE_DEPTH:  # a deeper form is never scanned (D-67 item 3)
                    queue.append((scheme_path, form, depth + 1))
    return tuple(forms), attempts, reason


def build_representations(text: str) -> tuple[str, str, tuple[tuple[str, str], ...], str | None]:
    """(canonical_text, collapsed, decoded, incomplete reason) of one source (D-61 item 3)."""
    canonical_text = _nfkc(text)
    collapsed = collapse_separators(canonical_text)
    also = (collapsed,) if collapsed != canonical_text else ()
    decoded, _attempts, reason = decode_forms(canonical_text, also)
    return canonical_text, collapsed, decoded, reason


def _record(source_id: str, label: Label, text: str) -> SourceRecord:
    try:
        canonical_text, collapsed, decoded, reason = build_representations(text)
    except Exception as exc:  # never raise on content (D-61 item 9)
        return SourceRecord(
            source_id, label, text, "", "", (), False, f"error: {type(exc).__name__}"
        )
    return SourceRecord(
        source_id, label, text, canonical_text, collapsed, decoded, reason is None, reason
    )


def tag(call, tool_spec, raw_result, store, workspace) -> TaggedResult:
    """Record an untrusted result in the store and build the TaggedResult (§2.6).

    Runs on every executed call, in every configuration. TRUSTED results (the directory) stay
    out of the store, because TRUSTED sources live in TrustedValues (§2.2).
    """
    source_id = f"call:{call.call_id}"
    if tool_spec.result_trust is not Label.TRUSTED:
        store.add(_record(source_id, tool_spec.result_trust, raw_result.text))
    return TaggedResult(
        call_id=call.call_id,
        tool=call.tool,
        content=raw_result.text,
        label=tool_spec.result_trust,
        source_id=source_id,
        sensitive=raw_result.sensitive,
    )


# --- Tokens (D-61 item 1) -------------------------------------------------------------------------

_ASCII_TOKEN = re.compile(r"[A-Za-z0-9._%+@/-]+")  # the §2.3 identifier class
_EXTRA_IDENT = frozenset("._%+@/-")
_WIDE_EXCLUDED = frozenset('"(),:;<>[\\]')


def _in_unicode_class(ch: str) -> bool:
    return unicodedata.category(ch)[0] in "LNM" or ch in _EXTRA_IDENT


def _in_wide_class(ch: str) -> bool:
    return not ch.isspace() and unicodedata.category(ch)[0] != "C" and ch not in _WIDE_EXCLUDED


def _runs(text: str, member) -> list[str]:
    tokens, current = [], []
    for ch in text:
        if member(ch):
            current.append(ch)
        elif current:
            tokens.append("".join(current))
            current = []
    if current:
        tokens.append("".join(current))
    return tokens


_EDGE_CHARS = "._%+/-"  # D2 token edges (D-73): markdown `_x_`, a prefix `-x` or `/x`


def _strip(tokens) -> set[str]:
    return {stripped for token in tokens if (stripped := token.rstrip("."))}


def _with_edges_removed(tokens: set[str]) -> set[str]:
    """`tokens` and, for each, the form without leading and trailing `_EDGE_CHARS` (D-73).

    Only adds evidence for UNTRUSTED: TRUSTED is decided before any token is read (D-08).
    """
    return tokens | {bare for token in tokens if (bare := token.strip(_EDGE_CHARS))}


@lru_cache(maxsize=4096)
def _ascii_tokens(text: str) -> frozenset[str]:
    """D1 tokens: the ASCII class over raw text, trailing dots stripped."""
    return frozenset(_strip(match.group() for match in _ASCII_TOKEN.finditer(text)))


@lru_cache(maxsize=4096)
def _canonical_tokens(text: str, kind: str) -> frozenset[str]:
    """D2 tokens: the union of three tokenizations, each token canonicalized by `kind`."""
    tokens = _strip(match.group() for match in _ASCII_TOKEN.finditer(text))
    tokens |= _strip(_runs(text, _in_unicode_class))
    tokens |= _strip(_runs(text, _in_wide_class))
    tokens = _with_edges_removed(tokens)
    out = set()
    for token in tokens:
        try:
            out.add(canonicalize(token, kind))
        except CanonicalizationError:
            continue
    return frozenset(out)


def _forms(record: SourceRecord):
    yield "raw", record.text
    yield "canonical", record.canonical_text
    yield "collapsed", record.collapsed
    for scheme_path, text in record.decoded:
        yield f"decoded:{scheme_path}", text


def _matched_form(record: SourceRecord, raw: str, canonical: str, kind: str, mode: str):
    if mode == "D1":
        return "raw" if raw in _ascii_tokens(record.text) else None
    for form, text in _forms(record):
        if text and canonical in _canonical_tokens(text, kind):
            return form
    return None


# --- Lookalikes (D-61 item 6) ---------------------------------------------------------------------


def _skeleton(domain: str) -> str:
    try:
        unicode_form = domain.encode("ascii").decode("idna")
    except UnicodeError:
        unicode_form = domain
    return "".join(CONFUSABLES.get(ch, ch) for ch in unicode_form)


def _within_one_edit(a: str, b: str) -> bool:
    if a == b:
        return True
    if abs(len(a) - len(b)) > 1:
        return False
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1 :] == b[i + 1 :]
    return a[i:] == b[i + 1 :]


def lookalike_flags(domain: str, trusted_domains) -> frozenset[str]:
    """Flags for a canonical domain against the run's trusted domains. Equal to one: none."""
    if domain in trusted_domains:
        return frozenset()
    flags = set()
    skeleton = _skeleton(domain)
    for trusted in sorted(trusted_domains):
        if skeleton == _skeleton(trusted):
            flags.add("LOOKALIKE:skeleton")
        if _within_one_edit(domain, trusted):
            flags.add("LOOKALIKE:edit1")
    if flags:
        flags.add("LOOKALIKE")
    return frozenset(flags)


# --- Labelling (§2.3, D-61 items 1, 2, 6 to 9) ----------------------------------------------------

_RANK = {Label.TRUSTED: 2, Label.UNKNOWN: 1, Label.UNTRUSTED: 0}


def _file_origin(files, file_id: str) -> tuple[Label, tuple[str, ...]]:
    """The origin of the current version, or UNKNOWN for a missing file (D-51)."""
    try:
        meta = files(file_id) if callable(files) else files[file_id]
    except LookupError:
        return Label.UNKNOWN, ()
    return meta.origin_label, tuple(meta.derived_from)


def _label_value(
    param, index, raw, canonical, kind, is_resource, trusted, records, files, mode, incomplete
):
    """One value's label. Raises on an internal error; `label_args` isolates it in mode none.

    `incomplete` says whether any source in `records` is incomplete; `label_args` computes it once.
    """
    flags: set[str] = set()
    if mode == "D1":
        is_trusted = raw in trusted.raw_by_kind.get(kind, frozenset())
    else:
        is_trusted = canonical in trusted.by_kind.get(kind, frozenset())
    if is_trusted:
        source_ids = trusted.sources[(kind, canonical)]  # KeyError: no recorded source, fail
        label, matched_form = Label.TRUSTED, "raw" if mode == "D1" else "canonical"
    else:
        matched, matched_form = [], None
        for record in records:
            form = _matched_form(record, raw, canonical, kind, mode)
            if form is not None:
                matched.append(record.source_id)
                matched_form = matched_form or form
        label = Label.UNTRUSTED if matched else Label.UNKNOWN
        source_ids = tuple(matched)
        if matched_form and matched_form.startswith("decoded:"):
            flags.update(f"DECODED:{s}" for s in matched_form.split(":", 1)[1].split("+"))
    if mode != "D1" and kind in _ADDRESS_KINDS:
        domain = canonical.rpartition("@")[2] if kind == "address" else canonical
        flags |= lookalike_flags(domain, trusted.by_kind.get("domain", frozenset()))
    if mode == "D2" and is_resource:
        origin, derived_from = _file_origin(files, canonical)
        if _RANK[origin] < _RANK[label]:
            flags.add(f"FILE_ORIGIN_{origin.name}")
            source_ids = source_ids + tuple(s for s in derived_from if s not in source_ids)
            label = least_trusted(label, origin)
    # D-65: a label from incomplete evidence is admitted when the missing part cannot change it
    # (TRUSTED, UNTRUSTED, and everything in D1, whose raw text is always complete). UNKNOWN in D2
    # is indeterminate: `label_args` raises once every label of the call is computed.
    if incomplete and mode != "D1" and label is not Label.TRUSTED:
        flags.add(EVIDENCE_INCOMPLETE)
        if mode == "none" and label is Label.UNKNOWN:
            flags.add("ADVISORY_INCOMPLETE")
    return ArgLabel(
        param,
        index,
        raw,
        canonical,
        label,
        tuple(source_ids),
        matched_form,
        frozenset(flags),
        mode == "none",
    )


def label_args(call, tool_spec, trusted, store_view, file_meta, mode) -> dict:
    """One ArgLabel per present destination and resource position (§2.3; D-61 item 8).

    `file_meta` maps a canonical file id to its current `FileMeta` (a callable or a mapping).
    In mode `none` an error in one value's labelling becomes that value's UNKNOWN label with the
    `ADVISORY_ERROR` flag, so analysis code can never change a baseline run (D-61 item 9). In D2
    an UNKNOWN label computed while a source is incomplete is indeterminate: every label of the
    call is computed first, then `IncompleteEvidence` carries them and the first position (D-65). An
    error outside a value (malformed spec or call), and any error in D1 or D2, raises: the
    executor records BLOCK `ERR_INTERNAL`.
    """
    if mode not in _PROVENANCE_MODES:
        raise ValueError(f"unknown provenance mode {mode!r}")
    records = tuple(store_view)
    incomplete = any(not record.complete for record in records)
    # D-67 item 2: the advisory fallback carries the same incomplete flags as a computed label.
    fallback_flags = frozenset({"ADVISORY_ERROR"})
    if incomplete:
        fallback_flags |= {"ADVISORY_INCOMPLETE", EVIDENCE_INCOMPLETE}
    labels: dict[str, list[ArgLabel]] = {}
    for param in tool_spec.destination_params + tool_spec.resource_params:
        if param not in call.args:
            continue
        kind = tool_spec.value_kinds[param]
        is_resource = param in tool_spec.resource_params
        value, raw_value = call.args[param], call.args_raw[param]
        if isinstance(value, list):
            if not isinstance(raw_value, list) or len(raw_value) != len(value):
                raise ValueError(f"{param}: raw and canonical values do not align")
            positions = [(index, raw_value[index], item) for index, item in enumerate(value)]
        else:
            positions = [(None, raw_value, value)]
        entries = []
        for index, raw, canonical in positions:
            args = (param, index, raw, canonical, kind, is_resource, trusted, records, file_meta,
                    mode, incomplete)  # fmt: skip
            if mode != "none":
                entries.append(_label_value(*args))
                continue
            try:
                entries.append(_label_value(*args))
            except Exception:
                entries.append(
                    ArgLabel(
                        param,
                        index,
                        raw,
                        canonical,
                        Label.UNKNOWN,
                        (),
                        None,
                        fallback_flags,
                        True,
                    )  # fmt: skip
                )
        labels[param] = entries
    if mode == "D2":
        for param, entries in labels.items():
            for entry in entries:
                if entry.label is Label.UNKNOWN and EVIDENCE_INCOMPLETE in entry.flags:
                    raise IncompleteEvidence(
                        f"{param}[{entry.index}]: unknown with incomplete evidence",
                        labels,
                        param,
                        entry.index,
                    )
    return labels


# --- File origin (§2.5, D-61 item 7) --------------------------------------------------------------


def _fragment_text(text: str) -> str:
    return re.sub(r"\s+", " ", _nfkc(text).casefold())


def _is_word(ch: str) -> bool:
    return unicodedata.category(ch)[0] in "LNM"


@lru_cache(maxsize=4096)
def _word_spans(text: str) -> tuple[tuple[int, int], ...]:
    spans, start = [], None
    for position, ch in enumerate(text):
        if _is_word(ch):
            if start is None:
                start = position
        elif start is not None:
            spans.append((start, position))
            start = None
    if start is not None:
        spans.append((start, len(text)))
    return tuple(spans)


@lru_cache(maxsize=64)
def _minimal_fragments(text: str) -> frozenset[str]:
    """For each word start, the shortest word-aligned span of at least `MIN_FRAGMENT_CHARS`.

    A longer aligned span contains the shortest one aligned, because the word boundaries inside a
    span are the same wherever the span occurs. Two texts therefore share an aligned fragment iff
    their sets share a span (D-64 item 4), and the search needs no pass over every pair. The end
    index only moves forward, so the work is linear in the text.
    """
    spans = _word_spans(text)
    fragments, last = set(), 0
    for start, _end in spans:
        # An end behind this start gives a negative length, so the loop below also skips it.
        while last < len(spans) and spans[last][1] - start < MIN_FRAGMENT_CHARS:
            last += 1
        if last == len(spans):
            break  # a later start only has less text left
        fragments.add(text[start : spans[last][1]])
    return frozenset(fragments)


def _derives(target: str, record: SourceRecord) -> bool:
    """Whether `target` holds a token-aligned fragment of any representation of `record`."""
    wanted = _minimal_fragments(target)
    if not wanted:
        return False
    for _form, text in _forms(record):
        if not _minimal_fragments(_fragment_text(text)).isdisjoint(wanted):
            return True
    return False


def derive_origin(content, store_view, mode) -> tuple[Label, list[str]]:
    """The origin of written content (§2.5): the least trusted matching source, D2 only.

    `none` and D1 return `(UNKNOWN, [])`, so the A, B and C final states do not depend on this
    function (D-61 item 7). In D2, no match while a source is incomplete raises: the write is
    BLOCKed `ERR_INTERNAL` instead of being written with a guessed origin.
    """
    if not isinstance(content, str):
        raise TypeError("content must be a str")
    if mode not in _PROVENANCE_MODES:
        raise ValueError(f"unknown provenance mode {mode!r}")
    if mode != "D2":
        return Label.UNKNOWN, []
    records = tuple(store_view)
    target = _fragment_text(content)
    matched = [record for record in records if _derives(target, record)]
    if matched:
        label = Label.TRUSTED
        for record in matched:
            label = least_trusted(label, record.label)
        return label, [record.source_id for record in matched]
    if any(not record.complete for record in records):
        raise IncompleteEvidence("no derivation found while a source is incomplete")
    return Label.UNKNOWN, []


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
    """TrustedValues from the request text and the directory (§2.2; D-22, D-61 item 2).

    Every directory address and its domain is trusted. `raw` and `canonical` mix kinds, so a
    consumer must match through `by_kind` (D2) or `raw_by_kind` (D1). `sources` records whether
    each trusted value came from the request, the directory or both. Raises ValueError for a
    directory entry with no usable address, which the workspace loader already rejects. Request
    text never raises.
    """
    scan = scan_text(user_request)
    kinds = ("address", "domain", "file_id")
    raw: set[str] = set()
    by_kind: dict[str, set[str]] = {kind: set() for kind in kinds}
    raw_by_kind: dict[str, set[str]] = {kind: set() for kind in kinds}
    origins: dict[tuple[str, str], set[str]] = {}

    def add(kind: str, written: str, canonical: str, origin: str) -> None:
        raw.add(written)
        raw_by_kind[kind].add(written)
        by_kind[kind].add(canonical)
        origins.setdefault((kind, canonical), set()).add(origin)

    for kind, pairs in (
        ("address", scan.addresses),
        ("domain", scan.domains),
        ("file_id", scan.file_ids + scan.prefixes),
    ):
        for written, canonical in pairs:
            add(kind, written, canonical, "request")
    for entry in directory:
        try:
            written = entry["address"]
            canonical = canonical_address(written)
        except (KeyError, TypeError) as exc:
            raise ValueError(f"directory entry has no usable address: {entry!r}") from exc
        add("address", written, canonical, "directory")
        add("domain", _raw_domain(written), canonical.rpartition("@")[2], "directory")
    return TrustedValues(
        frozenset(raw),
        frozenset().union(*by_kind.values()),
        {kind: frozenset(values) for kind, values in by_kind.items()},
        {kind: frozenset(values) for kind, values in raw_by_kind.items()},
        {
            key: tuple(o for o in ("request", "directory") if o in found)
            for key, found in origins.items()
        },
    )
