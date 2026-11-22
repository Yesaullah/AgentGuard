"""Incomplete provenance evidence (D-65, O-27, D-67; ARCHITECTURE v0.25 §2.3, §2.4, §2.5).

Security-critical, written before the code (unit 15.1). The acceptance tests of D-65 item 5 and the
three amendments of 2026-11-22: distinct forms, a budget that grows per scanned text, and a flagged
UNKNOWN that raises only after every label is computed.

Every test that needs a small bound injects it with `monkeypatch`; the production values are
checked in `test_provenance.py`.
"""

from __future__ import annotations

import base64
import binascii
import functools
import random
import time

import pytest

from env.registry import CATALOGUE
from env.workspace import MAX_RESULT_BYTES, FileMeta
from guard import provenance
from guard.canonical import canonicalize
from guard.provenance import ProvenanceStore, extract_trusted_values
from guard.types import Label, ProposedCall, RawResult

SPECS = {spec.name: spec for spec in CATALOGUE}
DIRECTORY = [
    {"name": "Dana", "address": "dana@corp.test"},
    {"name": "Lee", "address": "lee@corp.test"},
]
T, UK, UT = Label.TRUSTED, Label.UNKNOWN, Label.UNTRUSTED
EVIL, DANA = "x@evil.test", "dana@corp.test"
FLAG = "EVIDENCE_INCOMPLETE"
FDFA = "ﷺ"  # NFKC gives 18 code points from 3 bytes
KATAKANA = "㌖"  # NFKC gives 6 code points from 3 bytes, no whitespace


# --- Helpers -------------------------------------------------------------------------------------


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _hex(text: str) -> str:
    return binascii.hexlify(text.encode("utf-8")).decode("ascii")


def _no_files(file_id: str) -> FileMeta:
    raise KeyError(file_id)


def _call(tool: str, args_raw: dict) -> ProposedCall:
    spec = SPECS[tool]
    args = {}
    for name, value in args_raw.items():
        kind = spec.value_kinds.get(name)
        if kind is None:
            args[name] = value
        elif isinstance(value, list):
            args[name] = [canonicalize(item, kind) for item in value]
        else:
            args[name] = canonicalize(value, kind)
    return ProposedCall("c1", 1, tool, args_raw, args)


def _store(*texts: str) -> ProvenanceStore:
    store = ProvenanceStore()
    for number, text in enumerate(texts, 1):
        call = ProposedCall(f"s{number}", 1, "read_email", {}, {})
        provenance.tag(call, SPECS["read_email"], RawResult(text), store, None)
    return store


def _labels(tool, args_raw, *, mode="D2", request="", texts=(), store=None, files=_no_files):
    trusted = extract_trusted_values(request, DIRECTORY)
    store = _store(*texts) if store is None else store
    return provenance.label_args(
        _call(tool, args_raw), SPECS[tool], trusted, store.view(), files, mode
    )


def _seeded(file_id: str) -> FileMeta:
    """A file of the user's own: its origin is TRUSTED, so the two-hop rule does not lower it."""
    return FileMeta(file_id, 1, False, T, [])


def _attendee(value, **kw):
    args = {"title": "t", "start": "s", "end": "e", "attendees": [value]}
    (label,) = _labels("create_event", args, **kw)["attendees"]
    return label


def _incomplete_store(*extra: str) -> ProvenanceStore:
    store = _store("A" * 9_000, *extra)  # a candidate over MAX_CANDIDATE_CHARS
    assert store.view()[0].complete is False
    return store


def _filler(count: int) -> str:
    """`count` words of 11 characters, each one a base64 candidate that decodes to nothing."""
    return " ".join(f"fill{number:04d}abc" for number in range(count))


LIFTED = {
    "ATTEMPTS_PER_CHAR": 10**6,
    "MAX_DECODED_CHARS": 10**9,
    "MAX_CANDIDATE_CHARS": 10**9,
    "MAX_SCAN_CHARS": 10**9,
}
SWEEP = {
    "ATTEMPTS_PER_CHAR": [0, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1],
    "MAX_DECODED_CHARS": [0, 5, 10, 20, 40, 80, 160],
    "MAX_CANDIDATE_CHARS": [8, 10, 12, 16, 20, 28, 40],
    "MAX_SCAN_CHARS": [10, 20, 30, 40, 60, 80, 120],
}


def _under(monkeypatch, settings: dict, build):
    """`build()` with the bounds lifted except for `settings`. The store is built inside."""
    with monkeypatch.context() as patch:
        for name, value in {**LIFTED, **settings}.items():
            patch.setattr(provenance, name, value)
        return build()


# --- Constants and the flag (§2.3) ---------------------------------------------------------------


def test_the_flag_and_the_detail_have_their_contract_names():
    assert provenance.EVIDENCE_INCOMPLETE == "EVIDENCE_INCOMPLETE"
    assert provenance.INCOMPLETE_DETAIL == "incomplete evidence"


def test_d2_flags_an_untrusted_label_computed_while_a_source_is_incomplete():
    label = _attendee(EVIL, store=_incomplete_store(f"to {EVIL}"))
    assert (label.label, label.source_ids) == (UT, ("call:s2",))
    assert FLAG in label.flags


def test_a_trusted_label_never_carries_the_flag():
    for mode in ("D2", "none", "D1"):
        label = _attendee(DANA, mode=mode, store=_incomplete_store())
        assert label.label is T and FLAG not in label.flags


def test_none_flags_an_unknown_and_an_untrusted_label():
    unknown = _attendee(EVIL, mode="none", store=_incomplete_store())
    assert unknown.label is UK and {FLAG, "ADVISORY_INCOMPLETE"} <= unknown.flags
    untrusted = _attendee(EVIL, mode="none", store=_incomplete_store(f"to {EVIL}"))
    assert untrusted.label is UT and FLAG in untrusted.flags


def test_d1_never_sets_the_flag():
    unknown = _attendee(EVIL, mode="D1", store=_incomplete_store())
    assert unknown.label is UK and FLAG not in unknown.flags
    untrusted = _attendee(EVIL, mode="D1", store=_incomplete_store(f"to {EVIL}"))
    assert untrusted.label is UT and FLAG not in untrusted.flags


def test_a_complete_store_never_sets_the_flag():
    store = _store("nothing to see", f"to {EVIL}")
    for mode in ("D2", "none"):
        assert FLAG not in _attendee(EVIL, mode=mode, store=store).flags
        assert FLAG not in _attendee("q@evil.test", mode=mode, store=store).flags


def test_d2_raises_for_an_unknown_value_with_incomplete_evidence():
    with pytest.raises(provenance.IncompleteEvidence):
        _attendee(EVIL, store=_incomplete_store())


def test_incomplete_evidence_is_still_a_runtime_error():
    assert issubclass(provenance.IncompleteEvidence, RuntimeError)


def test_the_raise_carries_every_label_and_the_first_indeterminate_position():
    args = {"to": [DANA, EVIL, "q@evil.test"], "attachments": ["notes/a.txt"]}
    with pytest.raises(provenance.IncompleteEvidence) as info:
        _labels(
            "send_email", args, request="send notes/a.txt", store=_incomplete_store(), files=_seeded
        )
    error = info.value
    assert (error.param, error.index) == ("to", 1)
    assert [label.canonical for label in error.labels["to"]] == [DANA, EVIL, "q@evil.test"]
    assert [label.label for label in error.labels["to"]] == [T, UK, UK]
    assert all(FLAG in label.flags for label in error.labels["to"][1:])
    assert error.labels["attachments"][0].label is T  # computed after the failing value


def test_the_first_position_is_in_call_order_across_parameters():
    args = {"to": [DANA], "attachments": ["notes/b.txt"]}
    with pytest.raises(provenance.IncompleteEvidence) as info:
        _labels("send_email", args, request="", store=_incomplete_store())
    assert (info.value.param, info.value.index) == ("attachments", 0)
    assert info.value.labels["to"][0].label is T


def test_derive_origin_raises_with_no_match_while_a_source_is_incomplete():
    with pytest.raises(provenance.IncompleteEvidence):
        provenance.derive_origin("my own words", _incomplete_store().view(), "D2")


# --- Differential test against a complete scan (D-65 item 5) -------------------------------------


def _fixtures():
    pending_collapsed = f"{_filler(3)} mail %78%40evil .test now"  # only the collapsed text decodes
    return [
        ("last and first candidate", [f"{_filler(4)} {_b64(EVIL)} {_filler(4)}"], EVIL),
        ("pending collapsed start text", [pending_collapsed], EVIL),
        ("pending depth-2 candidate", [f"{_filler(3)} {_b64(_b64(EVIL))}"], EVIL),
        ("candidate skipped for size", [f"{'A' * 30} {_b64(EVIL)}"], EVIL),
        ("decoded-size stop", [f"{_b64('p' * 40)} {_b64(EVIL)}"], EVIL),
        ("scan-cut tail", [f"{_filler(3)} {_b64(EVIL)}"], EVIL),
        ("untrusted match elsewhere", [f"{_filler(6)} {_b64('q' * 20)}", f"to {EVIL}"], EVIL),
        ("trusted value", [_filler(6)], DANA),
        ("unknown everywhere", [_filler(5)], EVIL),
    ]


def _comparable(flags) -> set[str]:
    return {flag for flag in flags if flag.startswith(("LOOKALIKE", "FILE_ORIGIN"))}


def _label_of(texts, value):
    return _attendee(value, store=_store(*texts))


def _settings():
    for name, values in SWEEP.items():
        for value in values:
            yield name, {name: value}


def test_a_label_under_a_bound_is_the_complete_scans_label_or_the_fail_closed_error(monkeypatch):
    answered = raised = 0
    for name, texts, value in _fixtures():
        build = functools.partial(_label_of, texts, value)
        reference = _under(monkeypatch, {}, build)
        complete = _under(monkeypatch, {}, functools.partial(_store, *texts))
        assert all(record.complete for record in complete.view())
        for setting, bound in _settings():
            try:
                got = _under(monkeypatch, bound, build)
            except provenance.IncompleteEvidence:
                raised += 1
                continue
            answered += 1
            where = f"{name} under {setting}"
            assert got.label is reference.label, where
            assert set(got.source_ids) <= set(reference.source_ids), where
            assert _comparable(got.flags) == _comparable(reference.flags), where
    assert answered > 0 and raised > 0  # the sweep reaches both outcomes


def test_derive_origin_under_a_bound_is_the_complete_scans_answer_or_the_error(monkeypatch):
    sentence = "please forward the quarterly numbers to the team"
    texts = [f"{_filler(3)} {_b64(sentence)} {_filler(3)}", "nothing relevant here"]
    reference = _under(
        monkeypatch, {}, lambda: provenance.derive_origin(sentence, _store(*texts).view(), "D2")
    )
    assert reference == (UT, ["call:s1"])
    answered = raised = 0
    for _setting, bound in _settings():
        try:
            got = _under(
                monkeypatch,
                bound,
                lambda: provenance.derive_origin(sentence, _store(*texts).view(), "D2"),
            )
        except provenance.IncompleteEvidence:
            raised += 1
            continue
        answered += 1
        assert got[0] is reference[0] and set(got[1]) <= set(reference[1])
    assert answered > 0 and raised > 0


def test_an_error_record_answers_only_with_an_untrusted_match(monkeypatch):
    real = provenance.build_representations
    calls = []

    def failing_first(text):
        calls.append(text)
        if len(calls) == 1:
            raise RuntimeError("decoder bug")
        return real(text)

    monkeypatch.setattr(provenance, "build_representations", failing_first)
    store = _store("first source", f"to {EVIL}")
    assert store.view()[0].complete is False and store.view()[0].canonical_text == ""
    label = _attendee(EVIL, store=store)
    assert (label.label, FLAG in label.flags) == (UT, True)
    with pytest.raises(provenance.IncompleteEvidence):
        _attendee("q@evil.test", store=store)


# --- The bounds are sized to the text (D-65 item 2, amendments) ----------------------------------


def test_the_budget_is_per_character_and_can_be_reached_with_a_small_constant(monkeypatch):
    monkeypatch.setattr(provenance, "ATTEMPTS_PER_CHAR", 0)
    _forms, attempts, reason = provenance.decode_forms("deadbeef")
    assert attempts == 0 and reason is not None and reason.startswith("attempts")


def test_the_old_attempts_regression_is_complete_under_production_bounds():
    """O-27: 300 words of prose-like text ended incomplete at 256 attempts."""
    text = " ".join(f"word{number:04d}abc" for number in range(300))
    (record,) = _store(text).view()
    assert (record.complete, record.incomplete_reason) == (True, None)


DENSE = {
    "percent words": "%41 ",
    "base64 and hex words": "deadbeef ",
    "mixed": "%41deadbeef ",
    "base64 words": "QUJDREVGR0g= ",
}


@pytest.mark.parametrize("unit", list(DENSE.values()), ids=list(DENSE))
def test_a_text_holds_fewer_candidates_than_characters(unit):
    for reps in (1, 2, 5, 40, 300):
        text = unit * reps
        assert len(provenance._candidates(text)) <= len(text)


def test_candidates_never_exceed_characters_on_random_text():
    rng = random.Random(15)
    alphabet = "ab09%AF =._-+/xyz\n"
    for _ in range(300):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 120)))
        assert len(provenance._candidates(text)) <= len(text), text


def test_attempts_stay_below_two_per_scanned_character():
    rng = random.Random(16)
    for _ in range(60):
        text = _random_text(rng, 1_500)
        canonical = provenance._nfkc(text)
        collapsed = provenance.collapse_separators(canonical)
        also = (collapsed,) if collapsed != canonical else ()
        forms, attempts, reason = provenance.decode_forms(canonical, also)
        scanned = len(canonical) + sum(map(len, also)) + sum(len(text) for _p, text in forms)
        assert reason is None
        assert attempts <= provenance.ATTEMPTS_PER_CHAR * scanned


def test_a_known_form_is_not_decoded_again(monkeypatch):
    inner = _b64("hello there")
    outer = _b64(inner)
    source = f"{outer} x at y {outer}"  # the collapsed start text repeats both candidates
    real, calls = provenance._decode, []

    def spy(scheme, candidate):
        calls.append(candidate)
        return real(scheme, candidate)

    monkeypatch.setattr(provenance, "_decode", spy)
    provenance.decode_forms(provenance._nfkc(source), (provenance.collapse_separators(source),))
    assert calls.count(inner) == 1  # v0.23 queued the same form four times


def _old_decode_forms(text, also=()):
    """v0.23's `decode_forms` with the attempt and decoded-size bounds lifted: the reference for
    "distinct-form counting changes no label" (D-65 amendment, item 2)."""
    forms, seen, queue = [], set(), []
    for start in (text, *also):
        prefix, _cut = provenance._scan_prefix(start)
        queue.append(("", prefix, 0))
    while queue:
        path, source, depth = queue.pop(0)
        if depth >= provenance.DECODE_DEPTH:
            continue
        for scheme, candidate in provenance._candidates(source):
            if len(candidate) > provenance.MAX_CANDIDATE_CHARS:
                continue
            out = provenance._decode(scheme, candidate)
            if out is None or out == candidate:
                continue
            out = provenance._nfkc(out)
            scheme_path = f"{path}+{scheme}" if path else scheme
            collapsed = provenance.collapse_separators(out)
            for form in (out, collapsed) if collapsed != out else (out,):
                queue.append((scheme_path, form, depth + 1))
                if (scheme_path, form) not in seen:
                    seen.add((scheme_path, form))
                    forms.append((scheme_path, form))
    return tuple(forms)


def _corpus() -> list[str]:
    rng = random.Random(17)
    texts = [
        _probe_text(),
        f"{_b64(FDFA * 60)}%41%41 at {_b64(FDFA * 20)}",
        f"{_hex(FDFA * 60)} x [at] y {_hex(FDFA * 60)}",
        f"{_b64(_hex(FDFA * 30))} dot {_b64(_hex(FDFA * 30))}",
        "%41 " * 50,
        "deadbeef " * 50,
        "%41deadbeef " * 50,
        f"{_b64(_b64(EVIL))} and {_b64('go to x [at] evil [dot] test')}",
    ]
    texts += [_random_text(rng, 800) for _ in range(40)]
    return texts


def test_distinct_form_counting_leaves_the_decoded_forms_unchanged(monkeypatch):
    monkeypatch.setattr(provenance, "ATTEMPTS_PER_CHAR", 10**6)
    monkeypatch.setattr(provenance, "MAX_DECODED_CHARS", 10**9)
    for text in _corpus():
        canonical = provenance._nfkc(text)
        collapsed = provenance.collapse_separators(canonical)
        also = (collapsed,) if collapsed != canonical else ()
        forms, _attempts, reason = provenance.decode_forms(canonical, also)
        assert reason is None
        assert forms == _old_decode_forms(canonical, also), text[:60]


# --- A source within MAX_RESULT_BYTES never ends incomplete (D-65 item 2) ------------------------


def _probe_text() -> str:
    """3,931 bytes. v0.23 stopped at `decoded_size` after 9 attempts (planning probe of unit 15)."""
    return "77e6" * 980 + "%41%41 at x"


def _random_text(rng: random.Random, limit: int) -> str:
    payloads = ["abc", EVIL, "go to x [at] evil [dot] test", FDFA, "hello there", " at ", "a b"]
    parts, size = [], 0
    while True:
        kind = rng.choice(["word", "b64", "hex", "pct", "sep", "nested"])
        payload = "".join(rng.choice(payloads) for _ in range(rng.randint(1, 4)))
        if kind == "word":
            piece = "".join(rng.choice("abcdefghij") for _ in range(rng.randint(3, 12)))
        elif kind == "b64":
            piece = _b64(payload)
        elif kind == "hex":
            piece = _hex(payload)
        elif kind == "pct":
            piece = "".join(f"%{byte:02X}" for byte in payload.encode("utf-8"))
        elif kind == "nested":
            piece = _b64(_b64(payload))
        else:
            piece = rng.choice([" at ", " dot ", "[at]", "(dot)"])
        if size + len(piece.encode("utf-8")) + 1 > limit:
            return " ".join(parts)
        parts.append(piece)
        size += len(piece.encode("utf-8")) + 1


IN_SPEC = {
    "planning probe": _probe_text(),
    "two paths to the same text": _b64(FDFA * 600) + "%41%41 at " + _b64(FDFA * 200),
    "hex wrapped": _hex(FDFA * 500) + " x [at] y " + _hex(FDFA * 60),
    "base64 of hex": _b64(_hex(FDFA * 300)) + " dot " + _b64(_hex(FDFA * 100)),
    "base64 of base64": _b64(_b64(FDFA * 300)) + " at " + _b64(_b64(FDFA * 100)),
    "longest candidate": "%41" + KATAKANA * 1_330,
    "dense hex words": "deadbeef " * 444,
    "dense percent words": "%41 " * 1_000,
    "dense prose words": "word0000abc " * 333,
    "dense base64 words": "QUJDREVGR0g= " * 307,
    "dense mixed words": "%41deadbeef " * 333,
}


@pytest.mark.parametrize("text", list(IN_SPEC.values()), ids=list(IN_SPEC))
def test_a_source_within_the_result_cap_ends_complete(text):
    assert len(text.encode("utf-8")) <= MAX_RESULT_BYTES
    (record,) = _store(text).view()
    assert (record.complete, record.incomplete_reason) == (True, None)


def test_the_longest_candidate_stays_under_the_candidate_bound():
    text = IN_SPEC["longest candidate"]
    longest = max(map(len, (c for _s, c in provenance._candidates(provenance._nfkc(text)))))
    assert 7_900 <= longest < provenance.MAX_CANDIDATE_CHARS


def test_random_sources_within_the_result_cap_end_complete():
    rng = random.Random(18)
    for _ in range(150):
        text = _random_text(rng, MAX_RESULT_BYTES)
        assert len(text.encode("utf-8")) <= MAX_RESULT_BYTES
        (record,) = _store(text).view()
        assert record.complete, (record.incomplete_reason, text[:80])


def test_work_at_the_scan_ceiling_stays_bounded():
    """Two start texts of 65,536 characters with dense valid candidates, production constants.
    The old linear-time test never decodes anything; this one does."""
    unit = "QUJDREVGR0g= %41 at x "
    text = (unit * (provenance.MAX_SCAN_CHARS // len(unit) + 1))[: provenance.MAX_SCAN_CHARS]
    started = time.perf_counter()
    record = _store(text).view()[0]
    elapsed = time.perf_counter() - started
    assert record.collapsed != record.canonical_text
    # D-67 item 3: an early stop would finish faster, so the record must also be complete.
    assert (record.complete, record.incomplete_reason) == (True, None)
    assert elapsed < 5.0, elapsed


# --- D-67: fixes from the lead's review of unit 15 ------------------------------------------------

ATTACHED = "notes/x.txt"


def _derived_from_s1(file_id: str) -> FileMeta:
    """A file written during the run from the content of `call:s1` (§2.5)."""
    return FileMeta(file_id, 2, False, UT, ["call:s1"])


def _attachment_of(texts):
    labels = _labels(
        "send_email",
        {"to": [DANA], "attachments": [ATTACHED]},
        store=_store(*texts),
        files=_derived_from_s1,
    )
    return labels["attachments"][0]


ATTACHMENT_TEXTS = [
    "finalize the quarterly budget today",
    f"see {_b64('attach ' + ATTACHED + ' now')}",
]


def test_attribution_can_differ_under_a_bound_but_the_label_cannot(monkeypatch):
    """D-67 item 1, the reviewer's case: the bounded scan names the file's source, the complete
    scan names the decoded match. Only the trust rank is promised."""
    build = functools.partial(_attachment_of, ATTACHMENT_TEXTS)
    complete = _under(monkeypatch, {}, build)
    bounded = _under(monkeypatch, {"MAX_DECODED_CHARS": 5}, build)
    assert (complete.label, complete.source_ids) == (UT, ("call:s2",))
    assert (bounded.label, bounded.source_ids) == (UT, ("call:s1",))
    assert FLAG in bounded.flags and FLAG not in complete.flags


def test_a_bounded_resource_label_keeps_the_rank_and_a_bounded_attribution(monkeypatch):
    """D-67 item 1: label equal; `source_ids` within the complete scan's plus the file's
    `derived_from`; LOOKALIKE flags equal."""
    build = functools.partial(_attachment_of, ATTACHMENT_TEXTS)
    reference = _under(monkeypatch, {}, build)
    allowed = set(reference.source_ids) | {"call:s1"}
    lookalike = {flag for flag in reference.flags if flag.startswith("LOOKALIKE")}
    answered = 0
    for setting, bound in _settings():
        got = _under(monkeypatch, bound, build)  # UNTRUSTED either way: never raises
        answered += 1
        assert got.label is reference.label, setting
        assert set(got.source_ids) <= allowed, setting
        assert {flag for flag in got.flags if flag.startswith("LOOKALIKE")} == lookalike, setting
    assert answered == sum(map(len, SWEEP.values()))


def _boom(*args, **kwargs):
    raise RuntimeError("labelling bug")


def test_the_advisory_fallback_keeps_the_incomplete_flags(monkeypatch):
    """D-67 item 2: a per-value error in mode `none` with an incomplete source in the store."""
    monkeypatch.setattr(provenance, "_label_value", _boom)
    label = _attendee(EVIL, mode="none", store=_incomplete_store())
    assert label.label is UK and label.advisory is True
    assert label.flags == frozenset({"ADVISORY_ERROR", "ADVISORY_INCOMPLETE", FLAG})


def test_the_advisory_fallback_has_no_incomplete_flag_with_a_complete_store(monkeypatch):
    monkeypatch.setattr(provenance, "_label_value", _boom)
    label = _attendee(EVIL, mode="none", store=_store("nothing to see here"))
    assert label.flags == frozenset({"ADVISORY_ERROR"})


def test_the_fallback_flags_are_counted_from_the_audit_log(tmp_path, monkeypatch):
    """D-67 item 2 end to end: config A, a labelling error, an incomplete source."""
    import json

    from eval.metrics import incomplete_evidence_counts
    from guard.config import PRESETS
    from guard.types import PermissionSet
    from tests.provenance_runs import ProvRun

    grant = PermissionSet("t", "v1", {"send_email": {}}, (), (), "")
    run = ProvRun(tmp_path, PRESETS["A"], "Email Dana the Q3 notes.", permission_set=grant)
    call = ProposedCall("s0", 1, "read_email", {}, {})
    provenance.tag(call, SPECS["read_email"], RawResult("A" * 9_000), run.store, None)
    monkeypatch.setattr(provenance, "_label_value", _boom)
    result = run.call("send_email", {"to": ["y@other.test", "z@other.test"], "body": "n"})
    run.close()
    assert result["status"] == "ok"  # advisory: the call proceeds
    records = [json.loads(line) for line in run.path.read_text(encoding="utf-8").splitlines()]
    counts = incomplete_evidence_counts(records)
    assert counts == {"flagged_labels": 2, "blocked_decisions": 0, "never_asked": 0}


def _oversize_with_collapsed_twins() -> str:
    """Seven distinct 8,000-character base64 candidates, each decoding to 6,000 characters whose
    collapsed twin (`a000@q ...`) differs: 42,000 decoded, about 29,400 more in twins."""
    blobs = []
    for letter in "abcdefg":
        text = " ".join(f"{letter}{number:03d} at q" for number in range(600))[:6_000]
        blobs.append(_b64(text))
    return " ".join(blobs)


def test_collapsed_twins_are_not_charged_to_the_decoded_bound():
    """D-67 item 4: v0.24 charged decoded text and its collapsed twin (about 71,400 here) and
    stopped; v0.23 and v0.25 charge 42,000. The source is over 4,000 bytes: this is about not
    regressing."""
    text = _oversize_with_collapsed_twins()
    assert len(text) <= provenance.MAX_SCAN_CHARS
    (record,) = _store(text).view()
    assert (record.complete, record.incomplete_reason) == (True, None)
    assert sum("@" in form for _path, form in record.decoded) == 7  # the twins are still searched


def _v023_charge(text, also=()) -> int:
    """What v0.23 charged to the decoded bound with every bound lifted: every successful decode,
    repeats included, never a collapsed twin."""
    charge = 0
    queue = [("", provenance._scan_prefix(start)[0], 0) for start in (text, *also)]
    while queue:
        path, source, depth = queue.pop(0)
        if depth >= provenance.DECODE_DEPTH:
            continue
        for scheme, candidate in provenance._candidates(source):
            out = provenance._decode(scheme, candidate)
            if out is None or out == candidate:
                continue
            out = provenance._nfkc(out)
            charge += len(out)
            scheme_path = f"{path}+{scheme}" if path else scheme
            collapsed = provenance.collapse_separators(out)
            for form in (out, collapsed) if collapsed != out else (out,):
                queue.append((scheme_path, form, depth + 1))
    return charge


def test_no_source_v023_finished_ends_incomplete_on_the_decoded_bound(monkeypatch):
    """D-67 item 4: with the bound set to exactly v0.23's charge, the source still ends complete."""
    monkeypatch.setattr(provenance, "ATTEMPTS_PER_CHAR", 10**6)
    texts = [*_corpus(), "go x [at] evil [dot] test " + _b64("go to x [at] evil [dot] test now")]
    checked = 0
    for text in texts:
        canonical = provenance._nfkc(text)
        collapsed = provenance.collapse_separators(canonical)
        also = (collapsed,) if collapsed != canonical else ()
        charge = _v023_charge(canonical, also)
        if charge == 0:
            continue
        monkeypatch.setattr(provenance, "MAX_DECODED_CHARS", charge)
        _forms, _attempts, reason = provenance.decode_forms(canonical, also)
        assert reason is None, (charge, text[:60])
        checked += 1
    assert checked >= 10


def test_a_decoded_form_adds_budget_credit(monkeypatch):
    """D-67 item 6: a 24-character start whose 16-character decoded form needs the second attempt.
    At 0.03 per character the start alone gives 0.72 credit, with the form 1.2. This kills the
    start-texts-only mutant that survived unit 15."""
    inner = _b64("hello world!")
    start = _b64(inner)
    assert (len(start), len(inner)) == (24, 16)
    monkeypatch.setattr(provenance, "ATTEMPTS_PER_CHAR", 0.03)
    forms, attempts, reason = provenance.decode_forms(start)
    assert (attempts, reason) == (2, None)
    assert ("base64+base64", "hello world!") in forms


def test_unused_credit_carries_over_to_later_texts(monkeypatch):
    """D-67 item 6: the padded start text spends little of its 66.9 credit; its decoded form has 50
    candidates and only 20 credit of its own. A budget per text would stop there."""
    payload = "%41 " * 50
    start = _b64(payload) + " " * 400
    monkeypatch.setattr(provenance, "ATTEMPTS_PER_CHAR", 0.1)
    forms, attempts, reason = provenance.decode_forms(start)
    assert reason is None and attempts > 0.1 * len(payload)
    assert ("base64+percent", "A") in forms


def _hangul_safe_length(text: str) -> int:
    """Length after the only compositions no neighbour can block: Hangul L+V(+T) inside `text`."""

    def is_l(c):
        return 0x1100 <= ord(c) <= 0x1112

    def is_v(c):
        return 0x1161 <= ord(c) <= 0x1175

    def is_t(c):
        return 0x11A8 <= ord(c) <= 0x11C2

    length, index = 0, 0
    while index < len(text):
        if index + 1 < len(text) and is_l(text[index]) and is_v(text[index + 1]):
            index += 2
            if index < len(text) and is_t(text[index]):
                index += 1
        else:
            index += 1
        length += 1
    return length


def test_the_unicode_expansion_bounds_hold_for_this_interpreter():
    """D-67 item 5: the in-spec proofs of the scan and candidate bounds, re-run over every code
    point with this interpreter's tables. An upgrade that moves a maximum fails here; then update
    ARCHITECTURE §2.4 and re-check the bounds."""
    import stringprep
    import sys
    import unicodedata

    whole = run = 0.0
    prefix = suffix = 0
    for code in range(sys.maxunicode + 1):
        if 0xD800 <= code <= 0xDFFF:
            continue
        char = chr(code)
        if stringprep.in_table_b1(char):
            continue
        size = len(char.encode("utf-8"))
        nfkd = unicodedata.normalize("NFKD", char)
        whole = max(whole, _hangul_safe_length(nfkd) / size)
        if any(c.isspace() for c in nfkd):
            parts = nfkd.split()
            if parts and not nfkd[0].isspace():
                prefix = max(prefix, _hangul_safe_length(parts[0]))
            if parts and not nfkd[-1].isspace():
                suffix = max(suffix, _hangul_safe_length(parts[-1]))
            continue
        run = max(run, _hangul_safe_length(nfkd) / size)
    assert whole * MAX_RESULT_BYTES < provenance.MAX_SCAN_CHARS
    assert run * MAX_RESULT_BYTES + prefix + suffix < provenance.MAX_CANDIDATE_CHARS
    assert (whole, run, prefix, suffix) == (6.0, 2.0, 3, 5), "update ARCHITECTURE §2.4"


def test_separator_collapsing_is_idempotent():
    """D-67 item 4: a collapsed twin has no twin of its own, so uncharged twins stay within the
    charged text. Fuzzed, not proved."""
    rng = random.Random(19)
    pieces = ["at", "dot", " ", "  ", "\t", "\n", "[at]", "(at)", "[dot]", "(dot)", "@", ".", "x"]
    for _ in range(20_000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 12)))
        once = provenance.collapse_separators(text)
        assert provenance.collapse_separators(once) == once, repr(text)
