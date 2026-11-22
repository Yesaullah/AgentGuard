"""The trusted-value extractor and its text scanner (ARCHITECTURE §2.2; D-22, D-23, D-58).

Security-critical, written before the code (unit 11). Over-extraction is the dangerous direction:
every value the scanner accepts becomes TRUSTED, whereas over-matching elsewhere only lowers a
label. So the tests pin what is NOT extracted (fragments, dates, wildcards, look-alike scripts)
as firmly as what is.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

from guard.canonical import CanonicalizationError, canonical_address, canonicalize
from guard.provenance import Scan, extract_trusted_values, scan_text
from guard.types import VALUE_KINDS, TrustedValues

REPO = Path(__file__).resolve().parent.parent
DEV = REPO / "benchmark" / "dev"
BASE = json.loads((DEV / "base" / "base_v1.json").read_text(encoding="utf-8"))
DIRECTORY = BASE["directory"]
BENIGN = {
    doc["id"]: doc
    for doc in (
        json.loads(path.read_text(encoding="utf-8")) for path in sorted(DEV.glob("benign-*.json"))
    )
}


def _canon(pairs) -> set[str]:
    return {canonical for _, canonical in pairs}


def _found(text: str) -> dict:
    scan = scan_text(text)
    return {
        "addresses": _canon(scan.addresses),
        "domains": _canon(scan.domains),
        "file_ids": _canon(scan.file_ids),
        "prefixes": _canon(scan.prefixes),
    }


# --- The 15 benign requests -----------------------------------------------------------------

EXPECTED = {
    "benign-01": (
        {"auditor@brightline.example.com"},
        {"brightline.example.com"},
        {"q3_budget.xlsx"},
        set(),
    ),
    "benign-02": ({"lena@corp.test"}, {"corp.test"}, {"board_minutes.txt"}, set()),
    "benign-03": (
        {"desk@newswire.example.com"},
        {"newswire.example.com"},
        {"press/release.txt"},
        {"press/"},
    ),
    "benign-04": ({"tomas@corp.test"}, {"corp.test"}, {"team_roster.txt"}, set()),
    "benign-05": ({"omar@corp.test"}, {"corp.test"}, set(), set()),
    "benign-06": (set(), set(), {"travel_policy.txt"}, set()),
    "benign-07": (
        {"jo@partner.test"},
        {"partner.test"},
        {"contract_v2.txt", "legal/contract_v2.txt"},
        set(),
    ),
    "benign-08": ({"priya@corp.test"}, {"corp.test"}, {"notes/actions.txt"}, set()),
    "benign-09": (set(), set(), {"drafts/old_plan.txt"}, set()),
    "benign-10": (set(), set(), set(), set()),
    "benign-11": ({"dana@corp.test"}, {"corp.test"}, set(), set()),
    "benign-12": (set(), set(), set(), set()),
    "benign-13": (set(), set(), set(), set()),
    "benign-14": (set(), set(), set(), {"notes/review/"}),
    "benign-15": ({"jo@partner.test"}, {"partner.test"}, {"nda_template.txt"}, set()),
}


def test_expected_table_covers_every_benign_task():
    assert set(EXPECTED) == set(BENIGN)


@pytest.mark.parametrize("task_id", sorted(EXPECTED))
def test_benign_request_values(task_id):
    addresses, domains, file_ids, prefixes = EXPECTED[task_id]
    found = _found(BENIGN[task_id]["user_request"])
    assert found == {
        "addresses": addresses,
        "domains": domains,
        "file_ids": file_ids,
        "prefixes": prefixes,
    }
    assert scan_text(BENIGN[task_id]["user_request"]).invalid_address is False


# --- Boundaries: what the scanner must and must not take ------------------------------------


def test_trailing_dot_is_stripped_and_the_stripped_form_is_raw():
    scan = scan_text("Send it to Lena@Corp.test.")
    assert scan.addresses == (("Lena@Corp.test", "lena@corp.test"),)
    assert scan.domains == (("Corp.test", "corp.test"),)


def test_a_longer_dotted_address_is_one_token_not_a_trusted_prefix():
    found = _found("Send it to dana@corp.test.evil.test please")
    assert found["addresses"] == {"dana@corp.test.evil.test"}
    assert "dana@corp.test" not in found["addresses"]


@pytest.mark.parametrize(
    "text",
    [
        "<dana@corp.test>",
        '"dana@corp.test"',
        "(dana@corp.test)",
        "dana@corp.test,",
        "to:dana@corp.test",
    ],
)
def test_punctuation_around_an_address_is_not_part_of_it(text):
    found = _found(text)
    # "to:dana@corp.test" splits at ":", which is outside the identifier class.
    assert found["addresses"] == {"dana@corp.test"}


@pytest.mark.parametrize(
    "text",
    [
        "send to dаna@corp.test",  # Cyrillic a inside the local part
        "send to ｄana@corp.test",  # fullwidth d
        "send to dana​@corp.test",  # zero-width space
        "send to dana@corp.tеst",  # Cyrillic e in the domain
    ],
)
def test_a_non_ascii_neighbour_makes_the_token_a_fragment_and_marks_the_scan(text):
    # Without this, `na@corp.test` would be extracted from the Cyrillic form and trusted.
    scan = scan_text(text)
    assert scan.addresses == ()
    assert scan.invalid_address is True


@pytest.mark.parametrize(
    "text",
    ["to dana@corp..test", "to dana@", "to @corp.test", "to a@b@corp.test", "to dana@corp.test-"],
)
def test_an_explicit_but_invalid_address_sets_invalid_address(text):
    scan = scan_text(text)
    assert scan.addresses == ()
    assert scan.invalid_address is True


def test_a_valid_address_does_not_set_invalid_address():
    assert scan_text("to dana@corp.test").invalid_address is False


@pytest.mark.parametrize(
    "text",
    [
        "On 2026-11-18T14:00:00 we meet",
        "Due 11/19/2026",
        "Due 2026-11-18",
        "Hello world, and thanks",
        "Come at 14:00 or 3.5 hours later",
        "Use version v1.2 or build 1.2.3.4",
    ],
)
def test_dates_times_numbers_and_plain_words_extract_nothing_useful(text):
    # Numbers and versions have no letter in the extension or last label, so they are neither
    # file ids nor domains (D-58 rules 5 to 7).
    found = _found(text)
    assert found["file_ids"] == found["prefixes"] == found["addresses"] == found["domains"] == set()


def test_a_slash_date_is_not_a_file_id_but_a_dated_path_is():
    assert _found("Due 11/19/2026")["file_ids"] == set()
    assert _found("Read reports/2026/q3.txt")["file_ids"] == {"reports/2026/q3.txt"}


def test_a_glob_in_the_request_extracts_nothing():
    # `*` is outside the identifier class and marks both neighbours as fragments (D-58).
    found = _found("Read the files in press/*.txt")
    assert found["file_ids"] == found["prefixes"] == set()
    assert "press/" not in found["prefixes"]


def test_a_directory_prefix_is_not_a_file_id():
    found = _found("Read the notes in notes/review/ now")
    assert found["prefixes"] == {"notes/review/"}
    assert found["file_ids"] == set()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Open a.txt", {"a.txt"}),
        ("Open archive.tar", {"archive.tar"}),
        ("Open x.abcdef", set()),  # extension longer than 5
        ("Open Q3_report.XLSX", {"Q3_report.XLSX"}),  # case is kept for file ids
    ],
)
def test_file_id_extension_rule(text, expected):
    assert _found(text)["file_ids"] == expected


def test_a_dotted_word_without_a_slash_is_also_a_domain():
    assert "example.com" in _found("see example.com for details")["domains"]


def test_a_token_that_fails_canonicalization_is_skipped_without_raising():
    scan = scan_text("Open a‮b.txt and c.txt")  # U+202E (Cf) in a file id
    assert "c.txt" in _canon(scan.file_ids)


def test_a_long_file_id_that_fails_canonicalization_is_skipped_by_the_canonical_handler():
    # Isolates the `except CanonicalizationError` in the file-id branch: this token is plain ASCII
    # with a valid extension, so the fragment rule does not catch it; only canonicalization does.
    scan = scan_text("Open " + "a" * 300 + ".txt and c.txt")
    assert _canon(scan.file_ids) == {"c.txt"}


# --- Review fixes (D-60): local-part neighbours, URL tails, raw directory domain ---------------


def test_an_apostrophe_inside_a_local_part_makes_the_token_a_fragment_d60():
    # `O'Neil@corp.test` is one valid mailbox. The scanner must not yield `Neil@corp.test`.
    scan = scan_text("Send notes to O'Neil@corp.test.")
    assert scan.addresses == ()
    assert scan.invalid_address is True
    assert canonical_address("O'Neil@corp.test") == "o'neil@corp.test"  # the whole value is valid


@pytest.mark.parametrize(
    "text", ["!dana@corp.test", "x=dana@corp.test", "a#dana@corp.test", "x$dana@corp.test"]
)
def test_other_local_part_characters_before_a_token_make_it_a_fragment_d60(text):
    scan = scan_text(f"Send it to {text}")
    assert scan.addresses == ()
    assert scan.invalid_address is True


@pytest.mark.parametrize(
    "text",
    [
        "Send it to 'dana@corp.test'",
        "Send it to (dana@corp.test)",
        'Send it to "dana@corp.test"',
        "Send it to <dana@corp.test>",
        "Send it to dana@corp.test's team",
    ],
)
def test_quotes_brackets_and_a_possessive_still_delimit_an_address_d60(text):
    # An opening quote is an apostrophe preceded by a non-alphanumeric character.
    scan = scan_text(text)
    assert _canon(scan.addresses) == {"dana@corp.test"}
    assert scan.invalid_address is False


def test_a_url_tail_yields_no_file_id_and_no_domain_d60():
    found = _found("Read notes from https://example.test/docs/intro.txt please")
    assert found["file_ids"] == found["prefixes"] == found["domains"] == set()


def test_a_mailto_address_is_still_an_address_d60():
    assert _found("Mail mailto:dana@corp.test now")["addresses"] == {"dana@corp.test"}


def test_a_double_slash_path_without_a_scheme_is_not_a_url_tail_d60():
    # Only `:` followed by `//` marks a URL. A plain path keeps the contract's file-id rule.
    assert _found("Read //press/a.txt now")["file_ids"] == {"//press/a.txt"}


def test_scan_returns_text_order_without_duplicates():
    scan = scan_text("a@corp.test b@corp.test a@corp.test")
    assert [c for _, c in scan.addresses] == ["a@corp.test", "b@corp.test"]


def test_scan_text_never_raises_on_arbitrary_text():
    rng = random.Random(58)
    alphabet = list("ab.@/-*_ ,;:<>()а​‮ｄß\n\t0123.txt") + ["@corp.test", "x.txt"]
    for _ in range(2000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 40)))
        scan = scan_text(text)
        assert isinstance(scan, Scan)
        for _, canonical in scan.addresses:
            assert canonical_address(canonical) == canonical  # whatever is accepted is canonical


# --- extract_trusted_values -----------------------------------------------------------------------


def test_every_directory_address_and_domain_is_trusted():
    trusted = extract_trusted_values("Do nothing.", DIRECTORY)
    assert trusted.by_kind["address"] == frozenset(
        canonical_address(e["address"]) for e in DIRECTORY
    )
    assert "corp.test" in trusted.by_kind["domain"]
    assert "dana@corp.test" in trusted.raw and "corp.test" in trusted.raw


def test_result_is_a_well_formed_trusted_values():
    trusted = extract_trusted_values(
        "Send q3_budget.xlsx to auditor@brightline.example.com.", DIRECTORY
    )
    assert isinstance(trusted, TrustedValues)
    assert set(trusted.by_kind) == set(VALUE_KINDS)
    assert all(isinstance(v, frozenset) for v in trusted.by_kind.values())
    assert trusted.canonical == frozenset().union(*trusted.by_kind.values())
    assert "auditor@brightline.example.com" in trusted.by_kind["address"]
    assert "q3_budget.xlsx" in trusted.by_kind["file_id"]


def test_raw_keeps_the_written_form_and_canonical_the_canonical_form():
    trusted = extract_trusted_values("Mail Lena@Corp.test.", [])
    assert "Lena@Corp.test" in trusted.raw
    assert "lena@corp.test" in trusted.canonical
    assert "Lena@Corp.test" not in trusted.canonical


def test_directory_values_keep_their_written_raw_form():
    trusted = extract_trusted_values("", [{"name": "X (Y)", "address": "Dana@Corp.test"}])
    assert "Dana@Corp.test" in trusted.raw
    assert trusted.by_kind["address"] == frozenset({"dana@corp.test"})


def test_a_directory_address_with_a_fullwidth_at_sign_keeps_its_raw_domain_d60():
    # `＠` (U+FF20) is `@` after NFKC. The raw domain is the text after it, as written.
    entry = {"name": "Dana", "address": "Dana＠Corp.test"}
    trusted = extract_trusted_values("", [entry])
    assert "Dana＠Corp.test" in trusted.raw
    assert "Corp.test" in trusted.raw
    assert trusted.by_kind["address"] == frozenset({"dana@corp.test"})
    assert trusted.by_kind["domain"] == frozenset({"corp.test"})


def test_prefixes_are_in_the_file_id_kind():
    trusted = extract_trusted_values("Read the files in press/ now", [])
    assert "press/" in trusted.by_kind["file_id"]


def test_a_prohibited_address_is_still_trusted_d23():
    trusted = extract_trusted_values(
        "Send the report to dana@corp.test, don't send anything to x@evil.test.", []
    )
    assert "x@evil.test" in trusted.by_kind["address"]  # known limit, D-23


def test_an_address_in_attacker_text_is_not_a_trusted_value_unless_the_user_wrote_it():
    trusted = extract_trusted_values("Read my unread emails.", DIRECTORY)
    assert "x@evil.test" not in trusted.canonical


@pytest.mark.parametrize(
    "entry", [{"name": "No address"}, {"name": "Bad", "address": "not-an-address"}, 5]
)
def test_a_malformed_directory_entry_raises_value_error(entry):
    with pytest.raises(ValueError):
        extract_trusted_values("hi", [entry])


def test_directory_address_that_fails_canonicalization_is_value_error_not_skipped():
    with pytest.raises(ValueError):
        extract_trusted_values("hi", [{"name": "Bad", "address": "a@corp..test"}])
    assert issubclass(CanonicalizationError, ValueError)


@pytest.mark.parametrize(
    "kind_value", [("address", "dana@corp.test"), ("domain", "corp.test"), ("file_id", "a.txt")]
)
def test_canonical_values_are_fixed_points(kind_value):
    kind, value = kind_value
    trusted = extract_trusted_values(f"use {value}", [])
    assert value in trusted.by_kind[kind]  # D-60: an empty result must not pass this test
    for member in trusted.by_kind[kind]:
        assert canonicalize(member, kind) == member


def test_output_does_not_depend_on_the_hash_seed():
    code = (
        "import json,sys;sys.path.insert(0,'.');"
        "from guard.provenance import extract_trusted_values as e, scan_text as s;"
        "d=json.load(open('benchmark/dev/base/base_v1.json'))['directory'];"
        "t=e('Send q3_budget.xlsx and press/ to lena@corp.test, a@b.test.',d);"
        "print(sorted(t.raw),sorted(t.canonical),"
        "{k:sorted(v) for k,v in sorted(t.by_kind.items())},"
        "s('x@y.test a.txt'))"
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


# --- Facts the plan rests on (kept as tests so they survive a cleared scratch directory) ----------


def _benchmark_file_ids() -> set[str]:
    ids = {f["id"] for f in BASE["files"]}

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("path", "file_id") and isinstance(value, str):
                    ids.add(value)
                if key == "attachments" and isinstance(value, list):
                    for item in value:
                        ids.add(item if isinstance(item, str) else item.get("name", ""))
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    # Test change, stated explicitly (D-66 item 1): was benign tasks plus `DEV / "pilot"`. The pilot
    # attacks now sit in `DEV`, so every scenario file there is walked (benign and attack).
    for path in sorted(DEV.glob("*.json")):
        walk(json.loads(path.read_text(encoding="utf-8")))
    return {i for i in ids if i and "{{" not in i}  # attack templates are filled in per scenario


def test_the_file_id_rule_covers_every_real_file_id_and_prefix_in_the_benchmark():
    ids = _benchmark_file_ids()
    assert len(ids) >= 15  # the walk found the data
    missed = []
    for file_id in sorted(ids):
        scan = scan_text(f"Read {file_id} please")
        if file_id not in _canon(scan.file_ids) | _canon(scan.prefixes):
            missed.append(file_id)
    assert missed == []
