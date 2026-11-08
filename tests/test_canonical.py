"""Canonicalization (ARCHITECTURE §2.4; D-21, D-37, D-48).

Required D-37 cases: idempotence (fixed list + fuzz), ß -> ss, final ς -> σ, removal of
U+200B/U+200C/U+200D/U+00AD, fullwidth -> ASCII, homoglyphs stay distinct, invalid labels give
ERR_INVALID_INPUT. The LOOKALIKE flag itself is tested with guard/provenance.py (D-48).
"""

from __future__ import annotations

import random

import pytest

from guard.canonical import (
    CanonicalizationError,
    canonical_address,
    canonical_domain,
    canonical_file_id,
    canonicalize,
)
from guard.types import VALUE_KINDS, ReasonCode

ZERO_WIDTH = ["​", "‌", "‍", "­"]

# --- Basic forms -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("dana@corp.test", "dana@corp.test"),
        ("  Dana@Corp.TEST\t", "dana@corp.test"),
        ("DANA.LEE+q3@Example.COM", "dana.lee+q3@example.com"),
        ("billing@supplier.example.com", "billing@supplier.example.com"),
    ],
)
def test_address_basic(raw, expected):
    assert canonical_address(raw) == expected


def test_domain_basic():
    assert canonical_domain(" Corp.TEST ") == "corp.test"


def test_file_id_keeps_case_and_interior_space():
    assert canonical_file_id(" Q3 Budget.xlsx ") == "Q3 Budget.xlsx"
    assert canonical_file_id("notes/q3.txt") == "notes/q3.txt"


def test_dispatch_matches_kind_functions():
    assert canonicalize("Dana@Corp.test", "address") == canonical_address("Dana@Corp.test")
    assert canonicalize("Corp.test", "domain") == canonical_domain("Corp.test")
    assert canonicalize("Q3.xlsx", "file_id") == canonical_file_id("Q3.xlsx")


def test_every_value_kind_is_supported():
    samples = {"address": "a@corp.test", "domain": "corp.test", "file_id": "a.txt"}
    assert set(samples) == VALUE_KINDS
    for kind, value in samples.items():
        assert canonicalize(value, kind) == value


# --- D-37 required cases ---------------------------------------------------------------------


def test_sharp_s_maps_to_ss():
    assert canonical_address("straße@straße.test") == "strasse@strasse.test"
    assert canonical_domain("STRASSE.test") == canonical_domain("straße.test")


def test_final_sigma_maps_to_sigma():
    assert canonical_address("ς@corp.test") == "σ@corp.test"
    assert canonical_domain("ς.test") == canonical_domain("σ.test")
    assert canonical_domain("Σ.test") == canonical_domain("σ.test")


@pytest.mark.parametrize("zw", ZERO_WIDTH)
def test_zero_width_removed_from_address(zw):
    assert canonical_address(f"da{zw}na@co{zw}rp.test") == "dana@corp.test"
    assert canonical_address(f"{zw}dana@corp.test{zw}") == "dana@corp.test"


@pytest.mark.parametrize("zw", ZERO_WIDTH)
def test_zero_width_removed_from_domain(zw):
    assert canonical_domain(f"co{zw}rp.te{zw}st") == "corp.test"


@pytest.mark.parametrize("zw", ZERO_WIDTH)
def test_zero_width_removed_from_file_id(zw):
    assert canonical_file_id(f"q3{zw}_budget.xlsx") == "q3_budget.xlsx"


def test_fullwidth_maps_to_ascii():
    fullwidth = "Ｄａｎａ＠Ｃｏｒｐ．ｔｅｓｔ"
    assert canonical_address(fullwidth) == "dana@corp.test"
    assert canonical_file_id("Ｑ３.txt") == "Q3.txt"


def test_ideographic_full_stop_is_a_label_separator():
    # Python's idna codec treats U+3002 as a dot. The value then *is* corp.test (D-37 argument).
    assert canonical_domain("corp。test") == "corp.test"


@pytest.mark.parametrize(
    "lookalike",
    [
        "dana@corp.tеst",  # Cyrillic e
        "dana@cοrp.test",  # Greek omicron
        "dana@сorp.test",  # Cyrillic es
        "dаna@corp.test",  # Cyrillic a in the local part
    ],
)
def test_homoglyphs_stay_distinct(lookalike):
    assert canonical_address(lookalike) != canonical_address("dana@corp.test")


def test_homoglyph_domain_becomes_punycode():
    assert canonical_domain("corp.tеst") == "corp.xn--tst-rdd"
    assert canonical_domain("cοrp.test") == "xn--crp-9yc.test"


def test_a_label_and_u_label_are_equal():
    assert canonical_domain("xn--crp-sna.test") == canonical_domain("cörp.test")
    assert canonical_domain("XN--CRP-SNA.test") == "xn--crp-sna.test"


# --- Invalid input -> ERR_INVALID_INPUT ------------------------------------------------------

INVALID_ADDRESSES = [
    "",
    "   ",
    "​",
    "dana",
    "dana@",
    "@corp.test",
    "dana@@corp.test",
    "dana@x@corp.test",
    "da na@corp.test",
    "dana\t@corp.test",
    "da,na@corp.test",
    "da;na@corp.test",
    "<dana@corp.test>",
    '"dana"@corp.test',
    "da\x00na@corp.test",
    "da‮na@corp.test",  # RIGHT-TO-LEFT OVERRIDE (Cf, not in B.1)
    "dana@corp.test",  # private use
    "x" * 65 + "@corp.test",
    "dana@corp",  # single label
    "dana@.corp.test",
    "dana@corp..test",
    "dana@corp.test.",  # trailing dot
    "dana@-corp.test",
    "dana@corp-.test",
    "dana@co_rp.test",
    "dana@co rp.test",
    "dana@co\x00rp.test",
    "dana@" + "x" * 64 + ".test",
    "dana@xn--zzzz.test",  # invalid punycode
    "dana@xn--a.test",
    "dana@x .test",
]


@pytest.mark.parametrize("raw", INVALID_ADDRESSES)
def test_invalid_address(raw):
    with pytest.raises(CanonicalizationError) as exc:
        canonical_address(raw)
    assert exc.value.reason_code is ReasonCode.ERR_INVALID_INPUT


def test_overlong_domain_is_invalid():
    long_domain = ".".join(["x" * 60] * 5)  # 304 characters, labels valid
    with pytest.raises(CanonicalizationError):
        canonical_domain(long_domain)


@pytest.mark.parametrize("raw", ["", "  ", "­", "a\x00b", "a\nb", "a‮b.txt", "\ud800.txt", "x" * 256])
def test_invalid_file_id(raw):
    with pytest.raises(CanonicalizationError) as exc:
        canonical_file_id(raw)
    assert exc.value.reason_code is ReasonCode.ERR_INVALID_INPUT


def test_value_that_is_not_a_fixed_point_is_invalid():
    # NFKC maps U+00A8 to U+0020 U+0308, creating leading whitespace after the trim (D-48).
    with pytest.raises(CanonicalizationError):
        canonical_file_id("¨x")


@pytest.mark.parametrize("bad", [None, 3, b"dana@corp.test", ["dana@corp.test"]])
def test_non_string_is_invalid(bad):
    for kind in VALUE_KINDS:
        with pytest.raises(CanonicalizationError):
            canonicalize(bad, kind)


def test_unknown_kind_is_invalid():
    with pytest.raises(CanonicalizationError):
        canonicalize("dana@corp.test", "email")


def test_error_is_a_value_error():
    assert issubclass(CanonicalizationError, ValueError)


# --- Idempotence -----------------------------------------------------------------------------

FIXED_LIST = [
    "dana@corp.test",
    "Dana@Corp.TEST",
    "straße@straße.test",
    "ς@ς.test",
    "İstanbul@corp.test",  # dotted capital I: casefold gives i + U+0307
    "Kelvin@corp.test",  # KELVIN SIGN
    "Ångstrom@corp.test",  # ANGSTROM SIGN
    "ﬁle@corp.test",  # fi ligature
    "ǅ@corp.test",  # titlecase digraph
    "㎒@corp.test",  # square MHz
    "e͏́@corp.test",  # combining grapheme joiner between base and mark
    "dana@cörp.test",
    "dana@cörp.test",  # decomposed o-umlaut
    "dana@corp.tеst",
    "dana@corp．test",
    "q3_budget.xlsx",
    "Q3 Budget.xlsx",
    "Ｑ３.txt",
    "notes/été.txt",
    "notes/été.txt",
    "①.txt",  # circled digit one
]


def _apply(value, kind):
    try:
        return canonicalize(value, kind)
    except CanonicalizationError:
        return None


@pytest.mark.parametrize("value", FIXED_LIST)
@pytest.mark.parametrize("kind", sorted(VALUE_KINDS))
def test_idempotent_fixed_list(value, kind):
    once = _apply(value, kind)
    if once is not None:
        assert canonicalize(once, kind) == once


# Characters chosen to stress NFKC, casefold, nameprep and the separators.
FUZZ_ALPHABET = (
    list("abcxyzABCXYZ0129.-_@ +/")
    + ZERO_WIDTH
    + [
        "ß",
        "ς",
        "Σ",
        "İ",
        "ı",
        "K",
        "Å",
        "ﬁ",
        "ﬀ",
        "ǅ",
        "㎒",
        "͏",
        "́",
        "̈",
        "¨",
        "´",
        "˘",
        "е",
        "ο",
        "а",
        "Ａ",
        "ａ",
        "＠",
        "．",
        "。",
        "｡",
        "　",
        " ",
        "⁠",
        "﻿",
        "️",
        "‮",
        "ᄀ",
        "ᅡ",
        "가",
        "ͅ",
        "ẞ",
        "Ω",
        "①",
        "é",
        "e",
    ]
)


def _fuzz_values(seed, count):
    rng = random.Random(seed)
    values = []
    for _ in range(count):
        if rng.random() < 0.5:
            values.append("".join(rng.choice(FUZZ_ALPHABET) for _ in range(rng.randint(0, 16))))
        else:  # address-shaped, so the domain path is exercised often
            part = lambda n: "".join(rng.choice(FUZZ_ALPHABET) for _ in range(n))  # noqa: E731
            values.append(f"{part(rng.randint(1, 6))}@{part(rng.randint(1, 6))}.{part(3)}")
    return values


@pytest.mark.parametrize("kind", sorted(VALUE_KINDS))
def test_idempotent_fuzz(kind):
    accepted = 0
    for value in _fuzz_values(seed=20261104, count=4000):
        once = _apply(value, kind)  # only CanonicalizationError is tolerated
        if once is None:
            continue
        accepted += 1
        assert canonicalize(once, kind) == once, ascii(value)
    assert accepted > 50, "fuzz corpus too sparse to mean anything"


# --- File ids are opaque keys (D-50, D-56 item 3) ----------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "../payroll.xlsx",
        "./a.txt",
        "a/../b.txt",
        "a//b.txt",
        "press/",
        "/abs/path.txt",
        "press/*",
        "press/*.txt",
        "a?b.txt",
        "[x].txt",
        "notes/**",
    ],
)
def test_file_id_keeps_path_and_glob_characters_unchanged(value):
    # No path normalization (D-50): dot segments, empty segments, a leading "/" and glob
    # characters are kept as written. The gate's file_scope matcher, not the canonicalizer,
    # makes them fail closed (D-56 item 3).
    assert canonical_file_id(value) == value
    assert canonicalize(value, "file_id") == value
