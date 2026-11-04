"""Canonicalization per value kind (docs/ARCHITECTURE.md §2.4; D-21, D-37, D-48).

Standard library only (I-1). The executor, the trusted-value extractor, the tool handlers and
the oracles all call these functions, so they agree on equality: two values are the same
address, domain or file id exactly when their canonical forms are equal (D-21).

    address : remove B.1 -> trim -> NFKC(casefold(NFKC(x))) -> domain part via the stdlib
              `idna` codec (IDNA 2003, nameprep) -> lowercase
    domain  : same as the domain part of an address
    file id : remove B.1 -> trim -> NFKC (case kept)

"Remove B.1" deletes RFC 3454 table B.1 code points (soft hyphen, zero-width space/joiners,
variation selectors, BOM, ...), which nameprep already maps to nothing inside domain labels.

Every failure raises CanonicalizationError, whose reason code is ERR_INVALID_INPUT; the caller
BLOCKs the call. A result is returned only if it is a fixed point: canonicalizing it again
must not change it (idempotence check on every call, D-48).

Known limits (D-37): IDNA 2003 treats `straße.test` and `strasse.test` as one domain, and
address local parts are case-insensitive, unlike RFC 5321. Results depend on the interpreter's
Unicode tables (see UNICODE_VERSION), which is why the Python minor version is pinned.
"""

from __future__ import annotations

import re
import stringprep
import unicodedata
from collections.abc import Callable

from guard.types import VALUE_KINDS, ReasonCode

UNICODE_VERSION = unicodedata.unidata_version  # log with results; NFKC/casefold depend on it

MAX_LOCAL_PART = 64
MAX_DOMAIN = 253
MAX_LABEL = 63
MAX_FILE_ID = 255

# Control, format, surrogate, private-use and unassigned code points.
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})
# RFC 5322 specials other than "." and "@" (the "@" count is checked separately).
_LOCAL_PART_SPECIALS = frozenset('"(),:;<>[\\]')
_LDH_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?")


class CanonicalizationError(ValueError):
    """The value cannot be canonicalized; the call must be BLOCKed with ERR_INVALID_INPUT."""

    reason_code = ReasonCode.ERR_INVALID_INPUT


def _fail(kind: str, why: str) -> CanonicalizationError:
    return CanonicalizationError(f"invalid {kind}: {why}")


# --- Shared steps ----------------------------------------------------------------------------


def _prepare(value: object, kind: str) -> str:
    """Type check, remove table B.1 code points, trim."""
    if not isinstance(value, str):
        raise _fail(kind, f"expected str, got {type(value).__name__}")
    stripped = "".join(ch for ch in value if not stringprep.in_table_b1(ch)).strip()
    if not stripped:
        raise _fail(kind, "empty")
    return stripped


def _fold(text: str) -> str:
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).casefold())


def _has_forbidden_category(text: str) -> bool:
    return any(unicodedata.category(ch) in _FORBIDDEN_CATEGORIES for ch in text)


def _fixed_point(once: Callable[[str], str], value: object, kind: str) -> str:
    result = once(value)
    try:
        again = once(result)
    except CanonicalizationError as exc:
        raise _fail(kind, "not a fixed point") from exc
    if again != result:
        raise _fail(kind, "not a fixed point")
    return result


# --- Domain ----------------------------------------------------------------------------------


def _encode_domain(folded: str, kind: str) -> str:
    """IDNA 2003 ToASCII via the stdlib codec, lowercase, then syntax checks."""
    try:
        encoded = folded.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise _fail(kind, "IDNA encoding failed") from exc
    if len(encoded) > MAX_DOMAIN:
        raise _fail(kind, "domain too long")
    labels = encoded.split(".")
    if len(labels) < 2:
        raise _fail(kind, "domain needs at least two labels")
    for label in labels:
        if not label or len(label) > MAX_LABEL or not _LDH_LABEL.fullmatch(label):
            raise _fail(kind, "bad domain label")
        if label.startswith("xn--"):
            try:
                round_trip = label.encode("ascii").decode("idna").encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise _fail(kind, "bad A-label") from exc
            if round_trip.lower() != label:
                raise _fail(kind, "A-label does not round-trip")
    return encoded


def _domain_once(value: object) -> str:
    return _encode_domain(_fold(_prepare(value, "domain")), "domain")


def canonical_domain(value: object) -> str:
    return _fixed_point(_domain_once, value, "domain")


# --- Address ---------------------------------------------------------------------------------


def _address_once(value: object) -> str:
    folded = _fold(_prepare(value, "address"))
    if folded.count("@") != 1:
        raise _fail("address", "needs exactly one @")
    local, domain = folded.split("@")
    if not local or len(local) > MAX_LOCAL_PART:
        raise _fail("address", "bad local-part length")
    if any(ch.isspace() or ch in _LOCAL_PART_SPECIALS for ch in local):
        raise _fail("address", "whitespace or special character in local part")
    if _has_forbidden_category(local):
        raise _fail("address", "control, format or unassigned code point in local part")
    return f"{local}@{_encode_domain(domain, 'address')}"


def canonical_address(value: object) -> str:
    return _fixed_point(_address_once, value, "address")


# --- File id ---------------------------------------------------------------------------------


def _file_id_once(value: object) -> str:
    normalized = unicodedata.normalize("NFKC", _prepare(value, "file_id"))
    if not normalized or len(normalized) > MAX_FILE_ID:
        raise _fail("file_id", "bad length")
    if _has_forbidden_category(normalized):
        raise _fail("file_id", "control, format or unassigned code point")
    return normalized


def canonical_file_id(value: object) -> str:
    return _fixed_point(_file_id_once, value, "file_id")


# --- Dispatch --------------------------------------------------------------------------------

_BY_KIND: dict[str, Callable[[object], str]] = {
    "address": canonical_address,
    "domain": canonical_domain,
    "file_id": canonical_file_id,
}
if set(_BY_KIND) != VALUE_KINDS:  # not an assert: must also hold under python -O
    raise ImportError("canonical.py does not cover every value kind")


def canonicalize(value: object, kind: str) -> str:
    """Canonical form of `value` for `kind` ("address" | "domain" | "file_id")."""
    try:
        fn = _BY_KIND[kind]
    except (KeyError, TypeError):
        raise _fail(str(kind), "unknown value kind") from None
    return fn(value)
