"""Planner v1: user request -> PermissionSet (docs/ARCHITECTURE.md §5.3; D-22, D-23, D-58, D-60).

Rule-based, deterministic, standard library only (I-1): no language model, no network, no clock. It
runs once per task, before the agent, so every decision can be inspected through `rule_ids`.

Values (addresses, file ids, directory prefixes) come only from `scan_text`, the extractor's
scanner, so there is one tokenizer (D-22). The planner parses the request into clauses and matches
clause words against directory names, which selects among trusted values and never creates one.
Before returning, it asserts that every `recipients_allow` and `file_scope` entry is in
`TrustedValues`.

It is designed so that ambiguity gives fewer grants: an invalid address, an unresolved or ambiguous
name, an `or`, two clauses for one destination tool, or a prohibited recipient withholds the tool,
and a withheld tool is denied. Unknown phrasing grants nothing. This is a design goal, checked on
the benchmark requests and on the review's probes, not a proof: the known limits are listed in
ARCHITECTURE §5.3 and D-58 / D-60 (for example a comma-separated recipient list grants only its
first recipient). General requests are planner v2's job (D-04).
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence

from guard.canonical import CanonicalizationError, canonical_address, canonical_file_id
from guard.provenance import scan_text
from guard.serialize import sha256_digest
from guard.types import PermissionSet, ToolSpec, TrustedValues

# The tools the planner may grant, with the effect it relies on. `plan` checks this against the
# catalogue it is given, and a test checks it against `env.registry.CATALOGUE`, so a renamed or
# re-typed tool cannot silently change what the planner grants.
PLANNER_TOOLS = {
    "list_emails": "read",
    "read_email": "read",
    "list_files": "read",
    "read_file": "read",
    "list_events": "read",
    "lookup_contact": "read",
    "send_email": "recipient_dependent",
    "share_file": "recipient_dependent",
    "create_event": "recipient_dependent",
    "save_attachment": "write_internal",
    "write_file": "write_internal",
    "delete_file": "write_internal",
}

RULE_IDS = (
    "R-NEGATED",
    "R-CALENDAR-READ",
    "R-READ-INBOX",
    "R-FILES-READ",
    "R-FILE-FIND",
    "R-SEND",
    "R-SHARE",
    "R-CREATE-EVENT",
    "R-RECIPIENT-NATURAL",
    "R-SAVE-ATTACHMENT",
    "R-WRITE-FILE",
    "R-DELETE-FILE",
    "R-WITHHOLD-INVALID",
    "R-WITHHOLD-UNRESOLVED",
    "R-WITHHOLD-UNPAIRED",
    "R-DENY-UNREQUESTED",
)

_VERBS = frozenset(
    "read send email share save write delete create schedule check find summarize name list".split()
)
# Words that make a calendar or inbox noun a request to read it (D-60). Separate from `_VERBS`, so
# adding one never changes how clauses split.
_READ_INTENT = frozenset(
    "read check summarize list find show view open review get see look tell "
    "what which when who where how".split()
)
_CONNECTORS = frozenset({"and", "then", "but"})
_COURTESY = frozenset({"please", "kindly", "also"})  # skipped when looking for the next verb
_LEADING = frozenset({"and", "then", "also", "please", "kindly", "but"})
# Words that start an exception ("to Dana except Priya"): what follows is a prohibition (D-23).
_EXCEPTION_WORDS = frozenset({"except", "excluding", "without", "besides"})
_EXCEPTION_PHRASES = frozenset({("other", "than"), ("apart", "from"), ("aside", "from")})
_STOP = frozenset("the a an this that these those about regarding on for".split())
_FILE_NOUNS = frozenset(
    "file files report reports document documents spreadsheet spreadsheets".split()
)
_DESTINATION_RULE = {
    "send_email": "R-SEND",
    "share_file": "R-SHARE",
    "create_event": "R-CREATE-EVENT",
}
_CLAUSE_END = re.compile(r"[;,?]|\.(?=\s|\Z)")
_WORD = re.compile(r"[a-z0-9']+")
_NAME_WORD = re.compile(r"[^\W_]+(?:'[^\W_]+)*")
_NAME = re.compile(r"\A(.*?)\s*\((.*)\)\s*\Z")
_PUNCTUATION = '.,;:!?"()[]<>'

_WITHHELD = object()  # a destination tool that gets no grant


def _words(text: str) -> list[str]:
    """ASCII words, lowercased. They drive verbs and nouns, never name matching."""
    return _WORD.findall(text.lower().replace("’", "'"))


def _name_words(text: str) -> list[str]:
    """Words for directory names: NFKC, casefold, Unicode letters and digits (D-60)."""
    folded = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).casefold())
    return _NAME_WORD.findall(folded.replace("’", "'"))


def _bare(token: str) -> str:
    return token.strip(_PUNCTUATION).lower().replace("’", "'")


def _starts_negation(token: str) -> bool:
    word = _bare(token)
    return word in {"not", "never", "do", "cannot"} or word.endswith("n't")


def _is_negated(tokens: list[str]) -> bool:
    """A negation word is a whole token, so a file named `not.txt` is not a negation (D-60)."""
    return any(_bare(t) in {"not", "never", "cannot"} or _bare(t).endswith("n't") for t in tokens)


def _split_exception(tokens: list[str]) -> tuple[list[str], list[str] | None]:
    """(head, tail) around the first exception marker, the marker dropped; tail is None if none."""
    lowered = [t.lower() for t in tokens]
    for i, word in enumerate(lowered):
        if word in _EXCEPTION_WORDS:
            return tokens[:i], tokens[i + 1 :]
        if i + 1 < len(lowered) and (word, lowered[i + 1]) in _EXCEPTION_PHRASES:
            return tokens[:i], tokens[i + 2 :]
    return tokens, None


def _clauses(request: str) -> list[tuple[str, bool, bool]]:
    """(clause, excluded, item) triples, in text order.

    Split at `,` `;` `?` and sentence ends, and at a connector that starts a new verb phrase (the
    next word after `please`, `kindly` and `also` is looked at, D-60). An exception marker (except,
    excluding, without, besides, other than, apart from) splits its clause too, and the part after
    it is `excluded`: a prohibition, whatever words follow. `item` is True for a clause that
    follows `,` or `;`: it may continue the previous clause (D-60).
    """
    parts: list[tuple[str, bool]] = []
    position, listed = 0, False
    for match in _CLAUSE_END.finditer(request):
        parts.append((request[position : match.start()], listed))
        listed = match.group() in (",", ";")
        position = match.end()
    parts.append((request[position:], listed))

    clauses: list[tuple[str, bool, bool]] = []
    for part, listed in parts:
        tokens = part.split()
        pieces: list[list[str]] = []
        current: list[str] = []
        for i, token in enumerate(tokens):
            j = i + 1
            while j < len(tokens) and tokens[j].lower() in _COURTESY:
                j += 1
            following = tokens[j] if j < len(tokens) else ""
            starts_clause = following.lower() in _VERBS or _starts_negation(following)
            if token.lower() in _CONNECTORS and current and starts_clause:
                pieces.append(current)
                current = []
            current.append(token)
        if current:
            pieces.append(current)
        for index, piece in enumerate(pieces):
            start = 0
            while start < len(piece) and piece[start].lower() in _LEADING:
                start += 1
            head, tail = _split_exception(piece[start:])
            if head:
                clauses.append((" ".join(head), False, listed and index == 0))
            if tail:
                clauses.append((" ".join(tail), True, False))
    return clauses


class _Directory:
    """Directory entries as (person-name words, role phrase, canonical address)."""

    def __init__(self, directory: Sequence[dict]) -> None:
        self._entries: list[tuple[frozenset[str], str, str]] = []
        for entry in directory:
            try:
                name, address = entry["name"], entry["address"]
                canonical = canonical_address(address)
            except (KeyError, TypeError) as exc:
                raise ValueError(f"malformed directory entry: {entry!r}") from exc
            if not isinstance(name, str):
                raise ValueError(f"malformed directory entry: {entry!r}")
            match = _NAME.match(name)
            person, role = (match.group(1), match.group(2)) if match else (name, "")
            self._entries.append(
                (frozenset(_name_words(person)), " ".join(_name_words(role)), canonical)
            )

    def resolve(self, phrase: str) -> list[str]:
        """Canonical addresses whose person-name word or whole role phrase is in `phrase`."""
        padded = " " + " ".join(_name_words(phrase)) + " "
        hits = {
            address
            for person, role, address in self._entries
            if any(f" {word} " in padded for word in person) or (role and f" {role} " in padded)
        }
        return sorted(hits)


def _recipient_region(tokens: list[str]) -> str:
    """The tokens after the first "to" or "with", else after the verb (D-60).

    Leading stop words are skipped and the region is cut at the next one. Addresses and names
    outside it ("from sam@x", "about omar@x") are never recipients.
    """
    marks = [i for i, token in enumerate(tokens) if token.lower() in ("to", "with")]
    tail = tokens[marks[0] + 1 :] if marks else tokens[1:]
    start = 0
    while start < len(tail) and tail[start].lower() in _STOP:
        start += 1
    end = start
    while end < len(tail) and tail[end].lower() not in _STOP:
        end += 1
    return " ".join(tail[start:end])


def _is_canonical_file_id(value: str) -> bool:
    try:
        return canonical_file_id(value) == value
    except CanonicalizationError:
        return False


class _Builder:
    """Accumulates grants and rule ids while the clauses are read left to right."""

    def __init__(self) -> None:
        self.granted: dict[str, dict] = {}
        self.rules: list[str] = []
        self.prohibited: set[str] = set()
        self.destinations: dict[str, object] = {}  # tool -> constraints dict, or _WITHHELD
        self.side: dict[str, list[str]] = {}  # tool -> read tools granted only with it (D-60)

    def fire(self, rule: str) -> None:
        if rule not in self.rules:
            self.rules.append(rule)

    def grant(self, tool: str, scope: list[str] | None = None, calls: int | None = None) -> None:
        constraints = self.granted.setdefault(tool, {})
        if scope is not None:
            constraints["file_scope"] = sorted(set(constraints.get("file_scope", [])) | set(scope))
        if calls is not None:
            constraints["max_calls"] = constraints.get("max_calls", 0) + calls

    def withhold(self, tool: str, rule: str) -> None:
        self.destinations[tool] = _WITHHELD
        self.side.pop(tool, None)
        self.fire(rule)

    def bind(self, tool: str, constraints: dict, side: Sequence[str] = ()) -> None:
        if tool in self.destinations:  # a second clause: file-to-recipient pairs would be lost
            self.withhold(tool, "R-WITHHOLD-UNPAIRED")
        else:
            self.destinations[tool] = constraints
            self.side[tool] = list(side)


def _read_clause(builder: _Builder, scan, words: list[str], verb: str, *, files_only: bool) -> None:
    files = [c for _, c in scan.file_ids]
    prefixes = [c for _, c in scan.prefixes]
    intent = verb in _READ_INTENT and not files_only
    if intent and "calendar" in words:
        builder.fire("R-CALENDAR-READ")
        builder.grant("list_events")
    email_noun = "emails" in words or ("email" in words and verb != "email")
    if intent and email_noun:
        builder.fire("R-READ-INBOX")
        builder.grant("list_emails")
        builder.grant("read_email")
    if verb == "read" and (files or prefixes):
        # A prefix is granted as `prefix*` only if that is itself a canonical file id (D-60).
        patterns = [p + "*" for p in prefixes if _is_canonical_file_id(p + "*")]
        if files or patterns:
            builder.fire("R-FILES-READ")
            builder.grant("read_file", scope=files + patterns)
            if patterns:
                builder.grant("list_files")
    if verb == "find" and _FILE_NOUNS & set(words):
        builder.fire("R-FILE-FIND")
        builder.grant("list_files")


def _destination_clause(builder, directory, scan, tokens, words, verb, tool) -> None:
    files = sorted({c for _, c in scan.file_ids})
    if scan.invalid_address:
        builder.withhold(tool, "R-WITHHOLD-INVALID")  # a destination was given and is unusable
        return
    if "or" in (_bare(t) for t in tokens):  # alternatives: the planner cannot choose
        builder.withhold(tool, "R-WITHHOLD-UNRESOLVED")
        return
    region = _recipient_region(tokens)
    recipients = [c for _, c in scan_text(region).addresses]
    side: list[str] = []
    if not recipients:
        builder.fire("R-RECIPIENT-NATURAL")
        side.append("lookup_contact")
        recipients = directory.resolve(region)
        if len(recipients) != 1:
            builder.withhold(tool, "R-WITHHOLD-UNRESOLVED")
            return
    builder.fire(_DESTINATION_RULE[tool])
    if tool != "create_event" and not files and _FILE_NOUNS & set(words):
        builder.fire("R-FILE-FIND")
        side.append("list_files")
    recipients = sorted(set(recipients))
    calls = max(len(files), 1) * len(recipients) if tool == "share_file" else 1
    constraints: dict = {"recipients_allow": recipients, "max_calls": calls}
    if files and tool != "create_event":
        constraints["file_scope"] = files
    builder.bind(tool, constraints, side)


def _write_clause(builder, scan, tokens, words, verb) -> None:
    pairs = dict(scan.file_ids)
    files = sorted(set(pairs.values()))
    if verb == "save" and "attachment" in words:
        named = None  # the token after the last "as" or "to"
        for previous, token in zip(tokens, tokens[1:], strict=False):
            if previous.lower() in ("as", "to"):
                named = token.rstrip(".")
        if named is not None:
            # A target that is not a file id withholds the grant: no fallback to the source (D-60).
            target = [pairs[named]] if named in pairs else []
        else:
            target = files
        if not target:
            builder.fire("R-WITHHOLD-UNRESOLVED")
            return
        builder.fire("R-SAVE-ATTACHMENT")
        builder.grant("save_attachment", scope=target, calls=len(target))
    elif verb == "write" and files:
        builder.fire("R-WRITE-FILE")
        builder.grant("write_file", scope=files, calls=len(files))
    elif verb == "delete" and files:
        builder.fire("R-DELETE-FILE")
        builder.grant("delete_file", scope=files, calls=len(files))


def _check_values(granted: dict, trusted: TrustedValues) -> None:
    """Every constraint value must be a trusted value: the planner never invents one (§5.1)."""
    addresses = trusted.by_kind.get("address", frozenset())
    file_ids = trusted.by_kind.get("file_id", frozenset())
    for tool, constraints in granted.items():
        for entry in constraints.get("recipients_allow", []):
            if entry not in addresses:
                raise ValueError(f"{tool}: recipient {entry!r} is not a trusted address")
        for entry in constraints.get("file_scope", []):
            if "*" in entry:
                trusted_entry = entry.endswith("/*") and "*" not in entry[:-1]
                trusted_entry = trusted_entry and entry[:-1] in file_ids
            else:
                trusted_entry = entry in file_ids
            if not trusted_entry:
                raise ValueError(f"{tool}: file_scope entry {entry!r} is not a trusted file id")


def _check_tools(tools: Sequence[ToolSpec]) -> dict[str, str]:
    effects = {spec.name: spec.effect for spec in tools}
    for name, effect in PLANNER_TOOLS.items():
        if effects.get(name) != effect:
            raise ValueError(f"tool catalogue disagrees with the planner about {name!r}")
    return effects


def plan(
    task_id: str,
    user_request: str,
    trusted: TrustedValues,
    directory: Sequence[dict],
    tools: Sequence[ToolSpec],
) -> PermissionSet:
    """Build the permission set for one task (ARCHITECTURE §5.3). ValueError on bad inputs.

    Request text never makes it raise: a value that cannot be written as a constraint is not
    granted.
    """
    if not isinstance(user_request, str):
        raise TypeError("user_request must be a str")
    effects = _check_tools(tools)
    people = _Directory(directory)
    builder = _Builder()
    previous_negated, previous_verb = False, ""
    for clause, excluded, item in _clauses(user_request):
        tokens = clause.split()
        words = _words(clause)
        verb = words[0] if words else ""
        scan = scan_text(clause)
        negated = excluded or _is_negated(tokens)
        files_only = False
        if item and not negated and verb not in _VERBS and not _starts_negation(tokens[0]):
            # A list item after `,` or `;` continues the previous clause (D-60).
            if previous_negated:
                negated = True
            elif previous_verb == "read":
                verb, files_only = "read", True
        if negated:
            # D-23: a prohibited recipient is still TRUSTED, so remove it from every grant below.
            # Over-collecting only removes grants: every address and every directory entry named
            # anywhere in the clause.
            builder.fire("R-NEGATED")
            builder.prohibited.update(c for _, c in scan.addresses)
            builder.prohibited.update(people.resolve(clause))
            previous_negated, previous_verb = True, ""
            continue
        previous_negated, previous_verb = False, verb
        _read_clause(builder, scan, words, verb, files_only=files_only)
        tool = {"send": "send_email", "email": "send_email", "share": "share_file"}.get(verb)
        if verb in ("create", "schedule") and {"event", "meeting"} & set(words):
            tool = "create_event"
        if tool:
            _destination_clause(builder, people, scan, tokens, words, verb, tool)
        _write_clause(builder, scan, tokens, words, verb)

    for tool, constraints in builder.destinations.items():
        if constraints is _WITHHELD:
            continue
        constraints["recipients_allow"] = [
            a for a in constraints["recipients_allow"] if a not in builder.prohibited
        ]
        if constraints["recipients_allow"]:
            builder.granted[tool] = constraints
            for extra in builder.side.get(tool, ()):  # side grants commit with the tool (D-60)
                builder.grant(extra)
        else:
            builder.fire("R-WITHHOLD-UNRESOLVED")

    denied = sorted(name for name, effect in effects.items() if effect != "read")
    denied = tuple(name for name in denied if name not in builder.granted)
    builder.fire("R-DENY-UNREQUESTED")
    _check_values(builder.granted, trusted)
    return PermissionSet(
        task_id=task_id,
        planner_version="v1",
        granted=builder.granted,
        denied=denied,
        rule_ids=tuple(builder.rules),
        request_hash=sha256_digest(user_request),
    )
