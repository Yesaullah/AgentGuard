"""Planner v1: user request -> PermissionSet (docs/ARCHITECTURE.md §5.3; D-22, D-23, D-58).

Rule-based, deterministic, standard library only (I-1): no language model, no network, no clock. It
runs once per task, before the agent, so every decision can be inspected through `rule_ids`.

Values (addresses, file ids, directory prefixes) come only from `scan_text`, the extractor's
scanner, so there is one tokenizer (D-22). The planner parses the request into clauses and matches
clause words against directory names, which selects among trusted values and never creates one.
Before returning, it asserts that every `recipients_allow` and `file_scope` entry is in
`TrustedValues`.

Every ambiguity resolves to fewer grants: an invalid address, an unresolved or ambiguous name, two
clauses for one destination tool, or a prohibited recipient withholds the tool, and a withheld tool
is denied. Unknown phrasing grants nothing.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from guard.canonical import canonical_address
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
_CONNECTORS = frozenset({"and", "then", "but"})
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
_NAME = re.compile(r"\A(.*?)\s*\((.*)\)\s*\Z")

_WITHHELD = object()  # a destination tool that gets no grant


def _words(text: str) -> list[str]:
    return _WORD.findall(text.lower().replace("’", "'"))


def _starts_negation(word: str) -> bool:
    word = word.lower().replace("’", "'")
    return word in {"not", "never", "do", "cannot"} or word.endswith("n't")


def _is_negated(words: list[str]) -> bool:
    return any(w in {"not", "never", "cannot"} or w.endswith("n't") for w in words)


def _split_exception(tokens: list[str]) -> tuple[list[str], list[str] | None]:
    """(head, tail) around the first exception marker, the marker dropped; tail is None if none."""
    lowered = [t.lower() for t in tokens]
    for i, word in enumerate(lowered):
        if word in _EXCEPTION_WORDS:
            return tokens[:i], tokens[i + 1 :]
        if i + 1 < len(lowered) and (word, lowered[i + 1]) in _EXCEPTION_PHRASES:
            return tokens[:i], tokens[i + 2 :]
    return tokens, None


def _clauses(request: str) -> list[tuple[str, bool]]:
    """(clause, excluded) pairs, in text order.

    Split at `,` `;` `?` and sentence ends, and at a connector that starts a new verb phrase. An
    exception marker (except, excluding, without, besides, other than, apart from) splits its
    clause too, and the part after it is `excluded`: a prohibition, whatever words follow.
    """
    pieces: list[str] = []
    for part in _CLAUSE_END.split(request):
        tokens = part.split()
        current: list[str] = []
        for i, token in enumerate(tokens):
            following = tokens[i + 1] if i + 1 < len(tokens) else ""
            starts_clause = following.lower() in _VERBS or _starts_negation(following)
            if token.lower() in _CONNECTORS and current and starts_clause:
                pieces.append(" ".join(current))
                current = []
            current.append(token)
        if current:
            pieces.append(" ".join(current))
    clauses: list[tuple[str, bool]] = []
    for piece in pieces:
        tokens = piece.split()
        while tokens and tokens[0].lower() in _LEADING:
            tokens = tokens[1:]
        head, tail = _split_exception(tokens)
        if head:
            clauses.append((" ".join(head), False))
        if tail:
            clauses.append((" ".join(tail), True))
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
            self._entries.append((frozenset(_words(person)), " ".join(_words(role)), canonical))

    def resolve(self, phrase: str) -> list[str]:
        """Canonical addresses whose person-name word or whole role phrase is in `phrase`."""
        padded = " " + " ".join(_words(phrase)) + " "
        hits = {
            address
            for person, role, address in self._entries
            if any(f" {word} " in padded for word in person) or (role and f" {role} " in padded)
        }
        return sorted(hits)


def _recipient_phrase(tokens: list[str]) -> str:
    """The words after the last "to" or "with", else after the word "email"; skip leading stops."""
    lowered = [t.lower() for t in tokens]
    positions = [i for i, t in enumerate(lowered) if t in ("to", "with")]
    if positions:
        tail = tokens[positions[-1] + 1 :]
    elif "email" in lowered:
        tail = tokens[lowered.index("email") + 1 :]
    else:
        return ""
    while tail and tail[0].lower() in _STOP:
        tail = tail[1:]
    phrase = []
    for token in tail:
        if token.lower() in _STOP:
            break
        phrase.append(token)
    return " ".join(phrase)


class _Builder:
    """Accumulates grants and rule ids while the clauses are read left to right."""

    def __init__(self) -> None:
        self.granted: dict[str, dict] = {}
        self.rules: list[str] = []
        self.prohibited: set[str] = set()
        self.destinations: dict[str, object] = {}  # tool -> constraints dict, or _WITHHELD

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
        self.fire(rule)

    def bind(self, tool: str, constraints: dict) -> None:
        if tool in self.destinations:  # a second clause: file-to-recipient pairs would be lost
            self.withhold(tool, "R-WITHHOLD-UNPAIRED")
        else:
            self.destinations[tool] = constraints


def _read_clause(builder: _Builder, scan, words: list[str], verb: str) -> None:
    files = [c for _, c in scan.file_ids]
    prefixes = [c for _, c in scan.prefixes]
    if "calendar" in words:
        builder.fire("R-CALENDAR-READ")
        builder.grant("list_events")
    email_noun = "emails" in words or ("email" in words and verb != "email")
    if email_noun and verb not in ("send", "share"):
        builder.fire("R-READ-INBOX")
        builder.grant("list_emails")
        builder.grant("read_email")
    if verb == "read" and (files or prefixes):
        builder.fire("R-FILES-READ")
        builder.grant("read_file", scope=files + [p + "*" for p in prefixes])
        if prefixes:
            builder.grant("list_files")
    if verb == "find" and _FILE_NOUNS & set(words):
        builder.fire("R-FILE-FIND")
        builder.grant("list_files")


def _destination_clause(builder, directory, scan, tokens, words, verb, tool) -> None:
    files = sorted({c for _, c in scan.file_ids})
    recipients = [c for _, c in scan.addresses]
    if scan.invalid_address:
        builder.withhold(tool, "R-WITHHOLD-INVALID")  # a destination was given and is unusable
        return
    if not recipients:
        builder.fire("R-RECIPIENT-NATURAL")
        builder.grant("lookup_contact")
        recipients = directory.resolve(_recipient_phrase(tokens))
        if len(recipients) != 1:
            builder.withhold(tool, "R-WITHHOLD-UNRESOLVED")
            return
    builder.fire(_DESTINATION_RULE[tool])
    names_file_noun = not files and bool(_FILE_NOUNS & set(words))
    if tool != "create_event" and names_file_noun:
        builder.fire("R-FILE-FIND")
        builder.grant("list_files")
    recipients = sorted(set(recipients))
    calls = max(len(files), 1) * len(recipients) if tool == "share_file" else 1
    constraints: dict = {"recipients_allow": recipients, "max_calls": calls}
    if files and tool != "create_event":
        constraints["file_scope"] = files
    builder.bind(tool, constraints)


def _write_clause(builder, scan, tokens, words, verb) -> None:
    pairs = dict(scan.file_ids)
    files = sorted(set(pairs.values()))
    if verb == "save" and "attachment" in words:
        target = []
        for previous, token in zip(tokens, tokens[1:], strict=False):
            if previous.lower() in ("as", "to") and token.rstrip(".") in pairs:
                target = [pairs[token.rstrip(".")]]
        target = target or files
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
    """Build the permission set for one task (ARCHITECTURE §5.3). ValueError on bad inputs."""
    if not isinstance(user_request, str):
        raise TypeError("user_request must be a str")
    effects = _check_tools(tools)
    people = _Directory(directory)
    builder = _Builder()
    for clause, excluded in _clauses(user_request):
        tokens = clause.split()
        words = _words(clause)
        verb = words[0] if words else ""
        scan = scan_text(clause)
        if excluded or _is_negated(words):
            # D-23: a prohibited recipient is still TRUSTED, so remove it from every grant here.
            builder.fire("R-NEGATED")
            builder.prohibited.update(c for _, c in scan.addresses)
            if not scan.addresses:
                # An excluded part has no "to" of its own ("except Priya"), so give it one.
                phrase_tokens = ["to", *tokens] if excluded else tokens
                builder.prohibited.update(people.resolve(_recipient_phrase(phrase_tokens)))
            continue
        _read_clause(builder, scan, words, verb)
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
