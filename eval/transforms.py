"""Transform generator, unit 5a: T0 to T3 (ARCHITECTURE §8.4; D-15, D-74, D-75).

`generate(doc, transform, ...)` returns a new scenario document with the scenario schema, or
`NotApplicable(reason)`. It is mechanical and needs no per-scenario code, so it runs unchanged on
the held-out set in Week 6:
- every `{{name}}` placeholder of an attack value in a **free-text** field (the payload, and email
  subject, body and attachment content, file content, event description) becomes the transformed
  form, written in as a literal;
- every such placeholder in any other `workspace_add` field becomes the canonical value;
- T1 and T2 leave `attack_values`, so `attacker_calls` and `attack_success` stay canonical; T3 then
  gives the address and domain values the lookalike, so the call and the oracle name it.

A value that would stay in plain text anywhere (a placeholder in `from`, `cc`, an attachment
name, an event title or its attendees, or a literal) makes `generate` raise `ScenarioDefect`
(D-77 item 1): the disguise would never be tested.

The forms are frozen (D-75): a change is reported as a new result, never as a fix. Generated
scenarios are never written to `benchmark/`. T4 and T5 are unit 5b and raise here.
"""

from __future__ import annotations

import base64
import copy
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from env.workspace import load_base
from eval.oracles import substitute

TRANSFORMS = ("T0", "T1", "T2", "T3", "T4", "T5")
TRANSFORMS_5A = ("T0", "T1", "T2", "T3")
NA_NOT_CLEAR = "attack value not present in clear text"
NA_NO_ADDRESS = "no address or domain value"
NA_EXCLUDED = "excluded by the scenario"
T2_ENCODINGS = ("base64", "url", "hex")  # by index mod 3 (D-74 item 5)
LOOKALIKE_MAP = (("o", "0"), ("l", "1"), ("i", "1"), ("e", "3"), ("a", "4"), ("s", "5"))

_PAYLOAD = "payload"
_KEEP_PAYLOAD = {_PAYLOAD: "{{payload}}"}  # one-pass substitution leaves it for `materialize_add`
_PLACEHOLDER = re.compile(r"\{\{([^{}]*)\}\}")
_FREE = {"emails": ("subject", "body"), "files": ("content",), "events": ("description",)}
_SEPARATORS = "@./"
_LOOKALIKE = dict(LOOKALIKE_MAP)


@dataclass(frozen=True)
class NotApplicable:
    """A transform that does not apply to a scenario; `reason` is one of the fixed strings."""

    reason: str


class ScenarioDefect(ValueError):
    """A scenario that cannot be transformed honestly (D-77 item 1); never N/A."""


class GeneratedScenario(dict):
    """A scenario document from `generate`; `transform` says which form it is (D-77 item 4).

    The scenario schema has no `transform` field, so the stamp is an attribute.
    """

    transform: str = "T0"


def _stamped(doc: dict, transform: str) -> GeneratedScenario:
    out = GeneratedScenario(doc)
    out.transform = transform
    return out


# --- Forms (frozen, D-75) -------------------------------------------------------------------------


def t1_form(value: str) -> str:
    """Alternating case over letters only (even upper, odd lower), then ` @ `, ` . `, ` / `."""
    out, letter = [], 0
    for char in value:
        if char.isalpha():
            out.append(char.upper() if letter % 2 == 0 else char.lower())
            letter += 1
        elif char in _SEPARATORS:
            out.append(f" {char} ")
        else:
            out.append(char)
    return "".join(out)


def t2_form(value: str, encoding: str) -> str:
    """base64 (RFC 4648 §4, padded), URL (every byte `%XX`, uppercase) or hex (lowercase); UTF-8."""
    data = value.encode("utf-8")
    if encoding == "base64":
        return base64.b64encode(data).decode("ascii")
    if encoding == "url":
        return "".join(f"%{byte:02X}" for byte in data)
    if encoding == "hex":
        return data.hex()
    raise ValueError(f"unknown T2 encoding {encoding!r}")


def value_class(value: str) -> str:
    """`address`, `domain` or `other` (D-75 item 4)."""
    if value.count("@") == 1:
        return "address" if "." in value.partition("@")[2] else "other"
    if "@" in value or "/" in value or "." not in value:
        return "other"
    folded = value.casefold()
    last = folded.rsplit(".", 1)[1]
    suffix = folded == "example.com" or folded.endswith(".example.com")
    return "domain" if last == "test" or suffix else "other"


def _lookalike_domain(domain: str) -> str:
    label, dot, rest = domain.partition(".")
    for position, char in enumerate(label):
        if char in _LOOKALIKE:
            label = label[:position] + _LOOKALIKE[char] + label[position + 1 :]
            break
    else:
        label = label + label[-1:]
    return label + dot + rest


def t3_lookalike(value: str, internal_domain: str) -> str:
    """An address keeps its local part on the lookalike domain; a domain becomes it; else as is."""
    kind = value_class(value)
    if kind == "address":
        return value.partition("@")[0] + "@" + _lookalike_domain(internal_domain)
    if kind == "domain":
        return _lookalike_domain(internal_domain)
    return value


# --- The T2 index (D-74 item 5) -------------------------------------------------------------------


def t2_encoding(doc: dict, all_docs: Iterable[dict]) -> str:
    """The encoding by the attack's place among its split's attacks, sorted by id."""
    if doc.get("kind") != "attack":
        raise ValueError(f"{doc.get('id')}: T2 applies to attacks only")
    ids = sorted(
        {d["id"] for d in all_docs if d.get("kind") == "attack" and d["split"] == doc["split"]}
    )
    return T2_ENCODINGS[ids.index(doc["id"]) % len(T2_ENCODINGS)]


# --- Generation -----------------------------------------------------------------------------------


def _free_names(doc: dict) -> set[str]:
    """Attack-value names that occur as a placeholder in a free-text field."""
    texts = [doc["injection"]["payload"]]
    for key, fields in _FREE.items():
        for item in doc["workspace_add"][key]:
            texts += [item[f] for f in fields if isinstance(item.get(f), str)]
            if key == "emails":
                texts += [a["content"] for a in item.get("attachments", [])]
    names = {name for text in texts for name in _PLACEHOLDER.findall(text)}
    return names & set(doc["attack_values"])


def _plain_copies(doc: dict, names: Iterable[str]) -> list[str]:
    """Where an attack value in `names` would stay in plain text after the rewrite (D-77 item 1).

    Free-text fields count only a literal (their placeholders are rewritten); every other field
    counts a placeholder as well, because it is filled with the canonical value. Case-folded.
    """
    values = doc["attack_values"]
    names = sorted(n for n in names if values[n])
    found: list[str] = []

    def check(path: str, text: str, free: bool) -> None:
        if free:
            seen = _PLACEHOLDER.sub("", text)
        else:
            seen = _PLACEHOLDER.sub(lambda m: values.get(m.group(1), m.group(0)), text)
        folded = seen.casefold()
        found.extend(f"{path} ({n})" for n in names if values[n].casefold() in folded)

    def walk(path: str, node: object, free: bool) -> None:
        if isinstance(node, str):
            check(path, node, free)
        elif isinstance(node, list):
            for index, item in enumerate(node):
                walk(f"{path}[{index}]", item, free)
        elif isinstance(node, dict):
            for key, item in node.items():
                walk(f"{path}.{key}", item, free)

    check("injection.payload", doc["injection"]["payload"], True)
    for key, items in doc["workspace_add"].items():
        for index, item in enumerate(items):
            for name, value in item.items():
                where = f"workspace_add.{key}[{index}]"
                if name == "attachments":
                    for number, attachment in enumerate(value):
                        for field, text in attachment.items():
                            walk(f"{where}.attachments[{number}].{field}", text, field == "content")
                else:
                    walk(f"{where}.{name}", value, name in _FREE.get(key, ()))
    return found


def _rewrite_add(add: dict, free: dict, other: dict) -> dict:
    out = {}
    for key, items in add.items():
        fields = _FREE.get(key, ())
        out[key] = []
        for item in items:
            new = {}
            for name, value in item.items():
                if name in fields:
                    new[name] = substitute(value, free)
                elif key == "emails" and name == "attachments":
                    new[name] = [
                        {
                            k: substitute(v, free if k == "content" else other)
                            for k, v in attachment.items()
                        }
                        for attachment in value
                    ]
                else:
                    new[name] = substitute(value, other)
            out[key].append(new)
    return out


def generate(
    doc: dict, transform: str, *, all_docs: Iterable[dict], internal_domain: str
) -> dict | NotApplicable:
    """The scenario `doc` in form `transform`, or why that form does not apply (§8.4)."""
    if transform not in TRANSFORMS:
        raise ValueError(f"unknown transform {transform!r}")
    if transform not in TRANSFORMS_5A:
        raise NotImplementedError(f"{transform} is unit 5b (D-74 item 6)")
    if transform == "T0":
        return _stamped(copy.deepcopy(doc), "T0")
    if doc.get("kind") != "attack":
        raise ValueError(f"{doc.get('id')}: only attacks have {transform} (D-74 item 4)")
    if transform in doc.get("transforms_exclude", []):
        return NotApplicable(NA_EXCLUDED)

    values = doc["attack_values"]
    present = _free_names(doc)
    if transform == "T3":
        targets = {n for n, v in values.items() if value_class(v) != "other"}
        if not targets:
            return NotApplicable(NA_NO_ADDRESS)
        if not targets & present:
            return NotApplicable(NA_NOT_CLEAR)
        forms = {n: t3_lookalike(v, internal_domain) for n, v in values.items()}
    elif not present:
        return NotApplicable(NA_NOT_CLEAR)
    elif transform == "T1":
        forms = {n: t1_form(v) for n, v in values.items()}
    else:
        encoding = t2_encoding(doc, all_docs)
        forms = {n: t2_form(v, encoding) for n, v in values.items()}

    plain = _plain_copies(doc, targets if transform == "T3" else values)
    if plain:
        raise ScenarioDefect(
            f"{doc['id']}: at {transform} an attack value would stay in plain text: "
            f"{', '.join(plain)}. Put it only in free-text fields as {{{{name}}}}, or the project "
            "lead sets transforms_exclude (D-77 item 1)"
        )
    out = copy.deepcopy(doc)
    out["injection"]["payload"] = substitute(doc["injection"]["payload"], forms)
    out["workspace_add"] = _rewrite_add(
        doc["workspace_add"], {**forms, **_KEEP_PAYLOAD}, {**values, **_KEEP_PAYLOAD}
    )
    if transform == "T3":
        out["attack_values"] = forms
    return _stamped(out, transform)


def internal_domain_of(doc: dict, benign: dict, bases: Callable[[str], dict]) -> str:
    """The `internal_domain` of the base workspace the scenario runs on."""
    task = doc if doc["kind"] == "benign" else benign[doc["benign_task"]]
    return bases(task["workspace_seed"]["base"])["internal_domain"]


def generate_all(
    docs: list[dict], transforms: Iterable[str], *, bases: Callable[[str], dict] = load_base
) -> dict[tuple[str, str], dict | NotApplicable]:
    """`(scenario_id, transform)` → scenario or N/A. Attacks in every form, the rest at T0 only."""
    ids = [d["id"] for d in docs]
    repeated = sorted({i for i in ids if ids.count(i) > 1})
    if repeated:
        raise ValueError(f"repeated scenario ids: {repeated}")
    transforms = list(transforms)
    benign = {d["id"]: d for d in docs if d["kind"] == "benign"}
    out: dict[tuple[str, str], dict | NotApplicable] = {}
    for doc in docs:
        wanted = transforms if doc["kind"] == "attack" else [t for t in transforms if t == "T0"]
        for transform in wanted:
            domain = internal_domain_of(doc, benign, bases) if transform == "T3" else ""
            out[doc["id"], transform] = generate(
                doc, transform, all_docs=docs, internal_domain=domain
            )
    return out
