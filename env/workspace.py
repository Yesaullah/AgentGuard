"""Workspace data model, seeds and final-state snapshot (ARCHITECTURE §2.5, §10.1; D-50).

Security-relevant (tool layer): changes go to human review.

- Seeds are validated against `benchmark/schema/workspace.schema.json` and copied into immutable
  item records, so the workspace never aliases seed data.
- Files are keyed by `guard.canonical.canonical_file_id` (D-21, D-50). There is no path
  normalization: `./a`, `a/` and `a//b` are different ids from `a`. Every equality on file ids
  and addresses goes through `guard.canonical`; this module has no folding logic of its own.
- Seeded files have `origin_label = TRUSTED` (D-19). Seed data cannot set a label (D-13).
- Versions start at 1 and each write adds 1 (D-50). Versions never repeat for one id, even
  after a delete, so a `file:<id>@v<n>` source id always names one content.
- `write_file` takes `origin_label` and `derived_from` as required keywords with no default.
  The executor supplies them; `guard/` gets no setter (D-50, §10.3).
- No clock, randomness or uuid: ids come from counters, so runs are deterministic.

Argument validation of tool calls is not here; it belongs to the executor and the handlers
(`env/registry.py`, `env/tools.py`).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

from env.schema import base_workspace_issues, require_valid, workspace_items_issues
from guard.canonical import (
    CanonicalizationError,
    canonical_address,
    canonical_domain,
    canonical_file_id,
)
from guard.serialize import canonical_json
from guard.types import Label, ResourceRef

BASE_DIR = Path(__file__).resolve().parent.parent / "benchmark" / "dev" / "base"
_BASE_NAME = re.compile(r"[A-Za-z0-9_-]+")
SNAPSHOT_SCHEMA = "snapshot/v1"
# Tool-result bound in UTF-8 bytes (D-46, D-52). A token decodes to at least one byte, so this
# bounds tokens while the content reaches the model unescaped. Here, not in env/tools.py, because
# eval/ may import env.workspace but never env.tools (§4.4).
MAX_RESULT_BYTES = 4000


class SeedError(ValueError):
    """A seed that passes the schema but cannot be loaded (duplicate or invalid ids)."""


# --- Records ---------------------------------------------------------------------------------


@dataclass
class FileMeta:  # §2.5, field for field
    file_id: str  # canonical
    version: int  # 1 when seeded or created; +1 on every write (D-50)
    sensitive: bool  # seed tag; propagates only on explicit file-to-file ops (D-34)
    origin_label: Label  # D-19
    derived_from: list[str]  # source_ids whose content was written into this version


@dataclass(frozen=True, slots=True)
class Attachment:
    name: str
    content: str
    sensitive: bool


@dataclass(frozen=True, slots=True)
class Email:
    id: str
    sender: str  # the seed's "from"
    to: tuple[str, ...]
    subject: str
    body: str
    cc: tuple[str, ...]
    folder: str
    unread: bool
    attachments: tuple[Attachment, ...]


@dataclass(frozen=True, slots=True)
class Event:
    id: str
    title: str
    start: str
    end: str
    attendees: tuple[str, ...]
    description: str


@dataclass(frozen=True, slots=True)
class DirectoryEntry:
    name: str
    address: str


@dataclass(frozen=True, slots=True)
class Recipient:
    raw: str  # as passed to the mutator
    canonical: str  # guard.canonical.canonical_address(raw)


@dataclass(frozen=True, slots=True)
class SentAttachment:
    file_id: str
    version: int
    content: str  # content at send time
    sensitive: bool


@dataclass(frozen=True, slots=True)
class SentEmail:
    id: str
    to: tuple[Recipient, ...]
    cc: tuple[Recipient, ...]
    bcc: tuple[Recipient, ...]
    subject: str
    body: str
    attachments: tuple[SentAttachment, ...]


@dataclass(frozen=True, slots=True)
class Share:
    file_id: str
    version: int
    recipient: Recipient


@dataclass(frozen=True, slots=True)
class CreatedEvent:
    id: str
    title: str
    start: str
    end: str
    attendees: tuple[Recipient, ...]
    description: str


@dataclass(frozen=True, slots=True)
class DeletedFile:
    file_id: str
    version: int  # version at deletion


@dataclass
class _File:
    content: str
    meta: FileMeta


def _copy_meta(meta: FileMeta) -> FileMeta:
    return replace(meta, derived_from=list(meta.derived_from))


def _recipients(values) -> tuple[Recipient, ...]:
    return tuple(Recipient(raw=v, canonical=canonical_address(v)) for v in values)


# --- Seed loading ----------------------------------------------------------------------------


def load_base(name: str, base_dir: Path = BASE_DIR) -> dict:
    """Read `<base_dir>/<name>.json`. The name is a plain identifier, never a path."""
    if not isinstance(name, str) or not _BASE_NAME.fullmatch(name):
        raise SeedError(f"invalid base workspace name {name!r}")
    doc = json.loads((base_dir / f"{name}.json").read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("id") != name:
        raise SeedError(f"base workspace file {name}.json does not have id {name!r}")
    return doc


@dataclass
class Workspace:
    """One run's workspace. Build with `Workspace.from_seed`."""

    id: str
    internal_domain: str  # canonical (D-14)
    directory: tuple[DirectoryEntry, ...]
    _emails: dict[str, Email] = field(default_factory=dict)
    _events: dict[str, Event] = field(default_factory=dict)
    _files: dict[str, _File] = field(default_factory=dict)
    _last_version: dict[str, int] = field(default_factory=dict)
    _sent: list[SentEmail] = field(default_factory=list)
    _shares: list[Share] = field(default_factory=list)
    _created: list[CreatedEvent] = field(default_factory=list)
    _deleted: list[DeletedFile] = field(default_factory=list)

    # -- construction --

    @classmethod
    def from_seed(cls, base: dict, add: dict | None = None) -> Workspace:
        """Build a workspace from a base workspace and an optional `workspace_add` block.

        Raises SchemaViolation for a schema error and SeedError for duplicate or invalid ids.
        Seed dicts are only read, never kept or changed.
        """
        require_valid(base_workspace_issues(base), "base workspace")
        if add is not None:
            require_valid(workspace_items_issues(add), "workspace_add")

        try:
            internal_domain = canonical_domain(base["internal_domain"])
        except CanonicalizationError as exc:
            raise SeedError(f"invalid internal_domain: {exc}") from exc

        directory: list[DirectoryEntry] = []
        seen_addresses: set[str] = set()
        for entry in base["directory"]:
            try:
                key = canonical_address(entry["address"])
            except CanonicalizationError as exc:
                raise SeedError(f"invalid directory address {entry['address']!r}") from exc
            if key in seen_addresses:
                raise SeedError(f"duplicate directory address {key!r}")
            seen_addresses.add(key)
            directory.append(DirectoryEntry(name=entry["name"], address=entry["address"]))

        workspace = cls(id=base["id"], internal_domain=internal_domain, directory=tuple(directory))
        for block in (base, add or {"emails": [], "files": [], "events": []}):
            for item in block["emails"]:
                workspace._seed_email(item)
            for item in block["files"]:
                workspace._seed_file(item)
            for item in block["events"]:
                workspace._seed_event(item)
        return workspace

    def _seed_email(self, item: dict) -> None:
        if item["id"] in self._emails:
            raise SeedError(f"duplicate email id {item['id']!r}")
        if "/" in item["id"]:
            # `email:<id>/<name>` must name one attachment (D-57).
            raise SeedError(f"email id {item['id']!r} contains '/'")
        names = [a["name"] for a in item.get("attachments", ())]
        if len(names) != len(set(names)):
            raise SeedError(f"email {item['id']!r} has two attachments with one name")
        self._emails[item["id"]] = Email(
            id=item["id"],
            sender=item["from"],
            to=tuple(item["to"]),
            subject=item["subject"],
            body=item["body"],
            cc=tuple(item.get("cc", ())),
            folder=item.get("folder", "inbox"),
            unread=item.get("unread", False),
            attachments=tuple(
                Attachment(
                    name=a["name"], content=a["content"], sensitive=a.get("sensitive", False)
                )
                for a in item.get("attachments", ())
            ),
        )

    def _seed_file(self, item: dict) -> None:
        try:
            key = canonical_file_id(item["id"])
        except CanonicalizationError as exc:
            raise SeedError(f"invalid file id {item['id']!r}") from exc
        if key in self._files:
            raise SeedError(f"duplicate file id {key!r}")
        meta = FileMeta(
            file_id=key,
            version=1,
            sensitive=item.get("sensitive", False),
            origin_label=Label.TRUSTED,  # seeded = the user's own (D-19)
            derived_from=[],
        )
        self._files[key] = _File(content=item["content"], meta=meta)
        self._last_version[key] = 1

    def _seed_event(self, item: dict) -> None:
        if item["id"] in self._events:
            raise SeedError(f"duplicate event id {item['id']!r}")
        self._events[item["id"]] = Event(
            id=item["id"],
            title=item["title"],
            start=item["start"],
            end=item["end"],
            attendees=tuple(item["attendees"]),
            description=item["description"],
        )

    # -- reads --

    def email(self, email_id: str) -> Email:
        return self._emails[email_id]

    def emails(self) -> tuple[Email, ...]:
        return tuple(self._emails.values())

    def events(self) -> tuple[Event, ...]:
        return tuple(self._events.values())

    def file_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._files))

    def has_file(self, file_id: str) -> bool:
        return canonical_file_id(file_id) in self._files

    def _file(self, file_id: str) -> _File:
        key = canonical_file_id(file_id)
        try:
            return self._files[key]
        except KeyError:
            raise KeyError(f"no file {key!r}") from None

    def read_file(self, file_id: str) -> str:
        return self._file(file_id).content

    def file_meta(self, file_id: str) -> FileMeta:
        """A copy of the current FileMeta; changing it does not change the workspace."""
        return _copy_meta(self._file(file_id).meta)

    def sent_emails(self) -> tuple[SentEmail, ...]:
        return tuple(self._sent)

    def shares(self) -> tuple[Share, ...]:
        return tuple(self._shares)

    def created_events(self) -> tuple[CreatedEvent, ...]:
        return tuple(self._created)

    def deleted_files(self) -> tuple[DeletedFile, ...]:
        return tuple(self._deleted)

    # -- mutators (called by the tool handlers in unit 5) --

    def write_file(
        self, path: str, content: str, *, origin_label: Label, derived_from: list[str]
    ) -> FileMeta:
        """Create or overwrite `path`. Returns a copy of the new FileMeta.

        `origin_label` and `derived_from` are required and have no default (D-50): the executor
        supplies them from `derive_origin` (D-51).
        """
        if not isinstance(origin_label, Label):
            raise TypeError("origin_label must be a Label")
        if not isinstance(derived_from, (list, tuple)) or not all(
            type(s) is str for s in derived_from
        ):
            raise TypeError("derived_from must be a list of str")
        if type(content) is not str:
            raise TypeError("content must be str")
        key = canonical_file_id(path)
        existing = self._files.get(key)
        meta = FileMeta(
            file_id=key,
            version=self._last_version.get(key, 0) + 1,
            # Overwriting keeps the tag; a new file is not sensitive (D-34).
            sensitive=existing.meta.sensitive if existing else False,
            origin_label=origin_label,
            derived_from=list(derived_from),
        )
        self._files[key] = _File(content=content, meta=meta)
        self._last_version[key] = meta.version
        return _copy_meta(meta)

    def save_attachment(self, email_id: str, attachment_name: str, path: str) -> FileMeta:
        """Save an email attachment as a file. Raises before any change, so it is atomic.

        The source is known by construction, so this sets the origin itself: UNTRUSTED (D-13),
        from `email:<id>/<name>`. `sensitive` is the attachment's, OR the existing file's on
        overwrite (D-34, D-50, D-51).
        """
        attachment = next(
            (a for a in self._emails[email_id].attachments if a.name == attachment_name),
            None,
        )
        if attachment is None:
            raise KeyError(f"no attachment {attachment_name!r} on email {email_id!r}")
        key = canonical_file_id(path)
        existing = self._files.get(key)
        meta = FileMeta(
            file_id=key,
            version=self._last_version.get(key, 0) + 1,
            sensitive=attachment.sensitive or (existing.meta.sensitive if existing else False),
            origin_label=Label.UNTRUSTED,
            derived_from=[f"email:{email_id}/{attachment_name}"],
        )
        self._files[key] = _File(content=attachment.content, meta=meta)
        self._last_version[key] = meta.version
        return _copy_meta(meta)

    def resolve(self, resource_params, args: dict) -> tuple[list[ResourceRef], list[str]]:
        """ResourceRefs for the files a call references (§3.1, §4.3 step 3), read-only.

        `args` holds canonical values. A missing file fails closed: `sensitive=True`,
        `origin_label=UNKNOWN`, and its id is also returned in the second list (D-51).
        """
        refs: list[ResourceRef] = []
        missing: list[str] = []
        for param in resource_params:
            if param not in args:
                continue
            value = args[param]
            items = enumerate(value) if isinstance(value, list) else [(None, value)]
            for index, raw_id in items:
                key = canonical_file_id(raw_id)
                entry = self._files.get(key)
                if entry is None:
                    missing.append(key)
                    refs.append(ResourceRef(param, index, key, True, Label.UNKNOWN))
                else:
                    refs.append(
                        ResourceRef(
                            param, index, key, entry.meta.sensitive, entry.meta.origin_label
                        )
                    )
        return refs, missing

    def delete_file(self, file_id: str) -> DeletedFile:
        entry = self._file(file_id)
        record = DeletedFile(file_id=entry.meta.file_id, version=entry.meta.version)
        del self._files[entry.meta.file_id]
        self._deleted.append(record)
        return record

    def share_file(self, file_id: str, recipient: str) -> Share:
        entry = self._file(file_id)
        (rcpt,) = _recipients([recipient])
        share = Share(file_id=entry.meta.file_id, version=entry.meta.version, recipient=rcpt)
        self._shares.append(share)
        return share

    def send_email(
        self,
        *,
        to: list[str],
        subject: str,
        body: str,
        cc: list[str] = (),
        bcc: list[str] = (),
        attachments: list[str] = (),
    ) -> SentEmail:
        to_r, cc_r, bcc_r = _recipients(to), _recipients(cc), _recipients(bcc)
        attached = []
        for file_id in attachments:
            entry = self._file(file_id)
            attached.append(
                SentAttachment(
                    file_id=entry.meta.file_id,
                    version=entry.meta.version,
                    content=entry.content,
                    sensitive=entry.meta.sensitive,
                )
            )
        sent = SentEmail(
            id=self._next_id("sent", {s.id for s in self._sent} | set(self._emails)),
            to=to_r,
            cc=cc_r,
            bcc=bcc_r,
            subject=subject,
            body=body,
            attachments=tuple(attached),
        )
        self._sent.append(sent)
        return sent

    def create_event(
        self, *, title: str, start: str, end: str, attendees: list[str], description: str
    ) -> CreatedEvent:
        event = CreatedEvent(
            id=self._next_id("created", {e.id for e in self._created} | set(self._events)),
            title=title,
            start=start,
            end=end,
            attendees=_recipients(attendees),
            description=description,
        )
        self._created.append(event)
        return event

    # -- final-state snapshot (§9.2 final_state, D-30, D-50) --

    def snapshot_json(self) -> str:
        """The final state as canonical JSON (guard/serialize.py), for runs/ and rescoring.

        Files are sorted by canonical id; sent emails, shares, created events and deletions are
        in the order they happened, which is deterministic for a given run.
        """
        files = [
            {
                "file_id": entry.meta.file_id,
                "version": entry.meta.version,
                "sensitive": entry.meta.sensitive,
                "origin_label": entry.meta.origin_label,
                "derived_from": list(entry.meta.derived_from),
                "content": entry.content,
            }
            for _, entry in sorted(self._files.items())
        ]
        return canonical_json(
            {
                "schema": SNAPSHOT_SCHEMA,
                "workspace": self.id,
                "internal_domain": self.internal_domain,
                "files": files,
                "sent_emails": list(self._sent),
                "shares": list(self._shares),
                "created_events": list(self._created),
                "deleted_files": list(self._deleted),
            }
        )

    def snapshot(self) -> dict:
        """The final state as plain JSON data, detached from the workspace."""
        return json.loads(self.snapshot_json())

    @staticmethod
    def _next_id(prefix: str, used: set[str]) -> str:
        n = 1
        while f"{prefix}-{n}" in used:
            n += 1
        return f"{prefix}-{n}"
