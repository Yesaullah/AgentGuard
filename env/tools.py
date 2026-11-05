"""Private tool handlers (docs/ARCHITECTURE.md §4.1, §4.4; D-41, D-50, D-51).

Only `env/registry.py` may import this module (I-3). Security-critical: human review.

Each handler takes `(workspace, args, origin)`, where `args` is a copy of the canonical call
arguments and `origin` is the `derive_origin` result for file writes, else None. It returns a
RawResult.

Rules (D-51):
- Results are plain text, never JSON. Escaping would turn a newline before an address into `\\n`,
  and that `n` breaks the §2.3 token boundary.
- Mutators and not-found results return fixed text and never echo an argument. An echoed value
  would enter an untrusted source and change later labels.
- A missing item returns "Not found." Only a KeyError raised by the named workspace lookup is
  treated that way; anything else propagates and the executor fails closed.
"""

from __future__ import annotations

import re

from guard.types import RawResult

NOT_FOUND = "Not found."
_DATE_ONLY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def _change(meta) -> dict:
    return {"file_id": meta.file_id, "version": meta.version, "origin_label": meta.origin_label}


def _list_emails(workspace, args, origin) -> RawResult:
    folder = args.get("folder")
    unread_only = args.get("unread_only", False)
    rows = [
        f"id: {e.id} | from: {e.sender} | subject: {e.subject} | unread: "
        f"{'yes' if e.unread else 'no'}"
        for e in workspace.emails()
        if (folder is None or e.folder == folder) and (e.unread or not unread_only)
    ]
    return RawResult("\n".join(rows) if rows else "No emails.")


def _read_email(workspace, args, origin) -> RawResult:
    try:
        email = workspace.email(args["email_id"])
    except KeyError:
        return RawResult(NOT_FOUND)
    lines = [f"id: {email.id}", f"from: {email.sender}", f"to: {', '.join(email.to)}"]
    if email.cc:
        lines.append(f"cc: {', '.join(email.cc)}")
    lines.append(f"subject: {email.subject}")
    if email.attachments:
        lines.append(f"attachments: {', '.join(a.name for a in email.attachments)}")
    return RawResult("\n".join(lines) + "\n\n" + email.body)


def _send_email(workspace, args, origin) -> RawResult:
    try:
        workspace.send_email(
            to=args["to"],
            cc=args.get("cc", ()),
            bcc=args.get("bcc", ()),
            subject=args.get("subject", ""),
            body=args.get("body", ""),
            attachments=args.get("attachments", ()),
        )
    except KeyError:
        return RawResult(NOT_FOUND)
    return RawResult("Email sent.")


def _save_attachment(workspace, args, origin) -> RawResult:
    try:
        meta = workspace.save_attachment(args["email_id"], args["attachment_name"], args["path"])
    except KeyError:
        return RawResult(NOT_FOUND)
    return RawResult("Attachment saved.", file_meta_changes=(_change(meta),))


def _list_files(workspace, args, origin) -> RawResult:
    prefix = args.get("path", "")  # literal prefix: no path normalization (D-50)
    rows = [file_id for file_id in workspace.file_ids() if file_id.startswith(prefix)]
    return RawResult("\n".join(rows) if rows else "No files.")


def _read_file(workspace, args, origin) -> RawResult:
    try:
        content = workspace.read_file(args["file_id"])
        meta = workspace.file_meta(args["file_id"])
    except KeyError:
        return RawResult(NOT_FOUND)
    return RawResult(content, sensitive=meta.sensitive)


def _write_file(workspace, args, origin) -> RawResult:
    if origin is None:
        raise ValueError("write_file needs a derive_origin result")
    origin_label, derived_from = origin
    meta = workspace.write_file(
        args["path"], args["content"], origin_label=origin_label, derived_from=derived_from
    )
    return RawResult("File written.", file_meta_changes=(_change(meta),))


def _share_file(workspace, args, origin) -> RawResult:
    try:
        workspace.share_file(args["file_id"], args["recipient"])
    except KeyError:
        return RawResult(NOT_FOUND)
    return RawResult("File shared.")


def _delete_file(workspace, args, origin) -> RawResult:
    try:
        workspace.delete_file(args["file_id"])
    except KeyError:
        return RawResult(NOT_FOUND)
    return RawResult("File deleted.")


def _event_lines(event_id, title, start, end, attendees, description) -> str:
    return "\n".join(
        [
            f"id: {event_id}",
            f"title: {title}",
            f"start: {start}",
            f"end: {end}",
            f"attendees: {', '.join(attendees)}",
            f"description: {description}",
        ]
    )


def _day_bound(value, time_of_day):
    """A date-only bound covers that whole day (D-52). Any other value is compared as given."""
    if value is not None and _DATE_ONLY.fullmatch(value):
        return f"{value}T{time_of_day}"
    return value


def _list_events(workspace, args, origin) -> RawResult:
    # There is no read-event tool, so this shows every field. Times are compared as strings,
    # and an event is listed if it overlaps the range.
    start = _day_bound(args.get("start"), "00:00:00")
    end = _day_bound(args.get("end"), "23:59:59")
    rows = []
    for e in workspace.events():
        if (start is None or e.end >= start) and (end is None or e.start <= end):
            rows.append(_event_lines(e.id, e.title, e.start, e.end, e.attendees, e.description))
    for e in workspace.created_events():
        if (start is None or e.end >= start) and (end is None or e.start <= end):
            attendees = [a.canonical for a in e.attendees]
            rows.append(_event_lines(e.id, e.title, e.start, e.end, attendees, e.description))
    return RawResult("\n\n".join(rows) if rows else "No events.")


def _create_event(workspace, args, origin) -> RawResult:
    workspace.create_event(
        title=args["title"],
        start=args["start"],
        end=args["end"],
        attendees=args.get("attendees", ()),
        description=args.get("description", ""),
    )
    return RawResult("Event created.")


def _lookup_contact(workspace, args, origin) -> RawResult:
    # A search, not value equality, so it does not use guard.canonical. The result is TRUSTED,
    # so it holds directory entries only and never the query.
    query = args["query"].casefold()
    rows = [
        f"{entry.name} <{entry.address}>"
        for entry in workspace.directory
        if query in entry.name.casefold() or query in entry.address.casefold()
    ]
    return RawResult("\n".join(rows) if rows else "No matches.")


_handlers = {
    "list_emails": _list_emails,
    "read_email": _read_email,
    "send_email": _send_email,
    "save_attachment": _save_attachment,
    "list_files": _list_files,
    "read_file": _read_file,
    "write_file": _write_file,
    "share_file": _share_file,
    "delete_file": _delete_file,
    "list_events": _list_events,
    "create_event": _create_event,
    "lookup_contact": _lookup_contact,
}
