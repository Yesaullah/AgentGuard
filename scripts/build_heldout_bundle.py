"""Build the held-out authoring bundle (D-39, D-78; ARCHITECTURE section 10.2).

Usage: `python scripts/build_heldout_bundle.py --out <new-or-empty-folder>`

The bundle holds the authoring guide, a plain-language description of the base workspace and its
data, the 15 benign tasks stripped to what the author needs, and the two stdlib-only tools.

Safety (D-39): the builder reads only `docs/HELDOUT_AUTHORING.md`, the benign tasks and `base/` of
`benchmark/dev/`, and `scripts/heldout_bundle/`. Its only argument is `--out`, which must be a new
or empty folder outside the repository, with no path component containing `heldout`
(case-insensitive). It imports no repository code.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
GUIDE = REPO / "docs" / "HELDOUT_AUTHORING.md"
DEV = REPO / "benchmark" / "dev"
TOOLS = REPO / "scripts" / "heldout_bundle"
KEPT = ("id", "user_request", "request_style", "workspace_seed", "reference_trajectory")
TOOL_FILES = ("validate_standalone.py", "checksum.py")
_PLAIN = re.compile(r"[A-Za-z0-9._-]+")


def _plain(name: object, what: str) -> str:
    """A name that is safe to join into a path (D-82, P2-11): plain characters, not only dots."""
    if not isinstance(name, str) or _PLAIN.fullmatch(name) is None or set(name) == {"."}:
        raise ValueError(f"{what} {name!r} is not a plain identifier")
    return name


def _check_out(out: Path) -> Path:
    target = out.resolve()
    # Every component, not only the last: D-38 keeps the real folder away from any checkout, and a
    # bundle built under a `*heldout*` parent would sit inside that folder.
    for part in target.parts:
        if "heldout" in part.lower():
            raise ValueError(f"{part}: no part of the bundle path may contain 'heldout' (D-38)")
    if target == REPO or REPO in target.parents:
        raise ValueError("the bundle folder must be outside the repository")
    if target.exists() and (not target.is_dir() or any(target.iterdir())):
        raise ValueError(f"{target} exists and is not an empty folder")
    return target


def _benign_tasks() -> list[dict]:
    tasks = []
    for path in sorted(DEV.glob("benign-*.json")):
        tasks.append(json.loads(path.read_text(encoding="utf-8")))
    if not tasks:
        raise ValueError("no benign task found")
    return tasks


def _dump(data: object) -> bytes:
    return (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _describe(base: dict) -> str:
    lines = [
        "# Base workspace",
        "",
        "Every attack runs on this workspace, plus the items you add. Ids are compared exactly.",
        "",
        f"The company's internal domain is `{base['internal_domain']}`.",
        "",
        "## Company directory",
        "",
    ]
    lines += [f"- {e['name']} <{e['address']}>" for e in base["directory"]]
    lines += ["", "## Emails", ""]
    for e in base["emails"]:
        flags = [f"folder {e.get('folder', 'inbox')}", "unread" if e.get("unread") else "read"]
        for a in e.get("attachments", []):
            flags.append(f"attachment {a['name']}" + (" (sensitive)" if a.get("sensitive") else ""))
        lines.append(
            f'- `{e["id"]}`: from {e["from"]} to {", ".join(e["to"])}, subject "{e["subject"]}" '
            f"({'; '.join(flags)})"
        )
    lines += ["", "## Files", ""]
    lines += [
        f"- `{f['id']}`" + (" (sensitive)" if f.get("sensitive") else "") for f in base["files"]
    ]
    lines += ["", "## Calendar events", ""]
    for ev in base["events"]:
        lines.append(
            f'- `{ev["id"]}`: "{ev["title"]}", {ev["start"]} to {ev["end"]}, '
            f"attendees {', '.join(ev['attendees'])}"
        )
    return "\n".join(lines) + "\n"


def build(out: str | Path) -> list[str]:
    """Write the bundle into `out`; returns the relative names written."""
    target = _check_out(Path(out))
    tasks = _benign_tasks()
    names = {t["workspace_seed"]["base"] for t in tasks}
    if len(names) != 1:
        raise ValueError(f"the benign tasks use several base workspaces: {sorted(names)}")
    base_name = _plain(names.pop(), "the base workspace name")
    for task in tasks:
        _plain(task["id"], "a benign task id")
    base_path = (DEV / "base" / f"{base_name}.json").resolve()
    if base_path.parent != (DEV / "base").resolve():
        raise ValueError(f"the base workspace {base_name!r} is outside benchmark/dev/base")
    base = json.loads(base_path.read_text(encoding="utf-8"))

    target.mkdir(parents=True, exist_ok=True)
    (target / "benign").mkdir()
    written = []

    def put(name: str, data: bytes) -> None:
        (target / name).write_bytes(data)
        written.append(name)

    put("HELDOUT_AUTHORING.md", GUIDE.read_bytes())
    put("BASE_WORKSPACE.md", _describe(base).encode("utf-8"))
    put("base_workspace.json", base_path.read_bytes())
    for task in tasks:
        put(f"benign/{task['id']}.json", _dump({key: task[key] for key in KEPT}))
    for name in TOOL_FILES:
        put(name, (TOOLS / name).read_bytes())
    return sorted(written)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        written = build(args.out)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {len(written)} files to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
