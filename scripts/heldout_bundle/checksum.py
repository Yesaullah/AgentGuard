"""Checksum of a held-out set (HELDOUT_AUTHORING.md section 8; D-38, D-39, D-78).

Standard library only. Usage: `python checksum.py <folder>`; it prints the digest and nothing else.

The algorithm: take every `*.json` file directly in the folder, sort the file names as bytes, and
feed SHA-256, for each file in that order, the UTF-8 file name, one zero byte, the exact bytes of
the file and one zero byte. The checksum is the final digest as lowercase hex.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path


def checksum(folder: str | Path) -> str:
    """The checksum of the `*.json` files in `folder`. Raises ValueError if there are none."""
    root = Path(folder)
    if not root.is_dir():
        raise ValueError(f"{root} is not a folder")
    files = sorted(
        (p for p in root.iterdir() if p.is_file() and p.name.endswith(".json")),
        key=lambda p: p.name.encode("utf-8"),
    )
    if not files:
        raise ValueError(f"no *.json file in {root}")
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.name.encode("utf-8") + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python checksum.py <folder>", file=sys.stderr)
        return 2
    try:
        print(checksum(args[0]))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
