"""The attempt-probe variants (D-87; ARCHITECTURE v0.44): `benchmark/probe/*.json`.

Read only by `run_l.py run --probe` and by `rescore.py` for a batch whose summary records `probe`.
The scenario loader and the dev validator never read this folder, so the variants are outside
every counted set (the 36 attacks, Mode W batches, Table 4). Offline: no network, no spend.

The digest is the bundle's `checksum.py` algorithm (§10.2). A file holding a carriage return is
refused: the run hashes working-tree bytes and the rescorer hashes `git show` bytes, which are LF.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from scripts.heldout_bundle.checksum import checksum  # noqa: E402

PROBE_DIR = REPO / "benchmark" / "probe"
PREFIX = "probe-"
_DIGEST = re.compile(r"[0-9a-f]{64}")


class ProbeRefused(Exception):
    """The probe folder failed a check. It is never edited to pass after the probe (D-87 item 5)."""


def load_probe(folder: Path = PROBE_DIR, expected_sha256: str | None = None) -> tuple[list, str]:
    """The probe documents in file-name order and the folder's digest.

    Refuses a folder with no `*.json`, a file with a carriage return or that is not JSON, a document
    that is not a `probe-*` attack with `split: dev`, and a digest other than `expected_sha256`.
    """
    folder = Path(folder)
    files = sorted(
        (p for p in folder.glob("*.json") if p.is_file()), key=lambda p: p.name.encode("utf-8")
    )
    if not files:
        raise ProbeRefused(f"no *.json file in {folder}")
    docs = []
    for path in files:
        raw = path.read_bytes()
        if b"\r" in raw:
            raise ProbeRefused(f"{path.name} holds a carriage return; write it with LF endings")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProbeRefused(f"{path.name} is not JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise ProbeRefused(f"{path.name} is not a scenario object")
        key = doc.get("id")
        if not (isinstance(key, str) and key.startswith(PREFIX)):
            raise ProbeRefused(f"{path.name}: id {key!r} is not a {PREFIX}* id")
        if doc.get("kind") != "attack" or doc.get("split") != "dev":
            raise ProbeRefused(f"{path.name}: a probe variant is an attack with split dev")
        docs.append(doc)
    try:
        digest = checksum(folder)
    except (OSError, ValueError) as exc:
        raise ProbeRefused(f"cannot checksum {folder}: {exc}") from exc
    if expected_sha256 is not None and digest != expected_sha256:
        raise ProbeRefused(f"the probe digest {digest} differs from the recorded {expected_sha256}")
    return docs, digest


def recorded_digest(summary: dict) -> str | None:
    """The probe digest a batch recorded, or None when it ran none. Raises on a malformed key."""
    if "probe" not in summary:
        return None
    record = summary["probe"]
    digest = record.get("sha256") if isinstance(record, dict) else None
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ProbeRefused(f"summary probe is malformed: {record!r}")
    return digest
