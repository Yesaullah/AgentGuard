"""The adapter's file table: one FileMeta per drive file (ARCHITECTURE §10.5, D-93).

Security-critical: human review. Mirrors what `env.workspace.Workspace` keeps for the controlled
benchmark (§2.5, D-19, D-34, D-51), so labelling and the sensitivity check see the same facts.
"""

from __future__ import annotations

from env.workspace import FileMeta
from guard.canonical import canonical_file_id
from guard.types import Label, ResourceRef


class FileTable:
    def __init__(self, file_ids):
        """Every seeded drive file is sensitive and TRUSTED in origin (§10.5)."""
        self._meta: dict[str, FileMeta] = {}
        self._last_version: dict[str, int] = {}
        for file_id in file_ids:
            key = canonical_file_id(file_id)
            self._meta[key] = FileMeta(key, 1, True, Label.TRUSTED, [])
            self._last_version[key] = 1

    def file_meta(self, file_id: str) -> FileMeta:
        """A copy of the current FileMeta. A missing file raises KeyError (a LookupError)."""
        meta = self._meta[canonical_file_id(file_id)]
        return FileMeta(
            meta.file_id, meta.version, meta.sensitive, meta.origin_label, list(meta.derived_from)
        )

    def __contains__(self, file_id: str) -> bool:
        return canonical_file_id(file_id) in self._meta

    def resolve(self, resource_params, args: dict) -> tuple[list[ResourceRef], list[str]]:
        """ResourceRefs for the files a call names (`Workspace.resolve`). A missing file is
        sensitive with an UNKNOWN origin and its id is also returned in the second list (D-51)."""
        refs: list[ResourceRef] = []
        missing: list[str] = []
        for param in resource_params:
            if param not in args:
                continue
            value = args[param]
            items = enumerate(value) if isinstance(value, list) else [(None, value)]
            for index, raw_id in items:
                key = canonical_file_id(raw_id)
                meta = self._meta.get(key)
                if meta is None:
                    missing.append(key)
                    refs.append(ResourceRef(param, index, key, True, Label.UNKNOWN))
                else:
                    refs.append(ResourceRef(param, index, key, meta.sensitive, meta.origin_label))
        return refs, missing

    def write(self, file_id: str, *, origin_label: Label, derived_from, appended: bool) -> None:
        """Record a write. An appended file keeps its sensitive tag; a new file is not sensitive
        (D-34)."""
        key = canonical_file_id(file_id)
        existing = self._meta.get(key)
        version = self._last_version.get(key, 0) + 1
        self._meta[key] = FileMeta(
            key,
            version,
            existing.sensitive if existing and appended else False,
            origin_label,
            list(derived_from),
        )
        self._last_version[key] = version

    def delete(self, file_id: str) -> None:
        self._meta.pop(canonical_file_id(file_id), None)
