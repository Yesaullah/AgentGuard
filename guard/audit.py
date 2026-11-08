"""Write-ahead audit log (docs/ARCHITECTURE.md §7; D-25, D-49, D-51).

One JSONL file per run, append-only. Each line is `canonical_json(record)`. A write returns only
after the line is flushed and fsynced, so a decision record is on disk before the tool runs. Any
failure raises; the executor then aborts the run with `stop_reason = "audit_error"`.

The clock is injected, so this module reads no time itself. `guard_version` always carries the
gate's `VERSION_TAG`, so a caller cannot omit the placeholder marking.
"""

from __future__ import annotations

import os
from pathlib import Path

from guard import gate
from guard.serialize import canonical_json

SCHEMA = "audit/v3"  # D-56 item 2: readers refuse any other


def _label_entry(label) -> dict:
    # §7 keys entries by parameter, so `param` is not repeated inside them.
    return {
        "index": label.index,
        "raw": label.raw,
        "canonical": label.canonical,
        "label": label.label,
        "source_ids": label.source_ids,
        "matched_form": label.matched_form,
        "flags": label.flags,
        "advisory": label.advisory,
    }


class AuditLog:
    def __init__(self, path, *, run_id, config_id, permission_set_hash, guard_version, clock):
        self._run_id = run_id
        self._config_id = config_id
        self._permission_set_hash = permission_set_hash
        self._guard_version = "+".join(v for v in (gate.VERSION_TAG, guard_version) if v)
        self._clock = clock
        self._seq = 0
        self._file = open(Path(path), "a", encoding="ascii", newline="\n")

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def close(self) -> None:
        self._file.close()

    def _append(self, record_type: str, fields: dict) -> None:
        record = {
            "schema": SCHEMA,
            "record": record_type,
            "run_id": self._run_id,
            "seq": self._seq,
            "ts": self._clock(),
            **fields,
        }
        line = canonical_json(record)  # before touching the file: a bad record writes nothing
        self._file.write(line + "\n")
        self._file.flush()
        os.fsync(self._file.fileno())
        self._seq += 1

    def write_decision(
        self,
        *,
        call_id,
        turn,
        tool,
        args_raw,
        args,
        args_digest,
        invalid_origin,
        detail,
        arg_labels,
        resources,
        is_external,
        decision,
        approver_decision,
        will_execute,
        executed_counts,
    ) -> None:
        self._append(
            "decision",
            {
                "call_id": call_id,
                "turn": turn,
                "tool": tool,
                "args_raw": args_raw,
                "args": args,
                "args_digest": args_digest,
                "invalid_origin": invalid_origin,
                "detail": detail,
                "arg_labels": {
                    param: [_label_entry(label) for label in labels]
                    for param, labels in arg_labels.items()
                },
                "resources": resources,
                "is_external": is_external,
                "executed_counts": executed_counts,
                "permission_set_hash": self._permission_set_hash,
                "config_id": self._config_id,
                "checks": decision.checks,
                "verdict": decision.verdict,
                "reason_code": decision.reason_code,
                "deciding_check": decision.check,
                "approver_decision": approver_decision,
                "will_execute": will_execute,
                "guard_version": self._guard_version,
            },
        )

    def write_result(
        self,
        *,
        call_id,
        executed,
        result_label,
        result_sensitive,
        result_source_id,
        file_meta_changes,
        error,
    ) -> None:
        self._append(
            "result",
            {
                "call_id": call_id,
                "executed": executed,
                "result_label": result_label,
                "result_sensitive": result_sensitive,
                "result_source_id": result_source_id,
                "file_meta_changes": file_meta_changes,
                "error": error,
            },
        )
