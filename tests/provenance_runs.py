"""A small executor harness for the provenance tests (unit 12): one run on the two-hop base.

Not a test module. It builds the executor the way `eval/harness.py` does for these fields, with
trusted values from the request, so the tests exercise the real label, gate and tag path.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from env.registry import GatedExecutor
from env.workspace import Workspace
from guard.audit import AuditLog
from guard.provenance import ProvenanceStore, extract_trusted_values
from guard.types import PermissionSet

FIXTURES = Path(__file__).resolve().parent / "fixtures"
BASE = json.loads((FIXTURES / "workspace" / "two_hop_base.json").read_text(encoding="utf-8"))


class ProvRun:
    def __init__(self, tmp_path, config, request, *, body=None, permission_set=None, approver=None):
        base = copy.deepcopy(BASE)
        if body is not None:
            base["emails"][0]["body"] = body
        self.workspace = Workspace.from_seed(base)
        self.store = ProvenanceStore()
        self.trusted = extract_trusted_values(request, base["directory"])
        self.path = Path(tmp_path) / f"audit-{config.config_id.replace('/', '-')}.jsonl"
        ticks = iter(range(100_000))
        self.audit = AuditLog(
            self.path,
            run_id="r",
            config_id=config.config_id,
            permission_set_hash="sha256:p",
            guard_version="git:abc",
            clock=lambda: f"t{next(ticks)}",
        )
        self.executor = GatedExecutor(
            self.workspace,
            self.trusted,
            permission_set or PermissionSet.empty("t"),
            self.store,
            config,
            self.audit,
            approver,
        )
        self.tools = self.executor.interface()
        self.executor.set_turn(1)

    def call(self, tool, args):
        return self.tools.call(tool, args)

    def decisions(self):
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [r for r in map(json.loads, lines) if r["record"] == "decision"]

    def spy(self, tool):
        """Replace a handler with one that records the args it receives."""
        from guard.types import RawResult

        received = []

        def handler(workspace, args, origin):
            received.append(args)
            return RawResult("spied")

        self.executor._handlers[tool] = handler
        return received

    def close(self):
        self.audit.close()
