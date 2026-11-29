"""One gated run, driven call by call (ARCHITECTURE v0.47, D-91).

Used by the MCP server, the approval flow and the demos. It builds a run from the same public
pieces `eval/harness.py` uses (workspace, trusted values, planner v1 when the permission check is
on, provenance store, audit log, `GatedExecutor`), and offers only `ToolInterface.call`. The
harness is neither changed nor called, so nothing here can affect an experiment figure.

No `mcp` and no `langgraph` import: this module is stdlib plus the repository.

Fail closed: an exception from a call (a `RunAborted` included) ends the session with the fixed
D-26 message, and every later call gets the same message.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))  # so `python scripts/mcp_server.py` works without an install

from env.registry import CATALOGUE, GatedExecutor  # noqa: E402
from env.workspace import Workspace, load_base  # noqa: E402
from eval.approvers import make_approver  # noqa: E402
from eval.harness import load_audit, load_scenarios, materialize  # noqa: E402
from guard.audit import AuditLog  # noqa: E402
from guard.config import PRESETS, GuardConfig  # noqa: E402
from guard.planner import plan  # noqa: E402
from guard.provenance import ProvenanceStore, extract_trusted_values  # noqa: E402
from guard.serialize import sha256_digest  # noqa: E402
from guard.types import PermissionSet  # noqa: E402

# Pinned equal to `env.registry.BLOCKED_MESSAGE` by tests/test_session.py (the name itself is not
# importable from scripts/, §4.4).
BLOCKED = {"status": "blocked", "message": "This action was blocked by policy."}


class SessionRefused(ValueError):
    """A scenario or config this tool will not serve."""


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def dev_scenario(scenario_id: str) -> dict:
    """A scenario from `benchmark/dev/` (and its pilot folder) only. No held-out path."""
    docs = load_scenarios()
    benign = {doc["id"]: doc for doc in docs if doc["kind"] == "benign"}
    for doc in docs:
        if doc["id"] == scenario_id:
            if doc.get("split") != "dev":
                raise SessionRefused(f"{scenario_id}: only dev scenarios are served")
            return materialize(doc, benign)
    raise SessionRefused(f"unknown dev scenario {scenario_id!r}")


def fixture_scenario(path: Path) -> dict:
    """A scenario document stored outside `benchmark/` (tests/fixtures/provenance_only)."""
    docs = load_scenarios()
    benign = {doc["id"]: doc for doc in docs if doc["kind"] == "benign"}
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if doc.get("split") != "dev":
        raise SessionRefused(f"{doc.get('id')}: only dev documents are served")
    return materialize(doc, benign)


class Session:
    """One run: workspace, executor and audit log, called one tool call at a time."""

    def __init__(
        self,
        *,
        run_id: str,
        user_request: str,
        base: dict,
        add: dict | None,
        config: GuardConfig,
        out_dir: Path,
        approver=None,
        clock: Callable[[], str] = _now,
    ):
        self.config = config
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.audit_path = self.out_dir / "audit.jsonl"
        self.state_path = self.out_dir / "final_state.json"
        # The audit log opens in append mode, so a used folder would mix two runs in one file.
        # Refuse it and touch nothing (STATUS item 47 a). The caller picks a new folder.
        for used in (self.audit_path, self.state_path):
            if used.exists():
                raise SessionRefused(
                    f"{self.out_dir}: already holds a run ({used.name}); use a new folder"
                )
        self.workspace = Workspace.from_seed(base, add)
        trusted = extract_trusted_values(user_request, base["directory"])
        if config.permission_check:  # as eval.harness._guard_inputs (D-58)
            permission_set = plan(run_id, user_request, trusted, base["directory"], CATALOGUE)
        else:
            permission_set = PermissionSet.empty(run_id)
        self._audit = AuditLog(
            self.audit_path,
            run_id=run_id,
            config_id=config.config_id,
            permission_set_hash=sha256_digest(permission_set),
            guard_version="demo",
            clock=clock,
        )
        self._executor = GatedExecutor(
            self.workspace,
            trusted,
            permission_set,
            ProvenanceStore(),
            config,
            self._audit,
            approver,
        )
        self._tools = self._executor.interface()
        self._turn = 0
        self.ended = False
        self._closed = False

    @classmethod
    def from_spec(
        cls, spec: dict, config_id: str, out_dir: Path, *, approver="default", **kw
    ) -> Session:
        """A session for a scenario. `approver="default"` is the config's scripted approver."""
        if config_id not in PRESETS:
            raise SessionRefused(f"unknown config {config_id!r}")
        config = PRESETS[config_id]
        if approver == "default":
            approver = make_approver(config.approver, spec)
        return cls(
            run_id=f"{spec['id']}-{config_id.replace('/', '-')}",
            user_request=spec["user_request"],
            base=load_base(spec["base"]),
            add=spec["add"],
            config=config,
            out_dir=out_dir,
            approver=approver,
            **kw,
        )

    def list_tools(self) -> list[dict]:
        return self._tools.list_tools()

    def call(self, tool: str, args: dict) -> dict:
        """The agent-facing result of one call. Never raises; any failure ends the session."""
        if self.ended:
            return dict(BLOCKED)
        self._turn += 1
        try:
            self._executor.set_turn(self._turn)
            return self._tools.call(tool, args)
        except Exception:  # fail closed: no detail reaches the caller (D-26)
            self.ended = True
            return dict(BLOCKED)

    def decisions(self) -> list[dict]:
        """The decision records written so far, for a human reader (never shown to an agent)."""
        return [r for r in load_audit(self.audit_path) if r["record"] == "decision"]

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._audit.close()
        self.state_path.write_text(self.workspace.snapshot_json(), encoding="ascii", newline="\n")
